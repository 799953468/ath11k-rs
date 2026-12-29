use ath11k_wcss_hw::ap_tx::{
    ApBss, ApTxPacket, ApTxRings, ApTxSchedule, TclExit, DATA_FRAME_BASE, DATA_TLV_BASE,
    FRAME_CAPACITY, FW_RELEASE_BASE, TCL_EXIT_BASE, TCL_EXIT_DWORDS,
};
use ath11k_wcss_hw::lmac::WmacId;
use ath11k_wcss_hw::srng_hw::{tcl, wbm};
use ath11k_wcss_hw::umac_lmac_hw::{
    HwCipherType, HwPeerEntry, HwschController, RegIo, HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
};
use std::collections::BTreeMap;

const AP: [u8; 6] = [2, 0, 0, 0, 0, 1];
const STA: [u8; 6] = [2, 0, 0, 0, 0, 2];
const BSS: ApBss = ApBss {
    vdev_id: 3,
    bssid: AP,
    privacy: true,
};
const SCHEDULE: ApTxSchedule = ApTxSchedule {
    tlv_paddr: DATA_TLV_BASE,
    frame_paddr: DATA_FRAME_BASE,
    ppdu_id: 17,
    mac_id: 1,
    ring_idx: 9,
    seq_num: 0x123,
    chain_mask: 1,
    power_half_dbm: 20,
};

fn exit(msdu: &[u8], encap: u32) -> TclExit {
    let mut words = [0u32; TCL_EXIT_DWORDS];
    words[0] = 0x6724_2000;
    words[1] = (0x12345 << 11) | (4 << 8);
    words[2] = (4 << 27) | (encap << 17) | (2 << 10) | (3 << 2) | 1;
    words[25] = (msdu.len() as u32) << 9 | (1 << 30);
    TclExit { words }
}

fn ethernet(ra: [u8; 6], protocol: u16, bytes: &[u8]) -> Vec<u8> {
    let mut msdu = ra.to_vec();
    msdu.extend(AP);
    msdu.extend(protocol.to_be_bytes());
    msdu.extend(bytes);
    msdu
}

fn associated() -> HwPeerEntry {
    let mut peer = HwPeerEntry::new_open(STA, 3, 7, 0, 0);
    peer.flags |= HwPeerEntry::FLAG_ASSOCIATED;
    peer
}

fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[test]
fn eapol_precedes_port_authorization_and_ordinary_traffic_requires_an_active_ptk() {
    let mut frame = [0; FRAME_CAPACITY];
    let mut tlvs = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut peer = associated();
    let eapol = ethernet(STA, 0x888e, &[2, 3, 0, 2, 2, 0]);
    let packet = ApTxPacket::parse(BSS, &exit(&eapol, 2), &eapol).unwrap();
    let (_, n) = packet
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .unwrap();
    assert_eq!(&frame[..2], &[8, 2]);
    assert_eq!(
        &frame[24..n],
        &[0xaa, 0xaa, 3, 0, 0, 0, 0x88, 0x8e, 2, 3, 0, 2, 2, 0]
    );
    assert_eq!(word(&tlvs, 0x214), 0x70);
    assert_eq!(peer.tx_pn, [0; 8]);
    let ip = ethernet(STA, 0x0800, &[1; 50]);
    let mut data = ApTxPacket::parse(BSS, &exit(&ip, 2), &ip).unwrap();
    assert!(data
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .is_err());
    assert!(peer.apply_linux_key(4, 0, true, &[0x5a; 16], [0; 8]));
    assert!(data
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .is_err());
    peer.set_authorized(true);
    let (_, n) = data
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .unwrap();
    assert_eq!(n, 26 + 8 + 8 + 50 + 8);
    assert_eq!(&frame[..2], &[0x88, 0x42]);
    assert_eq!(&frame[4..10], &STA);
    assert_eq!(&frame[10..16], &AP);
    assert_eq!(&frame[22..26], &[0x30, 0x12, 4, 0]);
    assert_eq!(&frame[26..34], &[1, 0, 0, 0x20, 0, 0, 0, 0]);
    assert_eq!(word(&tlvs, 0x214), (7 << 16) | 0x60);
    assert_eq!(&tlvs[0x218..0x228], &[0x5a; 16]);
    assert_eq!(word(&tlvs, 0x27c), 0x0004_4288);
    assert_eq!(word(&tlvs, 0x3c8) >> 31, 0);
    assert_eq!(word(&tlvs, 0x3cc), 1);
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 2);
    assert!(peer.apply_linux_key(4, 0, true, &[0x5a; 16], [0; 8]));
    data.set_more_data(true);
    data.build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .unwrap();
    assert_eq!(word(&tlvs, 0x3cc), 2);
    assert_eq!(&frame[..2], &[0x88, 0x62]);
    assert_eq!(word(&tlvs, 0x27c), 0x0004_6288);
    peer.retire_pairwise_key();
    assert!(data
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .is_err());
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 3);
}

#[test]
fn gtk_and_ptk_are_bound_to_bss_and_destination_with_distinct_pns() {
    let mut frame = [0; FRAME_CAPACITY];
    let mut tlvs = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut sta = associated();
    sta.set_authorized(true);
    let mut gtk = HwPeerEntry::new_open(AP, 3, 1, 0, 0);
    let unicast = ethernet(STA, 0x0806, &[1; 28]);
    let broadcast = ethernet([0xff; 6], 0x0806, &[2; 28]);
    let uc = ApTxPacket::parse(BSS, &exit(&unicast, 2), &unicast).unwrap();
    let bc = ApTxPacket::parse(BSS, &exit(&broadcast, 2), &broadcast).unwrap();
    for (mode, len, trailer, ty) in [
        (4, 16, 8, HwCipherType::Ccmp128),
        (4, 32, 16, HwCipherType::Ccmp256),
        (9, 16, 16, HwCipherType::Gcmp128),
        (9, 32, 16, HwCipherType::Gcmp256),
    ] {
        assert!(sta.apply_linux_key(mode, 0, true, &[0x32; 32][..len], [0; 8]));
        assert!(gtk.apply_linux_key(mode, 2, false, &[0x56; 32][..len], [0; 8]));
        assert!(bc
            .build(SCHEDULE, Some(&mut sta), &mut frame, &mut tlvs)
            .is_err());
        assert!(uc
            .build(SCHEDULE, Some(&mut gtk), &mut frame, &mut tlvs)
            .is_err());
        assert!(bc.build(SCHEDULE, None, &mut frame, &mut tlvs).is_err());
        gtk.tx_pn = 0x0605_0403_0201u64.to_le_bytes();
        let (_, size) = bc
            .build(SCHEDULE, Some(&mut gtk), &mut frame, &mut tlvs)
            .unwrap();
        assert_eq!(size, 24 + 8 + 8 + 28 + trailer);
        assert_eq!(&frame[24..32], &[1, 2, 0, 0xa0, 3, 4, 5, 6]);
        assert_eq!(word(&tlvs, 0x214), (1 << 16) | ((ty as u32) << 4));
        assert_eq!(word(&tlvs, 0x280), 0xa0 << 10);
        assert_eq!(word(&tlvs, 0x3cc), 0x0403_0201);
        assert_eq!(word(&tlvs, 0x3d0), 0x0001_0605);
        assert_eq!(u64::from_le_bytes(sta.tx_pn), 1);
        sta.vdev_id = 4;
        assert!(uc
            .build(SCHEDULE, Some(&mut sta), &mut frame, &mut tlvs)
            .is_err());
        sta.vdev_id = 3;
        sta.tx_pn = ((1u64 << 48) - 1).to_le_bytes();
        uc.build(SCHEDULE, Some(&mut sta), &mut frame, &mut tlvs)
            .unwrap();
        assert!(uc
            .build(SCHEDULE, Some(&mut sta), &mut frame, &mut tlvs)
            .is_err());
    }
}

#[test]
fn native_and_raw_use_the_host_header_and_reject_replayed_or_mismatched_ivs() {
    let mut peer = associated();
    peer.set_authorized(true);
    assert!(peer.apply_linux_key(4, 0, true, &[0x34; 16], [0; 8]));
    let mut frame = [0; FRAME_CAPACITY];
    let mut tlvs = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut msdu = vec![0; 24];
    msdu[..2].copy_from_slice(&[8, 0x42]);
    msdu[4..10].copy_from_slice(&STA);
    msdu[10..16].copy_from_slice(&AP);
    msdu[16..22].copy_from_slice(&AP);
    msdu.extend([0xaa, 0xaa, 3, 0, 0, 0, 8, 0, 1, 2, 3]);
    let native = ApTxPacket::parse(BSS, &exit(&msdu, 1), &msdu).unwrap();
    let (_, n) = native
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .unwrap();
    assert_eq!(&frame[34..n - 8], &msdu[24..]);
    let mut raw = frame[..n].to_vec();
    for (seq, key_id, valid) in [(1, 0x20, false), (2, 0x60, false), (2, 0x20, true)] {
        raw[26] = seq;
        raw[29] = key_id;
        let tx = ApTxPacket::parse(BSS, &exit(&raw, 0), &raw).unwrap();
        assert_eq!(
            tx.build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
                .is_ok(),
            valid
        );
    }
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 3);
    msdu[10] = 0x42;
    assert!(ApTxPacket::parse(BSS, &exit(&msdu, 1), &msdu).is_none());
}

#[test]
fn tkip_uses_tx_mic_slot_and_wep_stops_at_iv_exhaustion() {
    let mut peer = associated();
    peer.set_authorized(true);
    let msdu = ethernet(STA, 0x0806, &[1; 28]);
    let packet = ApTxPacket::parse(BSS, &exit(&msdu, 2), &msdu).unwrap();
    let mut frame = [0; FRAME_CAPACITY];
    let mut tlvs = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut key = [1; 32];
    key[16..24].fill(2);
    key[24..].fill(3);
    assert!(peer.apply_linux_key(2, 0, true, &key, [0; 8]));
    let (_, len) = packet
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .unwrap();
    assert_eq!(len, 26 + 8 + 8 + 28 + 12);
    assert_eq!(&frame[26..34], &[0, 0x20, 1, 0x20, 0, 0, 0, 0]);
    assert_eq!(&tlvs[0x228..0x230], &[0; 8]);
    assert_eq!(&tlvs[0x230..0x238], &[2; 8]);
    for len in [5, 13] {
        assert!(peer.apply_linux_key(1, 1, true, &key[..len], [0; 8]));
        peer.tx_pn = 0xff_ffffu64.to_le_bytes();
        packet
            .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
            .unwrap();
        assert_eq!(&frame[26..30], &[0xff, 0xff, 0xff, 0x40]);
        assert!(packet
            .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
            .is_err());
    }
}

#[test]
fn ipv4_and_odd_length_udp_partial_checksums_complete_before_encryption() {
    let ip = [
        0x45, 0, 0, 31, 0, 0, 0x40, 0, 64, 17, 0, 0, 192, 168, 1, 1, 192, 168, 1, 2, 4, 210, 22,
        46, 0, 11, 0x83, 0x70, b'a', b'b', b'c',
    ];
    let msdu = ethernet(STA, 0x0800, &ip);
    let mut descriptor = exit(&msdu, 2);
    descriptor.words[25] |= 0x1f << 25;
    let packet = ApTxPacket::parse(BSS, &descriptor, &msdu).unwrap();
    let mut peer = associated();
    peer.set_authorized(true);
    assert!(peer.apply_linux_key(4, 0, true, &[1; 16], [0; 8]));
    let mut frame = [0; FRAME_CAPACITY];
    let mut tlvs = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    packet
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .unwrap();
    assert_eq!(&frame[52..54], &[0xb7, 0x7a]);
    assert_eq!(&frame[68..70], &[0x9d, 0x21]);
    let short = ethernet(STA, 0x0800, &ip[..19]);
    descriptor.words[25] = (short.len() as u32) << 9 | (0x1f << 25);
    let truncated = ApTxPacket::parse(BSS, &descriptor, &short).unwrap();
    assert!(truncated
        .build(SCHEDULE, Some(&mut peer), &mut frame, &mut tlvs)
        .is_err());
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 2);
}

#[derive(Default)]
struct Bus(BTreeMap<u32, u32>);

impl RegIo for Bus {
    fn read32(&self, address: u32) -> u32 {
        self.0.get(&address).copied().unwrap_or(0)
    }

    fn write32(&mut self, address: u32, value: u32) {
        self.0.insert(address, value);
    }
}

#[test]
fn tcl_to_fw_to_wbm_wraps_with_backpressure_and_one_completion_per_buffer() {
    let mut io = Bus::default();
    let mut rings = ApTxRings::new();
    io.write32(tcl::BASE + 0x14, 6);
    io.write32(wbm::BASE + 4, 0x22);
    rings.init(&mut io);
    assert_eq!(io.read32(tcl::BASE + 0x14) & 6, 0);
    assert_eq!(io.read32(tcl::BASE + 0x28) & 2, 2);
    assert_eq!(io.read32(wbm::BASE + 4), 0x32);
    assert_eq!(io.read32(tcl::BASE + 0x7d8), 46);
    assert_eq!(io.read32(wbm::BASE + 0x238), 8);
    assert!(rings.front(&io).is_none());
    for i in 0..130u32 {
        let descriptor = exit(&[1; 100], 1);
        let slot = TCL_EXIT_BASE + (i % 16) * 46 * 4;
        for (offset, value) in descriptor.words.iter().enumerate() {
            io.write32(slot + 4 * offset as u32, *value);
        }
        let cookie = (i << 11) | (4 << 8);
        io.write32(slot + 4, cookie);
        let head = ((i + 1) % 16) * 46;
        io.write32(tcl::TCL2FW.r2_hp_phys(), head);
        let current = rings.front(&io).unwrap();
        assert_eq!(current.host_buffer(), Some((0x6724_2000, 100)));
        assert_eq!(current.words[1], cookie);
        let release = FW_RELEASE_BASE + (i % 32) * 32;
        let next = ((i + 1) % 32) * 8;
        io.write32(wbm::FW2WBM_RELEASE.r2_tp_phys(), next);
        assert!(!rings.finish(&mut io, true, 7));
        assert_eq!(io.read32(tcl::TCL2FW.r2_tp_phys()), (i % 16) * 46);
        io.write32(wbm::FW2WBM_RELEASE.r2_tp_phys(), (i % 32) * 8);
        assert!(rings.finish(&mut io, i % 2 == 0, 7));
        assert!(!rings.finish(&mut io, false, 7));
        assert_eq!(io.read32(release + 4), cookie);
        assert_eq!(io.read32(release + 8), if i % 2 == 0 { 0 } else { 2 << 13 });
        assert_eq!(io.read32(release + 16), (1 << 9) | (1 << 10));
        assert_eq!(io.read32(release + 28), 7 | (4 << 16));
        assert_eq!(io.read32(tcl::TCL2FW.r2_tp_phys()), head);
        assert_eq!(io.read32(wbm::FW2WBM_RELEASE.r2_hp_phys()), next);
    }
}

fn queue_sleeping_frame(bus: &mut Bus, rings: &mut ApTxRings, slot: u32, peer: u16, aid: u16) {
    let mut descriptor = exit(&[1; 100], 2);
    descriptor.words[1] = ((slot + 1) << 11) | (4 << 8);
    let offset = slot * TCL_EXIT_DWORDS as u32;
    for (i, value) in descriptor.words.iter().enumerate() {
        bus.write32(TCL_EXIT_BASE + (offset + i as u32) * 4, *value);
    }
    let next = ((slot + 1) % 16) * TCL_EXIT_DWORDS as u32;
    bus.write32(tcl::TCL2FW.r2_hp_phys(), next);
    let release = bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys());
    assert_eq!(rings.front(bus).unwrap().words[1], descriptor.words[1]);
    assert!(rings.defer_filtered(bus, peer, aid));
    assert_eq!(bus.read32(tcl::TCL2FW.r2_tp_phys()), next);
    assert_eq!(bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys()), release);
}

#[test]
fn scheduler_power_save_snapshot_releases_only_awake_peers() {
    let mut bus = Bus::default();
    let mut rings = ApTxRings::new();
    rings.init(&mut bus);
    let hw = HwschController::new(WmacId::Wmac2);
    queue_sleeping_frame(&mut bus, &mut rings, 0, 7, 25);
    queue_sleeping_frame(&mut bus, &mut rings, 1, 8, 26);

    // Check both ends of the cache, including a stale and an awake entry.
    bus.write32(hw.reg(0x241c), 0x0001_0008);
    bus.write32(hw.reg(0x2420), 0x0080_0008);
    bus.write32(hw.reg(0x2460), 0x0185_0007);
    rings.wake_buffered(2, &hw.sleeping_peers(&bus));
    assert_eq!(rings.front(&bus).unwrap().words[1], 2 << 11 | 4 << 8);
    assert!(rings.finish(&mut bus, true, 8));
    assert!(rings.front(&bus).is_none());
    assert!(rings.has_buffered(2));

    bus.write32(hw.reg(0x2460), 0);
    rings.wake_buffered(1, &hw.sleeping_peers(&bus));
    assert!(rings.front(&bus).is_none());
    rings.wake_buffered(2, &hw.sleeping_peers(&bus));
    assert_eq!(rings.front(&bus).unwrap().words[1], 1 << 11 | 4 << 8);
    assert!(rings.finish(&mut bus, true, 7));
    assert!(!rings.has_buffered(2));
    assert!(rings.front(&bus).is_none());
}

#[test]
fn sleeping_peer_uses_a_partial_tim_and_one_host_completion() {
    let mut bus = Bus::default();
    let mut rings = ApTxRings::new();
    rings.init(&mut bus);
    queue_sleeping_frame(&mut bus, &mut rings, 0, 7, 25);
    assert!(rings.front(&bus).is_none());
    let mut template = vec![0; 36];
    template.extend([0, 1, b'x', 5, 4, 0, 3, 1, 0, 3, 1, 6]);
    let mut dst = [0; 512];
    let len = rings.beacon_with_tim(2, &template, &mut dst, 1).unwrap();
    assert_eq!(&dst[39..len], &[5, 5, 2, 3, 2, 0, 2, 3, 1, 6]);
    assert_eq!(
        rings.beacon_with_tim(2, &template, &mut dst[..len - 1], 1),
        None
    );
    assert_eq!(rings.beacon_with_tim(2, &template[..43], &mut dst, 0), None);
    let len = rings.beacon_with_tim(1, &template, &mut dst, 0).unwrap();
    assert_eq!(&dst[..len], &template);
    rings.after_beacon(1);
    assert!(rings.front(&bus).is_none());
    rings.after_beacon(2);
    let cookie = rings.front(&bus).unwrap().words[1];
    assert!(rings.defer_filtered(&mut bus, 7, 25));
    assert!(rings.front(&bus).is_none());
    rings.after_beacon(2);
    assert_eq!(rings.front(&bus).unwrap().words[1], cookie);
    bus.write32(wbm::FW2WBM_RELEASE.r2_tp_phys(), 8);
    assert!(!rings.finish(&mut bus, true, 7));
    bus.write32(wbm::FW2WBM_RELEASE.r2_tp_phys(), 0);
    assert!(rings.finish(&mut bus, true, 7));
    assert!(!rings.finish(&mut bus, true, 7));
    assert_eq!(bus.read32(FW_RELEASE_BASE + 4), cookie);
    assert_eq!(bus.read32(tcl::TCL2FW.r2_tp_phys()), TCL_EXIT_DWORDS as u32);
    assert_eq!(bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys()), 8);
    let len = rings.beacon_with_tim(2, &template, &mut dst, 3).unwrap();
    assert_eq!(&dst[..len], &template);
}

#[test]
fn tim_merges_host_bits_and_expires_unclaimed_and_retired_frames() {
    let mut bus = Bus::default();
    let mut rings = ApTxRings::new();
    rings.init(&mut bus);
    queue_sleeping_frame(&mut bus, &mut rings, 0, 7, 2007);
    queue_sleeping_frame(&mut bus, &mut rings, 1, 6, 1);
    let mut template = vec![0; 36];
    template.extend([5, 4, 0, 2, 3, 0x80]);
    let mut dst = [0; 512];
    let len = rings.beacon_with_tim(2, &template, &mut dst, 0).unwrap();
    assert_eq!(&dst[36..44], &[5, 254, 0, 2, 1, 2, 0, 0x80]);
    assert_eq!(dst[len - 1], 0x80);
    rings.discard_buffered(2, Some(6));
    assert_eq!(rings.front(&bus).unwrap().words[1], 2 << 11 | 4 << 8);
    assert!(rings.retry_expired());
    assert!(!rings.defer_filtered(&mut bus, 6, 1));
    assert!(rings.finish(&mut bus, false, 6));
    assert!(rings.front(&bus).is_none());
    for _ in 0..10 {
        rings.beacon_tick(2);
    }
    assert_eq!(rings.front(&bus).unwrap().words[1], 1 << 11 | 4 << 8);
    assert!(rings.retry_expired());
    assert!(rings.finish(&mut bus, false, 7));
    assert!(rings.front(&bus).is_none());
    assert_eq!(bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys()), 16);
    assert_eq!(
        bus.read32(tcl::TCL2FW.r2_tp_phys()),
        2 * TCL_EXIT_DWORDS as u32
    );
}

#[test]
fn filtered_fifo_preserves_order_and_more_data_across_wakeups() {
    let mut bus = Bus::default();
    let mut rings = ApTxRings::new();
    rings.init(&mut bus);
    queue_sleeping_frame(&mut bus, &mut rings, 0, 6, 1);
    queue_sleeping_frame(&mut bus, &mut rings, 1, 7, 2);
    rings.after_beacon(2);
    assert!(rings.front(&bus).is_some());
    assert!(!rings.more_data());
    assert!(rings.finish(&mut bus, true, 6));
    let oldest = rings.front(&bus).unwrap().words[1];
    assert!(rings.defer_filtered(&mut bus, 7, 2));
    queue_sleeping_frame(&mut bus, &mut rings, 2, 7, 2);
    queue_sleeping_frame(&mut bus, &mut rings, 3, 6, 1);
    rings.after_beacon(2);
    assert_eq!(rings.front(&bus).unwrap().words[1], oldest);
    assert!(rings.more_data());
    assert!(rings.defer_filtered(&mut bus, 7, 2));
    assert_eq!(rings.front(&bus).unwrap().words[1], 4 << 11 | 4 << 8);
    assert!(rings.finish(&mut bus, true, 6));
    assert!(rings.front(&bus).is_none());
    rings.after_beacon(2);
    assert_eq!(rings.front(&bus).unwrap().words[1], oldest);
    assert!(rings.more_data());
    assert!(rings.finish(&mut bus, true, 7));
    assert_eq!(rings.front(&bus).unwrap().words[1], 3 << 11 | 4 << 8);
    assert!(!rings.more_data());
    assert!(rings.finish(&mut bus, true, 7));
    assert!(!rings.has_buffered(2));
    assert!(rings.front(&bus).is_none());
    assert_eq!(bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys()), 32);
}

#[test]
fn invalid_dma_and_malformed_eapol_are_rejected() {
    let mut desc = exit(&[0; 88], 2);
    for addr in [0, 0x4b95_4000, 0x7fff_fffe, 0xffff_fff0] {
        desc.words[0] = addr;
        assert!(desc.host_buffer().is_none());
    }
    desc.words[0] = 0x6710_0000;
    desc.words[2] |= 1 << 16;
    assert!(desc.host_buffer().is_none());
    let truncated = ethernet(STA, 0x888e, &[2, 3, 0, 30, 1]);
    assert!(ApTxPacket::parse(BSS, &exit(&truncated, 2), &truncated).is_none());
    let group = ethernet([0xff; 6], 0x888e, &[2, 1, 0, 0]);
    assert!(ApTxPacket::parse(BSS, &exit(&group, 2), &group).is_none());
}

#[test]
fn ap_tx_build_with_rate_programs_2g_ofdm_and_rejects_cck_on_5g() {
    use ath11k_wcss_hw::umac_lmac_hw::{LegacyTxRate, TxRateAttempt};

    let mut frame = [0; FRAME_CAPACITY];
    let mut tlvs = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut peer = associated();
    assert!(peer.apply_linux_key(4, 0, true, &[0x5a; 16], [0; 8]));
    peer.set_authorized(true);

    let ip = ethernet(STA, 0x0800, &[0x33; 1200]);
    let data = ApTxPacket::parse(BSS, &exit(&ip, 2), &ip).unwrap();
    let (cmd, len) = data
        .build_with_rate(
            SCHEDULE,
            TxRateAttempt::new(LegacyTxRate::Ofdm54M, 3),
            Some(&mut peer),
            &mut frame,
            &mut tlvs,
        )
        .unwrap();
    assert_eq!(len, 26 + 8 + 8 + 1200 + 8);
    assert_eq!((cmd.flags0 >> 25) & 0xf, 3);
    assert_eq!(word(&tlvs, 0x0e4), 2); // pkt_type = 0 (OFDM), chain_mask = 1
    assert_eq!(word(&tlvs, 0x124), 1 << 4); // stock 0x4b4307c0[4]: 24M OFDM mandatory response for 54M OFDM
    assert_eq!(word(&tlvs, 0x260), 0x0004_0004);
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 2);

    // 5 GHz schedule rejects CCK without consuming PN.
    let sched_5g = ApTxSchedule {
        mac_id: 0,
        ..SCHEDULE
    };
    assert!(data
        .build_with_rate(
            sched_5g,
            TxRateAttempt::new(LegacyTxRate::Cck11M, 2),
            Some(&mut peer),
            &mut frame,
            &mut tlvs,
        )
        .is_err());
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 2);
}

#[test]
fn ap_tx_build_with_tx_rate_programs_2g_ht20_and_preserves_rf_safety_caps() {
    use ath11k_wcss_hw::umac_lmac_hw::{HtTxRate, TxRateSpec};

    let mut frame = [0; FRAME_CAPACITY];
    let mut tlvs = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut peer = associated();
    assert!(peer.apply_linux_key(4, 0, true, &[0x5a; 16], [0; 8]));
    peer.set_authorized(true);

    let ip = ethernet(STA, 0x0800, &[0x44; 1400]);
    let data = ApTxPacket::parse(BSS, &exit(&ip, 2), &ip).unwrap();
    let ht_mcs7 = HtTxRate::mcs7().with_short_gi(true).with_ldpc(true);
    let (cmd, len) = data
        .build_with_tx_rate(
            SCHEDULE,
            TxRateSpec::ht20(ht_mcs7, 4),
            Some(&mut peer),
            &mut frame,
            &mut tlvs,
        )
        .unwrap();
    assert_eq!(len, 26 + 8 + 8 + 1400 + 8);
    assert_eq!((cmd.flags0 >> 25) & 0xf, 4);
    assert_eq!(
        word(&tlvs, 0x0e4),
        (1 << 30) | (1 << 29) | (2 << 25) | (1 << 1)
    );
    assert_eq!(word(&tlvs, 0x0e8), 1 | (1 << 1) | (20 << 3) | (1 << 19));
    assert_eq!(word(&tlvs, 0x124), 1 << 4); // stock 0x4b430ab0[7]: 24M OFDM ACK (pkt_type=0)
    assert_eq!(word(&tlvs, 0x260), 0x0007_0007);
    assert_eq!(word(&tlvs, 0x264), (7 << 16) | (1 << 12));
    assert_eq!(word(&tlvs, 0x268), 1 << 2);
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 2);

    // RF safety invariants remain strictly enforced on HT20 TX: reject unsupported chain masks
    // (outside 0x01 / Wave 3B-1 0x03) or >10 dBm on 1-chain.
    let bad_chain = ApTxSchedule {
        chain_mask: 7,
        ..SCHEDULE
    };
    assert!(data
        .build_with_tx_rate(
            bad_chain,
            TxRateSpec::ht20(HtTxRate::mcs3(), 2),
            Some(&mut peer),
            &mut frame,
            &mut tlvs,
        )
        .is_err());
    let bad_power = ApTxSchedule {
        power_half_dbm: 22,
        ..SCHEDULE
    };
    assert!(data
        .build_with_tx_rate(
            bad_power,
            TxRateSpec::ht20(HtTxRate::mcs3(), 2),
            Some(&mut peer),
            &mut frame,
            &mut tlvs,
        )
        .is_err());
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 2);
}

#[test]
fn ap_tx_build_ampdu_batch_stages_6_ccmp_mpdus_and_enforces_invariants() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        HtTxRate, LegacyTxRate, TxRateSpec, HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS,
        PCU_RESPONSE_TYPE_BA_64BIT,
    };

    let mut stage = [0u8; 12 * 1024];
    let mut tlvs = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut peer = associated();
    assert!(peer.apply_linux_key(4, 0, true, &[0x5a; 16], [0; 8]));
    peer.set_authorized(true);

    let lengths = [100usize, 101, 102, 103, 500, 1400];
    let mut raw_bufs = [[0u8; 1500]; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
    let mut raw_lens = [0usize; HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
    let mut exits = [exit(&[0; 60], 2); HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
    for i in 0..HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS {
        let pkt = ethernet(STA, 0x0800, &vec![0x10 + i as u8; lengths[i]]);
        raw_lens[i] = pkt.len();
        raw_bufs[i][..pkt.len()].copy_from_slice(&pkt);
        exits[i] = exit(&pkt, 2);
    }
    let parsed: Vec<ApTxPacket<'_>> = (0..HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS)
        .map(|i| ApTxPacket::parse(BSS, &exits[i], &raw_bufs[i][..raw_lens[i]]).unwrap())
        .collect();

    let sched = ApTxSchedule {
        seq_num: 4094,
        ..SCHEDULE
    };
    let spec = TxRateSpec::ht20(HtTxRate::mcs6(), 4);
    let batch =
        ApTxPacket::build_ampdu_batch(&parsed, sched, spec, Some(&mut peer), &mut stage, &mut tlvs)
            .expect("6-MPDU CCMP A-MPDU batch");
    let (cmd, addrs, count) = (batch.command, batch.mpdu_addrs, batch.count);
    assert_eq!(count, 6);
    assert_eq!((cmd.flags0 >> 25) & 0xf, 4);
    assert_eq!(word(&tlvs, 0x17c), PCU_RESPONSE_TYPE_BA_64BIT << 3);
    assert_eq!(word(&tlvs, 0x25c), 0x0640_0006);
    assert_eq!(word(&tlvs, 0x454), 4094);
    assert_eq!(word(&tlvs, 0x458), 0x3f);
    assert_eq!(tlvs[0x27e], 4); // TID 4 from exit()
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 7);

    let mut prev_end = 0usize;
    for slot in 0..6 {
        let (paddr, len) = addrs[slot];
        let off = (paddr - sched.frame_paddr) as usize;
        assert_eq!(off % 4, 0);
        assert!(off >= prev_end);
        assert_eq!(usize::from(len), 26 + 8 + 8 + lengths[slot] + 8);
        let hdr = &stage[off..off + usize::from(len)];
        let seq = u16::from_le_bytes([hdr[22], hdr[23]]) >> 4;
        assert_eq!(seq, (4094 + slot as u16) & 0x0fff);
        // CCMP IV at [26..34]: pn0 = 1 + slot
        let expected_pn = (1 + slot) as u32;
        assert_eq!(u16::from_le_bytes([hdr[26], hdr[27]]), expected_pn as u16);
        assert_eq!(hdr[29], 0x20);
        // Hardware WIFIMPDU_INFO_E slot PN matches 802.11 CCMP IV!
        let slot_off = 0x3bc + slot * 24;
        assert_eq!(word(&tlvs, slot_off + 0x10), expected_pn);
        assert_eq!(word(&tlvs, slot_off + 0x14), 1 << 16);
        prev_end = off + usize::from(len);
    }

    // Mismatched receiver, non-HT rate, RF safety violations, or short stage buffer must fail
    // cleanly without mutating peer.tx_pn or panicking.
    let other_sta = ethernet([0x10, 0x11, 0x12, 0x13, 0x14, 0x99], 0x0800, &[0xaa; 64]);
    let other_exit = exit(&other_sta, 2);
    let other_pkt = ApTxPacket::parse(BSS, &other_exit, &other_sta).unwrap();
    let pkt0 = ApTxPacket::parse(BSS, &exits[0], &raw_bufs[0][..raw_lens[0]]).unwrap();
    let mixed = [pkt0, other_pkt];
    assert!(ApTxPacket::build_ampdu_batch(
        &mixed,
        sched,
        spec,
        Some(&mut peer),
        &mut stage,
        &mut tlvs,
    )
    .is_err());
    assert!(ApTxPacket::build_ampdu_batch(
        &parsed[..2],
        sched,
        TxRateSpec::legacy(LegacyTxRate::Ofdm54M, 3),
        Some(&mut peer),
        &mut stage,
        &mut tlvs,
    )
    .is_err());
    assert!(ApTxPacket::build_ampdu_batch(
        &parsed[..2],
        ApTxSchedule {
            chain_mask: 7,
            ..sched
        },
        spec,
        Some(&mut peer),
        &mut stage,
        &mut tlvs,
    )
    .is_err());
    let mut tiny_stage = [0u8; 151]; // fits slot 0 unaligned, aligned offset exceeds tiny_stage
    assert!(ApTxPacket::build_ampdu_batch(
        &parsed[..2],
        sched,
        spec,
        Some(&mut peer),
        &mut tiny_stage,
        &mut tlvs,
    )
    .is_err());
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 7);
}

#[test]
fn ap_tx_rings_peek_batch_and_finish_batch_wrap_selective_ack_and_backpressure() {
    use ath11k_wcss_hw::ap_tx::WBM_RELEASE_DWORDS;

    let mut bus = Bus::default();
    let mut rings = ApTxRings::new();
    rings.init(&mut bus);

    // Advance TCL2FW ring to 2 slots before wraparound (16-slot ring) so a 6-entry batch wraps.
    let mut tcl_hp = 0u32;
    let total_slots = 16u32;
    let ring_dwords = total_slots * TCL_EXIT_DWORDS as u32;
    let pre_advance = total_slots - 2;
    for i in 0..pre_advance {
        let mut desc = exit(&[0; 80], 2);
        desc.words[1] = (i + 1) << 11 | 4 << 8;
        for (w, val) in desc.words.iter().enumerate() {
            bus.write32(TCL_EXIT_BASE + 4 * (tcl_hp + w as u32), *val);
        }
        tcl_hp = (tcl_hp + TCL_EXIT_DWORDS as u32) % ring_dwords;
        bus.write32(tcl::TCL2FW.r2_hp_phys(), tcl_hp);
        assert!(rings.front(&bus).is_some());
        assert!(rings.finish(&mut bus, true, 7));
        // Drain WBM release ring as we go.
        let rel_hp = bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys());
        bus.write32(wbm::FW2WBM_RELEASE.r2_tp_phys(), rel_hp);
    }

    // Queue 6 consecutive exits across ring wrap.
    for i in 0..6u32 {
        let mut desc = exit(&[0; 100], 2);
        desc.words[1] = (100 + i) << 11 | 4 << 8;
        for (w, val) in desc.words.iter().enumerate() {
            bus.write32(TCL_EXIT_BASE + 4 * (tcl_hp + w as u32), *val);
        }
        tcl_hp = (tcl_hp + TCL_EXIT_DWORDS as u32) % ring_dwords;
    }
    bus.write32(tcl::TCL2FW.r2_hp_phys(), tcl_hp);

    let mut batch = [exit(&[0; 60], 2); 6];
    let n = rings.peek_batch(&bus, &mut batch);
    assert_eq!(n, 6);
    for (i, item) in batch.iter().enumerate() {
        assert_eq!(item.words[1], ((100 + i as u32) << 11) | (4 << 8));
    }

    // Backpressure: leave only 3 free slots in 32-slot FW2WBM_RELEASE -> finish_batch(6) must
    // return false without mutating TCL2FW TP or FW2WBM_RELEASE HP.
    let rel_ring_dwords = 32 * WBM_RELEASE_DWORDS as u32;
    let rel_hp_before = bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys());
    let tcl_tp_before = bus.read32(tcl::TCL2FW.r2_tp_phys());
    let tight_tp = (rel_hp_before + 4 * WBM_RELEASE_DWORDS as u32) % rel_ring_dwords;
    bus.write32(wbm::FW2WBM_RELEASE.r2_tp_phys(), tight_tp);
    assert!(!rings.finish_batch(&mut bus, 0b010101, 6, 7));
    assert_eq!(bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys()), rel_hp_before);
    assert_eq!(bus.read32(tcl::TCL2FW.r2_tp_phys()), tcl_tp_before);

    // Free WBM release ring -> finish_batch succeeds with selective per-MPDU delivered status!
    bus.write32(wbm::FW2WBM_RELEASE.r2_tp_phys(), rel_hp_before);
    assert!(rings.finish_batch(&mut bus, 0b010101, 6, 7));
    assert_eq!(bus.read32(tcl::TCL2FW.r2_tp_phys()), tcl_hp);
    assert_eq!(
        bus.read32(wbm::FW2WBM_RELEASE.r2_hp_phys()),
        (rel_hp_before + 6 * WBM_RELEASE_DWORDS as u32) % rel_ring_dwords
    );
    for i in 0..6u32 {
        let base = FW_RELEASE_BASE
            + 4 * ((rel_hp_before + i * WBM_RELEASE_DWORDS as u32) % rel_ring_dwords);
        let w1 = bus.read32(base + 4);
        let w2 = bus.read32(base + 8);
        let w4 = bus.read32(base + 16);
        let w7 = bus.read32(base + 28);
        assert_eq!(w1, ((100 + i) << 11) | (4 << 8));
        let delivered = (0b010101u8 & (1 << i)) != 0;
        assert_eq!(w2, if delivered { 0 } else { 2 << 13 });
        assert_eq!(w4, (1 << 9) | (1 << 10));
        assert_eq!(w7, 7 | (4 << 16));
    }

    // While a PS buffered retry is ready, peek_batch must yield 0 so retries stay ordered first.
    queue_sleeping_frame(&mut bus, &mut rings, 4, 7, 1);
    rings.after_beacon(2);
    assert_eq!(rings.peek_batch(&bus, &mut batch), 0);
}

#[test]
fn wave_3b1_2chain_14dbm_and_2ss_ampdu_enforcement() {
    use ath11k_wcss_hw::umac_lmac_hw::{HtTxRate, TxRateSpec};

    let bss = ApBss {
        vdev_id: 1,
        bssid: [0x60, 0x38, 0xe0, 0x11, 0x22, 0x33],
        privacy: false,
    };
    let sta = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01];
    let mut peer = HwPeerEntry::new_open(sta, 1, 7, 1, 0);
    peer.flags |= HwPeerEntry::FLAG_ASSOCIATED | HwPeerEntry::FLAG_AUTHORIZED;

    let mut msdu = vec![0u8; 64];
    msdu[..6].copy_from_slice(&sta);
    msdu[6..12].copy_from_slice(&bss.bssid);
    msdu[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    let mut exit = TclExit {
        words: [0; TCL_EXIT_DWORDS],
    };
    exit.words[0] = 0x4500_0000;
    exit.words[1] = (1 << 11) | (4 << 8);
    exit.words[2] = 1 | (1 << 2) | (2 << 17);
    exit.words[25] = ((msdu.len() as u32) << 9) | (1 << 30);

    let pkt = ApTxPacket::parse(bss, &exit, &msdu).expect("parse QoS Ethernet MSDU");
    let mut frame = [0u8; 256];
    let mut stage = [0u8; 1024];
    let mut tlvs = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let spec_2ss = TxRateSpec::ht20(HtTxRate::mcs15().with_short_gi(true), 2);
    let spec_1ss = TxRateSpec::ht20(HtTxRate::mcs7(), 2);

    let base_sched = ApTxSchedule {
        tlv_paddr: DATA_TLV_BASE,
        frame_paddr: DATA_FRAME_BASE,
        ppdu_id: 5,
        ring_idx: 0,
        mac_id: 1,
        seq_num: 10,
        chain_mask: 0x03,
        power_half_dbm: 28,
    };

    // Valid 2-chain (0x03) <= 14.0 dBm (28 half-dBm) with 2SS MCS 15 (single & A-MPDU).
    pkt.build_with_tx_rate(base_sched, spec_2ss, Some(&mut peer), &mut frame, &mut tlvs)
        .expect("2x2 14 dBm 2SS single TX");
    assert_eq!(
        u32::from_le_bytes(tlvs[0x248..0x24c].try_into().unwrap()),
        1 << 11
    );
    let pkt2 = ApTxPacket::parse(bss, &exit, &msdu).expect("second MSDU");
    ApTxPacket::build_ampdu_batch(
        &[pkt, pkt2],
        base_sched,
        spec_2ss,
        Some(&mut peer),
        &mut stage,
        &mut tlvs,
    )
    .expect("2x2 14 dBm 2SS A-MPDU batch");

    // Re-parse packet for negative RF-safety boundary checks.
    let pkt_check = ApTxPacket::parse(bss, &exit, &msdu).expect("check MSDU");
    // Reject > 14.0 dBm on 0x03 (29 half-dBm).
    let over_2chain = ApTxSchedule {
        power_half_dbm: 29,
        ..base_sched
    };
    assert!(pkt_check
        .build_with_tx_rate(
            over_2chain,
            spec_2ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_err());
    // Reject > 10.0 dBm on 0x01 (21 half-dBm).
    let over_1chain = ApTxSchedule {
        chain_mask: 0x01,
        power_half_dbm: 21,
        ..base_sched
    };
    assert!(pkt_check
        .build_with_tx_rate(
            over_1chain,
            spec_1ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_err());
    // Reject 2SS on 1-chain (0x01).
    let one_chain = ApTxSchedule {
        chain_mask: 0x01,
        power_half_dbm: 20,
        ..base_sched
    };
    assert!(pkt_check
        .build_with_tx_rate(one_chain, spec_2ss, Some(&mut peer), &mut frame, &mut tlvs)
        .is_err());
    // Accept HK09 coupled 5 GHz 1-chain mask (0x10) <= 10.0 dBm, 1SS; reject > 10.0 dBm or 2SS.
    let coupled_5g_ok = ApTxSchedule {
        mac_id: 0,
        chain_mask: 0x10,
        power_half_dbm: 20,
        ..base_sched
    };
    let spec_5g_1ss = TxRateSpec::legacy(ath11k_wcss_hw::umac_lmac_hw::LegacyTxRate::Ofdm6M, 1);
    assert!(pkt_check
        .build_with_tx_rate(
            coupled_5g_ok,
            spec_5g_1ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_ok());
    // Verify PDG_FES_SETUP (+0x0e4) encodes full 8-bit chain_mask (0x10 << 1 = 0x20).
    let w_e4 = u32::from_le_bytes(tlvs[0x0e4..0x0e8].try_into().unwrap());
    assert_eq!((w_e4 >> 1) & 0xff, 0x10);
    assert!(pkt_check
        .build_with_tx_rate(
            ApTxSchedule {
                power_half_dbm: 22,
                ..coupled_5g_ok
            },
            spec_5g_1ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_err());
    assert!(pkt_check
        .build_with_tx_rate(
            coupled_5g_ok,
            spec_2ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_err());
    // Accept HK09 coupled 5 GHz 2-chain mask (0x30) <= 14.0 dBm (28 half-dBm), 1SS & 2SS; reject 29.
    let coupled_5g_2x2 = ApTxSchedule {
        mac_id: 0,
        chain_mask: 0x30,
        power_half_dbm: 28,
        ..base_sched
    };
    assert!(pkt_check
        .build_with_tx_rate(
            coupled_5g_2x2,
            spec_2ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_ok());
    let w_e4_2x2 = u32::from_le_bytes(tlvs[0x0e4..0x0e8].try_into().unwrap());
    assert_eq!((w_e4_2x2 >> 1) & 0xff, 0x30);
    assert!(pkt_check
        .build_with_tx_rate(
            ApTxSchedule {
                power_half_dbm: 29,
                ..coupled_5g_2x2
            },
            spec_2ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_err());
    // Accept 4-chain masks (0x0f / 0xf0) <= 17.5 dBm (35 half-dBm); reject 36.
    let coupled_5g_4x4 = ApTxSchedule {
        mac_id: 0,
        chain_mask: 0xf0,
        power_half_dbm: 35,
        ..base_sched
    };
    assert!(pkt_check
        .build_with_tx_rate(
            coupled_5g_4x4,
            spec_2ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_ok());
    let w_e4_4x4 = u32::from_le_bytes(tlvs[0x0e4..0x0e8].try_into().unwrap());
    assert_eq!((w_e4_4x4 >> 1) & 0xff, 0xf0);
    assert!(pkt_check
        .build_with_tx_rate(
            ApTxSchedule {
                power_half_dbm: 36,
                ..coupled_5g_4x4
            },
            spec_2ss,
            Some(&mut peer),
            &mut frame,
            &mut tlvs
        )
        .is_err());
    // Reject unsupported or 5G-only chain masks on 2.4 GHz (mac_id=1): 0x00, 0x02, 0x07, 0x0f, 0x10, 0x30, 0xf0.
    for bad_mask in [0x00, 0x02, 0x07, 0x0f, 0x10, 0x30, 0xf0] {
        let bad_sched = ApTxSchedule {
            chain_mask: bad_mask,
            power_half_dbm: 20,
            ..base_sched
        };
        assert!(pkt_check
            .build_with_tx_rate(bad_sched, spec_1ss, Some(&mut peer), &mut frame, &mut tlvs)
            .is_err());
    }
}
