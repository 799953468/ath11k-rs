//! Unit tests for IPQ8074 UMAC data-path (`TQM`, `TCL`, `REO`, `WBM`, `UMCMN`, `RXDMA0/1`)
//! and LMAC hardware MAC (`HWSCH`, `PDG`, `RXPCU`, `TXPCU`, `CRYPTO`, `RXOLE`, `TXOLE`) drivers.

extern crate std;

use std::collections::BTreeMap;
use std::vec::Vec;

use ath11k_wcss_hw::lmac::WmacId;
use ath11k_wcss_hw::umac_lmac_hw::{
    build_hwsch_cmd_type2_tx, diagnose_rxdma_local_pkt_reject, drain_hwsch_aux_status_srng,
    drain_hwsch_status_ring, drain_hwsch_status_ring_events, hw_tlv_header, init_umac_datapath,
    pack_mac_addr_lo_hi, parse_rxdma_local_pkt_buffer, reo_reg, rx_local_pkt_off, tcl_reg, tqm_reg,
    unpack_mac_addr_lo_hi, wbm_umcmn_reg, CryptoController, FesResponseType, HwCipherType,
    HwPeerEntry, HwschAuxStatusEntry, HwschController, HwschSchedulerCmd, HwschTxFrameParams,
    OleTranslationMode, PdgFesBuilder, PdgFesSetupDesc, PpduBw, PpduPktType, RegIo, ReoController,
    RxFwDestDesc, RxLocalPktSrcDesc, RxOleController, RxPcuController, RxdmaController,
    RxdmaRingConfig, RxdmaRingKind, TclController, TqmController, TsfTimerId, TxOleController,
    TxPcuController, WbmController, HWSCH_CMD_TYPE2_MSDU_LINK_OFF, HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
};
use ath11k_wcss_hw::HwError;

/// Mock MMIO bus that records every write and supports programmed readback.
struct MockRegIo {
    regs: BTreeMap<u32, u32>,
    writes: Vec<(u32, u32)>,
}

impl MockRegIo {
    fn new() -> Self {
        Self {
            regs: BTreeMap::new(),
            writes: Vec::new(),
        }
    }

    fn preload(&mut self, addr: u32, val: u32) {
        self.regs.insert(addr, val);
    }

    fn was_written(&self, addr: u32) -> bool {
        let mut i = 0usize;
        while i < self.writes.len() {
            if self.writes[i].0 == addr {
                return true;
            }
            i += 1;
        }
        false
    }

    fn last_write(&self, addr: u32) -> Option<u32> {
        let mut found = None;
        let mut i = 0usize;
        while i < self.writes.len() {
            if self.writes[i].0 == addr {
                found = Some(self.writes[i].1);
            }
            i += 1;
        }
        found
    }
}

impl RegIo for MockRegIo {
    fn read32(&self, phys_addr: u32) -> u32 {
        *self.regs.get(&phys_addr).unwrap_or(&0)
    }

    fn write32(&mut self, phys_addr: u32, value: u32) {
        self.regs.insert(phys_addr, value);
        self.writes.push((phys_addr, value));
    }

    fn barrier(&self) {}
}

/// Stateful mock for testing bounded polling registers that set bit 0 after `set_on_read_count` reads.
struct SetBitPollingMockIo {
    regs: BTreeMap<u32, u32>,
    poll_reads: core::cell::Cell<u32>,
    set_on_read_count: u32,
    poll_addr: u32,
}

impl SetBitPollingMockIo {
    fn new(poll_addr: u32, set_on_read_count: u32) -> Self {
        Self {
            regs: BTreeMap::new(),
            poll_reads: core::cell::Cell::new(0),
            set_on_read_count,
            poll_addr,
        }
    }
}

impl RegIo for SetBitPollingMockIo {
    fn read32(&self, phys_addr: u32) -> u32 {
        let val = *self.regs.get(&phys_addr).unwrap_or(&0);
        if phys_addr == self.poll_addr {
            let count = self.poll_reads.get().saturating_add(1);
            self.poll_reads.set(count);
            if count >= self.set_on_read_count {
                return val | 1u32;
            }
        }
        val
    }

    fn write32(&mut self, phys_addr: u32, value: u32) {
        self.regs.insert(phys_addr, value);
    }

    fn barrier(&self) {}
}

#[test]
fn ipq8074_2g_local_frames_and_single_chain_responses() {
    let mac = WmacId::Wmac2;
    let mut io = MockRegIo::new();
    let txpcu = TxPcuController::new(mac);
    txpcu.configure_ota_tx_single_chain(&mut io, false);
    txpcu.configure_2g_responses(&mut io, 18);
    assert_eq!(io.last_write(mac.phys_base() + 0x3088), Some(0x0010_7f10));
    let entry = txpcu.reg(0x2b0 + 2 * 20);
    assert_eq!(io.last_write(entry), Some(0x1200_0800));
    assert_eq!(io.last_write(entry + 4), Some(0x0201_0240));
    assert_eq!(io.last_write(entry + 12), Some(1 << 27));
    assert_eq!(io.last_write(entry + 16), Some((320 << 16) | 248));
    assert_eq!(io.last_write(txpcu.reg(0x010c)), Some(0x0040_8102));
    assert_eq!(io.last_write(txpcu.reg(0x012c)), Some(7 * 0x0020_4081));
    assert_eq!(io.last_write(txpcu.reg(0x0144)), Some(8 * 0x0020_4081));
    assert_eq!(io.last_write(txpcu.reg(0x0e50)), Some(9 * 0x0020_4081));

    txpcu.configure_2g_responses(&mut io, 40);
    assert_eq!(io.last_write(entry), Some(0x1400_0800));
    assert_eq!(io.last_write(entry + 4), Some(0x0201_0280));
}

#[test]
fn ipq8074_2g_tx_restart_preserves_installed_key_cache() {
    let mac = WmacId::Wmac2;
    let mut io = MockRegIo::new();
    let crypto = CryptoController::new(mac);
    let ctrl = crypto.reg(CryptoController::GLOBAL_CTRL);
    io.preload(ctrl, 0x030f_0055);
    crypto.enable_key_cache(&mut io);
    assert_eq!(io.last_write(ctrl), Some(0x0310_0055));
    TxPcuController::new(mac).configure_ota_tx_single_chain(&mut io, false);
    assert_eq!(io.last_write(ctrl), Some(0x0310_0055));
    crypto.configure_global(&mut io, true, 0);
    assert_eq!(io.last_write(ctrl), Some(0x030f_0055));
}

#[test]
fn ipq8074_2g_key_and_queue_wire_layout() {
    use ath11k_wcss_hw::peer::{AddressSearchEntry, RxPeerEntry};

    let mut peer = HwPeerEntry::new_open([2, 1, 2, 3, 4, 5], 1, 17, 16, 0);
    let mut rx = RxPeerEntry::new(peer.sw_peer_id, peer.vdev_id);
    assert_eq!(rx.control & 0xf, 7);
    assert_eq!(rx.metadata & 0xffff, 17);
    assert!(rx.set_queue(0, 0x10_abcd_1200, 91));
    assert!(rx.set_queue(16, 0x11_abcd_1400, 16));
    assert!(!rx.set_queue(17, 0x1240, 0));
    assert!(!rx.set_queue(0, 1 << 40, 1));
    assert_eq!(rx.queues[0], [0xabcd_1200, 0x005b_0010]);
    assert_eq!(rx.queues[16], [0xabcd_1400, 0x0010_0011]);
    let key = [0x67; 16];
    assert!(peer.apply_linux_key(4, 0, true, &key, [0; 8]));
    peer.set_authorized(true);
    assert!(rx.update_key(&peer, 0, true));
    assert_eq!(rx.control, 0x0002_2206);
    assert_eq!(&rx.keys[0][..16], &key);
    assert_eq!(rx.keys[0][16..], [0; 16]);
    let ast = AddressSearchEntry::new(WmacId::Wmac2, &peer, 0x4b94_7c00, 25, false);
    assert_eq!(ast.words[0], 0x0302_0102);
    assert_eq!(ast.words[1], 0x0c30_0504);
    assert_eq!(ast.words[5], 0x4b94_7c00);
    assert_eq!(ast.words[9], 17);
    assert_eq!(ast.words[10], 25);
    rx.remove_queues(1 << 16);
    assert_eq!(rx.queues[16], [0; 2]);
    assert_eq!(rx.queues[0], [0xabcd_1200, 0x005b_0010]);
    assert!(peer.apply_linux_key(0, 0, true, &[], [0; 8]));
    assert!(rx.update_key(&peer, 0, true));
    assert_eq!(rx.keys, [[0; 32]; 4]);
    assert_eq!(rx.control, 0x0002_0007);
    assert_eq!(rx.queues[0], [0xabcd_1200, 0x005b_0010]);
}

#[test]
fn reassociation_retires_ptk_and_accepts_only_fresh_material() {
    use ath11k_wcss_hw::peer::RxPeerEntry;

    let mut peer = HwPeerEntry::new_open([2; 6], 1, 1, 0, 0);
    let mut rx = RxPeerEntry::new(1, 1);
    assert!(peer.apply_linux_key(4, 0, true, &[1; 16], [0; 8]));
    peer.set_authorized(true);
    assert!(rx.update_key(&peer, 0, true));
    peer.retire_pairwise_key();
    assert!(rx.update_key(&peer, 0, true));
    assert_eq!(rx.control, 0x0002_0007);
    assert_eq!(rx.keys, [[0; 32]; 4]);
    assert!(!peer.apply_linux_key(4, 1, true, &[1; 16], [0; 8]));
    assert!(peer.apply_linux_key(4, 1, true, &[2; 16], [0; 8]));
    peer.set_authorized(true);
    assert!(rx.update_key(&peer, 1, true));
    assert_eq!(&rx.keys[1][..16], &[2; 16]);
    assert_eq!(rx.control, 0x0002_2416);
}

#[test]
fn ipq8074_group_slots_rotate_without_losing_the_other_key() {
    use ath11k_wcss_hw::peer::RxPeerEntry;

    let mut rx = RxPeerEntry::new(1, 1);
    let mut peer = HwPeerEntry::new_open([2; 6], 1, 1, 0, 0);
    for id in [1, 2] {
        assert!(peer.apply_linux_key(9, id, false, &[id; 32], [0; 8]));
        assert!(rx.update_key(&peer, id, false));
    }
    assert_eq!(rx.control, 0x0002_0c2a);
    assert_eq!(rx.keys[1], [1; 32]);
    assert_eq!(rx.keys[2], [2; 32]);
    assert!(rx.update_key(&HwPeerEntry::zeroed(), 1, false));
    assert_eq!(rx.keys[1], [0; 32]);
    assert_eq!(rx.keys[2], [2; 32]);
    assert_eq!(rx.control, 0x0002_082a);
    assert!(rx.update_key(&HwPeerEntry::zeroed(), 2, false));
    assert_eq!(rx.control, 0x0002_0007);
    assert_eq!(rx.keys, [[0; 32]; 4]);
}

#[test]
fn ipq8074_uses_address_search_for_keys_and_avoids_the_crypto_test_engine() {
    use ath11k_wcss_hw::peer::configure_address_search;

    let mut io = MockRegIo::new();
    for mac in [WmacId::Wmac0, WmacId::Wmac2] {
        configure_address_search(&mut io, mac, 0x4b94_2000);
        let crypto = CryptoController::new(mac);
        crypto.enable_key_cache(&mut io);
        assert_eq!(io.last_write(mac.phys_base() + 0xc1a0), Some(0x4b94_2000));
        assert_eq!(io.last_write(mac.phys_base() + 0x151ac), Some(0x4b94_2000));
        assert_eq!(io.last_write(mac.phys_base() + 0xc1bc), Some(mac as u32));
        assert_eq!(io.last_write(0x0ca4_4864), Some(0x4b94_2000));
        assert_eq!(io.last_write(0x0ca4_486c), Some(256));
        for ctrl in [
            mac.phys_base() + 0xc1ac,
            mac.phys_base() + 0x151b8,
            0x0ca4_4870,
        ] {
            assert_eq!(io.last_write(ctrl), Some(0x3000_0280));
        }
        for offset in [0x20, 0x44, 0x48] {
            assert_eq!(io.last_write(crypto.reg(offset)), None);
        }
    }
}

#[test]
fn linux_keys_keep_peer_state_and_packet_numbers_across_retries() {
    for (cipher, len, mode) in [
        (1, 5, HwCipherType::Wep40),
        (1, 13, HwCipherType::Wep104),
        (2, 32, HwCipherType::TkipWithMic),
        (4, 16, HwCipherType::Ccmp128),
        (4, 32, HwCipherType::Ccmp256),
        (9, 16, HwCipherType::Gcmp128),
        (9, 32, HwCipherType::Gcmp256),
    ] {
        let mut entry = HwPeerEntry::new_open([2; 6], 1, 7, 7, 7);
        entry.metadata[0] = 123;
        assert!(entry.matches_peer(1, 7, [2; 6]));
        assert!(!entry.matches_peer(0, 7, [2; 6]));
        assert!(!entry.matches_peer(1, 8, [2; 6]));
        assert!(!entry.matches_peer(1, 7, [4; 6]));
        let key = [0x55; 32];
        assert!(entry.apply_linux_key(cipher, 0, true, &key[..len], 5u64.to_le_bytes()));
        assert_eq!(entry.key_type, mode as u8);
        assert_eq!(entry.rx_pn, 5u64.to_le_bytes());
        entry.tx_pn = 18u64.to_le_bytes();
        entry.rx_replay_bitmap = 3;
        let installed = entry;
        assert!(entry.apply_linux_key(cipher, 0, true, &key[..len], [0; 8]));
        assert_eq!(entry, installed);
        assert!(!entry.apply_linux_key(cipher, 0, true, &key[..15], [0; 8]));
        assert!(!entry.apply_linux_key(cipher, 4, true, &key[..len], [0; 8]));
        assert_eq!(entry, installed);
        entry.set_authorized(true);
        assert!(entry.apply_linux_key(0, 1, true, &[], [0; 8]));
        assert_ne!(entry.flags & HwPeerEntry::FLAG_AUTHORIZED, 0);
        assert!(entry.apply_linux_key(0, 0, true, &[], [0; 8]));
        assert_eq!(entry.flags & HwPeerEntry::FLAG_AUTHORIZED, 0);
        assert_eq!(entry.key, [0; 32]);
        assert_eq!(entry.metadata[0], 123);
        assert_eq!(entry.key_type, HwCipherType::Open as u8);
    }
}

#[test]
fn linux_group_rekey_ignores_late_removal_of_the_previous_key() {
    let mut entry = HwPeerEntry::new_open([2; 6], 1, 7, 7, 7);
    assert!(entry.apply_linux_key(4, 1, false, &[1; 16], [0; 8]));
    assert!(entry.apply_linux_key(4, 2, false, &[2; 16], [0; 8]));
    let replaced = entry;
    assert!(entry.apply_linux_key(0, 1, false, &[], [0; 8]));
    assert_eq!(entry, replaced);
    assert!(entry.apply_linux_key(0, 2, false, &[], [0; 8]));
    assert_eq!(entry, HwPeerEntry::zeroed());
}

#[test]
fn hw_peer_entry_layout_and_ciphers_match_ipq8074() {
    assert_eq!(core::mem::size_of::<HwPeerEntry>(), 128);
    assert_eq!(core::mem::align_of::<HwPeerEntry>(), 8);
    assert_eq!(HwCipherType::Open as u8, 7);
    assert_eq!(HwCipherType::TkipWithMic as u8, 4);
    assert_eq!(HwCipherType::Ccmp128 as u8, 6);
    assert_eq!(HwCipherType::Ccmp256 as u8, 8);
    assert_eq!(HwCipherType::Gcmp128 as u8, 9);
    assert_eq!(HwCipherType::Gcmp256 as u8, 10);

    assert_eq!(HwCipherType::from_wmi_cipher(0), Some(HwCipherType::Open));
    assert_eq!(
        HwCipherType::from_wmi_cipher(4),
        Some(HwCipherType::Ccmp128)
    );
    assert_eq!(
        HwCipherType::from_wmi_cipher(8),
        Some(HwCipherType::Gcmp128)
    );
    assert_eq!(
        HwCipherType::from_wmi_cipher(9),
        Some(HwCipherType::Gcmp256)
    );

    let mac = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let mut entry = HwPeerEntry::new_open(mac, 1, 7, 0x0123, 0x0456);
    assert_eq!(entry.peer_mac, mac);
    assert_eq!(entry.vdev_id, 1);
    assert_eq!(entry.sw_peer_id, 7);
    assert_eq!(entry.ast_idx, 0x0123);
    assert_eq!(entry.ast_hash, 0x0456);
    assert_eq!(entry.key_type, HwCipherType::Open as u8);

    // Install WPA2 AES-CCMP-128 key (16 bytes).
    let ccmp_key = [0xabu8; 16];
    let res = entry.install_key(HwCipherType::Ccmp128, 0, true, &ccmp_key);
    assert!(res.is_ok());
    assert_eq!(entry.key_type, 6);
    assert_eq!(&entry.key[..16], &ccmp_key);
    assert_eq!(&entry.key[16..], &[0u8; 16]);
    assert_eq!(entry.tx_pn[0], 1);
    assert_ne!(entry.flags & HwPeerEntry::FLAG_PAIRWISE, 0);

    // Install WPA3 AES-GCMP-256 key (32 bytes).
    let gcmp_key = [0x5cu8; 32];
    let res2 = entry.install_key(HwCipherType::Gcmp256, 2, false, &gcmp_key);
    assert!(res2.is_ok());
    assert_eq!(entry.key_type, 10);
    assert_eq!(entry.key_id, 2);
    assert_eq!(entry.key, gcmp_key);
    assert_eq!(entry.flags & HwPeerEntry::FLAG_PAIRWISE, 0);

    // Wrong key length must fail cleanly without panicking.
    let bad = entry.install_key(HwCipherType::Ccmp128, 0, true, &[0u8; 8]);
    assert_eq!(
        bad,
        Err(HwError::InvalidLength {
            expected: 16,
            actual: 8,
        })
    );
}

#[test]
fn umac_and_wmac_physical_addresses_match_re_map() {
    assert_eq!(TqmController::phys_base(), 0x0ca3_c000);
    assert_eq!(TqmController::reg(tqm_reg::TX_COMP_ROUTING), 0x0ca3_c4e0);
    assert_eq!(TqmController::reg(tqm_reg::AGING_TIMER_CTRL), 0x0ca3_c530);

    assert_eq!(TclController::phys_base(), 0x0ca4_4000);
    assert_eq!(TclController::reg(tcl_reg::AST_BASE_ADDR_LSB), 0x0ca4_4864);
    assert_eq!(TclController::reg(tcl_reg::AST_BASE_ADDR_MSB), 0x0ca4_4868);
    assert_eq!(
        TclController::reg(tcl_reg::AST_HASH_ENTRY_COUNT),
        0x0ca4_486c
    );
    assert_eq!(TclController::reg(tcl_reg::ASE_SEARCH_CTRL), 0x0ca4_4870);

    assert_eq!(ReoController::phys_base(), 0x0ca3_8000);
    assert_eq!(WbmController::phys_base(), 0x0ca3_4000);
    assert_eq!(WbmController::umcmn_reg(0x0080), 0x0ca4_0080);

    // Verify all 3 WMAC instances (`0x0ca8_0000`, `0x0cac_0000`, `0x0cb0_0000`).
    let macs = [
        (WmacId::Wmac0, 0x0ca8_0000u32),
        (WmacId::Wmac1, 0x0cac_0000u32),
        (WmacId::Wmac2, 0x0cb0_0000u32),
    ];
    let mut i = 0usize;
    while i < macs.len() {
        let (mac, base) = macs[i];
        let rxdma = RxdmaController::new(mac);
        assert_eq!(rxdma.rxdma0_base(), base + 0x0000_6000);
        assert_eq!(rxdma.rxdma1_base(), base + 0x0003_6000);
        assert_eq!(
            rxdma.ring_r0_base_lsb(RxdmaRingKind::RemotePktBuf),
            base + 0x0000_60e0
        );
        assert_eq!(
            rxdma.ring_r2_hp_tp(RxdmaRingKind::RemotePktBuf),
            (base + 0x0000_8010, base + 0x0000_8014)
        );
        assert_eq!(
            rxdma.ring_r0_base_lsb(RxdmaRingKind::MonitorDest),
            base + 0x0003_62bc
        );
        assert_eq!(
            rxdma.ring_r2_hp_tp(RxdmaRingKind::MonitorDest),
            (base + 0x0003_8038, base + 0x0003_803c)
        );
        assert_eq!(
            rxdma.ring_r0_base_lsb(RxdmaRingKind::FwDest),
            base + 0x0000_6314
        );
        assert_eq!(
            rxdma.ring_r2_hp_tp(RxdmaRingKind::FwDest),
            (base + 0x0000_8040, base + 0x0000_8044)
        );

        let hwsch = HwschController::new(mac);
        assert_eq!(hwsch.phys_base(), base + 0x0002_a000);
        assert_eq!(
            hwsch.fes_ring_addrs(0),
            Ok((base + 0x0002_c468, base + 0x0002_c46c))
        );
        assert_eq!(
            hwsch.fes_ring_addrs(15),
            Ok((base + 0x0002_c4e0, base + 0x0002_c4e4))
        );
        assert_eq!(hwsch.fes_ring_addrs(16), Err(HwError::InvalidRingIndex(16)));

        let rxpcu = RxPcuController::new(mac);
        assert_eq!(rxpcu.phys_base(), base + 0x0000_c000);
        assert_eq!(rxpcu.mcmn_active_reg(), base + 0x0000_a054);

        let txpcu = TxPcuController::new(mac);
        assert_eq!(txpcu.phys_base(), base + 0x0000_f000);
        assert_eq!(txpcu.ampi_enable_reg(), base + 0x0001_2000);

        let crypto = CryptoController::new(mac);
        assert_eq!(crypto.phys_base(), base + 0x0002_7000);

        let rxole = RxOleController::new(mac);
        assert_eq!(rxole.phys_base(), base + 0x0001_5000);

        let txole = TxOleController::new(mac);
        assert_eq!(txole.phys_base(), base + 0x0001_e000);
        i += 1;
    }
}

#[test]
fn init_umac_datapath_runs_exact_sequence_and_preserves_host_reo_regs() {
    let mut io = MockRegIo::new();

    // Simulate host-configured REO aging bits in REO+0x0000 and active REO2SW1 / WBM2SW0 rings.
    io.preload(ReoController::reg(reo_reg::GEN_ENABLE), 0x0000_000c);
    io.preload(ReoController::reg(0x02a0), 0x0001_0000); // REO2SW1 non-zero size
    io.preload(ReoController::reg(0x0198), 0x0000_8000); // REO_CMD non-zero size
    io.preload(ReoController::reg(0x0400), 0x0100_0000); // exception
    io.preload(ReoController::reg(0x01f0), 0x0000_8000); // reinject
    io.preload(WbmController::reg(0x012c), 0x0001_0000); // TQM_RELEASE
    io.preload(WbmController::reg(0x05a4), 0x0001_0000); // WBM2TQM
    for offset in [0x0914, 0x096c, 0x09c4] {
        io.preload(WbmController::reg(offset), (32768 * 8) << 8);
    }
    io.preload(WbmController::reg(0x0a1c), 0x0010_0000); // WBM2SW3
    io.preload(TclController::reg(tcl_reg::CONS_RING_CMN_CTRL), 0x0002_00b8);
    io.preload(TqmController::reg(tqm_reg::FLOW_QUEUE_CTRL), 1 << 17);

    let status_res = init_umac_datapath(&mut io, 0x0000_0000_4b94_0000, 4096);
    assert!(status_res.is_ok());
    let status = match status_res {
        Ok(s) => s,
        Err(_) => return,
    };

    // Verify AST registers.
    assert_eq!(
        io.last_write(TclController::reg(tcl_reg::AST_BASE_ADDR_LSB)),
        Some(0x4b94_0000)
    );
    assert_eq!(
        io.last_write(TclController::reg(tcl_reg::AST_BASE_ADDR_MSB)),
        Some(0)
    );
    assert_eq!(
        io.last_write(TclController::reg(tcl_reg::AST_HASH_ENTRY_COUNT)),
        Some(4096)
    );
    // Verify TCL -> TQM routing (`TCL+0x0028`).
    assert_eq!(
        io.last_write(TclController::reg(tcl_reg::MISC_CTRL)),
        Some(tcl_reg::MISC_CTRL_TQM_ROUTE_VAL)
    );
    assert_eq!(
        io.last_write(TclController::reg(tcl_reg::CONS_RING_CMN_CTRL)),
        Some(0x0002_0006)
    );
    // Verify TQM enable & aging watchdog (`0x8000_6400`).
    assert_eq!(
        io.last_write(TqmController::reg(tqm_reg::GEN_CONTROL)),
        Some(1)
    );
    assert_eq!(
        io.last_write(TqmController::reg(tqm_reg::FLOW_QUEUE_CTRL)),
        Some(0)
    );
    assert_eq!(
        io.last_write(TqmController::reg(tqm_reg::AGING_TIMER_CTRL)),
        Some(0x8000_6400)
    );

    assert_eq!(
        status.reo_gen_enable,
        0x0000_000c | (1 << 0) | (1 << 12) | (1 << 17) | (1 << 20) | (1 << 21)
    );
    // Verify WBM masks.
    assert_eq!(status.wbm_link_mask, 1 << 0);
    assert_eq!(status.wbm_release_mask, 1 << 1);
    assert_eq!(status.wbm_sw_release_mask, 0x1e);
    assert_eq!(
        io.last_write(WbmController::reg(wbm_umcmn_reg::WBM_IDLE_LIST_CONTROL)),
        Some(0x0000_007d)
    );
    // Verify UMCMN IRQ mux programmed.
    assert_eq!(
        io.last_write(WbmController::umcmn_reg(0x0080)),
        Some(0x0001_ffff)
    );
    assert_eq!(
        io.last_write(WbmController::umcmn_reg(0x00b0)),
        Some(0x0003_ffff)
    );

    // CRITICAL: Verify host-owned REO registers were NEVER overwritten!
    let forbidden_host_reo = [
        reo_reg::HOST_DEST_RING_CTRL_IX_0,
        reo_reg::HOST_DEST_RING_CTRL_IX_1,
        reo_reg::HOST_DEST_RING_CTRL_IX_2,
        reo_reg::HOST_DEST_RING_CTRL_IX_3,
        reo_reg::HOST_AGING_THRESHOLD_IX_0,
        reo_reg::HOST_AGING_THRESHOLD_IX_1,
        reo_reg::HOST_AGING_THRESHOLD_IX_2,
        reo_reg::HOST_AGING_THRESHOLD_IX_3,
    ];
    let mut i = 0usize;
    while i < forbidden_host_reo.len() {
        assert!(!io.was_written(ReoController::reg(forbidden_host_reo[i])));
        i += 1;
    }
}

#[test]
fn mac_bssid_packing_and_rxpcu_txpcu_ole_config() {
    let mac = [0x02, 0x80, 0x74, 0x52, 0x55, 0x54];
    let bssid = [0x02, 0x80, 0x74, 0x52, 0x55, 0x55];
    let (lo, hi) = pack_mac_addr_lo_hi(mac);
    assert_eq!(lo, 0x5274_8002);
    assert_eq!(hi, 0x0000_5455);
    assert_eq!(unpack_mac_addr_lo_hi(lo, hi), mac);

    let mut io = MockRegIo::new();
    let rxpcu = RxPcuController::new(WmacId::Wmac1);
    rxpcu.set_mac_and_bssid(&mut io, mac, bssid);
    rxpcu.enable_rx(&mut io, true, 0x0f);
    assert_eq!(io.last_write(0x0cac_920c), Some(0x5274_8002));
    assert_eq!(io.last_write(0x0cac_9210), Some(0x0000_5455));
    assert_eq!(io.last_write(0x0cac_9218), Some(0x5274_8002));
    assert_eq!(io.last_write(0x0cac_921c), Some(0x0000_5555));
    assert_eq!(io.last_write(0x0cac_c050), Some(u32::MAX));
    assert_eq!(io.last_write(0x0cac_c054), Some(0xffff));
    assert_eq!(io.last_write(0x0cac_c060), Some(1));
    assert_eq!(io.last_write(0x0cac_a054), Some(1));

    // Verify `enable_nss_safe_fw_mgmt_rx` (`0.4rx10g`) matches stock `whal_reset` (`0x4b1c09a8..bc`)
    // by filling ALL 20 `RXOLE` ring-select dwords (`+0x1500c..+0x15058`) with `0xffff_ffff` (`0b11` = DROP)
    // and clearing all 20 paired buffer-select dwords (`+0x150b4..+0x15100`) to `0`, then routes ONLY
    // FW MGMT (`ring_id == 1`, `FP | MD | MO`) via `0x1555_5555`/`0x15`, programs `RXPCU` core enable
    // (`+0x0c518`), `RFF_RX_FILTER` (`+0x0c068 = 0x6012_e2b7`), `MD`/`MO` drop masks (`+0x0c524/+0x0c52c =
    // 0xffff_0000`, `+0x0c528/+0x0c530/+0x0c534 = 0xffff_ffff`), WDOG limits (`+0x0c26c`/`+0x15118`/
    // `+0x0647c`), and NEVER touches host/NSS-owned `+0x15060` or `+0x15074..+0x15090`!
    let mut rx_io = MockRegIo::new();
    let rxpcu2 = RxPcuController::new(WmacId::Wmac2);
    rxpcu2.set_mac_and_bssid(&mut rx_io, mac, bssid);
    rxpcu2.set_ap_mode(&mut rx_io, true);
    rxpcu2.enable_nss_safe_fw_mgmt_rx(&mut rx_io, 0x0f);
    assert_eq!(rx_io.last_write(0x0cb0_920c), Some(0x5274_8002));
    assert_eq!(rx_io.last_write(0x0cb0_9210), Some(0x0001_5455));
    assert_eq!(rx_io.last_write(0x0cb0_921c), Some(0x0000_5555));
    assert_ne!(rx_io.last_write(0x0cb0_c068).unwrap() & (1 << 7), 0);
    rxpcu2.set_ap_mode(&mut rx_io, false);
    assert_eq!(rx_io.last_write(0x0cb0_9210), Some(0x5455));
    assert_eq!(rx_io.last_write(0x0cb1_500c), Some(0xffff_ffff));
    assert_eq!(rx_io.last_write(0x0cb1_50b4), Some(0x0000_0000));
    assert_eq!(rx_io.last_write(0x0cb1_5010), Some(0x1555_5555));
    assert_eq!(rx_io.last_write(0x0cb1_5014), Some(0x1555_5555));
    assert_eq!(rx_io.last_write(0x0cb1_5018), Some(0x1555_5555));
    assert_eq!(rx_io.last_write(0x0cb1_501c), Some(0x0000_0015));
    assert_eq!(rx_io.last_write(0x0cb1_50b8), Some(0x1555_5555));
    assert_eq!(rx_io.last_write(0x0cb1_50bc), Some(0x1555_5555));
    assert_eq!(rx_io.last_write(0x0cb1_50c0), Some(0x1555_5555));
    assert_eq!(rx_io.last_write(0x0cb1_50c4), Some(0x0000_0015));
    for idx in 5u32..20u32 {
        assert_eq!(
            rx_io.last_write(0x0cb1_500c + idx * 4),
            Some(0xffff_ffff),
            "RXOLE ring-sel +0x{:05x} must be DROP (0xffff_ffff)",
            0x1500c + idx * 4
        );
        assert_eq!(
            rx_io.last_write(0x0cb1_50b4 + idx * 4),
            Some(0x0000_0000),
            "RXOLE buf-sel +0x{:05x} must be 0",
            0x150b4 + idx * 4
        );
    }
    assert_eq!(rx_io.last_write(0x0cb1_5104), None);
    assert_eq!(rx_io.last_write(0x0cb1_5098), Some(0x3fff_ffff));
    assert_eq!(rx_io.last_write(0x0cb1_509c), Some(0x0103_ffff));
    assert_eq!(rx_io.last_write(0x0cb1_50ac), Some(0x2fc5_f8bf));
    assert_eq!(rx_io.last_write(0x0cb1_5060), None);
    assert_eq!(rx_io.last_write(0x0cb1_5078), None);
    assert_eq!(
        rx_io.last_write(0x0cb0_c068),
        Some(RxPcuController::RXPCU_RFF_RX_FILTER_MGMT_SAFE)
    );
    assert_eq!(rx_io.last_write(0x0cb0_c524), Some(0xffff_0000));
    assert_eq!(rx_io.last_write(0x0cb0_c528), Some(0xffff_ffff));
    assert_eq!(rx_io.last_write(0x0cb0_c52c), Some(0xffff_0000));
    assert_eq!(rx_io.last_write(0x0cb0_c530), Some(0xffff_ffff));
    assert_eq!(rx_io.last_write(0x0cb0_c534), Some(0xffff_ffff));
    assert_eq!(rx_io.last_write(0x0cb0_c518), Some(0x0000_0009));
    assert_eq!(rx_io.last_write(0x0cb0_c26c), Some(0x0000_7530));
    assert_eq!(rx_io.last_write(0x0cb0_c0c4), Some(0x0003_2010));
    assert_eq!(rx_io.last_write(0x0cb0_c46c), Some(0x0000_0000));
    assert_eq!(rx_io.last_write(0x0cb0_6190), Some(0x0000_4e20));
    assert_eq!(rx_io.last_write(0x0cb0_647c), Some(0x0000_5dc0));
    assert_eq!(rx_io.last_write(0x0cb1_5118), Some(0x0000_6590));
    assert_eq!(rx_io.last_write(0x0cb0_a054), None);

    let rxole = RxOleController::new(WmacId::Wmac0);
    rxole.configure_decap(&mut io, OleTranslationMode::Ethernet, true, true);
    let seed = [0x1122_3344, 0x5566_7788, 0x99aa_bbcc, 0xddee_ff00];
    rxole.configure_toeplitz_rss(&mut io, &seed, 0x0000_000f);
    assert_eq!(io.last_write(0x0ca9_500c), Some(2));
    assert_eq!(io.last_write(0x0ca9_5078), Some(0x1122_3344));
    assert_eq!(io.last_write(0x0ca9_50a8), Some(0x0000_000f));

    let txole = TxOleController::new(WmacId::Wmac0);
    txole.configure_encap(&mut io, OleTranslationMode::Ethernet, true, true);
    assert_eq!(io.last_write(0x0ca9_e010), Some(2));
    assert_eq!(io.last_write(0x0ca9_e014), Some(3));
}

#[test]
fn hwsch_fes_tsf_tbtt_edca_and_crypto_flush() {
    let mut io = MockRegIo::new();
    let hwsch = HwschController::new(WmacId::Wmac0);
    // Simulate stale boot pause bits (`+0x0264 bit[13]`, `+0x0234 = 0xffff`) + pause-done ack.
    io.preload(0x0caa_a264, 0xffff_2000);
    io.preload(0x0caa_a234, 0x0000_ffff);
    io.preload(0x0caa_a240, 0x0000_0001);
    hwsch.init_fes_scheduler(&mut io, 0x000f);
    // Normal non-OBSS-PD `whal_hwsch_init` (`0x4b1b3184..c8`) & OBSS-PD-off (`0x4b199c90..f0`) regs:
    assert_eq!(io.last_write(0x0caa_c5e4), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_c5e8), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_c510), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_c514), Some(0x4444_4444));
    assert_eq!(io.last_write(0x0caa_c5ec), Some(0xf000_8888));
    assert_eq!(io.last_write(0x0caa_c5f0), Some(0xf000_0000));
    // Active-HIGH `+0x0138` = `0x06d2_0000 | 0x000f`; active-LOW `+0x0264[31:16]` = `!0x000f`
    // (`0xfff0`), `[15:13] = 0` (stale pause bit[13] cleared!), `[12:0] = 0x0603`.
    assert_eq!(io.last_write(0x0caa_a138), Some(0x06d2_000f));
    assert_eq!(io.last_write(0x0caa_a264), Some(0xfff0_0603));
    assert_eq!(io.last_write(0x0caa_a11c), Some(0x000f_0210));
    assert_eq!(io.last_write(0x0caa_a118), Some(1u32 << 21));
    assert_eq!(io.last_write(0x0caa_b220), Some(1u32 << 3));
    assert_eq!(io.last_write(0x0caa_a130), Some(0x0894_5032));
    assert_eq!(io.last_write(0x0caa_a134), Some(0x1144_0111));
    assert_eq!(io.last_write(0x0caa_c590), Some(0x0808_0809));
    assert_eq!(io.last_write(0x0caa_a158), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_a26c), Some(0x0000_000f));
    assert_eq!(io.last_write(0x0caa_c500), Some(0x0100_0000));
    assert_eq!(io.last_write(0x0caa_c504), Some(0x0006_0000));
    assert_eq!(io.last_write(0x0caa_c50c), Some(0x0000_0003));
    assert_eq!(io.last_write(0x0caa_c544), Some(0xffff_ff1d));
    assert_eq!(io.last_write(0x0caa_c51c), Some(0x0000_00c1));
    assert_eq!(io.last_write(0x0caa_c550), Some(0x0000_01fd));
    assert_eq!(io.last_write(0x0caa_c55c), Some(0x0094_1032));
    assert_eq!(io.last_write(0x0caa_c580), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_c57c), Some(0x0000_0001));
    assert_eq!(io.last_write(0x0caa_c58c), Some(0x0000_0004));
    assert_eq!(io.last_write(0x0caa_c5d0), Some(1u32 << 17));
    assert_eq!(io.last_write(0x0caa_a120), Some(0x4444_4444));
    assert_eq!(io.last_write(0x0caa_a124), Some(0x4444_4444));
    // All 16 rings get normal non-OBSS-PD stock defaults `{0x0100_0000, 0x0006_0000}`.
    assert_eq!(io.last_write(0x0caa_c468), Some(0x0100_0000));
    assert_eq!(io.last_write(0x0caa_c46c), Some(0x0006_0000));
    assert_eq!(io.last_write(0x0caa_c488), Some(0x0100_0000));
    assert_eq!(io.last_write(0x0caa_c48c), Some(0x0006_0000));
    // `+0x023c` (`SCH_PAUSE_CMD_RING`) MUST commit `0x8000_0000` (UNPAUSE ALL), NEVER `0x0000_ffff`!
    assert_eq!(io.last_write(0x0caa_a23c), Some(0x8000_0000));
    // `+0x0234` (`RING_PAUSED_STATUS`) W1C-cleared stale `0x0000_ffff`.
    assert_eq!(io.last_write(0x0caa_a234), Some(0x0000_ffff));
    assert_eq!(io.last_write(0x0caa_c598), Some(0x0000_fffe));
    assert_eq!(io.last_write(0x0caa_c5a0), Some(0x0000_fffe));
    assert_eq!(io.last_write(0x0caa_e194), Some(0xd035_007e));
    assert_eq!(io.last_write(0x0caa_e12c), Some(0x8000_0000));
    assert_eq!(io.last_write(0x0caa_a108), Some(0x0007_0f01));

    // Verify bounded polling `resume_all_rings` acks when `+0x0240 bit[0]` rises, and times out safely otherwise.
    let mut resume_poll = SetBitPollingMockIo::new(hwsch.reg(HwschController::SCH_PAUSE_DONE), 3);
    assert!(hwsch.resume_all_rings(&mut resume_poll, 10));
    let mut resume_timeout =
        SetBitPollingMockIo::new(hwsch.reg(HwschController::SCH_PAUSE_DONE), 99);
    assert!(!hwsch.resume_all_rings(&mut resume_timeout, 5));

    assert!(hwsch
        .configure_fes_ring(&mut io, 2, 0x4b92_0000, 0x0040_0001)
        .is_ok());
    assert_eq!(io.last_write(0x0caa_c478), Some(0x4b92_0000));
    assert_eq!(io.last_write(0x0caa_c47c), Some(0x0040_0001));

    assert!(hwsch.set_edca_backoff_timer(&mut io, 0, 15).is_ok());
    assert_eq!(io.last_write(0x0caa_a244), Some(0x8000_000f));

    hwsch.configure_beacon_tsf_tbtt(
        &mut io,
        TsfTimerId::Tsf1,
        0x0000_0001_2345_6789,
        102_400,
        2_000,
    );
    assert_eq!(
        hwsch.read_tsf_tbtt(&io, TsfTimerId::Tsf1),
        0x0000_0001_2345_6789
    );
    assert_eq!(io.last_write(0x0caa_a2c4), Some(102_400));
    assert_eq!(hwsch.read_tsf_enable_mask(&io), 0x01);

    let crypto = CryptoController::new(WmacId::Wmac0);
    crypto.enable_key_cache(&mut io);
    assert_eq!(
        io.last_write(crypto.reg(CryptoController::FIPS_CONTROL)),
        None
    );
}

#[test]
fn pdg_fes_builder_and_rxdma_htt_setup() {
    assert_eq!(core::mem::size_of::<PdgFesSetupDesc>(), 32);

    let bcn = PdgFesBuilder::for_beacon(0, true, 0x4b95_0000, 128).build();
    assert_eq!(bcn.frame_paddr_lo, 0x4b95_0000);
    assert_eq!(bcn.frame_len, 128);
    assert_eq!(bcn.rate_ctrl & 0x0f, PpduPktType::Dot11a as u32);
    assert_eq!(
        (bcn.rate_ctrl >> 8) & 0x0f,
        u32::from(PdgFesBuilder::RATE_OFDM_6M)
    );
    assert_eq!(bcn.fes_ctrl & 0x07, FesResponseType::NoResponse as u32);
    assert_ne!(bcn.fes_ctrl & (1 << 20), 0); // is_beacon
    assert_ne!(bcn.fes_ctrl & (1 << 22), 0); // insert_tsf

    let mgmt = PdgFesBuilder::for_mgmt(1, false, 0x4b95_1000, 64, 42)
        .with_rate(PpduPktType::Dot11axHe, PpduBw::Bw80, 9, 4, true)
        .with_crypto(0x123, true)
        .with_response(FesResponseType::Ack)
        .build();
    assert_eq!(mgmt.mgmt_desc_id, 42);
    assert_eq!(mgmt.rate_ctrl & 0x0f, PpduPktType::Dot11axHe as u32);
    assert_eq!((mgmt.rate_ctrl >> 4) & 0x03, PpduBw::Bw80 as u32);
    assert_eq!((mgmt.rate_ctrl >> 8) & 0x0f, 9);
    assert_eq!((mgmt.rate_ctrl >> 12) & 0x03, 3); // nss - 1
    assert_ne!(mgmt.rate_ctrl & (1 << 16), 0); // ldpc
    assert_eq!((mgmt.fes_ctrl >> 8) & 0x0fff, 0x123); // ast_idx
    assert_ne!(mgmt.fes_ctrl & (1 << 21), 0); // encrypt_en

    let mut io = MockRegIo::new();
    let rxdma = RxdmaController::new(WmacId::Wmac0);
    let kind = RxdmaRingKind::from_htt_ring_type(0x0e);
    assert_eq!(kind, Some(RxdmaRingKind::RemotePktBuf));
    let cfg = RxdmaRingConfig {
        kind: RxdmaRingKind::RemotePktBuf,
        ring_id: 0,
        base_paddr: 0x4b96_0000,
        ring_size_dwords: 4096,
        entry_size_dwords: 4,
        ptr_writeback_paddr: 0x4b96_8000,
        misc_flags: 0x0000_0040,
    };
    rxdma.setup_ring(&mut io, &cfg);
    assert_eq!(io.last_write(0x0ca8_60e0), Some(0x4b96_0000));
    assert_eq!(io.last_write(0x0ca8_60e4), Some(4096 << 8));
    assert_eq!(io.last_write(0x0ca8_60e8), Some(4));
    assert_eq!(io.last_write(0x0ca8_60f0), Some(0x0000_0040));
    assert_eq!(io.last_write(0x0ca8_8010), Some(0));
    assert_eq!(io.last_write(0x0ca8_8014), Some(0));

    // Verify RXDMA0 local FW RX enable (`+0x00c8`, `+0x03c4`, `+0x03dc/+0x03e0`, `+0x03c8 = 2`, `+0x03e8 |= 1`).
    rxdma.enable_rxdma0_local_fw_rx(&mut io, 2048);
    assert_eq!(io.last_write(0x0ca8_60c8), Some(2048));
    assert_eq!(io.last_write(0x0ca8_63dc), Some(0x0924_9249));
    assert_eq!(io.last_write(0x0ca8_63e0), Some(0x0000_1249));
    assert_eq!(io.last_write(0x0ca8_63c8), Some(2));
    assert_eq!(io.last_write(0x0ca8_63e8), Some(1));

    // Verify FW-owned aux RXDMA0 rings (`+0x0208/+0x2028` as SRC & `+0x01a8/+0x0260`).
    let link_cfg = RxdmaRingConfig {
        kind: RxdmaRingKind::LocalLink,
        ring_id: 3,
        base_paddr: 0x4b96_0200,
        ring_size_dwords: 32,
        entry_size_dwords: 2,
        ptr_writeback_paddr: 0x4b96_0110,
        misc_flags: 0x0000_0040,
    };
    rxdma.setup_ring(&mut io, &link_cfg);
    assert_eq!(io.last_write(0x0ca8_6208 + 0x1c), Some(0x4b96_0110));
    assert_eq!(io.last_write(0x0ca8_6208 + 0x3c), Some(0));
    assert_eq!(rxdma.ring_r0_base_lsb(RxdmaRingKind::ReoDest), 0x0ca8_6264);
    assert_eq!(rxdma.ring_r0_base_lsb(RxdmaRingKind::WbmDest), 0x0ca8_636c);
    rxdma.configure_local_aux_buf_sizes(&mut io, 1024, 128);
    assert_eq!(io.last_write(0x0ca8_61a8), Some(1024));
    assert_eq!(io.last_write(0x0ca8_6260), Some(128));
    let stock_desc = RxLocalPktSrcDesc::new_stock_fw(0x4b95_a000, 5, 3);
    assert_eq!(stock_desc.paddr_lo, 0x4b95_a000);
    assert_eq!(stock_desc.paddr_hi_and_cookie, 0x68c0_2a00);

    // Verify RXPCU OTA mgmt RX unpause (`+0x15000 bit 15 = 0`) & TLV enables (`+0x15060/+0x15064`).
    io.preload(0x0ca9_5000, 1 << 15);
    let rxpcu = RxPcuController::new(WmacId::Wmac0);
    rxpcu.enable_ota_mgmt_rx(&mut io, 0x0f);
    assert_eq!(io.last_write(0x0ca9_5000), Some(0));
    assert_eq!(io.last_write(0x0ca9_5060), Some(0x0100_9249));
    assert_eq!(io.last_write(0x0ca9_5064), Some(0x0924_9249));

    // Verify TXPCU + AMPI real SIFS/slot timings (never clobbered with 1).
    let txpcu = TxPcuController::new(WmacId::Wmac0);
    txpcu.configure_ota_tx(&mut io, true);
    assert_eq!(io.last_write(0x0ca8_f000), Some(0x7070_2626));
    assert_eq!(io.last_write(0x0ca8_f004), Some(0x0000_6040));
    assert_eq!(io.last_write(0x0ca8_f01c), Some(1u32 << 31));
    assert_eq!(io.last_write(0x0ca9_2000), Some(0x0000_0019));
    assert_eq!(io.last_write(0x0ca9_2004), Some(0xffff_ffff));
}

#[test]
fn protected_management_tx_uses_the_client_ptk_and_mac80211_extiv() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_offloaded_mgmt_tx, build_hwsch_protected_mgmt_tx,
    };

    let mut buf = [0; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let mut params = HwschTxFrameParams {
        tlv_base_paddr: 0x4b96_a000,
        frame_paddr: 0x4b96_0000,
        frame_len_no_fcs: 50,
        ppdu_id: 9,
        ring_idx: 9,
        mac_id: 1,
        vdev_id: 1,
        is_5ghz: false,
        is_beacon: false,
        no_ack: false,
        frame_ctl: 0x40c0,
        seq_num: 123,
        ra_mac: [2, 1, 2, 3, 4, 5],
        ta_mac: [2, 5, 4, 3, 2, 1],
        tx_chain_mask: 1,
        tx_power_half_dbm: 20,
    };
    let iv = [1, 2, 0, 0x60, 3, 4, 5, 6];
    assert!(build_hwsch_cmd_type2_tx(&mut buf, &params).is_err());

    for (cipher, len, hal, mic) in [
        (4, 16, 6, 8),
        (4, 32, 8, 16),
        (9, 16, 9, 16),
        (9, 32, 10, 16),
    ] {
        let mut peer = HwPeerEntry::new_open(params.ra_mac, 1, 17, 16, 0);
        let key = [0xa5; 32];
        assert!(peer.apply_linux_key(cipher, 1, true, &key[..len], [0; 8]));
        params.frame_len_no_fcs = 24 + 8 + 2 + mic;
        build_hwsch_protected_mgmt_tx(&mut buf, &params, &mut peer, iv).unwrap();
        let word = |off: usize| u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
        assert_eq!(word(0x214), (17 << 16) | (hal << 4));
        assert_eq!(&buf[0x218..0x238], &peer.key);
        assert_eq!(word(0x264), 17 << 16);
        assert_eq!(word(0x270) & 0x10040, 0x10040);
        assert_eq!(word(0x280), 0x60 << 10);
        assert_eq!(word(0x3cc), 0x0403_0201);
        assert_eq!(word(0x3d0), 0x0001_0605);
        assert_eq!(
            word(0x3c8) >> 4 & 0x3fff,
            u32::from(params.frame_len_no_fcs) + 4
        );
        assert_eq!(word(0x3c8) >> 31, 0);
        assert_eq!(u64::from_le_bytes(peer.tx_pn), 0x0605_0403_0202);
        assert!(build_hwsch_protected_mgmt_tx(&mut buf, &params, &mut peer, iv).is_err());

        // The next management frame from mac80211 can follow many
        // firmware-encapsulated data frames under the same PTK.
        let mut peer = HwPeerEntry::new_open(params.ra_mac, 1, 17, 16, 0);
        assert!(peer.apply_linux_key(cipher, 1, true, &key[..len], [0; 8]));
        peer.tx_pn = 0x0605_0403_0202u64.to_le_bytes();
        let first_host_iv = [1, 0, 0, 0x60, 0, 0, 0, 0];
        let (_, staged) =
            build_hwsch_offloaded_mgmt_tx(&mut buf, &params, &mut peer, first_host_iv).unwrap();
        assert_eq!(staged, [2, 2, 0, 0x60, 3, 4, 5, 6]);
        assert_eq!(&buf[0x3cc..0x3d0], &[2, 2, 3, 4]);
        assert_eq!(&buf[0x3d0..0x3d2], &[5, 6]);
        assert_eq!(u64::from_le_bytes(peer.tx_pn), 0x0605_0403_0203);
        assert!(peer.apply_linux_key(cipher, 1, true, &key[..len], [0; 8]));
        assert!(
            build_hwsch_offloaded_mgmt_tx(&mut buf, &params, &mut peer, first_host_iv).is_err()
        );

        let next_host_iv = [2, 0, 0, 0x60, 0, 0, 0, 0];
        let mut bad_key_id = next_host_iv;
        bad_key_id[3] = 0x20;
        assert!(build_hwsch_offloaded_mgmt_tx(&mut buf, &params, &mut peer, bad_key_id).is_err());
        assert_eq!(peer.last_mgmt_host_pn, 1);
        assert_eq!(u64::from_le_bytes(peer.tx_pn), 0x0605_0403_0203);
        peer.tx_pn = (1u64 << 48).to_le_bytes();
        assert!(build_hwsch_offloaded_mgmt_tx(&mut buf, &params, &mut peer, next_host_iv).is_err());
        assert_eq!(peer.last_mgmt_host_pn, 1);
        assert!(peer.apply_linux_key(cipher, 1, true, &[0x36; 32][..len], [0; 8]));
        let (_, staged) =
            build_hwsch_offloaded_mgmt_tx(&mut buf, &params, &mut peer, first_host_iv).unwrap();
        assert_eq!(staged, first_host_iv);
    }

    let mut peer = HwPeerEntry::new_open(params.ra_mac, 1, 17, 16, 0);
    assert!(peer.apply_linux_key(9, 1, true, &[0x12; 16], [0; 8]));
    for bad in [
        HwschTxFrameParams {
            frame_len_no_fcs: 49,
            ..params
        },
        HwschTxFrameParams {
            vdev_id: 0,
            ..params
        },
        HwschTxFrameParams {
            ra_mac: [2; 6],
            ..params
        },
        HwschTxFrameParams {
            frame_ctl: 0x40b0,
            ..params
        },
        HwschTxFrameParams {
            frame_ctl: 0x00c0,
            ..params
        },
    ] {
        assert!(build_hwsch_protected_mgmt_tx(&mut buf, &bad, &mut peer, iv).is_err());
    }
    let mut wrong_iv = iv;
    wrong_iv[3] = 0x20;
    assert!(build_hwsch_protected_mgmt_tx(&mut buf, &params, &mut peer, wrong_iv).is_err());
    peer.retire_pairwise_key();
    assert!(build_hwsch_protected_mgmt_tx(&mut buf, &params, &mut peer, iv).is_err());
    assert_eq!(u64::from_le_bytes(peer.tx_pn), 1);
}

#[test]
fn mgmt_tx_requires_the_entire_frame_and_excludes_padding() {
    use ath11k_wcss_hw::umac_lmac_hw::{mgmt_frame_source, MgmtFrameSource};

    let preview = [0x50; 64];
    assert_eq!(
        mgmt_frame_source(0, 61, &preview, 1984),
        Some(MgmtFrameSource::Inline(&preview[..61]))
    );
    assert_eq!(
        mgmt_frame_source(0x7fff_ff00, 256, &preview, 1984),
        Some(MgmtFrameSource::HostDdr(0x7fff_ff00))
    );
    for address in [0, 0x3fff_ffff, 0x7fff_ff01, 0x1_4000_0000, u64::MAX] {
        assert_eq!(mgmt_frame_source(address, 256, &preview, 1984), None);
    }
    for len in [0, 23, 1985, usize::MAX] {
        assert_eq!(mgmt_frame_source(0x4000_0000, len, &preview, 1984), None);
    }
}

#[test]
fn scheduler_success_with_data_underrun_never_retires_as_delivered() {
    use ath11k_wcss_hw::umac_lmac_hw::{PendingHwschTx, HWSCH_TX_UNDERRUN};

    // IPQ8074 Ring A reported this warning alongside FES_END 0x0080_1000.
    let mut raw = [0u32; 12];
    raw[..4].copy_from_slice(&[0x0000_b1f2, 0x4901, 0x8029_0000, 0x30]);
    let entry = HwschAuxStatusEntry::decode(raw);
    assert!(entry.is_cmd_status());
    assert_eq!(entry.exec_status, 0);
    assert!(!entry.was_paused);
    for needs_ack in [true, false] {
        let mut pending = PendingHwschTx::new(0x4901, needs_ack);
        assert_eq!(
            pending.observe(entry.command_event()),
            Some(HWSCH_TX_UNDERRUN)
        );
    }

    let mut ring = [0u32; 32];
    ring[..12].copy_from_slice(&raw);
    let mut events = [(0, 0); 1];
    let (tp, summary, count) = drain_hwsch_status_ring_events(&ring, 0, 12, &mut events);
    assert_eq!((tp, count, events[0]), (12, 1, (0x4901, HWSCH_TX_UNDERRUN)));
    assert_eq!((summary.cmd_ok_count, summary.cmd_err_count), (0, 1));

    raw[2] = 0x00a9_0000;
    let stalled = HwschAuxStatusEntry::decode(raw);
    assert!(stalled.was_paused);
    assert_eq!(stalled.command_status(), 0);
}

#[test]
fn su_ack_must_match_the_pending_exchange_across_polls_and_wrap() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        drain_hwsch_tx_events, HwschTxEvent, PendingHwschTx, HWSCH_TX_NO_ACK,
    };

    let id = 0x4901;
    let command = HwschTxEvent::Command {
        schedule_id: id,
        status: 0,
    };
    let mut group = PendingHwschTx::new(id, false);
    assert_eq!(group.observe(command), Some(0));

    let mut retry = PendingHwschTx::new(id, true);
    for acked in [false, true] {
        assert_eq!(
            retry.observe(HwschTxEvent::Exchange {
                schedule_id: id,
                acked
            }),
            None
        );
    }
    assert_eq!(retry.observe(command), Some(0));

    let mut ring = [0u32; 32];
    ring[26..30].copy_from_slice(&[0x3186, id, 0x0029_00ff, 0x10]);
    ring[30] = hw_tlv_header(0xc6, 40, 0);
    let mut current = None;
    let (tp, _) = drain_hwsch_tx_events(&ring, 26, 4, &mut current, |_| panic!("partial FES"));
    assert_eq!((tp, current), (30, Some(id)));

    for (word, expected) in [
        (0x0090_0000, 0),               // SU basic ACK
        (0x0080_0000, HWSCH_TX_NO_ACK), // PHY end only
        (0x0080_1000, HWSCH_TX_NO_ACK), // observed data underrun
        (0x0090_1000, HWSCH_TX_NO_ACK), // data underrun with stale ACK
        (0x0090_4000, HWSCH_TX_NO_ACK), // response timeout
        (0x00c0_0000, HWSCH_TX_NO_ACK), // unrelated block ACK
    ] {
        ring[31] = word;
        let mut seen = current;
        let mut result = None;
        let (end, _) = drain_hwsch_tx_events(&ring, tp, 9, &mut seen, |_| false);
        assert_eq!((end, seen), (tp, Some(id)));
        let (end, summary) = drain_hwsch_tx_events(&ring, tp, 9, &mut seen, |event| {
            result = Some(event);
            true
        });
        assert_eq!((end, seen, summary.fes_end_count), (9, None, 1));
        let exchange = result.unwrap();
        let mut pending = PendingHwschTx::new(id, true);
        assert_eq!(pending.observe(command), None);
        assert_eq!(pending.observe(command), None);
        assert!(pending.command_seen());
        assert_eq!(pending.observe(exchange), Some(expected));

        let mut other = PendingHwschTx::new(id + 1, true);
        assert_eq!(other.observe(exchange), None);
        assert_eq!(other.observe(command), None);
        assert!(!other.command_seen());

        let mut reversed = PendingHwschTx::new(id, true);
        assert_eq!(reversed.observe(exchange), None);
        assert_eq!(reversed.observe(command), Some(expected));
    }
}

#[test]
fn hwsch_real_cmd_status_rings_tlv_chain_and_rxdma_mgmt_parser() {
    assert_eq!(core::mem::size_of::<HwschSchedulerCmd>(), 40);
    assert_eq!(core::mem::size_of::<RxLocalPktSrcDesc>(), 8);
    assert_eq!(core::mem::size_of::<RxFwDestDesc>(), 32);

    // Real HWSCH CMD & Status ring MMIO setup on WMAC0.
    let mut io = MockRegIo::new();
    io.preload(0x0caa_a028, (1u32 << 7) | (1u32 << 6));
    let hwsch = HwschController::new(WmacId::Wmac0);
    hwsch.init_fes_scheduler(&mut io, 0x030f);
    assert_eq!(io.last_write(0x0caa_a3b8), Some(0x28));
    assert_eq!(io.last_write(0x0caa_c468), Some(0x0100_0000));
    assert_eq!(io.last_write(0x0caa_c46c), Some(0x0006_0000));

    assert!(hwsch.setup_cmd_ring(&mut io, 8, 0x4b96_c000, 16, 0).is_ok());
    assert_eq!(io.last_write(0x0caa_c468 + 8 * 8), Some(0x0100_0000));
    assert_eq!(io.last_write(0x0caa_c46c + 8 * 8), Some(0x0006_0000));
    assert_eq!(io.last_write(0x0caa_a160 + 8 * 4), Some(0x4b96_c000));
    assert_eq!(io.last_write(0x0caa_a1a0 + 8 * 4), Some(16));
    assert_eq!(io.last_write(0x0caa_a1e0 + 8 * 4), Some(0));
    // Verify per-ring QCU lane byte (`+0x025c` lane 0 = `0x08`: bit[3]=1 enabled, bit[2]=0 UNPAUSED!),
    // `+0x25ac` lane 0 cleared, Beacon Ring 8 AIFS = `0x0010` (16 µs 5G), CW = `0x0000_0000`,
    // sched type (`+0x012c` nib 0 = `0x0` immediate Beacon QCU), active-HIGH `+0x0138` bit[8] = 1,
    // and active-LOW `+0x0264` bit[24] = 0! Also verify Mgmt Ring 9 gets `0x0b`, AIFS `0x0022`, CW `0x000f_0003`, sched nib `0x4`.
    assert_eq!(io.last_write(0x0caa_a000 + 4 * 4), Some(0x0000_0010));
    assert_eq!(io.last_write(0x0caa_a0b8 + 8 * 4), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_a25c), Some(0x0000_0008));
    assert_eq!(io.last_write(0x0caa_c5ac), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_a12c), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_a020), Some(0x0000_1909));
    assert_eq!(io.last_write(0x0caa_a024), Some(0x0000_005c));
    assert_eq!(io.last_write(0x0caa_a028), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_a104), Some(0x000f_0005));
    assert_eq!(io.last_write(0x0caa_a11c), Some(0x000f_0210));
    assert!(hwsch.setup_cmd_ring(&mut io, 9, 0x4b96_d000, 16, 0).is_ok());
    assert_eq!(io.last_write(0x0caa_a000 + 4 * 4), Some(0x0022_0010));
    assert_eq!(io.last_write(0x0caa_a0b8 + 9 * 4), Some(0x000f_0003));
    assert_eq!(io.last_write(0x0caa_a12c), Some(0x0000_0040));
    assert_eq!(io.last_write(0x0caa_a25c), Some(0x0000_0b08));
    assert_eq!(io.last_write(0x0caa_a268), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_a0f8), Some(0x0303_0300));
    assert_eq!(io.last_write(0x0caa_a108), Some(0x0007_0f01));
    assert_eq!(io.last_write(0x0caa_a130), Some(0x0894_5032));
    assert_eq!(io.last_write(0x0caa_a138), Some(0x06d2_030f));
    assert_eq!(io.last_write(0x0caa_a13c), Some(0xaaaa_aaaa));
    assert_eq!(io.last_write(0x0caa_a14c), Some(0x0000_1400));
    assert_eq!(io.last_write(0x0caa_a230), Some(0x0000_01f4));
    assert_eq!(io.last_write(0x0caa_a358), Some(0x0000_0001));
    assert_eq!(io.last_write(0x0caa_a35c), Some(0x0000_013f));
    assert_eq!(io.last_write(0x0caa_a3c0), Some(0x0000_61a8));
    assert_eq!(io.last_write(0x0caa_c4ec), Some(0x0001_0000));
    assert_eq!(io.last_write(0x0caa_c4f4), Some(0x0002_0000));
    assert_eq!(io.last_write(0x0caa_c508), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_c5b8), Some(0x000e_0fa0));
    assert_eq!(io.last_write(0x0caa_e020), Some(0x0000_0100));
    assert_eq!(io.last_write(0x0caa_a264), Some(0xfcf0_0603));
    assert_eq!(io.last_write(0x0caa_f000 + 8 * 4), Some(0));
    assert!(hwsch.write_cmd_ring_hp(&mut io, 8, 1).is_ok());
    assert_eq!(io.last_write(0x0caa_f000 + 8 * 4), Some(1));

    hwsch.setup_aux_status_srng(&mut io, 0x4b96_1200, 0x4b96_0040);
    assert_eq!(io.last_write(0x0caa_a3c4), Some(0x4b96_1200));
    assert_eq!(io.last_write(0x0caa_a3c8), Some(0x0001_8000));
    assert_eq!(io.last_write(0x0caa_a3cc), Some(0x0000_000c));
    assert_eq!(io.last_write(0x0caa_a3d4), Some(0x0000_0043));
    assert_eq!(io.last_write(0x0caa_a3d8), Some(0x4b96_0040));
    assert_eq!(io.last_write(0x0caa_a3e8), Some(0x0040_000c));
    assert_eq!(io.last_write(0x0caa_a3f0), Some(0x0000_0000));
    assert_eq!(io.last_write(0x0caa_f088), Some(0));
    assert_eq!(io.last_write(0x0caa_f08c), Some(0));

    // Verify Ring A 12-dword `WIFISCH_CMD_STATUS_E` (0x0f9) decoder & circular drain,
    // including the exact live silicon error record from `0.5tx17` (`w2=0x38a9_0000`, `w3=0x002c_0013`
    // -> `exec_status=7 (FLUSHED)`, `flush_reason=11 = txpcu_flreq_ppdu_allow_bw_fields_not_set`).
    let mut aux_ring = [0u32; 384];
    aux_ring[0] = 0x0000_b1f2;
    aux_ring[1] = 0x0000_4901;
    aux_ring[2] = 0x38a9_0000;
    aux_ring[3] = 0x002c_0013;
    aux_ring[11] = 0xffff_ffff;
    aux_ring[12] = hw_tlv_header(0x0f9, 44, 0);
    aux_ring[13] = 0x0000_4802;
    aux_ring[14] = 8u32 << 16;
    aux_ring[15] = 0;
    let mut decoded = [HwschAuxStatusEntry::default(); 4];
    let (new_aux_tp, aux_cnt) = drain_hwsch_aux_status_srng(&aux_ring, 0, 24, &mut decoded);
    assert_eq!(new_aux_tp, 24);
    assert_eq!(aux_cnt, 2);
    assert!(decoded[0].is_cmd_status());
    assert_eq!(decoded[0].schedule_id, 0x0000_4901);
    assert_eq!(decoded[0].ring_id, 9);
    assert_eq!(decoded[0].exec_status, 7);
    // The failed command stalled Ring 9 (w2[26:23] = 1).
    assert!(decoded[0].was_paused);
    assert_eq!(decoded[0].command_status(), 7);
    assert_eq!(decoded[0].flush_reason, 11);
    assert_eq!(decoded[0].w11, 0xffff_ffff);
    assert!(decoded[1].is_cmd_status());
    assert_eq!(decoded[1].ring_id, 8);
    assert_eq!(decoded[1].exec_status, 0);
    assert!(!decoded[1].was_paused);
    hwsch.write_aux_srng_tp(&mut io, new_aux_tp);
    assert_eq!(io.last_write(0x0caa_f08c), Some(24));

    hwsch.setup_status_ring(&mut io, 0x4b97_0000, 0x800, 0x4b97_4000);
    assert_eq!(io.last_write(0x0caa_a220), Some(0x4b97_0000));
    assert_eq!(io.last_write(0x0caa_a224), Some(0x800));
    assert_eq!(io.last_write(0x0caa_a228), Some(0x0029_0014));
    assert_eq!(io.last_write(0x0caa_f080), Some(0));

    // Verify TXPCU/PDG/TXDMA/RXPCU Stage C single-chain TX setup clears PDG COEX bit[3] & sets stock regs.
    let txpcu = TxPcuController::new(WmacId::Wmac0);
    io.preload(0x0ca8_0010, 0x0000_0008);
    io.preload(0x0ca9_2008, 0x0000_0010);
    txpcu.configure_ota_tx_single_chain(&mut io, true);
    assert_eq!(io.last_write(0x0ca8_0010), Some(0x0000_6000));
    assert_eq!(io.last_write(0x0ca8_0018), Some(0x0000_1838));
    assert_eq!(io.last_write(0x0ca8_00e0), Some(0x0000_00ff));
    assert_eq!(io.last_write(0x0ca8_3050), Some(0x0000_01f4));
    assert_eq!(io.last_write(0x0ca8_c51c), Some(0x0001_ffff));
    assert_eq!(io.last_write(0x0ca9_2008), Some(0x0000_0002));
    assert_eq!(
        io.last_write(0x0caa_a108).map(|v| v & 0x0007_0001),
        Some(0x0007_0001)
    );
    assert_eq!(io.last_write(0x0caa_e020), Some(0x0000_0100));
    assert_eq!(io.last_write(0x0cab_0060), Some(0x0000_0410));
    assert_eq!(io.last_write(0x0cab_0064), Some(0x0025_e022));
    assert_eq!(io.last_write(0x0ca8_f064), Some(0x0000_0f00));
    assert_eq!(io.last_write(0x0ca8_f06c), Some(0x0000_0f00));
    assert_eq!(io.last_write(0x0ca8_f108), Some(0x0020_4081));
    assert_eq!(io.last_write(0x0ca8_c520), Some(0x000f_fffd));

    // Build exact cmd_type = 2 Beacon TX TLV chain.
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let params = HwschTxFrameParams {
        tlv_base_paddr: 0x4b96_a000,
        frame_paddr: 0x4b96_0000,
        frame_len_no_fcs: 120,
        ppdu_id: 7,
        ring_idx: 8,
        mac_id: 0,
        vdev_id: 0,
        is_5ghz: true,
        is_beacon: true,
        no_ack: true,
        frame_ctl: 0x0080,
        seq_num: 42,
        ra_mac: [0xff; 6],
        ta_mac: [0x02, 0x80, 0x74, 0x52, 0x55, 0x54],
        tx_chain_mask: 0x0f,
        tx_power_half_dbm: 40,
    };
    let cmd = build_hwsch_cmd_type2_tx(&mut tlv_buf, &params).expect("build cmd_type=2");
    assert_eq!(cmd.tlv_chain_paddr_lo, 0x4b96_a000);
    assert_eq!(cmd.flags0, 1 << 22);
    assert_eq!(cmd.flags1, 0x3fff_0080);
    // Check leading 0x07b & trailing 0x183 TLV headers
    let hdr_start = u32::from_le_bytes([tlv_buf[0], tlv_buf[1], tlv_buf[2], tlv_buf[3]]);
    assert_eq!(hdr_start, hw_tlv_header(0x07b, 0x047c, 0));
    let hdr_end = u32::from_le_bytes([
        tlv_buf[0x47c],
        tlv_buf[0x47d],
        tlv_buf[0x47e],
        tlv_buf[0x47f],
    ]);
    assert_eq!(hdr_end, hw_tlv_header(0x183, 0, 0));
    // Verify stock-aligned `WIFITX_FES_SETUP_E`, `WIFIPCU_PPDU_SETUP_INIT_E`, and
    // `WIFIPDG_FES_SETUP_E` fields (`0.5tx9`).
    let read_u32 = |off: usize| -> u32 {
        u32::from_le_bytes([
            tlv_buf[off],
            tlv_buf[off + 1],
            tlv_buf[off + 2],
            tlv_buf[off + 3],
        ])
    };
    assert_eq!(read_u32(0x010), 0x00a8_0000); // num_users=1 << 23 | fes_ctrl=1 << 21 | ring8 << 16
    assert_eq!(read_u32(0x014), 0x0000_0300);
    // `0.5tx25`: `WIFITX_FES_SETUP_E` `word4 (+0x01c)` MUST have `bit[18] = 0` for non-TQM
    // `cmd_type = 2` (`0x4b1abf48..0x4b1ac008`, `0x4b42e710[2] == 0`) so `TXDMA` fetches
    // `TX_MSDU_LINK` over MXI instead of stalling on TQM (`+0x4040 = 0x0013`).
    assert_eq!(read_u32(0x01c), 0x0000_0000);
    assert_eq!(read_u32(0x020), 0x0000_4101);
    assert_eq!(read_u32(0x040), 0x0010_ffff);
    assert_eq!(read_u32(0x044), 0xffff_ffff);
    assert_eq!(read_u32(0x048), 0xffff_0000);
    assert_eq!(read_u32(0x04c), 0xffff_ffff);
    assert_eq!(read_u32(0x050), 0x0000_ffff);
    assert_eq!(read_u32(0x054), 0x0000_0000);
    assert_eq!(read_u32(0x058), 0x0001_0000);
    assert_eq!(read_u32(0x05c), 0x0001_0000);
    // Verify `0.5tx18`/`0.5tx24` BW20 DATA PPDU rate/power/chain-mask block (`+0x0e4..+0x0f0`, `+0x124`)
    assert_eq!(read_u32(0x0e4), 0x0000_001e);
    assert_eq!(read_u32(0x0e8), 1u32 | (40u32 << 3) | (0x0fu32 << 19));
    assert_eq!(read_u32(0x0ec), (40u32 << 8) | (40u32 << 24));
    assert_eq!(read_u32(0x0f0), 0x0fu32 << 8);
    assert_eq!(read_u32(0x124), 0x0000_0030); // 11a OFDM 6M extra flags
    assert_eq!(read_u32(0x17c), 0);
    assert_eq!(read_u32(0x180), 0x1440);
    assert_eq!(read_u32(0x184), 0x001c_0018);
    assert_eq!(read_u32(0x194), (0x0fu32 << 24) | (40u32 << 8)); // nss=0 (bits[6:4])!
    assert_eq!(read_u32(0x19c), 0x0000_1000);
    assert_eq!(read_u32(0x1f0), 0);
    assert_eq!(read_u32(0x1f4), 0x0000_02c0);
    assert_eq!(read_u32(0x1f8), 0);

    // Type 2 uses an inline MPDU_INFO followed by a single-MPDU bitmap.
    assert_eq!(read_u32(0x030), hw_tlv_header(0x06d, 8, 0));
    assert_eq!(read_u32(0x034), hw_tlv_header(0x06d, 0, 0));
    assert_eq!(read_u32(0x038), hw_tlv_header(0x06d, 0, 0));
    assert_eq!(read_u32(0x208), 0xffff_ffff);
    assert_eq!(read_u32(0x20c), 0x8002_ffff);
    assert_eq!(read_u32(0x210), 0x5455_5274);
    assert_eq!(read_u32(0x214), 0x0000_0070); // key_type = 7 (NO_CIPHER, stock 0x4b1ae2c4)
    assert_eq!(read_u32(0x240), 0x0020_0000);
    assert_eq!(read_u32(0x250), 124);
    assert_eq!(read_u32(0x254), 124);
    assert_eq!(read_u32(0x25c), 0x0640_0001);
    assert_eq!(read_u32(0x260), 0x0003_0003);
    assert_eq!(read_u32(0x270), 0x0020_a4e7);
    assert_eq!(read_u32(0x2a8), 0x0000_0041);
    assert_eq!(read_u32(0x2ac), 0x0000_000c);
    assert_eq!(read_u32(0x2b8), 0x0008_ffff);
    for offset in [0x318, 0x340, 0x368, 0x390] {
        assert_eq!(read_u32(offset), hw_tlv_header(0x06d, 4, 0));
        assert_eq!(read_u32(offset + 8), hw_tlv_header(0x06d, 28, 0));
    }
    assert_eq!(read_u32(0x3b8), hw_tlv_header(0x12c, 0, 0));
    assert_eq!(read_u32(0x3d4), hw_tlv_header(0x06d, 116, 0));
    for offset in [0x3ec, 0x404, 0x41c, 0x434] {
        assert_eq!(read_u32(offset), hw_tlv_header(0x06d, 20, 0));
    }
    assert_eq!(
        read_u32(0x3c0),
        0x4b96_a000 + HWSCH_CMD_TYPE2_MSDU_LINK_OFF as u32
    );
    assert_eq!(read_u32(0x3c4), 0x0000_0000);
    // `bits[2:0]` is `msdu_index = 0` (`msdu_0` at `TX_MSDU_LINK + 0x08`, stock `0x4b1a8f7c`)!
    assert_eq!(read_u32(0x3c8) & 0x7, 0);
    assert_eq!(
        read_u32(0x3c8),
        ((124u32 & 0x3fff) << 4) | ((42u32 & 0x0fff) << 18) | (1u32 << 30)
    );
    assert_eq!(read_u32(0x3cc), 0x0000_0000);
    assert_eq!(read_u32(0x3d0), 1u32 << 16);
    assert_eq!(read_u32(0x454), 42);
    assert_eq!(read_u32(0x458), 0x0000_0001);
    assert_eq!(read_u32(HWSCH_CMD_TYPE2_MSDU_LINK_OFF + 0x08), 0x4b96_0000);
    assert_eq!(
        read_u32(HWSCH_CMD_TYPE2_MSDU_LINK_OFF + 0x14),
        (120u32 << 3) | (1u32 << 1)
    );
    assert_eq!(read_u32(HWSCH_CMD_TYPE2_MSDU_LINK_OFF + 0x18), 0x0000_0000);
    assert_eq!(read_u32(HWSCH_CMD_TYPE2_MSDU_LINK_OFF + 0x10), 1 << 29);

    let unicast = HwschTxFrameParams {
        is_5ghz: false,
        is_beacon: false,
        no_ack: false,
        vdev_id: 1,
        frame_ctl: 0x00b0,
        ra_mac: [2; 6],
        tx_chain_mask: 1,
        ..params
    };
    let cmd = build_hwsch_cmd_type2_tx(&mut tlv_buf, &unicast).unwrap();
    let word = |off: usize| u32::from_le_bytes(tlv_buf[off..off + 4].try_into().unwrap());
    assert_eq!((cmd.flags0 >> 25) & 15, 6);
    assert_eq!(cmd.flags1, 0x3fff_0000);
    assert_eq!(word(0x01c), 1 << 19);
    assert_eq!(word(0x0e4), 0x0200_0002);
    assert_eq!(word(0x124), 0x31); // stock 0x4b1b07b8: CCK mandatory response (1M CCK)
    assert_eq!((word(0x06c) >> 8) & 0x0f, 2);
    assert_eq!((word(0x198) >> 10) & 0x0f, 2);
    assert_eq!(word(0x17c), 1 << 3);
    assert_eq!(word(0x180), 0x0440);
    assert_eq!(word(0x1f4), 0x02c0);
    assert_eq!(word(0x184), 0);
    assert_eq!(word(0x260), 0x0002_0002);

    // Verify `TxPcuController::configure_ota_tx_single_chain` & `read_tx_pipeline_xray` (`0.5tx11`/`0.5tx13`/`0.5tx26`).
    let mut tx_io = MockRegIo::new();
    tx_io.preload(0x0caa_7014, 0x0001_0000); // stale invalid CRYPTO bits[20:16]=1 must be replaced!
    let txpcu = TxPcuController::new(WmacId::Wmac0);
    txpcu.configure_ota_tx_single_chain(&mut tx_io, true);
    assert_eq!(
        tx_io.last_write(0x0ca8_3088),
        Some((32 << 15) | (127 << 8) | 16)
    );
    assert_eq!(tx_io.last_write(0x0ca8_00d4), Some(0x00fa_c688));
    assert_eq!(tx_io.last_write(0x0ca8_00e4), Some(0x01fa_c688));
    assert_eq!(tx_io.last_write(0x0caa_7014), Some(0x010f_0000));
    assert_eq!(tx_io.last_write(0x0ca8_9230), Some(0xc000_0280));
    assert_eq!(tx_io.last_write(0x0ca8_925c), Some(0x0000_0003));
    assert_eq!(tx_io.last_write(0x0ca8_926c), Some(0x0003_ffff));
    assert_eq!(tx_io.last_write(0x0ca8_9278), Some(0x0000_7fff));
    assert_eq!(tx_io.last_write(0x0ca8_f008), None);
    assert_eq!(tx_io.last_write(0x0ca9_e010), Some(0x0000_0000));
    assert_eq!(tx_io.last_write(0x0caa_a26c), Some(0x0000_000f));
    assert_eq!(tx_io.last_write(0x0ca8_f038), Some(0x0000_ffff));
    assert_eq!(tx_io.last_write(0x0ca8_f050), Some(0x0b40_0000));
    assert_eq!(tx_io.last_write(0x0ca8_fd24), Some(0x0000_0fa0));
    assert_eq!(tx_io.last_write(0x0ca9_0db4), Some(0x0000_00ff));
    assert_eq!(tx_io.last_write(0x0ca9_10b4), Some(0x0000_3000));
    assert_eq!(tx_io.last_write(0x0caa_7084), Some(0x0000_ff07));
    assert_eq!(tx_io.last_write(0x0caa_8018), Some(0x0000_55f0));
    assert_eq!(tx_io.last_write(0x0caa_8060), Some(0x0027_1000));
    assert_eq!(tx_io.last_write(0x0caa_1054), Some(0xffff_ffff));
    assert_eq!(tx_io.last_write(0x0ca9_8054), Some(0xffff_ffff));
    assert_eq!(tx_io.last_write(0x0ca9_8094), Some(1u32 << 8));
    assert_eq!(tx_io.last_write(0x0cab_0060), Some(0x0000_0410));
    assert_eq!(tx_io.last_write(0x0cab_0064), Some(0x0025_e022));
    assert_eq!(tx_io.last_write(0x0cab_0068), Some(0x1adb_0000));
    assert_eq!(tx_io.last_write(0x0cab_4000), Some(0x0000_7d00));
    assert_eq!(tx_io.last_write(0x0cab_63f4), Some(0x0000_0001));

    tx_io.preload(0x0ca8_1014, 0x0000_002a);
    tx_io.preload(0x0ca8_4040, 0x0000_0007);
    tx_io.preload(0x0ca9_1014, 0x0000_0105);
    tx_io.preload(0x0ca9_f01c, 0x0000_0003);
    tx_io.preload(0x0caa_8000, 0x0000_0011);
    tx_io.preload(0x0ca9_1088, 0x0000_0022);
    assert_eq!(
        txpcu.read_tx_pipeline_xray(&tx_io),
        (0x002a_0007, 0x0105_0003, 0x0011_0022)
    );
    tx_io.preload(0x0caa_e028, 0x0000_0014);
    tx_io.preload(0x0caa_e054, 0x0000_0008);
    assert_eq!(hwsch.read_debug_mux_xray(&mut tx_io), 0x1414_1408);
    assert_eq!(tx_io.last_write(0x0caa_e020), Some(0x0000_0100));

    // Captured Ring B prefix on IPQ8074. FES start and PPDU start are not completions.
    let mut status_ring = [0u32; 64];
    status_ring[..19].copy_from_slice(&[
        0x3186,
        0x4901,
        0x0029_00ff,
        0x10,
        0x9230,
        0,
        1,
        0,
        0,
        0,
        0,
        0,
        0,
        0,
        0x41f8,
        0x006c_8c68,
        0,
        0x0080_0000,
        0x1414,
    ]);
    let (new_tp, summary) = drain_hwsch_status_ring(&status_ring, 0, 19);
    assert_eq!(new_tp, 19);
    assert_eq!(summary.cmd_err_count, 0);
    assert_eq!(summary.cmd_ok_count, 0);
    assert_eq!(summary.fes_end_count, 0);

    // A truncated payload can still occupy 12 dwords after rounding.
    let mut truncated = [0u32; 12];
    truncated[0] = hw_tlv_header(0xf9, 43, 0);
    truncated[1] = cmd.schedule_id;
    assert!(!HwschAuxStatusEntry::decode(truncated).is_cmd_status());
    status_ring[..12].copy_from_slice(&truncated);
    let (tp, summary) = drain_hwsch_status_ring(&status_ring, 0, 11);
    assert_eq!(tp, 0);
    assert_eq!(summary.cmd_ok_count, 0);
    let (tp, summary) = drain_hwsch_status_ring(&status_ring, 0, 12);
    assert_eq!(tp, 12);
    assert_eq!(summary.cmd_ok_count, 0);

    // Wrap the schedule ID and status fields through slot zero.
    status_ring[63] = hw_tlv_header(0xf9, 44, 0);
    status_ring[0] = cmd.schedule_id;
    status_ring[1] = 8 << 16;
    let (new_tp, summary) = drain_hwsch_status_ring(&status_ring, 63, 11);
    assert_eq!(new_tp, 11);
    assert_eq!(summary.cmd_ok_count, 1);
    assert_eq!(summary.cmd_err_count, 0);
    assert_eq!(summary.last_schedule_id, cmd.schedule_id);

    // Leave a complete second record pending when the caller's output is full.
    status_ring[11] = hw_tlv_header(0xf9, 44, 0);
    status_ring[12] = 0x4901;
    status_ring[13] = (3 << 27) | (9 << 16);
    let mut events = [(0, 0); 1];
    let (tp, _, count) = drain_hwsch_status_ring_events(&status_ring, 63, 23, &mut events);
    assert_eq!((tp, count, events[0]), (11, 1, (cmd.schedule_id, 0)));
    let (tp, summary, count) = drain_hwsch_status_ring_events(&status_ring, tp, 23, &mut events);
    assert_eq!((tp, count, events[0]), (23, 1, (0x4901, 3)));
    assert_eq!(summary.cmd_err_count, 1);

    // Parse an RXDMA0 LOCAL_PKT buffer containing an 802.11 Probe Request (40 B incl. 4 B FCS)
    let mut rx_buf = [0u8; 512];
    rx_buf[rx_local_pkt_off::RX_MSDU_START_INFO1..rx_local_pkt_off::RX_MSDU_START_INFO1 + 4]
        .copy_from_slice(&40u32.to_le_bytes());
    rx_buf[rx_local_pkt_off::RX_MSDU_END_TSF..rx_local_pkt_off::RX_MSDU_END_TSF + 4]
        .copy_from_slice(&0x0011_2233u32.to_le_bytes());
    rx_buf[rx_local_pkt_off::RX_PKT_HDR_DEFAULT] = 0x40; // Probe Request (type=0, subtype=4)
    rx_buf[rx_local_pkt_off::RX_PKT_HDR_DEFAULT + 1] = 0x00;
    let parsed = parse_rxdma_local_pkt_buffer(&rx_buf, 40).expect("valid mgmt RX");
    assert_eq!(parsed.payload_offset, rx_local_pkt_off::RX_PKT_HDR_DEFAULT);
    assert_eq!(parsed.frame_len_no_fcs, 36); // 4B FCS stripped
    assert_eq!(parsed.frame_ctl, 0x0040);
    assert_eq!(parsed.tsf_l32, 0x0011_2233);

    // Reject FCS-error frames (`rx_attention.info1` +0x0c BIT(31))
    rx_buf[rx_local_pkt_off::RX_ATTENTION_INFO1..rx_local_pkt_off::RX_ATTENTION_INFO1 + 4]
        .copy_from_slice(&rx_local_pkt_off::FCS_ERR_BIT.to_le_bytes());
    assert!(parse_rxdma_local_pkt_buffer(&rx_buf, 40).is_none());
    assert_eq!(diagnose_rxdma_local_pkt_reject(&rx_buf, 40) >> 28, 0x2);

    // Real IPQ8074 Hawkeye `LOCAL_PKT` buffer (`HDR_OFF0 = 0x0114_00f4`, verified live `#365`):
    // - `+0x000c` (`rx_attention.info1`) has `BIT(24)` set (`ENCRYPT_REQUIRED`) and `BIT(31) = 0`
    // - `+0x0010` (`rx_attention` dword 2) & `+0x00f0` (`rx_mpdu_end` dword 2) have random non-zero
    //   metadata (`BIT(31)` / `BIT(19)` set) — MUST NOT trigger false FCS drop!
    // - `+0x001c` (`rx_msdu_start.info1`) has `msdu_len = 232` (incl. 4 B FCS)
    // - `+0x00f4` (`RX_HDR_STATUS`) holds non-zero header status metadata
    // - `+0x0114` (`msdu_payload[]`) starts with real 802.11 Beacon (`0x80 0x00`)
    let mut hk_buf = [0u8; 512];
    hk_buf[rx_local_pkt_off::RX_ATTENTION_INFO1..rx_local_pkt_off::RX_ATTENTION_INFO1 + 4]
        .copy_from_slice(&0x0100_0103u32.to_le_bytes()); // BIT(24) set, BIT(31)=0
    hk_buf[0x0010..0x0014].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    hk_buf[0x00f0..0x00f4].copy_from_slice(&0xffff_ffffu32.to_le_bytes());
    hk_buf[rx_local_pkt_off::RX_MSDU_START_INFO1..rx_local_pkt_off::RX_MSDU_START_INFO1 + 4]
        .copy_from_slice(&232u32.to_le_bytes());
    hk_buf[rx_local_pkt_off::RX_PKT_HDR_DEFAULT..rx_local_pkt_off::RX_PKT_HDR_DEFAULT + 4]
        .copy_from_slice(&0x0000_7012u32.to_le_bytes());
    hk_buf[rx_local_pkt_off::RX_PKT_HDR_ALT] = 0x80; // Beacon
    hk_buf[rx_local_pkt_off::RX_PKT_HDR_ALT + 1] = 0x00;
    hk_buf[rx_local_pkt_off::RX_PKT_HDR_ALT + 4..rx_local_pkt_off::RX_PKT_HDR_ALT + 10]
        .copy_from_slice(&[0xff; 6]);
    let parsed_hk =
        parse_rxdma_local_pkt_buffer(&hk_buf, 232).expect("valid Hawkeye +0x114 232B Beacon");
    assert_eq!(parsed_hk.payload_offset, rx_local_pkt_off::RX_PKT_HDR_ALT);
    assert_eq!(parsed_hk.frame_len_no_fcs, 228);
    assert_eq!(parsed_hk.frame_ctl, 0x0080);
    assert_eq!(diagnose_rxdma_local_pkt_reject(&hk_buf, 232), 0);
    // Also works when `msdu_len_hint == 0` via `+0x001c` fallback
    let parsed_hk_no_hint = parse_rxdma_local_pkt_buffer(&hk_buf, 0)
        .expect("valid Hawkeye +0x114 Beacon via +0x1c fallback");
    assert_eq!(parsed_hk_no_hint.frame_len_no_fcs, 228);

    // Non-management Data frame (`0x0808`) at `+0x0114` must be rejected with reason `0x4`
    hk_buf[rx_local_pkt_off::RX_PKT_HDR_ALT] = 0x08;
    hk_buf[rx_local_pkt_off::RX_PKT_HDR_ALT + 1] = 0x08;
    assert!(parse_rxdma_local_pkt_buffer(&hk_buf, 148).is_none());
    assert_eq!(
        diagnose_rxdma_local_pkt_reject(&hk_buf, 148),
        0x4094_0808 // reason=4, raw_len=148 (0x094), w_pkt=0x0808
    );
}

fn tagged_mgmt_rx_buffer() -> [u8; 512] {
    let mut buf = [0u8; 512];
    // Association request with the PPDU ID crossing 0x8000.
    for (offset, word) in [
        (0x08, 0x31a6u32),
        (0x0c, 0x8001_0010),
        (0x10, 0x0230_0141),
        (0x14, 0x8000_0402),
        (0x18, 0x1819e),
        (0x1c, 0x8001_2010),
        (0x7c, 0x81a2),
        (0x84, 112),
        (0x94, 40),
        (0x98, 0x1234_5678),
        (0xa0, 0x111a4),
        (0xe8, 0x21a0),
        (0xf0, 0x0220_0000),
    ] {
        buf[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
    }
    buf[0x118] = 2;
    buf
}

#[test]
fn ipq8074_tagged_management_rx_checks_completion_and_uses_msdu_start() {
    let buf = tagged_mgmt_rx_buffer();
    let frame = parse_rxdma_local_pkt_buffer(&buf, 0).unwrap();
    assert_eq!(frame.payload_offset, 0x114);
    assert_eq!(frame.frame_len_no_fcs, 108);
    assert_eq!(frame.rssi_dbm, -56);
    assert_eq!(frame.tsf_l32, 0x1234_5678);
    assert_eq!(parse_rxdma_local_pkt_buffer(&buf, 112), Some(frame));
    assert!(parse_rxdma_local_pkt_buffer(&buf, 113).is_none());
    for (offset, mask) in [(0x13, 0x80), (0x17, 0x80), (0xf2, 8), (0x12, 1), (0x7c, 2)] {
        let mut bad = buf;
        bad[offset] ^= mask;
        assert!(parse_rxdma_local_pkt_buffer(&bad, 112).is_none());
        assert_eq!(diagnose_rxdma_local_pkt_reject(&bad, 112) >> 28, 2);
    }
}

#[test]
fn tagged_rx_decodes_legacy_rates_without_interpreting_ht_as_ofdm() {
    let mut buf = tagged_mgmt_rx_buffer();
    for (packet_type, code, kbps) in [
        (0u32, 0u32, Some(48_000)),
        (0, 1, Some(24_000)),
        (0, 3, Some(6_000)),
        (0, 4, Some(54_000)),
        (0, 8, None),
        (1, 0, Some(11_000)),
        (1, 3, Some(1_000)),
        (1, 5, Some(5_500)),
        (1, 6, Some(2_000)),
        (1, 7, None),
        (2, 3, None),
    ] {
        let info3 = (code << 15) | (packet_type << 8) | 40;
        buf[0x94..0x98].copy_from_slice(&info3.to_le_bytes());
        let frame = parse_rxdma_local_pkt_buffer(&buf, 112).unwrap();
        assert_eq!(frame.legacy_rate_kbps, kbps);
        assert_eq!(frame.rssi_dbm, -56);
    }
}

#[test]
fn protected_management_rx_requires_hardware_authentication_and_the_current_ptk() {
    let sender = [2, 0, 0, 0, 0, 1];
    let mut buf = tagged_mgmt_rx_buffer();
    for (offset, value) in [
        (0x14, 0x8000_0002u32),
        (0x20, 17 << 16),
        (0x24, 0x0004_025f),
        (0x2c, 0x0403_0201),
        (0x30, 0x0605),
        (0x4c, 0x260),
        (0x54, 0x40c0),
        (0xf0, 0x0024_0000),
    ] {
        buf[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }
    let payload = 0x114;
    buf[payload..payload + 2].copy_from_slice(&0x40c0u16.to_le_bytes());
    buf[payload + 10..payload + 16].copy_from_slice(&sender);
    buf[payload + 24..payload + 32].copy_from_slice(&[1, 2, 0, 0x60, 3, 4, 5, 6]);

    for (cipher, len, hal) in [(4, 16, 6), (4, 32, 8), (9, 16, 9), (9, 32, 10)] {
        buf[0x28] = hal << 2;
        let frame = parse_rxdma_local_pkt_buffer(&buf, 112).unwrap();
        let protection = frame.protection.unwrap();
        assert_eq!(protection.sw_peer_id, 17);
        let mut peer = HwPeerEntry::new_open(sender, 1, 17, 16, 0);
        let key = [0xa5; 32];
        assert!(!protection.accept(&mut peer, 1, sender));
        assert!(peer.apply_linux_key(cipher, 1, true, &key[..len], [0; 8]));
        assert!(!protection.accept(&mut peer, 2, sender));
        assert!(!protection.accept(&mut peer, 1, [2; 6]));
        assert_eq!(peer.rx_pn, [0; 8]);
        assert!(protection.accept(&mut peer, 1, sender));
        assert_eq!(peer.rx_pn, [1, 2, 3, 4, 5, 6, 0, 0]);
        assert!(!protection.accept(&mut peer, 1, sender));
        assert!(peer.apply_linux_key(cipher, 1, true, &key[..len], [0; 8]));
        assert!(!protection.accept(&mut peer, 1, sender));
    }

    for (offset, bit) in [
        (0x12, 7),
        (0x15, 2),
        (0x1d, 5),
        (0x25, 1),
        (0x26, 2),
        (0x2c, 0),
        (0x4c, 6),
        (0x4d, 1),
        (0x54, 4),
        (0xf1, 4),
        (0xf2, 2),
        (0xf3, 1),
        (payload + 22, 0),
        (payload + 27, 5),
    ] {
        let mut bad = buf;
        bad[offset] ^= 1 << bit;
        assert!(
            parse_rxdma_local_pkt_buffer(&bad, 112).is_none(),
            "offset {offset:#x}"
        );
    }
}

#[test]
fn linux_rxdma_shadow_indices_drive_only_the_host_side_of_each_ring() {
    use ath11k_wcss_hw::ap_rx::HostRxRings;
    use ath11k_wcss_hw::umac_lmac_hw::HttSringSetupParams;

    let rx = RxdmaController::new(WmacId::Wmac2);
    let mut io = MockRegIo::new();
    let mut host = HostRxRings::new();
    let mut setup = [0u8; 52];
    setup[..4].copy_from_slice(&[0x0b, 2, 0, 1]);
    setup[12..16].copy_from_slice(&0x0202_2000u32.to_le_bytes());
    let mut params = HttSringSetupParams::parse(&setup).unwrap();
    params.head_off32_remote_paddr = 0x5100_003c;
    params.tail_off32_remote_paddr = 0x5200_003c;
    let kind = rx.setup_ring_from_htt(&mut io, &params).unwrap();
    host.bind(&rx, kind, &params);
    let (hp, tp) = rx.ring_r2_hp_tp(kind);
    io.preload(tp, 10);
    io.preload(0x5100_003c, 8190);
    host.sync(&mut io);
    assert_eq!(io.read32(hp), 8190);
    assert_eq!(io.read32(tp), 10);

    for index in [8192, 7, u32::MAX] {
        io.preload(0x5100_003c, index);
        host.sync(&mut io);
        assert_eq!(io.read32(hp), 8190);
    }
    io.preload(0x5100_003c, 0);
    host.sync(&mut io);
    assert_eq!(io.read32(hp), 0);

    params.ring_type = 0;
    params.ring_id = 7;
    params.entry_size_dwords = 8;
    params.head_off32_remote_paddr = 0x5200_0040;
    params.tail_off32_remote_paddr = 0x5100_0040;
    let kind = rx.setup_ring_from_htt(&mut io, &params).unwrap();
    host.bind(&rx, kind, &params);
    let (dst_hp, dst_tp) = rx.ring_r2_hp_tp(kind);
    io.preload(dst_hp, 48);
    io.preload(0x5100_0040, 24);
    host.sync(&mut io);
    assert_eq!(io.read32(dst_hp), 48);
    assert_eq!(io.read32(dst_tp), 24);

    params.tail_off32_remote_paddr = 0x4b95_7000;
    host.bind(&rx, kind, &params);
    io.preload(0x5100_0040, 40);
    io.preload(0x4b95_7000, 16);
    host.sync(&mut io);
    assert_eq!(io.read32(dst_tp), 24);
}

#[test]
fn ipq8074_rx_links_share_memory_and_cross_wire_hardware_pointers() {
    use ath11k_wcss_hw::ap_rx;
    use ath11k_wcss_hw::srng_hw::{reo, wbm};

    let mut io = MockRegIo::new();
    ap_rx::init_common(&mut io);
    ap_rx::init_mac(&mut io, WmacId::Wmac0);
    let mac0 = WmacId::Wmac0.phys_base();
    let mac2 = WmacId::Wmac2.phys_base();
    let first_rx_tail = mac0 + 0x8034;
    io.write32(first_rx_tail, 24);
    io.write32(mac2 + 0x63c4, 6);
    io.write32(mac2 + 0x60e0, 0x6111_2000);
    ap_rx::init_mac(&mut io, WmacId::Wmac2);
    assert_eq!(io.read32(first_rx_tail), 24);
    assert_eq!(io.read32(mac2 + 0x63c4), 2);
    assert_eq!(io.read32(mac2 + 0x60e0), 0x6111_2000);
    assert_eq!(io.read32(wbm::BASE + 4), 0xa4);
    assert_eq!(io.read32(wbm::BASE + 0xc), 0x52);
    assert_eq!(io.read32(reo::BASE) & 0x0000_0f00, 0x0d00);

    let pairs = [
        (
            wbm::BASE + 0x5f8,
            wbm::BASE + 0x3078,
            reo::BASE + 0x13c,
            reo::BASE + 0x3018,
            2,
        ),
        (
            reo::BASE + 0x4ac,
            reo::BASE + 0x3068,
            wbm::BASE + 0x180,
            wbm::BASE + 0x3010,
            8,
        ),
        (
            wbm::BASE + 0x700,
            wbm::BASE + 0x3090,
            mac0 + 0x61ac,
            mac0 + 0x8020,
            2,
        ),
        (
            mac0 + 0x6264,
            mac0 + 0x8030,
            reo::BASE + 0x34,
            reo::BASE + 0x3000,
            8,
        ),
        (
            mac0 + 0x636c,
            mac0 + 0x8048,
            wbm::BASE + 0x288,
            wbm::BASE + 0x3028,
            8,
        ),
        (
            wbm::BASE + 0x7b0,
            wbm::BASE + 0x30a0,
            mac2 + 0x61ac,
            mac2 + 0x8020,
            2,
        ),
        (
            mac2 + 0x6264,
            mac2 + 0x8030,
            reo::BASE + 0xe4,
            reo::BASE + 0x3010,
            8,
        ),
        (
            mac2 + 0x636c,
            mac2 + 0x8048,
            wbm::BASE + 0x338,
            wbm::BASE + 0x3038,
            8,
        ),
    ];
    let mut end = ap_rx::RINGS_BASE;
    for (producer, hp, consumer, remote_hp, words) in pairs {
        assert_eq!(io.read32(producer + 0x14), remote_hp - 0x0c00_0000);
        assert_eq!(io.read32(producer + 0x18), 0x10);
        assert_eq!(io.read32(consumer + 0x1c), hp + 4 - 0x0c00_0000);
        assert_eq!(io.read32(consumer + 0x20), 0x10);
        assert_eq!(io.read32(producer), io.read32(consumer));
        assert_eq!(io.read32(producer + 4), io.read32(consumer + 4));
        assert_eq!(io.read32(producer + 8), words);
        assert_eq!(io.read32(consumer + 8), words);
        assert_ne!(io.read32(producer + 0x10) & 0x40, 0);
        assert_ne!(io.read32(consumer + 0x10) & 0x40, 0);
        let size = io.read32(producer + 4) >> 8;
        assert!(size > words && size.is_multiple_of(words));
        assert!(io.read32(producer) >= end);
        end = io.read32(producer) + size * 4;
    }
    assert_eq!(end, ap_rx::RINGS_END);
}

#[test]
fn linux_rx_layout_survives_monitor_setup_and_fw_management_arm() {
    use ath11k_wcss_hw::umac_lmac_hw::HttRxRingSelectionCfg;

    let mut io = MockRegIo::new();
    let rx = RxdmaController::new(WmacId::Wmac2);
    let mac = WmacId::Wmac2.phys_base();
    io.write32(mac + 0x15004, 0x00ff_ffff);
    rx.configure_host_links(&mut io);
    rx.enable_rxdma0_local_fw_rx(&mut io, 1536);
    let mut raw = [0u8; 28];
    raw[0] = 0x0c;
    raw[1] = 2;
    raw[2] = 1;
    raw[4..6].copy_from_slice(&1024u16.to_le_bytes());
    raw[24] = 0x01;
    let monitor = HttRxRingSelectionCfg::parse(&raw).unwrap();
    rx.apply_rx_ring_selection_cfg(&mut io, &monitor);
    assert_eq!(io.read32(mac + 0x15060), 0xbf);
    assert_eq!(io.read32(mac + 0x6138), 2048);
    assert_eq!(io.read32(mac + 0x6140), 0x0180_0100);
    assert_eq!(io.read32(mac + 0x6144), 0x00e4_0080);
    assert_eq!(io.read32(mac + 0x6148), 0x58);
    assert_eq!(io.read32(mac + 0x614c), 0x48);
    assert_eq!(io.read32(mac + 0x60c8), 1536);
    assert_eq!(io.read32(mac + 0x15004) & 0xfff, 0xfff);
    assert!(!io.was_written(mac + 0x6434));
    raw[2] = 0;
    raw[3] = 4;
    assert!(HttRxRingSelectionCfg::parse(&raw).is_none());
}

#[test]
fn stage_d_dynamic_rxole_fp_data_routing_and_full_htt_sring_decode() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        pdev_thermal, HttPpduStatsIndHeader, HttSringSetupParams, HttSringTarget,
        MacAssocPeerRouter, UmacSringController, UmacSringTarget,
    };

    // 1. Dynamic peer-counted RXOLE FP Data routing (0 -> 1 -> 2 -> 1 -> 0).
    let mut io = MockRegIo::new();
    let rxpcu = RxPcuController::new(WmacId::Wmac2);
    rxpcu.enable_nss_safe_fw_mgmt_rx(&mut io, 0x0f);
    assert_eq!(
        io.read32(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
        0xffff_ffff
    );
    assert!(!rxpcu.read_rxole_fp_data_routing_enabled(&io));

    let mut router = MacAssocPeerRouter::new(WmacId::Wmac2);
    assert!(router.on_peer_assoc(&mut io));
    assert_eq!(router.assoc_peer_count(), 1);
    assert!(router.is_fp_data_enabled());
    assert!(rxpcu.read_rxole_fp_data_routing_enabled(&io));
    assert_eq!(
        io.read32(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
        0xffff_efbe
    );
    assert_eq!(
        io.read32(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_BUF_SEL_OFF)),
        0x0000_30c3
    );
    // Mgmt slots & CTRL DROP & host-owned REO/RXPCU filters remain completely intact!
    assert_eq!(
        io.read32(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_MGMT_RING_SEL0_OFF)),
        RxPcuController::RXOLE_MGMT_RING_FW_WORD
    );
    assert_eq!(
        io.read32(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_CTRL_RING_SEL0_OFF)),
        0xffff_ffff
    );
    assert!(!io.was_written(rxpcu.wmac_reg(RxPcuController::RXPCU_TLV_EN0_WMAC_OFF)));

    assert!(!router.on_peer_assoc(&mut io)); // 1 -> 2 stays enabled
    assert_eq!(router.assoc_peer_count(), 2);
    assert!(!router.on_peer_delete(&mut io)); // 2 -> 1 stays enabled
    assert_eq!(router.assoc_peer_count(), 1);
    assert!(rxpcu.read_rxole_fp_data_routing_enabled(&io));
    assert!(router.on_peer_delete(&mut io)); // 1 -> 0 restores Mgmt-only DROP-all
    assert_eq!(router.assoc_peer_count(), 0);
    assert!(!router.is_fp_data_enabled());
    assert!(!rxpcu.read_rxole_fp_data_routing_enabled(&io));
    assert_eq!(
        io.read32(rxpcu.wmac_reg(RxPcuController::WMAC_RXOLE_DATA_RING_SEL_OFF)),
        0xffff_ffff
    );

    // 2. Verify Linux `ath11k` `enum htt_srng_ring_type` + `enum htt_srng_ring_id` decode
    //    never clobbers `RemotePktBuf` (`+0x00e0`) or `RXDMA0 +0x0208`.
    assert_eq!(
        RxdmaRingKind::from_htt_setup(1, 0),
        Some(RxdmaRingKind::RemotePktBuf)
    );
    assert_eq!(
        RxdmaRingKind::from_htt_setup(1, 1),
        Some(RxdmaRingKind::MonitorStatus)
    );
    assert_eq!(
        RxdmaRingKind::from_htt_setup(1, 2),
        Some(RxdmaRingKind::MonitorPktBuf)
    );
    assert_eq!(
        RxdmaRingKind::from_htt_setup(0, 4),
        Some(RxdmaRingKind::MonitorDest)
    );
    assert_eq!(
        RxdmaRingKind::from_htt_setup(0, 7),
        Some(RxdmaRingKind::HostDest)
    );

    // 3. Verify full UMAC `SW2TCL1`, `REO2SW1`, `WBM2SW0` encode/parse + MMIO wiring.
    let mut umac_io = MockRegIo::new();
    umac_io.preload(ReoController::reg(reo_reg::GEN_ENABLE), 0x0000_000c);
    let sw2tcl1_params = HttSringSetupParams {
        pdev_id: 0,
        ring_type: UmacSringTarget::HAL_TCL_DATA,
        ring_id: 0,
        base_paddr: 0x0000_0001_4b95_8000,
        ring_size_dwords: 4096,
        entry_size_dwords: 8,
        ring_misc_cfg: 0x02,
        head_off32_remote_paddr: 0x0000_0000_4b96_0100,
        tail_off32_remote_paddr: 0x0000_0000_4b96_0108,
        msi_paddr: 0,
        msi_data: 0,
        intr_timer_thres_us: 64,
        intr_batch_cntr_thres: 8,
        low_threshold: 32,
        ring_misc_cfg_2: 0,
    };
    let wire = sw2tcl1_params.encode();
    let decoded = HttSringSetupParams::parse(&wire).expect("roundtrip 52B SRING_SETUP");
    assert_eq!(decoded, sw2tcl1_params);
    assert_eq!(
        decoded.resolve_target(),
        Some(HttSringTarget::Umac(UmacSringTarget::Sw2Tcl(0)))
    );
    let mmio = UmacSringController
        .setup_ring_from_htt(&mut umac_io, UmacSringTarget::Sw2Tcl(0), &decoded)
        .expect("SW2TCL1 setup");
    assert_eq!(mmio.r0_base_lsb_phys(), 0x0ca4_4510);
    assert_eq!(umac_io.read32(0x0ca4_4510), 0x4b95_8000);
    assert_eq!(umac_io.read32(0x0ca4_4514), 0x0010_0001);
    assert_eq!(umac_io.read32(0x0ca4_4518), 8);
    assert_eq!(umac_io.read32(0x0ca4_452c), 0x4b96_0108); // SRC TP writeback
    assert_eq!(umac_io.read32(0x0ca4_4540), 0x0040_0008); // timer and batch
    assert_eq!(umac_io.read32(0x0ca4_4544), 32); // low_threshold
    assert!(UmacSringTarget::from_hal_ring(UmacSringTarget::HAL_TCL_DATA, 3).is_none());

    // 4. Verify HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1d) and thermal safety helper.
    let ppdu_hdr = HttPpduStatsIndHeader {
        pdev_id: 2,
        payload_size: 32,
        ppdu_id: 0x1234_5678,
        timestamp_us: 0x9abc_def0,
    };
    let raw_ppdu = ppdu_hdr.encode();
    assert_eq!(HttPpduStatsIndHeader::parse(&raw_ppdu), Some(ppdu_hdr));
    assert!(pdev_thermal::is_within_safe_tx_limit(
        pdev_thermal::DEFAULT_BASELINE_TEMP_C
    ));
    assert!(!pdev_thermal::is_within_safe_tx_limit(
        pdev_thermal::SAFE_TX_MAX_TEMP_C
    ));
}

#[test]
fn coupled_rx_requires_invalid_cca_and_no_progress() {
    use ath11k_wcss_hw::umac_lmac_hw::CoupledRxWatchdog;

    let mut guard = CoupledRxWatchdog::new();
    let invalid = 0x8080_8000;
    assert!(!guard.needs_restart(0, 0, 0, invalid));
    assert!(!guard.needs_restart(200_000, 0, 0, invalid));
    assert!(!guard.needs_restart(210_000, 7, 5, invalid));
    assert!(!guard.needs_restart(360_000, 8, 5, invalid));
    assert!(!guard.needs_restart(510_000, 8, 6, invalid));
    assert!(!guard.needs_restart(660_000, 8, 6, 0x9898_9800));
    assert!(!guard.needs_restart(820_000, 8, 6, invalid));
    assert!(!guard.needs_restart(969_999, 8, 6, invalid));
    assert!(guard.needs_restart(970_000, 8, 6, invalid));
    assert!(!guard.needs_restart(970_001, 8, 6, invalid));
}

#[test]
fn coupled_rx_timeout_survives_mib_wrap() {
    use ath11k_wcss_hw::umac_lmac_hw::CoupledRxWatchdog;

    let mut guard = CoupledRxWatchdog::new();
    let invalid = 0x8080_8000;
    assert!(!guard.needs_restart(u32::MAX - 99_999, 0, 1, invalid));
    assert!(!guard.needs_restart(49_999, 0, 1, invalid));
    assert!(guard.needs_restart(50_000, 0, 1, invalid));
}

#[test]
fn coupled_rx_distinguishes_a_latched_primary_from_live_rssi() {
    use ath11k_wcss_hw::umac_lmac_hw::CoupledRxWatchdog;

    let mut guard = CoupledRxWatchdog::new();
    assert!(!guard.needs_restart(0, 7, 5, 0x8080_8000));
    assert!(!guard.needs_restart(150_000, 7, 5, 0x8080_ce00));
    assert!(!guard.needs_restart(300_000, 7, 5, 0x8080_cf00));
    assert!(guard.needs_restart(450_000, 7, 5, 0x8080_cf00));
    assert!(!guard.needs_restart(600_000, 7, 5, 0x9898_9800));
    assert!(!guard.needs_restart(750_000, 7, 5, 0x9898_9800));
}

#[test]
fn coupled_rx_times_out_a_frozen_multilane_sample_only_after_one_second() {
    use ath11k_wcss_hw::umac_lmac_hw::CoupledRxWatchdog;

    let mut guard = CoupledRxWatchdog::new();
    let latched = 0xf3ce_cd00;
    assert!(!guard.needs_restart(0, 1, 4, latched));
    assert!(!guard.needs_restart(999_999, 1, 4, latched));
    assert!(!guard.needs_restart(1_000_000, 2, 4, latched));
    assert!(!guard.needs_restart(2_000_000, 2, 5, latched));
    assert!(!guard.needs_restart(3_000_000, 2, 5, 0xf4ce_cd00));
    assert!(!guard.needs_restart(4_000_000, 2, 5, latched));
    assert!(guard.needs_restart(5_000_000, 2, 5, latched));
}

#[test]
fn pmf_igtk_keys_are_accepted_without_corrupting_gtk_slots() {
    use ath11k_wcss_hw::umac_lmac_hw::HwIgtkEntry;

    let mut gtk = HwPeerEntry::new_open([2; 6], 1, 7, 7, 7);
    assert!(gtk.apply_linux_key(4, 1, false, &[0x11; 16], [0; 8]));
    let snapshot = gtk;

    // Group IGTK (key_id 4/5) with BIP-CMAC-128/256 (cipher 7) and BIP-GMAC-128/256 (cipher 10).
    for (cipher, len) in [(7, 16), (7, 32), (10, 16), (10, 32)] {
        assert!(HwCipherType::is_bip_linux_wmi(cipher, len));
        for key_id in [4u8, 5u8] {
            assert!(gtk.apply_linux_key(cipher, key_id, false, &[0xaa; 32][..len], [0; 8]));
            assert_eq!(gtk, snapshot);
            // Deleting IGTK must also leave GTK slots untouched.
            assert!(gtk.apply_linux_key(0, key_id, false, &[], [0; 8]));
            assert_eq!(gtk, snapshot);
            // Pairwise key_id 4/5 or wrong cipher/length must be rejected.
            assert!(!gtk.apply_linux_key(cipher, key_id, true, &[0xaa; 32][..len], [0; 8]));
            assert!(!gtk.apply_linux_key(4, key_id, false, &[0xaa; 16], [0; 8]));
            assert!(!gtk.apply_linux_key(cipher, key_id, false, &[0xaa; 15], [0; 8]));
        }
    }
    // key_id > 5 remains rejected.
    assert!(!gtk.apply_linux_key(7, 6, false, &[0xaa; 16], [0; 8]));
    assert_eq!(gtk, snapshot);

    // Dedicated HwIgtkEntry storage tracks IGTK install & delete cleanly.
    let mut igtk = HwIgtkEntry::zeroed();
    assert!(igtk.apply_linux_igtk(1, 7, 4, false, &[0x5c; 16], [9, 8, 7, 6, 5, 4, 0, 0]));
    assert!(igtk.valid);
    assert_eq!(igtk.vdev_id, 1);
    assert_eq!(igtk.key_id, 4);
    assert_eq!(igtk.cipher, 7);
    assert_eq!(igtk.key_len, 16);
    assert_eq!(&igtk.key[..16], &[0x5c; 16]);
    assert_eq!(igtk.ipn, [9, 8, 7, 6, 5, 4]);
    // Deleting the other slot (key_id 5) keeps slot 4 intact.
    assert!(igtk.apply_linux_igtk(1, 0, 5, false, &[], [0; 8]));
    assert!(igtk.valid);
    // Deleting slot 4 clears the entry.
    assert!(igtk.apply_linux_igtk(1, 0, 4, false, &[], [0; 8]));
    assert_eq!(igtk, HwIgtkEntry::zeroed());
}

#[test]
fn legacy_2g_ofdm_and_cck_rates_and_fallback_series_encode_exact_pdg_fields() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx_with_rate, LegacyRateSeries, LegacyTxRate, PpduPktType,
        TxRateAttempt,
    };

    // Verify all 12 standard IEEE 0.5 Mbps rate bytes and kbps round-trips.
    let cases = [
        (
            0x82u8,
            1_000u32,
            LegacyTxRate::Cck1M,
            PpduPktType::Dot11b,
            3u8,
        ),
        (0x84, 2_000, LegacyTxRate::Cck2M, PpduPktType::Dot11b, 2),
        (0x8b, 5_500, LegacyTxRate::Cck5_5M, PpduPktType::Dot11b, 1),
        (0x96, 11_000, LegacyTxRate::Cck11M, PpduPktType::Dot11b, 0),
        (0x8c, 6_000, LegacyTxRate::Ofdm6M, PpduPktType::Dot11a, 3),
        (0x12, 9_000, LegacyTxRate::Ofdm9M, PpduPktType::Dot11a, 7),
        (0x98, 12_000, LegacyTxRate::Ofdm12M, PpduPktType::Dot11a, 2),
        (0x24, 18_000, LegacyTxRate::Ofdm18M, PpduPktType::Dot11a, 6),
        (0xb0, 24_000, LegacyTxRate::Ofdm24M, PpduPktType::Dot11a, 1),
        (0x48, 36_000, LegacyTxRate::Ofdm36M, PpduPktType::Dot11a, 5),
        (0x60, 48_000, LegacyTxRate::Ofdm48M, PpduPktType::Dot11a, 0),
        (0x6c, 54_000, LegacyTxRate::Ofdm54M, PpduPktType::Dot11a, 4),
    ];
    for (ieee, kbps, rate, pkt, code) in cases {
        assert_eq!(LegacyTxRate::from_ieee_rate_500kbps(ieee), Some(rate));
        assert_eq!(LegacyTxRate::from_kbps(kbps), Some(rate));
        assert_eq!(rate.kbps(), kbps);
        assert_eq!(rate.pkt_type(), pkt);
        assert_eq!(rate.hw_rate_code(), code);
        assert!(rate.is_valid_for_band(false));
        assert_eq!(rate.is_valid_for_band(true), pkt == PpduPktType::Dot11a);
    }

    // Verify 2.4 GHz OFDM -> CCK fallback series.
    let series = LegacyRateSeries::for_2g_ofdm(LegacyTxRate::Ofdm54M);
    assert_eq!(series.len(), 4);
    assert_eq!(
        series.stage(0),
        Some(TxRateAttempt::new(LegacyTxRate::Ofdm54M, 2))
    );
    assert_eq!(
        series.stage(1),
        Some(TxRateAttempt::new(LegacyTxRate::Ofdm24M, 2))
    );
    assert_eq!(
        series.stage(2),
        Some(TxRateAttempt::new(LegacyTxRate::Ofdm6M, 2))
    );
    assert_eq!(
        series.stage(3),
        Some(TxRateAttempt::new(LegacyTxRate::Cck2M, 2))
    );
    assert_eq!(series.stage(4), None);

    // Verify explicit 2.4 GHz 54 Mbps OFDM TX TLV encoding and retry count.
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let params = HwschTxFrameParams {
        tlv_base_paddr: 0x4b96_a000,
        frame_paddr: 0x4b96_0000,
        frame_len_no_fcs: 1400,
        ppdu_id: 9,
        ring_idx: 9,
        mac_id: 1,
        vdev_id: 1,
        is_5ghz: false,
        is_beacon: false,
        no_ack: false,
        frame_ctl: 0x0288,
        seq_num: 100,
        ra_mac: [2; 6],
        ta_mac: [1; 6],
        tx_chain_mask: 1,
        tx_power_half_dbm: 20,
    };
    let cmd = build_hwsch_cmd_type2_tx_with_rate(
        &mut tlv_buf,
        &params,
        TxRateAttempt::new(LegacyTxRate::Ofdm54M, 4),
    )
    .expect("2.4 GHz 11g 54M OFDM TX");
    let word = |off: usize| u32::from_le_bytes(tlv_buf[off..off + 4].try_into().unwrap());
    assert_eq!((cmd.flags0 >> 25) & 0xf, 4);
    assert_eq!(word(0x0e4), 1 << 1); // pkt_type = 0 (OFDM), chain_mask = 1
    assert_eq!(word(0x124), 1 << 4); // stock 0x4b4307c0[4]: 24M OFDM mandatory response for 54M OFDM
    assert_eq!((word(0x06c) >> 4) & 0x07, 0);
    assert_eq!((word(0x06c) >> 8) & 0x0f, 4);
    assert_eq!((word(0x198) >> 10) & 0x0f, 1); // 24M OFDM mandatory response rate
    assert_eq!(word(0x260), 0x0004_0004);

    // Broadcast/no_ack forces 0 retries even if attempt specifies retries.
    let bcast = HwschTxFrameParams {
        no_ack: true,
        ra_mac: [0xff; 6],
        ..params
    };
    let bcast_cmd = build_hwsch_cmd_type2_tx_with_rate(
        &mut tlv_buf,
        &bcast,
        TxRateAttempt::new(LegacyTxRate::Ofdm6M, 7),
    )
    .unwrap();
    assert_eq!((bcast_cmd.flags0 >> 25) & 0xf, 0);

    // 5 GHz rejects 11b CCK rate.
    let params_5g = HwschTxFrameParams {
        is_5ghz: true,
        mac_id: 0,
        ..params
    };
    assert!(build_hwsch_cmd_type2_tx_with_rate(
        &mut tlv_buf,
        &params_5g,
        TxRateAttempt::new(LegacyTxRate::Cck11M, 2),
    )
    .is_err());
}

#[test]
fn ht20_1ss_mcs0_to_mcs7_pdg_tlvs_and_fallback_series_encode_exact_fields() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx_with_tx_rate, HtRateSeries, HtTxRate, LegacyTxRate, TxRate,
        TxRateSpec,
    };

    assert!(HtTxRate::new(16, false, false).is_none());
    let lgi_kbps = [
        6_500, 13_000, 19_500, 26_000, 39_000, 52_000, 58_500, 65_000,
    ];
    let sgi_kbps = [
        7_200, 14_400, 21_700, 28_900, 43_300, 57_800, 65_000, 72_200,
    ];
    for mcs in 0u8..=7 {
        let lgi = HtTxRate::new(mcs, false, false).unwrap();
        let sgi = HtTxRate::new(mcs, true, true).unwrap();
        assert_eq!(lgi.mcs(), mcs);
        assert_eq!(lgi.nss(), 1);
        assert_eq!(lgi.pkt_type(), PpduPktType::Dot11nHt);
        assert_eq!(lgi.hw_rate_code(), mcs);
        assert_eq!(lgi.kbps(), lgi_kbps[mcs as usize]);
        assert_eq!(sgi.kbps(), sgi_kbps[mcs as usize]);
        assert!(sgi.estimated_ppdu_us(1500) <= lgi.estimated_ppdu_us(1500));
        assert!(TxRate::Ht20(lgi).is_valid_for_band(false));
        assert!(TxRate::Ht20(lgi).is_valid_for_band(true));
    }
    assert_eq!(
        TxRate::Ht20(HtTxRate::mcs0()).fallback(false),
        Some(TxRate::Legacy(LegacyTxRate::Ofdm6M))
    );

    let series = HtRateSeries::for_2g_ht20(HtTxRate::mcs7().with_short_gi(true));
    assert_eq!(series.len(), 4);
    assert_eq!(
        series.stage(0),
        Some(TxRateSpec::ht20(HtTxRate::mcs7().with_short_gi(true), 2))
    );
    assert_eq!(series.stage(1), Some(TxRateSpec::ht20(HtTxRate::mcs4(), 2)));
    assert_eq!(series.stage(2), Some(TxRateSpec::ht20(HtTxRate::mcs1(), 2)));
    assert_eq!(
        series.stage(3),
        Some(TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2))
    );

    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let params = HwschTxFrameParams {
        tlv_base_paddr: 0x4b96_a000,
        frame_paddr: 0x4b96_0000,
        frame_len_no_fcs: 1480,
        ppdu_id: 21,
        ring_idx: 9,
        mac_id: 1,
        vdev_id: 1,
        is_5ghz: false,
        is_beacon: false,
        no_ack: false,
        frame_ctl: 0x0288,
        seq_num: 42,
        ra_mac: [2; 6],
        ta_mac: [1; 6],
        tx_chain_mask: 1,
        tx_power_half_dbm: 20,
    };
    let word = |buf: &[u8], off: usize| u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());

    // HT20 MCS 7, Short GI, LDPC on 2.4 GHz (1-chain, 10 dBm = 20 half-dBm).
    let mcs7_sgi_ldpc = HtTxRate::mcs7().with_short_gi(true).with_ldpc(true);
    let cmd = build_hwsch_cmd_type2_tx_with_tx_rate(
        &mut tlv_buf,
        &params,
        TxRateSpec::ht20(mcs7_sgi_ldpc, 5),
    )
    .expect("2.4 GHz HT20 MCS7 SGI LDPC");
    assert_eq!((cmd.flags0 >> 25) & 0xf, 5);
    // Protection entry stays legacy 6 Mbps OFDM (`pkt_type=0, rate_code=3`).
    assert_eq!((word(&tlv_buf, 0x06c) >> 4) & 0x07, 0);
    assert_eq!((word(&tlv_buf, 0x06c) >> 8) & 0x0f, 3);
    // Data entry encodes `pkt_type=2 (Dot11nHt)`, `bit[29]=1 (HT mixed)`, `bit[30]=1 (LDPC)`, `chain_mask=1`.
    assert_eq!(
        word(&tlv_buf, 0x0e4),
        (1 << 30) | (1 << 29) | (2 << 25) | (1 << 1)
    );
    // `+0x0e8`: bit[0]=1, bit[1]=1 (SGI), tpc=20<<3, chain_mask=1<<19.
    assert_eq!(word(&tlv_buf, 0x0e8), 1 | (1 << 1) | (20 << 3) | (1 << 19));
    // Stock 0x4b430ab0[7]: HT20 MCS 7 expects 24 Mbps OFDM ACK (`pkt_type=0, rate_code=1`).
    assert_eq!(word(&tlv_buf, 0x124), 1 << 4);
    assert_eq!(word(&tlv_buf, 0x18c), 1 << 1);
    assert_eq!((word(&tlv_buf, 0x198) >> 10) & 0x0f, 1);
    assert_eq!(word(&tlv_buf, 0x260), 0x0007_0007);
    assert_eq!(word(&tlv_buf, 0x264), 1 << 12); // BW20 SGI
    assert_eq!(word(&tlv_buf, 0x268), 1 << 2); // BW20 LDPC

    // HT20 MCS 0, Long GI, BCC clears SGI and LDPC bits while keeping HT mixed-mode bit[29].
    build_hwsch_cmd_type2_tx_with_tx_rate(
        &mut tlv_buf,
        &params,
        TxRateSpec::ht20(HtTxRate::mcs0(), 3),
    )
    .expect("2.4 GHz HT20 MCS0 LGI BCC");
    assert_eq!(word(&tlv_buf, 0x0e4), (1 << 29) | (2 << 25) | (1 << 1));
    assert_eq!(word(&tlv_buf, 0x0e8), 1 | (20 << 3) | (1 << 19));
    // Stock 0x4b430ab0[0]: HT20 MCS 0 expects 6 Mbps OFDM ACK (`pkt_type=0, rate_code=3`).
    assert_eq!(word(&tlv_buf, 0x124), 3 << 4);
    assert_eq!(word(&tlv_buf, 0x18c), 1 << 1);
    assert_eq!((word(&tlv_buf, 0x198) >> 10) & 0x0f, 3);
    assert_eq!(word(&tlv_buf, 0x260), 0);
    assert_eq!(word(&tlv_buf, 0x264), 0);
    assert_eq!(word(&tlv_buf, 0x268), 0);

    // Beacons must reject HT rates (802.11 mandates legacy rates for beacons).
    let beacon = HwschTxFrameParams {
        is_beacon: true,
        no_ack: true,
        frame_ctl: 0x0080,
        ..params
    };
    assert!(build_hwsch_cmd_type2_tx_with_tx_rate(
        &mut tlv_buf,
        &beacon,
        TxRateSpec::ht20(HtTxRate::mcs0(), 0),
    )
    .is_err());
}

#[test]
fn ampdu_cmd_type2_encodes_1_2_and_6_mpdus_with_ba64_and_wraps_seq() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_local_ampdu_tx_with_tx_rate, decode_hw_tlv_header, HtTxRate, LegacyTxRate,
        TxRateSpec, HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS, HWSCH_CMD_TYPE2_MSDU_LINK_OFF,
        PCU_RESPONSE_TYPE_BA_64BIT,
    };

    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    let params = HwschTxFrameParams {
        tlv_base_paddr: 0x4b96_a000,
        frame_paddr: 0x4b96_0000,
        frame_len_no_fcs: 140,
        ppdu_id: 33,
        ring_idx: 9,
        mac_id: 1,
        vdev_id: 1,
        is_5ghz: false,
        is_beacon: false,
        no_ack: false,
        frame_ctl: 0x0288,
        seq_num: 4094,
        ra_mac: [2; 6],
        ta_mac: [1; 6],
        tx_chain_mask: 1,
        tx_power_half_dbm: 20,
    };
    let spec = TxRateSpec::ht20(HtTxRate::mcs5(), 4);
    let word = |buf: &[u8], off: usize| u32::from_le_bytes(buf[off..off + 4].try_into().unwrap());
    let all_mpdus: [(u32, u16); HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS] = [
        (0x4b96_0000, 140),
        (0x4b96_0100, 141),
        (0x4b96_0200, 142),
        (0x4b96_0300, 143),
        (0x4b96_0400, 512),
        (0x4b96_0800, 1480),
    ];

    for count in [1usize, 2, 6] {
        let mpdus = &all_mpdus[..count];
        let cmd = build_local_ampdu_tx_with_tx_rate(&mut tlv_buf, &params, mpdus, Some(spec))
            .expect("valid HT20 A-MPDU");
        assert_eq!((cmd.flags0 >> 25) & 0xf, 4);
        assert_eq!(word(&tlv_buf, 0x17c), PCU_RESPONSE_TYPE_BA_64BIT << 3);
        assert_eq!(word(&tlv_buf, 0x25c), 0x0640_0000 | (count as u32));

        let mut expected_bytes = 0u32;
        for (i, &(_, len)) in mpdus.iter().enumerate() {
            let with_fcs = u32::from(len) + 4;
            expected_bytes += if i + 1 < count {
                4 + ((with_fcs + 3) & !3)
            } else {
                4 + with_fcs
            };
        }
        assert_eq!(word(&tlv_buf, 0x250), expected_bytes);
        assert_eq!(word(&tlv_buf, 0x254), expected_bytes);

        let link_paddr = params.tlv_base_paddr as u32 + HWSCH_CMD_TYPE2_MSDU_LINK_OFF as u32;
        for (slot, &(paddr, len)) in mpdus.iter().enumerate() {
            let off = 0x3bc + slot * 24;
            assert_eq!(decode_hw_tlv_header(word(&tlv_buf, off)), (0x096, 20, 0));
            assert_eq!(word(&tlv_buf, off + 0x04), link_paddr);
            assert_eq!(word(&tlv_buf, off + 0x08), 0);
            let seq = (u32::from(params.seq_num) + slot as u32) & 0x0fff;
            let expected_w2 =
                (slot as u32) | ((u32::from(len) + 4) << 4) | (seq << 18) | (1u32 << 30);
            assert_eq!(word(&tlv_buf, off + 0x0c), expected_w2);
            assert_eq!(word(&tlv_buf, off + 0x14), 1u32 << 16);

            let entry = HWSCH_CMD_TYPE2_MSDU_LINK_OFF + 0x08 + slot * 16;
            assert_eq!(word(&tlv_buf, entry), paddr);
            assert_eq!(word(&tlv_buf, entry + 0x04), 0);
            assert_eq!(word(&tlv_buf, entry + 0x08), 1 << 29);
            assert_eq!(word(&tlv_buf, entry + 0x0c), (u32::from(len) << 3) | 2);
        }

        if count < 6 {
            let dummy_off = 0x3bc + count * 24;
            let expected_dummy_len = ((6 - count) * 24 - 4) as u16;
            assert_eq!(
                decode_hw_tlv_header(word(&tlv_buf, dummy_off)),
                (0x06d, expected_dummy_len, 0)
            );
        }
        assert_eq!(decode_hw_tlv_header(word(&tlv_buf, 0x44c)), (0x117, 0, 0));
        assert_eq!(word(&tlv_buf, 0x454), 4094);
        assert_eq!(word(&tlv_buf, 0x458), (1u32 << count) - 1);
    }

    // Reject invalid counts, non-HT rates, beacon/no_ack, zero address, and short MPDUs.
    assert!(build_local_ampdu_tx_with_tx_rate(&mut tlv_buf, &params, &[], Some(spec)).is_err());
    let seven = [(0x4b96_0000, 100); 7];
    assert!(build_local_ampdu_tx_with_tx_rate(&mut tlv_buf, &params, &seven, Some(spec)).is_err());
    assert!(build_local_ampdu_tx_with_tx_rate(
        &mut tlv_buf,
        &params,
        &all_mpdus[..2],
        Some(TxRateSpec::legacy(LegacyTxRate::Ofdm54M, 3)),
    )
    .is_err());
    assert!(
        build_local_ampdu_tx_with_tx_rate(&mut tlv_buf, &params, &all_mpdus[..2], None).is_err()
    );
    let no_ack = HwschTxFrameParams {
        no_ack: true,
        ..params
    };
    assert!(
        build_local_ampdu_tx_with_tx_rate(&mut tlv_buf, &no_ack, &all_mpdus[..2], Some(spec))
            .is_err()
    );
    assert!(
        build_local_ampdu_tx_with_tx_rate(&mut tlv_buf, &params, &[(0, 100)], Some(spec),).is_err()
    );
    assert!(build_local_ampdu_tx_with_tx_rate(
        &mut tlv_buf,
        &params,
        &[(0x4b96_0000, 20)],
        Some(spec),
    )
    .is_err());
}

#[test]
fn ht20_2ss_mcs8_to_mcs15_pdg_and_ampdu_encoding() {
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx_with_tx_rate, build_local_ampdu_tx_with_tx_rate, HtRateSeries,
        HtTxRate, TxRate, TxRateSpec,
    };

    assert_eq!(HtTxRate::new(16, false, false), None);
    let mcs8 = HtTxRate::mcs8();
    assert_eq!(mcs8.nss(), 2);
    assert_eq!(mcs8.hw_rate_code(), 0);
    assert_eq!(mcs8.ndbps(), 52);
    assert_eq!(mcs8.kbps(), 13_000);
    assert_eq!(mcs8.with_short_gi(true).kbps(), 14_400);
    assert_eq!(mcs8.fallback(), Some(HtTxRate::mcs0()));

    let mcs15_sgi = HtTxRate::mcs15().with_short_gi(true).with_ldpc(true);
    assert_eq!(mcs15_sgi.nss(), 2);
    assert_eq!(mcs15_sgi.hw_rate_code(), 7);
    assert_eq!(mcs15_sgi.ndbps(), 520);
    assert_eq!(mcs15_sgi.kbps(), 144_400);
    assert_eq!(HtTxRate::mcs15().kbps(), 130_000);
    assert_eq!(
        mcs15_sgi.fallback(),
        Some(HtTxRate::mcs14().with_ldpc(true))
    );

    let series_2g = HtRateSeries::for_2g_ht20(mcs15_sgi);
    assert_eq!(series_2g.len(), 4);
    assert_eq!(series_2g.initial().rate, TxRate::Ht20(mcs15_sgi));
    assert_eq!(
        series_2g.stage(3).unwrap().rate,
        TxRate::Ht20(HtTxRate::mcs0().with_ldpc(true))
    );

    let params_1chain = HwschTxFrameParams {
        tlv_base_paddr: 0x4b95_6800,
        frame_paddr: 0x4b95_7000,
        frame_len_no_fcs: 1500,
        ppdu_id: 9,
        ring_idx: 0,
        mac_id: 1,
        vdev_id: 1,
        is_5ghz: false,
        is_beacon: false,
        no_ack: false,
        frame_ctl: 0x0288,
        seq_num: 42,
        ra_mac: [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0x01],
        ta_mac: [0x60, 0x38, 0xe0, 0x11, 0x22, 0x33],
        tx_chain_mask: 0x01,
        tx_power_half_dbm: 20,
    };
    let spec_2ss = TxRateSpec::ht20(mcs15_sgi, 3);
    let mut tlv_buf = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
    // 2SS must be rejected on a 1-chain mask!
    assert!(build_hwsch_cmd_type2_tx_with_tx_rate(&mut tlv_buf, &params_1chain, spec_2ss).is_err());

    let params_2chain = HwschTxFrameParams {
        tx_chain_mask: 0x03,
        tx_power_half_dbm: 28,
        ..params_1chain
    };
    let word = |buf: &[u8], off: usize| {
        u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
    };
    build_hwsch_cmd_type2_tx_with_tx_rate(&mut tlv_buf, &params_2chain, spec_2ss)
        .expect("2x2 2SS MCS 15 TX");
    // PDG_FES_SETUP +0x0e4: HT mixed-mode + LDPC + pkt_type=2 + chain_mask=0x03<<1
    assert_eq!(
        word(&tlv_buf, 0x0e4),
        (1 << 29) | (1 << 30) | (2 << 25) | (0x03 << 1)
    );
    // PDG_FES_SETUP +0x0e8: SGI=1 + tpc=28<<3 + chain_mask=0x03<<19
    assert_eq!(
        word(&tlv_buf, 0x0e8),
        1 | (1 << 1) | (28 << 3) | (0x03 << 19)
    );
    // PDG_USER_SETUP +0x248: bw20_nss = nss_minus1 = 1 in bits[13:11] (`q6_fw.elf 0x4b1b022c`)
    assert_eq!(word(&tlv_buf, 0x248), 1 << 11);
    // PDG_USER_SETUP +0x260: per-stream MCS nibble `7` (MCS 15 % 8)
    assert_eq!(word(&tlv_buf, 0x260), 7 | (7 << 16));
    // PDG_USER_SETUP +0x264 / +0x268: SGI & LDPC
    assert_eq!(word(&tlv_buf, 0x264), 1 << 12);
    assert_eq!(word(&tlv_buf, 0x268), 1 << 2);

    // 2SS A-MPDU batch also encodes `nss_minus1 = 1` cleanly.
    let mpdus = [(0x4b95_7000, 1400), (0x4b95_7600, 1400)];
    build_local_ampdu_tx_with_tx_rate(&mut tlv_buf, &params_2chain, &mpdus, Some(spec_2ss))
        .expect("2x2 2SS A-MPDU");
    assert_eq!(word(&tlv_buf, 0x248), 1 << 11);
    assert_eq!(word(&tlv_buf, 0x25c), 0x0640_0002);
}

#[test]
fn wave_4a_5g_responses_and_whal_timing() {
    let mut io = MockRegIo::new();
    let wmac0 = WmacId::Wmac0.phys_base();
    // Pre-seed IS_2G_BAND bit[25] to verify configure_5g_responses clears it cleanly.
    io.write32(wmac0 + 0x0c0b8, (1 << 25) | 0x0000_0055);
    io.write32(wmac0 + 0x0c0c8, 0x0000_0020);

    let txpcu = TxPcuController::new(WmacId::Wmac0);
    txpcu.configure_5g_responses(&mut io, 30);

    // Slots 7, 8, 9 = 6/12/24 Mbps OFDM with power clamped to <= 20 half-dBm (10.0 dBm).
    let slot7 = wmac0 + 0x0f000 + 0x02b0 + 20 * 7;
    assert_eq!(io.read32(slot7), 20 << 24);
    assert_eq!(io.read32(slot7 + 4), (3 << 24) | (1 << 16) | (20 << 5));
    assert_eq!(io.read32(slot7 + 16), (96 << 16) | 72);
    let slot9 = wmac0 + 0x0f000 + 0x02b0 + 20 * 9;
    assert_eq!(io.read32(slot9 + 4), (1 << 24) | (1 << 16) | (20 << 5));
    assert_eq!(io.read32(slot9 + 16), (64 << 16) | 60);
    // OFDM/HT/VHT/HE response LUTs point to slots 7..=9.
    assert_eq!(io.read32(wmac0 + 0x0f120), 9 * 0x0020_4081);
    assert_eq!(io.read32(wmac0 + 0x0f140), 7 * 0x0020_4081);
    assert_eq!(io.read32(wmac0 + 0x0fe24), 7 * 0x0020_4081);
    // Stock 5 GHz whal_set_timing registers: IS_2G_BAND=0, SIFS=16 us, slot=9 us, 320 MHz.
    assert_eq!(io.read32(wmac0 + 0x0c0b8), 0x0000_0055);
    assert_eq!(io.read32(wmac0 + 0x0c094), 0x5000_2008);
    assert_eq!(io.read32(wmac0 + 0x0c0c8), (319 << 22) | 0x0000_0020);
    assert_eq!(io.read32(wmac0), 0x0000_0010);
    assert_eq!(io.read32(wmac0 + 0x0000c), 0x0000_0009);
    assert_eq!(io.read32(wmac0 + 0x0001c), 0x0000_156c);

    // HK09 coupled 5 GHz chain 4 (0x10) response mask (clamped to <= 20 half-dBm).
    txpcu.configure_5g_responses_with_chain_mask(&mut io, 0x10, 30);
    assert_eq!(io.read32(slot7), 20 << 24);
    assert_eq!(io.read32(slot7 + 4), (3 << 24) | (0x10 << 16) | (20 << 5));
    assert_eq!(io.read32(slot9 + 4), (1 << 24) | (0x10 << 16) | (20 << 5));

    // HK09 coupled 5 GHz 2x2 (0x30) response mask (clamped to <= 28 half-dBm = 14.0 dBm).
    txpcu.configure_5g_responses_with_chain_mask(&mut io, 0x30, 40);
    assert_eq!(io.read32(slot7), 28 << 24);
    assert_eq!(io.read32(slot7 + 4), (3 << 24) | (0x30 << 16) | (28 << 5));
    assert_eq!(io.read32(slot9 + 4), (1 << 24) | (0x30 << 16) | (28 << 5));

    // HK09 coupled 5 GHz 4x4 (0xf0) response mask (clamped to <= 35 half-dBm = 17.5 dBm).
    txpcu.configure_5g_responses_with_chain_mask(&mut io, 0xf0, 50);
    assert_eq!(io.read32(slot7), 35 << 24);
    assert_eq!(io.read32(slot7 + 4), (3 << 24) | (0xf0 << 16) | (35 << 5));
    assert_eq!(io.read32(slot9 + 4), (1 << 24) | (0xf0 << 16) | (35 << 5));
}
