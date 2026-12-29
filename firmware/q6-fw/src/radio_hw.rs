//! Real IPQ8074 WCSS hardware radio, RF/PLL/Cal, UMAC data-path, and LMAC MAC orchestrator.
//!
//! Default build (`ipq8074` without `experimental_ota_rf`) preserves the **100% proven-safe `v0.2`
//! MMIO sequence** (`m3=a0:1/1,b:1/1`, `rf=b:0x40050200`, zero Ethernet drops, zero brownouts,
//! zero reboots across 6+ live QNAP 301w tests), strictly inside `0x4b94_2000..0x4b97_ffff`.
//!
//! Aggressive uncalibrated OTA RF wakeup (`wl_rfa_wakeup`, 4-chain `TXTD`/`PHYRF`, active `HWSCH`
//! CMD/Status rings, and `RXDMA0` `LOCAL_PKT`/`FW_DEST` DMA arming) is gated behind the opt-in
//! Cargo feature `experimental_ota_rf` (OFF by default) after `#132` `console-ramoops-0` analysis.

#[cfg(feature = "ipq8074")]
use ath11k_wcss_hw::umac_lmac_hw::{
    wmi_peer_param, CryptoController, HwIgtkEntry, HwPeerEntry, PhysMmio,
};

use crate::version;

/// WMI reports the primary channel separately from the synthesizer center.
#[derive(Clone, Copy)]
#[allow(dead_code)]
pub struct VdevChannel {
    pub primary_mhz: u16,
    pub tune_mhz: u16,
    pub width_mhz: u16,
}

/// Metadata for an over-the-air 802.11 Management frame popped from `RXDMA0 FW_DEST`.
#[derive(Clone, Copy)]
pub struct OtaRxMgmtMeta {
    pub header: ath11k_ipq_fw::wmi::WmiMgmtRxMeta,
    pub frame_len: usize,
    #[cfg(feature = "ipq8074")]
    pub protection: Option<ath11k_wcss_hw::umac_lmac_hw::MgmtRxProtection>,
}

/// Real hardware `HWSCH` Ring 9 Management TX completion emitted to `WMI_MGMT_TX_COMPLETION_EVENTID`.
#[derive(Clone, Copy)]
pub struct OtaMgmtTxCompletion {
    pub desc_id: u32,
    pub pdev_id: u32,
    pub reply_eid: u8,
    pub status: u32,
    pub ppdu_id: u32,
    pub ack_rssi: u32,
}

/// Fixed-capacity ASCII buffer for `TARGET_CAP_RESP` TLV `0x14` (`<= 120` bytes, no NUL).
#[cfg(feature = "ipq8074")]
pub struct BuildIdBuf {
    pub data: [u8; 120],
    pub len: usize,
}

#[cfg(feature = "ipq8074")]
impl BuildIdBuf {
    pub const fn new() -> Self {
        Self {
            data: [0u8; 120],
            len: 0,
        }
    }

    pub fn push_bytes(&mut self, bytes: &[u8]) {
        let mut i = 0usize;
        while i < bytes.len() && self.len < self.data.len() {
            self.data[self.len] = bytes[i];
            self.len += 1;
            i += 1;
        }
    }

    pub fn push_hex32(&mut self, val: u32) {
        const HEX: [u8; 16] = *b"0123456789abcdef";
        self.push_bytes(b"0x");
        let mut shift = 28i32;
        while shift >= 0 {
            let nibble = ((val >> (shift as u32)) & 0x0f) as usize;
            if self.len < self.data.len() {
                self.data[self.len] = HEX[nibble];
                self.len += 1;
            }
            shift -= 4;
        }
    }

    #[cfg(feature = "safe_passive_rx")]
    pub fn push_u32_dec(&mut self, mut val: u32) {
        let mut tmp = [0u8; 10];
        let mut count = 0usize;
        if val == 0 {
            self.push_bytes(b"0");
            return;
        }
        while val > 0 && count < tmp.len() {
            tmp[count] = b'0' + (val % 10) as u8;
            val /= 10;
            count += 1;
        }
        while count > 0 {
            count -= 1;
            if self.len < self.data.len() {
                self.data[self.len] = tmp[count];
                self.len += 1;
            }
        }
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data[..self.len]
    }
}

/// Proven-safe default IPQ8074 implementation (`v0.2` MMIO behavior; zero brownouts/Ethernet drops).
#[cfg(all(
    feature = "ipq8074",
    not(feature = "safe_passive_rx"),
    not(feature = "experimental_ota_rf")
))]
mod ipq8074_impl {
    use core::cell::UnsafeCell;
    use core::ptr;
    use core::slice;

    use ath11k_wcss_hw::bdf::{BdfImage, IPQ8074_BDF_SIZE};
    use ath11k_wcss_hw::lmac::WmacId;
    use ath11k_wcss_hw::rf_cal::{self, phy_regs, rfa_clk_regs, DirectPhysicalMmio, PhyId, RfMmio};
    use ath11k_wcss_hw::umac_lmac_hw::{
        self, pdev_thermal, CryptoController, HttRxRingSelectionCfg, HttSringSetupParams,
        HttSringTarget, HwschController, OleTranslationMode, PdgFesBuilder, PdgFesSetupDesc,
        PhysMmio, RxOleController, RxPcuController, RxdmaController, TsfTimerId, TxOleController,
        TxPcuController, UmacSringController,
    };

    use crate::m3_loader;
    use crate::smem;

    use super::{BuildIdBuf, OtaMgmtTxCompletion, OtaRxMgmtMeta};

    /// Verified uncached DDR scratch layout strictly inside `0x4b94_8000..0x4b97_ffff`
    /// (clear of `CeDmaPools` `0x4b90_0000..0x4b94_0c80` and within the stock 512 KiB pool).
    const AST_DDR_BASE: u32 = 0x4b94_8000;
    const AST_ENTRY_COUNT: u16 = 1024;
    const BCN_TMPL_DDR_BASE: u32 = 0x4b96_0000;
    const BCN_TMPL_SLOT_SIZE: u32 = 0x1000;
    const MAX_VDEV_SLOTS: usize = 16;
    const MGMT_TX_FRAME_DDR_BASE: u32 = 0x4b97_0000;
    const MGMT_TX_DESC_DDR_BASE: u32 = 0x4b97_1000;
    const BCN_DESC_DDR_BASE: u32 = 0x4b97_2000;

    const HWSCH_RING_BEACON: u8 = 8;
    const HWSCH_RING_MGMT: u8 = 9;
    const DEFAULT_BDF_DDR_BASE: u32 = 0x4b0c_0000;

    struct BuildIdCell(UnsafeCell<BuildIdBuf>);
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe impl Sync for BuildIdCell {}

    static mut PROBE_DONE: bool = false;
    static mut MISSION_HW_READY: bool = false;
    static CACHED_BUILD_ID: BuildIdCell = BuildIdCell(UnsafeCell::new(BuildIdBuf::new()));

    #[inline]
    pub(super) fn pdev_to_wmac(pdev_id: u32) -> WmacId {
        match pdev_id {
            1 => WmacId::Wmac0, // 5 GHz
            2 => WmacId::Wmac1, // 2.4 GHz
            3 => WmacId::Wmac2, // 5 GHz-Low
            _ => WmacId::Wmac0,
        }
    }

    #[inline]
    fn pdev_to_phy(pdev_id: u32) -> PhyId {
        match pdev_id {
            1 => PhyId::PhyA0_5gHi,
            2 => PhyId::PhyB_2g,
            3 => PhyId::PhyA1_5gLo,
            _ => PhyId::PhyA0_5gHi,
        }
    }

    #[inline]
    fn is_5ghz_pdev(pdev_id: u32) -> bool {
        pdev_id != 2
    }

    fn copy_to_ddr(dst_paddr: u32, src: &[u8]) {
        let mut i = 0usize;
        while i < src.len() {
            // SAFETY: `dst_paddr` is strictly inside `0x4b94_8000..0x4b97_ffff`.
            unsafe {
                ptr::write_volatile((dst_paddr as usize + i) as *mut u8, src[i]);
            }
            i += 1;
        }
        smem::mem_barrier();
    }

    fn write_fes_desc(dst_paddr: u32, desc: &PdgFesSetupDesc) {
        // SAFETY: `dst_paddr` is 8-byte aligned inside `0x4b94_8000..0x4b97_ffff`.
        unsafe {
            ptr::write_volatile(dst_paddr as usize as *mut PdgFesSetupDesc, *desc);
        }
        smem::mem_barrier();
    }

    /// Proven-safe Boot-2 hardware probe (`v0.2` behavior): boots M3, runs `rf_boot_sequence`
    /// with `cold_boot = false` (no SW serial override `+0x1d430c bit[16]`), reads `PHYA0` & `PHYB`
    /// chip IDs (`rf=b:0x40050200`) and `PLL_A/B` lock status.
    pub fn early_hardware_probe(m3_ddr_addr: u32, m3_size: u32) -> &'static [u8] {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if PROBE_DONE {
                return (*CACHED_BUILD_ID.0.get()).as_slice();
            }
        }

        let m3_rep = m3_loader::boot_all_phys(m3_ddr_addr, m3_size);

        let mut rf_bus = DirectPhysicalMmio::new(64);
        rf_cal::rf_boot_sequence(&mut rf_bus, PhyId::PhyA0_5gHi, false, false);
        rf_cal::rf_boot_sequence(&mut rf_bus, PhyId::PhyB_2g, false, false);

        let raw_a0 = rf_bus.read32(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        let raw_b = rf_bus.read32(PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        let pll_a = (rf_bus.read32(rfa_clk_regs::PMM_PLL_A_CTL_STAT) >> 31) & 1;
        let pll_b = (rf_bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT) >> 31) & 1;

        let mut bid = BuildIdBuf::new();
        bid.push_bytes(b"WLAN.HK.RUST.Q6.IPQ8074-0.2 m3=a0:");
        bid.push_bytes(if m3_rep.a0_alive { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if m3_rep.a0_ipc_ok { b"1" } else { b"0" });
        bid.push_bytes(b",b:");
        bid.push_bytes(if m3_rep.b_alive { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if m3_rep.b_ipc_ok { b"1" } else { b"0" });
        bid.push_bytes(b" rf=a0:");
        bid.push_hex32(raw_a0);
        bid.push_bytes(b",b:");
        bid.push_hex32(raw_b);
        bid.push_bytes(b" pll=");
        bid.push_bytes(if pll_a != 0 { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if pll_b != 0 { b"1" } else { b"0" });

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            *CACHED_BUILD_ID.0.get() = bid;
            PROBE_DONE = true;
            (*CACHED_BUILD_ID.0.get()).as_slice()
        }
    }

    fn init_lmac_instance(io: &mut PhysMmio, mac: WmacId, default_mac: [u8; 6]) {
        let hwsch = HwschController::new(mac);
        hwsch.init_fes_scheduler(io, 0x030f);
        let _ = hwsch.set_edca_backoff_timer(io, 0, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 1, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 2, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 3, 0);

        let rxpcu = RxPcuController::new(mac);
        rxpcu.set_mac_and_bssid(io, default_mac, default_mac);
        let filters = [0xffff_ffffu32; 8];
        rxpcu.set_rx_filters(io, &filters);
        rxpcu.enable_selfgen_ack_ba_cts(io, 0x0000_0007, 0x0000_0001, 0x0000_0001);
        rxpcu.enable_rx(io, true, 0x0f);

        let txpcu = TxPcuController::new(mac);
        txpcu.enable_tx_and_phy_if(io, 0x0000_0001, 0x0000_0001, 0x0000_0001);

        CryptoController::new(mac).enable_key_cache(io);

        let rxole = RxOleController::new(mac);
        rxole.configure_decap(io, OleTranslationMode::Ethernet, true, true);
        let rss_seed = [0x6d5a_56da, 0x255b_0ec2, 0x4167_253d, 0x43a3_8fb0];
        rxole.configure_toeplitz_rss(io, &rss_seed, 0x0000_000f);

        let txole = TxOleController::new(mac);
        txole.configure_encap(io, OleTranslationMode::Ethernet, true, true);
    }

    pub fn init_mission_mode(bdf_addr: u64, bdf_size: u32, m3_addr: u32, m3_size: u32) {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if MISSION_HW_READY {
                return;
            }
        }

        let _ = m3_loader::boot_all_phys(m3_addr, m3_size);

        let bdf_base = if bdf_addr != 0 && bdf_addr <= u64::from(u32::MAX) {
            bdf_addr as u32
        } else {
            DEFAULT_BDF_DDR_BASE
        };
        let bdf_len = if bdf_size != 0 {
            (bdf_size as usize).min(IPQ8074_BDF_SIZE)
        } else {
            IPQ8074_BDF_SIZE
        };
        // SAFETY: `bdf_base` (`0x4b0c_0000`) is the QMI-allocated BDF DDR region mapped 1:1.
        let bdf_slice = unsafe { slice::from_raw_parts(bdf_base as usize as *const u8, bdf_len) };
        let bdf_parsed = BdfImage::parse(bdf_slice).ok();

        let mut reg_io = PhysMmio;
        let _ =
            umac_lmac_hw::init_umac_datapath(&mut reg_io, u64::from(AST_DDR_BASE), AST_ENTRY_COUNT);

        let mut rf_bus = DirectPhysicalMmio::new(64);
        let _ = rf_cal::bring_up_phy_rf_minimal(
            &mut rf_bus,
            PhyId::PhyA0_5gHi,
            5180,
            20,
            0x0f,
            bdf_parsed.as_ref(),
        );
        let _ = rf_cal::bring_up_phy_rf_minimal(
            &mut rf_bus,
            PhyId::PhyB_2g,
            2462,
            20,
            0x0f,
            bdf_parsed.as_ref(),
        );

        init_lmac_instance(
            &mut reg_io,
            WmacId::Wmac0,
            [0x02, 0x80, 0x74, 0x52, 0x55, 0x54],
        );
        init_lmac_instance(
            &mut reg_io,
            WmacId::Wmac1,
            [0x02, 0x80, 0x74, 0x52, 0x55, 0x55],
        );

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            MISSION_HW_READY = true;
        }
    }

    pub fn on_vdev_start(
        pdev_id: u32,
        _vdev_id: u32,
        freq_mhz: u16,
        bw_mhz: u16,
        bcn_intval_tu: u32,
        mac_addr: [u8; 6],
    ) {
        let phy = pdev_to_phy(pdev_id);
        let wmac = pdev_to_wmac(pdev_id);

        if freq_mhz >= 2400 {
            let mut rf_bus = DirectPhysicalMmio::new(64);
            let safe_bw = match bw_mhz {
                20 | 40 | 80 | 160 => bw_mhz,
                _ => 20,
            };
            let _ = rf_cal::set_synth_channel(&mut rf_bus, phy, freq_mhz, safe_bw, 0x0f);
        }

        let mut io = PhysMmio;
        let rxpcu = RxPcuController::new(wmac);
        rxpcu.set_mac_and_bssid(&mut io, mac_addr, mac_addr);
        rxpcu.enable_rx(&mut io, true, 0x0f);

        let txpcu = TxPcuController::new(wmac);
        txpcu.enable_tx_and_phy_if(&mut io, 0x0000_0001, 0x0000_0001, 0x0000_0001);

        let period_us = if bcn_intval_tu > 0 {
            bcn_intval_tu.saturating_mul(1024)
        } else {
            102_400
        };
        let hwsch = HwschController::new(wmac);
        hwsch.configure_beacon_tsf_tbtt(
            &mut io,
            TsfTimerId::Tsf1,
            u64::from(period_us),
            period_us,
            2_000,
        );
    }

    pub fn on_vdev_up(pdev_id: u32, mac_addr: [u8; 6], bssid: [u8; 6], _is_ap: bool) {
        let wmac = pdev_to_wmac(pdev_id);
        let mut io = PhysMmio;
        let rxpcu = RxPcuController::new(wmac);
        rxpcu.set_mac_and_bssid(&mut io, mac_addr, bssid);
        rxpcu.enable_rx(&mut io, true, 0x0f);
    }

    pub fn on_vdev_stop(_pdev_id: u32, _vdev_id: u32) {}
    pub fn on_secondary_vdev_stop(_pdev_id: u32, _vdev_id: u32) {}
    pub fn on_vdev_set_param(_pdev_id: u32, _vdev_id: u8, _param_id: u32, _param_value: u32) {}
    pub fn on_pdev_set_param(_pdev_id: u32, _param_id: u32, _param_value: u32) {}
    pub fn on_wmm_params(_pdev_id: u32, _ac: [ath11k_ipq_fw::wmi::LinuxWmmAcParams; 4]) {}
    pub fn on_peer_caps_update(
        _pdev_id: u32,
        _vdev_id: u8,
        _sw_peer_id: u16,
        _caps: &ath11k_ipq_fw::wmi::LinuxPeerCapabilities,
    ) {
    }
    pub fn on_peer_fixed_rate(_pdev_id: u32, _sw_peer_id: u16, _wmi_rate: u32) {}

    pub fn on_bcn_tmpl(pdev_id: u32, vdev_id: u32, bcn_bytes: &[u8]) {
        if bcn_bytes.is_empty() {
            return;
        }
        let slot = (vdev_id as usize) % MAX_VDEV_SLOTS;
        let dst_paddr = BCN_TMPL_DDR_BASE + (slot as u32) * BCN_TMPL_SLOT_SIZE;
        let copy_len = bcn_bytes.len().min((BCN_TMPL_SLOT_SIZE as usize) - 64);
        copy_to_ddr(dst_paddr, &bcn_bytes[..copy_len]);

        let desc = PdgFesBuilder::for_beacon(
            (vdev_id & 0x0f) as u8,
            is_5ghz_pdev(pdev_id),
            u64::from(dst_paddr),
            copy_len as u16,
        )
        .build();
        let desc_paddr = BCN_DESC_DDR_BASE + (slot as u32) * 64;
        write_fes_desc(desc_paddr, &desc);

        let wmac = pdev_to_wmac(pdev_id);
        let mut io = PhysMmio;
        let hwsch = HwschController::new(wmac);
        let _ = hwsch.configure_fes_ring(&mut io, HWSCH_RING_BEACON, desc_paddr, 0x0001_0001);
    }

    pub fn on_peer_delete(_pdev_id: u32, _sw_peer_id: u16, _was_associated: bool) {}

    pub fn on_peer_reorder_queue_setup(
        _vdev_id: u32,
        _peer_mac: [u8; 6],
        _sw_peer_id: u16,
        _tid: u8,
        _queue_paddr: u64,
        _ba_win: u16,
    ) {
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_mgmt_tx(
        pdev_id: u32,
        vdev_id: u32,
        desc_id: u32,
        _reply_eid: u8,
        _paddr_lo: u32,
        _paddr_hi: u32,
        _frame_len: usize,
        frame_bytes: &[u8],
    ) -> bool {
        if frame_bytes.is_empty() {
            return false;
        }
        let copy_len = frame_bytes.len().min(2048);
        copy_to_ddr(MGMT_TX_FRAME_DDR_BASE, &frame_bytes[..copy_len]);

        let desc = PdgFesBuilder::for_mgmt(
            (vdev_id & 0x0f) as u8,
            is_5ghz_pdev(pdev_id),
            u64::from(MGMT_TX_FRAME_DDR_BASE),
            copy_len as u16,
            desc_id,
        )
        .build();
        write_fes_desc(MGMT_TX_DESC_DDR_BASE, &desc);

        let wmac = pdev_to_wmac(pdev_id);
        let mut io = PhysMmio;
        let hwsch = HwschController::new(wmac);
        let _ =
            hwsch.configure_fes_ring(&mut io, HWSCH_RING_MGMT, MGMT_TX_DESC_DDR_BASE, 0x0001_0001);
        false
    }

    pub fn on_htt_sring_setup_raw(payload: &[u8]) {
        let params = match HttSringSetupParams::parse(payload) {
            Some(p) => p,
            None => {
                return;
            }
        };
        let mut io = PhysMmio;
        match params.resolve_target() {
            Some(HttSringTarget::Umac(umac_target)) => {
                let _ = UmacSringController.setup_ring_from_htt(&mut io, umac_target, &params);
            }
            Some(HttSringTarget::LmacRxdma(_)) => {
                let wmac = pdev_to_wmac(u32::from(params.pdev_id));
                let rxdma = RxdmaController::new(wmac);
                let _ = rxdma.setup_ring_from_htt(&mut io, &params);
                let _ = UmacSringController.sync_umac_ring_enables(&mut io);
            }
            None => {}
        }
    }

    pub fn read_pdev_temperature_c(_pdev_id: u32) -> i32 {
        pdev_thermal::DEFAULT_BASELINE_TEMP_C
    }

    pub fn on_htt_rx_ring_selection_cfg_raw(payload: &[u8]) {
        let cfg = match HttRxRingSelectionCfg::parse(payload) {
            Some(c) => c,
            None => {
                return;
            }
        };
        let wmac = pdev_to_wmac(u32::from(cfg.pdev_id));
        let rxdma = RxdmaController::new(wmac);
        let mut io = PhysMmio;
        rxdma.apply_rx_ring_selection_cfg(&mut io, &cfg);
    }

    pub fn poll_ota_tx_rx(_out_frame: &mut [u8]) -> Option<OtaRxMgmtMeta> {
        None
    }

    pub fn poll_mgmt_tx_completion() -> Option<OtaMgmtTxCompletion> {
        None
    }

    pub fn poll_ppdu_stats_sample() -> Option<ath11k_ipq_fw::htt::HttPpduStatsSample> {
        None
    }

    pub fn vdev_stats_snapshot(
        _pdev_id: u32,
        vdev_id: u32,
    ) -> ath11k_ipq_fw::wmi::LinuxWmiVdevStats {
        ath11k_ipq_fw::wmi::LinuxWmiVdevStats::empty(vdev_id)
    }

    pub fn bcn_stats_snapshot(
        _pdev_id: u32,
        _out: &mut [ath11k_ipq_fw::wmi::LinuxWmiBcnStats; 4],
    ) -> usize {
        0
    }

    pub fn peer_stats_snapshot(
        _pdev_id: u32,
        _sw_peer_id: u16,
        peer_mac: [u8; 6],
    ) -> ath11k_ipq_fw::wmi::LinuxWmiPeerStats {
        ath11k_ipq_fw::wmi::LinuxWmiPeerStats {
            peer_macaddr: peer_mac,
            peer_rssi: 0,
            peer_tx_rate_kbps: 0,
            peer_rx_rate_kbps: 0,
        }
    }

    pub fn rx_telemetry_counters() -> (u32, u32) {
        (0, 0)
    }

    #[inline]
    fn write_u32_le_slice(buf: &mut [u8], off: usize, val: u32) {
        if off + 4 <= buf.len() {
            let b = val.to_le_bytes();
            buf[off] = b[0];
            buf[off + 1] = b[1];
            buf[off + 2] = b[2];
            buf[off + 3] = b[3];
        }
    }

    pub fn fill_pdev_stats_xray(_pdev_id: u32, pdev_stats_buf: &mut [u8], t2h_drops: u32) {
        if pdev_stats_buf.len() < 228 {
            return;
        }
        let heap = crate::heap_detailed_stats();
        let live_allocs = heap.alloc_count.wrapping_sub(heap.dealloc_count);
        write_u32_le_slice(pdev_stats_buf, 0xc0, heap.free_bytes);
        write_u32_le_slice(pdev_stats_buf, 0xc4, heap.peak_used_bytes);
        write_u32_le_slice(pdev_stats_buf, 0xd0, heap.used_bytes);
        write_u32_le_slice(
            pdev_stats_buf,
            0xd8,
            (heap.free_block_count << 16) | (heap.oom_count & 0xffff),
        );
        write_u32_le_slice(
            pdev_stats_buf,
            0xe0,
            ((t2h_drops & 0xffff) << 16) | (live_allocs & 0xffff),
        );
    }
}

/// Step 1 (`safe_passive_rx`) & Step 2B (`experimental_ota_tx_1chain`) IPQ8074 implementation:
/// - DBS-safe `PHYA0` + `PHYB` RF wake (`dbs_safe_rfa_wake`, ZERO `+0x1d430c bit[16]` hijack).
/// - Zero-PA passive RX-only RF/PHY bring-up on `WMI_VDEV_START` (`bring_up_phy_rx_only`).
/// - NSS-safe FW-owned `RXDMA0` (`LOCAL_PKT` + `FW_DEST`) & `RXPCU` (`+0x15064` only) armed
///   STRICTLY AFTER `WMI_VDEV_UP`, strictly inside `0x4b94_2000..=0x4b97_ffff` (ZERO `0x4b98_0000+`).
/// - Live SMEM `421` telemetry (`rf=a0:0x<id>,b:0x<id> rx=<pkts>/<bytes>`) without SMP2P fatal.
/// - Optional single-chain (`chain 0`) `<= 10 dBm` BDF-calibrated TX ONLY when
///   `feature = "experimental_ota_tx_1chain"` is enabled.
#[cfg(all(
    feature = "ipq8074",
    feature = "safe_passive_rx",
    not(feature = "experimental_ota_rf")
))]
mod ipq8074_impl {
    #[cfg(feature = "experimental_ota_tx_1chain")]
    mod data_tx;

    use core::cell::UnsafeCell;
    use core::ptr;
    use core::slice;

    use ath11k_wcss_hw::ap_rx;
    use ath11k_wcss_hw::bdf::{BdfImage, IPQ8074_BDF_SIZE};
    use ath11k_wcss_hw::lmac::WmacId;
    use ath11k_wcss_hw::peer::{
        configure_address_search, AddressSearchEntry, RxPeerEntry, AST_ENTRIES,
    };
    use ath11k_wcss_hw::rf_cal::{self, phy_regs, rfa_clk_regs, PhyId, RfMmio};
    #[cfg(feature = "hk09_5g_phya1")]
    use ath11k_wcss_hw::umac_lmac_hw::diagnose_rxdma_local_pkt_reject;
    use ath11k_wcss_hw::umac_lmac_hw::{
        self, parse_rxdma_local_pkt_buffer, pdev_thermal, CryptoController, HttRxRingSelectionCfg,
        HttSringSetupParams, HttSringTarget, HwPeerEntry, MacAssocPeerRouter, OleTranslationMode,
        PhysMmio, RegIo, RxFwDestDesc, RxLocalPktSrcDesc, RxPcuController, RxdmaController,
        RxdmaRingConfig, RxdmaRingKind, SfmController, TxOleController, UmacSringController,
    };
    #[cfg(feature = "experimental_ota_tx_1chain")]
    use ath11k_wcss_hw::umac_lmac_hw::{
        build_hwsch_cmd_type2_tx, build_hwsch_cmd_type2_tx_with_rate,
        build_hwsch_offloaded_mgmt_tx, build_hwsch_offloaded_mgmt_tx_with_rate,
        drain_hwsch_aux_status_srng, drain_hwsch_tx_events, HwschAuxStatusEntry, HwschController,
        HwschSchedulerCmd, HwschTxEvent, HwschTxFrameParams, LegacyTxRate, PendingHwschTx,
        TsfTimerId, TxPcuController, TxRateAttempt, HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
    };

    use ath11k_ipq_fw::htt::HttPpduStatsSample;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    use ath11k_ipq_fw::htt::HTT_PPDU_STATS_USER_STATUS_OK;
    use ath11k_ipq_fw::wmi::{
        beacon_legacy_rates_mask, linux_pdev_param, linux_vdev_param, LinuxPeerCapabilities,
        LinuxWmiBcnStats, LinuxWmiPeerStats, LinuxWmiVdevStats, LinuxWmmAcParams,
        LEGACY_2G_RATE_CCK_MASK,
    };

    use crate::boot_asm;
    use crate::m3_loader;
    use crate::smem;

    use super::{BuildIdBuf, OtaMgmtTxCompletion, OtaRxMgmtMeta};

    /// Direct 1:1 physical MMIO accessor for bare-metal Hexagon Q6 whose `delay_us` emits real
    /// Hexagon `nop` (`boot_asm::cpu_pause`) instructions that LLVM cannot elide into `jumpr r31`.
    #[derive(Clone, Copy)]
    struct HexagonPhysicalMmio;

    impl HexagonPhysicalMmio {
        const fn new() -> Self {
            Self
        }
    }

    impl RfMmio for HexagonPhysicalMmio {
        #[inline(always)]
        fn read32(&self, phys_addr: u32) -> u32 {
            // SAFETY: Hardware-verified clocked IPQ8074 WCSS MMIO register (1:1 physical map).
            unsafe { ptr::read_volatile(phys_addr as usize as *const u32) }
        }

        #[inline(always)]
        fn write32(&mut self, phys_addr: u32, val: u32) {
            // SAFETY: Same contract as `read32`.
            unsafe {
                ptr::write_volatile(phys_addr as usize as *mut u32, val);
            }
        }

        #[inline(always)]
        fn barrier(&mut self) {
            smem::mem_barrier();
        }

        #[inline(never)]
        fn delay_us(&mut self, us: u32) {
            boot_asm::delay_us(us);
        }
    }

    // ------------------------------------------------------------------------
    // CE, REO and the LMAC pools share the same uncached 512 KiB DDR window.
    // ------------------------------------------------------------------------
    const STOCK_POOL_MIN: u32 = 0x4b94_2000;
    const STOCK_POOL_MAX: u32 = 0x4b97_ffff;

    const AST_DDR_BASE: u32 = STOCK_POOL_MIN;
    const RX_PEER_DDR_BASE: u32 = 0x4b94_6000;

    const BCN_TMPL_DDR_BASE: u32 = 0x4b95_8000; // 8 KiB (`..=0x4b95_9fff`, 4 * 2 KiB)
    const BCN_TMPL_SLOT_SIZE: u32 = 0x0800;
    #[cfg(not(feature = "experimental_ota_tx_1chain"))]
    const MAX_BCN_SLOTS: usize = 4;

    /// FW-owned `RXDMA0` 128-byte `RX_MSDU_LINK` descriptor pool (`r18 == 3`, `R0 = +0x0208`,
    /// `BUF_SIZE = +0x0260 = 0x80`, `wal_rx_setup 0x4b1e6618..0x4b1e6720`), strictly inside
    /// `0x4b95_a000..=0x4b95_afff` (`4 KiB` = `2` MACs * `16` entries * `128` B).
    const RXDMA_LOCAL_LINK_BUF_BASE: u32 = 0x4b95_a000; // 4 KiB (`..=0x4b95_afff`, 2 * 2 KiB)
    const RXDMA_LOCAL_LINK_POOL_STRIDE: u32 = 0x0800;
    const RXDMA_LOCAL_LINK_ENTRIES: u16 = 16;
    const RXDMA_LOCAL_LINK_BUF_SIZE: u32 = 128;

    #[cfg(feature = "experimental_ota_tx_1chain")]
    const TX_TLV_CHAIN_DDR_BASE: u32 = 0x4b95_b000; // 8 KiB (`..=0x4b95_cfff`, 4 * 2 KiB)
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const TX_TLV_SLOT_STRIDE: u32 = 0x0800;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_CMD_RING_DDR_BASE: u32 = 0x4b95_d000; // 4 KiB (`..=0x4b95_dfff`, 4 * 1 KiB)
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_CMD_RING_STRIDE: u32 = 0x0400;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_CMD_RING_ENTRIES: u16 = 16;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_STATUS_RING_DDR_BASE: u32 = 0x4b95_e000; // 8 KiB (`..=0x4b95_ffff`, 2 * 4 KiB)
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_STATUS_RING_STRIDE: u32 = 0x1000;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_STATUS_RING_DWORDS: u32 = 0x0400;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_STATUS_SHADOW_DDR_BASE: u32 = 0x4b96_0000; // 256 B (`..=0x4b96_00ff`: +0x00 status shadow, +0x40 aux SRNG TP shadow)
    /// Second `HWSCH` hardware SRC SRNG (`WMAC + 0x2a3c4`, `whal_hwsch_init_rings 0x4b35fdc0..0x4b35fe80`,
    /// `32` entries × `12` dwords = `1536` B = `0x600` B per MAC, 32-byte aligned) placed cleanly inside
    /// the unused gap `0x4b96_1200..=0x4b96_1dff` (`< RXDMA_LOCAL_PKT_BUF_BASE 0x4b96_2000`).
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_AUX_SRNG_DDR_BASE: u32 = 0x4b96_1200; // 3 KiB (`..=0x4b96_1dff`, 2 * 1536 B)
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_AUX_SRNG_STRIDE: u32 = 0x0600;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_AUX_SRNG_SHADOW_DDR_BASE: u32 = 0x4b96_0040; // 32 B (`..=0x4b96_005f`, 2 * 16 B)

    const RXDMA_SHADOW_DDR_BASE: u32 = 0x4b96_0100; // 256 B (`..=0x4b96_01ff`, 2 * 32 B)
    const RXDMA_LOCAL_LINK_RING_BASE: u32 = 0x4b96_0200; // 512 B (`..=0x4b96_03ff`, 2 * 256 B)
    const RXDMA_LOCAL_LINK_RING_STRIDE: u32 = 0x0100;
    const RXDMA_LOCAL_PKT_RING_BASE: u32 = 0x4b96_0400; // 1 KiB (`..=0x4b96_07ff`, 2 * 512 B)
    const RXDMA_LOCAL_PKT_RING_STRIDE: u32 = 0x0200;
    const RXDMA_FW_DEST_RING_BASE: u32 = 0x4b96_0800; // 2 KiB (`..=0x4b96_0fff`, 2 * 1024 B)
    const RXDMA_FW_DEST_RING_STRIDE: u32 = 0x0400;
    const RXDMA_LOCAL_STATUS_RING_BASE: u32 = 0x4b96_1000; // 512 B (`..=0x4b96_11ff`, 2 * 256 B)
    const RXDMA_LOCAL_STATUS_RING_STRIDE: u32 = 0x0100;
    const RXDMA_LOCAL_PKT_BUF_BASE: u32 = 0x4b96_2000; // 64 KiB (`..=0x4b97_1fff`, 2 * 32 KiB)
    const RXDMA_LOCAL_PKT_POOL_STRIDE: u32 = 0x8000;
    const RXDMA_RING_ENTRIES: u16 = 16;
    const RXDMA_LOCAL_PKT_BUF_SIZE: u32 = 2048;

    /// Contiguous 12 KiB 6-MPDU HT20 A-MPDU staging buffer carved strictly inside the
    /// freed 32 KiB window `0x4b97_2000..=0x4b97_9fff` (`<= MGMT_TX_MULTI_SLOT_DDR_BASE`).
    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub(super) const AMPDU_FRAME_BASE: u32 = 0x4b97_2000;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub(super) const AMPDU_FRAME_CAPACITY: usize = 12 * 1024;

    /// Multi-slot Mgmt TX frame staging pool strictly inside `0x4b97_a000..=0x4b97_dfff`
    /// (`8` slots * `2048` B = 16 KiB, 4 slots per MAC so rapid Probe Resp/Auth/Assoc bursts
    /// never overwrite an in-flight frame and full `frame_len` bytes are copied from Host DDR).
    const MGMT_TX_MULTI_SLOT_DDR_BASE: u32 = 0x4b97_a000;
    const MGMT_TX_SLOTS_PER_MAC: usize = 4;
    const MGMT_TX_SLOT_STRIDE: u32 = 0x0800;

    /// FW-owned `RXDMA0` `LOCAL_STATUS` buffer pool (`r18 == 0`, `R0 = +0x0150`, `BUF_SIZE = +0x01a8`,
    /// `wal_rx_setup 0x4b1e5afc..0x4b1e5d04`), strictly inside `0x4b97_e000..=0x4b97_ffff`
    /// (`8 KiB` = `2` MACs * `16` entries * `256` B, eliminating 4-entry burst starvation).
    const RXDMA_LOCAL_STATUS_BUF_BASE: u32 = 0x4b97_e000; // 8 KiB (`..=0x4b97_ffff`, 2 * 4 KiB)
    const RXDMA_LOCAL_STATUS_POOL_STRIDE: u32 = 0x1000;
    const RXDMA_LOCAL_STATUS_ENTRIES: u16 = 16;
    const RXDMA_LOCAL_STATUS_BUF_SIZE: u32 = 256;

    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_RING_BEACON: u8 = 8;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const HWSCH_RING_MGMT: u8 = 9;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const MGMT_TX_COMP_QUEUE_SLOTS: usize = 16;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const PPDU_STATS_QUEUE_SLOTS: usize = 16;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const MGMT_TX_TIMEOUT_TICKS: u32 = 2_000_000;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub(super) const MAX_AP_VDEV_BCNS: usize = 4;
    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub(super) const MAX_BCN_TMPL_BYTES: usize = 1024;

    /// Per-VDEV static beacon template slot (zero heap allocation; DMA assembly reuses the
    /// existing 2-slot per-MAC uncached DDR ping-pong window `0x4b95_8000..=0x4b95_9fff`).
    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[derive(Clone, Copy)]
    pub(super) struct VdevBeaconSlot {
        pub active: bool,
        pub vdev_id: u8,
        pub privacy: bool,
        pub ofdm_only: bool,
        pub len: u16,
        pub seq: u16,
        pub tx_ok: u32,
        pub tx_err: u32,
        pub mac_addr: [u8; 6],
        pub template: [u8; MAX_BCN_TMPL_BYTES],
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    impl VdevBeaconSlot {
        const fn empty() -> Self {
            Self {
                active: false,
                vdev_id: 0,
                privacy: true,
                ofdm_only: false,
                len: 0,
                seq: 0,
                tx_ok: 0,
                tx_err: 0,
                mac_addr: [0; 6],
                template: [0; MAX_BCN_TMPL_BYTES],
            }
        }
    }

    /// Live per-VDEV TX/RX counters returned in `WMI_REQUEST_STATS_CMDID(VDEV_STAT)`.
    #[derive(Clone, Copy)]
    struct VdevStatsCounters {
        tx_frames: [u32; 4],
        tx_retries: [u32; 4],
        tx_failures: [u32; 4],
        rx_frames: u32,
        tx_not_acked: u32,
        last_tx_rate_kbps: u32,
        last_rx_snr_db: u8,
    }

    impl VdevStatsCounters {
        const fn empty() -> Self {
            Self {
                tx_frames: [0; 4],
                tx_retries: [0; 4],
                tx_failures: [0; 4],
                rx_frames: 0,
                tx_not_acked: 0,
                last_tx_rate_kbps: 0,
                last_rx_snr_db: 0,
            }
        }
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[derive(Clone, Copy)]
    struct PendingMgmtTxEntry {
        tx: PendingHwschTx,
        completion: Option<OtaMgmtTxCompletion>,
        ra_mac: [u8; 6],
        vdev_id: u8,
        frame_paddr: u32,
        age_ticks: u32,
    }

    /// One slot belongs to the in-flight command. The other slots hold
    /// unprotected AP responses until Ring 9 and its TLV chain are free.
    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[derive(Clone, Copy)]
    struct StagedMgmtTx {
        completion: Option<OtaMgmtTxCompletion>,
        frame_paddr: u32,
        frame_len: u16,
        vdev_id: u8,
        frame_ctl: u16,
        seq_num: u16,
        ra_mac: [u8; 6],
        ta_mac: [u8; 6],
        expires: u32,
    }

    const DEFAULT_BDF_DDR_BASE: u32 = 0x4b0c_0000;

    const _: () = assert!(
        crate::ce_dma::IPQ8074_CE_DMA_POOL_PHYS + crate::ce_dma::IPQ8074_CE_DMA_POOL_MAX_BYTES
            <= STOCK_POOL_MIN as usize
    );
    const _: () = assert!(crate::htc_wmi_htt::MAX_PEERS == ath11k_wcss_hw::peer::MAX_PEERS);
    const _: () = assert!(AST_DDR_BASE + AST_ENTRIES as u32 * 64 <= RX_PEER_DDR_BASE);
    const _: () =
        assert!(RX_PEER_DDR_BASE + crate::htc_wmi_htt::MAX_PEERS as u32 * 448 <= ap_rx::RINGS_BASE);
    const _: () = assert!(ap_rx::RINGS_END <= BCN_TMPL_DDR_BASE);
    const _: () =
        assert!(RXDMA_LOCAL_LINK_BUF_BASE + 2 * RXDMA_LOCAL_LINK_POOL_STRIDE <= 0x4b95_b000);
    const _: () = assert!(
        RXDMA_LOCAL_LINK_RING_BASE + 2 * RXDMA_LOCAL_LINK_RING_STRIDE <= RXDMA_LOCAL_PKT_RING_BASE
    );
    const _: () = assert!(
        RXDMA_LOCAL_STATUS_RING_BASE + 2 * RXDMA_LOCAL_STATUS_RING_STRIDE
            <= RXDMA_LOCAL_PKT_BUF_BASE
    );
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const _: () = assert!(
        RXDMA_LOCAL_STATUS_RING_BASE + 2 * RXDMA_LOCAL_STATUS_RING_STRIDE
            <= HWSCH_AUX_SRNG_DDR_BASE
    );
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const _: () =
        assert!(HWSCH_AUX_SRNG_DDR_BASE + 2 * HWSCH_AUX_SRNG_STRIDE <= RXDMA_LOCAL_PKT_BUF_BASE);
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const _: () = assert!(HWSCH_AUX_SRNG_SHADOW_DDR_BASE + 32 <= RXDMA_SHADOW_DDR_BASE);
    const _: () = assert!(
        RXDMA_LOCAL_PKT_BUF_BASE + 2 * RXDMA_LOCAL_PKT_POOL_STRIDE <= MGMT_TX_MULTI_SLOT_DDR_BASE
    );
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const _: () =
        assert!(RXDMA_LOCAL_PKT_BUF_BASE + 2 * RXDMA_LOCAL_PKT_POOL_STRIDE <= AMPDU_FRAME_BASE);
    #[cfg(feature = "experimental_ota_tx_1chain")]
    const _: () =
        assert!(AMPDU_FRAME_BASE + AMPDU_FRAME_CAPACITY as u32 <= MGMT_TX_MULTI_SLOT_DDR_BASE);
    const _: () = assert!(
        MGMT_TX_MULTI_SLOT_DDR_BASE + (2 * MGMT_TX_SLOTS_PER_MAC as u32) * MGMT_TX_SLOT_STRIDE
            <= RXDMA_LOCAL_STATUS_BUF_BASE
    );
    const _: () = assert!(
        RXDMA_LOCAL_STATUS_BUF_BASE + 2 * RXDMA_LOCAL_STATUS_POOL_STRIDE - 1 <= STOCK_POOL_MAX
    );

    #[derive(Clone, Copy)]
    struct MacSafeState {
        vdev_up: bool,
        rx_armed: bool,
        assoc_router: MacAssocPeerRouter,
        host_rx: ap_rx::HostRxRings,
        #[cfg(feature = "hk09_5g_phya1")]
        cck_armed: bool,
        /// Last `opcode 4` IPC status (`0` = never attempted, `1..=6` = `m3_loader::IPC_ST_*`).
        #[cfg(feature = "hk09_5g_phya1")]
        cck_arm_status: u8,
        chan_freq_mhz: u16,
        chan_bw_mhz: u16,
        bcn_intval_tu: u32,
        dtim_period: u8,
        rts_threshold: u16,
        short_slot: bool,
        short_preamble: bool,
        erp_protection: u32,
        tx_power_limit_half_dbm: u8,
        tx_chain_mask: u8,
        rx_chain_mask: u8,
        wmm_ac: [LinuxWmmAcParams; 4],
        mac_addr: [u8; 6],
        rx_local_hp_entries: u16,
        rx_link_hp_entries: u16,
        rx_status_hp_entries: u16,
        rx_fw_dest_tp_dw: u16,
        rx_zero_desc_retries: u16,
        /// Zero-leak circular free-queue of consumed `LOCAL_PKT` pool slot indices (`0..24`).
        free_pkt_q: [u8; 32],
        free_pkt_head: u8,
        free_pkt_tail: u8,
        /// Zero-leak circular free-queue of consumed `LOCAL_LINK_DESC` pool slot indices (`0..16`).
        free_link_q: [u8; 32],
        free_link_head: u8,
        free_link_tail: u8,
        rx_pkts: u32,
        rx_bytes: u32,
        rx_ofdm_pkts: u16,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        rx_last_ofdm_len_fc: u32,
        rx_cck_pkts: u16,
        rx_none_rate_pkts: u16,
        rx_reject_pkts: u16,
        last_rx_snr_db: u8,
        last_rx_rate_kbps: u32,
        #[cfg(feature = "hk09_5g_phya1")]
        rx_last_mgmt_fc_len: u32,
        #[cfg(feature = "hk09_5g_phya1")]
        rx_first_reject_diag: u32,
        #[cfg(feature = "hk09_5g_phya1")]
        rx_poll_ticks: u16,
        #[cfg(all(feature = "hk09_5g_phya1", not(feature = "experimental_ota_tx_1chain")))]
        rx_watchdog: umac_lmac_hw::CoupledRxWatchdog,
        #[cfg(feature = "hk09_5g_phya1")]
        ce2_rx_diag: u16,
        committed_keys: u16,
        mgmt_tx_slot_next: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_armed: bool,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_rings_ready: bool,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        active_tx_chain_mask: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_power_half_dbm: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        bcn_slots: [VdevBeaconSlot; MAX_AP_VDEV_BCNS],
        #[cfg(feature = "experimental_ota_tx_1chain")]
        bcn_rr_cursor: usize,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        bcn_ddr_ping: bool,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        bcn_sub_tick: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        next_bcn_tsf: Option<u32>,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        pending_bcn: Option<(PendingHwschTx, u32, u8)>,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        first_tx_dma: Option<(u32, u32)>,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        bcn_submitted: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_bcn_hp: u16,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_mgmt_hp: u16,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_status_tp: u16,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        current_fes: Option<u32>,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_aux_tp: u16,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        aux_entry0_seen: bool,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        aux_entry0: HwschAuxStatusEntry,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ppdu_seq: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_m3_arm_status: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_disarm_reason: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        bcn_tx_ok: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        mgmt_tx_ok: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        mgmt_tx_err: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_ok: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_err: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_fes_end: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_last_sched_id: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        hwsch_last_cmd_status: u8,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ring9_fes_end_count: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ring9_cmd_count: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        last_ring9_fes_end_w1: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        last_ring9_cmd_diag: u32,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ring9_fes_ok_count: u16,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        pending_mgmt: Option<PendingMgmtTxEntry>,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        queued_mgmt: [Option<StagedMgmtTx>; MGMT_TX_SLOTS_PER_MAC - 1],
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        cca_wdog_hb_seen: bool,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        cca_wdog_last_byte: u8,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        cca_wdog_last_rx_cnt: u32,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        cca_wdog_last_q6_rx: u32,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        cca_wdog_stuck_since_tsf: Option<u32>,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        cca_wdog_cooldown_until_tsf: Option<u32>,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        cca_wdog_recoveries: u16,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        tx_wdog_last_tx_cnt: u32,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        tx_wdog_stuck_since_tsf: Option<u32>,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        tx_wdog_cooldown_until_tsf: Option<u32>,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        tx_wdog_recoveries: u16,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        data_tx_expire_streak: u8,
        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        flush09_streak: u8,
    }

    impl MacSafeState {
        const fn new(wmac: WmacId, default_freq: u16, default_mac: [u8; 6]) -> Self {
            Self {
                vdev_up: false,
                rx_armed: false,
                assoc_router: MacAssocPeerRouter::new(wmac),
                host_rx: ap_rx::HostRxRings::new(),
                #[cfg(feature = "hk09_5g_phya1")]
                cck_armed: false,
                #[cfg(feature = "hk09_5g_phya1")]
                cck_arm_status: 0,
                chan_freq_mhz: default_freq,
                chan_bw_mhz: 20,
                bcn_intval_tu: 100,
                dtim_period: 2,
                rts_threshold: 2347,
                short_slot: false,
                short_preamble: false,
                erp_protection: 0,
                tx_power_limit_half_dbm: 28,
                tx_chain_mask: rf_cal::TWO_CHAIN_01_MASK,
                rx_chain_mask: 0x0f,
                wmm_ac: [LinuxWmmAcParams {
                    cwmin: 15,
                    cwmax: 1023,
                    aifs: 3,
                    txoplimit: 0,
                    acm: false,
                    no_ack: false,
                }; 4],
                mac_addr: default_mac,
                rx_local_hp_entries: 0,
                rx_link_hp_entries: 0,
                rx_status_hp_entries: 0,
                rx_fw_dest_tp_dw: 0,
                rx_zero_desc_retries: 0,
                free_pkt_q: [0; 32],
                free_pkt_head: 0,
                free_pkt_tail: 0,
                free_link_q: [0; 32],
                free_link_head: 0,
                free_link_tail: 0,
                rx_pkts: 0,
                rx_bytes: 0,
                rx_ofdm_pkts: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                rx_last_ofdm_len_fc: 0,
                rx_cck_pkts: 0,
                rx_none_rate_pkts: 0,
                rx_reject_pkts: 0,
                last_rx_snr_db: 0,
                last_rx_rate_kbps: 0,
                #[cfg(feature = "hk09_5g_phya1")]
                rx_last_mgmt_fc_len: 0,
                #[cfg(feature = "hk09_5g_phya1")]
                rx_first_reject_diag: 0,
                #[cfg(feature = "hk09_5g_phya1")]
                rx_poll_ticks: 0,
                #[cfg(all(
                    feature = "hk09_5g_phya1",
                    not(feature = "experimental_ota_tx_1chain")
                ))]
                rx_watchdog: umac_lmac_hw::CoupledRxWatchdog::new(),
                #[cfg(feature = "hk09_5g_phya1")]
                ce2_rx_diag: 0,
                committed_keys: 0,
                mgmt_tx_slot_next: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_armed: false,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_rings_ready: false,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                active_tx_chain_mask: rf_cal::SINGLE_CHAIN_0_MASK,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_power_half_dbm: 28,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                bcn_slots: [VdevBeaconSlot::empty(); MAX_AP_VDEV_BCNS],
                #[cfg(feature = "experimental_ota_tx_1chain")]
                bcn_rr_cursor: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                bcn_ddr_ping: false,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                bcn_sub_tick: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                next_bcn_tsf: None,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                pending_bcn: None,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                first_tx_dma: None,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                bcn_submitted: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_bcn_hp: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_mgmt_hp: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_status_tp: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                current_fes: None,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_aux_tp: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                aux_entry0_seen: false,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                aux_entry0: HwschAuxStatusEntry {
                    w0: 0,
                    w1: 0,
                    w2: 0,
                    w3: 0,
                    w4: 0,
                    w5: 0,
                    w11: 0,
                    tlv_tag: 0,
                    schedule_id: 0,
                    ring_id: 0,
                    exec_status: 0,
                    was_paused: false,
                    flush_reason: 0,
                },
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ppdu_seq: 1,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_m3_arm_status: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_disarm_reason: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                bcn_tx_ok: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                mgmt_tx_ok: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                mgmt_tx_err: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_ok: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_err: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_fes_end: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_last_sched_id: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                hwsch_last_cmd_status: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ring9_fes_end_count: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ring9_cmd_count: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                last_ring9_fes_end_w1: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                last_ring9_cmd_diag: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ring9_fes_ok_count: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                pending_mgmt: None,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                queued_mgmt: [None; MGMT_TX_SLOTS_PER_MAC - 1],
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                cca_wdog_hb_seen: false,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                cca_wdog_last_byte: 0,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                cca_wdog_last_rx_cnt: 0,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                cca_wdog_last_q6_rx: 0,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                cca_wdog_stuck_since_tsf: None,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                cca_wdog_cooldown_until_tsf: None,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                cca_wdog_recoveries: 0,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                tx_wdog_last_tx_cnt: 0,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                tx_wdog_stuck_since_tsf: None,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                tx_wdog_cooldown_until_tsf: None,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                tx_wdog_recoveries: 0,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                data_tx_expire_streak: 0,
                #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
                flush09_streak: 0,
            }
        }

        #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
        fn reset_2g_cca_watchdog(&mut self, clear_count: bool) {
            self.cca_wdog_hb_seen = false;
            self.cca_wdog_last_byte = 0;
            self.cca_wdog_last_rx_cnt = 0;
            self.cca_wdog_last_q6_rx = 0;
            self.cca_wdog_stuck_since_tsf = None;
            self.cca_wdog_cooldown_until_tsf = None;
            self.tx_wdog_last_tx_cnt = 0;
            self.tx_wdog_stuck_since_tsf = None;
            self.tx_wdog_cooldown_until_tsf = None;
            if clear_count {
                self.cca_wdog_recoveries = 0;
                self.tx_wdog_recoveries = 0;
            }
        }

        #[cfg(feature = "experimental_ota_tx_1chain")]
        pub(super) fn has_active_bcn(&self) -> bool {
            self.bcn_slots.iter().any(|s| s.active && s.len >= 24)
        }

        #[cfg(feature = "experimental_ota_tx_1chain")]
        fn active_bcn_count(&self) -> usize {
            self.bcn_slots
                .iter()
                .filter(|s| s.active && s.len >= 24)
                .count()
        }

        #[cfg(feature = "experimental_ota_tx_1chain")]
        pub(super) fn find_bcn_slot(&self, vdev_id: u8) -> Option<&VdevBeaconSlot> {
            self.bcn_slots
                .iter()
                .find(|s| s.active && s.len >= 24 && s.vdev_id == vdev_id)
        }

        #[cfg(feature = "experimental_ota_tx_1chain")]
        fn find_bcn_slot_mut(&mut self, vdev_id: u8) -> Option<&mut VdevBeaconSlot> {
            self.bcn_slots
                .iter_mut()
                .find(|s| s.active && s.vdev_id == vdev_id)
        }

        #[cfg(feature = "experimental_ota_tx_1chain")]
        fn is_vdev_ofdm_only(&self, vdev_id: u8) -> bool {
            if let Some(slot) = self.find_bcn_slot(vdev_id) {
                return slot.ofdm_only;
            }
            self.bcn_slots
                .iter()
                .find(|s| s.active && s.len >= 24)
                .is_some_and(|s| s.ofdm_only)
        }
    }

    struct GlobalRadioState {
        probe_done: bool,
        mission_hw_ready: bool,
        bdf_base: u32,
        bdf_len: usize,
        bdf_params: [rf_cal::BdfTpcAgcParams; 2],
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_glut_2g: Option<rf_cal::TxGlut2g>,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        tx_glut_5g: Option<rf_cal::TxGlut5g>,
        rf_a0_id: u32,
        rf_b_id: u32,
        vdev_start_mask: u32,
        vdev_up_armed_mask: u32,
        macs: [MacSafeState; 2],
        vdev_stats: [VdevStatsCounters; 16],
        peer_last_snr_db: [u8; crate::htc_wmi_htt::MAX_PEERS + 1],
        peer_rx_rate_kbps: [u32; crate::htc_wmi_htt::MAX_PEERS + 1],
        peer_tx_rate_kbps: [u32; crate::htc_wmi_htt::MAX_PEERS + 1],
        #[cfg(feature = "experimental_ota_tx_1chain")]
        data_tx: data_tx::State,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        mgmt_comp_q: [OtaMgmtTxCompletion; MGMT_TX_COMP_QUEUE_SLOTS],
        #[cfg(feature = "experimental_ota_tx_1chain")]
        mgmt_comp_head: usize,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        mgmt_comp_tail: usize,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ppdu_stats_q: [HttPpduStatsSample; PPDU_STATS_QUEUE_SLOTS],
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ppdu_stats_head: usize,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ppdu_stats_tail: usize,
        #[cfg(feature = "experimental_ota_tx_1chain")]
        ppdu_stats_seq: u32,
    }

    impl GlobalRadioState {
        const fn new() -> Self {
            Self {
                probe_done: false,
                mission_hw_ready: false,
                bdf_base: DEFAULT_BDF_DDR_BASE,
                bdf_len: IPQ8074_BDF_SIZE,
                bdf_params: [
                    rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f),
                    rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f),
                ],
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_glut_2g: None,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                tx_glut_5g: None,
                rf_a0_id: rf_cal::RFA_CHIP_ID_FAULT_SENTINEL,
                rf_b_id: rf_cal::RFA_CHIP_ID_FAULT_SENTINEL,
                vdev_start_mask: 0,
                vdev_up_armed_mask: 0,
                macs: [
                    MacSafeState::new(WmacId::Wmac0, 5180, [0x02, 0x80, 0x74, 0x52, 0x55, 0x54]),
                    MacSafeState::new(WmacId::Wmac2, 2412, [0x02, 0x80, 0x74, 0x52, 0x55, 0x55]),
                ],
                vdev_stats: [VdevStatsCounters::empty(); 16],
                peer_last_snr_db: [0; crate::htc_wmi_htt::MAX_PEERS + 1],
                peer_rx_rate_kbps: [0; crate::htc_wmi_htt::MAX_PEERS + 1],
                peer_tx_rate_kbps: [0; crate::htc_wmi_htt::MAX_PEERS + 1],
                #[cfg(feature = "experimental_ota_tx_1chain")]
                data_tx: data_tx::State::new(),
                #[cfg(feature = "experimental_ota_tx_1chain")]
                mgmt_comp_q: [OtaMgmtTxCompletion {
                    desc_id: 0,
                    pdev_id: 1,
                    reply_eid: 2,
                    status: 0,
                    ppdu_id: 0,
                    ack_rssi: 0,
                }; MGMT_TX_COMP_QUEUE_SLOTS],
                #[cfg(feature = "experimental_ota_tx_1chain")]
                mgmt_comp_head: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                mgmt_comp_tail: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ppdu_stats_q: [HttPpduStatsSample::empty(); PPDU_STATS_QUEUE_SLOTS],
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ppdu_stats_head: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ppdu_stats_tail: 0,
                #[cfg(feature = "experimental_ota_tx_1chain")]
                ppdu_stats_seq: 1,
            }
        }
    }

    struct BuildIdCell(UnsafeCell<BuildIdBuf>);
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe impl Sync for BuildIdCell {}

    struct GlobalStateCell(UnsafeCell<GlobalRadioState>);
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe impl Sync for GlobalStateCell {}

    static CACHED_BUILD_ID: BuildIdCell = BuildIdCell(UnsafeCell::new(BuildIdBuf::new()));
    static RADIO_STATE: GlobalStateCell = GlobalStateCell(UnsafeCell::new(GlobalRadioState::new()));

    #[inline]
    fn pdev_to_mac_idx(pdev_id: u32) -> usize {
        if pdev_id == 2 {
            1
        } else {
            0
        }
    }

    #[inline]
    fn mac_idx_to_wmac(mac_idx: usize) -> WmacId {
        // IPQ8074 hardware wiring (`q6_fw.elf 0x4b190508..0x4b19057c`, `0x4b2f69e0..0x4b2f6a38`,
        // `wcss_pwr.rs:440-472`): `mac0` (5G `PHYA0`) -> `WMAC0` (`0x0ca8_0000`, DOMAIN_A),
        // `mac1` (2.4G `PHYB`) -> `WMAC2` (`0x0cb0_0000`, DOMAIN_B).
        if mac_idx == 1 {
            WmacId::Wmac2
        } else {
            WmacId::Wmac0
        }
    }

    #[inline]
    pub(super) fn pdev_to_wmac(pdev_id: u32) -> WmacId {
        if pdev_id == 2 {
            WmacId::Wmac2
        } else {
            WmacId::Wmac0
        }
    }

    #[inline]
    fn pdev_to_phy(pdev_id: u32) -> PhyId {
        if pdev_id == 2 {
            PhyId::PhyB_2g
        } else {
            #[cfg(feature = "hk09_5g_phya1")]
            {
                PhyId::PhyA1_5gLo
            }
            #[cfg(not(feature = "hk09_5g_phya1"))]
            {
                PhyId::PhyA0_5gHi
            }
        }
    }

    #[inline]
    fn freq_mhz_to_ieee_channel(freq_mhz: u16) -> u32 {
        if freq_mhz >= 2412 && freq_mhz <= 2472 {
            u32::from((freq_mhz - 2407) / 5)
        } else if freq_mhz == 2484 {
            14
        } else if freq_mhz >= 5000 && freq_mhz <= 5900 {
            u32::from((freq_mhz - 5000) / 5)
        } else {
            36
        }
    }

    #[inline]
    fn rxdma_local_pkt_ring_paddr(mac_idx: usize) -> u32 {
        RXDMA_LOCAL_PKT_RING_BASE + (mac_idx as u32) * RXDMA_LOCAL_PKT_RING_STRIDE
    }

    #[inline]
    fn rxdma_fw_dest_ring_paddr(mac_idx: usize) -> u32 {
        RXDMA_FW_DEST_RING_BASE + (mac_idx as u32) * RXDMA_FW_DEST_RING_STRIDE
    }

    #[inline]
    fn rxdma_local_buf_pool_paddr(mac_idx: usize) -> u32 {
        RXDMA_LOCAL_PKT_BUF_BASE + (mac_idx as u32) * RXDMA_LOCAL_PKT_POOL_STRIDE
    }

    #[inline]
    fn rxdma_local_link_ring_paddr(mac_idx: usize) -> u32 {
        RXDMA_LOCAL_LINK_RING_BASE + (mac_idx as u32) * RXDMA_LOCAL_LINK_RING_STRIDE
    }

    #[inline]
    fn rxdma_local_link_buf_pool_paddr(mac_idx: usize) -> u32 {
        RXDMA_LOCAL_LINK_BUF_BASE + (mac_idx as u32) * RXDMA_LOCAL_LINK_POOL_STRIDE
    }

    #[inline]
    fn rxdma_local_status_ring_paddr(mac_idx: usize) -> u32 {
        RXDMA_LOCAL_STATUS_RING_BASE + (mac_idx as u32) * RXDMA_LOCAL_STATUS_RING_STRIDE
    }

    #[inline]
    fn rxdma_local_status_buf_pool_paddr(mac_idx: usize) -> u32 {
        RXDMA_LOCAL_STATUS_BUF_BASE + (mac_idx as u32) * RXDMA_LOCAL_STATUS_POOL_STRIDE
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn bcn_cmd_ring_paddr(mac_idx: usize) -> u32 {
        HWSCH_CMD_RING_DDR_BASE + (mac_idx as u32) * (HWSCH_CMD_RING_STRIDE * 2)
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn mgmt_cmd_ring_paddr(mac_idx: usize) -> u32 {
        bcn_cmd_ring_paddr(mac_idx) + HWSCH_CMD_RING_STRIDE
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn bcn_tlv_paddr(mac_idx: usize) -> u32 {
        TX_TLV_CHAIN_DDR_BASE + (mac_idx as u32) * (TX_TLV_SLOT_STRIDE * 2)
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn mgmt_tlv_paddr(mac_idx: usize) -> u32 {
        bcn_tlv_paddr(mac_idx) + TX_TLV_SLOT_STRIDE
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn status_ring_paddr(mac_idx: usize) -> u32 {
        HWSCH_STATUS_RING_DDR_BASE + (mac_idx as u32) * HWSCH_STATUS_RING_STRIDE
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn status_shadow_paddr(mac_idx: usize) -> u32 {
        HWSCH_STATUS_SHADOW_DDR_BASE + (mac_idx as u32) * 16
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn aux_srng_paddr(mac_idx: usize) -> u32 {
        HWSCH_AUX_SRNG_DDR_BASE + (mac_idx as u32) * HWSCH_AUX_SRNG_STRIDE
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn aux_srng_shadow_paddr(mac_idx: usize) -> u32 {
        HWSCH_AUX_SRNG_SHADOW_DDR_BASE + (mac_idx as u32) * 16
    }

    pub(super) fn copy_to_ddr(dst_paddr: u32, src: &[u8]) {
        if src.is_empty() {
            return;
        }
        let end = dst_paddr.saturating_add(src.len() as u32 - 1);
        if dst_paddr < STOCK_POOL_MIN || end > STOCK_POOL_MAX {
            return;
        }
        let mut i = 0usize;
        let len = src.len();
        let base = dst_paddr as usize;
        // Align destination to 8 bytes, then burst 64-bit word writes to cut uncached AXI beats 8x.
        while i < len && ((base + i) & 7) != 0 {
            // SAFETY: Bounds strictly verified inside `0x4b94_2000..=0x4b97_ffff`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u8, src[i]);
            }
            i += 1;
        }
        while i + 8 <= len {
            let word = u64::from_le_bytes([
                src[i],
                src[i + 1],
                src[i + 2],
                src[i + 3],
                src[i + 4],
                src[i + 5],
                src[i + 6],
                src[i + 7],
            ]);
            // SAFETY: `(base + i)` is 8-byte aligned and verified inside `STOCK_POOL_MIN..=STOCK_POOL_MAX`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u64, word);
            }
            i += 8;
        }
        while i + 4 <= len {
            let word = u32::from_le_bytes([src[i], src[i + 1], src[i + 2], src[i + 3]]);
            // SAFETY: `(base + i)` is 4-byte aligned and verified inside `STOCK_POOL_MIN..=STOCK_POOL_MAX`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u32, word);
            }
            i += 4;
        }
        while i < len {
            // SAFETY: Bounds strictly verified inside `0x4b94_2000..=0x4b97_ffff`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u8, src[i]);
            }
            i += 1;
        }
        smem::mem_barrier();
    }

    fn zero_ddr(dst_paddr: u32, len: usize) {
        if len == 0 {
            return;
        }
        let end = dst_paddr.saturating_add(len as u32 - 1);
        if dst_paddr < STOCK_POOL_MIN || end > STOCK_POOL_MAX {
            return;
        }
        let mut i = 0usize;
        let base = dst_paddr as usize;
        // Align destination to 8 bytes, then burst 64-bit word zeroes to cut uncached DDR beats 8x.
        while i < len && ((base + i) & 7) != 0 {
            // SAFETY: Bounds strictly verified inside `0x4b94_2000..=0x4b97_ffff`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u8, 0);
            }
            i += 1;
        }
        while i + 8 <= len {
            // SAFETY: `(base + i)` is 8-byte aligned and verified inside `STOCK_POOL_MIN..=STOCK_POOL_MAX`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u64, 0u64);
            }
            i += 8;
        }
        while i + 4 <= len {
            // SAFETY: `(base + i)` is 4-byte aligned and verified inside `STOCK_POOL_MIN..=STOCK_POOL_MAX`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u32, 0u32);
            }
            i += 4;
        }
        while i < len {
            // SAFETY: Bounds strictly verified inside `0x4b94_2000..=0x4b97_ffff`.
            unsafe {
                ptr::write_volatile((base + i) as *mut u8, 0);
            }
            i += 1;
        }
        smem::mem_barrier();
    }

    /// Publish live RF chip ID + RX packet/byte telemetry into SMEM item `421`
    /// (`rf=a0:0x<id>,b:0x<id> rx=<pkts>/<bytes>`) WITHOUT asserting SMP2P fatal.
    fn publish_smem_telemetry() {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (a0, b, pkts, bytes) = unsafe {
            let g = &*RADIO_STATE.0.get();
            let total_pkts = g.macs[0].rx_pkts.saturating_add(g.macs[1].rx_pkts);
            let total_bytes = g.macs[0].rx_bytes.saturating_add(g.macs[1].rx_bytes);
            (g.rf_a0_id, g.rf_b_id, total_pkts, total_bytes)
        };
        let mut msg = BuildIdBuf::new();
        #[cfg(feature = "hk09_5g_phya1")]
        msg.push_bytes(b"rf=a1:");
        #[cfg(not(feature = "hk09_5g_phya1"))]
        msg.push_bytes(b"rf=a0:");
        msg.push_hex32(a0);
        msg.push_bytes(b",b:");
        msg.push_hex32(b);
        msg.push_bytes(b" rx=");
        msg.push_u32_dec(pkts);
        msg.push_bytes(b"/");
        msg.push_u32_dec(bytes);
        let _ = smem::write_crash_reason_smem(msg.as_slice());
    }

    fn flush_free_local_pkt_ring(io: &mut PhysMmio, mac_idx: usize) {
        let rxdma = RxdmaController::new(mac_idx_to_wmac(mac_idx));
        let hw_tp_entries =
            (rxdma.read_ring_tp(io, RxdmaRingKind::LocalPkt) / 2) % RXDMA_RING_ENTRIES;
        let pool_base = rxdma_local_buf_pool_paddr(mac_idx);
        let ring_paddr = rxdma_local_pkt_ring_paddr(mac_idx);
        let mut advanced = false;
        let mut new_hp = 0u16;

        let mut guard = 0u16;
        while guard < RXDMA_RING_ENTRIES {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (slot, next_hp, pool_idx_opt) = unsafe {
                let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                let slot = st.rx_local_hp_entries % RXDMA_RING_ENTRIES;
                let next_hp = (slot + 1) % RXDMA_RING_ENTRIES;
                if next_hp == hw_tp_entries || st.free_pkt_head == st.free_pkt_tail {
                    (slot, next_hp, None)
                } else {
                    let q_idx = usize::from(st.free_pkt_head & 31);
                    let pool_idx = st.free_pkt_q[q_idx];
                    st.free_pkt_head = st.free_pkt_head.wrapping_add(1) & 31;
                    st.rx_local_hp_entries = next_hp;
                    (slot, next_hp, Some(pool_idx))
                }
            };
            let pool_idx = match pool_idx_opt {
                Some(v) => v,
                None => {
                    break;
                }
            };
            let buf_paddr = pool_base + u32::from(pool_idx) * RXDMA_LOCAL_PKT_BUF_SIZE;
            let desc =
                RxLocalPktSrcDesc::new_stock_fw(u64::from(buf_paddr), u32::from(pool_idx), 1);
            let desc_paddr = ring_paddr + u32::from(slot) * 8;
            // SAFETY: `desc_paddr` is 8-byte aligned inside `0x4b96_0400..=0x4b96_07ff`.
            unsafe {
                ptr::write_volatile(desc_paddr as usize as *mut RxLocalPktSrcDesc, desc);
            }
            new_hp = next_hp;
            advanced = true;
            guard += 1;
        }

        if advanced {
            smem::mem_barrier();
            rxdma.write_ring_hp(io, RxdmaRingKind::LocalPkt, new_hp * 2);
        }
    }

    fn repost_local_pkt_buf(io: &mut PhysMmio, mac_idx: usize, buf_paddr: u32, _cookie: u32) {
        let pool_base = rxdma_local_buf_pool_paddr(mac_idx);
        if buf_paddr < pool_base
            || buf_paddr + RXDMA_LOCAL_PKT_BUF_SIZE > pool_base + RXDMA_LOCAL_PKT_POOL_STRIDE
        {
            return;
        }
        let pool_idx = ((buf_paddr - pool_base) / RXDMA_LOCAL_PKT_BUF_SIZE) as u8;
        // Zero TLV header + first payload bytes strictly AFTER `FW_DEST` consumption so stale
        // metadata never lingers and in-flight buffers are never touched.
        zero_ddr(buf_paddr, 0x120);
        // Enqueue into zero-leak circular free-queue, then flush as many slots as `hw_tp` allows.
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            let next_tail = st.free_pkt_tail.wrapping_add(1) & 31;
            if next_tail != st.free_pkt_head {
                st.free_pkt_q[usize::from(st.free_pkt_tail & 31)] = pool_idx;
                st.free_pkt_tail = next_tail;
            }
        }
        flush_free_local_pkt_ring(io, mac_idx);
    }

    fn flush_free_local_link_ring(io: &mut PhysMmio, mac_idx: usize) {
        let rxdma = RxdmaController::new(mac_idx_to_wmac(mac_idx));
        let hw_tp_entries =
            (rxdma.read_ring_tp(io, RxdmaRingKind::LocalLink) / 2) % RXDMA_LOCAL_LINK_ENTRIES;
        let link_pool_base = rxdma_local_link_buf_pool_paddr(mac_idx);
        let ring_paddr = rxdma_local_link_ring_paddr(mac_idx);
        let mut advanced = false;
        let mut new_hp = 0u16;

        let mut guard = 0u16;
        while guard < RXDMA_LOCAL_LINK_ENTRIES {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (slot, next_hp, pool_idx_opt) = unsafe {
                let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                let slot = st.rx_link_hp_entries % RXDMA_LOCAL_LINK_ENTRIES;
                let next_hp = (slot + 1) % RXDMA_LOCAL_LINK_ENTRIES;
                if next_hp == hw_tp_entries || st.free_link_head == st.free_link_tail {
                    (slot, next_hp, None)
                } else {
                    let q_idx = usize::from(st.free_link_head & 31);
                    let pool_idx = st.free_link_q[q_idx];
                    st.free_link_head = st.free_link_head.wrapping_add(1) & 31;
                    st.rx_link_hp_entries = next_hp;
                    (slot, next_hp, Some(pool_idx))
                }
            };
            let pool_idx = match pool_idx_opt {
                Some(v) => v,
                None => {
                    break;
                }
            };
            let link_paddr = link_pool_base + u32::from(pool_idx) * RXDMA_LOCAL_LINK_BUF_SIZE;
            let desc =
                RxLocalPktSrcDesc::new_stock_fw(u64::from(link_paddr), u32::from(pool_idx), 3);
            let desc_paddr = ring_paddr + u32::from(slot) * 8;
            // SAFETY: `desc_paddr` is 8-byte aligned inside `0x4b96_0200..=0x4b96_03ff`.
            unsafe {
                ptr::write_volatile(desc_paddr as usize as *mut RxLocalPktSrcDesc, desc);
            }
            new_hp = next_hp;
            advanced = true;
            guard += 1;
        }

        if advanced {
            smem::mem_barrier();
            rxdma.write_ring_hp(io, RxdmaRingKind::LocalLink, new_hp * 2);
        }
    }

    fn repost_local_link_buf(io: &mut PhysMmio, mac_idx: usize, link_paddr: u32, _cookie: u32) {
        let link_pool_base = rxdma_local_link_buf_pool_paddr(mac_idx);
        if link_paddr < link_pool_base
            || link_paddr + RXDMA_LOCAL_LINK_BUF_SIZE
                > link_pool_base + RXDMA_LOCAL_LINK_POOL_STRIDE
        {
            return;
        }
        let pool_idx = ((link_paddr - link_pool_base) / RXDMA_LOCAL_LINK_BUF_SIZE) as u8;
        // Re-zero 128-byte `RX_MSDU_LINK` descriptor and stamp stock `0x4b1a03e8` `0x61` owner byte
        // strictly AFTER `FW_DEST` consumption.
        zero_ddr(link_paddr, RXDMA_LOCAL_LINK_BUF_SIZE as usize);
        // SAFETY: `link_paddr` is verified inside `0x4b95_a000..=0x4b95_afff`.
        unsafe {
            ptr::write_volatile(link_paddr as usize as *mut u8, 0x61);
        }
        // Enqueue into zero-leak circular free-queue, then flush as many slots as `hw_tp` allows.
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            let next_tail = st.free_link_tail.wrapping_add(1) & 31;
            if next_tail != st.free_link_head {
                st.free_link_q[usize::from(st.free_link_tail & 31)] = pool_idx;
                st.free_link_tail = next_tail;
            }
        }
        flush_free_local_link_ring(io, mac_idx);
    }

    fn refill_local_status_ring(io: &mut PhysMmio, mac_idx: usize) {
        let rxdma = RxdmaController::new(mac_idx_to_wmac(mac_idx));
        let hw_hp =
            (rxdma.read_ring_hp(io, RxdmaRingKind::LocalDesc) / 2) % RXDMA_LOCAL_STATUS_ENTRIES;
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let mut hp = unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            if (st.rx_status_hp_entries % RXDMA_LOCAL_STATUS_ENTRIES) != hw_hp {
                st.rx_status_hp_entries = hw_hp;
            }
            hw_hp
        };
        let hw_tp =
            (rxdma.read_ring_tp(io, RxdmaRingKind::LocalDesc) / 2) % RXDMA_LOCAL_STATUS_ENTRIES;
        let pool_base = rxdma_local_status_buf_pool_paddr(mac_idx);
        let ring_paddr = rxdma_local_status_ring_paddr(mac_idx);
        let mut advanced = false;

        let mut guard = 0u16;
        while guard < RXDMA_LOCAL_STATUS_ENTRIES {
            let next_hp = (hp + 1) % RXDMA_LOCAL_STATUS_ENTRIES;
            if next_hp == hw_tp {
                break;
            }
            let buf_paddr = pool_base + u32::from(hp) * RXDMA_LOCAL_STATUS_BUF_SIZE;
            let desc = RxLocalPktSrcDesc::new_stock_fw(u64::from(buf_paddr), u32::from(hp), 0);
            let desc_paddr = ring_paddr + u32::from(hp) * 8;
            // SAFETY: `desc_paddr` is 8-byte aligned inside `0x4b96_1000..=0x4b96_11ff`.
            unsafe {
                ptr::write_volatile(desc_paddr as usize as *mut RxLocalPktSrcDesc, desc);
            }
            hp = next_hp;
            advanced = true;
            guard += 1;
        }

        if advanced {
            smem::mem_barrier();
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                (*RADIO_STATE.0.get()).macs[mac_idx].rx_status_hp_entries = hp;
            }
            rxdma.write_ring_hp(io, RxdmaRingKind::LocalDesc, hp * 2);
        }
    }

    fn arm_fw_local_rxdma(io: &mut PhysMmio, mac_idx: usize) {
        let local_ring_paddr = rxdma_local_pkt_ring_paddr(mac_idx);
        let fw_dest_ring_paddr = rxdma_fw_dest_ring_paddr(mac_idx);
        let link_ring_paddr = rxdma_local_link_ring_paddr(mac_idx);
        let status_ring_paddr = rxdma_local_status_ring_paddr(mac_idx);
        let local_shadow_paddr = RXDMA_SHADOW_DDR_BASE + (mac_idx as u32) * 32;
        let fw_dest_shadow_paddr = local_shadow_paddr + 8;
        let link_shadow_paddr = local_shadow_paddr + 16;
        let status_shadow_paddr = local_shadow_paddr + 24;
        let pool_base = rxdma_local_buf_pool_paddr(mac_idx);
        let link_pool_base = rxdma_local_link_buf_pool_paddr(mac_idx);
        let status_pool_base = rxdma_local_status_buf_pool_paddr(mac_idx);

        zero_ddr(local_ring_paddr, (RXDMA_RING_ENTRIES as usize) * 8);
        zero_ddr(fw_dest_ring_paddr, (RXDMA_RING_ENTRIES as usize) * 32);
        zero_ddr(link_ring_paddr, (RXDMA_LOCAL_LINK_ENTRIES as usize) * 8);
        zero_ddr(status_ring_paddr, (RXDMA_LOCAL_STATUS_ENTRIES as usize) * 8);
        zero_ddr(link_pool_base, RXDMA_LOCAL_LINK_POOL_STRIDE as usize);
        zero_ddr(status_pool_base, RXDMA_LOCAL_STATUS_POOL_STRIDE as usize);
        zero_ddr(pool_base, RXDMA_LOCAL_PKT_POOL_STRIDE as usize);
        zero_ddr(local_shadow_paddr, 32);

        // Arm ALL FOUR stock FW-owned `RXDMA0` rings (`wal_rx_init 0x4b2110a0` mask `0x0001_000b`):
        // 1. `LocalDesc` (`+0x0150` / `+0x2018`, `r18 == 0` STATUS_BUF SRC)
        // 2. `LocalPkt` (`+0x0070` / `+0x2008`, `r18 == 1` PKT_BUF SRC)
        // 3. `LocalLinkDesc` (`+0x0208` / `+0x2028`, `r18 == 3` 128 B RX_MSDU_LINK SRC)
        // 4. `FwDest` (`+0x0314` / `+0x2040`, `r17 == 0` FW_DEST DST)
        let rxdma = RxdmaController::new(mac_idx_to_wmac(mac_idx));
        rxdma.setup_ring(
            io,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::LocalDesc,
                ring_id: 0,
                base_paddr: u64::from(status_ring_paddr),
                ring_size_dwords: RXDMA_LOCAL_STATUS_ENTRIES * 2,
                entry_size_dwords: 2,
                ptr_writeback_paddr: u64::from(status_shadow_paddr),
                misc_flags: 0x0000_0040,
            },
        );
        rxdma.setup_ring(
            io,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::LocalPkt,
                ring_id: 1,
                base_paddr: u64::from(local_ring_paddr),
                ring_size_dwords: RXDMA_RING_ENTRIES * 2,
                entry_size_dwords: 2,
                ptr_writeback_paddr: u64::from(local_shadow_paddr),
                misc_flags: 0x0000_0040,
            },
        );
        rxdma.setup_ring(
            io,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::LocalLink,
                ring_id: 3,
                base_paddr: u64::from(link_ring_paddr),
                ring_size_dwords: RXDMA_LOCAL_LINK_ENTRIES * 2,
                entry_size_dwords: 2,
                ptr_writeback_paddr: u64::from(link_shadow_paddr),
                misc_flags: 0x0000_0040,
            },
        );
        rxdma.setup_ring(
            io,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::FwDest,
                ring_id: 0,
                base_paddr: u64::from(fw_dest_ring_paddr),
                ring_size_dwords: RXDMA_RING_ENTRIES * 8,
                entry_size_dwords: 8,
                ptr_writeback_paddr: u64::from(fw_dest_shadow_paddr),
                misc_flags: 0x0000_0040,
            },
        );

        // Keep the per-MAC internal links quiesced until both ends are configured.
        ap_rx::init_mac(io, mac_idx_to_wmac(mac_idx));
        rxdma.configure_local_aux_buf_sizes(
            io,
            RXDMA_LOCAL_STATUS_BUF_SIZE,
            RXDMA_LOCAL_LINK_BUF_SIZE,
        );
        rxdma.enable_rxdma0_local_fw_rx(io, RXDMA_LOCAL_PKT_BUF_SIZE);

        let status_post = RXDMA_LOCAL_STATUS_ENTRIES - 1;
        let mut s_slot = 0u16;
        while s_slot < status_post {
            let buf_paddr = status_pool_base + u32::from(s_slot) * RXDMA_LOCAL_STATUS_BUF_SIZE;
            let desc = RxLocalPktSrcDesc::new_stock_fw(u64::from(buf_paddr), u32::from(s_slot), 0);
            let desc_paddr = status_ring_paddr + u32::from(s_slot) * 8;
            // SAFETY: `desc_paddr` is 8-byte aligned inside `0x4b96_1000..=0x4b96_11ff`.
            unsafe {
                ptr::write_volatile(desc_paddr as usize as *mut RxLocalPktSrcDesc, desc);
            }
            s_slot += 1;
        }

        let link_post = RXDMA_LOCAL_LINK_ENTRIES - 1;
        let mut l_slot = 0u16;
        while l_slot < link_post {
            let link_paddr = link_pool_base + u32::from(l_slot) * RXDMA_LOCAL_LINK_BUF_SIZE;
            // Stamp stock `0x4b1a03e8` `0x61` owner/header byte into each 128-byte `RX_MSDU_LINK`.
            // SAFETY: `link_paddr` is 128-byte aligned inside `0x4b95_a000..=0x4b95_afff`.
            unsafe {
                ptr::write_volatile(link_paddr as usize as *mut u8, 0x61);
            }
            let desc = RxLocalPktSrcDesc::new_stock_fw(u64::from(link_paddr), u32::from(l_slot), 3);
            let desc_paddr = link_ring_paddr + u32::from(l_slot) * 8;
            // SAFETY: `desc_paddr` is 8-byte aligned inside `0x4b96_0200..=0x4b96_03ff`.
            unsafe {
                ptr::write_volatile(desc_paddr as usize as *mut RxLocalPktSrcDesc, desc);
            }
            l_slot += 1;
        }

        let post_count = RXDMA_RING_ENTRIES - 1;
        let mut slot = 0u16;
        while slot < post_count {
            let buf_paddr = pool_base + u32::from(slot) * RXDMA_LOCAL_PKT_BUF_SIZE;
            let desc = RxLocalPktSrcDesc::new_stock_fw(u64::from(buf_paddr), u32::from(slot), 1);
            let desc_paddr = local_ring_paddr + u32::from(slot) * 8;
            // SAFETY: `desc_paddr` is 8-byte aligned inside `0x4b96_0400..=0x4b96_07ff`.
            unsafe {
                ptr::write_volatile(desc_paddr as usize as *mut RxLocalPktSrcDesc, desc);
            }
            slot += 1;
        }
        smem::mem_barrier();

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            st.rx_local_hp_entries = post_count;
            st.rx_link_hp_entries = link_post;
            st.rx_status_hp_entries = status_post;
            st.rx_fw_dest_tp_dw = 0;
            st.rx_zero_desc_retries = 0;
            // Seed the single unposted tail slot of each ring (`post_count` / `link_post`) into
            // the circular free-queues so 100% of pool slots stay tracked with zero leaks!
            st.free_pkt_q[0] = post_count as u8;
            st.free_pkt_head = 0;
            st.free_pkt_tail = 1;
            st.free_link_q[0] = link_post as u8;
            st.free_link_head = 0;
            st.free_link_tail = 1;
            #[cfg(feature = "hk09_5g_phya1")]
            {
                st.rx_last_mgmt_fc_len = 0;
                st.rx_first_reject_diag = 0;
            }
        }
        rxdma.write_ring_hp(io, RxdmaRingKind::LocalDesc, status_post * 2);
        rxdma.write_ring_hp(io, RxdmaRingKind::LocalLink, link_post * 2);
        rxdma.write_ring_hp(io, RxdmaRingKind::LocalPkt, post_count * 2);
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn submit_hwsch_cmd(
        io: &mut PhysMmio,
        mac_idx: usize,
        ring_idx: u8,
        ring_base_paddr: u32,
        cur_hp: &mut u16,
        cmd: &HwschSchedulerCmd,
    ) -> Option<()> {
        let slot = (*cur_hp) % HWSCH_CMD_RING_ENTRIES;
        let next_hp = (slot + 1) % HWSCH_CMD_RING_ENTRIES;
        let hwsch = HwschController::new(mac_idx_to_wmac(mac_idx));
        let hw_tp = hwsch.read_cmd_ring_tp(io, ring_idx).ok()?;
        if hw_tp >= HWSCH_CMD_RING_ENTRIES || next_hp == hw_tp {
            return None;
        }

        let slot_paddr = ring_base_paddr + u32::from(slot) * 40;
        // SAFETY: `slot_paddr` is 4-byte aligned inside `0x4b95_d000..=0x4b95_dfff`.
        unsafe {
            ptr::write_volatile(slot_paddr as usize as *mut HwschSchedulerCmd, *cmd);
        }
        smem::mem_barrier();

        hwsch.write_cmd_ring_hp(io, ring_idx, next_hp).ok()?;
        *cur_hp = next_hp;
        Some(())
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[inline]
    fn tid_to_wmm_ac(tid: u8) -> usize {
        match tid & 0x07 {
            1 | 2 => 1, // BK
            4 | 5 => 2, // VI
            6 | 7 => 3, // VO
            _ => 0,     // BE
        }
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    impl GlobalRadioState {
        fn lookup_peer_snr_by_mac(&self, mac_idx: usize, ra_mac: [u8; 6]) -> u32 {
            let mut slot = 1usize;
            while slot <= crate::htc_wmi_htt::MAX_PEERS {
                // SAFETY: Single-threaded Q6 T0 execution.
                let peer = unsafe { &super::PEER_KEYS[slot] };
                if peer.sw_peer_id == slot as u16 && peer.peer_mac == ra_mac {
                    let snr = self.peer_last_snr_db[slot];
                    if snr > 0 {
                        return u32::from(snr);
                    }
                    break;
                }
                slot += 1;
            }
            let mac_snr = self.macs[mac_idx].last_rx_snr_db;
            if mac_snr > 0 {
                u32::from(mac_snr)
            } else {
                25
            }
        }

        fn push_ppdu_stats(&mut self, sample: HttPpduStatsSample) {
            let next_tail = (self.ppdu_stats_tail + 1) % PPDU_STATS_QUEUE_SLOTS;
            if next_tail == self.ppdu_stats_head {
                // Bounded FIFO: drop oldest unread sample so latest TX rate always reaches host.
                self.ppdu_stats_head = (self.ppdu_stats_head + 1) % PPDU_STATS_QUEUE_SLOTS;
            }
            self.ppdu_stats_q[self.ppdu_stats_tail] = sample;
            self.ppdu_stats_tail = next_tail;
        }

        fn complete_mgmt(
            &mut self,
            mac_idx: usize,
            completion: Option<OtaMgmtTxCompletion>,
            ra_mac: [u8; 6],
            vdev_id: u8,
            status: u8,
        ) {
            let ack_rssi = if status == 0 {
                let st = &mut self.macs[mac_idx];
                st.mgmt_tx_ok = st.mgmt_tx_ok.saturating_add(1);
                self.lookup_peer_snr_by_mac(mac_idx, ra_mac)
            } else {
                let st = &mut self.macs[mac_idx];
                st.mgmt_tx_err = st.mgmt_tx_err.saturating_add(1);
                0
            };
            if let Some(vs) = self.vdev_stats.get_mut(usize::from(vdev_id)) {
                vs.tx_frames[3] = vs.tx_frames[3].saturating_add(1);
                if status != 0 {
                    vs.tx_failures[3] = vs.tx_failures[3].saturating_add(1);
                    vs.tx_not_acked = vs.tx_not_acked.saturating_add(1);
                }
            }

            if let Some(mut comp) = completion {
                comp.ack_rssi = ack_rssi;
                let next_tail = (self.mgmt_comp_tail + 1) % MGMT_TX_COMP_QUEUE_SLOTS;
                if next_tail != self.mgmt_comp_head {
                    comp.status = u32::from(status != 0);
                    self.mgmt_comp_q[self.mgmt_comp_tail] = comp;
                    self.mgmt_comp_tail = next_tail;
                }
            }
        }

        // The two rings can report the same command or publish in either order.
        fn process_tx_event(&mut self, mac_idx: usize, event: HwschTxEvent) {
            let st = &mut self.macs[mac_idx];
            let schedule_id = event.schedule_id();
            let status = if let Some((tx, _, bcn_vdev_id)) = st
                .pending_bcn
                .as_mut()
                .filter(|(tx, _, _)| tx.schedule_id == schedule_id)
            {
                let vdev_id = *bcn_vdev_id;
                let Some(status) = tx.observe(event) else {
                    return;
                };
                st.pending_bcn = None;
                self.data_tx.beacon_complete(mac_idx, vdev_id, status == 0);
                if status == 0 {
                    st.bcn_tx_ok = st.bcn_tx_ok.saturating_add(1);
                    if let Some(slot) = st.find_bcn_slot_mut(vdev_id) {
                        slot.tx_ok = slot.tx_ok.saturating_add(1);
                    }
                } else if let Some(slot) = st.find_bcn_slot_mut(vdev_id) {
                    slot.tx_err = slot.tx_err.saturating_add(1);
                }
                status
            } else if let Some(entry) = st
                .pending_mgmt
                .as_mut()
                .filter(|entry| entry.tx.schedule_id == schedule_id)
            {
                let result = entry.tx.observe(event);
                if entry.age_ticks >= MGMT_TX_TIMEOUT_TICKS {
                    // The host descriptor has already been returned. Only the
                    // DMA buffer remains reserved until command retirement.
                    if entry.tx.command_seen() {
                        st.pending_mgmt = None;
                        zero_ddr(mgmt_tlv_paddr(mac_idx), HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
                    }
                    return;
                }
                let Some(status) = result else {
                    return;
                };
                let completed = *entry;
                st.pending_mgmt = None;
                zero_ddr(mgmt_tlv_paddr(mac_idx), HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
                self.complete_mgmt(
                    mac_idx,
                    completed.completion,
                    completed.ra_mac,
                    completed.vdev_id,
                    status,
                );
                status
            } else {
                let Some(outcome) = self.data_tx.observe(mac_idx, event) else {
                    return;
                };
                let ac = tid_to_wmm_ac(outcome.tid);
                let tried = u32::from(outcome.mpdu_tried.max(1));
                let acked = u32::from(outcome.mpdu_success);
                let failed = tried.saturating_sub(acked);
                if let Some(vs) = self.vdev_stats.get_mut(usize::from(outcome.vdev_id)) {
                    vs.tx_frames[ac] = vs.tx_frames[ac].saturating_add(tried);
                    if acked > 0 {
                        vs.last_tx_rate_kbps = outcome.rate_kbps;
                    }
                    if failed > 0 {
                        vs.tx_failures[ac] = vs.tx_failures[ac].saturating_add(failed);
                        vs.tx_retries[ac] =
                            vs.tx_retries[ac].saturating_add(u32::from(outcome.retries));
                        vs.tx_not_acked = vs.tx_not_acked.saturating_add(failed);
                    }
                }
                let pid = usize::from(outcome.peer_id);
                // Linux `ath11k_update_per_peer_tx_stats` (`dp_rx.c`) unconditionally
                // overwrites `arsta->txrate` whenever `HTT_PPDU_STATS_TAG_USR_RATE` is
                // present, even if `mpdu_success == 0`. Emit `HTT_PPDU_STATS_IND` (and
                // update `peer_tx_rate_kbps`) strictly on ACKed unicast deliveries so
                // `iw station dump` `tx bitrate` always reflects true ACKed OTA TX rates.
                if acked > 0
                    && !outcome.is_group
                    && (1..=crate::htc_wmi_htt::MAX_PEERS).contains(&pid)
                {
                    self.peer_tx_rate_kbps[pid] = outcome.rate_kbps;
                    let now_tsf =
                        HwschController::new(mac_idx_to_wmac(mac_idx)).read_tsf1_lo(&PhysMmio);
                    let fes_us = now_tsf.wrapping_sub(outcome.started_tsf).clamp(40, 20_000);
                    let peer_snr = self.peer_last_snr_db[pid];
                    let ack_snr = if peer_snr > 0 {
                        u32::from(peer_snr)
                    } else if self.macs[mac_idx].last_rx_snr_db > 0 {
                        u32::from(self.macs[mac_idx].last_rx_snr_db)
                    } else {
                        25
                    };
                    let ppdu_id = self.ppdu_stats_seq;
                    self.ppdu_stats_seq = self.ppdu_stats_seq.wrapping_add(1).max(1);
                    self.push_ppdu_stats(HttPpduStatsSample {
                        pdev_id: mac_idx as u8 + 1,
                        mac_id: mac_idx as u8,
                        ppdu_id,
                        sched_cmdid: outcome.sched_cmdid,
                        ring_id: HWSCH_RING_MGMT,
                        tsf_l32: now_tsf,
                        sw_peer_id: outcome.peer_id,
                        // Linux `ath11k_update_per_peer_tx_stats` skips `succ_pkts`/`succ_bytes`
                        // whenever `tid >= HTT_PPDU_STATS_NON_QOS_TID (16)`. Always report a valid
                        // data TID (`0..15`) for unicast data frames (including `NOHT` non-QoS).
                        tid: if outcome.tid < 16 { outcome.tid } else { 0 },
                        preamble: outcome.preamble,
                        mcs_or_rate_code: outcome.mcs_or_rate_code,
                        nss: outcome.nss.clamp(1, 4),
                        bw_mhz: outcome.bw_mhz,
                        gi: outcome.gi,
                        status: HTT_PPDU_STATS_USER_STATUS_OK,
                        ack_rssi_db: ack_snr,
                        mpdu_tried: u16::from(outcome.mpdu_tried.max(1)),
                        mpdu_success: u16::from(outcome.mpdu_success),
                        long_retries: outcome.retries,
                        short_retries: 0,
                        msdu_success: u16::from(outcome.mpdu_success),
                        success_bytes: outcome.success_bytes,
                        fes_duration_us: fes_us,
                        seq_num: outcome.seq_num,
                        is_ampdu: outcome.is_ampdu,
                    });
                }
                outcome.status
            };
            let st = &mut self.macs[mac_idx];
            st.hwsch_last_sched_id = schedule_id;
            st.hwsch_last_cmd_status = status;
            if status == 0 {
                st.tx_ok = st.tx_ok.saturating_add(1);
                #[cfg(feature = "hk09_5g_phya1")]
                {
                    st.data_tx_expire_streak = 0;
                    st.flush09_streak = 0;
                }
            } else {
                st.tx_err = st.tx_err.saturating_add(1);
            }
        }
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn beacon_period_us(interval_tu: u32) -> u32 {
        let interval = if interval_tu == 0 { 100 } else { interval_tu };
        interval.min(u32::from(u16::MAX)) * 1024
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn mac_idx_to_master_and_rf_phy(mac_idx: usize) -> (PhyId, PhyId) {
        if mac_idx == 1 {
            (PhyId::PhyB_2g, PhyId::PhyB_2g)
        } else {
            #[cfg(feature = "hk09_5g_phya1")]
            {
                (PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo)
            }
            #[cfg(not(feature = "hk09_5g_phya1"))]
            {
                (PhyId::PhyA0_5gHi, PhyId::PhyA0_5gHi)
            }
        }
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[allow(clippy::too_many_arguments)]
    fn submit_1chain_cmd_type2_frame(
        io: &mut PhysMmio,
        mac_idx: usize,
        ring_idx: u8,
        tlv_paddr: u32,
        frame_paddr: u32,
        frame_len_no_fcs: u16,
        vdev_id: u8,
        is_beacon: bool,
        no_ack: bool,
        frame_ctl: u16,
        seq_num: u16,
        ra_mac: [u8; 6],
        ta_mac: [u8; 6],
        protection: Option<(u16, [u8; 8])>,
    ) -> Option<u32> {
        let is_5ghz = mac_idx == 0;
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (ppdu_id, tx_chain_mask, tx_pwr_half_dbm, bcn_ofdm_only) = unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            if !st.vdev_up || !st.tx_armed {
                return None;
            }
            let pid = if st.ppdu_seq == 0 { 1 } else { st.ppdu_seq };
            let next_pid = pid.wrapping_add(1);
            st.ppdu_seq = if next_pid == 0 { 1 } else { next_pid };
            let chain_mask = if !is_5ghz && st.active_tx_chain_mask == rf_cal::TWO_CHAIN_01_MASK {
                rf_cal::TWO_CHAIN_01_MASK
            } else if is_5ghz && st.active_tx_chain_mask == rf_cal::COUPLED_5G_2CHAIN_45_MASK {
                rf_cal::COUPLED_5G_2CHAIN_45_MASK
            } else if is_5ghz && st.active_tx_chain_mask == rf_cal::COUPLED_5G_CHAIN_4_MASK {
                rf_cal::COUPLED_5G_CHAIN_4_MASK
            } else {
                rf_cal::SINGLE_CHAIN_0_MASK
            };
            let max_pwr = if chain_mask == rf_cal::TWO_CHAIN_01_MASK
                || chain_mask == rf_cal::COUPLED_5G_2CHAIN_45_MASK
            {
                28
            } else {
                20
            };
            (
                pid,
                chain_mask,
                st.tx_power_half_dbm.min(max_pwr),
                st.is_vdev_ofdm_only(vdev_id),
            )
        };

        let params = HwschTxFrameParams {
            tlv_base_paddr: u64::from(tlv_paddr),
            frame_paddr: u64::from(frame_paddr),
            frame_len_no_fcs,
            ppdu_id,
            ring_idx,
            mac_id: mac_idx as u8,
            vdev_id,
            is_5ghz,
            is_beacon,
            no_ack,
            frame_ctl,
            seq_num,
            ra_mac,
            ta_mac,
            tx_chain_mask,
            tx_power_half_dbm: tx_pwr_half_dbm,
        };

        // On 2.4 GHz OFDM-only BSS (OpenWrt default `legacy_rates=0`, supported rates 6..54 Mbps),
        // transmit Beacons and Management frames at 6 Mbps OFDM instead of 11b CCK.
        let ofdm_attempt = if !is_5ghz && bcn_ofdm_only {
            let retries = if is_beacon || no_ack { 0 } else { 6 };
            Some(TxRateAttempt::new(LegacyTxRate::Ofdm6M, retries))
        } else {
            None
        };

        let mut local_tlv = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
        let cmd = if let Some((id, iv)) = protection {
            let slot = usize::from(id);
            if slot == 0 || slot > crate::htc_wmi_htt::MAX_PEERS {
                return None;
            }
            // SAFETY: the WMI worker owns the peer table. No other command
            // can delete this key or reserve its next PN during construction.
            let peer = unsafe { &mut super::PEER_KEYS[slot] };
            let (cmd, wire_iv) = if let Some(attempt) = ofdm_attempt {
                build_hwsch_offloaded_mgmt_tx_with_rate(&mut local_tlv, &params, peer, iv, attempt)
                    .ok()?
            } else {
                build_hwsch_offloaded_mgmt_tx(&mut local_tlv, &params, peer, iv).ok()?
            };
            if wire_iv != iv {
                // Only the private DMA slot is writable after WMI staging.
                let offset = if frame_ctl & 0x8000 != 0 { 28 } else { 24 };
                copy_to_ddr(frame_paddr + offset, &wire_iv);
            }
            cmd
        } else if let Some(attempt) = ofdm_attempt {
            build_hwsch_cmd_type2_tx_with_rate(&mut local_tlv, &params, attempt).ok()?
        } else {
            build_hwsch_cmd_type2_tx(&mut local_tlv, &params).ok()?
        };
        copy_to_ddr(tlv_paddr, &local_tlv);
        if protection.is_some() {
            for byte in &mut local_tlv[0x218..0x238] {
                // SAFETY: these bytes are the local TX_PEER_ENTRY key copy.
                unsafe { ptr::write_volatile(byte, 0) };
            }
        }

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            let txpcu = TxPcuController::new(mac_idx_to_wmac(mac_idx));
            let before = if st.first_tx_dma.is_none() {
                Some(txpcu.read_tx_pipeline_xray(io).0)
            } else {
                None
            };
            if ring_idx == HWSCH_RING_BEACON {
                submit_hwsch_cmd(
                    io,
                    mac_idx,
                    ring_idx,
                    bcn_cmd_ring_paddr(mac_idx),
                    &mut st.hwsch_bcn_hp,
                    &cmd,
                )?;
                st.pending_bcn = Some((
                    PendingHwschTx::new(cmd.schedule_id, false),
                    frame_paddr,
                    vdev_id,
                ));
                if let Some(slot) = st.find_bcn_slot_mut(vdev_id) {
                    slot.seq = slot.seq.wrapping_add(1) & 0x0fff;
                }
                st.bcn_submitted = st.bcn_submitted.wrapping_add(1);
            } else {
                if submit_hwsch_cmd(
                    io,
                    mac_idx,
                    ring_idx,
                    mgmt_cmd_ring_paddr(mac_idx),
                    &mut st.hwsch_mgmt_hp,
                    &cmd,
                )
                .is_none()
                {
                    zero_ddr(tlv_paddr, HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
                    return None;
                }
            }
            if let Some(snapshot) = before {
                st.first_tx_dma = Some((snapshot, txpcu.read_tx_pipeline_xray(io).0));
            }
        }
        Some(cmd.schedule_id)
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn m3_tx_ready(_io: &PhysMmio, mac_idx: usize) -> bool {
        let (master, _) = mac_idx_to_master_and_rf_phy(mac_idx);
        let rf_bus = HexagonPhysicalMmio::new();
        let status = rf_bus.read32(master.reg(phy_regs::PCSS_M3_TX_XRAY_STATUS));
        status & 0xc000_0000 == 0x8000_0000
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn arm_single_chain_tx(io: &mut PhysMmio, mac_idx: usize, _phy: PhyId) {
        let is_5ghz = mac_idx == 0;
        let (master_phy, rf_phy) = mac_idx_to_master_and_rf_phy(mac_idx);
        let mac = mac_idx_to_wmac(mac_idx);

        // Always use `HexagonPhysicalMmio` (NEVER `DirectPhysicalMmio`!).
        let mut rf_bus = HexagonPhysicalMmio::new();

        // Strictly require PLL lock (`+0x1d6024 bit[14] == 1` on Synth0, or `+0x1d6824 bit[14] == 1`
        // on Synth1 for HK09 coupled 5 GHz 20/40/80 MHz where `IRON2G_SYNTH_CHAN_CFG = 0x00f0_xxxx`
        // runs exclusively on Synth1 while Synth0 is powered down per stock `q6_fw.elf`
        // `set_synth_channel 0x4b3b9400..2c` / `0x4b3b9780`) AND `PHY_ON_ACK`
        // (`WMAC + 0x0fd1c bit[3] == 1` or `master_phy + 0x1a0090 bit[10] == 1`) BEFORE
        // loading TX tables and unmuting `PHYRF + 0x1A1B4C`. Bound-poll on `wifi reload` /
        // `VDEV_RESTART` so a trailing `MACTX_PHY_ON` ACK never leaves TX disarmed (`0 dBm`).
        const IRON2G_SYNTH1_PLL_STAT: u32 = phy_regs::IRON2G_SYNTH0_PLL_STAT + 0x0800;
        let mut pll_locked = false;
        let mut phy_on_acked = false;
        let mut retried_phy_on = false;
        let mut wait_iter = 0u32;
        while wait_iter < 64_000 {
            let pll0_stat = rf_bus.read32(rf_phy.reg(phy_regs::IRON2G_SYNTH0_PLL_STAT));
            let pll0_ok = pll0_stat != rf_cal::RFA_CHIP_ID_FAULT_SENTINEL
                && (pll0_stat & phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT) != 0;
            let pll1_ok = if is_5ghz && master_phy != rf_phy {
                let pll1_stat = rf_bus.read32(rf_phy.reg(IRON2G_SYNTH1_PLL_STAT));
                pll1_stat != rf_cal::RFA_CHIP_ID_FAULT_SENTINEL
                    && (pll1_stat & phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT) != 0
            } else {
                false
            };
            pll_locked = pll0_ok || pll1_ok;
            let rx_ready = io.read32(mac.phys_base() + RxPcuController::WMAC_RX_READY_STATUS_OFF);
            let phy_on_stat = rf_bus.read32(master_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
            phy_on_acked = (rx_ready & (1 << 3)) != 0 || (phy_on_stat & (1 << 10)) != 0;
            if pll_locked && phy_on_acked {
                break;
            }
            if !phy_on_acked && !retried_phy_on && wait_iter == 16_000 {
                retried_phy_on = true;
                let _ = m3_loader::trigger_phy_on_or_reboot(master_phy.phys_base());
                RxPcuController::new(mac).restart_pcu_receive(io);
            }
            boot_asm::cpu_pause();
            wait_iter += 1;
        }
        if !pll_locked || !phy_on_acked {
            rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                st.tx_m3_arm_status = if !phy_on_acked { 7 } else { 9 };
                st.tx_disarm_reason = if !phy_on_acked { 2 } else { 1 };
            }
            return;
        }

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (cached_params, chan_freq) = unsafe {
            let g = &*RADIO_STATE.0.get();
            (g.bdf_params[mac_idx], g.macs[mac_idx].chan_freq_mhz)
        };
        // phySetPri20Chan uses the same selector for both baseband paths (and coupled slave RF PHY).
        let primary = rf_bus.read32(master_phy.reg(phy_regs::RXTD_PRI20_CHAN)) & 7;
        let tx_primary_reg = master_phy.reg(phy_regs::TXTD_PRI20_CHAN);
        let tx_primary = rf_bus.read32(tx_primary_reg);
        rf_bus.write32(tx_primary_reg, (tx_primary & 0x0001_0100) | primary);
        if rf_phy != master_phy {
            let rf_tx_primary_reg = rf_phy.reg(phy_regs::TXTD_PRI20_CHAN);
            let rf_tx_primary = rf_bus.read32(rf_tx_primary_reg);
            rf_bus.write32(rf_tx_primary_reg, (rf_tx_primary & 0x0001_0100) | primary);
        }
        rf_bus.barrier();

        let arm_rep = if is_5ghz && master_phy != rf_phy {
            // SAFETY: Mission init finishes before WMI can arm a vdev.
            let state = unsafe { &*RADIO_STATE.0.get() };
            let calibration_5g = state.tx_glut_5g.as_ref().map(|curve| (curve, chan_freq));
            let use_2chain_5g = (state.macs[mac_idx].tx_chain_mask & rf_cal::TWO_CHAIN_01_MASK)
                == rf_cal::TWO_CHAIN_01_MASK;
            let res = if use_2chain_5g {
                rf_cal::enable_hk09_5g_2chain_tx_with_glut(
                    &mut rf_bus,
                    cached_params,
                    rf_cal::MAX_SAFE_2CHAIN_TX_POWER_QDBM,
                    calibration_5g,
                )
            } else {
                rf_cal::enable_hk09_5g_1chain_tx_with_glut(
                    &mut rf_bus,
                    cached_params,
                    rf_cal::MAX_SAFE_1CHAIN_TX_POWER_QDBM,
                    calibration_5g,
                )
            };
            match res {
                Ok(r) => r,
                Err(_) => {
                    rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                        st.tx_m3_arm_status = 6;
                        st.tx_disarm_reason = 3;
                    }
                    return;
                }
            }
        } else {
            // SAFETY: Mission init finishes before WMI can arm a vdev.
            let state = unsafe { &*RADIO_STATE.0.get() };
            let calibration = state.tx_glut_2g.as_ref().map(|curve| (curve, chan_freq));
            let use_2chain = !is_5ghz
                && (state.macs[mac_idx].tx_chain_mask & rf_cal::TWO_CHAIN_01_MASK)
                    == rf_cal::TWO_CHAIN_01_MASK;
            let res = if use_2chain {
                rf_cal::enable_2g_2chain_calibrated_tx_with_glut(
                    &mut rf_bus,
                    cached_params,
                    rf_cal::MAX_SAFE_2CHAIN_TX_POWER_QDBM,
                    calibration,
                )
            } else {
                rf_cal::enable_single_chain_tx_with_glut(
                    &mut rf_bus,
                    rf_phy,
                    cached_params,
                    rf_cal::MAX_SAFE_1CHAIN_TX_POWER_QDBM,
                    calibration,
                )
            };
            match res {
                Ok(r) => r,
                Err(_) => {
                    rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                        st.tx_m3_arm_status = 6;
                        st.tx_disarm_reason = 3;
                    }
                    return;
                }
            }
        };

        let eff_chain_mask = if is_5ghz && master_phy != rf_phy {
            // HK09 coupled 5 GHz: physical RF chains 0 / 0+1 on slave `PHYA1` map to MAC/AMPI
            // chains 4 (`0x10`) / 4+5 (`0x30`).
            if arm_rep.tx_chain_mask == rf_cal::TWO_CHAIN_01_MASK {
                rf_cal::COUPLED_5G_2CHAIN_45_MASK
            } else {
                rf_cal::COUPLED_5G_CHAIN_4_MASK
            }
        } else if !is_5ghz && arm_rep.tx_chain_mask == rf_cal::TWO_CHAIN_01_MASK {
            rf_cal::TWO_CHAIN_01_MASK
        } else {
            rf_cal::SINGLE_CHAIN_0_MASK
        };
        // Local PHY TXTD chain mask on `PHYA0`/`PHYA1` is `0x03` for 2x2 or `0x01` for 1x1.
        let local_phy_mask = if eff_chain_mask == rf_cal::COUPLED_5G_2CHAIN_45_MASK
            || eff_chain_mask == rf_cal::TWO_CHAIN_01_MASK
        {
            rf_cal::TWO_CHAIN_01_MASK
        } else {
            rf_cal::SINGLE_CHAIN_0_MASK
        };
        let max_safe_half_dbm = if eff_chain_mask == rf_cal::TWO_CHAIN_01_MASK
            || eff_chain_mask == rf_cal::COUPLED_5G_2CHAIN_45_MASK
        {
            28u8 // Wave 3B-1 / Wave 4B-1A hard cap <= 14.0 dBm on 2x2 (0x03 / coupled 0x30)
        } else {
            20u8 // Stage C / Wave 4A hard cap <= 10.0 dBm on 1x1 (0x01 / coupled 0x10)
        };
        let limit_half_dbm =
            unsafe { (*RADIO_STATE.0.get()).macs[mac_idx].tx_power_limit_half_dbm };
        let clamped_half_dbm = (arm_rep.target_power_qdbm / 2)
            .min(limit_half_dbm.max(2))
            .clamp(2, max_safe_half_dbm);
        let chan_num = freq_mhz_to_ieee_channel(chan_freq);
        let mut m3_tx_st = m3_loader::arm_ota_tx_with_chain_mask(
            master_phy.phys_base(),
            chan_num,
            clamped_half_dbm,
            eff_chain_mask,
        );
        if m3_tx_st != 1 || !m3_tx_ready(io, mac_idx) {
            // Single clean reload recovery: re-apply M3 `GlobalSw::phyOn` (`opcode 3`) so
            // `tlv_fifo_armed == 1` and re-ensure RF PA unmute before retrying `opcode 6` once.
            let _ = m3_loader::trigger_phy_on_or_reboot(master_phy.phys_base());
            rf_cal::enable_txtd_and_phyrf_tx(&mut rf_bus, rf_phy, local_phy_mask);
            if rf_phy != master_phy {
                rf_cal::enable_txtd_and_phyrf_tx(&mut rf_bus, master_phy, local_phy_mask);
            }
            m3_tx_st = m3_loader::arm_ota_tx_with_chain_mask(
                master_phy.phys_base(),
                chan_num,
                clamped_half_dbm,
                eff_chain_mask,
            );
        }
        if m3_tx_st != 1 || !m3_tx_ready(io, mac_idx) {
            let _ = m3_loader::disarm_ota_tx_1chain(master_phy.phys_base());
            rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let fail_code = if m3_tx_st != 1 {
                    (m3_tx_st & 0x7) as u8
                } else {
                    8
                };
                let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                st.tx_m3_arm_status = fail_code;
                st.tx_disarm_reason = if m3_tx_st != 1 { 4 } else { 5 };
            }
            return;
        }

        let hwsch = HwschController::new(mac);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (rings_ready, prev_bcn_hp, prev_mgmt_hp) = unsafe {
            let st = &(*RADIO_STATE.0.get()).macs[mac_idx];
            (st.hwsch_rings_ready, st.hwsch_bcn_hp, st.hwsch_mgmt_hp)
        };
        let (bcn_hp, mgmt_hp, mut st_hp, mut aux_hp) = if !rings_ready {
            hwsch.init_fes_scheduler(io, 0xffff);

            let bcn_ring = bcn_cmd_ring_paddr(mac_idx);
            let mgmt_ring = mgmt_cmd_ring_paddr(mac_idx);
            let st_ring = status_ring_paddr(mac_idx);
            let st_shadow = status_shadow_paddr(mac_idx);
            let aux_ring = aux_srng_paddr(mac_idx);
            let aux_shadow = aux_srng_shadow_paddr(mac_idx);
            zero_ddr(bcn_ring, (HWSCH_CMD_RING_ENTRIES as usize) * 40);
            zero_ddr(mgmt_ring, (HWSCH_CMD_RING_ENTRIES as usize) * 40);
            zero_ddr(st_ring, (HWSCH_STATUS_RING_DWORDS as usize) * 4);
            zero_ddr(st_shadow, 16);
            zero_ddr(aux_ring, HwschController::AUX_SRNG_SIZE_BYTES);
            zero_ddr(aux_shadow, 16);

            let _ = hwsch.setup_cmd_ring(
                io,
                HWSCH_RING_BEACON,
                u64::from(bcn_ring),
                HWSCH_CMD_RING_ENTRIES,
                0,
            );
            let _ = hwsch.setup_cmd_ring(
                io,
                HWSCH_RING_MGMT,
                u64::from(mgmt_ring),
                HWSCH_CMD_RING_ENTRIES,
                0,
            );
            hwsch.setup_aux_status_srng(io, u64::from(aux_ring), u64::from(aux_shadow));
            hwsch.setup_status_ring(
                io,
                u64::from(st_ring),
                HWSCH_STATUS_RING_DWORDS,
                u64::from(st_shadow),
            );
            (0u16, 0u16, 0u16, 0u16)
        } else {
            // Warm resync / `VDEV_RESTART` / `wifi reload`: NEVER overwrite live `HWSCH` ring
            // bases, zero `R2_CMD_RING_TP`, or move `R2_CMD_RING_HP` BACKWARDS onto an in-flight
            // `TP` (which wraps `HP=7, TP=8` into 15 queued garbage slots!). Keep existing CMD
            // ring HPs intact and catch up status/aux TPs to live HW HPs.
            let st_hp = hwsch.read_status_ring_hp(io) % (HWSCH_STATUS_RING_DWORDS as u16);
            hwsch.write_status_ring_tp(io, st_hp);
            let (aux_hp_raw, _) = hwsch.read_aux_srng_hp_tp(io);
            let aux_hp = aux_hp_raw % (HwschController::AUX_SRNG_SIZE_DWORDS as u16);
            hwsch.write_aux_srng_tp(io, aux_hp);
            (
                prev_bcn_hp % HWSCH_CMD_RING_ENTRIES,
                prev_mgmt_hp % HWSCH_CMD_RING_ENTRIES,
                st_hp,
                aux_hp,
            )
        };
        let _ = hwsch.set_edca_backoff_timer(io, 0, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 1, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 2, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 3, 0);

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let bcn_intval = unsafe { (*RADIO_STATE.0.get()).macs[mac_idx].bcn_intval_tu };
        let period_us = beacon_period_us(bcn_intval);
        hwsch.configure_beacon_tsf_tbtt(
            io,
            TsfTimerId::Tsf1,
            u64::from(period_us),
            period_us,
            2_000,
        );

        let txpcu = TxPcuController::new(mac);
        txpcu.configure_ota_tx_single_chain(io, is_5ghz);
        if !is_5ghz {
            txpcu.configure_2g_responses(io, clamped_half_dbm);
            // Stock `q6_fw.elf` `whal_set_timing` (`0x4b1a1fe8..0x4b1a2640`) 2.4 GHz 20 MHz
            // `RXPCU` & `PDG` timing registers required for ERP-OFDM (`6 us` signal extension +
            // `10 us` SIFS) response matching (`0x0D4 RECEIVED_RESPONSE_INFO`):
            // - `WMAC2 + 0x0c0b8 bit[25] = 1` (`IS_2G_BAND`, `0x4b1a2078` + `0x4b1a25c4..dc`)
            // - `WMAC2 + 0x0c094 = 0x5000_1408` (`320<<22 | 10<<9 | 1<<3`, `0x4b1a23ec..40`)
            // - `WMAC2 + 0x0c0c8[31:22] = 319` (`320 MHz - 1`, `0x4b1a23c8..e4`)
            // - `WMAC2 + 0x00000 = 0x0a` (`SIFS=10 us`), `+0x0000c = 0x14` (`slot=20 us`),
            //   `+0x0001c = 0x156c` (`20 MHz PDG timing`, `0x4b1a2348` + `0x4b1a2638`).
            let wmac_base = mac.phys_base();
            let cur_b8 = io.read32(wmac_base + 0x0c0b8);
            io.write32(wmac_base + 0x0c0b8, (cur_b8 & 0x3dff_ffff) | (1u32 << 25));
            io.write32(wmac_base + 0x0c094, 0x5000_1408);
            let cur_c8 = io.read32(wmac_base + 0x0c0c8);
            io.write32(wmac_base + 0x0c0c8, (cur_c8 & 0x001f_fe30) | (319u32 << 22));
            io.write32(wmac_base + 0x00000, 0x0000_000a);
            io.write32(wmac_base + 0x0000c, 0x0000_0014);
            io.write32(wmac_base + 0x0001c, 0x0000_156c);
            io.barrier();
        } else {
            txpcu.configure_5g_responses_with_chain_mask(io, eff_chain_mask, clamped_half_dbm);
        }
        // Enable the individual DMA counters, including MPDUs, fetched data,
        // flush requests and GXI latency. A test-bus value alone can be idle
        // between two transfers.
        io.write32_barrier(mac.phys_base() + 0x04024, 0x1ff);

        // Final stock `whal_hwsch_resume` (`0x4b1a6a38..0x4b1a6ac8`) + W1C clear of `+0x0234`
        // strictly AFTER Ring 8/9, Status Ring, TSF/TBTT, and `PDG/TXDMA/TXPCU/AMPI` are armed!
        let _ = hwsch.resume_all_rings(io, HwschController::DEFAULT_RESUME_POLLS);
        if rings_ready {
            // Wait briefly for any in-flight CMD entry to retire (`TP == HP`) after unpause,
            // then catch up status/aux TPs without ever moving CMD ring HPs backwards.
            let mut drain_polls = 0u32;
            while drain_polls < 16_000 {
                let cur_bcn_tp = hwsch.read_cmd_ring_tp(io, HWSCH_RING_BEACON).unwrap_or(0)
                    % HWSCH_CMD_RING_ENTRIES;
                let cur_mgmt_tp = hwsch.read_cmd_ring_tp(io, HWSCH_RING_MGMT).unwrap_or(0)
                    % HWSCH_CMD_RING_ENTRIES;
                if cur_bcn_tp == bcn_hp && cur_mgmt_tp == mgmt_hp {
                    break;
                }
                boot_asm::cpu_pause();
                drain_polls += 1;
            }
            let _ = hwsch.resume_all_rings(io, 64);
            st_hp = hwsch.read_status_ring_hp(io) % (HWSCH_STATUS_RING_DWORDS as u16);
            hwsch.write_status_ring_tp(io, st_hp);
            let (aux_hp_raw, _) = hwsch.read_aux_srng_hp_tp(io);
            aux_hp = aux_hp_raw % (HwschController::AUX_SRNG_SIZE_DWORDS as u16);
            hwsch.write_aux_srng_tp(io, aux_hp);

            // Settle briefly after `resume_all_rings()` drain and verify M3 is STILL armed:
            // if a trailing `MACTX_PHY_OFF` arrived while draining a stuck FES and cleared M3
            // `armed = 0` (`wd = 0`), wait for `PHY_ON_ACK` and re-arm `opcode 6` once before
            // ever marking `st.tx_armed = true`.
            boot_asm::delay_us(50);
            if !m3_tx_ready(io, mac_idx) {
                let mut reon_polls = 0u32;
                while reon_polls < 64_000 {
                    let rx_ready =
                        io.read32(mac.phys_base() + RxPcuController::WMAC_RX_READY_STATUS_OFF);
                    if (rx_ready & (1 << 3)) != 0 {
                        break;
                    }
                    boot_asm::cpu_pause();
                    reon_polls += 1;
                }
                rf_cal::enable_txtd_and_phyrf_tx(&mut rf_bus, rf_phy, local_phy_mask);
                if rf_phy != master_phy {
                    rf_cal::enable_txtd_and_phyrf_tx(&mut rf_bus, master_phy, local_phy_mask);
                }
                m3_tx_st = m3_loader::arm_ota_tx_with_chain_mask(
                    master_phy.phys_base(),
                    chan_num,
                    clamped_half_dbm,
                    eff_chain_mask,
                );
                if m3_tx_st != 1 || !m3_tx_ready(io, mac_idx) {
                    let _ = m3_loader::disarm_ota_tx_1chain(master_phy.phys_base());
                    rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                        st.tx_armed = false;
                        st.tx_m3_arm_status = if m3_tx_st != 1 {
                            (m3_tx_st & 0x7) as u8
                        } else {
                            8
                        };
                        st.tx_disarm_reason = if m3_tx_st != 1 { 4 } else { 5 };
                    }
                    return;
                }
            }
        }

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            st.tx_armed = true;
            st.hwsch_rings_ready = true;
            st.active_tx_chain_mask = eff_chain_mask;
            st.tx_power_half_dbm = clamped_half_dbm;
            st.tx_m3_arm_status = (m3_tx_st & 0x7) as u8;
            st.tx_disarm_reason = 0;
            #[cfg(feature = "hk09_5g_phya1")]
            {
                st.data_tx_expire_streak = 0;
                st.flush09_streak = 0;
            }
            st.hwsch_bcn_hp = bcn_hp;
            st.hwsch_mgmt_hp = mgmt_hp;
            st.hwsch_status_tp = st_hp;
            st.current_fes = None;
            st.hwsch_aux_tp = aux_hp;
            if !rings_ready {
                st.aux_entry0_seen = false;
                st.first_tx_dma = None;
                st.bcn_submitted = 0;
            }
            st.next_bcn_tsf = None;
            st.pending_bcn = None;
        }
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn disarm_single_chain_tx_and_mute_pa(io: &mut PhysMmio, mac_idx: usize) {
        let (master_phy, rf_phy) = mac_idx_to_master_and_rf_phy(mac_idx);
        let mac = mac_idx_to_wmac(mac_idx);

        // 1. Disarm M3 TX (`opcode 7` -> stops DUALTIMER0 & mutes PA on M3 side).
        let _ = m3_loader::disarm_ota_tx_1chain(master_phy.phys_base());

        // 2. Unconditionally re-mute `PHYRF + 0x1A1B4C` & disable `TXTD` on active PHYs FIRST!
        let mut rf_bus = HexagonPhysicalMmio::new();
        rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);

        // 3. Disable `TXPCU` TX path cleanly before stopping RXPCU/PHYs.
        let txpcu = TxPcuController::new(mac);
        txpcu.disable_ota_tx(io);

        // 4. Flush any in-flight pending Mgmt TX entries as DISCARD (`status = 1`) so host never leaks.
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.data_tx.stop(mac_idx);
            let st = &mut g.macs[mac_idx];
            st.tx_armed = false;
            st.active_tx_chain_mask = rf_cal::SINGLE_CHAIN_0_MASK;
            for slot in &mut st.bcn_slots {
                slot.active = false;
            }
            st.pending_bcn = None;
            if let Some(entry) = st.pending_mgmt.take() {
                zero_ddr(mgmt_tlv_paddr(mac_idx), HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
                if entry.age_ticks < MGMT_TX_TIMEOUT_TICKS {
                    g.complete_mgmt(mac_idx, entry.completion, entry.ra_mac, entry.vdev_id, 1);
                }
            }
            let waiting = core::mem::replace(
                &mut g.macs[mac_idx].queued_mgmt,
                [None; MGMT_TX_SLOTS_PER_MAC - 1],
            );
            for frame in waiting.into_iter().flatten() {
                g.complete_mgmt(mac_idx, frame.completion, frame.ra_mac, frame.vdev_id, 1);
            }
        }
    }

    /// Safety cap on automatic 2.4 GHz TX-fault recoveries per vdev lifecycle so any persistent
    /// hardware fault falls back to permanent PA-muted disarm (`disarm_single_chain_tx_and_mute_pa`).
    #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    const MAX_2G_TX_WDOG_RECOVERIES: u16 = 16;

    /// Cleanly recover a wedged `RXTD_LIVE_CCA_STAT` pipeline OR a transient TX/M3 fault
    /// (`m3_tx bit[31] == 0` / `TXPCU != 0` stalled `>= 500 ms` / expired TX exchange) on
    /// `mac_idx` (`0` = 5 GHz `Wmac0`/`PhyA0+PhyA1`, `1` = 2.4 GHz `Wmac2`/`PhyB`) without wiping
    /// active AP beacons, associated peers, CCMP keys, or BA sessions.
    #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    fn resync_phy_and_tx(io: &mut PhysMmio, mac_idx: usize, is_tx_fault: bool) {
        const COOLDOWN_US: u32 = 3_000_000;
        let (master_phy, rf_phy) = mac_idx_to_master_and_rf_phy(mac_idx);
        let mac = mac_idx_to_wmac(mac_idx);
        let phy_base = master_phy.phys_base();

        // 0. Mute RF PA FIRST (zero RF energy escapes during flush), then cancel any stuck
        //    in-flight SW TX transfer with zero host cookie/mgmt-desc leak while preserving
        //    `bcn_slots`, `queued_mgmt`, `assoc_router`, `PEER_KEYS`, and `tx_ba`.
        let mut rf_bus = HexagonPhysicalMmio::new();
        rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (chan_freq, bcn_hp, mgmt_hp) = unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.data_tx.cancel(mac_idx);
            let st = &mut g.macs[mac_idx];
            st.pending_bcn = None;
            if let Some(entry) = st.pending_mgmt.take() {
                zero_ddr(mgmt_tlv_paddr(mac_idx), HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
                if entry.age_ticks < MGMT_TX_TIMEOUT_TICKS {
                    g.complete_mgmt(mac_idx, entry.completion, entry.ra_mac, entry.vdev_id, 1);
                }
            }
            let st = &g.macs[mac_idx];
            (
                st.chan_freq_mhz,
                st.hwsch_bcn_hp % HWSCH_CMD_RING_ENTRIES,
                st.hwsch_mgmt_hp % HWSCH_CMD_RING_ENTRIES,
            )
        };
        let chan_num = freq_mhz_to_ieee_channel(chan_freq);

        // 1. BEFORE disarming M3 TX (`opcode 7`) or sending `MACTX_PHY_OFF`, unpause HWSCH and
        //    bounded-drain any in-flight stuck FES (`TP == HP`) while PA is muted and M3 TXFD
        //    IRQs are still alive to answer `MAC_ABORT` (`PHYTX_ABORT_ACK`). Otherwise WMAC0
        //    defers `MACTX_PHY_OFF` behind the stuck TX and delivers it AFTER `opcode 6`!
        let hwsch = HwschController::new(mac);
        let _ = hwsch.resume_all_rings(io, 64);
        let mut pre_drain = 0u32;
        while pre_drain < 16_000 {
            let cur_bcn_tp =
                hwsch.read_cmd_ring_tp(io, HWSCH_RING_BEACON).unwrap_or(0) % HWSCH_CMD_RING_ENTRIES;
            let cur_mgmt_tp =
                hwsch.read_cmd_ring_tp(io, HWSCH_RING_MGMT).unwrap_or(0) % HWSCH_CMD_RING_ENTRIES;
            if cur_bcn_tp == bcn_hp && cur_mgmt_tp == mgmt_hp {
                break;
            }
            boot_asm::cpu_pause();
            pre_drain += 1;
        }

        // 2. Now disarm M3 TX (`opcode 7`), re-ensure PA mute, disable TXPCU, and disarm M3 RX.
        let _ = m3_loader::disarm_ota_tx_1chain(phy_base);
        rf_cal::mute_tx_pa_coupled(&mut rf_bus, master_phy, rf_phy);
        TxPcuController::new(mac).disable_ota_tx(io);
        let _ = m3_loader::disarm_cck_rx_2g(phy_base);

        // 3. Complete `MACTX_PHY_OFF` and wait explicitly for the `PHY_OFF_ACK` edge
        //    (`WMAC + 0x11074[15:8]` increment AND `WMAC + 0x0fd1c bit[1] == 1`) BEFORE sending
        //    `MACTX_PHY_ON` (`restart_pcu_receive()` sees `bit[3] == 1` and emits ONLY `PHY_ON`),
        //    then wait explicitly for the `PHY_ON_ACK` edge (`WMAC + 0x11074[7:0]` AND `bit[3]`).
        //    Do NOT call `trigger_phy_on_or_reboot(PHYA1)` on coupled 5 GHz: slave `PHYA1`'s
        //    coupled `0x000c_0002` forwarding, synth, and RXDCO state stay intact across resync.
        let fsm0_reg = mac.phys_base() + RxPcuController::WMAC_RXPCU_FSM_STATUS0_OFF;
        let rx_ready_reg = mac.phys_base() + RxPcuController::WMAC_RX_READY_STATUS_OFF;
        let rxpcu = RxPcuController::new(mac);
        let off_cnt_before = (io.read32(fsm0_reg) >> 8) & 0xff;
        rxpcu.stop_pcu_receive(io);
        let mut off_polls = 0u32;
        while off_polls < 200_000 {
            let off_cnt_now = (io.read32(fsm0_reg) >> 8) & 0xff;
            let off_ack = (io.read32(rx_ready_reg) >> 1) & 1;
            if off_cnt_now != off_cnt_before && off_ack != 0 {
                break;
            }
            boot_asm::cpu_pause();
            off_polls += 1;
        }
        let on_cnt_before = io.read32(fsm0_reg) & 0xff;
        rxpcu.restart_pcu_receive(io);
        let mut on_polls = 0u32;
        while on_polls < 200_000 {
            let on_cnt_now = io.read32(fsm0_reg) & 0xff;
            let on_ack = (io.read32(rx_ready_reg) >> 3) & 1;
            if on_cnt_now != on_cnt_before && on_ack != 0 {
                break;
            }
            boot_asm::cpu_pause();
            on_polls += 1;
        }

        // 3. Re-arm M3 RX (`opcode 4`) and TX (`arm_single_chain_tx`, which fully resets HWSCH
        //    Ring 8/9 + Status/Aux ring pointers, TXPCU, and band timing).
        let rx_st = m3_loader::arm_cck_rx_2g(phy_base, chan_num);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            st.cck_arm_status = (rx_st & 0x7) as u8;
            st.cck_armed = rx_st == 1;
            st.tx_armed = false;
        }
        arm_single_chain_tx(io, mac_idx, master_phy);

        // 4. Refresh baseline counters and enforce >= 3 s post-recovery cooldown.
        let hwsch = HwschController::new(mac);
        let after_tsf = hwsch.read_tsf1_lo(io);
        let after_rx = io.read32(mac.phys_base() + RxPcuController::WMAC_MIB_RX_FRAME_CNT_TRUE_OFF);
        let after_hb = rf_bus.read32(phy_base + 0x09b4);
        let after_cca_byte = ((after_hb >> 16) & 0xff) as u8;
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            st.cca_wdog_hb_seen = (after_hb >> 24) != 0;
            st.cca_wdog_last_byte = after_cca_byte;
            st.cca_wdog_last_rx_cnt = after_rx;
            st.cca_wdog_last_q6_rx = st.rx_pkts;
            st.cca_wdog_stuck_since_tsf = None;
            st.cca_wdog_cooldown_until_tsf = Some(after_tsf.wrapping_add(COOLDOWN_US));
            st.tx_wdog_last_tx_cnt = st.ring9_fes_end_count.wrapping_add(st.bcn_tx_ok);
            st.tx_wdog_stuck_since_tsf = None;
            st.data_tx_expire_streak = 0;
            st.flush09_streak = 0;
            if is_tx_fault {
                st.tx_wdog_cooldown_until_tsf = Some(after_tsf.wrapping_add(COOLDOWN_US));
                st.tx_wdog_recoveries = st.tx_wdog_recoveries.saturating_add(1);
            } else {
                st.cca_wdog_recoveries = st.cca_wdog_recoveries.saturating_add(1);
            }
        }
    }

    /// Attempt a bounded auto-recovery for an M3 TX-disarm (`m3_tx bit[31] == 0`) or expired TX
    /// exchange on `mac_idx` (`0` = 5 GHz, `1` = 2.4 GHz). Enforces `>= 3 s` cooldown and `<= 16`
    /// recoveries so any persistent hardware fault falls back to permanent PA-muted disarm.
    #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    fn try_recover_tx_fault(io: &mut PhysMmio, mac_idx: usize) -> bool {
        let now_tsf = HwschController::new(mac_idx_to_wmac(mac_idx)).read_tsf1_lo(io);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution. Release borrow before recovery!
        let allowed = unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            if !st.vdev_up || !st.rx_armed || st.tx_wdog_recoveries >= MAX_2G_TX_WDOG_RECOVERIES {
                false
            } else if let Some(until) = st.tx_wdog_cooldown_until_tsf {
                if now_tsf.wrapping_sub(until) >= 0x8000_0000 {
                    false
                } else {
                    st.tx_wdog_cooldown_until_tsf = None;
                    true
                }
            } else {
                true
            }
        };
        if !allowed {
            return false;
        }
        resync_phy_and_tx(io, mac_idx, true);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe { (*RADIO_STATE.0.get()).macs[mac_idx].tx_armed }
    }

    /// Dual-band (`0` = 5 GHz `PHYA0+PHYA1`, `1` = 2.4 GHz `PHYB`) TX-stall watchdog
    /// (zero TX completion progress while actively beaconing or holding an in-flight TX),
    /// plus 2.4 GHz-only (`mac_idx == 1`) frozen-`RXTD_LIVE_CCA` watchdog (5 GHz quiet channels
    /// with zero STAs legitimately hold flat RSSI and `RX = 0`).
    #[cfg(all(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    fn poll_cca_and_tx_watchdog(io: &mut PhysMmio, mac_idx: usize) {
        const CCA_STUCK_TIMEOUT_2G_US: u32 = 1_500_000;
        const TX_STUCK_INFLIGHT_TIMEOUT_US: u32 = 1_500_000;
        const TX_STUCK_BCN_TIMEOUT_US: u32 = 1_500_000;
        let mac = mac_idx_to_wmac(mac_idx);
        let (master_phy, _) = mac_idx_to_master_and_rf_phy(mac_idx);
        let hwsch = HwschController::new(mac);
        let now_tsf = hwsch.read_tsf1_lo(io);
        let bcn_hw_tp = hwsch.read_cmd_ring_tp(io, HWSCH_RING_BEACON).ok();
        let mgmt_hw_tp = hwsch.read_cmd_ring_tp(io, HWSCH_RING_MGMT).ok();
        let rf_bus = HexagonPhysicalMmio::new();
        let hb = rf_bus.read32(master_phy.phys_base() + 0x09b4);
        let systick = (hb >> 24) as u8;
        let cca_byte = ((hb >> 16) & 0xff) as u8;
        let rx_cnt = io.read32(mac.phys_base() + RxPcuController::WMAC_MIB_RX_FRAME_CNT_TRUE_OFF);

        // SAFETY: Single-threaded bare-metal Q6 T0 execution. Release borrow before recovery!
        let (recover_tx_stall, recover_cca) = unsafe {
            let g = &mut *RADIO_STATE.0.get();
            let data_scheduled = g.data_tx.scheduled(mac_idx);
            let st = &mut g.macs[mac_idx];
            if !st.vdev_up || !st.rx_armed || !st.tx_armed {
                (false, false)
            } else {
                // 1. Check real non-aborted TX progress while honoring `tx_wdog_cooldown_until_tsf`.
                //    NEVER count `WMAC+0x2c528` (`tx_mib_cnt`), `ring9_cmd_count` (flushed cmds),
                //    or raw M3 `tx_done`: during a `flush=0x09` / `txfd=0x0104` abort storm those
                //    keep advancing while `bcn_tx_ok` and `ring9_fes_end_count` freeze completely.
                let tx_progress = st.ring9_fes_end_count.wrapping_add(st.bcn_tx_ok);
                let flush09_latched = st.flush09_streak >= 3;
                let tx_inflight = st.pending_bcn.is_some()
                    || st.pending_mgmt.is_some()
                    || data_scheduled
                    || bcn_hw_tp != Some(st.hwsch_bcn_hp)
                    || mgmt_hw_tp != Some(st.hwsch_mgmt_hp);
                let tx_expected = tx_inflight || st.active_bcn_count() > 0;
                let tx_timeout_us = if tx_inflight {
                    TX_STUCK_INFLIGHT_TIMEOUT_US
                } else {
                    TX_STUCK_BCN_TIMEOUT_US
                };
                let tx_stalled = if let Some(until) = st.tx_wdog_cooldown_until_tsf {
                    if now_tsf.wrapping_sub(until) >= 0x8000_0000 {
                        st.tx_wdog_last_tx_cnt = tx_progress;
                        st.tx_wdog_stuck_since_tsf = None;
                        false
                    } else {
                        st.tx_wdog_cooldown_until_tsf = None;
                        st.tx_wdog_last_tx_cnt = tx_progress;
                        st.tx_wdog_stuck_since_tsf = None;
                        false
                    }
                } else if flush09_latched {
                    true
                } else if !tx_expected || tx_progress != st.tx_wdog_last_tx_cnt {
                    st.tx_wdog_last_tx_cnt = tx_progress;
                    st.tx_wdog_stuck_since_tsf = if tx_expected { Some(now_tsf) } else { None };
                    false
                } else if let Some(since) = st.tx_wdog_stuck_since_tsf {
                    now_tsf.wrapping_sub(since) >= tx_timeout_us
                } else {
                    st.tx_wdog_stuck_since_tsf = Some(now_tsf);
                    false
                };

                // 2. Check frozen `RXTD_LIVE_CCA` strictly on 2.4 GHz (`mac_idx == 1`) after live
                //    M3 `0x09B4` heartbeat (`systick != 0`) has been observed.
                if systick != 0 {
                    st.cca_wdog_hb_seen = true;
                }
                let cca_stalled = if mac_idx != 1 || tx_stalled || !st.cca_wdog_hb_seen {
                    false
                } else if let Some(until) = st.cca_wdog_cooldown_until_tsf {
                    if now_tsf.wrapping_sub(until) >= 0x8000_0000 {
                        false
                    } else {
                        st.cca_wdog_cooldown_until_tsf = None;
                        false
                    }
                } else if hb == 0 {
                    st.cca_wdog_stuck_since_tsf = None;
                    false
                } else {
                    let q6_rx = st.rx_pkts;
                    if st.cca_wdog_stuck_since_tsf.is_none()
                        || cca_byte != st.cca_wdog_last_byte
                        || rx_cnt != st.cca_wdog_last_rx_cnt
                        || q6_rx != st.cca_wdog_last_q6_rx
                    {
                        st.cca_wdog_last_byte = cca_byte;
                        st.cca_wdog_last_rx_cnt = rx_cnt;
                        st.cca_wdog_last_q6_rx = q6_rx;
                        st.cca_wdog_stuck_since_tsf = Some(now_tsf);
                        false
                    } else if let Some(since) = st.cca_wdog_stuck_since_tsf {
                        now_tsf.wrapping_sub(since) >= CCA_STUCK_TIMEOUT_2G_US
                            && st.pending_bcn.is_none()
                            && st.pending_mgmt.is_none()
                            && !data_scheduled
                            && hwsch.read_cmd_ring_tp(io, HWSCH_RING_BEACON).ok()
                                == Some(st.hwsch_bcn_hp)
                            && hwsch.read_cmd_ring_tp(io, HWSCH_RING_MGMT).ok()
                                == Some(st.hwsch_mgmt_hp)
                    } else {
                        false
                    }
                };
                (tx_stalled, cca_stalled)
            }
        };

        if recover_tx_stall {
            if !try_recover_tx_fault(io, mac_idx) {
                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                unsafe {
                    let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                    if st.tx_disarm_reason == 0 {
                        st.tx_disarm_reason = 6;
                    }
                }
                disarm_single_chain_tx_and_mute_pa(io, mac_idx);
            }
        } else if recover_cca {
            resync_phy_and_tx(io, mac_idx, false);
        }
    }

    /// Boot-2 DBS-safe hardware probe:
    /// 1. Initializes `ZINC_RFA_CMN` `WL_ADC` for clocked `PHYA0`/`PHYB` and safely locks `PMM_PLL_B`
    ///    (`pll=1/1`, NEVER gating `0x0cb8_4008 bit[18]` or asserting `0x0cb7_0170 bit[9]`).
    /// 2. Runs `dbs_safe_rfa_wake` (`WCMN + 0x002c` pulse) BEFORE `m3_loader::boot_all_phys` so
    ///    `PHYB`/`PHYA0` M3 is NEVER wiped after booting!
    /// 3. Under `hk09_5g_phya1`, boots M3 on `PHYA1`, runs `hk09_phya1_rf_boot_wake` + `WL_ADC`,
    ///    and guarantees `PHYA1` M3 is alive with `GlobalSw::phyOn` active after `WCMN bit[1]`.
    pub fn early_hardware_probe(m3_ddr_addr: u32, m3_size: u32) -> &'static [u8] {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if (*RADIO_STATE.0.get()).probe_done {
                return (*CACHED_BUILD_ID.0.get()).as_slice();
            }
        }

        let mut rf_bus = HexagonPhysicalMmio::new();
        // Step 1: Init clocked `WL_ADC` slices (`PHYA0` + `PHYB`) & safely lock `PMM_PLL_B` (`pll=1/1`).
        rf_cal::ZincRfaClocks::init_wl_adc_for_phy(&mut rf_bus, PhyId::PhyA0_5gHi);
        rf_cal::ZincRfaClocks::init_wl_adc_for_phy(&mut rf_bus, PhyId::PhyB_2g);
        let _ = rf_cal::ZincRfaClocks::enable_and_lock_phyb_pll_b_safe(
            &mut rf_bus,
            rfa_clk_regs::DEFAULT_PLL_LOCK_POLLS,
        );

        // Step 2: Run `WCMN + 0x002c` wake for DBS-clocked PHYs BEFORE booting M3 so M3 is never wiped!
        #[cfg(not(feature = "hk09_5g_phya1"))]
        {
            // Strictly clocked DBS PHYs ONLY (`PHYA0` `0x0c40_0000` & `PHYB` `0x0c80_0000`).
            // NEVER touch unclocked `PHYA1` (`0x0c60_0000`, `#150` hard-reset root cause)!
            rf_cal::dbs_safe_rfa_wake(&mut rf_bus, PhyId::PhyA0_5gHi);
        }
        rf_cal::dbs_safe_rfa_wake(&mut rf_bus, PhyId::PhyB_2g);

        // Step 3: Boot Cortex-M3 onto PHYs AFTER `WCMN` warm reset release (`GlobalSw::phyOn` runs at boot).
        let m3_rep = m3_loader::boot_all_phys(m3_ddr_addr, m3_size);

        #[cfg(feature = "hk09_5g_phya1")]
        let raw_5g = {
            rf_cal::hk09_phya1_rf_boot_wake(&mut rf_bus);
            rf_cal::ZincRfaClocks::init_wl_adc_for_phy(&mut rf_bus, PhyId::PhyA1_5gLo);
            let _ = m3_loader::trigger_phy_on_or_reboot(PhyId::PhyA1_5gLo.phys_base());
            rf_bus.read32(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID))
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let raw_5g = rf_bus.read32(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID));

        let raw_b = rf_bus.read32(PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        let pll_a = (rf_bus.read32(rfa_clk_regs::PMM_PLL_A_CTL_STAT) >> 31) & 1;
        let pll_b = (rf_bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT) >> 31) & 1;

        let mut bid = BuildIdBuf::new();
        #[cfg(feature = "experimental_ota_tx_1chain")]
        bid.push_bytes(b"WLAN.HK.RUST.Q6.IPQ8074-0.5tx289 m3=a0:");
        #[cfg(all(feature = "hk09_5g_phya1", not(feature = "experimental_ota_tx_1chain")))]
        bid.push_bytes(b"WLAN.HK.RUST.Q6.IPQ8074-0.4rx124 m3=a0:");
        #[cfg(all(
            not(feature = "hk09_5g_phya1"),
            not(feature = "experimental_ota_tx_1chain")
        ))]
        bid.push_bytes(b"WLAN.HK.RUST.Q6.IPQ8074-0.3rx8 m3=a0:");
        bid.push_bytes(if m3_rep.a0_alive { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if m3_rep.a0_ipc_ok { b"1" } else { b"0" });
        #[cfg(feature = "hk09_5g_phya1")]
        {
            bid.push_bytes(b",a1:");
            bid.push_bytes(if m3_rep.a1_alive { b"1" } else { b"0" });
            bid.push_bytes(b"/");
            bid.push_bytes(if m3_rep.a1_ipc_ok { b"1" } else { b"0" });
        }
        bid.push_bytes(b",b:");
        bid.push_bytes(if m3_rep.b_alive { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if m3_rep.b_ipc_ok { b"1" } else { b"0" });
        #[cfg(feature = "hk09_5g_phya1")]
        bid.push_bytes(b" rf=a1:");
        #[cfg(not(feature = "hk09_5g_phya1"))]
        bid.push_bytes(b" rf=a0:");
        bid.push_hex32(raw_5g);
        bid.push_bytes(b",b:");
        bid.push_hex32(raw_b);
        bid.push_bytes(b" pll=");
        bid.push_bytes(if pll_a != 0 { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if pll_b != 0 { b"1" } else { b"0" });

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.rf_a0_id = raw_5g;
            g.rf_b_id = raw_b;
            g.probe_done = true;
            *CACHED_BUILD_ID.0.get() = bid;
        }
        publish_smem_telemetry();

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe { (*CACHED_BUILD_ID.0.get()).as_slice() }
    }

    /// 100% NSS-safe Mission-Mode initialization:
    /// - Boots M3, records BDF DDR address, runs `init_umac_datapath` (AST at `0x4b94_8000`),
    ///   runs `dbs_safe_rfa_wake`, and initializes passive `CRYPTO`/`RXOLE`/`TXOLE` blocks.
    /// - **NEVER** arms `RXDMA0 +0x03e8`, **NEVER** unpauses `RXPCU +0x15000`, **NEVER** touches
    ///   `TXTD`/`PHYRF +0x1a1b4c = 0`, and **NEVER** touches `0x4b98_0000+`!
    pub fn init_mission_mode(bdf_addr: u64, bdf_size: u32, m3_addr: u32, m3_size: u32) {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if (*RADIO_STATE.0.get()).mission_hw_ready {
                return;
            }
        }

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let already_probed = unsafe { (*RADIO_STATE.0.get()).probe_done };

        let mut rf_bus = HexagonPhysicalMmio::new();
        if !already_probed {
            rf_cal::ZincRfaClocks::init_wl_adc_for_phy(&mut rf_bus, PhyId::PhyA0_5gHi);
            rf_cal::ZincRfaClocks::init_wl_adc_for_phy(&mut rf_bus, PhyId::PhyB_2g);
            let _ = rf_cal::ZincRfaClocks::enable_and_lock_phyb_pll_b_safe(
                &mut rf_bus,
                rfa_clk_regs::DEFAULT_PLL_LOCK_POLLS,
            );
            #[cfg(not(feature = "hk09_5g_phya1"))]
            {
                rf_cal::dbs_safe_rfa_wake(&mut rf_bus, PhyId::PhyA0_5gHi);
            }
            rf_cal::dbs_safe_rfa_wake(&mut rf_bus, PhyId::PhyB_2g);
        }

        let _ = m3_loader::boot_all_phys(m3_addr, m3_size);

        let bdf_base = if bdf_addr != 0 && bdf_addr <= u64::from(u32::MAX) {
            bdf_addr as u32
        } else {
            DEFAULT_BDF_DDR_BASE
        };
        let bdf_len = if bdf_size != 0 {
            (bdf_size as usize).min(IPQ8074_BDF_SIZE)
        } else {
            IPQ8074_BDF_SIZE
        };
        let mut reg_io = PhysMmio;
        zero_ddr(
            AST_DDR_BASE,
            usize::from(AST_ENTRIES) * core::mem::size_of::<AddressSearchEntry>(),
        );
        zero_ddr(
            RX_PEER_DDR_BASE,
            crate::htc_wmi_htt::MAX_PEERS * core::mem::size_of::<RxPeerEntry>(),
        );
        let _ = umac_lmac_hw::init_umac_datapath(&mut reg_io, u64::from(AST_DDR_BASE), AST_ENTRIES);
        zero_ddr(
            ap_rx::RINGS_BASE,
            (ap_rx::RINGS_END - ap_rx::RINGS_BASE) as usize,
        );
        ap_rx::init_common(&mut reg_io);
        #[cfg(feature = "experimental_ota_tx_1chain")]
        // SAFETY: the Q6 boot thread initializes both private DMA rings before polling.
        unsafe {
            (*RADIO_STATE.0.get()).data_tx.init(&mut reg_io);
        }

        #[cfg(feature = "hk09_5g_phya1")]
        let raw_a0 = {
            if !already_probed {
                rf_cal::hk09_phya1_rf_boot_wake(&mut rf_bus);
                rf_cal::ZincRfaClocks::init_wl_adc_for_phy(&mut rf_bus, PhyId::PhyA1_5gLo);
                let _ = m3_loader::trigger_phy_on_or_reboot(PhyId::PhyA1_5gLo.phys_base());
            }
            rf_bus.read32(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID))
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let raw_a0 = rf_bus.read32(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        let raw_b = rf_bus.read32(PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID));

        let mut mac_idx = 0usize;
        while mac_idx < 2 {
            let mac = mac_idx_to_wmac(mac_idx);
            configure_address_search(&mut reg_io, mac, AST_DDR_BASE);
            CryptoController::new(mac).configure_global(&mut reg_io, true, 0);
            let txole = TxOleController::new(mac);
            txole.configure_encap(&mut reg_io, OleTranslationMode::Ethernet, true, true);
            mac_idx += 1;
        }

        // Parse BDF ONCE at Mission-Mode boot and cache fixed-size `BdfTpcAgcParams` for both PHYs
        // so subsequent `WMI_VDEV_START` / channel-switch / TX-arm calls perform ZERO heap allocs.
        let phy_5g = pdev_to_phy(1);
        #[cfg(feature = "experimental_ota_tx_1chain")]
        let mut tx_glut_2g = None;
        #[cfg(feature = "experimental_ota_tx_1chain")]
        let mut tx_glut_5g = None;
        let (bdf_params_a0, bdf_params_b) = if bdf_base != 0 && bdf_len > 0 {
            // SAFETY: `bdf_base` (`0x4b0c_0000`) is the QMI-allocated BDF DDR region mapped 1:1.
            let bdf_slice =
                unsafe { slice::from_raw_parts(bdf_base as usize as *const u8, bdf_len) };
            match BdfImage::parse(bdf_slice) {
                Ok(bdf) => {
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    {
                        tx_glut_2g = rf_cal::TxGlut2g::from_bdf(&bdf);
                        tx_glut_5g = rf_cal::TxGlut5g::from_bdf(&bdf);
                    }
                    (
                        rf_cal::BdfTpcAgcParams::from_bdf(&bdf, phy_5g).unwrap_or_else(|_| {
                            rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f)
                        }),
                        rf_cal::BdfTpcAgcParams::from_bdf(&bdf, PhyId::PhyB_2g).unwrap_or_else(
                            |_| rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f),
                        ),
                    )
                }
                Err(_) => (
                    rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f),
                    rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f),
                ),
            }
        } else {
            (
                rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f),
                rf_cal::BdfTpcAgcParams::conservative_defaults(0x0f),
            )
        };

        // ath11k places the per-unit calibration image in the second half
        // of the IPQ8074 QMI board-data mapping.
        #[cfg(feature = "experimental_ota_tx_1chain")]
        if bdf_addr == u64::from(DEFAULT_BDF_DDR_BASE) && bdf_size as usize >= 2 * IPQ8074_BDF_SIZE
        {
            // SAFETY: Both images fit in the fixed 256 KiB QMI allocation above.
            let calibration = unsafe {
                slice::from_raw_parts(
                    (bdf_base as usize + IPQ8074_BDF_SIZE) as *const u8,
                    IPQ8074_BDF_SIZE,
                )
            };
            if let Ok(image) = BdfImage::parse(calibration) {
                if let Some(factory_2g) = rf_cal::TxGlut2g::from_bdf(&image) {
                    tx_glut_2g = Some(factory_2g);
                }
                if let Some(factory_5g) = rf_cal::TxGlut5g::from_bdf(&image) {
                    tx_glut_5g = Some(factory_5g);
                }
            }
        }

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.bdf_base = bdf_base;
            g.bdf_len = bdf_len;
            g.bdf_params = [bdf_params_a0, bdf_params_b];
            #[cfg(feature = "experimental_ota_tx_1chain")]
            {
                g.tx_glut_2g = tx_glut_2g;
                g.tx_glut_5g = tx_glut_5g;
            }
            g.rf_a0_id = raw_a0;
            g.rf_b_id = raw_b;
            g.mission_hw_ready = true;
        }
        publish_smem_telemetry();
    }

    /// `WMI_VDEV_START_REQUEST_CMDID`: tune RF PLL and bring up passive RX-only PHY front-end
    /// (`bring_up_phy_rx_only`: ZERO PA / ZERO TXTD). Defers `RXDMA0` / `RXPCU` arming until
    /// `WMI_VDEV_UP_CMDID` so `nss-wifi-drv` ring setup is 100% finished first.
    #[allow(dead_code)]
    pub fn on_vdev_start(
        pdev_id: u32,
        vdev_id: u32,
        freq_mhz: u16,
        bw_mhz: u16,
        bcn_intval_tu: u32,
        mac_addr: [u8; 6],
    ) {
        on_vdev_start_traced(
            pdev_id,
            vdev_id,
            super::VdevChannel {
                primary_mhz: 0,
                tune_mhz: freq_mhz,
                width_mhz: bw_mhz,
            },
            bcn_intval_tu,
            mac_addr,
            |_| {},
        );
    }

    /// Traced variant of [`on_vdev_start`] invoking `trace(step)` around each `PHYB` bring-up
    /// stage so real-time zero-`WARN_ON` `CE2` breadcrumbs (`9001..9011`) pinpoint any `vdev 1` stall.
    pub fn on_vdev_start_traced<F: FnMut(u32)>(
        pdev_id: u32,
        _vdev_id: u32,
        channel: super::VdevChannel,
        bcn_intval_tu: u32,
        mac_addr: [u8; 6],
        mut trace: F,
    ) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let phy = pdev_to_phy(pdev_id);
        let freq_mhz = channel.tune_mhz;
        let bw_mhz = channel.width_mhz;
        let safe_bw = match bw_mhz {
            20 | 40 | 80 | 160 => bw_mhz,
            _ => 20,
        };
        let target_freq = if freq_mhz >= 2400 {
            freq_mhz
        } else if phy.is_2g() {
            2412
        } else {
            5180
        };
        let (primary_mhz, pri20_idx) = match rf_cal::ChannelBandwidth::primary_20_selector(
            channel.primary_mhz,
            target_freq,
            safe_bw,
        ) {
            Some(index) => (channel.primary_mhz, index),
            // Center-only callers historically used the lowest 20 MHz segment.
            None if freq_mhz >= 2400 && channel.primary_mhz == 0 => {
                (target_freq - (safe_bw / 2 - 10), 0)
            }
            None => (target_freq, 0),
        };

        // Mandatory Stage C RF safety on channel switch (`WMI_VDEV_RESTART_REQUEST_CMDID`):
        // If TX (or M3 RX) is already armed on this MAC, disarm & mute PA cleanly BEFORE
        // retuning the synthesizer/baseband so `on_vdev_up` re-arms M3 TX channel & 2G GLUT
        // for the new frequency instead of leaving TX stuck on the old channel!
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let was_tx_armed = unsafe { (*RADIO_STATE.0.get()).macs[mac_idx].tx_armed };
            if was_tx_armed {
                let mut io = PhysMmio;
                disarm_single_chain_tx_and_mute_pa(&mut io, mac_idx);
            }
        }
        #[cfg(feature = "hk09_5g_phya1")]
        if pdev_id == 1 || pdev_id == 2 {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let was_cck_armed = unsafe { (*RADIO_STATE.0.get()).macs[mac_idx].cck_armed };
            if was_cck_armed {
                let phy_base = if pdev_id == 2 {
                    PhyId::PhyB_2g.phys_base()
                } else {
                    PhyId::PhyA0_5gHi.phys_base()
                };
                let _ = m3_loader::disarm_cck_rx_2g(phy_base);
                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                unsafe {
                    (*RADIO_STATE.0.get()).macs[mac_idx].cck_armed = false;
                }
            }
        }

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.vdev_start_mask |= 1u32 << mac_idx;
            let st = &mut g.macs[mac_idx];
            // Full PHY re-tune/bring-up requires `on_vdev_up` to run the full `RXPCU` +
            // `MACTX_PHY_OFF -> MACTX_PHY_ON` handshake even on `WMI_VDEV_RESTART`.
            st.vdev_up = false;
            st.chan_freq_mhz = primary_mhz;
            st.chan_bw_mhz = safe_bw;
            st.bcn_intval_tu = bcn_intval_tu;
            st.mac_addr = mac_addr;
        }

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let cached_params = unsafe { (*RADIO_STATE.0.get()).bdf_params[mac_idx] };
        let mut rf_bus = HexagonPhysicalMmio::new();

        // `0.4rx39` warm-reload hygiene (strictly Stage B Zero-PA): if a previous Stage C
        // `0.5tx*` boot left `TXTD` (`+0x88090/+98/+cc`), `TPC_GEN_CTRL (+0x1a0148 bit[0])`,
        // `PHYRF_PAPRD_ABORT_CTRL (+0x1a1b4c == 0)`, or `WMAC HWSCH +0x2a028 bits[7:6]` active
        // on warm reload (`already_awake == true`), cleanly force Zero-PA mute + release any
        // BTCOEX/quiet hold so `mac0` 5 GHz always boots with `> 90%` `RX_CLEAR`!
        #[cfg(all(feature = "hk09_5g_phya1", not(feature = "experimental_ota_tx_1chain")))]
        {
            let wmac = pdev_to_wmac(pdev_id);
            let mut wio = PhysMmio;
            wio.rmw_keep(wmac.phys_base() + 0x2a028, !((1u32 << 7) | (1u32 << 6)), 0);
            let wcmn_pre = rf_bus.read32(rfa_clk_regs::WCMN_PHY_SW_RESET);
            let phys_to_mute: [(PhyId, u32); 2] = if !phy.is_2g() {
                [
                    (PhyId::PhyA0_5gHi, 1u32 << 0),
                    (PhyId::PhyA1_5gLo, rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT),
                ]
            } else {
                [
                    (phy, rfa_clk_regs::WCMN_PHYB_SW_RESET_BIT),
                    (phy, rfa_clk_regs::WCMN_PHYB_SW_RESET_BIT),
                ]
            };
            let mute_cnt: usize = if !phy.is_2g() { 2 } else { 1 };
            let mut m_i: usize = 0;
            while m_i < mute_cnt {
                let (p, rst_bit) = phys_to_mute[m_i];
                if (wcmn_pre & rst_bit) == 0 {
                    let pa_ctrl = rf_bus.read32(p.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL));
                    if (pa_ctrl & (1u32 << 14)) == 0 {
                        rf_bus.write32(
                            p.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
                            pa_ctrl | (1u32 << 14),
                        );
                    }
                    let tx_cm = rf_bus.read32(p.reg(phy_regs::TXTD_CHAINMASK_CTRL));
                    if (tx_cm & 0x000f_0000) != 0 {
                        rf_bus.write32(p.reg(phy_regs::TXTD_CHAINMASK_CTRL), tx_cm & !0x000f_0000);
                    }
                    let tx_clk = rf_bus.read32(p.reg(phy_regs::TXTD_CLK_PATH_EN));
                    if (tx_clk & 0xff00_0000) != 0 {
                        rf_bus.write32(p.reg(phy_regs::TXTD_CLK_PATH_EN), tx_clk & 0x00ff_ffff);
                    }
                    let tx_dfe = rf_bus.read32(p.reg(phy_regs::TXTD_DFE_OUT_EN));
                    if (tx_dfe & 0x00ff_0000) != 0 {
                        rf_bus.write32(p.reg(phy_regs::TXTD_DFE_OUT_EN), tx_dfe & 0xff00_ffff);
                    }
                    let tpc_l = rf_bus.read32(p.reg(0x001a_0148));
                    if (tpc_l & 1u32) != 0 {
                        rf_bus.write32(p.reg(0x001a_0148), tpc_l & !1u32);
                    }
                }
                m_i += 1;
            }
            rf_bus.barrier();
        }

        if !phy.is_2g() {
            #[cfg(feature = "hk09_5g_phya1")]
            let bringup_res = rf_cal::bring_up_hk09_5g_phya1_rx_only_on_channel(
                &mut rf_bus,
                target_freq,
                safe_bw,
                pri20_idx,
                0x0f,
                cached_params,
            );
            #[cfg(not(feature = "hk09_5g_phya1"))]
            let bringup_res = rf_cal::bring_up_phy_rx_only_with_params(
                &mut rf_bus,
                phy,
                target_freq,
                safe_bw,
                0x0f,
                cached_params,
            );
            if let Ok(rep) = bringup_res {
                #[cfg(feature = "hk09_5g_phya1")]
                {
                    let _ = m3_loader::trigger_phy_on_or_reboot(PhyId::PhyA0_5gHi.phys_base());
                    let _ = m3_loader::trigger_phy_on_or_reboot(PhyId::PhyA1_5gLo.phys_base());
                }
                #[cfg(not(feature = "hk09_5g_phya1"))]
                {
                    let _ = m3_loader::trigger_phy_on_or_reboot(phy.phys_base());
                    let _ =
                        rf_cal::AgcAniController::trigger_and_latch_nf_cal(&mut rf_bus, phy, 200);
                }

                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                unsafe {
                    (*RADIO_STATE.0.get()).rf_a0_id = rep.chip_id.raw;
                }
                publish_smem_telemetry();
            }
            return;
        }

        // 2.4 GHz `PHYB` step-by-step traced bring-up (`9001..9011`).
        // `0.4rx9s` (`#321`/`#322`): `PHYRF_CH_RFA_BUS_COMMIT` (`+0x1b3250`) is a self-clearing
        // strobe (`read32 == 0`), so checking `== 1` forced `already_awake = false` and yanked
        // `WCMN_PHYB_SW_RESET_BIT` on top of a live running `PHYB` Cortex-M3! Check ONLY `WCMN`.
        trace(1);
        let wcmn_now = rf_bus.read32(rfa_clk_regs::WCMN_PHY_SW_RESET);
        let already_awake = (wcmn_now & rfa_clk_regs::WCMN_PHYB_SW_RESET_BIT) == 0;
        rf_cal::dbs_safe_rfa_wake_opts(&mut rf_bus, phy, !already_awake);
        let chip_id = match rf_cal::RfChipId::read_from_hw(&rf_bus, phy) {
            Ok(id) => id,
            Err(_) => {
                trace(91);
                return;
            }
        };
        trace(2);

        rf_cal::ZincRfaClocks::init_wl_adc_for_phy(&mut rf_bus, phy);
        let _ = rf_cal::ZincRfaClocks::enable_and_lock_phyb_pll_b_safe(
            &mut rf_bus,
            rfa_clk_regs::DEFAULT_PLL_LOCK_POLLS,
        );
        trace(3);

        rf_cal::apply_phyb_2g_rx_bb_ini(&mut rf_bus, phy);
        trace(4);

        rf_cal::apply_phyb_2g_rx_rfa_ini(&mut rf_bus, phy);
        trace(5);

        if rf_cal::set_synth_channel(&mut rf_bus, phy, target_freq, safe_bw, 0x0f).is_err() {
            trace(92);
            return;
        }
        rf_cal::apply_phyb_2g_post_synth(&mut rf_bus, phy);
        trace(6);

        if rf_cal::DpdController::bypass_all_chains(&mut rf_bus, phy).is_err() {
            trace(93);
            return;
        }
        rf_cal::apply_rfa_support_rx_ini(&mut rf_bus, phy);
        let fe_bw_val = match safe_bw {
            40 => phy_regs::IRON2G_RX_FE_BW_40M,
            80 => phy_regs::IRON2G_RX_FE_BW_80M,
            160 => phy_regs::IRON2G_RX_FE_BW_160M,
            _ => phy_regs::IRON2G_RX_FE_BW_20M,
        };
        let mut fe_ch = 0u8;
        while fe_ch < ath11k_wcss_hw::phy_rf::CHAINS_PER_PHY {
            if let Ok(fe_reg) = phy.iron2g_chain_reg(phy_regs::IRON2G_CH_RX_FE_BW, fe_ch) {
                rf_bus.write32(fe_reg, fe_bw_val);
            }
            fe_ch += 1;
        }
        rf_bus.write32(phy.reg(phy_regs::RXTD_RSSI_THR_L), 0x0c88_0a14);
        trace(7);

        rf_cal::apply_phy_rx_chain_mask(&mut rf_bus, phy, 0x0f, pri20_idx);
        rf_cal::apply_post_rfa_rx_bb_config(&mut rf_bus, phy, target_freq, 0x0f);
        trace(8);

        let _ = rf_cal::AgcAniController::trigger_and_latch_nf_cal(&mut rf_bus, phy, 200);
        rf_bus.barrier();
        trace(9);

        let _ = m3_loader::trigger_phy_on_or_reboot(phy.phys_base());
        #[cfg(not(feature = "hk09_5g_phya1"))]
        {
            let _ = rf_cal::AgcAniController::trigger_and_latch_nf_cal(&mut rf_bus, phy, 200);
        }
        trace(10);

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            (*RADIO_STATE.0.get()).rf_b_id = chip_id.raw;
        }
        publish_smem_telemetry();
        trace(11);
    }

    /// `WMI_VDEV_UP_CMDID`: ONLY NOW arm FW-owned `RXDMA0` (`LOCAL_PKT` + `FW_DEST`) strictly
    /// inside `0x4b96_0100..=0x4b97_1fff` and unpause `RXPCU` via `enable_nss_safe_fw_mgmt_rx`
    /// (preserving host `+0x15060`). Under `experimental_ota_tx_1chain`, also arms single-chain
    /// (`chain 0`) `<= 10 dBm` BDF-calibrated TX.
    pub fn on_vdev_up(pdev_id: u32, mac_addr: [u8; 6], bssid: [u8; 6], is_ap: bool) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let wmac = pdev_to_wmac(pdev_id);
        let mut io = PhysMmio;

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (was_up, need_rx_arm, rx_chain_mask) = unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.vdev_up_armed_mask |= 1u32 << mac_idx;
            let st = &mut g.macs[mac_idx];
            let was_up = st.vdev_up;
            st.vdev_up = true;
            if !was_up {
                st.mac_addr = mac_addr;
            }
            (was_up, !st.rx_armed, st.rx_chain_mask.clamp(1, 0x0f))
        };

        let rxpcu = RxPcuController::new(wmac);

        if need_rx_arm {
            // 1. Initialize Shared Frame Memory (`whal_sfm_init`, `WMAC + 0x33000..=0x330d8`)
            //    so `SFM_R0_AVAIL` (`+0x330c0`) becomes non-zero and `RXPCU` has MPDU buffers.
            let sfm = SfmController::new(wmac);
            let _ = sfm.init_sfm(&mut io, SfmController::DEFAULT_INIT_POLLS);

            // 2. Enable WMAC MIB cycle/CCA/RX counters & HWSCH scheduler clock (`+0x2a024`,
            //    `+0x2a108`, `+0x2c50c/1c/50/7c/8c`, `+0x0c284`) without resetting WMAC or TX PA.
            rxpcu.enable_mib_counters_and_hwsch_clk(&mut io);
        }

        // 3. Configure MAC/BSSID + run stock `whal_rx_pcu_flush` (`+0x0a220 PHY_OFF` -> `+0x063c8`
        //    pause -> `+0x0c46c` flush -> restore `+0x063c8 |= 2`) & FW-only `RXOLE`/`RXPCU` filters
        //    ONLY when bringing up the primary vdev (never disturb an already-live AP on a 2nd VAP!).
        if !was_up {
            rxpcu.set_mac_and_bssid(&mut io, mac_addr, bssid);
            rxpcu.set_ap_mode(
                &mut io,
                is_ap && cfg!(feature = "experimental_ota_tx_1chain"),
            );
            rxpcu.enable_nss_safe_fw_mgmt_rx(&mut io, rx_chain_mask);
            // Preserve dynamic RXOLE FP Data routing state (0 peers -> Mgmt-only DROP-all;
            // An associated STA can receive data through SW buffers and RXDMA2REO.
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                (*RADIO_STATE.0.get()).macs[mac_idx]
                    .assoc_router
                    .sync_hw_after_vdev_up(&mut io);
            }
        }

        if need_rx_arm {
            // 4. Pause `RXPCU` (`+0x15000 bit[15]=1`), quiesce `RXDMA0` (`+0x063e8 &= !1`,
            //    `+0x063c8 &= 1`), reset & re-arm all 4 FW-owned `RXDMA0` rings (`MISC=0 ->
            //    HP=0,TP=0 -> BASE/SIZE/ID -> MISC=0x40`, `+0x03dc/+0x03e0`, `+0x03c8=2`,
            //    `+0x03e8|=1`), then unpause `RXPCU` (`+0x15000 bit[15]=0`).
            io.rmw_keep(
                rxpcu.wmac_reg(RxPcuController::RXPCU_PAUSE_WMAC_OFF),
                !(1u32 << 15),
                1u32 << 15,
            );
            let rxdma = RxdmaController::new(wmac);
            rxdma.disable_rxdma0_for_reset(&mut io);
            arm_fw_local_rxdma(&mut io, mac_idx);
            io.rmw_keep(
                rxpcu.wmac_reg(RxPcuController::RXPCU_PAUSE_WMAC_OFF),
                !(1u32 << 15),
                0,
            );
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                (*RADIO_STATE.0.get()).macs[mac_idx].rx_armed = true;
                #[cfg(all(feature = "hk09_5g_phya1", not(feature = "experimental_ota_tx_1chain")))]
                {
                    (*RADIO_STATE.0.get()).macs[mac_idx].rx_watchdog =
                        umac_lmac_hw::CoupledRxWatchdog::new();
                }
            }
        } else if !was_up {
            // `on_vdev_stop` pauses `RXPCU` (`bit[15]=1`) without clearing `rx_armed`; ensure
            // `RXPCU` is explicitly unpaused on `wifi down/up` / `VDEV_RESTART`.
            io.rmw_keep(
                rxpcu.wmac_reg(RxPcuController::RXPCU_PAUSE_WMAC_OFF),
                !(1u32 << 15),
                0,
            );
        }

        // `0.4rx9g` + `0.4rx11`: arm dual-band M3 RX (5 GHz 160 MHz OFDM on `PHYA0` for `pdev_id == 1`,
        // 2.4 GHz CCK+OFDM on `PHYB` for `pdev_id == 2`) via Ring 0 `opcode 4` strictly AFTER `SFM` +
        // `RXDMA0` + `enable_nss_safe_fw_mgmt_rx` are live!
        #[cfg(feature = "hk09_5g_phya1")]
        if pdev_id == 1 || pdev_id == 2 {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let chan_freq = unsafe { (*RADIO_STATE.0.get()).macs[mac_idx].chan_freq_mhz };
            let chan_num = freq_mhz_to_ieee_channel(chan_freq);
            let phy_base = if pdev_id == 2 {
                PhyId::PhyB_2g.phys_base()
            } else {
                PhyId::PhyA0_5gHi.phys_base()
            };
            let arm_status = m3_loader::arm_cck_rx_2g(phy_base, chan_num);
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                st.cck_arm_status = (arm_status & 0x7) as u8;
                if arm_status == 1 {
                    st.cck_armed = true;
                }
            }
        }

        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let need_tx_arm = unsafe { !(*RADIO_STATE.0.get()).macs[mac_idx].tx_armed };
            if need_tx_arm {
                arm_single_chain_tx(&mut io, mac_idx, pdev_to_phy(pdev_id));
                // Resume beaconing automatically after a `VDEV_RESTART` channel switch for any
                // cached AP beacon templates on this MAC.
                if is_ap {
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                        if st.tx_armed {
                            for slot in &mut st.bcn_slots {
                                if slot.len >= 24 {
                                    slot.active = true;
                                }
                            }
                        }
                    }
                }
            }
            #[cfg(feature = "hk09_5g_phya1")]
            {
                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                unsafe {
                    (*RADIO_STATE.0.get()).macs[mac_idx].reset_2g_cca_watchdog(false);
                }
            }
        }
    }

    /// Teardown for a non-last VAP stopping/deleting while at least one sibling VAP remains UP
    /// on the same MAC (`pdev_id`). Clears ONLY `vdev_id`'s beacon slot, stats, and group TX state
    /// without touching `tx_armed`, PA mute, M3 RX/TX, or `RXPCU`.
    pub fn on_secondary_vdev_stop(pdev_id: u32, vdev_id: u32) {
        let vid = (vdev_id & 0x0f) as u8;
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.vdev_stats[usize::from(vid)] = VdevStatsCounters::empty();
            #[cfg(feature = "experimental_ota_tx_1chain")]
            {
                let mac_idx = pdev_to_mac_idx(pdev_id);
                if let Some(slot) = g.macs[mac_idx].find_bcn_slot_mut(vid) {
                    *slot = VdevBeaconSlot::empty();
                }
                g.data_tx.clear_vdev(mac_idx, vid);
            }
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            let _ = pdev_id;
        }
    }

    pub fn on_vdev_set_param(pdev_id: u32, vdev_id: u8, param_id: u32, param_value: u32) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            let st = &mut g.macs[mac_idx];
            match param_id {
                linux_vdev_param::BEACON_INTERVAL if (16..=65535).contains(&param_value) => {
                    st.bcn_intval_tu = param_value;
                }
                linux_vdev_param::DTIM_PERIOD if (1..=255).contains(&param_value) => {
                    st.dtim_period = param_value as u8;
                }
                linux_vdev_param::RTS_THRESHOLD => {
                    st.rts_threshold = param_value.min(u32::from(u16::MAX)) as u16;
                }
                linux_vdev_param::SLOT_TIME => {
                    st.short_slot = param_value == linux_vdev_param::SLOT_TIME_SHORT;
                }
                linux_vdev_param::PREAMBLE => {
                    let short = param_value == linux_vdev_param::PREAMBLE_SHORT;
                    st.short_preamble = short;
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    g.data_tx.set_vdev_short_preamble(vdev_id, short);
                }
                linux_vdev_param::PROTECTION_MODE => {
                    st.erp_protection = param_value;
                }
                linux_vdev_param::FIXED_RATE => {
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    g.data_tx.set_vdev_fixed_rate(vdev_id, param_value);
                }
                linux_vdev_param::SGI => {
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    g.data_tx.set_vdev_sgi(vdev_id, param_value != 0);
                }
                linux_vdev_param::LDPC => {
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    g.data_tx.set_vdev_ldpc(vdev_id, param_value != 0);
                }
                linux_vdev_param::TXPOWER_SCALE_DECR_DB => {
                    let base_cap = 28u8;
                    let decr_half = (param_value.min(u32::from(base_cap)) * 2) as u8;
                    st.tx_power_limit_half_dbm = base_cap.saturating_sub(decr_half).max(2);
                }
                _ => {}
            }
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        let _ = vdev_id;
    }

    pub fn on_pdev_set_param(pdev_id: u32, param_id: u32, param_value: u32) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
            match param_id {
                linux_pdev_param::TX_CHAIN_MASK => {
                    let mask = (param_value as u8) & 0x0f;
                    st.tx_chain_mask = if mask == 0 { 0x01 } else { mask };
                }
                linux_pdev_param::RX_CHAIN_MASK => {
                    let mask = (param_value as u8) & 0x0f;
                    st.rx_chain_mask = if mask == 0 { 0x0f } else { mask };
                }
                linux_pdev_param::TXPOWER_LIMIT2G if mac_idx == 1 => {
                    // Linux passes limit in 0.5 dBm units; Wave 3B-1 hard cap <= 28 (14 dBm).
                    st.tx_power_limit_half_dbm = param_value.clamp(2, 28) as u8;
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    {
                        st.tx_power_half_dbm = st.tx_power_half_dbm.min(st.tx_power_limit_half_dbm);
                    }
                }
                linux_pdev_param::TXPOWER_LIMIT5G if mac_idx == 0 => {
                    // Wave 4B-1A hard cap <= 28 (14.0 dBm) on 5G 2x2 (0x30); 1x1 still clamped <= 20.
                    st.tx_power_limit_half_dbm = param_value.clamp(2, 28) as u8;
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    {
                        st.tx_power_half_dbm = st.tx_power_half_dbm.min(st.tx_power_limit_half_dbm);
                    }
                }
                linux_pdev_param::TXPOWER_DECR_DB => {
                    let base_cap = 28u8;
                    let decr_half = (param_value.min(u32::from(base_cap)) * 2) as u8;
                    st.tx_power_limit_half_dbm = base_cap.saturating_sub(decr_half).max(2);
                }
                linux_pdev_param::PROTECTION_MODE => {
                    st.erp_protection = param_value;
                }
                _ => {}
            }
        }
    }

    pub fn on_wmm_params(pdev_id: u32, ac: [LinuxWmmAcParams; 4]) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            (*RADIO_STATE.0.get()).macs[mac_idx].wmm_ac = ac;
        }
    }

    pub fn on_peer_caps_update(
        pdev_id: u32,
        vdev_id: u8,
        sw_peer_id: u16,
        caps: &LinuxPeerCapabilities,
    ) {
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            let mac_idx = pdev_to_mac_idx(pdev_id);
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let g = &mut *RADIO_STATE.0.get();
                let max_tx_nss = if (g.macs[mac_idx].tx_chain_mask & rf_cal::TWO_CHAIN_01_MASK)
                    == rf_cal::TWO_CHAIN_01_MASK
                {
                    2
                } else {
                    1
                };
                g.data_tx
                    .update_peer_caps(mac_idx, vdev_id, sw_peer_id, caps, max_tx_nss);
            }
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            let _ = (pdev_id, vdev_id, sw_peer_id, caps);
        }
    }

    pub fn on_peer_fixed_rate(pdev_id: u32, sw_peer_id: u16, wmi_rate: u32) {
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            let _ = pdev_id;
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                (*RADIO_STATE.0.get())
                    .data_tx
                    .set_peer_fixed_rate(sw_peer_id, wmi_rate);
            }
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            let _ = (pdev_id, sw_peer_id, wmi_rate);
        }
    }

    pub fn on_vdev_stop(pdev_id: u32, _vdev_id: u32) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let wmac = pdev_to_wmac(pdev_id);
        let mut io = PhysMmio;

        // Mandatory Stage C RF safety: disarm M3 TX and re-mute `PHYRF + 0x1A1B4C` BEFORE
        // disarming RX, pausing `RXPCU`, or stopping PHYs!
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            disarm_single_chain_tx_and_mute_pa(&mut io, mac_idx);
        }

        #[cfg(feature = "hk09_5g_phya1")]
        if pdev_id == 1 || pdev_id == 2 {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let was_cck_armed = unsafe { (*RADIO_STATE.0.get()).macs[mac_idx].cck_armed };
            if was_cck_armed {
                let phy_base = if pdev_id == 2 {
                    PhyId::PhyB_2g.phys_base()
                } else {
                    PhyId::PhyA0_5gHi.phys_base()
                };
                let _ = m3_loader::disarm_cck_rx_2g(phy_base);
                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                unsafe {
                    (*RADIO_STATE.0.get()).macs[mac_idx].cck_armed = false;
                }
            }
        }
        let rxpcu = RxPcuController::new(wmac);
        #[cfg(feature = "experimental_ota_tx_1chain")]
        rxpcu.set_ap_mode(&mut io, false);
        io.rmw_keep(
            rxpcu.wmac_reg(RxPcuController::RXPCU_PAUSE_WMAC_OFF),
            !(1u32 << 15),
            1u32 << 15,
        );

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            if _vdev_id < 16 {
                g.vdev_stats[_vdev_id as usize] = VdevStatsCounters::empty();
            }
            g.vdev_up_armed_mask &= !(1u32 << mac_idx);
            let st = &mut g.macs[mac_idx];
            st.vdev_up = false;
            st.assoc_router.reset_to_mgmt_only(&mut io);
            #[cfg(feature = "experimental_ota_tx_1chain")]
            {
                for slot in &mut st.bcn_slots {
                    *slot = VdevBeaconSlot::empty();
                }
                st.bcn_rr_cursor = 0;
                st.bcn_sub_tick = 0;
                #[cfg(feature = "hk09_5g_phya1")]
                st.reset_2g_cca_watchdog(true);
            }
        }
    }

    pub fn on_bcn_tmpl(pdev_id: u32, vdev_id: u32, bcn_bytes: &[u8]) {
        if vdev_id >= 16
            || bcn_bytes.len() < 36
            || bcn_bytes.len() > BCN_TMPL_SLOT_SIZE as usize - 64
        {
            return;
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            let slot = (vdev_id as usize) % MAX_BCN_SLOTS;
            let dst_paddr = BCN_TMPL_DDR_BASE + (slot as u32) * BCN_TMPL_SLOT_SIZE;
            copy_to_ddr(dst_paddr, bcn_bytes);
            let _ = pdev_id;
        }
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            if bcn_bytes.len() > MAX_BCN_TMPL_BYTES {
                return;
            }
            let mac_idx = pdev_to_mac_idx(pdev_id);
            let vid = vdev_id as u8;
            let mut bcn_ta = [0u8; 6];
            bcn_ta.copy_from_slice(&bcn_bytes[10..16]);
            let rates_mask = beacon_legacy_rates_mask(bcn_bytes);
            let ofdm_only = rates_mask != 0 && (rates_mask & LEGACY_2G_RATE_CCK_MASK) == 0;
            let privacy = bcn_bytes[34] & (1 << 4) != 0;
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                let existing = st
                    .bcn_slots
                    .iter()
                    .position(|s| (s.active || s.len >= 24) && s.vdev_id == vid);
                let target_idx = existing.or_else(|| st.bcn_slots.iter().position(|s| !s.active));
                let Some(idx) = target_idx else {
                    return;
                };
                let was_empty = !st.has_active_bcn();
                let slot = &mut st.bcn_slots[idx];
                slot.active = true;
                slot.vdev_id = vid;
                slot.privacy = privacy;
                slot.ofdm_only = ofdm_only;
                slot.len = bcn_bytes.len() as u16;
                slot.mac_addr = bcn_ta;
                slot.template[..bcn_bytes.len()].copy_from_slice(bcn_bytes);
                if was_empty || idx == 0 {
                    st.mac_addr = bcn_ta;
                }
            }
        }
    }

    fn peer_addresses(sw_peer_id: u16) -> (*mut AddressSearchEntry, *mut RxPeerEntry) {
        let index = u32::from(sw_peer_id) - 1;
        (
            (AST_DDR_BASE + index * 64) as *mut AddressSearchEntry,
            (RX_PEER_DDR_BASE + index * 448) as *mut RxPeerEntry,
        )
    }

    pub fn create_peer(pdev_id: u32, peer: &HwPeerEntry, local: bool) -> bool {
        let (ast, rx) = peer_addresses(peer.sw_peer_id);
        let descriptor = RxPeerEntry::new(peer.sw_peer_id, peer.vdev_id);
        let mut search = AddressSearchEntry::new(pdev_to_wmac(pdev_id), peer, rx as u32, 0, local);
        let control = search.words[1];
        search.words[1] &= !AddressSearchEntry::VALID;
        // SAFETY: WMI has allocated a unique peer ID in 1..=MAX_PEERS.
        // All descriptor writes precede the aligned AST valid-bit store.
        unsafe {
            ptr::write_volatile(rx, descriptor);
            ptr::write_volatile(ast, search);
            smem::mem_barrier();
            ptr::write_volatile(ptr::addr_of_mut!((*ast).words[1]), control);
            smem::mem_barrier();
            ptr::read_volatile(ptr::addr_of!((*ast).words[1])) == control
        }
    }

    pub fn publish_key(previous: &HwPeerEntry, next: &HwPeerEntry, pairwise: bool) -> bool {
        let deleting = next.flags & HwPeerEntry::FLAG_VALID == 0;
        let owner = if deleting { previous } else { next };
        let (ast, rx) = peer_addresses(owner.sw_peer_id);
        // SAFETY: only the WMI worker changes the key and queue fields.
        // RXPCU owns the AST statistics, so leave those words alone.
        let original = unsafe { ptr::read_volatile(rx) };
        let mut entry = original;
        if entry.metadata as u16 != owner.sw_peer_id
            || (entry.metadata >> 16) as u8 != owner.vdev_id
            || !entry.update_key(next, owner.key_id, pairwise)
        {
            return false;
        }
        unsafe {
            let control = ptr::addr_of_mut!((*ast).words[1]);
            let old = ptr::read_volatile(control);
            if old & AddressSearchEntry::VALID == 0 {
                return false;
            }
            let published = (old & !(0xf << 25)) | ((entry.control & 0xf) << 25);
            ptr::write_volatile(control, old & !AddressSearchEntry::VALID);
            smem::mem_barrier();
            ptr::write_volatile(ptr::addr_of_mut!((*rx).keys), entry.keys);
            ptr::write_volatile(ptr::addr_of_mut!((*rx).control), entry.control);
            smem::mem_barrier();
            let verified = ptr::read_volatile(ptr::addr_of!((*rx).control)) == entry.control
                && ptr::read_volatile(ptr::addr_of!((*rx).keys)) == entry.keys;
            if verified {
                ptr::write_volatile(control, published);
                smem::mem_barrier();
                if ptr::read_volatile(control) == published {
                    return true;
                }
            }
            // Restore the previous material before republishing a failed
            // update, leaving the slot invalid if DDR verification fails.
            ptr::write_volatile(control, old & !AddressSearchEntry::VALID);
            smem::mem_barrier();
            ptr::write_volatile(ptr::addr_of_mut!((*rx).keys), original.keys);
            ptr::write_volatile(ptr::addr_of_mut!((*rx).control), original.control);
            smem::mem_barrier();
            if ptr::read_volatile(ptr::addr_of!((*rx).keys)) == original.keys
                && ptr::read_volatile(ptr::addr_of!((*rx).control)) == original.control
            {
                ptr::write_volatile(control, old);
                smem::mem_barrier();
            }
            false
        }
    }

    pub fn record_key_install(pdev_id: u32) {
        // SAFETY: single Q6 worker updates the per-radio counter.
        let st = unsafe { &mut (*RADIO_STATE.0.get()).macs[pdev_to_mac_idx(pdev_id)] };
        st.committed_keys = st.committed_keys.saturating_add(1);
    }

    pub fn on_peer_assoc(
        pdev_id: u32,
        vdev_id: u8,
        sw_peer_id: u16,
        mac: [u8; 6],
        aid: u16,
        first_assoc: bool,
        port: &ath11k_ipq_fw::wmi::LinuxPeerPort,
    ) -> bool {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let slot = usize::from(sw_peer_id);
        let previous = super::read_peer_entry(slot);
        if !previous.matches_peer(vdev_id, sw_peer_id, mac) {
            return false;
        }
        let (ast, _) = peer_addresses(sw_peer_id);
        // SAFETY: the peer is live and the Q6 owns the station AID.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*ast).words[10]), u32::from(aid & 0x1fff))
        };
        let mut peer_entry = previous;
        if !port.has_ptk() {
            peer_entry.retire_pairwise_key();
        }
        peer_entry.set_authorized(port.authorized());
        peer_entry.flags |= HwPeerEntry::FLAG_ASSOCIATED;
        if !first_assoc {
            return super::commit_peer_entry(pdev_id, slot, previous, peer_entry);
        }
        peer_entry.flags |= HwPeerEntry::FLAG_AMSDU_EN | HwPeerEntry::FLAG_DECAP_ETH;
        if !super::commit_peer_entry(pdev_id, slot, previous, peer_entry) {
            return false;
        }
        let mut io = PhysMmio;

        // Enable the SW buffer source and REO destination at the first peer association.
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let _ = (*RADIO_STATE.0.get()).macs[mac_idx]
                .assoc_router
                .on_peer_assoc(&mut io);
        }
        true
    }

    fn update_queues(
        vdev_id: u8,
        peer_mac: [u8; 6],
        sw_peer_id: u16,
        update: impl FnOnce(&mut RxPeerEntry),
    ) {
        let slot = usize::from(sw_peer_id);
        if slot == 0
            || slot > crate::htc_wmi_htt::MAX_PEERS
            || !super::read_peer_entry(slot).matches_peer(vdev_id, sw_peer_id, peer_mac)
        {
            return;
        }
        let (_, rx) = peer_addresses(sw_peer_id);
        // SAFETY: queue references live in words 3..36. The host owns the
        // pointed-to REO descriptors, including BA and replay windows.
        unsafe {
            let mut entry = ptr::read_volatile(rx);
            update(&mut entry);
            ptr::write_volatile(ptr::addr_of_mut!((*rx).queues), entry.queues);
        }
        smem::mem_barrier();
    }

    pub fn on_peer_reorder_queue_setup(
        vdev_id: u32,
        peer_mac: [u8; 6],
        sw_peer_id: u16,
        tid: u8,
        queue_paddr: u64,
        queue_number: u16,
    ) {
        update_queues(vdev_id as u8, peer_mac, sw_peer_id, |peer| {
            peer.set_queue(tid, queue_paddr, queue_number);
        });
    }

    pub fn remove_queues(vdev_id: u8, mac: [u8; 6], sw_peer_id: u16, mask: u32) {
        update_queues(vdev_id, mac, sw_peer_id, |peer| peer.remove_queues(mask));
    }

    pub fn on_peer_delete(pdev_id: u32, sw_peer_id: u16, was_associated: bool) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let (ast, rx) = peer_addresses(sw_peer_id);
        #[cfg(feature = "experimental_ota_tx_1chain")]
        retire_buffered_peer(pdev_id, sw_peer_id);
        // SAFETY: invalidate the unique AST slot before releasing its target.
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*ast).words[1]), 0) };
        smem::mem_barrier();
        zero_ddr(ast as u32, core::mem::size_of::<AddressSearchEntry>());
        zero_ddr(rx as u32, core::mem::size_of::<RxPeerEntry>());
        let mut io = PhysMmio;

        // 3. Peer-counted dynamic `RXOLE` teardown (`assoc_peer_count: 1 -> 0` restores Mgmt-only
        //    `RXOLE` DROP-all `0xffff_ffff` so neighbor CTRL/Data frames cannot block RXDMA0).
        if was_associated {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let _ = (*RADIO_STATE.0.get()).macs[mac_idx]
                    .assoc_router
                    .on_peer_delete(&mut io);
            }
        }
    }

    /// Copy the complete frame before returning ownership to the host.
    fn stage_mgmt_tx_frame(
        mac_idx: usize,
        paddr_lo: u32,
        paddr_hi: u32,
        frame_len: usize,
        inline_bytes: &[u8],
    ) -> Option<(u32, [u8; 36])> {
        use ath11k_wcss_hw::umac_lmac_hw::{mgmt_frame_source, MgmtFrameSource};

        let paddr = u64::from(paddr_lo) | (u64::from(paddr_hi) << 32);
        let capacity = MGMT_TX_SLOT_STRIDE as usize - 64;
        let source = mgmt_frame_source(paddr, frame_len, inline_bytes, capacity)?;
        // An expired command can keep its DMA slot after its host cookie
        // has been returned. Never reuse that slot until HWSCH retires it.
        let base = MGMT_TX_MULTI_SLOT_DDR_BASE
            + (mac_idx * MGMT_TX_SLOTS_PER_MAC) as u32 * MGMT_TX_SLOT_STRIDE;
        // SAFETY: only the Q6 WMI worker stages management traffic.
        let st = unsafe { &mut (*RADIO_STATE.0.get()).macs[mac_idx] };
        let slot = usize::from(st.mgmt_tx_slot_next);
        #[cfg(feature = "experimental_ota_tx_1chain")]
        let slot = (slot..slot + MGMT_TX_SLOTS_PER_MAC)
            .map(|index| index % MGMT_TX_SLOTS_PER_MAC)
            .find(|&index| {
                let addr = base + index as u32 * MGMT_TX_SLOT_STRIDE;
                let pending = st.pending_mgmt.is_some_and(|tx| tx.frame_paddr == addr);
                let queued = st
                    .queued_mgmt
                    .iter()
                    .flatten()
                    .any(|tx| tx.frame_paddr == addr);
                !pending && !queued
            })?;
        st.mgmt_tx_slot_next = ((slot + 1) % MGMT_TX_SLOTS_PER_MAC) as u8;
        let dst_paddr = base + slot as u32 * MGMT_TX_SLOT_STRIDE;
        let mut prefix = [0u8; 36];
        let prefix_len = prefix.len().min(frame_len);
        match source {
            MgmtFrameSource::Inline(frame) => {
                prefix[..prefix_len].copy_from_slice(&frame[..prefix_len]);
                copy_to_ddr(dst_paddr, frame);
            }
            MgmtFrameSource::HostDdr(address) => {
                for offset in 0..frame_len {
                    // SAFETY: Both complete ranges were checked before reserving the slot.
                    let byte =
                        unsafe { ptr::read_volatile((address as usize + offset) as *const u8) };
                    unsafe {
                        ptr::write_volatile((dst_paddr as usize + offset) as *mut u8, byte);
                    }
                    if offset < prefix.len() {
                        prefix[offset] = byte;
                    }
                }
                smem::mem_barrier();
            }
        }
        Some((dst_paddr, prefix))
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn mgmt_busy(state: &GlobalRadioState, mac_idx: usize, hwsch: &HwschController) -> bool {
        let st = &state.macs[mac_idx];
        st.pending_mgmt.is_some()
            || st.pending_bcn.is_some()
            || state.data_tx.scheduled(mac_idx)
            || hwsch.read_cmd_ring_tp(&PhysMmio, HWSCH_RING_MGMT).ok() != Some(st.hwsch_mgmt_hp)
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn submit_staged_mgmt(
        mac_idx: usize,
        frame: StagedMgmtTx,
        protection: Option<(u16, [u8; 8])>,
    ) -> bool {
        let no_ack = frame.ra_mac[0] & 1 != 0;
        let Some(schedule_id) = submit_1chain_cmd_type2_frame(
            &mut PhysMmio,
            mac_idx,
            HWSCH_RING_MGMT,
            mgmt_tlv_paddr(mac_idx),
            frame.frame_paddr,
            frame.frame_len,
            frame.vdev_id,
            false,
            no_ack,
            frame.frame_ctl,
            frame.seq_num,
            frame.ra_mac,
            frame.ta_mac,
            protection,
        ) else {
            return false;
        };
        let mut completion = frame.completion;
        if let Some(comp) = completion.as_mut() {
            comp.ppdu_id = schedule_id & 0xff;
        }
        // SAFETY: the status ring is drained by this same Q6 worker.
        unsafe {
            (*RADIO_STATE.0.get()).macs[mac_idx].pending_mgmt = Some(PendingMgmtTxEntry {
                completion,
                ra_mac: frame.ra_mac,
                vdev_id: frame.vdev_id,
                frame_paddr: frame.frame_paddr,
                tx: PendingHwschTx::new(schedule_id, !no_ack),
                age_ticks: 0,
            });
        }
        true
    }

    /// Queue a Q6-originated IEEE 802.11 Management Action frame (e.g. ADDBA Request / DELBA)
    /// onto Ring 9 with `completion: None` so no host WMI mgmt completion event is emitted.
    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn poll_pending_ba_actions(mac_idx: usize, hwsch: &HwschController) {
        use ath11k_ipq_fw::ba::{build_addba_req, ADDBA_REQ_FRAME_LEN, FC_MGMT_ACTION};

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (pending, peer_mac, bssid, seq_num, can_queue_slot, deadline) = unsafe {
            let state = &mut *RADIO_STATE.0.get();
            let Some(req) = state.data_tx.take_pending_addba(mac_idx) else {
                return;
            };
            let st = &state.macs[mac_idx];
            if !st.tx_armed || !st.vdev_up {
                return;
            }
            let Some(bcn) = st.find_bcn_slot(req.vdev_id) else {
                return;
            };
            let slot = usize::from(req.peer_id);
            if !(1..=crate::htc_wmi_htt::MAX_PEERS).contains(&slot) {
                return;
            }
            let peer = &super::PEER_KEYS[slot];
            if peer.sw_peer_id != req.peer_id {
                return;
            }
            let seq = (u16::from(st.ppdu_seq) << 2) & 0x0fff;
            let q_slot = st.queued_mgmt.iter().position(Option::is_none);
            let deadline = hwsch
                .read_tsf1_lo(&PhysMmio)
                .wrapping_add(beacon_period_us(st.bcn_intval_tu));
            (req, peer.peer_mac, bcn.mac_addr, seq, q_slot, deadline)
        };
        let mut frame_buf = [0u8; ADDBA_REQ_FRAME_LEN];
        if build_addba_req(
            peer_mac,
            bssid,
            bssid,
            seq_num,
            &pending.params,
            &mut frame_buf,
        )
        .is_none()
        {
            return;
        }
        let Some((frame_paddr, _)) =
            stage_mgmt_tx_frame(mac_idx, 0, 0, frame_buf.len(), &frame_buf)
        else {
            return;
        };
        let staged = StagedMgmtTx {
            completion: None,
            frame_paddr,
            frame_len: frame_buf.len() as u16,
            vdev_id: pending.vdev_id,
            frame_ctl: FC_MGMT_ACTION,
            seq_num,
            ra_mac: peer_mac,
            ta_mac: bssid,
            expires: deadline,
        };
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let busy = unsafe {
            let state = &*RADIO_STATE.0.get();
            state.macs[mac_idx].queued_mgmt[0].is_some() || mgmt_busy(state, mac_idx, hwsch)
        };
        if !busy {
            let _ = submit_staged_mgmt(mac_idx, staged, None);
        } else if let Some(slot) = can_queue_slot {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                (*RADIO_STATE.0.get()).macs[mac_idx].queued_mgmt[slot] = Some(staged);
            }
        }
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    fn poll_queued_mgmt(mac_idx: usize, hwsch: &HwschController) {
        // SAFETY: no reference to radio state escapes across submission.
        let (frame, expired) = unsafe {
            let state = &mut *RADIO_STATE.0.get();
            let st = &state.macs[mac_idx];
            let Some(frame) = st.queued_mgmt[0] else {
                return;
            };
            let expired = hwsch.read_tsf1_lo(&PhysMmio).wrapping_sub(frame.expires) < 0x8000_0000
                || (st.has_active_bcn() && st.find_bcn_slot(frame.vdev_id).is_none());
            if !expired && mgmt_busy(state, mac_idx, hwsch) {
                return;
            }
            let queue = &mut state.macs[mac_idx].queued_mgmt;
            queue.rotate_left(1);
            queue[MGMT_TX_SLOTS_PER_MAC - 2] = None;
            (frame, expired)
        };
        if expired || !submit_staged_mgmt(mac_idx, frame, None) {
            // SAFETY: the frame has been removed and has no HWSCH owner.
            unsafe {
                (*RADIO_STATE.0.get()).complete_mgmt(
                    mac_idx,
                    frame.completion,
                    frame.ra_mac,
                    frame.vdev_id,
                    1,
                );
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_mgmt_tx(
        pdev_id: u32,
        vdev_id: u32,
        desc_id: u32,
        reply_eid: u8,
        paddr_lo: u32,
        paddr_hi: u32,
        frame_len: usize,
        inline_bytes: &[u8],
        _pmf_peer: Option<u16>,
    ) -> bool {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        #[cfg(feature = "experimental_ota_tx_1chain")]
        let deferred = {
            // SAFETY: command dispatch and TX polling are serialized on T0.
            let state = unsafe { &*RADIO_STATE.0.get() };
            let st = &state.macs[mac_idx];
            if !st.tx_armed || !st.vdev_up || !m3_tx_ready(&PhysMmio, mac_idx) {
                return false;
            }
            let hwsch = HwschController::new(mac_idx_to_wmac(mac_idx));
            if st.queued_mgmt[0].is_some() || mgmt_busy(state, mac_idx, &hwsch) {
                // Reserve protected frames and their packet numbers only at submission.
                if _pmf_peer.is_some() {
                    return false;
                }
                let Some(slot) = st.queued_mgmt.iter().position(Option::is_none) else {
                    return false;
                };
                let deadline = hwsch
                    .read_tsf1_lo(&PhysMmio)
                    .wrapping_add(beacon_period_us(st.bcn_intval_tu));
                Some((slot, deadline))
            } else {
                None
            }
        };
        let Some((frame_paddr, prefix)) =
            stage_mgmt_tx_frame(mac_idx, paddr_lo, paddr_hi, frame_len, inline_bytes)
        else {
            return false;
        };
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            let frame_ctl = u16::from_le_bytes([prefix[0], prefix[1]]);
            let mut ra_mac = [0u8; 6];
            let mut ta_mac = [0u8; 6];
            ra_mac.copy_from_slice(&prefix[4..10]);
            ta_mac.copy_from_slice(&prefix[10..16]);
            let seq_ctl = u16::from_le_bytes([prefix[22], prefix[23]]);
            let seq_num = (seq_ctl >> 4) & 0x0fff;

            let protection = if frame_ctl & 0x4000 != 0 {
                let Some(peer_id) = _pmf_peer else {
                    return false;
                };
                let offset = if frame_ctl & 0x8000 != 0 { 28 } else { 24 };
                let end = offset + 8;
                // Validate the bytes actually staged for TX against the WMI preview.
                if inline_bytes.get(..end) != Some(&prefix[..end]) {
                    return false;
                }
                let mut iv = [0u8; 8];
                iv.copy_from_slice(&prefix[offset..end]);
                Some((peer_id, iv))
            } else if _pmf_peer.is_some() {
                return false;
            } else {
                None
            };
            let frame = StagedMgmtTx {
                completion: Some(OtaMgmtTxCompletion {
                    desc_id,
                    pdev_id,
                    reply_eid,
                    status: 0,
                    ppdu_id: 0,
                    ack_rssi: 0,
                }),
                frame_paddr,
                frame_len: frame_len as u16,
                vdev_id: (vdev_id & 0x0f) as u8,
                frame_ctl,
                seq_num,
                ra_mac,
                ta_mac,
                expires: deferred.map_or(0, |(_, deadline)| deadline),
            };
            if let Some((slot, _)) = deferred {
                // Queue only association, reassociation, probe and authentication responses.
                if !matches!(frame_ctl & 0x00fc, 0x10 | 0x30 | 0x50 | 0xb0) {
                    return false;
                }
                // SAFETY: the WMI worker also owns queue consumption.
                let st = unsafe { &mut (*RADIO_STATE.0.get()).macs[mac_idx] };
                st.queued_mgmt[slot] = Some(frame);
                return true;
            }
            submit_staged_mgmt(mac_idx, frame, protection)
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            let _ = (vdev_id, desc_id, reply_eid, frame_paddr, prefix);
            false
        }
    }

    pub fn on_htt_sring_setup_raw(payload: &[u8]) {
        let params = match HttSringSetupParams::parse(payload) {
            Some(p) => p,
            None => {
                return;
            }
        };
        let mut io = PhysMmio;
        match params.resolve_target() {
            Some(HttSringTarget::Umac(umac_target)) => {
                let _ = UmacSringController.setup_ring_from_htt(&mut io, umac_target, &params);
            }
            Some(HttSringTarget::LmacRxdma(_)) => {
                let wmac = pdev_to_wmac(u32::from(params.pdev_id));
                let rxdma = RxdmaController::new(wmac);
                if let Some(kind) = rxdma.setup_ring_from_htt(&mut io, &params) {
                    let index = pdev_to_mac_idx(u32::from(params.pdev_id));
                    // SAFETY: Q6 T0 serializes HTT setup and the RX polling loop.
                    let state = unsafe { &mut (*RADIO_STATE.0.get()).macs[index] };
                    state.host_rx.bind(&rxdma, kind, &params);
                }
                // Re-sync REO/WBM hardware ring enable masks after Host/NSS DP ring setup
                // (strictly preserving host-owned REO hash/aging registers).
                let _ = UmacSringController.sync_umac_ring_enables(&mut io);
            }
            None => {}
        }
    }

    /// Safe thermal readback in degrees Celsius for `WMI_PDEV_TEMPERATURE_EVENTID (0x4008)`
    /// (strictly avoids any unclocked MMIO access while reflecting active TX power headroom).
    pub fn read_pdev_temperature_c(pdev_id: u32) -> i32 {
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            let mac_idx = pdev_to_mac_idx(pdev_id);
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (tx_armed, tx_pwr_half_dbm) = unsafe {
                let st = &(*RADIO_STATE.0.get()).macs[mac_idx];
                (st.tx_armed, st.tx_power_half_dbm)
            };
            if tx_armed {
                let delta = i32::from(tx_pwr_half_dbm / 4);
                return (pdev_thermal::DEFAULT_BASELINE_TEMP_C + delta).clamp(25, 110);
            }
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            let _ = pdev_id;
        }
        pdev_thermal::DEFAULT_BASELINE_TEMP_C
    }

    pub fn on_htt_rx_ring_selection_cfg_raw(payload: &[u8]) {
        let cfg = match HttRxRingSelectionCfg::parse(payload) {
            Some(c) => c,
            None => {
                return;
            }
        };
        let wmac = pdev_to_wmac(u32::from(cfg.pdev_id));
        let rxdma = RxdmaController::new(wmac);
        let mut io = PhysMmio;
        rxdma.apply_rx_ring_selection_cfg(&mut io, &cfg);
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub(super) fn update_group_tx_key(vdev: u8, id: u8, installed: bool) {
        // SAFETY: WMI and HTT run in sequence on the Q6 worker.
        unsafe {
            (*RADIO_STATE.0.get())
                .data_tx
                .update_group_key(vdev, id, installed)
        };
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub(super) fn discard_buffered_peer(pdev_id: u32, sw_peer_id: u16) {
        // SAFETY: key changes and scheduler polling run on the Q6 worker.
        unsafe {
            (*RADIO_STATE.0.get())
                .data_tx
                .discard_buffered_for_peer(pdev_to_mac_idx(pdev_id), sw_peer_id);
        }
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub(super) fn retire_buffered_peer(pdev_id: u32, sw_peer_id: u16) {
        // SAFETY: peer changes and scheduler polling run on the Q6 worker.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            let slot = usize::from(sw_peer_id);
            if (1..=crate::htc_wmi_htt::MAX_PEERS).contains(&slot) {
                g.peer_last_snr_db[slot] = 0;
                g.peer_rx_rate_kbps[slot] = 0;
                g.peer_tx_rate_kbps[slot] = 0;
            }
            g.data_tx.retire_peer(pdev_to_mac_idx(pdev_id), sw_peer_id);
        }
    }

    pub fn poll_ota_tx_rx(out_frame: &mut [u8]) -> Option<OtaRxMgmtMeta> {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if !(*RADIO_STATE.0.get()).mission_hw_ready {
                return None;
            }
        }

        let mut io = PhysMmio;
        // SAFETY: the single Q6 dispatcher owns these two shadow indices.
        for mac in unsafe { &mut (*RADIO_STATE.0.get()).macs } {
            mac.host_rx.sync(&mut io);
        }

        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            // SAFETY: this poll owns the Q6 worker until it returns.
            let expired = unsafe { (*RADIO_STATE.0.get()).data_tx.expired(&io) };
            let mut mac_idx = 0usize;
            while mac_idx < 2 {
                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                let (armed, cur_tp, cur_aux_tp) = unsafe {
                    let st = &(*RADIO_STATE.0.get()).macs[mac_idx];
                    (st.tx_armed, st.hwsch_status_tp, st.hwsch_aux_tp)
                };

                let m3_ok = m3_tx_ready(&io, mac_idx);
                if armed && (expired == Some(mac_idx) || !m3_ok) {
                    #[cfg(feature = "hk09_5g_phya1")]
                    if m3_ok && expired == Some(mac_idx) {
                        // M3 is armed and healthy (`wd == 0`, PA unmuted). On the first single
                        // Ring 9 expiration (e.g. heavy UL medium contention or transient ring
                        // pause), cancel & resume HWSCH rings cleanly WITHOUT tearing down the PHY!
                        // Escalate to full `try_recover_tx_fault()` only on 2 consecutive stalls.
                        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                        let soft_cancel = unsafe {
                            let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                            if st.data_tx_expire_streak == 0 && st.flush09_streak == 0 {
                                st.data_tx_expire_streak = 1;
                                true
                            } else {
                                false
                            }
                        };
                        if soft_cancel {
                            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                            unsafe { (*RADIO_STATE.0.get()).data_tx.cancel(mac_idx) };
                            let hwsch = HwschController::new(mac_idx_to_wmac(mac_idx));
                            let _ = hwsch.resume_all_rings(&mut io, 64);
                            mac_idx += 1;
                            continue;
                        }
                    }
                    #[cfg(feature = "hk09_5g_phya1")]
                    if try_recover_tx_fault(&mut io, mac_idx) {
                        mac_idx += 1;
                        continue;
                    }
                    #[cfg(feature = "hk09_5g_phya1")]
                    if m3_ok && expired == Some(mac_idx) {
                        // M3 is still armed and healthy; only a Ring 9 data_tx timed out during
                        // the 3 s post-recovery cooldown. Cancel the transfer & resume HWSCH
                        // rings without muting PA while recovery budget remains.
                        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                        let budget_left = unsafe {
                            (*RADIO_STATE.0.get()).macs[mac_idx].tx_wdog_recoveries
                                < MAX_2G_TX_WDOG_RECOVERIES
                        };
                        if budget_left {
                            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                            unsafe { (*RADIO_STATE.0.get()).data_tx.cancel(mac_idx) };
                            let hwsch = HwschController::new(mac_idx_to_wmac(mac_idx));
                            let _ = hwsch.resume_all_rings(&mut io, 64);
                            mac_idx += 1;
                            continue;
                        }
                    }
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let st = &mut (*RADIO_STATE.0.get()).macs[mac_idx];
                        if st.tx_disarm_reason == 0 {
                            st.tx_disarm_reason = if !m3_ok { 7 } else { 8 };
                        }
                    }
                    disarm_single_chain_tx_and_mute_pa(&mut io, mac_idx);
                    mac_idx += 1;
                    continue;
                }
                if armed {
                    let hwsch = HwschController::new(mac_idx_to_wmac(mac_idx));
                    let mut status_unpause_mask = 0u16;

                    // Snapshot command completions first, then collect all available
                    // exchange results before retiring those commands. A hardware
                    // retry may have received an ACK after an earlier timeout.
                    let (aux_hp_dw, _) = hwsch.read_aux_srng_hp_tp(&io);
                    let hp_dw = hwsch.read_status_ring_hp(&io);
                    if hp_dw != cur_tp && usize::from(hp_dw) < (HWSCH_STATUS_RING_DWORDS as usize) {
                        smem::mem_barrier();
                        // SAFETY: Status ring lives in uncached DDR `0x4b95_e000..=0x4b95_ffff`.
                        let ring_slice = unsafe {
                            slice::from_raw_parts(
                                status_ring_paddr(mac_idx) as usize as *const u32,
                                HWSCH_STATUS_RING_DWORDS as usize,
                            )
                        };
                        // SAFETY: Only Q6 T0 consumes this MAC's status rings.
                        let g = unsafe { &mut *RADIO_STATE.0.get() };
                        let mut current_fes = g.macs[mac_idx].current_fes;
                        // Read-only Ring 9 `TX_FES_STATUS_END` (`0x0c6`) word1 X-ray latch
                        // before draining, exposing `underflow (bit12)`, `transmit_result [16:13]`,
                        // and `actual_received_ack_type [22:20]` in `pdev_stats +0xa0`.
                        {
                            let ring_len = ring_slice.len();
                            let max_valid_tlv_dw = (ring_len / 2).max(4);
                            let mut cur = usize::from(cur_tp) % ring_len;
                            let target = usize::from(hp_dw) % ring_len;
                            let mut guard = 0usize;
                            let mut fes = current_fes;
                            let base_ptr = ring_slice.as_ptr();
                            while cur != target && guard < ring_len {
                                let avail = if target >= cur {
                                    target - cur
                                } else {
                                    ring_len - cur + target
                                };
                                // SAFETY: `cur < ring_len`, pointing inside `ring_slice`.
                                let hdr = unsafe { ptr::read_volatile(base_ptr.add(cur)) };
                                let (tag, len_bytes, _) = umac_lmac_hw::decode_hw_tlv_header(hdr);
                                let payload_dw = usize::from(len_bytes).div_ceil(4);
                                let total_dw = 1usize.saturating_add(payload_dw);
                                if total_dw > max_valid_tlv_dw || total_dw > avail {
                                    break;
                                }
                                let word = |index: usize| unsafe {
                                    ptr::read_volatile(base_ptr.add((cur + index) % ring_len))
                                };
                                if tag == 0x0c3 {
                                    fes = (len_bytes >= 12).then(|| word(1));
                                } else if tag == ath11k_ipq_fw::ba::CompressedBaStatus::TLV_TAG
                                    && len_bytes >= 16
                                {
                                    if let Some(sched_id) = fes {
                                        if ((sched_id >> 8) & 0x1f) == u32::from(HWSCH_RING_MGMT) {
                                            let ba =
                                                ath11k_ipq_fw::ba::CompressedBaStatus::from_hw_words(
                                                    word(1),
                                                    word(3),
                                                    word(4),
                                                );
                                            g.data_tx.on_hw_compressed_ba(mac_idx, ba);
                                        }
                                    }
                                } else if tag == 0x0c6 {
                                    if let Some(sched_id) = fes {
                                        if ((sched_id >> 8) & 0x1f) == u32::from(HWSCH_RING_MGMT)
                                            && len_bytes >= 28
                                        {
                                            let w1 = word(1);
                                            let fes_res = (w1 >> 13) & 0xf;
                                            let st = &mut g.macs[mac_idx];
                                            st.ring9_fes_end_count =
                                                st.ring9_fes_end_count.saturating_add(1);
                                            if fes_res == 0 {
                                                st.ring9_fes_ok_count =
                                                    st.ring9_fes_ok_count.saturating_add(1);
                                            }
                                            st.last_ring9_fes_end_w1 = w1;
                                            st.last_ring9_cmd_diag = (st.last_ring9_cmd_diag
                                                & 0xffff_0000)
                                                | (st.ring9_fes_end_count & 0xffff);
                                        }
                                    }
                                    fes = None;
                                } else if tag == HwschAuxStatusEntry::TAG_SCH_CMD_STATUS
                                    && len_bytes == 44
                                {
                                    let w2 = word(2);
                                    let ring_id = ((w2 >> 16) & 0x1f) as u8;
                                    if ((w2 >> 23) & 0x0f) != 0
                                        && matches!(ring_id, HWSCH_RING_BEACON | HWSCH_RING_MGMT)
                                    {
                                        status_unpause_mask |= 1u16 << ring_id;
                                    }
                                    let w3 = word(3);
                                    let exec_status = ((w2 >> 27) & 0x0f) as u8;
                                    let cmd_status = if exec_status == 0 && (w2 & (1 << 31)) != 0 {
                                        0x10u8
                                    } else {
                                        exec_status
                                    };
                                    let flush_reason = (w3 >> 18) & 0xff;
                                    #[cfg(feature = "hk09_5g_phya1")]
                                    if cmd_status == 7 && flush_reason == 0x09 {
                                        let st = &mut g.macs[mac_idx];
                                        st.flush09_streak = st.flush09_streak.saturating_add(1);
                                    }
                                    if ring_id == HWSCH_RING_MGMT {
                                        let st = &mut g.macs[mac_idx];
                                        st.ring9_cmd_count = st.ring9_cmd_count.saturating_add(1);
                                        st.last_ring9_cmd_diag = (u32::from(cmd_status) << 24)
                                            | (flush_reason << 16)
                                            | (st.ring9_fes_end_count & 0xffff);
                                    }
                                }
                                cur = (cur + total_dw) % ring_len;
                                guard += total_dw;
                            }
                        }
                        let (new_tp, summary) = drain_hwsch_tx_events(
                            ring_slice,
                            cur_tp,
                            hp_dw,
                            &mut current_fes,
                            |event| {
                                g.process_tx_event(mac_idx, event);
                                true
                            },
                        );
                        if new_tp != cur_tp {
                            hwsch.write_status_ring_tp(&mut io, new_tp);
                            let st = &mut g.macs[mac_idx];
                            st.current_fes = current_fes;
                            st.hwsch_status_tp = new_tp;
                            st.hwsch_fes_end =
                                st.hwsch_fes_end.saturating_add(summary.fes_end_count);
                        }
                    }

                    // Reap primary 12-dword `HWSCH` Aux SRC SRNG (`WMAC + 0x2a3c4`, `HP=+0x2f088`,
                    // `TP=+0x2f08c`) completion entries (`WIFISCH_CMD_STATUS_E`, tag `0x0f9`).
                    if aux_hp_dw != cur_aux_tp
                        && u32::from(aux_hp_dw) < HwschController::AUX_SRNG_SIZE_DWORDS
                    {
                        smem::mem_barrier();
                        // SAFETY: Aux SRNG lives in uncached DDR `0x4b96_1200..=0x4b96_1dff`.
                        let aux_slice = unsafe {
                            slice::from_raw_parts(
                                aux_srng_paddr(mac_idx) as usize as *const u32,
                                HwschController::AUX_SRNG_SIZE_DWORDS as usize,
                            )
                        };
                        let mut aux_entries = [HwschAuxStatusEntry::default(); 8];
                        let (new_aux_tp, aux_cnt) = drain_hwsch_aux_status_srng(
                            aux_slice,
                            cur_aux_tp,
                            aux_hp_dw,
                            &mut aux_entries,
                        );
                        if new_aux_tp != cur_aux_tp {
                            hwsch.write_aux_srng_tp(&mut io, new_aux_tp);
                            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                            unsafe {
                                let g = &mut *RADIO_STATE.0.get();
                                g.macs[mac_idx].hwsch_aux_tp = new_aux_tp;
                                for &entry in &aux_entries[..aux_cnt] {
                                    let st = &mut g.macs[mac_idx];
                                    if !st.aux_entry0_seen
                                        || (entry.is_cmd_status()
                                            && entry.command_status() != 0
                                            && st.aux_entry0.command_status() == 0)
                                    {
                                        st.aux_entry0 = entry;
                                        st.aux_entry0_seen = true;
                                    }
                                    if entry.is_cmd_status() {
                                        #[cfg(feature = "hk09_5g_phya1")]
                                        if entry.command_status() == 7 && entry.flush_reason == 0x09
                                        {
                                            st.flush09_streak = st.flush09_streak.saturating_add(1);
                                        }
                                        if entry.ring_id == HWSCH_RING_MGMT {
                                            st.ring9_cmd_count =
                                                st.ring9_cmd_count.saturating_add(1);
                                            st.last_ring9_cmd_diag =
                                                (u32::from(entry.command_status()) << 24)
                                                    | ((u32::from(entry.flush_reason) & 0xff)
                                                        << 16)
                                                    | (st.ring9_fes_end_count & 0xffff);
                                        }
                                        // A flush after repeated requeues pauses only this ring.
                                        if entry.was_paused
                                            && matches!(
                                                entry.ring_id,
                                                HWSCH_RING_BEACON | HWSCH_RING_MGMT
                                            )
                                        {
                                            io.write32_barrier(
                                                hwsch.reg(HwschController::RING_PAUSED_STATUS),
                                                1 << entry.ring_id,
                                            );
                                        }
                                        g.process_tx_event(mac_idx, entry.command_event());
                                    }
                                }
                            }
                        }
                    }

                    // Ensure transient post-flush pauses (`RING_PAUSED_STATUS`, e.g. `0x0300` on
                    // `cmd_status=7 FLUSHED`) are immediately cleared on Ring 8 (Beacon) & Ring 9
                    // (Mgmt/Data), whether reported via primary Status Ring or Aux SRNG.
                    const ACTIVE_TX_RINGS_MASK: u16 =
                        (1u16 << HWSCH_RING_BEACON) | (1u16 << HWSCH_RING_MGMT);
                    let live_paused = hwsch.read_active_ring_mask(&io) & ACTIVE_TX_RINGS_MASK;
                    let clear_paused = status_unpause_mask | live_paused;
                    if clear_paused != 0 {
                        io.write32_barrier(
                            hwsch.reg(HwschController::RING_PAUSED_STATUS),
                            u32::from(clear_paused),
                        );
                        if (hwsch.read_active_ring_mask(&io) & ACTIVE_TX_RINGS_MASK) != 0 {
                            let _ = hwsch.resume_all_rings(&mut io, 64);
                        }
                    }

                    // Bounded watchdog timeout on pending Ring 9 Mgmt TX descriptors so host
                    // `ath11k` never leaks a mgmt tx desc if the air/PHY stalls.
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let g = &mut *RADIO_STATE.0.get();
                        if let Some(entry) = g.macs[mac_idx].pending_mgmt.as_mut() {
                            // TP can advance before TXDMA finishes reading the shared
                            // TLV chain. Keep it reserved until completion or disarm.
                            entry.age_ticks = entry.age_ticks.saturating_add(1);
                            if entry.age_ticks == MGMT_TX_TIMEOUT_TICKS {
                                let expired = *entry;
                                if expired.tx.command_seen() {
                                    g.macs[mac_idx].pending_mgmt = None;
                                    zero_ddr(mgmt_tlv_paddr(mac_idx), HWSCH_CMD_TYPE2_TLV_BUF_SIZE);
                                }
                                g.complete_mgmt(
                                    mac_idx,
                                    expired.completion,
                                    expired.ra_mac,
                                    expired.vdev_id,
                                    1,
                                );
                            }
                        }
                    }

                    // SAFETY: Single-threaded Q6 T0. Release the state borrow before submission.
                    let state = unsafe { &mut *RADIO_STATE.0.get() };
                    let data_scheduled = state.data_tx.scheduled(mac_idx);
                    let st = &mut state.macs[mac_idx];
                    let active_bcns = st.active_bcn_count();
                    if st.vdev_up && active_bcns > 0 {
                        let now = hwsch.read_tsf1_lo(&io);
                        let due = st.next_bcn_tsf.unwrap_or(now);
                        let late = now.wrapping_sub(due);
                        // A pending exchange can straddle TBTT. Leave this beacon due until
                        // the ring is free, so its TIM still reaches sleeping stations.
                        if late < 0x8000_0000
                            && st.pending_bcn.is_none()
                            && st.pending_mgmt.is_none()
                            && !data_scheduled
                            && hwsch.read_cmd_ring_tp(&io, HWSCH_RING_BEACON).ok()
                                == Some(st.hwsch_bcn_hp)
                        {
                            // Round-robin across all active AP VDEVs on this MAC with staggered
                            // TBTT spacing (`period / active_bcns`) so each SSID beacons cleanly.
                            let mut chosen: Option<usize> = None;
                            let mut probe = 0usize;
                            while probe < MAX_AP_VDEV_BCNS {
                                let idx = (st.bcn_rr_cursor + probe) % MAX_AP_VDEV_BCNS;
                                if st.bcn_slots[idx].active && st.bcn_slots[idx].len >= 24 {
                                    chosen = Some(idx);
                                    st.bcn_rr_cursor = (idx + 1) % MAX_AP_VDEV_BCNS;
                                    break;
                                }
                                probe += 1;
                            }
                            if let Some(slot_idx) = chosen {
                                let full_period = beacon_period_us(st.bcn_intval_tu);
                                let sub_period = (full_period / (active_bcns as u32)).max(16_384);
                                let base = if late >= sub_period { now } else { due };
                                st.next_bcn_tsf = Some(base.wrapping_add(sub_period));
                                if (st.bcn_sub_tick as usize) % active_bcns == 0 {
                                    state.data_tx.beacon_tick(mac_idx);
                                }
                                st.bcn_sub_tick = st.bcn_sub_tick.wrapping_add(1);
                                let stride = BCN_TMPL_SLOT_SIZE;
                                let first = BCN_TMPL_DDR_BASE + mac_idx as u32 * 2 * stride;
                                let target_ddr = if st.bcn_ddr_ping {
                                    first + stride
                                } else {
                                    first
                                };
                                st.bcn_ddr_ping = !st.bcn_ddr_ping;
                                let bcn = st.bcn_slots[slot_idx];
                                let (frame, length) =
                                    state.data_tx.beacon_slot(mac_idx, &bcn, target_ddr);
                                let _ = submit_1chain_cmd_type2_frame(
                                    &mut io,
                                    mac_idx,
                                    HWSCH_RING_BEACON,
                                    bcn_tlv_paddr(mac_idx),
                                    frame,
                                    length,
                                    bcn.vdev_id,
                                    true,
                                    true,
                                    0x0080,
                                    bcn.seq,
                                    [0xff; 6],
                                    bcn.mac_addr,
                                    None,
                                );
                            }
                        }
                    }
                    poll_queued_mgmt(mac_idx, &hwsch);
                    poll_pending_ba_actions(mac_idx, &hwsch);
                }

                mac_idx += 1;
            }
            // SAFETY: the completion and beacon loops have released their state borrows.
            unsafe {
                let state = &mut *RADIO_STATE.0.get();
                state.data_tx.poll(&mut io, &mut state.macs);
            }
        }

        let mut rx_mac = 0usize;
        while rx_mac < 2 {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (rx_armed, tp_dw, chan_freq) = unsafe {
                let st = &(*RADIO_STATE.0.get()).macs[rx_mac];
                (
                    st.rx_armed && st.vdev_up,
                    st.rx_fw_dest_tp_dw,
                    st.chan_freq_mhz,
                )
            };

            if rx_armed {
                #[cfg(feature = "hk09_5g_phya1")]
                {
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    let run_cca_wdog: bool;
                    unsafe {
                        let st = &mut (*RADIO_STATE.0.get()).macs[rx_mac];
                        st.rx_poll_ticks = st.rx_poll_ticks.wrapping_add(1);
                        #[cfg(feature = "experimental_ota_tx_1chain")]
                        {
                            run_cca_wdog = st.rx_poll_ticks & 0x0fff == 0;
                        }
                        #[cfg(all(
                            feature = "hk09_5g_phya1",
                            not(feature = "experimental_ota_tx_1chain")
                        ))]
                        if rx_mac == 0 && st.rx_poll_ticks & 0x007f == 0 {
                            let rxpcu = RxPcuController::new(mac_idx_to_wmac(rx_mac));
                            let phy = PhyId::PhyA0_5gHi;
                            let mut bus = HexagonPhysicalMmio::new();
                            let cycles =
                                io.read32(rxpcu.wmac_reg(RxPcuController::WMAC_MIB_CYCLE_CNT_OFF));
                            let clear = io
                                .read32(rxpcu.wmac_reg(RxPcuController::WMAC_MIB_RX_CLEAR_CNT_OFF));
                            let irqs = bus.read32(phy.reg(phy_regs::PCSS_M3_RX_IRQ_XRAY));
                            let cca = bus.read32(phy.reg(phy_regs::RXTD_LIVE_CCA_STAT));
                            if st.rx_watchdog.needs_restart(cycles, clear, irqs, cca) {
                                rxpcu.restart_pcu_receive(&mut io);
                            }
                        }
                    }
                    #[cfg(feature = "experimental_ota_tx_1chain")]
                    if run_cca_wdog {
                        poll_cca_and_tx_watchdog(&mut io, rx_mac);
                    }
                }
                refill_local_status_ring(&mut io, rx_mac);
                flush_free_local_link_ring(&mut io, rx_mac);
                flush_free_local_pkt_ring(&mut io, rx_mac);
                let rxdma = RxdmaController::new(mac_idx_to_wmac(rx_mac));
                let ring_dwords = RXDMA_RING_ENTRIES * 8;
                let mut cur_tp_dw = tp_dw;
                let mut drained = 0u8;

                while drained < 4 {
                    let hp_dw = rxdma.read_ring_hp(&io, RxdmaRingKind::FwDest);
                    if hp_dw == cur_tp_dw || hp_dw >= ring_dwords || (cur_tp_dw % 8) != 0 {
                        break;
                    }
                    drained += 1;
                    smem::mem_barrier();
                    let desc_idx = cur_tp_dw / 8;
                    let desc_paddr = rxdma_fw_dest_ring_paddr(rx_mac) + u32::from(desc_idx) * 32;
                    // SAFETY: `desc_paddr` is 32-byte aligned inside `0x4b96_0800..=0x4b96_0fff`.
                    let desc =
                        unsafe { ptr::read_volatile(desc_paddr as usize as *const RxFwDestDesc) };
                    let buf_paddr64 = desc.buf_paddr();

                    // Guard against AXI posted-write race: read and validate `buf_paddr` BEFORE
                    // advancing `FW_DEST_TP` so a transient zero descriptor never leaks a buffer!
                    if buf_paddr64 == 0 {
                        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                        let retry_exceeded = unsafe {
                            let st = &mut (*RADIO_STATE.0.get()).macs[rx_mac];
                            if st.rx_zero_desc_retries < 256 {
                                st.rx_zero_desc_retries = st.rx_zero_desc_retries.saturating_add(1);
                                false
                            } else {
                                st.rx_zero_desc_retries = 0;
                                true
                            }
                        };
                        if !retry_exceeded {
                            break;
                        }
                        zero_ddr(desc_paddr, 32);
                        let next_tp = (cur_tp_dw + 8) % ring_dwords;
                        rxdma.write_ring_tp(&mut io, RxdmaRingKind::FwDest, next_tp);
                        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                        unsafe {
                            (*RADIO_STATE.0.get()).macs[rx_mac].rx_fw_dest_tp_dw = next_tp;
                        }
                        cur_tp_dw = next_tp;
                        continue;
                    }

                    // Clear consumed descriptor in DDR before advancing `FW_DEST_TP` so wraparound
                    // can never re-read a stale `buf_paddr` and double-repost a live buffer.
                    zero_ddr(desc_paddr, 32);
                    let next_tp = (cur_tp_dw + 8) % ring_dwords;
                    rxdma.write_ring_tp(&mut io, RxdmaRingKind::FwDest, next_tp);
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let st = &mut (*RADIO_STATE.0.get()).macs[rx_mac];
                        st.rx_zero_desc_retries = 0;
                        st.rx_fw_dest_tp_dw = next_tp;
                    }
                    cur_tp_dw = next_tp;

                    let pool_start = rxdma_local_buf_pool_paddr(rx_mac);
                    let pool_end = pool_start + RXDMA_LOCAL_PKT_POOL_STRIDE;
                    let link_start = rxdma_local_link_buf_pool_paddr(rx_mac);
                    let link_end = link_start + RXDMA_LOCAL_LINK_POOL_STRIDE;

                    // Hawkeye `FW_DEST` (`hal_reo_entrance_ring`) points to a 128-byte `RX_MSDU_LINK`
                    // (`struct hal_rx_msdu_link`: 4B desc_hdr + 8B next_link + 4B info0 + 16B pn[4]
                    // = 0x20 header, followed by 6 × 16B `hal_rx_msdu_details` at `+0x20 + i*16`).
                    // Walk any chained `next_link` (`+0x04..+0x0b`) so ZERO link or pkt buffers leak.
                    let mut pkt_paddr_opt: Option<(u32, u32, u16)> = None;
                    let mut links_to_repost: [(u32, u32); 4] = [(0, 0); 4];
                    let mut links_to_repost_cnt = 0usize;

                    if buf_paddr64 >= u64::from(link_start)
                        && buf_paddr64 + u64::from(RXDMA_LOCAL_LINK_BUF_SIZE) <= u64::from(link_end)
                    {
                        let mut cur_link_paddr = buf_paddr64 as u32;
                        let mut cur_link_cookie = (desc.buf_paddr_hi_and_cookie >> 11) & 0x07ff;
                        let mut chain_depth = 0usize;
                        while chain_depth < 4 {
                            // Read optional chained `next_msdu_link_desc_addr_info` (`+0x04..+0x0b`).
                            // SAFETY: `cur_link_paddr` is verified inside `0x4b95_a000..=0x4b95_afff`.
                            let (next_lo, next_hi) = unsafe {
                                let lo =
                                    ptr::read_volatile((cur_link_paddr + 4) as usize as *const u32);
                                let hi =
                                    ptr::read_volatile((cur_link_paddr + 8) as usize as *const u32);
                                (lo, hi)
                            };
                            // Scan all 6 `hal_rx_msdu_details` slots (`+0x20 + i*16`, 16 B each).
                            let mut msdu_idx = 0u32;
                            while msdu_idx < 6 {
                                let entry_off = 0x20 + msdu_idx * 16;
                                // SAFETY: `cur_link_paddr + entry_off` is 4-byte aligned inside `0x4b95_a000..=0x4b95_afff`.
                                let (m_lo, m_hi, m_info0) = unsafe {
                                    let lo = ptr::read_volatile(
                                        (cur_link_paddr + entry_off) as usize as *const u32,
                                    );
                                    let hi = ptr::read_volatile(
                                        (cur_link_paddr + entry_off + 4) as usize as *const u32,
                                    );
                                    let info0 = ptr::read_volatile(
                                        (cur_link_paddr + entry_off + 8) as usize as *const u32,
                                    );
                                    (lo, hi, info0)
                                };
                                let m_paddr = u64::from(m_lo) | (u64::from(m_hi & 0xff) << 32);
                                if m_paddr >= u64::from(pool_start)
                                    && m_paddr + u64::from(RXDMA_LOCAL_PKT_BUF_SIZE)
                                        <= u64::from(pool_end)
                                {
                                    let m_cookie = (m_hi >> 11) & 0x07ff;
                                    let len_hint = ((m_info0 >> 3) & 0x3fff) as u16;
                                    if pkt_paddr_opt.is_none() {
                                        pkt_paddr_opt = Some((m_paddr as u32, m_cookie, len_hint));
                                    } else {
                                        // Recycle any chained MSDU buffer so no `LOCAL_PKT` slot leaks.
                                        repost_local_pkt_buf(
                                            &mut io,
                                            rx_mac,
                                            m_paddr as u32,
                                            m_cookie,
                                        );
                                    }
                                }
                                msdu_idx += 1;
                            }
                            links_to_repost[links_to_repost_cnt] =
                                (cur_link_paddr, cur_link_cookie);
                            links_to_repost_cnt += 1;

                            let next_paddr64 =
                                u64::from(next_lo) | (u64::from(next_hi & 0xff) << 32);
                            if next_paddr64 >= u64::from(link_start)
                                && next_paddr64 + u64::from(RXDMA_LOCAL_LINK_BUF_SIZE)
                                    <= u64::from(link_end)
                                && (next_paddr64 as u32) != cur_link_paddr
                            {
                                cur_link_paddr = next_paddr64 as u32;
                                cur_link_cookie = (next_hi >> 11) & 0x07ff;
                                chain_depth += 1;
                            } else {
                                break;
                            }
                        }
                    } else if buf_paddr64 >= u64::from(pool_start)
                        && buf_paddr64 + u64::from(RXDMA_LOCAL_PKT_BUF_SIZE) <= u64::from(pool_end)
                    {
                        let cookie = (desc.buf_paddr_hi_and_cookie >> 11) & 0x07ff;
                        pkt_paddr_opt = Some((buf_paddr64 as u32, cookie, desc.msdu_len_hint()));
                    }

                    let mut result_meta: Option<OtaRxMgmtMeta> = None;
                    if let Some((buf_paddr, cookie, len_hint)) = pkt_paddr_opt {
                        // SAFETY: Verified inside `0x4b96_2000..=0x4b97_9fff`.
                        let pkt_buf = unsafe {
                            slice::from_raw_parts(
                                buf_paddr as usize as *const u8,
                                RXDMA_LOCAL_PKT_BUF_SIZE as usize,
                            )
                        };
                        let hint = if len_hint > 0 {
                            len_hint
                        } else {
                            desc.msdu_len_hint()
                        };
                        let parsed = parse_rxdma_local_pkt_buffer(pkt_buf, hint);

                        if let Some(info) = parsed {
                            let copy_len = info.frame_len_no_fcs;
                            if (24..=out_frame.len()).contains(&copy_len) {
                                out_frame[..copy_len].copy_from_slice(
                                    &pkt_buf[info.payload_offset..info.payload_offset + copy_len],
                                );
                                let is_5g = rx_mac == 0;
                                let rate_kbps = info.legacy_rate_kbps.unwrap_or(if is_5g {
                                    6000
                                } else {
                                    1000
                                });
                                let snr_clamped = info.snr_db.clamp(0, 95) as u8;
                                let mut ta_mac = [0u8; 6];
                                ta_mac.copy_from_slice(&out_frame[10..16]);
                                let hwsch_rx = HwschController::new(mac_idx_to_wmac(rx_mac));
                                let tsf_u32 =
                                    io.read32(hwsch_rx.reg(HwschController::TSF1_LIVE_HI));
                                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                                let new_pkts = unsafe {
                                    let g = &mut *RADIO_STATE.0.get();
                                    let st = &mut g.macs[rx_mac];
                                    st.rx_pkts = st.rx_pkts.saturating_add(1);
                                    st.rx_bytes = st.rx_bytes.saturating_add(copy_len as u32);
                                    match info.legacy_rate_kbps {
                                        Some(1000 | 2000 | 5500 | 11000) => {
                                            st.rx_cck_pkts = st.rx_cck_pkts.saturating_add(1);
                                        }
                                        Some(_) => {
                                            st.rx_ofdm_pkts = st.rx_ofdm_pkts.saturating_add(1);
                                            #[cfg(feature = "experimental_ota_tx_1chain")]
                                            {
                                                st.rx_last_ofdm_len_fc =
                                                    (((copy_len as u32) & 0xffff) << 16)
                                                        | u32::from(info.frame_ctl);
                                            }
                                        }
                                        None => {
                                            st.rx_none_rate_pkts =
                                                st.rx_none_rate_pkts.saturating_add(1);
                                        }
                                    }
                                    if snr_clamped > 0 {
                                        st.last_rx_snr_db = snr_clamped;
                                    }
                                    st.last_rx_rate_kbps = rate_kbps;
                                    #[cfg(feature = "hk09_5g_phya1")]
                                    {
                                        st.rx_last_mgmt_fc_len = (u32::from(info.frame_ctl) << 16)
                                            | ((copy_len as u32) & 0xffff);
                                    }
                                    // Attribute RX SNR, rate, and frame count to matching peer/VDEV.
                                    let mut pslot = 1usize;
                                    while pslot <= crate::htc_wmi_htt::MAX_PEERS {
                                        let peer = &super::PEER_KEYS[pslot];
                                        if peer.sw_peer_id == pslot as u16
                                            && peer.peer_mac == ta_mac
                                        {
                                            if snr_clamped > 0 {
                                                g.peer_last_snr_db[pslot] = snr_clamped;
                                            }
                                            g.peer_rx_rate_kbps[pslot] = rate_kbps;
                                            if let Some(vs) =
                                                g.vdev_stats.get_mut(usize::from(peer.vdev_id))
                                            {
                                                vs.rx_frames = vs.rx_frames.saturating_add(1);
                                                if snr_clamped > 0 {
                                                    vs.last_rx_snr_db = snr_clamped;
                                                }
                                            }
                                            #[cfg(feature = "experimental_ota_tx_1chain")]
                                            g.data_tx.on_rx_block_ack_action(
                                                rx_mac,
                                                pslot as u16,
                                                &out_frame[..copy_len],
                                            );
                                            break;
                                        }
                                        pslot += 1;
                                    }
                                    st.rx_pkts
                                };
                                if new_pkts == 1 || (new_pkts & 0x3f) == 0 {
                                    publish_smem_telemetry();
                                }
                                let phy_mode = if is_5g {
                                    0 // MODE_11A
                                } else if matches!(rate_kbps, 1000 | 2000 | 5500 | 11000) {
                                    2 // MODE_11B
                                } else {
                                    1 // MODE_11G
                                };
                                result_meta = Some(OtaRxMgmtMeta {
                                    protection: info.protection,
                                    header: ath11k_ipq_fw::wmi::WmiMgmtRxMeta {
                                        pdev_id: (rx_mac as u32) + 1,
                                        channel: freq_mhz_to_ieee_channel(chan_freq),
                                        freq_mhz: u32::from(chan_freq),
                                        rssi_dbm: info.rssi_dbm,
                                        snr_db: info.snr_db,
                                        rate_kbps,
                                        phy_mode,
                                        tsf_l32: info.tsf_l32,
                                        tsf_u32,
                                    },
                                    frame_len: copy_len,
                                });
                            }
                        } else {
                            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                            unsafe {
                                let st = &mut (*RADIO_STATE.0.get()).macs[rx_mac];
                                st.rx_reject_pkts = st.rx_reject_pkts.saturating_add(1);
                            }
                            #[cfg(feature = "hk09_5g_phya1")]
                            {
                                let diag = diagnose_rxdma_local_pkt_reject(pkt_buf, hint);
                                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                                unsafe {
                                    let st = &mut (*RADIO_STATE.0.get()).macs[rx_mac];
                                    if st.rx_first_reject_diag == 0 && diag != 0 {
                                        st.rx_first_reject_diag = diag;
                                    }
                                }
                            }
                        }

                        repost_local_pkt_buf(&mut io, rx_mac, buf_paddr, cookie);
                    } else {
                        #[cfg(feature = "hk09_5g_phya1")]
                        {
                            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                            unsafe {
                                let st = &mut (*RADIO_STATE.0.get()).macs[rx_mac];
                                if st.rx_first_reject_diag == 0 {
                                    st.rx_first_reject_diag =
                                        0xE000_0000 | (desc.buf_paddr_lo & 0x0fff_ffff);
                                }
                            }
                        }
                    }

                    let mut lr_idx = 0usize;
                    while lr_idx < links_to_repost_cnt {
                        let (link_paddr, link_cookie) = links_to_repost[lr_idx];
                        repost_local_link_buf(&mut io, rx_mac, link_paddr, link_cookie);
                        lr_idx += 1;
                    }

                    if result_meta.is_some() {
                        return result_meta;
                    }
                }

                // Emergency zero-starvation reclaim: ONLY if `FW_DEST` is completely drained
                // (`hp == tp`) AND `LOCAL_LINK_DESC` is truly empty (`hp == hw_tp`) with an empty
                // `free_link_q` (e.g. HW silently dropped internal link descriptors without emitting
                // `FW_DEST`), deterministically refill `LOCAL_LINK_DESC` slots up to `hw_tp - 1`.
                let fw_hp_after = rxdma.read_ring_hp(&io, RxdmaRingKind::FwDest);
                if fw_hp_after == cur_tp_dw {
                    let link_hw_tp = (rxdma.read_ring_tp(&io, RxdmaRingKind::LocalLink) / 2)
                        % RXDMA_LOCAL_LINK_ENTRIES;
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    let need_link_reclaim = unsafe {
                        let st = &(*RADIO_STATE.0.get()).macs[rx_mac];
                        (st.rx_link_hp_entries % RXDMA_LOCAL_LINK_ENTRIES) == link_hw_tp
                            && st.free_link_head == st.free_link_tail
                    };
                    if need_link_reclaim {
                        let link_pool_base = rxdma_local_link_buf_pool_paddr(rx_mac);
                        let mut k = 0u16;
                        while k < RXDMA_LOCAL_LINK_ENTRIES - 1 {
                            let slot = (link_hw_tp + k) % RXDMA_LOCAL_LINK_ENTRIES;
                            let lp = link_pool_base + u32::from(slot) * RXDMA_LOCAL_LINK_BUF_SIZE;
                            repost_local_link_buf(&mut io, rx_mac, lp, u32::from(slot));
                            k += 1;
                        }
                    }

                    let pkt_hw_tp =
                        (rxdma.read_ring_tp(&io, RxdmaRingKind::LocalPkt) / 2) % RXDMA_RING_ENTRIES;
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    let need_pkt_reclaim = unsafe {
                        let st = &(*RADIO_STATE.0.get()).macs[rx_mac];
                        (st.rx_local_hp_entries % RXDMA_RING_ENTRIES) == pkt_hw_tp
                            && st.free_pkt_head == st.free_pkt_tail
                    };
                    if need_pkt_reclaim {
                        let pkt_pool_base = rxdma_local_buf_pool_paddr(rx_mac);
                        let mut k = 0u16;
                        while k < RXDMA_RING_ENTRIES - 1 {
                            let slot = (pkt_hw_tp + k) % RXDMA_RING_ENTRIES;
                            let pp = pkt_pool_base + u32::from(slot) * RXDMA_LOCAL_PKT_BUF_SIZE;
                            repost_local_pkt_buf(&mut io, rx_mac, pp, u32::from(slot));
                            k += 1;
                        }
                    }
                }
            }

            rx_mac += 1;
        }

        None
    }

    pub fn poll_mgmt_tx_completion() -> Option<OtaMgmtTxCompletion> {
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let g = &mut *RADIO_STATE.0.get();
                if g.mgmt_comp_head == g.mgmt_comp_tail {
                    return None;
                }
                let comp = g.mgmt_comp_q[g.mgmt_comp_head];
                g.mgmt_comp_head = (g.mgmt_comp_head + 1) % MGMT_TX_COMP_QUEUE_SLOTS;
                Some(comp)
            }
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            None
        }
    }

    pub fn poll_ppdu_stats_sample() -> Option<HttPpduStatsSample> {
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let g = &mut *RADIO_STATE.0.get();
                if g.ppdu_stats_head == g.ppdu_stats_tail {
                    return None;
                }
                let sample = g.ppdu_stats_q[g.ppdu_stats_head];
                g.ppdu_stats_head = (g.ppdu_stats_head + 1) % PPDU_STATS_QUEUE_SLOTS;
                Some(sample)
            }
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            None
        }
    }

    pub fn vdev_stats_snapshot(pdev_id: u32, vdev_id: u32) -> LinuxWmiVdevStats {
        let mut out = LinuxWmiVdevStats::empty(vdev_id);
        let mac_idx = pdev_to_mac_idx(pdev_id);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &*RADIO_STATE.0.get();
            let mac = &g.macs[mac_idx];
            if let Some(vs) = g.vdev_stats.get(vdev_id as usize) {
                let snr = if vs.last_rx_snr_db > 0 {
                    u32::from(vs.last_rx_snr_db)
                } else {
                    u32::from(mac.last_rx_snr_db)
                };
                out.beacon_snr = snr;
                out.data_snr = snr;
                out.num_tx_frames = vs.tx_frames;
                out.num_rx_frames = vs.rx_frames;
                out.num_tx_frames_retries = vs.tx_retries;
                out.num_tx_frames_failures = vs.tx_failures;
                out.num_tx_not_acked = vs.tx_not_acked;
                out.tx_rate_history[0] = vs.last_tx_rate_kbps;
                out.beacon_rssi_history[0] = snr;
            }
        }
        out
    }

    pub fn bcn_stats_snapshot(pdev_id: u32, out: &mut [LinuxWmiBcnStats; 4]) -> usize {
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            let mac_idx = pdev_to_mac_idx(pdev_id);
            let mut count = 0usize;
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let st = &(*RADIO_STATE.0.get()).macs[mac_idx];
                for slot in &st.bcn_slots {
                    if slot.active && count < out.len() {
                        out[count] = LinuxWmiBcnStats {
                            vdev_id: u32::from(slot.vdev_id),
                            tx_bcn_succ_cnt: slot.tx_ok,
                            tx_bcn_outage_cnt: slot.tx_err,
                        };
                        count += 1;
                    }
                }
            }
            count
        }
        #[cfg(not(feature = "experimental_ota_tx_1chain"))]
        {
            let _ = (pdev_id, out);
            0
        }
    }

    pub fn peer_stats_snapshot(
        pdev_id: u32,
        sw_peer_id: u16,
        peer_mac: [u8; 6],
    ) -> LinuxWmiPeerStats {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let slot = usize::from(sw_peer_id);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &*RADIO_STATE.0.get();
            let (rssi, tx_rate, rx_rate) = if (1..=crate::htc_wmi_htt::MAX_PEERS).contains(&slot) {
                let snr = if g.peer_last_snr_db[slot] > 0 {
                    u32::from(g.peer_last_snr_db[slot])
                } else {
                    u32::from(g.macs[mac_idx].last_rx_snr_db)
                };
                (snr, g.peer_tx_rate_kbps[slot], g.peer_rx_rate_kbps[slot])
            } else {
                (u32::from(g.macs[mac_idx].last_rx_snr_db), 0, 0)
            };
            LinuxWmiPeerStats {
                peer_macaddr: peer_mac,
                peer_rssi: rssi,
                peer_tx_rate_kbps: tx_rate,
                peer_rx_rate_kbps: rx_rate,
            }
        }
    }

    pub fn rx_telemetry_counters() -> (u32, u32) {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &*RADIO_STATE.0.get();
            (
                g.macs[0].rx_pkts.saturating_add(g.macs[1].rx_pkts),
                g.macs[0].rx_bytes.saturating_add(g.macs[1].rx_bytes),
            )
        }
    }

    #[inline]
    fn write_u32_le_slice(buf: &mut [u8], off: usize, val: u32) {
        if off + 4 <= buf.len() {
            let b = val.to_le_bytes();
            buf[off] = b[0];
            buf[off + 1] = b[1];
            buf[off + 2] = b[2];
            buf[off + 3] = b[3];
        }
    }

    /// Populate live zero-`/dev/mem` Hardware X-Ray telemetry into the 228-byte `wmi_pdev_stats`
    /// buffer (`docs/ipq8074-safe-rx-tx-re.md` Sec 4.4) for `pdev_id` (`1` = `mac0` 5 GHz,
    /// `2` = `mac1` 2.4 GHz). Strictly read-only MMIO sampling — zero HW side effects.
    pub fn fill_pdev_stats_xray(pdev_id: u32, pdev_stats_buf: &mut [u8], t2h_drops: u32) {
        if pdev_stats_buf.len() < 228 {
            return;
        }
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let phy = pdev_to_phy(pdev_id);
        let wmac = pdev_to_wmac(pdev_id);

        let mut rf_bus = HexagonPhysicalMmio::new();
        #[cfg(feature = "hk09_5g_phya1")]
        let phy_xray = if !phy.is_2g() {
            rf_cal::read_rx_phy_xray_coupled_mut(&mut rf_bus, PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo)
        } else {
            rf_cal::read_rx_phy_xray_mut(&mut rf_bus, phy)
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let phy_xray = rf_cal::read_rx_phy_xray_mut(&mut rf_bus, phy);
        let io = PhysMmio;
        let lmac_xray = umac_lmac_hw::read_lmac_rx_xray(&io, wmac);

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (vdev_masks, freq_bw, rx_pkts, rx_bytes, tx_pwr_out) = unsafe {
            let g = &*RADIO_STATE.0.get();
            let st = &g.macs[mac_idx];
            let masks = ((g.vdev_start_mask & 0xff) << 8) | (g.vdev_up_armed_mask & 0xff);
            let fbw = (u32::from(st.chan_freq_mhz) << 16) | u32::from(st.chan_bw_mhz);
            #[cfg(feature = "experimental_ota_tx_1chain")]
            let pwr = if st.tx_armed {
                u32::from(st.tx_power_half_dbm)
            } else {
                0
            };
            #[cfg(not(feature = "experimental_ota_tx_1chain"))]
            let pwr = 0u32;
            (masks, fbw, st.rx_pkts, st.rx_bytes, pwr)
        };

        // --- `wmi_pdev_stats_base` (+0x00..+0x18): genuine live WMAC MIB / PHY counters ---
        // Report signed 10-bit CH0 HW NF (`PHY + 0x12c078[9:0]`) when valid negative dBm, else `RXTD_NFCAL_LOAD`.
        let chan_nf_val = if (phy_xray.rxtd_ch0_nf_measured & 0x0200) != 0 {
            i32::from(rf_cal::AgcAniController::sign_extend_nf10(
                phy_xray.rxtd_ch0_nf_measured,
            )) as u32
        } else {
            phy_xray.rxtd_nfcal_load
        };
        write_u32_le_slice(pdev_stats_buf, 0x00, chan_nf_val); // chan_nf
        write_u32_le_slice(pdev_stats_buf, 0x04, lmac_xray.tx_frame_count); // tx_frame_count (WMAC +0x2c528)
        write_u32_le_slice(pdev_stats_buf, 0x08, lmac_xray.rx_frame_count); // rx_frame_count (WMAC +0x2c524 TRUE)
        write_u32_le_slice(pdev_stats_buf, 0x0c, lmac_xray.rx_clear_count); // rx_clear_count (WMAC +0x2c520)
        write_u32_le_slice(pdev_stats_buf, 0x10, lmac_xray.cycle_count); // cycle_count (WMAC +0x2c538)
        write_u32_le_slice(pdev_stats_buf, 0x14, lmac_xray.rxpcu_phy_err_cnt1); // phy_err_count -> WMAC+0x0c2c0[23:0] HW PHY_ERR_CNT_1!
        write_u32_le_slice(pdev_stats_buf, 0x18, tx_pwr_out); // chan_tx_pwr (0 = Zero-PA!)

        // --- `wmi_pdev_stats_tx` (+0x1c..+0xa4): live clocked RF/PLL/PHY/AMPI/MCMN/RXPCU/RXDMA0 X-Ray ---
        write_u32_le_slice(pdev_stats_buf, 0x1c, phy_xray.chip_id_raw); // comp_queued: PHY +0x1c8004
        write_u32_le_slice(pdev_stats_buf, 0x20, phy_xray.rxdco_ch0_lut0); // comp_delivered: CH0 +0x1e4000 calibrated RXDCO LUT0!
        write_u32_le_slice(pdev_stats_buf, 0x24, phy_xray.m3_rx_irq_xray); // msdu_enqued: PHY +0x09FC M3 RX IRQ counts (rxtd<<16|demf<<8|robe)
        write_u32_le_slice(pdev_stats_buf, 0x28, phy_xray.phyrf_phy_on_stat); // mpdu_enqued: PHY +0x1a0090 (bit[10]=PHY_ON!)
        #[cfg(feature = "hk09_5g_phya1")]
        let (slot_2c, slot_38) = if pdev_id == 2 {
            // `0.4rx16`: mirror `PHYB + 0x09DC` (2.4 GHz OFDM stage breakdown: `robe_sig<<24 |
            // demf_cnt<<16 | max_sym<<8 | irq_seen_mask`) into `mac1 +0x2c` and `PHYB + 0x09EC`
            // (raw `((DEMF_130018 & 0xFFFF) << 16) | (ROBE2_122018 & 0xFFFF)`) into `mac1 +0x38`.
            (
                rf_bus.read32(phy.phys_base() + 0x09dc),
                rf_bus.read32(phy.phys_base() + 0x09ec),
            )
        } else {
            // `0.4rx13`: mirror `PHYA0 + 0x09DC` (OFDM IRQ stage breakdown: `robe_sig<<24 |
            // demf_cnt<<16 | max_sym<<8 | irq_seen_mask`) into `mac0 +0x2c` and live `PHYA1 +
            // 0x1d4188` (`IRON2G_SYNTH_CHAN_CFG`: expect `0xf0f0_2a3a` = 5210+5290 MHz!) into
            // `mac0 +0x38`.
            (
                rf_bus.read32(PhyId::PhyA0_5gHi.phys_base() + 0x09dc),
                phy_xray.synth_chan_cfg,
            )
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let (slot_2c, slot_38) = (phy_xray.phyrf_rx_chain_mask, phy_xray.rxtd_rssi_thr);
        write_u32_le_slice(pdev_stats_buf, 0x2c, slot_2c); // wmm_drop: PHYA0+0x09DC (5G) / WMAC2+0x0d0d8 (2.4G)
        write_u32_le_slice(pdev_stats_buf, 0x30, phy_xray.m3_rxtd_abort_xray); // local_enqued: PHY +0x09D4 M3 IRQ24 (128018<<16|128028)
        write_u32_le_slice(pdev_stats_buf, 0x34, phy_xray.phyrf_pa_abort_ctrl); // local_freed: PHY +0x1a1b4c (non-zero=PA muted)
        write_u32_le_slice(pdev_stats_buf, 0x38, slot_38); // hw_queued: PHYA1+0x1d4188 synth_cfg (5G) / PHYB+0x1200c4 ROBE_CNT1 (2.4G)
        #[cfg(feature = "hk09_5g_phya1")]
        let slot_3c = if pdev_id == 2 {
            // `0.4rx13`: mirror `PHYB + 0x09D8` (`(ofdm_pkts << 16) | ofdm_irqs`) into `mac1 +0x3c`
            // (replacing always-0 `WMAC2 + 0x06434`) to expose 2.4 GHz OFDM activity separately
            // from pure CCK at `+0x84`!
            rf_bus.read32(phy.phys_base() + 0x09d8)
        } else {
            // `0.4rx14`: mirror `PHYA0 + 0x09EC` (M3-latched raw `((DEMF_130018 & 0xFFFF) << 16) |
            // (ROBE2_122018 & 0xFFFF)`) into `mac0 +0x3c` (`128178` already verified `0x0000_0000`
            // on both `PHYA0` and `PHYA1` in `0.4rx13`).
            rf_bus.read32(PhyId::PhyA0_5gHi.phys_base() + 0x09ec)
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let slot_3c = phy_xray.rxtd_rx_disable_ctrl;
        write_u32_le_slice(pdev_stats_buf, 0x3c, slot_3c); // hw_reaped: PHY+0x128178 (5G) / WMAC2+0x06434 RXDMA0 status (2.4G)
        write_u32_le_slice(pdev_stats_buf, 0x40, lmac_xray.mcmn_rx_enable); // underrun: WMAC +0x09224
        write_u32_le_slice(pdev_stats_buf, 0x44, lmac_xray.mcmn_rx_pipe_en); // hw_paused: WMAC +0x09248
        write_u32_le_slice(pdev_stats_buf, 0x48, phy_xray.rxtd_live_cca_stat); // tx_abort: PHY +0x128470 live RXTD AGC/CCA/RSSI
        #[cfg(not(feature = "hk09_5g_phya1"))]
        write_u32_le_slice(pdev_stats_buf, 0x4c, phy_xray.rxtd_irq_ev_stat); // mpdus_requeued: PHY +0x1284a0 live RXTD event/CCA stat
        #[cfg(feature = "hk09_5g_phya1")]
        let (slot_50, slot_54) = {
            // `0.4rx12`: mirror M3 `PDMEM + 0x09E4` and `+0x09E8` from `PHYA0` (`0x0c40_0000`)
            // for `mac0` (5 GHz coupled master) and `PHYB` for `mac1` (2.4 GHz).
            let xray_phy_base = if pdev_id == 1 {
                PhyId::PhyA0_5gHi.phys_base()
            } else {
                phy.phys_base()
            };
            (
                rf_bus.read32(xray_phy_base + 0x09e4),
                rf_bus.read32(xray_phy_base + 0x09e8),
            )
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let (slot_50, slot_54) = (lmac_xray.rxpcu_tlv_en1, lmac_xray.rxpcu_fw_mgmt_filter0);
        write_u32_le_slice(pdev_stats_buf, 0x50, slot_50); // tx_ko: WMAC+0x15064 (5G) / PDMEM+0x09E4 CCK w0 (2.4G)
        write_u32_le_slice(pdev_stats_buf, 0x54, slot_54); // tx_xretry: WMAC+0x15098 (5G) / PDMEM+0x09E8 ROBE_C0|PSDU (2.4G)
        #[cfg(feature = "hk09_5g_phya1")]
        let (slot_58, slot_5c) = {
            // `0.4rx28`: Zero-blind-spot live `RXTD` + `DMAC2` snapshot on BOTH `mac0` (`PHYA0`)
            // and `mac1` (`PHYB`):
            // - `+0x58`: `((RXTD + 0x0038 & 0xFFFF) << 16) | (RXTD + 0x0178 & 0xFFFF)`
            // - `+0x5c`: `((DMAC2 + 0x0048 & 0xFFFF) << 16) | (RXTD + 0x0020 & 0xFFFF)`
            let xray_phy_base = if pdev_id == 1 {
                PhyId::PhyA0_5gHi.phys_base()
            } else {
                phy.phys_base()
            };
            let rxtd_38 = rf_bus.read32(xray_phy_base + 0x0012_8038) & 0xFFFF;
            let rxtd_178 = rf_bus.read32(xray_phy_base + 0x0012_8178) & 0xFFFF;
            let dmac2_48 = rf_bus.read32(xray_phy_base + 0x0008_0C48) & 0xFFFF;
            let rxtd_20 = rf_bus.read32(xray_phy_base + 0x0012_8020) & 0xFFFF;
            ((rxtd_38 << 16) | rxtd_178, (dmac2_48 << 16) | rxtd_20)
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let (slot_58, slot_5c) = (lmac_xray.rxpcu_rff_rx_filter, lmac_xray.rxpcu_fsm_status0);
        write_u32_le_slice(pdev_stats_buf, 0x58, slot_58); // data_rc: (RXTD+0x38<<16)|(RXTD+0x178)
        write_u32_le_slice(pdev_stats_buf, 0x5c, slot_5c); // self_triggers: (DMAC2+0x48<<16)|(RXTD+0x20)
        write_u32_le_slice(pdev_stats_buf, 0x60, lmac_xray.rxpcu_fsm_status1); // sw_retry_failure: WMAC +0x11078
        #[cfg(feature = "hk09_5g_phya1")]
        let slot_64 = if pdev_id == 2 {
            // `0.4rx9t` (`#327`): expose `WMAC2 + 0x0D194` (`RXPCU_R1_PMI_ERROR_STATUS`) in `mac1 +0x64`
            // (replacing always-0 `WMAC2 + 0x1107C`), keeping ALL `#319` X-rays untouched!
            io.read32(wmac.phys_base() + RxPcuController::WMAC_RXPCU_PMI_ERR_STAT_OFF)
        } else {
            // `0.4rx12`: mirror `PHYA0 + 0x09D8` (`(ofdm_pkts << 16) | ofdm_irqs`) in `mac0 +0x64`.
            rf_bus.read32(PhyId::PhyA0_5gHi.phys_base() + 0x09d8)
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let slot_64 = lmac_xray.rxpcu_fsm_status2;
        write_u32_le_slice(pdev_stats_buf, 0x64, slot_64); // illgl_rate_phy_err: WMAC+0x1107c (5G) / WMAC2+0x0d194 PMI_ERR (2.4G)
        #[cfg(not(feature = "hk09_5g_phya1"))]
        write_u32_le_slice(pdev_stats_buf, 0x68, lmac_xray.sfm_r0_avail_bufs); // pdev_cont_xretry: WMAC +0x330c0
        write_u32_le_slice(pdev_stats_buf, 0x6c, lmac_xray.rxdma0_enable); // pdev_tx_timeout: WMAC +0x063e8
        write_u32_le_slice(pdev_stats_buf, 0x70, vdev_masks); // pdev_resets: (vdev_start_mask<<8)|vdev_up_armed_mask
        write_u32_le_slice(pdev_stats_buf, 0x74, freq_bw); // stateless_tid_alloc_failure: (freq<<16)|bw
        #[cfg(feature = "hk09_5g_phya1")]
        let slot_78 = {
            // `0.4rx9z` + `0.4rx11`: mirror FW aux ring HP/TP bytes
            // `(link_hp<<24 | link_tp<<16 | stat_hp<<8 | stat_tp)` (`+0x2028/+0x2018`) into
            // `+0x78` on BOTH `mac0` (5G) and `mac1` (2.4G)!
            let rxdma = RxdmaController::new(wmac);
            let l_hp = u32::from(rxdma.read_ring_hp(&io, RxdmaRingKind::LocalLink)) & 0xff;
            let l_tp = u32::from(rxdma.read_ring_tp(&io, RxdmaRingKind::LocalLink)) & 0xff;
            let s_hp = u32::from(rxdma.read_ring_hp(&io, RxdmaRingKind::LocalDesc)) & 0xff;
            let s_tp = u32::from(rxdma.read_ring_tp(&io, RxdmaRingKind::LocalDesc)) & 0xff;
            (l_hp << 24) | (l_tp << 16) | (s_hp << 8) | s_tp
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let slot_78 = phy_xray.phyrf_chain_adc_map;
        write_u32_le_slice(pdev_stats_buf, 0x78, slot_78); // phy_underrun: PHY+0x1a0138 (5G) / WMAC2+0x0d138 (2.4G)
        #[cfg(any(not(feature = "hk09_5g_phya1"), feature = "experimental_ota_tx_1chain"))]
        write_u32_le_slice(pdev_stats_buf, 0x7c, lmac_xray.rx_ready_status); // txop_ovf: WMAC +0x0fd1c (bit[3]=RX_READY!)
        write_u32_le_slice(pdev_stats_buf, 0x80, phy_xray.synth0_pll_stat); // seq_posted: PHY +0x1d6024 (bit[14]=PLL lock)
                                                                            // seq_failed_queueing: PHY +0x09E0 M3-mirrored CCK word. Under `hk09_5g_phya1`, bits[30:28]
                                                                            // carry Q6's last `opcode 4` IPC status (`0` = never sent, `1` = ACK OK, `2` = Ring 1
                                                                            // timeout, `3` = bad ACK, `4` = Ring 0 full, `5` = ring invalid, `6` = M3 not alive).
        #[cfg(feature = "hk09_5g_phya1")]
        let cck_word = {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let q6_status =
                unsafe { u32::from((*RADIO_STATE.0.get()).macs[mac_idx].cck_arm_status) };
            (phy_xray.demf_robe_irq_stat & 0x8FFF_FFFF) | ((q6_status & 0x7) << 28)
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let cck_word = phy_xray.demf_robe_irq_stat;
        write_u32_le_slice(pdev_stats_buf, 0x84, cck_word);
        write_u32_le_slice(pdev_stats_buf, 0x88, phy_xray.pcss_global_cfg); // seq_completed: PHY +0x080000
        write_u32_le_slice(pdev_stats_buf, 0x8c, phy_xray.rxtd_global_ctrl); // seq_restarted: PHY +0x128040
        write_u32_le_slice(pdev_stats_buf, 0x90, phy_xray.rxtd_agc_snap0); // mu_seq_posted: PHY +0x128498
        write_u32_le_slice(pdev_stats_buf, 0x94, phy_xray.rxtd_ch0_nf_measured); // mpdus_sw_flush: PHY +0x12c078
        write_u32_le_slice(pdev_stats_buf, 0x98, phy_xray.rxtd_ch1_nf_measured); // mpdus_hw_filter: PHY +0x12d078
        #[cfg(feature = "hk09_5g_phya1")]
        let slot_9c = {
            // `0.4rx10e` + `0.4rx11`: mirror live Q6 RX poll ticks + `vdev_up`/`rx_armed`/`CE2`
            // free/drops `(poll_ticks<<16) | (vdev_up<<15) | (rx_armed<<14) | ce2_rx_diag` into
            // `+0x9c` on BOTH `mac0` (5G) and `mac1` (2.4G)!
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let st = &(*RADIO_STATE.0.get()).macs[mac_idx];
                (u32::from(st.rx_poll_ticks) << 16)
                    | if st.vdev_up { 1u32 << 15 } else { 0 }
                    | if st.rx_armed { 1u32 << 14 } else { 0 }
                    | u32::from(st.ce2_rx_diag & 0x3fff)
            }
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let slot_9c = phy_xray.rxtd_nfcal_start;
        write_u32_le_slice(pdev_stats_buf, 0x9c, slot_9c); // mpdus_truncated: PHY+0x128480 (5G) / Q6 poll+CE2 diag (2.4G)
        write_u32_le_slice(pdev_stats_buf, 0xa0, lmac_xray.mactx_phy_on_ctrl); // mpdus_ack_failed: WMAC +0x0a220
        write_u32_le_slice(pdev_stats_buf, 0xa4, lmac_xray.mcmn_phy_on_status); // mpdus_expired: WMAC +0x09288

        // --- `wmi_pdev_stats_rx` (+0xa8..+0xe0): RXDMA0 ring HP/TP, PHY RX status & captured mgmt counts ---
        let local_hptp =
            (u32::from(lmac_xray.local_pkt_hp) << 16) | u32::from(lmac_xray.local_pkt_tp);
        let fw_hptp = (u32::from(lmac_xray.fw_dest_hp) << 16) | u32::from(lmac_xray.fw_dest_tp);
        write_u32_le_slice(pdev_stats_buf, 0xa8, local_hptp); // mid_ppdu_route_change: LOCAL_PKT HP/TP
        write_u32_le_slice(pdev_stats_buf, 0xac, fw_hptp); // status_rcvd: FW_DEST HP/TP
        #[cfg(feature = "hk09_5g_phya1")]
        let slot_b0 = {
            // `0.4rx10g` + `0.4rx11`: strictly read-only mirror of `RXDMA2REO` (`+0x08030/34`)
            // and `RXDMA2HOST` (`+0x08038/3c`) low HP/TP bytes into `+0xb0` on BOTH `mac0` & `mac1`!
            let reo_hp = io.read32(wmac.phys_base() + 0x08030) & 0xff;
            let reo_tp = io.read32(wmac.phys_base() + 0x08034) & 0xff;
            let host_hp = io.read32(wmac.phys_base() + 0x08038) & 0xff;
            let host_tp = io.read32(wmac.phys_base() + 0x0803c) & 0xff;
            (reo_hp << 24) | (reo_tp << 16) | (host_hp << 8) | host_tp
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let slot_b0 = phy_xray.ch0_synth_en;
        write_u32_le_slice(pdev_stats_buf, 0xb0, slot_b0); // rxdma_err: PHY+0x1e0004 (5G) / RXDMA2REO|HOST_DST HP/TP (2.4G)
        write_u32_le_slice(pdev_stats_buf, 0xb4, phy_xray.ch0_rx_gain_idx); // rxdma_underrun: PHY +0x1e0080
        write_u32_le_slice(pdev_stats_buf, 0xb8, phy_xray.rxtd_cca_ctrl); // mac_rx_err: PHY +0x128198
        write_u32_le_slice(pdev_stats_buf, 0xbc, lmac_xray.rxpcu_sfm_mpdu_drop_cnt); // phy_err_drop: WMAC +0x0c510 RXPCU SFM/MPDU drop count!
        write_u32_le_slice(pdev_stats_buf, 0xc8, rx_pkts); // loc_msdus: FW captured rx_pkts
        write_u32_le_slice(pdev_stats_buf, 0xcc, rx_bytes); // loc_mpdus: FW captured rx_bytes
        #[cfg(feature = "hk09_5g_phya1")]
        let (slot_d4, slot_dc) = {
            // `0.4rx10a` + `0.4rx11`: mirror `((+0x0D160 << 16) | +0x0D15C)` (`u16` FCS-err / MPDU cnts)
            // into `+0xd4` and `(last_fc << 16) | last_len` into `+0xdc` on BOTH `mac0` (5G) & `mac1` (2.4G)!
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (last_fc_len, first_reject) = unsafe {
                let st = &(*RADIO_STATE.0.get()).macs[mac_idx];
                (st.rx_last_mgmt_fc_len, st.rx_first_reject_diag)
            };
            let diag_dc = if rx_pkts > 0 && last_fc_len != 0 {
                last_fc_len
            } else if first_reject != 0 {
                first_reject
            } else {
                lmac_xray.rxpcu_debug_stat0
            };
            (lmac_xray.rxpcu_mpdu_fcs_cnt, diag_dc)
        };
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let (slot_d4, slot_dc) = (lmac_xray.my_bss_rx_count, lmac_xray.rxdma0_local_hdr_off0);
        write_u32_le_slice(pdev_stats_buf, 0xd4, slot_d4); // phy_errs: WMAC+0x2c53c (5G) / WMAC2+0xd160|d15c (2.4G)
        write_u32_le_slice(pdev_stats_buf, 0xdc, slot_dc); // mpdu_errs: RXDMA0+0x00d0 (5G) / WMAC2+0xd0b4 (2.4G)

        // Unused `wmi_pdev_stats_rx` slots (+0xc0, +0xc4, +0xd0, +0xd8, +0xe0): Q6 DDR heap & T2H drop health.
        let heap = crate::heap_detailed_stats();
        let live_allocs = heap.alloc_count.wrapping_sub(heap.dealloc_count);
        write_u32_le_slice(pdev_stats_buf, 0xc0, heap.free_bytes); // rx_ovfl_errs: Q6 heap free_bytes
        write_u32_le_slice(pdev_stats_buf, 0xc4, heap.peak_used_bytes); // rx_bus_dma_err: Q6 heap peak_used_bytes
        write_u32_le_slice(pdev_stats_buf, 0xd0, heap.used_bytes); // rx_desc_fifo_full: Q6 heap used_bytes
        write_u32_le_slice(
            pdev_stats_buf,
            0xd8,
            (heap.free_block_count << 16) | (heap.oom_count & 0xffff),
        ); // rx_deliver_err: (free_blocks<<16) | oom_count
        write_u32_le_slice(
            pdev_stats_buf,
            0xe0,
            ((t2h_drops & 0xffff) << 16) | (live_allocs & 0xffff),
        ); // rx_last_mpdu: (t2h_drops<<16) | live_allocs

        // HK09 IRQ counters come from the decoding M3, which is PHYA0 on the coupled radio.
        #[cfg(feature = "hk09_5g_phya1")]
        {
            let decoder = if pdev_id == 1 {
                PhyId::PhyA0_5gHi
            } else {
                PhyId::PhyB_2g
            };
            let base = decoder.phys_base();
            write_u32_le_slice(pdev_stats_buf, 0x4c, rf_bus.read32(base + 0x09f0)); // IRQ 27 | 170
            write_u32_le_slice(pdev_stats_buf, 0x68, rf_bus.read32(base + 0x09f4)); // active 170 | 178
            #[cfg(not(feature = "experimental_ota_tx_1chain"))]
            write_u32_le_slice(pdev_stats_buf, 0x7c, rf_bus.read32(base + 0x09f8));
            // valid L-SIG | PPDU end
        }

        // Stage C (`experimental_ota_tx_1chain`) live TX & HWSCH X-rays in `wmi_pdev_stats_tx`:
        // - `+0x04`: `tx_frame_count` (`WMAC +0x2c528`, already populated above)
        // - `+0x18`: `chan_tx_pwr` (`<= 20` half-dBm, already populated above)
        // - `+0x1c`: `((PDG+0x1014 & 0xFFFF) << 16) | (TXDMA+0x4040 & 0xFFFF)` (1-shot PDG/TXDMA FSM X-ray)
        // - `+0x20`: M3 TX `PDMEM + 0x09CC` status (`tx_armed|pa_muted|wdog|abort|done|start`)
        // - `+0x2c`: `((bcn_tx_ok & 0xFFFF) << 16) | (mgmt_tx_ok & 0xFFFF)`
        // - `+0x30`: `((mgmt_tx_err & 0xFFFF) << 16) | (m3_tx_xray_counts & 0xFFFF)`
        // - `+0x34`: `PHYRF + 0x1A1B4C` PA mute status (already populated above)
        // - `+0x38`: SW HWSCH ptrs `((hwsch_bcn_hp & 0xFF) << 24) | ((hwsch_mgmt_hp & 0xFF) << 16) | (hwsch_status_tp & 0xFFFF)`
        // - `+0x3c`: Live HW HWSCH ptrs `((bcn_hw_tp & 0xFF) << 24) | ((mgmt_hw_tp & 0xFF) << 16) | (status_hw_hp & 0xFFFF)`
        // - `+0x58`: Live HWSCH FSM X-ray `((HWSCH+0x0268[15:0]) << 16) | (HWSCH+0x40b8[15:0])`
        // - `+0x5c`: Live HWSCH status/error `((last_cmd_status & 0x0F) << 28) | ((hwsch_fes_end & 0x0FFF) << 16) | (last_sched_id & 0xFFFF)`
        // - `+0x60`: Live HWSCH HW regs `((SCHED_CMD_RING_EN[31:16]) << 16) | (RING_PAUSED_STATUS[15:0])`
        // - `+0x6c`: `HWSCH` internal debug mux + Ring 8 FSM `(MUX[0x2800]<<24 | MUX[0x2802]<<16 | MUX[0x1b00]<<8 | +0x2e054[7:0])`
        // - `+0x88`: `((TXPCU+0x11014 & 0xFFFF) << 16) | (TXOLE+0x1f01c & 0xFFFF)` (1-shot TXPCU/TXOLE FSM X-ray)
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            let mut io_mut = PhysMmio;
            let hwsch = HwschController::new(wmac);
            let txpcu = TxPcuController::new(wmac);
            let (pdg_txdma_xray, txpcu_txole_xray, crypto_txpcu2_xray) =
                txpcu.read_tx_pipeline_xray(&io);
            let hwsch_dbg_mux_xray = hwsch.read_debug_mux_xray(&mut io_mut);
            let bcn_hw_tp = hwsch.read_cmd_ring_tp(&io, HWSCH_RING_BEACON).unwrap_or(0);
            let mgmt_hw_tp = hwsch.read_cmd_ring_tp(&io, HWSCH_RING_MGMT).unwrap_or(0);
            let status_hw_hp = hwsch.read_status_ring_hp(&io);
            let active_mask = hwsch.read_active_ring_mask(&io);
            let ring_en_hi = (hwsch.read_cmd_ring_en_reg(&io) >> 16) & 0xffff;
            let status_ring_base = status_ring_paddr(mac_idx);
            // SAFETY: first aligned status word in the active MAC's ring.
            let status_ring_w0 = unsafe { ptr::read_volatile(status_ring_base as *const u32) };
            let reg = |offset| io.read32(wmac.phys_base() + offset);
            let counts = |high, low| ((reg(high) & 0xffff) << 16) | (reg(low) & 0xffff);

            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (
                bcn_ok,
                mgmt_ok,
                mgmt_err,
                bcn_hp,
                mgmt_hp,
                st_tp,
                fes_end,
                last_sched_id,
                last_cmd_status,
                aux_entry0_seen,
                aux_entry0,
            ) = unsafe {
                let st = &(*RADIO_STATE.0.get()).macs[mac_idx];
                (
                    st.bcn_tx_ok,
                    st.mgmt_tx_ok,
                    st.mgmt_tx_err,
                    st.hwsch_bcn_hp,
                    st.hwsch_mgmt_hp,
                    st.hwsch_status_tp,
                    st.hwsch_fes_end,
                    st.hwsch_last_sched_id,
                    st.hwsch_last_cmd_status,
                    st.aux_entry0_seen,
                    st.aux_entry0,
                )
            };
            // `0.5tx17`: When `bcn_tx_ok == 0` and Ring A Entry 0 has been captured, export its
            // raw hardware `WIFISCH_CMD_STATUS_E` words (`w0..w5, w11`) directly into telemetry:
            // `+0x5c=w0 (TLV hdr)`, `+0x1c=w1 (schedule_id)`, `+0x88=w2 (paused|exec_status|ring)`,
            // `+0x6c=w3 (flush_reason)`, `+0x44=w4`, `+0x50=w5`, `+0x54=w11 (Ring B start/end)`.
            let show_aux_entry0 = bcn_ok == 0 && aux_entry0_seen;
            // The auxiliary status overlay can hide the live pipeline values.
            // Keep the first command doorbell snapshots and a running Beacon submission count.
            let st = unsafe { &(*RADIO_STATE.0.get()).macs[mac_idx] };
            let (before, after) = st.first_tx_dma.unwrap_or_default();
            write_u32_le_slice(pdev_stats_buf, 0x24, before);
            write_u32_le_slice(pdev_stats_buf, 0x28, after);
            #[cfg(feature = "hk09_5g_phya1")]
            write_u32_le_slice(
                pdev_stats_buf,
                0x64,
                (u32::from(st.tx_wdog_recoveries.min(0xff)) << 24)
                    | (u32::from(if st.tx_m3_arm_status <= 1 {
                        0
                    } else {
                        st.tx_m3_arm_status & 0x0f
                    }) << 20)
                    | (u32::from(if mac_idx == 0 {
                        st.tx_disarm_reason & 0x0f
                    } else {
                        (st.cca_wdog_recoveries.min(0x0f)) as u8
                    }) << 16)
                    | (st.bcn_submitted & 0xffff),
            );
            #[cfg(not(feature = "hk09_5g_phya1"))]
            write_u32_le_slice(pdev_stats_buf, 0x64, st.bcn_submitted);
            // `+0xa0` (`mpdus_ack_failed` / `"Num of MPDUS ACK failed "`):
            // last Ring 9 `WIFITX_FES_STATUS_END_E (0x0c6)` word 1 (`bit[12]` underflow,
            // `bits[16:13]` `fes_transmit_result`, `bits[22:20]` `actual_received_ack_type`).
            write_u32_le_slice(
                pdev_stats_buf,
                0xa0,
                if st.ring9_fes_end_count != 0 {
                    st.last_ring9_fes_end_w1
                } else {
                    pdg_txdma_xray
                },
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x1c,
                if show_aux_entry0 {
                    aux_entry0.w1
                } else {
                    pdg_txdma_xray
                },
            );
            write_u32_le_slice(pdev_stats_buf, 0x20, phy_xray.m3_tx_xray_status);
            write_u32_le_slice(
                pdev_stats_buf,
                0x2c,
                ((bcn_ok & 0xffff) << 16) | (mgmt_ok & 0xffff),
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x30,
                ((mgmt_err & 0xffff) << 16) | (phy_xray.m3_tx_xray_counts & 0xffff),
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x38,
                ((u32::from(bcn_hp) & 0xff) << 24)
                    | ((u32::from(mgmt_hp) & 0xff) << 16)
                    | (u32::from(st_tp) & 0xffff),
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x3c,
                ((u32::from(bcn_hw_tp) & 0xff) << 24)
                    | ((u32::from(mgmt_hw_tp) & 0xff) << 16)
                    | (u32::from(status_hw_hp) & 0xffff),
            );
            // `0.5tx16`/`0.5tx17` 1-shot X-rays:
            // - `+0x40`: live `TSF1_LO` (`WMAC + 0x2a360`, proves TSF1 ticks at 1 MHz!)
            // - `+0x44`: `aux_entry0.w4` when `show_aux_entry0`, else `HWSCH_R0_WDOG_STATUS` (`+0x2a270`)
            let tsf1_lo = hwsch.read_tsf1_lo(&io);
            let hwsch_wdog = hwsch.read_wdog_status(&io);
            write_u32_le_slice(pdev_stats_buf, 0x40, tsf1_lo);
            write_u32_le_slice(
                pdev_stats_buf,
                0x44,
                if show_aux_entry0 {
                    aux_entry0.w4
                } else {
                    hwsch_wdog
                },
            );
            // Production `wmi_pdev_stats_tx` telemetry (keeping `fes_ok`, `q6_rx_ofdm|cck`,
            // `TXPCU`, `TSF1`, `HWSCH`, and M3 PDMEM slots clean with zero debug-filter overhead):
            write_u32_le_slice(pdev_stats_buf, 0x4c, reg(0x11074));
            write_u32_le_slice(
                pdev_stats_buf,
                0x50,
                if show_aux_entry0 {
                    aux_entry0.w5
                } else {
                    ((st.ring9_fes_end_count & 0xffff) << 16) | u32::from(st.ring9_fes_ok_count)
                },
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x54,
                if show_aux_entry0 {
                    aux_entry0.w11
                } else if mac_idx == 0 {
                    // Expose latest 5 GHz M3 `last_lsig` (`PDMEM + 0x09E8`, rate nibble `[3:0]`
                    // + length `[16:5]`); `bcn_submitted` remains in `+0x64` low 16 bits.
                    rf_bus.read32(mac_idx_to_master_and_rf_phy(mac_idx).0.phys_base() + 0x09e8)
                } else {
                    st.bcn_submitted
                },
            );
            write_u32_le_slice(pdev_stats_buf, 0x58, st.rx_last_ofdm_len_fc);
            let slot_5c = if show_aux_entry0 {
                aux_entry0.w0
            } else if last_cmd_status != 0 || fes_end != 0 || last_sched_id != 0 {
                (u32::from(last_cmd_status.min(0x0f)) << 28)
                    | ((fes_end & 0x0fff) << 16)
                    | (last_sched_id & 0xffff)
            } else {
                status_ring_w0
            };
            write_u32_le_slice(pdev_stats_buf, 0x5c, slot_5c);
            write_u32_le_slice(
                pdev_stats_buf,
                0x60,
                (ring_en_hi << 16) | u32::from(active_mask),
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x6c,
                if show_aux_entry0 {
                    aux_entry0.w3
                } else {
                    hwsch_dbg_mux_xray
                },
            );
            // `+0x88` (`seq_completed` / `"Num sequences completed "`):
            // once Ring 9 completes, mirror `(cmd_status<<24 | flush_reason<<16 | ring9_fes_end_cnt)`.
            write_u32_le_slice(
                pdev_stats_buf,
                0x88,
                if show_aux_entry0 {
                    aux_entry0.w2
                } else if st.ring9_cmd_count != 0 || st.ring9_fes_end_count != 0 {
                    st.last_ring9_cmd_diag
                } else {
                    txpcu_txole_xray
                },
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x8c,
                reg(RxPcuController::WMAC_RXPCU_PMI_ERR_STAT_OFF),
            );
            // `+0x90` (`mu_seq_posted`): `((ring9_fes_end_count & 0xffff) << 16) | ring9_fes_ok_count`.
            write_u32_le_slice(
                pdev_stats_buf,
                0x90,
                ((st.ring9_fes_end_count & 0xffff) << 16) | u32::from(st.ring9_fes_ok_count),
            );
            write_u32_le_slice(pdev_stats_buf, 0x94, counts(0x04038, 0x0403c));
            write_u32_le_slice(pdev_stats_buf, 0x98, reg(0x04040));
            write_u32_le_slice(pdev_stats_buf, 0xb4, counts(0x28020, 0x28024)); // TX / encrypted
            write_u32_le_slice(pdev_stats_buf, 0xb8, crypto_txpcu2_xray);
            write_u32_le_slice(pdev_stats_buf, 0xbc, counts(0x04034, 0x04080)); // flush request / errors
                                                                                // `+0x78` (`phy_underrun` / `"PHY underrun"`):
                                                                                // Q6 RXDMA0 management RX split `(rx_ofdm_pkts << 16) | rx_cck_pkts`.
            write_u32_le_slice(
                pdev_stats_buf,
                0x78,
                (u32::from(st.rx_ofdm_pkts) << 16) | u32::from(st.rx_cck_pkts),
            );
            write_u32_le_slice(
                pdev_stats_buf,
                0x80,
                (u32::from(st.committed_keys) << 16) | (reg(0x28054) & 0xffff),
            );
            write_u32_le_slice(pdev_stats_buf, 0x84, reg(0x11014)); // TXPCU state
            write_u32_le_slice(pdev_stats_buf, 0x9c, reg(0x04078)); // outstanding GXI requests

            // Live M3 `TxPhyDma`, `TXTD` IRQ 40, & `OfdmRxEngine` diagnostics from `master_phy`
            // PDMEM (`0.5tx181` — exact Linux `ath11k` `fw_stats/pdev_stats` printed labels):
            // - `+0x24` (`msdu_enqued` / `"MSDU queued"`):
            //   `PDMEM + 0x09AC` (`rx_xray_ofdm_counts`: `irq27<<24 | lsig_ok<<16 | len14<<8 | done`)
            // - `+0x28` (`mpdu_enqued` / `"MPDU queued"`):
            //   `PDMEM + 0x09B0` (`rx_xray_ofdm_detail`: `len30<<24 | bad_lsig<<16 | post_tx_sig<<8 | abort`)
            // - `+0x48` (`tx_abort` / `"PPDUs cleaned"`):
            //   `PDMEM + 0x09C4` `(mode<<28 | syms<<16 | ofdm_cnt<<8 | ht_cnt)`
            // - `+0x70` (`pdev_resets` / `"PDEV resets"`):
            //   `PDMEM + 0x09C0` `(TXTD_0038<<24 | TXTD_0828<<16 | lsig_a<<8 | common)`
            // - `+0x74` (`stateless_tid_alloc_failure` / `"Stateless TIDs alloc failures"`):
            //   `PDMEM + 0x09B4` `(TXTD_0040<<16 | TXFD_FA0<<8 | TXFD_1098)`
            // - `+0x7c` (`txop_ovf` / `"MPDU is more than txop limit"`):
            //   `PDMEM + 0x09C8` `(txfd_abort<<16 | txtd_err<<8 | cck_cnt)`
            // - `+0x98` (`mpdus_hw_filter` / `"Num of MPDUS HW filtered "`):
            //   `PDMEM + 0x09B8` (`MACTX_PHY_DESC` word 1)
            // - `+0x9c` (`mpdus_truncated` / `"Num of MPDUS truncated "`):
            //   `PDMEM + 0x09BC` (`MACTX_PHY_DESC` word 2)
            // - `+0xb0` (`r0_frags` / `"Extra frags on rings 0"`):
            //   `PDMEM + 0x09D4` (`RXTD_EV_STAT<<16 | EV_ABORT<<8 | DEMFRONT_ERR_CODE_28`)
            // - `+0xb4` (`r1_frags` / `"Extra frags on rings 1"`):
            //   `PDMEM + 0x09DC` (`robe_sig<<24 | demf_stage<<16 | max_sym<<8 | irq_seen_mask`)
            // - `+0xb8` (`r2_frags` / `"Extra frags on rings 2"`):
            //   `PDMEM + 0x09EC` (`sticky raw_demf<<16 | raw_robe2`)
            // - `+0xbc` (`r3_frags` / `"Extra frags on rings 3"`):
            //   `PDMEM + 0x09F0` (`OfdmIrq::Detection<<16 | OfdmIrq::Fft`)
            // (`+0xa4` `mpdus_expired` stays `WMAC + 0x09288` `mcmn_phy_on_status`.)
            let tx_m3_base = mac_idx_to_master_and_rf_phy(mac_idx).0.phys_base();
            write_u32_le_slice(pdev_stats_buf, 0x24, rf_bus.read32(tx_m3_base + 0x09ac));
            write_u32_le_slice(pdev_stats_buf, 0x28, rf_bus.read32(tx_m3_base + 0x09b0));
            write_u32_le_slice(pdev_stats_buf, 0x48, rf_bus.read32(tx_m3_base + 0x09c4));
            write_u32_le_slice(pdev_stats_buf, 0x70, rf_bus.read32(tx_m3_base + 0x09c0));
            write_u32_le_slice(pdev_stats_buf, 0x74, rf_bus.read32(tx_m3_base + 0x09b4));
            write_u32_le_slice(pdev_stats_buf, 0x7c, rf_bus.read32(tx_m3_base + 0x09c8));
            write_u32_le_slice(pdev_stats_buf, 0x98, rf_bus.read32(tx_m3_base + 0x09b8));
            write_u32_le_slice(pdev_stats_buf, 0x9c, rf_bus.read32(tx_m3_base + 0x09bc));
            write_u32_le_slice(pdev_stats_buf, 0xb0, rf_bus.read32(tx_m3_base + 0x09d4));
            write_u32_le_slice(pdev_stats_buf, 0xb4, rf_bus.read32(tx_m3_base + 0x09dc));
            write_u32_le_slice(pdev_stats_buf, 0xb8, rf_bus.read32(tx_m3_base + 0x09ec));
            write_u32_le_slice(pdev_stats_buf, 0xbc, rf_bus.read32(tx_m3_base + 0x09f0));
            if mac_idx == 0 {
                // `0.5tx270`: expose always-on 5 GHz `bad_lsig` + `cfo_raw` X-ray (`PDMEM + 0x099C..0x09A8`)
                // while keeping `+0xb0..+0xbc` (`0x09D4/0x09DC/0x09EC/0x09F0`), `+0x50`/`+0x54`, `+0x58`
                // (`rx_last_ofdm_len_fc`), and 2.4 GHz completely untouched:
                // - `+0x94` (`"Num of MPDUS SW flushed "`): `0x099C` latest 5G `bad_lsig` `lsig_capture[0]`
                // - `+0x8c` (`"Num sequences restarted "`): `0x09A0` `(last_cfo_raw & !0xFFFF) | (sym_cnt<<8) | flags`
                // - `+0x98` (`"Num of MPDUS HW filtered "`): `0x09A4` latest 5G `bad_lsig` `lsig_capture[1]`
                // - `+0x9c` (`"Num of MPDUS truncated "`): `0x09A8` `(last_ok_cfo_raw & !0xFFFF) | (sw_rst<<8) | preempt`
                write_u32_le_slice(pdev_stats_buf, 0x94, rf_bus.read32(tx_m3_base + 0x099c));
                write_u32_le_slice(pdev_stats_buf, 0x8c, rf_bus.read32(tx_m3_base + 0x09a0));
                write_u32_le_slice(pdev_stats_buf, 0x98, rf_bus.read32(tx_m3_base + 0x09a4));
                write_u32_le_slice(pdev_stats_buf, 0x9c, rf_bus.read32(tx_m3_base + 0x09a8));
            }
        }
    }

    #[cfg(feature = "hk09_5g_phya1")]
    pub fn set_ce2_rx_diag(diag: u16) {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.macs[0].ce2_rx_diag = diag;
            g.macs[1].ce2_rx_diag = diag;
        }
    }

    /// Cleanly re-mute TX PA (under `experimental_ota_tx_1chain`), quiesce active WMACs
    /// (`StopPcuReceive` -> `MACTX_PHY_OFF`), and halt booted Cortex-M3 cores (`PCSS_M3_CTRL = 0x41`)
    /// on `QMI_WLANFW_WLAN_MODE(OFF)` warm-unbind (`#242`/`#244`).
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub fn shutdown_on_wlan_mode_off() {
        // Guard against Boot-1 CALIBRATION `WLAN_MODE_OFF` before Mission Mode hardware is up.
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (mission_ready, active_mask) = unsafe {
            let g = &*RADIO_STATE.0.get();
            (g.mission_hw_ready, g.vdev_start_mask | g.vdev_up_armed_mask)
        };
        if !mission_ready {
            return;
        }

        let mut io = PhysMmio;

        // Mandatory Stage C RF safety: re-mute `PHYRF + 0x1A1B4C` & disarm M3 TX across ALL
        // active PHYs strictly BEFORE calling `stop_pcu_receive()` or `halt_all_phys()`!
        #[cfg(feature = "experimental_ota_tx_1chain")]
        {
            let mut tx_mac = 0usize;
            while tx_mac < 2 {
                if (active_mask & (1u32 << tx_mac)) != 0 {
                    disarm_single_chain_tx_and_mute_pa(&mut io, tx_mac);
                }
                tx_mac += 1;
            }
        }

        let mut mac_idx = 0usize;
        while mac_idx < 2 {
            if (active_mask & (1u32 << mac_idx)) != 0 {
                let wmac = mac_idx_to_wmac(mac_idx);
                let rxpcu = RxPcuController::new(wmac);
                rxpcu.stop_pcu_receive(&mut io);
            }
            mac_idx += 1;
        }

        m3_loader::halt_all_phys();

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let g = &mut *RADIO_STATE.0.get();
            g.probe_done = false;
            g.mission_hw_ready = false;
            g.vdev_start_mask = 0;
            g.vdev_up_armed_mask = 0;
            let mut i = 0usize;
            while i < 2 {
                g.macs[i].vdev_up = false;
                g.macs[i].rx_armed = false;
                g.macs[i].host_rx = ap_rx::HostRxRings::new();
                #[cfg(feature = "hk09_5g_phya1")]
                {
                    g.macs[i].cck_armed = false;
                }
                #[cfg(feature = "experimental_ota_tx_1chain")]
                {
                    g.macs[i].tx_armed = false;
                    for slot in &mut g.macs[i].bcn_slots {
                        slot.active = false;
                    }
                }
                g.macs[i].assoc_router.reset_to_mgmt_only(&mut io);
                i += 1;
            }
        }
    }
}

/// Opt-in experimental OTA RF/HWSCH/RXDMA0 DMA implementation (`--features ipq8074,experimental_ota_rf`).
#[cfg(all(feature = "ipq8074", feature = "experimental_ota_rf"))]
mod ipq8074_impl {
    use core::cell::UnsafeCell;
    use core::ptr;
    use core::slice;

    use ath11k_wcss_hw::bdf::{BdfImage, IPQ8074_BDF_SIZE};
    use ath11k_wcss_hw::lmac::WmacId;
    use ath11k_wcss_hw::rf_cal::{self, phy_regs, rfa_clk_regs, DirectPhysicalMmio, PhyId, RfMmio};
    use ath11k_wcss_hw::umac_lmac_hw::{
        self, build_hwsch_cmd_type2_tx, drain_hwsch_status_ring, parse_rxdma_local_pkt_buffer,
        pdev_thermal, CryptoController, HttRxRingSelectionCfg, HttSringSetupParams, HttSringTarget,
        HwschController, HwschSchedulerCmd, HwschTxFrameParams, OleTranslationMode, PhysMmio,
        RxFwDestDesc, RxLocalPktSrcDesc, RxOleController, RxPcuController, RxdmaController,
        RxdmaRingConfig, RxdmaRingKind, TsfTimerId, TxOleController, TxPcuController,
        UmacSringController, HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
    };

    use crate::m3_loader;
    use crate::smem;

    use super::{BuildIdBuf, OtaMgmtTxCompletion, OtaRxMgmtMeta};

    const AST_DDR_BASE: u32 = 0x4b94_8000;
    const AST_ENTRY_COUNT: u16 = 1024;

    const BCN_TMPL_DDR_BASE: u32 = 0x4b96_0000;
    const BCN_TMPL_SLOT_SIZE: u32 = 0x0800;
    const MAX_VDEV_SLOTS: usize = 16;
    const MGMT_TX_FRAME_DDR_BASE: u32 = 0x4b96_8000;
    const MGMT_TX_FRAME_STRIDE: u32 = 0x1000;
    const TX_TLV_CHAIN_DDR_BASE: u32 = 0x4b96_a000;
    const TX_TLV_SLOT_STRIDE: u32 = 0x0800;
    const HWSCH_CMD_RING_DDR_BASE: u32 = 0x4b96_c000;
    const HWSCH_CMD_RING_STRIDE: u32 = 0x0400;
    const HWSCH_CMD_RING_ENTRIES: u16 = 16;
    const HWSCH_STATUS_RING_DDR_BASE: u32 = 0x4b97_0000;
    const HWSCH_STATUS_RING_STRIDE: u32 = 0x2000;
    const HWSCH_STATUS_RING_DWORDS: u32 = 0x0800;
    const HWSCH_STATUS_SHADOW_DDR_BASE: u32 = 0x4b97_4000;

    const RXDMA_RING_DDR_BASE: u32 = 0x4b98_0000;
    const RXDMA_MAC_RING_STRIDE: u32 = 0x1000;
    const RXDMA_FW_DEST_OFF: u32 = 0x0800;
    const RXDMA_SHADOW_DDR_BASE: u32 = 0x4b98_2000;
    const RXDMA_LOCAL_PKT_BUF_BASE: u32 = 0x4b99_0000;
    const RXDMA_LOCAL_PKT_POOL_STRIDE: u32 = 0x0002_0000;
    const RXDMA_RING_ENTRIES: u16 = 64;
    const RXDMA_LOCAL_PKT_BUF_SIZE: u32 = 2048;

    const HWSCH_RING_BEACON: u8 = 8;
    const HWSCH_RING_MGMT: u8 = 9;
    const BCN_TX_POLL_CADENCE: u32 = 20_000;
    const DEFAULT_BDF_DDR_BASE: u32 = 0x4b0c_0000;

    #[derive(Clone, Copy)]
    struct MacOtaState {
        vdev_up: bool,
        bcn_active: bool,
        bcn_vdev_id: u8,
        bcn_len: u16,
        bcn_paddr: u32,
        bcn_seq: u16,
        bcn_ticks: u32,
        bcn_ta: [u8; 6],
        chan_freq_mhz: u16,
        hwsch_bcn_hp: u16,
        hwsch_mgmt_hp: u16,
        hwsch_status_tp: u16,
        ppdu_seq: u8,
        rx_local_hp_entries: u16,
        rx_fw_dest_tp_dw: u16,
        rx_zero_desc_retries: u16,
        tx_ok: u32,
        tx_err: u32,
        rx_mgmt_ok: u32,
    }

    impl MacOtaState {
        const fn new(default_freq: u16, default_mac: [u8; 6]) -> Self {
            Self {
                vdev_up: false,
                bcn_active: false,
                bcn_vdev_id: 0,
                bcn_len: 0,
                bcn_paddr: 0,
                bcn_seq: 0,
                bcn_ticks: 0,
                bcn_ta: default_mac,
                chan_freq_mhz: default_freq,
                hwsch_bcn_hp: 0,
                hwsch_mgmt_hp: 0,
                hwsch_status_tp: 0,
                ppdu_seq: 1,
                rx_local_hp_entries: 0,
                rx_fw_dest_tp_dw: 0,
                rx_zero_desc_retries: 0,
                tx_ok: 0,
                tx_err: 0,
                rx_mgmt_ok: 0,
            }
        }
    }

    struct BuildIdCell(UnsafeCell<BuildIdBuf>);
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe impl Sync for BuildIdCell {}

    struct OtaStateCell(UnsafeCell<[MacOtaState; 2]>);
    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
    unsafe impl Sync for OtaStateCell {}

    static mut PROBE_DONE: bool = false;
    static mut MISSION_HW_READY: bool = false;
    static CACHED_BUILD_ID: BuildIdCell = BuildIdCell(UnsafeCell::new(BuildIdBuf::new()));
    static OTA_STATE: OtaStateCell = OtaStateCell(UnsafeCell::new([
        MacOtaState::new(5180, [0x02, 0x80, 0x74, 0x52, 0x55, 0x54]),
        MacOtaState::new(2462, [0x02, 0x80, 0x74, 0x52, 0x55, 0x55]),
    ]));

    #[inline]
    fn pdev_to_mac_idx(pdev_id: u32) -> usize {
        if pdev_id == 2 {
            1
        } else {
            0
        }
    }

    #[inline]
    fn mac_idx_to_wmac(mac_idx: usize) -> WmacId {
        // IPQ8074 hardware wiring (`q6_fw.elf 0x4b190508..0x4b19057c`, `0x4b2f69e0..0x4b2f6a38`,
        // `wcss_pwr.rs:440-472`): `mac0` (5G `PHYA0`) -> `WMAC0` (`0x0ca8_0000`, DOMAIN_A),
        // `mac1` (2.4G `PHYB`) -> `WMAC2` (`0x0cb0_0000`, DOMAIN_B).
        if mac_idx == 1 {
            WmacId::Wmac2
        } else {
            WmacId::Wmac0
        }
    }

    #[inline]
    pub(super) fn pdev_to_wmac(pdev_id: u32) -> WmacId {
        if pdev_id == 2 {
            WmacId::Wmac2
        } else {
            WmacId::Wmac0
        }
    }

    #[inline]
    fn pdev_to_phy(pdev_id: u32) -> PhyId {
        if pdev_id == 2 {
            PhyId::PhyB_2g
        } else {
            #[cfg(feature = "hk09_5g_phya1")]
            {
                PhyId::PhyA1_5gLo
            }
            #[cfg(not(feature = "hk09_5g_phya1"))]
            {
                PhyId::PhyA0_5gHi
            }
        }
    }

    #[inline]
    fn is_5ghz_pdev(pdev_id: u32) -> bool {
        pdev_id != 2
    }

    #[inline]
    fn freq_mhz_to_ieee_channel(freq_mhz: u16) -> u32 {
        if freq_mhz >= 2412 && freq_mhz <= 2472 {
            u32::from((freq_mhz - 2407) / 5)
        } else if freq_mhz == 2484 {
            14
        } else if freq_mhz >= 5000 && freq_mhz <= 5900 {
            u32::from((freq_mhz - 5000) / 5)
        } else {
            36
        }
    }

    #[inline]
    fn bcn_cmd_ring_paddr(mac_idx: usize) -> u32 {
        HWSCH_CMD_RING_DDR_BASE + (mac_idx as u32) * (HWSCH_CMD_RING_STRIDE * 2)
    }

    #[inline]
    fn mgmt_cmd_ring_paddr(mac_idx: usize) -> u32 {
        bcn_cmd_ring_paddr(mac_idx) + HWSCH_CMD_RING_STRIDE
    }

    #[inline]
    fn bcn_tlv_paddr(mac_idx: usize) -> u32 {
        TX_TLV_CHAIN_DDR_BASE + (mac_idx as u32) * (TX_TLV_SLOT_STRIDE * 2)
    }

    #[inline]
    fn mgmt_tlv_paddr(mac_idx: usize) -> u32 {
        bcn_tlv_paddr(mac_idx) + TX_TLV_SLOT_STRIDE
    }

    #[inline]
    fn status_ring_paddr(mac_idx: usize) -> u32 {
        HWSCH_STATUS_RING_DDR_BASE + (mac_idx as u32) * HWSCH_STATUS_RING_STRIDE
    }

    #[inline]
    fn status_shadow_paddr(mac_idx: usize) -> u32 {
        HWSCH_STATUS_SHADOW_DDR_BASE + (mac_idx as u32) * 16
    }

    #[inline]
    fn rxdma_local_pkt_ring_paddr(mac_idx: usize) -> u32 {
        RXDMA_RING_DDR_BASE + (mac_idx as u32) * RXDMA_MAC_RING_STRIDE
    }

    #[inline]
    fn rxdma_fw_dest_ring_paddr(mac_idx: usize) -> u32 {
        rxdma_local_pkt_ring_paddr(mac_idx) + RXDMA_FW_DEST_OFF
    }

    #[inline]
    fn rxdma_local_buf_pool_paddr(mac_idx: usize) -> u32 {
        RXDMA_LOCAL_PKT_BUF_BASE + (mac_idx as u32) * RXDMA_LOCAL_PKT_POOL_STRIDE
    }

    fn copy_to_ddr(dst_paddr: u32, src: &[u8]) {
        let mut i = 0usize;
        while i < src.len() {
            // SAFETY: Caller passes uncached DDR inside `0x4b94_8000..0x4b9e_ffff`.
            unsafe {
                ptr::write_volatile((dst_paddr as usize + i) as *mut u8, src[i]);
            }
            i += 1;
        }
        smem::mem_barrier();
    }

    fn zero_ddr(dst_paddr: u32, len: usize) {
        let mut i = 0usize;
        while i < len {
            // SAFETY: Caller passes uncached DDR inside `0x4b94_8000..0x4b9e_ffff`.
            unsafe {
                ptr::write_volatile((dst_paddr as usize + i) as *mut u8, 0);
            }
            i += 1;
        }
        smem::mem_barrier();
    }

    fn submit_hwsch_cmd(
        io: &mut PhysMmio,
        mac_idx: usize,
        ring_idx: u8,
        ring_base_paddr: u32,
        cur_hp: &mut u16,
        cmd: &HwschSchedulerCmd,
    ) {
        let slot = (*cur_hp) % HWSCH_CMD_RING_ENTRIES;
        let next_hp = (slot + 1) % HWSCH_CMD_RING_ENTRIES;
        let hwsch = HwschController::new(mac_idx_to_wmac(mac_idx));
        if let Ok(hw_tp) = hwsch.read_cmd_ring_tp(io, ring_idx) {
            if next_hp == (hw_tp % HWSCH_CMD_RING_ENTRIES) {
                return;
            }
        }

        let slot_paddr = ring_base_paddr + u32::from(slot) * 40;
        // SAFETY: `slot_paddr` is 4-byte aligned inside `0x4b96_c000..0x4b96_ffff`.
        unsafe {
            ptr::write_volatile(slot_paddr as usize as *mut HwschSchedulerCmd, *cmd);
        }
        smem::mem_barrier();

        *cur_hp = next_hp;
        let _ = hwsch.write_cmd_ring_hp(io, ring_idx, next_hp);
    }

    #[allow(clippy::too_many_arguments)]
    fn submit_cmd_type2_frame(
        io: &mut PhysMmio,
        mac_idx: usize,
        ring_idx: u8,
        tlv_paddr: u32,
        frame_paddr: u32,
        frame_len_no_fcs: u16,
        vdev_id: u8,
        is_beacon: bool,
        no_ack: bool,
        frame_ctl: u16,
        seq_num: u16,
        ra_mac: [u8; 6],
        ta_mac: [u8; 6],
    ) {
        let is_5ghz = mac_idx == 0;
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let state = unsafe { &mut (*OTA_STATE.0.get())[mac_idx] };
        let ppdu_id = state.ppdu_seq;
        state.ppdu_seq = state.ppdu_seq.wrapping_add(1);

        let params = HwschTxFrameParams {
            tlv_base_paddr: u64::from(tlv_paddr),
            frame_paddr: u64::from(frame_paddr),
            frame_len_no_fcs,
            ppdu_id,
            ring_idx,
            mac_id: mac_idx as u8,
            vdev_id,
            is_5ghz,
            is_beacon,
            no_ack,
            frame_ctl,
            seq_num,
            ra_mac,
            ta_mac,
            tx_chain_mask: 0x0f,
            tx_power_half_dbm: 40,
        };

        let mut local_tlv = [0u8; HWSCH_CMD_TYPE2_TLV_BUF_SIZE];
        let cmd = match build_hwsch_cmd_type2_tx(&mut local_tlv, &params) {
            Ok(c) => c,
            Err(_) => {
                return;
            }
        };
        copy_to_ddr(tlv_paddr, &local_tlv);

        if is_beacon {
            submit_hwsch_cmd(
                io,
                mac_idx,
                ring_idx,
                bcn_cmd_ring_paddr(mac_idx),
                &mut state.hwsch_bcn_hp,
                &cmd,
            );
        } else {
            submit_hwsch_cmd(
                io,
                mac_idx,
                ring_idx,
                mgmt_cmd_ring_paddr(mac_idx),
                &mut state.hwsch_mgmt_hp,
                &cmd,
            );
        }
    }

    fn repost_local_pkt_buf(io: &mut PhysMmio, mac_idx: usize, buf_paddr: u32, cookie: u32) {
        let rxdma = RxdmaController::new(mac_idx_to_wmac(mac_idx));
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let state = unsafe { &mut (*OTA_STATE.0.get())[mac_idx] };
        let slot = state.rx_local_hp_entries % RXDMA_RING_ENTRIES;
        let next_entries = (slot + 1) % RXDMA_RING_ENTRIES;
        let hw_tp_entries =
            (rxdma.read_ring_tp(io, RxdmaRingKind::LocalPkt) / 2) % RXDMA_RING_ENTRIES;
        if next_entries == hw_tp_entries {
            return;
        }

        let ring_paddr = rxdma_local_pkt_ring_paddr(mac_idx);
        let desc = RxLocalPktSrcDesc::new(u64::from(buf_paddr), cookie);
        let slot_paddr = ring_paddr + u32::from(slot) * 8;
        // SAFETY: `slot_paddr` is 8-byte aligned inside `0x4b98_0000..0x4b98_1fff`.
        unsafe {
            ptr::write_volatile(slot_paddr as usize as *mut RxLocalPktSrcDesc, desc);
        }
        smem::mem_barrier();

        state.rx_local_hp_entries = next_entries;
        rxdma.write_ring_hp(io, RxdmaRingKind::LocalPkt, next_entries * 2);
    }

    pub fn early_hardware_probe(m3_ddr_addr: u32, m3_size: u32) -> &'static [u8] {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if PROBE_DONE {
                return (*CACHED_BUILD_ID.0.get()).as_slice();
            }
        }

        let m3_rep = m3_loader::boot_all_phys(m3_ddr_addr, m3_size);

        let mut rf_bus = DirectPhysicalMmio::new(64);
        rf_cal::wl_rfa_wakeup(&mut rf_bus, PhyId::PhyA0_5gHi, true);
        rf_cal::wl_rfa_wakeup(&mut rf_bus, PhyId::PhyA1_5gLo, true);
        rf_cal::wl_rfa_wakeup(&mut rf_bus, PhyId::PhyB_2g, true);

        let raw_a0 = rf_bus.read32(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        let raw_a1 = rf_bus.read32(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        let raw_b = rf_bus.read32(PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID));
        let pll_a = (rf_bus.read32(rfa_clk_regs::PMM_PLL_A_CTL_STAT) >> 31) & 1;
        let pll_b = (rf_bus.read32(rfa_clk_regs::PMM_PLL_B_CTL_STAT) >> 31) & 1;

        let mut bid = BuildIdBuf::new();
        bid.push_bytes(b"WLAN.HK.RUST.Q6.IPQ8074-0.3exp m3=a0:");
        bid.push_bytes(if m3_rep.a0_alive { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if m3_rep.a0_ipc_ok { b"1" } else { b"0" });
        bid.push_bytes(b",b:");
        bid.push_bytes(if m3_rep.b_alive { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if m3_rep.b_ipc_ok { b"1" } else { b"0" });
        bid.push_bytes(b" rf=a0:");
        bid.push_hex32(raw_a0);
        bid.push_bytes(b",a1:");
        bid.push_hex32(raw_a1);
        bid.push_bytes(b",b:");
        bid.push_hex32(raw_b);
        bid.push_bytes(b" pll=");
        bid.push_bytes(if pll_a != 0 { b"1" } else { b"0" });
        bid.push_bytes(b"/");
        bid.push_bytes(if pll_b != 0 { b"1" } else { b"0" });

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            *CACHED_BUILD_ID.0.get() = bid;
            PROBE_DONE = true;
            (*CACHED_BUILD_ID.0.get()).as_slice()
        }
    }

    fn init_lmac_instance(io: &mut PhysMmio, mac_idx: usize, default_mac: [u8; 6]) {
        let mac = mac_idx_to_wmac(mac_idx);
        let is_5ghz = mac_idx == 0;

        zero_ddr(
            bcn_cmd_ring_paddr(mac_idx),
            HWSCH_CMD_RING_STRIDE as usize * 2,
        );
        zero_ddr(
            status_ring_paddr(mac_idx),
            HWSCH_STATUS_RING_STRIDE as usize,
        );
        zero_ddr(status_shadow_paddr(mac_idx), 16);

        let hwsch = HwschController::new(mac);
        hwsch.init_fes_scheduler(io, 0x030f);
        let _ = hwsch.setup_cmd_ring(
            io,
            HWSCH_RING_BEACON,
            u64::from(bcn_cmd_ring_paddr(mac_idx)),
            HWSCH_CMD_RING_ENTRIES,
            0,
        );
        let _ = hwsch.setup_cmd_ring(
            io,
            HWSCH_RING_MGMT,
            u64::from(mgmt_cmd_ring_paddr(mac_idx)),
            HWSCH_CMD_RING_ENTRIES,
            0,
        );
        hwsch.setup_status_ring(
            io,
            u64::from(status_ring_paddr(mac_idx)),
            HWSCH_STATUS_RING_DWORDS,
            u64::from(status_shadow_paddr(mac_idx)),
        );
        let _ = hwsch.set_edca_backoff_timer(io, 0, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 1, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 2, 0);
        let _ = hwsch.set_edca_backoff_timer(io, 3, 0);

        let txpcu = TxPcuController::new(mac);
        txpcu.configure_ota_tx(io, is_5ghz);

        CryptoController::new(mac).enable_key_cache(io);

        let rxole = RxOleController::new(mac);
        rxole.configure_decap(io, OleTranslationMode::Ethernet, true, true);
        let rss_seed = [0x6d5a_56da, 0x255b_0ec2, 0x4167_253d, 0x43a3_8fb0];
        rxole.configure_toeplitz_rss(io, &rss_seed, 0x0000_000f);

        let txole = TxOleController::new(mac);
        txole.configure_encap(io, OleTranslationMode::Ethernet, true, true);

        let rxpcu = RxPcuController::new(mac);
        rxpcu.set_mac_and_bssid(io, default_mac, default_mac);
        let filters = [0xffff_ffffu32; 8];
        rxpcu.set_rx_filters(io, &filters);
        rxpcu.enable_selfgen_ack_ba_cts(io, 0x0000_0007, 0x0000_0001, 0x0000_0001);
        rxpcu.enable_ota_mgmt_rx(io, 0x0f);

        let local_ring = rxdma_local_pkt_ring_paddr(mac_idx);
        let fw_dest_ring = rxdma_fw_dest_ring_paddr(mac_idx);
        let shadow_base = RXDMA_SHADOW_DDR_BASE + (mac_idx as u32) * 32;
        zero_ddr(local_ring, RXDMA_MAC_RING_STRIDE as usize);
        zero_ddr(shadow_base, 32);

        let rxdma = RxdmaController::new(mac);
        rxdma.setup_ring(
            io,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::LocalPkt,
                ring_id: 1,
                base_paddr: u64::from(local_ring),
                ring_size_dwords: RXDMA_RING_ENTRIES * 2,
                entry_size_dwords: 2,
                ptr_writeback_paddr: u64::from(shadow_base),
                misc_flags: 0x0000_0042,
            },
        );
        rxdma.setup_ring(
            io,
            &RxdmaRingConfig {
                kind: RxdmaRingKind::FwDest,
                ring_id: 0,
                base_paddr: u64::from(fw_dest_ring),
                ring_size_dwords: RXDMA_RING_ENTRIES * 8,
                entry_size_dwords: 8,
                ptr_writeback_paddr: u64::from(shadow_base + 8),
                misc_flags: 0x0000_0040,
            },
        );
        rxdma.enable_rxdma0_local_fw_rx(io, RXDMA_LOCAL_PKT_BUF_SIZE);

        let pool_base = rxdma_local_buf_pool_paddr(mac_idx);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*OTA_STATE.0.get())[mac_idx];
            st.rx_local_hp_entries = 0;
            st.rx_fw_dest_tp_dw = 0;
            st.hwsch_bcn_hp = 0;
            st.hwsch_mgmt_hp = 0;
            st.hwsch_status_tp = 0;
        }
        let mut idx = 0u16;
        while idx < RXDMA_RING_ENTRIES - 1 {
            let buf_paddr = pool_base + u32::from(idx) * RXDMA_LOCAL_PKT_BUF_SIZE;
            repost_local_pkt_buf(io, mac_idx, buf_paddr, u32::from(idx));
            idx += 1;
        }
    }

    pub fn init_mission_mode(bdf_addr: u64, bdf_size: u32, m3_addr: u32, m3_size: u32) {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if MISSION_HW_READY {
                return;
            }
        }

        let _ = m3_loader::boot_all_phys(m3_addr, m3_size);

        let bdf_base = if bdf_addr != 0 && bdf_addr <= u64::from(u32::MAX) {
            bdf_addr as u32
        } else {
            DEFAULT_BDF_DDR_BASE
        };
        let bdf_len = if bdf_size != 0 {
            (bdf_size as usize).min(IPQ8074_BDF_SIZE)
        } else {
            IPQ8074_BDF_SIZE
        };
        // SAFETY: `bdf_base` (`0x4b0c_0000`) is the QMI-allocated BDF DDR region mapped 1:1.
        let bdf_slice = unsafe { slice::from_raw_parts(bdf_base as usize as *const u8, bdf_len) };
        let bdf_parsed = BdfImage::parse(bdf_slice).ok();

        let mut reg_io = PhysMmio;
        let _ =
            umac_lmac_hw::init_umac_datapath(&mut reg_io, u64::from(AST_DDR_BASE), AST_ENTRY_COUNT);

        let mut rf_bus = DirectPhysicalMmio::new(64);
        let _ = rf_cal::bring_up_phy_rf_minimal(
            &mut rf_bus,
            PhyId::PhyA0_5gHi,
            5180,
            20,
            0x0f,
            bdf_parsed.as_ref(),
        );
        let _ = rf_cal::bring_up_phy_rf_minimal(
            &mut rf_bus,
            PhyId::PhyB_2g,
            2462,
            20,
            0x0f,
            bdf_parsed.as_ref(),
        );
        rf_cal::enable_txtd_and_phyrf_tx(&mut rf_bus, PhyId::PhyA0_5gHi, 0x0f);
        rf_cal::enable_txtd_and_phyrf_tx(&mut rf_bus, PhyId::PhyB_2g, 0x0f);

        init_lmac_instance(&mut reg_io, 0, [0x02, 0x80, 0x74, 0x52, 0x55, 0x54]);
        init_lmac_instance(&mut reg_io, 1, [0x02, 0x80, 0x74, 0x52, 0x55, 0x55]);

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            MISSION_HW_READY = true;
        }
    }

    pub fn on_vdev_start(
        pdev_id: u32,
        vdev_id: u32,
        freq_mhz: u16,
        bw_mhz: u16,
        bcn_intval_tu: u32,
        mac_addr: [u8; 6],
    ) {
        let phy = pdev_to_phy(pdev_id);
        let wmac = pdev_to_wmac(pdev_id);
        let mac_idx = pdev_to_mac_idx(pdev_id);

        if freq_mhz >= 2400 {
            let mut rf_bus = DirectPhysicalMmio::new(64);
            let safe_bw = match bw_mhz {
                20 | 40 | 80 | 160 => bw_mhz,
                _ => 20,
            };
            let _ = rf_cal::set_synth_channel(&mut rf_bus, phy, freq_mhz, safe_bw, 0x0f);
            rf_cal::enable_txtd_and_phyrf_tx(&mut rf_bus, phy, 0x0f);
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let st = &mut (*OTA_STATE.0.get())[mac_idx];
                st.chan_freq_mhz = freq_mhz;
                st.bcn_vdev_id = (vdev_id & 0x0f) as u8;
                st.bcn_ta = mac_addr;
            }
        }

        let mut io = PhysMmio;
        let rxpcu = RxPcuController::new(wmac);
        rxpcu.set_mac_and_bssid(&mut io, mac_addr, mac_addr);
        rxpcu.enable_ota_mgmt_rx(&mut io, 0x0f);

        let txpcu = TxPcuController::new(wmac);
        txpcu.configure_ota_tx(&mut io, is_5ghz_pdev(pdev_id));

        let period_us = if bcn_intval_tu > 0 {
            bcn_intval_tu.saturating_mul(1024)
        } else {
            102_400
        };
        let hwsch = HwschController::new(wmac);
        hwsch.configure_beacon_tsf_tbtt(
            &mut io,
            TsfTimerId::Tsf1,
            u64::from(period_us),
            period_us,
            2_000,
        );
    }

    pub fn on_vdev_up(pdev_id: u32, mac_addr: [u8; 6], bssid: [u8; 6], _is_ap: bool) {
        let wmac = pdev_to_wmac(pdev_id);
        let mac_idx = pdev_to_mac_idx(pdev_id);

        let mut io = PhysMmio;
        let rxpcu = RxPcuController::new(wmac);
        rxpcu.set_mac_and_bssid(&mut io, mac_addr, bssid);
        rxpcu.enable_ota_mgmt_rx(&mut io, 0x0f);

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*OTA_STATE.0.get())[mac_idx];
            st.vdev_up = true;
            st.bcn_ta = bssid;
            st.bcn_ticks = BCN_TX_POLL_CADENCE;
        }
    }

    pub fn on_vdev_stop(pdev_id: u32, _vdev_id: u32) {
        let mac_idx = pdev_to_mac_idx(pdev_id);
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let st = &mut (*OTA_STATE.0.get())[mac_idx];
            st.vdev_up = false;
            st.bcn_active = false;
        }
    }

    pub fn on_secondary_vdev_stop(_pdev_id: u32, _vdev_id: u32) {}
    pub fn on_vdev_set_param(_pdev_id: u32, _vdev_id: u8, _param_id: u32, _param_value: u32) {}
    pub fn on_pdev_set_param(_pdev_id: u32, _param_id: u32, _param_value: u32) {}
    pub fn on_wmm_params(_pdev_id: u32, _ac: [ath11k_ipq_fw::wmi::LinuxWmmAcParams; 4]) {}
    pub fn on_peer_caps_update(
        _pdev_id: u32,
        _vdev_id: u8,
        _sw_peer_id: u16,
        _caps: &ath11k_ipq_fw::wmi::LinuxPeerCapabilities,
    ) {
    }
    pub fn on_peer_fixed_rate(_pdev_id: u32, _sw_peer_id: u16, _wmi_rate: u32) {}

    pub fn on_bcn_tmpl(pdev_id: u32, vdev_id: u32, bcn_bytes: &[u8]) {
        if bcn_bytes.len() < 24 {
            return;
        }
        let slot = (vdev_id as usize) % MAX_VDEV_SLOTS;
        let dst_paddr = BCN_TMPL_DDR_BASE + (slot as u32) * BCN_TMPL_SLOT_SIZE;
        let copy_len = bcn_bytes.len().min((BCN_TMPL_SLOT_SIZE as usize) - 64);
        copy_to_ddr(dst_paddr, &bcn_bytes[..copy_len]);

        let mac_idx = pdev_to_mac_idx(pdev_id);
        let mut ta_mac = [0u8; 6];
        ta_mac.copy_from_slice(&bcn_bytes[10..16]);

        let (should_tx_now, seq_num) = {
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            unsafe {
                let st = &mut (*OTA_STATE.0.get())[mac_idx];
                st.bcn_active = true;
                st.bcn_vdev_id = (vdev_id & 0x0f) as u8;
                st.bcn_len = copy_len as u16;
                st.bcn_paddr = dst_paddr;
                st.bcn_ta = ta_mac;
                let seq = st.bcn_seq;
                st.bcn_seq = st.bcn_seq.wrapping_add(1) & 0x0fff;
                (st.vdev_up, seq)
            }
        };

        if should_tx_now {
            let mut io = PhysMmio;
            let frame_ctl = u16::from_le_bytes([bcn_bytes[0], bcn_bytes[1]]);
            submit_cmd_type2_frame(
                &mut io,
                mac_idx,
                HWSCH_RING_BEACON,
                bcn_tlv_paddr(mac_idx),
                dst_paddr,
                copy_len as u16,
                (vdev_id & 0x0f) as u8,
                true,
                true,
                frame_ctl,
                seq_num,
                [0xff; 6],
                ta_mac,
            );
        }
    }

    pub fn on_peer_reorder_queue_setup(
        _vdev_id: u32,
        _peer_mac: [u8; 6],
        _sw_peer_id: u16,
        _tid: u8,
        _queue_paddr: u64,
        _ba_win: u16,
    ) {
    }

    pub fn on_peer_delete(_pdev_id: u32, _sw_peer_id: u16, _was_associated: bool) {}

    #[allow(clippy::too_many_arguments)]
    pub fn on_mgmt_tx(
        pdev_id: u32,
        vdev_id: u32,
        desc_id: u32,
        _reply_eid: u8,
        _paddr_lo: u32,
        _paddr_hi: u32,
        _frame_len: usize,
        frame_bytes: &[u8],
    ) -> bool {
        if frame_bytes.len() < 24 {
            return false;
        }
        let mac_idx = pdev_to_mac_idx(pdev_id);
        let frame_paddr = MGMT_TX_FRAME_DDR_BASE + (mac_idx as u32) * MGMT_TX_FRAME_STRIDE;
        let copy_len = frame_bytes.len().min(2048);
        copy_to_ddr(frame_paddr, &frame_bytes[..copy_len]);

        let frame_ctl = u16::from_le_bytes([frame_bytes[0], frame_bytes[1]]);
        let mut ra_mac = [0u8; 6];
        let mut ta_mac = [0u8; 6];
        ra_mac.copy_from_slice(&frame_bytes[4..10]);
        ta_mac.copy_from_slice(&frame_bytes[10..16]);
        let seq_ctl = u16::from_le_bytes([frame_bytes[22], frame_bytes[23]]);
        let seq_num = (seq_ctl >> 4) & 0x0fff;
        let no_ack = (ra_mac[0] & 0x01) != 0;
        let _ = desc_id;

        let mut io = PhysMmio;
        submit_cmd_type2_frame(
            &mut io,
            mac_idx,
            HWSCH_RING_MGMT,
            mgmt_tlv_paddr(mac_idx),
            frame_paddr,
            copy_len as u16,
            (vdev_id & 0x0f) as u8,
            false,
            no_ack,
            frame_ctl,
            seq_num,
            ra_mac,
            ta_mac,
        );
        false
    }

    pub fn on_htt_sring_setup_raw(payload: &[u8]) {
        let params = match HttSringSetupParams::parse(payload) {
            Some(p) => p,
            None => {
                return;
            }
        };
        let mut io = PhysMmio;
        match params.resolve_target() {
            Some(HttSringTarget::Umac(umac_target)) => {
                let _ = UmacSringController.setup_ring_from_htt(&mut io, umac_target, &params);
            }
            Some(HttSringTarget::LmacRxdma(_)) => {
                let wmac = pdev_to_wmac(u32::from(params.pdev_id));
                let rxdma = RxdmaController::new(wmac);
                if let Some(kind) = rxdma.setup_ring_from_htt(&mut io, &params) {
                    if kind == RxdmaRingKind::RemotePktBuf {
                        rxdma.enable_rxdma0_reo_routing(&mut io, 0x0000_0001, 0x0000_0001);
                    } else if kind == RxdmaRingKind::MonitorDest {
                        rxdma.enable_rxdma1_monitor(&mut io);
                    }
                }
                let _ = UmacSringController.sync_umac_ring_enables(&mut io);
            }
            None => {}
        }
    }

    pub fn read_pdev_temperature_c(_pdev_id: u32) -> i32 {
        pdev_thermal::DEFAULT_BASELINE_TEMP_C
    }

    pub fn on_htt_rx_ring_selection_cfg_raw(payload: &[u8]) {
        let cfg = match HttRxRingSelectionCfg::parse(payload) {
            Some(c) => c,
            None => {
                return;
            }
        };
        let wmac = pdev_to_wmac(u32::from(cfg.pdev_id));
        let rxdma = RxdmaController::new(wmac);
        let mut io = PhysMmio;
        rxdma.apply_rx_ring_selection_cfg(&mut io, &cfg);
    }

    pub fn poll_ota_tx_rx(out_frame: &mut [u8]) -> Option<OtaRxMgmtMeta> {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if !MISSION_HW_READY {
                return None;
            }
        }

        let mut io = PhysMmio;

        let mut mac_idx = 0usize;
        while mac_idx < 2 {
            let hwsch = HwschController::new(mac_idx_to_wmac(mac_idx));
            let hp_dw = hwsch.read_status_ring_hp(&io);

            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (cur_tp, need_bcn, bcn_vdev, bcn_paddr, bcn_len, bcn_seq, bcn_ta) = unsafe {
                let st = &mut (*OTA_STATE.0.get())[mac_idx];
                let tp = st.hwsch_status_tp;
                let mut do_bcn = false;
                let mut seq = st.bcn_seq;
                if st.vdev_up && st.bcn_active && st.bcn_len >= 24 && st.bcn_paddr != 0 {
                    st.bcn_ticks = st.bcn_ticks.saturating_add(1);
                    if st.bcn_ticks >= BCN_TX_POLL_CADENCE {
                        st.bcn_ticks = 0;
                        do_bcn = true;
                        seq = st.bcn_seq;
                        st.bcn_seq = st.bcn_seq.wrapping_add(1) & 0x0fff;
                    }
                }
                (
                    tp,
                    do_bcn,
                    st.bcn_vdev_id,
                    st.bcn_paddr,
                    st.bcn_len,
                    seq,
                    st.bcn_ta,
                )
            };

            if hp_dw != cur_tp && usize::from(hp_dw) < (HWSCH_STATUS_RING_DWORDS as usize) {
                smem::mem_barrier();
                // SAFETY: Status ring lives in uncached DDR `0x4b97_0000..0x4b97_3fff`.
                let ring_slice = unsafe {
                    slice::from_raw_parts(
                        status_ring_paddr(mac_idx) as usize as *const u32,
                        HWSCH_STATUS_RING_DWORDS as usize,
                    )
                };
                let (new_tp, summary) = drain_hwsch_status_ring(ring_slice, cur_tp, hp_dw);
                if new_tp != cur_tp {
                    hwsch.write_status_ring_tp(&mut io, new_tp);
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        let st = &mut (*OTA_STATE.0.get())[mac_idx];
                        st.hwsch_status_tp = new_tp;
                        st.tx_ok = st.tx_ok.saturating_add(summary.cmd_ok_count);
                        st.tx_err = st.tx_err.saturating_add(summary.cmd_err_count);
                    }
                }
            }

            if need_bcn {
                submit_cmd_type2_frame(
                    &mut io,
                    mac_idx,
                    HWSCH_RING_BEACON,
                    bcn_tlv_paddr(mac_idx),
                    bcn_paddr,
                    bcn_len,
                    bcn_vdev,
                    true,
                    true,
                    0x0080,
                    bcn_seq,
                    [0xff; 6],
                    bcn_ta,
                );
            }

            mac_idx += 1;
        }

        let mut rx_mac = 0usize;
        while rx_mac < 2 {
            let rxdma = RxdmaController::new(mac_idx_to_wmac(rx_mac));
            let ring_dwords = RXDMA_RING_ENTRIES * 8;
            let hp_dw = rxdma.read_ring_hp(&io, RxdmaRingKind::FwDest);
            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
            let (tp_dw, chan_freq) = unsafe {
                let st = &(*OTA_STATE.0.get())[rx_mac];
                (st.rx_fw_dest_tp_dw, st.chan_freq_mhz)
            };

            if hp_dw != tp_dw && hp_dw < ring_dwords && (tp_dw % 8) == 0 {
                smem::mem_barrier();
                let desc_idx = tp_dw / 8;
                let desc_paddr = rxdma_fw_dest_ring_paddr(rx_mac) + u32::from(desc_idx) * 32;
                // SAFETY: `desc_paddr` is 32-byte aligned inside `0x4b98_0800..0x4b98_1fff`.
                let desc =
                    unsafe { ptr::read_volatile(desc_paddr as usize as *const RxFwDestDesc) };
                let buf_paddr64 = desc.buf_paddr();

                if buf_paddr64 == 0 {
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    let retry_exceeded = unsafe {
                        let st = &mut (*OTA_STATE.0.get())[rx_mac];
                        if st.rx_zero_desc_retries < 256 {
                            st.rx_zero_desc_retries = st.rx_zero_desc_retries.saturating_add(1);
                            false
                        } else {
                            st.rx_zero_desc_retries = 0;
                            true
                        }
                    };
                    if !retry_exceeded {
                        rx_mac += 1;
                        continue;
                    }
                    zero_ddr(desc_paddr, 32);
                    let next_tp = (tp_dw + 8) % ring_dwords;
                    rxdma.write_ring_tp(&mut io, RxdmaRingKind::FwDest, next_tp);
                    // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                    unsafe {
                        (*OTA_STATE.0.get())[rx_mac].rx_fw_dest_tp_dw = next_tp;
                    }
                    rx_mac += 1;
                    continue;
                }

                zero_ddr(desc_paddr, 32);
                let next_tp = (tp_dw + 8) % ring_dwords;
                rxdma.write_ring_tp(&mut io, RxdmaRingKind::FwDest, next_tp);
                // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                unsafe {
                    let st = &mut (*OTA_STATE.0.get())[rx_mac];
                    st.rx_zero_desc_retries = 0;
                    st.rx_fw_dest_tp_dw = next_tp;
                }

                let pool_start = rxdma_local_buf_pool_paddr(rx_mac);
                let pool_end = pool_start + RXDMA_LOCAL_PKT_POOL_STRIDE;
                if buf_paddr64 >= u64::from(pool_start)
                    && buf_paddr64 + u64::from(RXDMA_LOCAL_PKT_BUF_SIZE) <= u64::from(pool_end)
                {
                    let buf_paddr = buf_paddr64 as u32;
                    let cookie = desc.sw_cookie();
                    // SAFETY: Verified inside our uncached `LOCAL_PKT` DDR buffer pool.
                    let pkt_buf = unsafe {
                        slice::from_raw_parts(
                            buf_paddr as usize as *const u8,
                            RXDMA_LOCAL_PKT_BUF_SIZE as usize,
                        )
                    };
                    let parsed = parse_rxdma_local_pkt_buffer(pkt_buf, desc.msdu_len_hint());
                    let mut result_meta: Option<OtaRxMgmtMeta> = None;

                    if let Some(info) = parsed {
                        let copy_len = info.frame_len_no_fcs;
                        if (24..=out_frame.len()).contains(&copy_len) {
                            out_frame[..copy_len].copy_from_slice(
                                &pkt_buf[info.payload_offset..info.payload_offset + copy_len],
                            );
                            let is_5g = rx_mac == 0;
                            // SAFETY: Single-threaded bare-metal Q6 T0 execution.
                            unsafe {
                                let st = &mut (*OTA_STATE.0.get())[rx_mac];
                                st.rx_mgmt_ok = st.rx_mgmt_ok.saturating_add(1);
                            }
                            result_meta = Some(OtaRxMgmtMeta {
                                protection: info.protection,
                                header: ath11k_ipq_fw::wmi::WmiMgmtRxMeta {
                                    pdev_id: (rx_mac as u32) + 1,
                                    channel: freq_mhz_to_ieee_channel(chan_freq),
                                    freq_mhz: u32::from(chan_freq),
                                    rssi_dbm: info.rssi_dbm,
                                    snr_db: info.snr_db,
                                    rate_kbps: info.legacy_rate_kbps.unwrap_or(if is_5g {
                                        6000
                                    } else {
                                        1000
                                    }),
                                    phy_mode: if is_5g { 0 } else { 2 },
                                    tsf_l32: info.tsf_l32,
                                    tsf_u32: 0,
                                },
                                frame_len: copy_len,
                            });
                        }
                    }

                    repost_local_pkt_buf(&mut io, rx_mac, buf_paddr, cookie);

                    if result_meta.is_some() {
                        return result_meta;
                    }
                }
            }

            rx_mac += 1;
        }

        None
    }

    pub fn poll_mgmt_tx_completion() -> Option<OtaMgmtTxCompletion> {
        None
    }

    pub fn poll_ppdu_stats_sample() -> Option<ath11k_ipq_fw::htt::HttPpduStatsSample> {
        None
    }

    pub fn vdev_stats_snapshot(
        _pdev_id: u32,
        vdev_id: u32,
    ) -> ath11k_ipq_fw::wmi::LinuxWmiVdevStats {
        ath11k_ipq_fw::wmi::LinuxWmiVdevStats::empty(vdev_id)
    }

    pub fn bcn_stats_snapshot(
        _pdev_id: u32,
        _out: &mut [ath11k_ipq_fw::wmi::LinuxWmiBcnStats; 4],
    ) -> usize {
        0
    }

    pub fn peer_stats_snapshot(
        _pdev_id: u32,
        _sw_peer_id: u16,
        peer_mac: [u8; 6],
    ) -> ath11k_ipq_fw::wmi::LinuxWmiPeerStats {
        ath11k_ipq_fw::wmi::LinuxWmiPeerStats {
            peer_macaddr: peer_mac,
            peer_rssi: 0,
            peer_tx_rate_kbps: 0,
            peer_rx_rate_kbps: 0,
        }
    }

    pub fn rx_telemetry_counters() -> (u32, u32) {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            let s = &*OTA_STATE.0.get();
            (s[0].rx_mgmt_ok.saturating_add(s[1].rx_mgmt_ok), 0)
        }
    }

    pub fn fill_pdev_stats_xray(_pdev_id: u32, _pdev_stats_buf: &mut [u8], _t2h_drops: u32) {}

    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub fn shutdown_on_wlan_mode_off() {}
}

#[cfg(feature = "ipq6018")]
mod ipq6018_impl {
    use super::{version, OtaMgmtTxCompletion, OtaRxMgmtMeta};

    pub fn early_hardware_probe(_m3_ddr_addr: u32, _m3_size: u32) -> &'static [u8] {
        version::SHORT_FW_VERSION.as_bytes()
    }

    pub fn init_mission_mode(_bdf_addr: u64, _bdf_size: u32, _m3_addr: u32, _m3_size: u32) {}

    pub fn on_vdev_start(
        _pdev_id: u32,
        _vdev_id: u32,
        _freq_mhz: u16,
        _bw_mhz: u16,
        _bcn_intval_tu: u32,
        _mac_addr: [u8; 6],
    ) {
    }

    #[cfg(feature = "hk09_5g_phya1")]
    pub fn on_vdev_start_traced<F: FnMut(u32)>(
        _pdev_id: u32,
        _vdev_id: u32,
        _channel: super::VdevChannel,
        _bcn_intval_tu: u32,
        _mac_addr: [u8; 6],
        _trace: F,
    ) {
    }

    pub fn on_vdev_up(_pdev_id: u32, _mac_addr: [u8; 6], _bssid: [u8; 6]) {}

    pub fn on_vdev_stop(_pdev_id: u32, _vdev_id: u32) {}

    pub fn on_bcn_tmpl(_pdev_id: u32, _vdev_id: u32, _bcn_bytes: &[u8]) {}

    pub fn on_peer_create(
        _pdev_id: u32,
        _vdev_id: u8,
        _sw_peer_id: u16,
        _hw_peer_id: u16,
        _mac: [u8; 6],
    ) {
    }

    pub fn on_peer_assoc(
        _pdev_id: u32,
        _vdev_id: u8,
        _sw_peer_id: u16,
        _mac: [u8; 6],
        _first_assoc: bool,
    ) {
    }

    pub fn on_peer_set_param(
        _pdev_id: u32,
        _vdev_id: u32,
        _peer_mac: [u8; 6],
        _sw_peer_id: u16,
        _param_id: u32,
        _param_value: u32,
    ) {
    }

    pub fn on_peer_reorder_queue_setup(
        _vdev_id: u32,
        _peer_mac: [u8; 6],
        _sw_peer_id: u16,
        _tid: u8,
        _queue_paddr: u64,
        _ba_win: u16,
    ) {
    }

    pub fn on_peer_delete(_pdev_id: u32, _sw_peer_id: u16, _was_associated: bool) {}

    pub fn read_pdev_temperature_c(_pdev_id: u32) -> i32 {
        45
    }

    #[allow(clippy::too_many_arguments)]
    pub fn on_mgmt_tx(
        _pdev_id: u32,
        _vdev_id: u32,
        _desc_id: u32,
        _reply_eid: u8,
        _paddr_lo: u32,
        _paddr_hi: u32,
        _frame_len: usize,
        _inline_bytes: &[u8],
    ) -> bool {
        false
    }

    pub fn on_htt_sring_setup_raw(_payload: &[u8]) {}

    pub fn on_htt_rx_ring_selection_cfg_raw(_payload: &[u8]) {}

    pub fn poll_ota_tx_rx(_out_frame: &mut [u8]) -> Option<OtaRxMgmtMeta> {
        None
    }

    pub fn poll_mgmt_tx_completion() -> Option<OtaMgmtTxCompletion> {
        None
    }

    pub fn rx_telemetry_counters() -> (u32, u32) {
        (0, 0)
    }

    pub fn fill_pdev_stats_xray(_pdev_id: u32, _pdev_stats_buf: &mut [u8], _t2h_drops: u32) {}

    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub fn shutdown_on_wlan_mode_off() {}
}

/// Execute the early Boot-2 hardware probe and return the ASCII `fw_build_id` (`<= 120` B).
pub fn early_hardware_probe(m3_ddr_addr: u32, m3_size: u32) -> &'static [u8] {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::early_hardware_probe(m3_ddr_addr, m3_size)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::early_hardware_probe(m3_ddr_addr, m3_size)
    }
}

/// Fallback build ID for Boot 1 (cold-boot cal) before hardware probe runs.
pub fn default_build_id() -> &'static [u8] {
    version::SHORT_FW_VERSION.as_bytes()
}

/// Run Mission-Mode hardware bring-up (M3, BDF, UMAC, RF/PLL/Cal, WMAC0/1).
pub fn init_mission_mode(bdf_addr: u64, bdf_size: u32, m3_addr: u32, m3_size: u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::init_mission_mode(bdf_addr, bdf_size, m3_addr, m3_size);
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::init_mission_mode(bdf_addr, bdf_size, m3_addr, m3_size);
    }
}

#[allow(dead_code)]
pub fn on_vdev_start(
    pdev_id: u32,
    vdev_id: u32,
    freq_mhz: u16,
    bw_mhz: u16,
    bcn_intval_tu: u32,
    mac_addr: [u8; 6],
) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_vdev_start(pdev_id, vdev_id, freq_mhz, bw_mhz, bcn_intval_tu, mac_addr);
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_vdev_start(pdev_id, vdev_id, freq_mhz, bw_mhz, bcn_intval_tu, mac_addr);
    }
}

#[cfg(feature = "hk09_5g_phya1")]
pub fn on_vdev_start_traced<F: FnMut(u32)>(
    pdev_id: u32,
    vdev_id: u32,
    channel: VdevChannel,
    bcn_intval_tu: u32,
    mac_addr: [u8; 6],
    trace: F,
) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_vdev_start_traced(
            pdev_id,
            vdev_id,
            channel,
            bcn_intval_tu,
            mac_addr,
            trace,
        );
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_vdev_start_traced(
            pdev_id,
            vdev_id,
            channel,
            bcn_intval_tu,
            mac_addr,
            trace,
        );
    }
}

pub fn on_vdev_up(pdev_id: u32, mac_addr: [u8; 6], bssid: [u8; 6], is_ap: bool) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_vdev_up(pdev_id, mac_addr, bssid, is_ap);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = is_ap;
        ipq6018_impl::on_vdev_up(pdev_id, mac_addr, bssid);
    }
}

pub fn on_vdev_stop(pdev_id: u32, vdev_id: u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_vdev_stop(pdev_id, vdev_id);
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_vdev_stop(pdev_id, vdev_id);
    }
}

pub fn on_secondary_vdev_stop(pdev_id: u32, vdev_id: u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_secondary_vdev_stop(pdev_id, vdev_id);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, vdev_id);
    }
}

pub fn on_vdev_set_param(pdev_id: u32, vdev_id: u8, param_id: u32, param_value: u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_vdev_set_param(pdev_id, vdev_id, param_id, param_value);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, vdev_id, param_id, param_value);
    }
}

pub fn on_pdev_set_param(pdev_id: u32, param_id: u32, param_value: u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_pdev_set_param(pdev_id, param_id, param_value);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, param_id, param_value);
    }
}

pub fn on_wmm_params(pdev_id: u32, ac: [ath11k_ipq_fw::wmi::LinuxWmmAcParams; 4]) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_wmm_params(pdev_id, ac);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, ac);
    }
}

pub fn on_peer_caps_update(
    pdev_id: u32,
    vdev_id: u8,
    sw_peer_id: u16,
    caps: &ath11k_ipq_fw::wmi::LinuxPeerCapabilities,
) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_peer_caps_update(pdev_id, vdev_id, sw_peer_id, caps);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, vdev_id, sw_peer_id, caps);
    }
}

pub fn on_peer_fixed_rate(pdev_id: u32, sw_peer_id: u16, wmi_rate: u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_peer_fixed_rate(pdev_id, sw_peer_id, wmi_rate);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, sw_peer_id, wmi_rate);
    }
}

pub fn on_bcn_tmpl(pdev_id: u32, vdev_id: u32, bcn_bytes: &[u8]) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_bcn_tmpl(pdev_id, vdev_id, bcn_bytes);
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_bcn_tmpl(pdev_id, vdev_id, bcn_bytes);
    }
}

#[cfg(feature = "ipq8074")]
const GROUP_KEY_SLOT_BASE: usize = crate::htc_wmi_htt::MAX_PEERS + 1;
#[cfg(feature = "ipq8074")]
const KEY_SLOTS: usize = GROUP_KEY_SLOT_BASE + 16 * ath11k_wcss_hw::peer::KEY_COUNT;

// This CPU-only state holds PN and controlled-port bookkeeping. Hardware
// follows the address search table to the separate RX peer descriptors.
#[cfg(feature = "ipq8074")]
static mut PEER_KEYS: [HwPeerEntry; KEY_SLOTS] = [HwPeerEntry::zeroed(); KEY_SLOTS];

/// Per-vdev PMF IGTK slots (`key_id` 4 and 5) stored strictly outside `RxPeerEntry`
/// (which only has 4 hardware PTK/GTK slots `0..=3`).
#[cfg(feature = "ipq8074")]
static mut IGTK_KEYS: [[HwIgtkEntry; 2]; 16] = [[HwIgtkEntry::zeroed(); 2]; 16];

#[cfg(feature = "ipq8074")]
pub fn accept_protected_mgmt_rx(
    protection: ath11k_wcss_hw::umac_lmac_hw::MgmtRxProtection,
    vdev_id: u8,
    transmitter: [u8; 6],
) -> bool {
    let slot = usize::from(protection.sw_peer_id);
    if !(1..GROUP_KEY_SLOT_BASE).contains(&slot) {
        return false;
    }
    // The Q6 event loop serializes WMI key updates and management delivery.
    let peer = unsafe { &mut PEER_KEYS[slot] };
    protection.accept(peer, vdev_id, transmitter)
}

#[cfg(feature = "ipq8074")]
fn group_slot(vdev_id: u8, key_id: u8) -> usize {
    GROUP_KEY_SLOT_BASE
        + usize::from(vdev_id) * ath11k_wcss_hw::peer::KEY_COUNT
        + usize::from(key_id)
}

#[cfg(feature = "ipq8074")]
pub fn clear_vdev_group_key(pdev_id: u32, vdev_id: u32) {
    if vdev_id >= 16 {
        return;
    }
    // SAFETY: Single-threaded Q6 WMI worker owns per-vdev IGTK slots.
    unsafe {
        IGTK_KEYS[vdev_id as usize] = [HwIgtkEntry::zeroed(); 2];
    }
    for key_id in 0..ath11k_wcss_hw::peer::KEY_COUNT as u8 {
        let slot = group_slot(vdev_id as u8, key_id);
        let previous = read_peer_entry(slot);
        if previous.flags & HwPeerEntry::FLAG_VALID != 0 {
            let _ = commit_peer_entry(pdev_id, slot, previous, HwPeerEntry::zeroed());
        }
    }
}

#[cfg(feature = "ipq8074")]
fn read_peer_entry(slot: usize) -> HwPeerEntry {
    // SAFETY: only the single-threaded Q6 WMI worker accesses this array.
    unsafe { PEER_KEYS[slot] }
}

#[cfg(feature = "ipq8074")]
fn commit_peer_entry(pdev_id: u32, slot: usize, previous: HwPeerEntry, next: HwPeerEntry) -> bool {
    if previous == next {
        return true;
    }
    #[cfg(all(feature = "safe_passive_rx", not(feature = "experimental_ota_rf")))]
    {
        let pairwise = slot < GROUP_KEY_SLOT_BASE;
        let has_ptk = (next.flags | previous.flags) & HwPeerEntry::FLAG_PAIRWISE != 0;
        if (!pairwise || has_ptk) && !ipq8074_impl::publish_key(&previous, &next, pairwise) {
            return false;
        }
    }
    if next.flags & HwPeerEntry::FLAG_VALID != 0
        && next.key_type != ath11k_wcss_hw::umac_lmac_hw::HwCipherType::Open as u8
    {
        CryptoController::new(ipq8074_impl::pdev_to_wmac(pdev_id)).enable_key_cache(&mut PhysMmio);
    }
    // SAFETY: the worker publishes the CPU state only after DDR readback.
    unsafe { PEER_KEYS[slot] = next };
    #[cfg(all(
        feature = "experimental_ota_tx_1chain",
        not(feature = "experimental_ota_rf")
    ))]
    if slot >= GROUP_KEY_SLOT_BASE {
        let installed = next.flags & HwPeerEntry::FLAG_VALID != 0;
        let owner = if installed { &next } else { &previous };
        ipq8074_impl::update_group_tx_key(owner.vdev_id, owner.key_id, installed);
    } else if previous.key != next.key
        || previous.key_type != next.key_type
        || previous.key_id != next.key_id
        || (next.flags & HwPeerEntry::FLAG_AUTHORIZED) == 0
    {
        // Only discard stale PS-buffered frames encrypted under the old key; NEVER reset
        // peer HT20/OFDM rate control caps or sequence numbers on PTK installation/rekey!
        ipq8074_impl::discard_buffered_peer(pdev_id, previous.sw_peer_id);
    }
    true
}

#[cfg(feature = "ipq8074")]
pub fn on_install_key(
    pdev_id: u32,
    sw_peer_id: u16,
    port: &mut ath11k_ipq_fw::wmi::LinuxPeerPort,
    request: ath11k_ipq_fw::wmi::LinuxKeyInstall<'_>,
) -> bool {
    if request.vdev_id >= 16
        || sw_peer_id == 0
        || usize::from(sw_peer_id) > crate::htc_wmi_htt::MAX_PEERS
    {
        return false;
    }
    // Handle PMF IGTK (group key_idx 4 or 5, BIP-CMAC/GMAC) cleanly in `IGTK_KEYS`
    // without touching `PEER_KEYS` or `RxPeerEntry` (which only hold slots 0..=3).
    if HwPeerEntry::is_igtk_key_id(request.key_idx) {
        if request.pairwise {
            return false;
        }
        let igtk_slot = usize::from(request.key_idx - 4);
        // SAFETY: Single-threaded Q6 WMI worker owns `IGTK_KEYS`.
        let ok = unsafe {
            IGTK_KEYS[usize::from(request.vdev_id)][igtk_slot].apply_linux_igtk(
                request.vdev_id,
                request.cipher,
                request.key_idx,
                request.pairwise,
                request.key,
                request.rx_pn,
            )
        };
        #[cfg(all(feature = "safe_passive_rx", not(feature = "experimental_ota_rf")))]
        if ok && request.cipher != 0 {
            ipq8074_impl::record_key_install(pdev_id);
        }
        return ok;
    }
    if request.key_idx > 3 {
        return false;
    }
    let slot = if request.pairwise {
        usize::from(sw_peer_id)
    } else {
        group_slot(request.vdev_id, request.key_idx)
    };
    let existing = read_peer_entry(slot);
    let mut entry = existing;
    if !existing.matches_peer(request.vdev_id, sw_peer_id, request.mac) {
        if request.cipher == 0 {
            return true;
        }
        if request.pairwise {
            return false;
        }
        let owner = read_peer_entry(usize::from(sw_peer_id));
        if !owner.matches_peer(request.vdev_id, sw_peer_id, request.mac) {
            return false;
        }
        entry = HwPeerEntry::new_open(
            request.mac,
            request.vdev_id,
            sw_peer_id,
            owner.ast_idx,
            owner.ast_hash,
        );
    }
    if !entry.apply_linux_key(
        request.cipher,
        request.key_idx,
        request.pairwise,
        request.key,
        request.rx_pn,
    ) {
        return false;
    }
    let mut staged = *port;
    if request.pairwise {
        let same_material = existing.key_type == entry.key_type && existing.key == entry.key;
        staged.update_key(&request, same_material);
        entry.set_authorized(staged.authorized());
    }
    if !commit_peer_entry(pdev_id, slot, existing, entry) {
        return false;
    }
    if !request.pairwise && request.cipher != 0 {
        // The RX descriptor has a single cipher shared by all GTK slots.
        for id in 0..ath11k_wcss_hw::peer::KEY_COUNT as u8 {
            let group = group_slot(request.vdev_id, id);
            let old = read_peer_entry(group);
            if old.sw_peer_id == sw_peer_id && old.key_type != entry.key_type {
                // SAFETY: the WMI dispatcher owns the key table during installation.
                unsafe { PEER_KEYS[group] = HwPeerEntry::zeroed() };
            }
        }
    }
    #[cfg(all(feature = "safe_passive_rx", not(feature = "experimental_ota_rf")))]
    if request.cipher != 0 {
        ipq8074_impl::record_key_install(pdev_id);
    }
    *port = staged;
    true
}

#[cfg(feature = "ipq6018")]
pub fn on_install_key(
    _pdev_id: u32,
    _sw_peer_id: u16,
    _port: &mut ath11k_ipq_fw::wmi::LinuxPeerPort,
    _request: ath11k_ipq_fw::wmi::LinuxKeyInstall<'_>,
) -> bool {
    true
}

pub fn on_peer_create(
    pdev_id: u32,
    vdev_id: u8,
    sw_peer_id: u16,
    hw_peer_id: u16,
    mac: [u8; 6],
    local: bool,
) -> bool {
    if sw_peer_id == 0
        || usize::from(sw_peer_id) > crate::htc_wmi_htt::MAX_PEERS
        || hw_peer_id != sw_peer_id - 1
    {
        return false;
    }
    #[cfg(feature = "ipq8074")]
    {
        let peer = HwPeerEntry::new_open(
            mac,
            vdev_id,
            sw_peer_id,
            hw_peer_id,
            ath11k_wcss_hw::peer::AST_HASH,
        );
        #[cfg(all(feature = "safe_passive_rx", not(feature = "experimental_ota_rf")))]
        if !ipq8074_impl::create_peer(pdev_id, &peer, local) {
            return false;
        }
        // SAFETY: WMI has reserved this one-based ID before announcing the map.
        unsafe { PEER_KEYS[usize::from(sw_peer_id)] = peer };
    }
    #[cfg(feature = "ipq6018")]
    ipq6018_impl::on_peer_create(pdev_id, vdev_id, sw_peer_id, hw_peer_id, mac);
    let _ = (pdev_id, local);
    true
}

pub fn on_peer_assoc(
    pdev_id: u32,
    vdev_id: u8,
    sw_peer_id: u16,
    mac: [u8; 6],
    aid: u16,
    first_assoc: bool,
    port: &ath11k_ipq_fw::wmi::LinuxPeerPort,
) -> bool {
    if sw_peer_id == 0 || usize::from(sw_peer_id) > crate::htc_wmi_htt::MAX_PEERS {
        return false;
    }
    #[cfg(all(
        feature = "ipq8074",
        feature = "safe_passive_rx",
        not(feature = "experimental_ota_rf")
    ))]
    {
        ipq8074_impl::on_peer_assoc(pdev_id, vdev_id, sw_peer_id, mac, aid, first_assoc, port)
    }
    #[cfg(all(
        feature = "ipq8074",
        any(not(feature = "safe_passive_rx"), feature = "experimental_ota_rf")
    ))]
    {
        let _ = (first_assoc, aid);
        on_peer_set_param(
            pdev_id,
            u32::from(vdev_id),
            mac,
            sw_peer_id,
            wmi_peer_param::AUTHORIZE,
            u32::from(port.authorized()),
        )
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (aid, port);
        ipq6018_impl::on_peer_assoc(pdev_id, vdev_id, sw_peer_id, mac, first_assoc);
        true
    }
}

pub fn on_peer_set_param(
    pdev_id: u32,
    vdev_id: u32,
    peer_mac: [u8; 6],
    sw_peer_id: u16,
    param_id: u32,
    param_value: u32,
) -> bool {
    #[cfg(feature = "ipq8074")]
    {
        let slot = usize::from(sw_peer_id);
        if slot == 0 || slot > crate::htc_wmi_htt::MAX_PEERS || vdev_id >= 16 {
            return false;
        }
        let existing = read_peer_entry(slot);
        let mut entry = existing;
        if !entry.matches_peer(vdev_id as u8, sw_peer_id, peer_mac) {
            return false;
        }
        match param_id {
            wmi_peer_param::AUTHORIZE => entry.set_authorized(param_value != 0),
            wmi_peer_param::USE_4ADDR => entry.set_use_4addr(param_value != 0),
            _ => return false,
        }
        commit_peer_entry(pdev_id, slot, existing, entry)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_peer_set_param(
            pdev_id,
            vdev_id,
            peer_mac,
            sw_peer_id,
            param_id,
            param_value,
        );
        true
    }
}

pub fn on_peer_reorder_queue_setup(
    vdev_id: u32,
    peer_mac: [u8; 6],
    sw_peer_id: u16,
    tid: u8,
    queue_paddr: u64,
    queue_number: u16,
) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_peer_reorder_queue_setup(
            vdev_id,
            peer_mac,
            sw_peer_id,
            tid,
            queue_paddr,
            queue_number,
        );
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_peer_reorder_queue_setup(
            vdev_id,
            peer_mac,
            sw_peer_id,
            tid,
            queue_paddr,
            queue_number,
        );
    }
}

pub fn on_peer_reorder_queue_remove(vdev_id: u8, mac: [u8; 6], sw_peer_id: u16, mask: u32) {
    #[cfg(all(
        feature = "ipq8074",
        feature = "safe_passive_rx",
        not(feature = "experimental_ota_rf")
    ))]
    ipq8074_impl::remove_queues(vdev_id, mac, sw_peer_id, mask);
    #[cfg(any(
        feature = "ipq6018",
        not(feature = "safe_passive_rx"),
        feature = "experimental_ota_rf"
    ))]
    let _ = (vdev_id, mac, sw_peer_id, mask);
}

pub fn on_peer_delete(pdev_id: u32, sw_peer_id: u16, was_associated: bool) {
    #[cfg(feature = "ipq8074")]
    {
        let slot = usize::from(sw_peer_id);
        if slot == 0 || slot > crate::htc_wmi_htt::MAX_PEERS {
            return;
        }
        let peer = read_peer_entry(slot);
        for key_id in 0..ath11k_wcss_hw::peer::KEY_COUNT as u8 {
            let group = group_slot(peer.vdev_id, key_id);
            if read_peer_entry(group).sw_peer_id == sw_peer_id {
                // SAFETY: this peer owns the group slot until unmap.
                unsafe { PEER_KEYS[group] = HwPeerEntry::zeroed() };
            }
        }
        ipq8074_impl::on_peer_delete(pdev_id, sw_peer_id, was_associated);
        unsafe { PEER_KEYS[slot] = HwPeerEntry::zeroed() };
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_peer_delete(pdev_id, sw_peer_id, was_associated);
    }
}

/// Safe thermal readback in degrees Celsius for `WMI_PDEV_TEMPERATURE_EVENTID (0x4008)`.
pub fn read_pdev_temperature_c(pdev_id: u32) -> i32 {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::read_pdev_temperature_c(pdev_id)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::read_pdev_temperature_c(pdev_id)
    }
}

#[allow(clippy::too_many_arguments)]
pub fn on_mgmt_tx(
    pdev_id: u32,
    vdev_id: u32,
    desc_id: u32,
    reply_eid: u8,
    paddr_lo: u32,
    paddr_hi: u32,
    frame_len: usize,
    inline_bytes: &[u8],
    _pmf_peer: Option<u16>,
) -> bool {
    #[cfg(not(feature = "experimental_ota_tx_1chain"))]
    if _pmf_peer.is_some() {
        return false;
    }
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_mgmt_tx(
            pdev_id,
            vdev_id,
            desc_id,
            reply_eid,
            paddr_lo,
            paddr_hi,
            frame_len,
            inline_bytes,
            #[cfg(all(feature = "safe_passive_rx", not(feature = "experimental_ota_rf")))]
            _pmf_peer,
        )
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_mgmt_tx(
            pdev_id,
            vdev_id,
            desc_id,
            reply_eid,
            paddr_lo,
            paddr_hi,
            frame_len,
            inline_bytes,
        )
    }
}

pub fn on_htt_sring_setup_raw(payload: &[u8]) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_htt_sring_setup_raw(payload);
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_htt_sring_setup_raw(payload);
    }
}

pub fn on_htt_rx_ring_selection_cfg_raw(payload: &[u8]) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::on_htt_rx_ring_selection_cfg_raw(payload);
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::on_htt_rx_ring_selection_cfg_raw(payload);
    }
}

pub fn poll_ota_tx_rx(out_frame: &mut [u8]) -> Option<OtaRxMgmtMeta> {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::poll_ota_tx_rx(out_frame)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::poll_ota_tx_rx(out_frame)
    }
}

/// Drain the next real hardware `HWSCH` Ring 9 Management TX completion (if any).
pub fn poll_mgmt_tx_completion() -> Option<OtaMgmtTxCompletion> {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::poll_mgmt_tx_completion()
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::poll_mgmt_tx_completion()
    }
}

/// Drain the next live `HTT_T2H_MSG_TYPE_PPDU_STATS_IND` TX completion sample (if any).
pub fn poll_ppdu_stats_sample() -> Option<ath11k_ipq_fw::htt::HttPpduStatsSample> {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::poll_ppdu_stats_sample()
    }
    #[cfg(feature = "ipq6018")]
    {
        None
    }
}

/// Snapshot live per-VDEV statistics for `WMI_REQUEST_STATS_CMDID(VDEV_STAT)`.
pub fn vdev_stats_snapshot(pdev_id: u32, vdev_id: u32) -> ath11k_ipq_fw::wmi::LinuxWmiVdevStats {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::vdev_stats_snapshot(pdev_id, vdev_id)
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = pdev_id;
        ath11k_ipq_fw::wmi::LinuxWmiVdevStats::empty(vdev_id)
    }
}

/// Snapshot live per-VDEV beacon TX statistics for `WMI_REQUEST_STATS_CMDID(BCN_STAT)`.
pub fn bcn_stats_snapshot(
    pdev_id: u32,
    out: &mut [ath11k_ipq_fw::wmi::LinuxWmiBcnStats; 4],
) -> usize {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::bcn_stats_snapshot(pdev_id, out)
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, out);
        0
    }
}

/// Snapshot live per-peer RSSI and TX/RX bitrate for `WMI_REQUEST_STATS_CMDID(PEER_STAT)`.
pub fn peer_stats_snapshot(
    pdev_id: u32,
    sw_peer_id: u16,
    peer_mac: [u8; 6],
) -> ath11k_ipq_fw::wmi::LinuxWmiPeerStats {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::peer_stats_snapshot(pdev_id, sw_peer_id, peer_mac)
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = (pdev_id, sw_peer_id);
        ath11k_ipq_fw::wmi::LinuxWmiPeerStats {
            peer_macaddr: peer_mac,
            peer_rssi: 0,
            peer_tx_rate_kbps: 0,
            peer_rx_rate_kbps: 0,
        }
    }
}

/// Return `(total_rx_packets, total_rx_bytes)` captured on FW-owned `RXDMA0 FW_DEST`.
pub fn rx_telemetry_counters() -> (u32, u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::rx_telemetry_counters()
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::rx_telemetry_counters()
    }
}

/// Populate zero-`/dev/mem` live hardware X-ray + Q6 heap/drop telemetry into a 228-byte
/// `wmi_pdev_stats` buffer.
pub fn fill_pdev_stats_xray(pdev_id: u32, pdev_stats_buf: &mut [u8], t2h_drops: u32) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::fill_pdev_stats_xray(pdev_id, pdev_stats_buf, t2h_drops);
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::fill_pdev_stats_xray(pdev_id, pdev_stats_buf, t2h_drops);
    }
}

/// Latch live `CE2` free-slot / retry / drop diagnostics for `mac1 +0x9c` X-ray (`0.4rx10e`).
#[cfg(feature = "hk09_5g_phya1")]
pub fn set_ce2_rx_diag(diag: u16) {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::set_ce2_rx_diag(diag);
    }
    #[cfg(feature = "ipq6018")]
    {
        let _ = diag;
    }
}

/// Cleanly re-mute TX PA, quiesce active WMACs (`StopPcuReceive`), and halt booted Cortex-M3 cores on `WLAN_MODE_OFF`.
#[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
pub fn shutdown_on_wlan_mode_off() {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::shutdown_on_wlan_mode_off();
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::shutdown_on_wlan_mode_off();
    }
}
