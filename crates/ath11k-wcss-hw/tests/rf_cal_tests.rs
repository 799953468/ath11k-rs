use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use ath11k_wcss_hw::bdf::{BdfImage, BDF_XOR16_EXPECTED};
use ath11k_wcss_hw::rf_cal::{
    bring_up_phy_rf_minimal, bring_up_phy_rx_only, dbs_safe_rfa_wake,
    enable_single_chain_calibrated_tx, enable_txtd_and_phyrf_tx, phy_regs, rfa_clk_regs,
    set_synth_channel, wl_rfa_wakeup, AgcAniController, BdfTpcAgcParams, CalDbHeader, CalHwTrigger,
    CalMask, ChannelBandwidth, DpdController, DpdTrainStatus, PhyId, PllConfig, PllSynthMode,
    RfCalError, RfChipId, RfMmio, RxdcoLut, TpcOlpcController, TxLoIqCoeffs, WlRfaSerial,
    ZincRfaClocks, CALDB_CHECKSUM_OFFSET, CALDB_PHY_DESC_STRIDE, MAX_SAFE_1CHAIN_TX_POWER_QDBM,
    RFA_CHIP_ID_FAULT_SENTINEL, SINGLE_CHAIN_0_MASK, SYNTH_SDM_CFG_GRID_MODE,
    SYNTH_SDM_CFG_MANUAL_SDM,
};

fn workspace_root() -> PathBuf {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("crate sits under <workspace>/crates/ath11k-wcss-hw")
        .to_path_buf()
}

/// Deterministic mock MMIO bus recording all register writes and simulating HW self-clearing bits.
struct MockRfMmio {
    regs: BTreeMap<u32, u32>,
    writes: Vec<(u32, u32)>,
    total_delay_us: u32,
    /// Optional countdown before `PMM_PLL_{A,B}_CTL_STAT` asserts `bit[31]` lock.
    pll_lock_after_reads: Option<u32>,
    pll_read_count: u32,
    /// Optional countdown before `PHYRF_CAL_CTRL` auto-clears `bit[6]`.
    cal_clear_after_reads: Option<u32>,
    cal_read_count: u32,
}

impl MockRfMmio {
    fn new() -> Self {
        Self {
            regs: BTreeMap::new(),
            writes: Vec::new(),
            total_delay_us: 0,
            pll_lock_after_reads: Some(2),
            pll_read_count: 0,
            cal_clear_after_reads: Some(2),
            cal_read_count: 0,
        }
    }

    fn seed(&mut self, phys_addr: u32, val: u32) {
        self.regs.insert(phys_addr, val);
    }

    fn get(&self, phys_addr: u32) -> u32 {
        self.regs.get(&phys_addr).copied().unwrap_or(0)
    }
}

impl RfMmio for MockRfMmio {
    fn read32(&self, phys_addr: u32) -> u32 {
        // Note: `RfMmio::read32` takes `&self`; simulate lock/cal status via stored state.
        self.regs.get(&phys_addr).copied().unwrap_or(0)
    }

    fn write32(&mut self, phys_addr: u32, val: u32) {
        self.writes.push((phys_addr, val));
        self.regs.insert(phys_addr, val);

        // Simulate hardware PLL lock assertion upon enable (`bit[0] = 1`) when configured.
        if (phys_addr == rfa_clk_regs::PMM_PLL_A_CTL_STAT
            || phys_addr == rfa_clk_regs::PMM_PLL_B_CTL_STAT)
            && (val & rfa_clk_regs::PMM_PLL_ENABLE_BIT) != 0
        {
            if let Some(target) = self.pll_lock_after_reads {
                self.pll_read_count += 1;
                if self.pll_read_count >= target || target <= 2 {
                    self.regs
                        .insert(phys_addr, val | rfa_clk_regs::PMM_PLL_LOCK_BIT);
                }
            }
        }

        // Simulate hardware RXDCO/CombCal auto-clearing `DO_CALIBRATE` (`bit[6]`) when configured.
        let is_cal_ctrl = phys_addr == PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_CAL_CTRL)
            || phys_addr == PhyId::PhyB_2g.reg(phy_regs::PHYRF_CAL_CTRL)
            || phys_addr == PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_CAL_CTRL);
        if is_cal_ctrl && (val & phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT) != 0 {
            if let Some(target) = self.cal_clear_after_reads {
                self.cal_read_count += 1;
                if self.cal_read_count >= target || target <= 2 {
                    self.regs
                        .insert(phys_addr, val & !phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT);
                }
            }
        }
    }

    fn delay_us(&mut self, us: u32) {
        self.total_delay_us = self.total_delay_us.saturating_add(us);
    }

    fn barrier(&mut self) {}
}

#[test]
fn phy_id_mapping_matches_q6_rf_boot_seq_table() {
    assert_eq!(PhyId::PhyA0_5gHi as u8, 0);
    assert_eq!(PhyId::PhyB_2g as u8, 1);
    assert_eq!(PhyId::PhyA1_5gLo as u8, 2);

    assert_eq!(PhyId::PhyA0_5gHi.phys_base(), 0x0c40_0000);
    assert_eq!(PhyId::PhyB_2g.phys_base(), 0x0c80_0000);
    assert_eq!(PhyId::PhyA1_5gLo.phys_base(), 0x0c60_0000);

    assert_eq!(PhyId::PhyA0_5gHi.q6_virt_base(), 0xe540_0000);
    assert_eq!(PhyId::PhyB_2g.q6_virt_base(), 0xe580_0000);
    assert_eq!(PhyId::PhyA1_5gLo.q6_virt_base(), 0xe560_0000);

    assert!(!PhyId::PhyA0_5gHi.is_2g());
    assert!(PhyId::PhyB_2g.is_2g());
    assert!(!PhyId::PhyA1_5gLo.is_2g());

    assert_eq!(PhyId::from_q6_index(3), Err(RfCalError::InvalidPhyIndex(3)));
    assert_eq!(
        PhyId::from_hwio_phy_id(PhyId::PhyB_2g.to_hwio_phy_id()),
        PhyId::PhyB_2g
    );
}

#[test]
fn rf_chip_id_decoding_and_fault_sentinel() {
    assert_eq!(
        RfChipId::decode(RFA_CHIP_ID_FAULT_SENTINEL),
        Err(RfCalError::ChipIdFault)
    );

    // Iron v2.10 example: version=0x1, chip_id=0x505, major=0x02, minor=0x10
    let id = RfChipId::decode(0x1505_0210).expect("valid chip ID");
    assert_eq!(id.version, 0x1);
    assert_eq!(id.chip_id, 0x505);
    assert_eq!(id.major_ver, 0x02);
    assert_eq!(id.minor_ver, 0x10);
    assert!(id.is_iron_v2_or_higher());
    assert!(id.is_iron_v2_10());

    // Iron v1.0 example: PAL requires v2+
    let v1 = RfChipId::decode(0x1502_0100).expect("valid v1 ID");
    assert!(!v1.is_iron_v2_or_higher());
    assert!(!v1.is_iron_v2_10());
}

#[test]
fn wl_rfa_serial_command_encoding_and_transactions() {
    // Matches exact Q6 wakeup writes in `0x4b3a2ec0..0x4b3a2f10`:
    assert_eq!(
        WlRfaSerial::encode_write_cmd(0x0e, 0x02, 0x5a),
        Ok(0x8e00_025a)
    );
    assert_eq!(
        WlRfaSerial::encode_write_cmd(0x0e, 0x01, 0x85),
        Ok(0x8e00_0185)
    );
    assert_eq!(
        WlRfaSerial::encode_write_cmd(0x0e, 0x03, 0x08),
        Ok(0x8e00_0308)
    );
    assert_eq!(
        WlRfaSerial::encode_write_cmd(0x0e, 0x03, 0x01),
        Ok(0x8e00_0301)
    );
    // Matches exact read command at `0x4b3a3034` (`0x8003_0084 | (chain << 24)`):
    assert_eq!(WlRfaSerial::encode_read_cmd(0x02, 0x84), Ok(0x8203_0084));
    assert_eq!(
        WlRfaSerial::encode_write_cmd(0x10, 0x00, 0x00),
        Err(RfCalError::InvalidSerialSlave(0x10))
    );

    let mut bus = MockRfMmio::new();
    bus.seed(
        PhyId::PhyB_2g.reg(phy_regs::IRON2G_WL_RFA_RD_DATA),
        0x0000_00ab,
    );
    let ser = WlRfaSerial::new(PhyId::PhyB_2g);
    ser.init_bus(&mut bus);
    assert_eq!(
        bus.get(PhyId::PhyB_2g.reg(phy_regs::IRON2G_SER_CLK_0)),
        0x50
    );
    assert_ne!(
        bus.get(PhyId::PhyB_2g.reg(phy_regs::IRON2G_WL_RFA_CTRL)) & (1 << 16),
        0
    );
    ser.wakeup_rfic(&mut bus).expect("wakeup sequence");
    assert_eq!(
        bus.get(PhyId::PhyB_2g.reg(phy_regs::IRON2G_WL_RFA_TIMING_0)),
        0x0c30
    );
    let val = ser.read_reg(&mut bus, 1, 0x84).expect("serial read");
    assert_eq!(val, 0xab);
    assert!(bus.total_delay_us >= 235);
}

#[test]
fn primary_channel_follows_wmi_on_both_bands_and_restarts() {
    use ath11k_wcss_hw::rf_cal::{apply_hk09_coupled_rx_chain_mask, apply_phy_rx_chain_mask};

    let mut bus = MockRfMmio::new();
    for (mode, primary, center1, center2, expected) in [
        (20, 5320, 5290, 5250, 7),
        (20, 5200, 5210, 5250, 1),
        (20, 5180, 5210, 5250, 0),
        (15, 5280, 5250, 0, 5),
        (18, 5240, 5210, 0, 7),
        (18, 5220, 5210, 0, 6),
        (18, 5200, 5210, 0, 1),
        (22, 2432, 2422, 0, 7),
        (22, 2412, 2422, 0, 0),
        (21, 2412, 2412, 0, 0),
    ] {
        let width = ChannelBandwidth::from_wmi_phy_mode_mhz(mode);
        let center = ChannelBandwidth::resolve_wmi_tune_freq_mhz(primary, center1, center2, width);
        let index = ChannelBandwidth::primary_20_selector(primary, center, width).unwrap();
        assert_eq!(index, expected);
        let phys: &[PhyId] = if primary < 5000 {
            apply_phy_rx_chain_mask(&mut bus, PhyId::PhyB_2g, 0xf, index);
            &[PhyId::PhyB_2g]
        } else {
            apply_hk09_coupled_rx_chain_mask(&mut bus, width, index);
            &[PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo]
        };
        for phy in phys {
            let demf = bus.get(phy.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20));
            let rxtd = bus.get(phy.reg(phy_regs::RXTD_PRI20_CHAN));
            assert_eq!((demf >> 8) & 7, u32::from(expected));
            assert_eq!(rxtd & 7, u32::from(expected));
        }
    }
    assert_eq!(ChannelBandwidth::primary_20_selector(5250, 5250, 160), None);
    assert_eq!(ChannelBandwidth::primary_20_selector(5160, 5250, 160), None);
    assert_eq!(ChannelBandwidth::primary_20_selector(5340, 5250, 160), None);
}

#[test]
fn pll_grid_and_fractional_sdm_math_matches_q6_disassembly() {
    // 5 MHz grid channel indices (2.4 GHz Ch 1..14, 4.9 GHz, 5 GHz Ch 36..165)
    let grid_cases: &[(u16, u8)] = &[
        (2412, 1),
        (2437, 6),
        (2462, 11),
        (2472, 13),
        (2484, 14),
        (4920, 240),
        (5180, 36),
        (5210, 42),
        (5500, 100),
        (5745, 149),
        (5825, 165),
    ];
    for &(freq, expected_idx) in grid_cases {
        assert_eq!(
            PllConfig::grid_channel_index(freq),
            Ok(expected_idx),
            "grid index mismatch at {freq} MHz"
        );
    }

    // Exact Fractional-N SDM divider values verified against `docs/ipq8074-rf-cal-re.md` Section 3.2:
    let sdm_cases: &[(u16, u16, u32, u32)] = &[
        (2412, 16, 0x60_0000, 0x0860_0000),
        (2437, 16, 0x76_38e3, 0x0876_38e3),
        (2462, 17, 0x0c_71c7, 0x088c_71c7),
        (2472, 17, 0x15_5555, 0x0895_5555),
        (2484, 17, 0x20_0000, 0x08a0_0000),
        (5180, 35, 0x7c_71c7, 0x11fc_71c7),
        (5210, 36, 0x17_1c71, 0x1217_1c71),
        (5500, 38, 0x18_e38e, 0x1318_e38e),
        (5745, 39, 0x72_aaaa, 0x13f2_aaaa),
        (5825, 40, 0x39_c71c, 0x1439_c71c),
    ];
    for &(freq, exp_n, exp_frac, exp_word) in sdm_cases {
        let (n_int, n_frac) = PllConfig::sdm_dividers(freq, false).expect("valid SDM freq");
        assert_eq!(n_int, exp_n, "N_INT mismatch at {freq} MHz");
        assert_eq!(n_frac, exp_frac, "N_FRAC mismatch at {freq} MHz");
        assert_eq!(
            PllConfig::pack_sdm_reg(n_int, n_frac),
            exp_word,
            "packed +0x1d6000 mismatch at {freq} MHz"
        );

        // Verify reconstructed LO frequency is within 18 Hz (`144 MHz / 2^23 = 17.17 Hz`).
        let recon_hz = PllConfig::reconstruct_sdm_freq_hz(n_int, n_frac);
        let target_hz = u64::from(freq) * 1_000_000;
        let err_hz = target_hz.abs_diff(recon_hz);
        assert!(
            err_hz <= 18,
            "SDM error {err_hz} Hz too large at {freq} MHz"
        );
    }

    // Half-MHz SDM offset (`rf_flags & 2`) adds +500 kHz.
    let (n_h, f_h) = PllConfig::sdm_dividers(5180, true).expect("half-MHz SDM");
    let recon_half = PllConfig::reconstruct_sdm_freq_hz(n_h, f_h);
    assert!(recon_half.abs_diff(5_180_500_000) <= 18);

    // 13-subband VCO tank lookup
    let tank_5180 = PllConfig::vco_tank_tuning(5180, 5180);
    assert_eq!(tank_5180.pri_band_idx, 1);
    assert_eq!(tank_5180.sec_band_idx, 1);
    let tank_5825 = PllConfig::vco_tank_tuning(5825, 5825);
    assert_eq!(tank_5825.pri_band_idx, 4);
    assert_eq!(
        tank_5825.reg_1e158c,
        (4 << 27) | (4 << 22) | (4 << 17) | (4 << 12)
    );

    // Mode ctrl words (`+0x1d418c`)
    assert_eq!(
        PllConfig::synth_mode_ctrl_word(
            true,
            ChannelBandwidth::Bw20,
            PllSynthMode::Grid5Mhz,
            false
        ),
        0x0000_0000
    );
    assert_eq!(
        PllConfig::synth_mode_ctrl_word(
            false,
            ChannelBandwidth::Bw80,
            PllSynthMode::Grid5Mhz,
            false
        ),
        0x2400_0000
    );
    assert_eq!(
        PllConfig::synth_mode_ctrl_word(
            false,
            ChannelBandwidth::Bw80,
            PllSynthMode::FractionalSdm,
            false
        ),
        0x2400_0000
    );
    assert_eq!(
        PllConfig::synth_mode_ctrl_word(
            false,
            ChannelBandwidth::Bw160,
            PllSynthMode::Grid5Mhz,
            false
        ),
        0xb400_0000
    );

    // High-band >5924 MHz automatically selects manual SDM mode (`0x0242_aaaa`).
    let cfg_6g = PllConfig::compute(false, 5955, 0, ChannelBandwidth::Bw80, 0x0f, false)
        .expect("5955 MHz SDM config");
    assert_eq!(cfg_6g.synth_mode, PllSynthMode::FractionalSdm);
    assert_eq!(cfg_6g.reg_sdm_cfg, SYNTH_SDM_CFG_MANUAL_SDM);
}

#[test]
fn zinc_rfa_clocks_and_set_synth_channel_hardware_sequences() {
    let mut bus = MockRfMmio::new();
    let pll_a_polls =
        ZincRfaClocks::init_dac_biases_and_lock_pll_a(&mut bus, 100).expect("PLL_A locks");
    assert_eq!(pll_a_polls, 1);
    assert_eq!(
        bus.get(rfa_clk_regs::ZINC_WL_DAC_PHYA0_CH0 + rfa_clk_regs::WL_DAC_BIAS_REG0_OFF),
        0x0c
    );
    assert_eq!(
        bus.get(
            rfa_clk_regs::ZINC_WL_DAC_PHYB_CH0
                + 3 * rfa_clk_regs::ZINC_WL_DAC_CHAIN_STRIDE
                + rfa_clk_regs::WL_DAC_BIAS_REG2_OFF
        ),
        0x70
    );

    // Switch PHYB PLL_B for 2.4 GHz
    let pll_b_polls = ZincRfaClocks::switch_phyb_pll_b(&mut bus, true, 100).expect("PLL_B locks");
    assert_eq!(pll_b_polls, 1);
    assert_ne!(
        bus.get(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL) & rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT,
        0
    );

    // Unexpected pre-existing PLL_B lock must error AND still ungate ROOTCLKGEN bit 18
    let mut bad_bus = MockRfMmio::new();
    bad_bus.seed(
        rfa_clk_regs::PMM_PLL_B_CTL_STAT,
        rfa_clk_regs::PMM_PLL_LOCK_BIT,
    );
    assert_eq!(
        ZincRfaClocks::switch_phyb_pll_b(&mut bad_bus, true, 10),
        Err(RfCalError::UnexpectedPllLock)
    );
    assert_ne!(
        bad_bus.get(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL) & rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT,
        0
    );
    assert_eq!(bad_bus.get(rfa_clk_regs::PMM_CLK_SWITCH_HS) & (1 << 9), 0);

    // Timeout on PLL_B MUST also ungate ROOTCLKGEN bit 18 and release PMM_CLK_SWITCH_HS bit 9
    let mut pllb_to_bus = MockRfMmio::new();
    pllb_to_bus.pll_lock_after_reads = None;
    assert_eq!(
        ZincRfaClocks::switch_phyb_pll_b(&mut pllb_to_bus, true, 5),
        Err(RfCalError::PllLockTimeout {
            pll_id: 1,
            polls: 5
        })
    );
    assert_ne!(
        pllb_to_bus.get(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL)
            & rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT,
        0
    );
    assert_eq!(
        pllb_to_bus.get(rfa_clk_regs::PMM_CLK_SWITCH_HS) & (1 << 9),
        0
    );

    // Timeout on PLL_A when hardware never sets lock bit
    let mut timeout_bus = MockRfMmio::new();
    timeout_bus.pll_lock_after_reads = None;
    assert_eq!(
        ZincRfaClocks::init_dac_biases_and_lock_pll_a(&mut timeout_bus, 5),
        Err(RfCalError::PllLockTimeout {
            pll_id: 0,
            polls: 5
        })
    );

    // Full cold-boot wl_rfa_wakeup + TXTD/PHYRF TX enable on PHYA0
    let mut wake_bus = MockRfMmio::new();
    wl_rfa_wakeup(&mut wake_bus, PhyId::PhyA0_5gHi, true);
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_LINK_CFG_2)),
        0x1108_c000
    );
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_LANE_EN)),
        0x00e0_0000
    );
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_BRIDGE_FRAME_CTRL)),
        0x03c0_0004
    );
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_DBS_LANE_MUX_0)),
        0x0012_2203
    );
    assert_eq!(
        wake_bus.get(
            PhyId::PhyA0_5gHi
                .phyrf_chain_reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_3, 3)
                .expect("ch3")
        ),
        0x0000_8801 + (3 << 13)
    );
    enable_txtd_and_phyrf_tx(&mut wake_bus, PhyId::PhyA0_5gHi, 0x0f);
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_CHAINMASK_CTRL)) & 0x000f_0000,
        0x000f_0000
    );
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_CLK_PATH_EN)) & 0xff00_0000,
        0x9b00_0000
    );
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_DFE_OUT_EN)) & 0x00ff_0000,
        0x00a5_0000
    );
    assert_eq!(
        wake_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0
    );

    // 5 GHz 160 MHz (5250 MHz) 2-step pre-arm verification (`0x1400_0000 -> 0xb400_0000`)
    let mut synth160_bus = MockRfMmio::new();
    let cfg160 = set_synth_channel(&mut synth160_bus, PhyId::PhyA0_5gHi, 5250, 160, 0x0f)
        .expect("5G 160 MHz tune");
    assert_eq!(cfg160.pri_chan_idx, 50);
    let mode_addr = PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_SYNTH_MODE_CTRL);
    let mode_writes: Vec<u32> = synth160_bus
        .writes
        .iter()
        .filter(|&&(a, _)| a == mode_addr)
        .map(|&(_, v)| v)
        .collect();
    assert_eq!(mode_writes, vec![0x1400_0000, 0xb400_0000]);
    assert_eq!(
        synth160_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG)),
        0xf0f0_3232
    );

    // Execute set_synth_channel on PHYA0 (5180 MHz, 80 MHz, 4x4): stock HK09 `0x4b37500c ->
    // 0x4b3a4a94 -> 0x4b3b93c0..e8` writes `0xf000_2424` (`m4 << 28`, SYNTH0) on 5G 20/40/80 MHz
    // vs `0xf0f0_xxxx` on 160 MHz (SYNTH0+SYNTH1) and `0xf000_xxxx` on 2.4 GHz.
    let mut synth_bus = MockRfMmio::new();
    let cfg = set_synth_channel(&mut synth_bus, PhyId::PhyA0_5gHi, 5180, 80, 0x0f)
        .expect("5 GHz synth tune");
    assert_eq!(cfg.pri_chan_idx, 36);
    assert_eq!(
        synth_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG)),
        0xf000_2424
    );
    let cfg_2g = PllConfig::compute(true, 2412, 0, ChannelBandwidth::Bw20, 0x0f, false)
        .expect("2.4 GHz synth config");
    assert_eq!(cfg_2g.reg_synth_chan_cfg, 0xf000_0101);
    let cfg_5g_20 = PllConfig::compute(false, 5180, 0, ChannelBandwidth::Bw20, 0x0f, false)
        .expect("5 GHz 20 MHz synth config");
    assert_eq!(cfg_5g_20.reg_synth_chan_cfg, 0xf000_2424);
    assert_eq!(
        synth_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_SYNTH0_SDM_CFG)),
        SYNTH_SDM_CFG_GRID_MODE
    );
    assert_eq!(
        synth_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_SYNTH1_SDM_CFG)),
        SYNTH_SDM_CFG_GRID_MODE
    );
    let mode80_writes: Vec<u32> = synth_bus
        .writes
        .iter()
        .filter(|&&(a, _)| a == mode_addr)
        .map(|&(_, v)| v)
        .collect();
    assert_eq!(mode80_writes, vec![0x0400_0000, 0x2400_0000]);
    assert_eq!(
        synth_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_SYNTH_GLOBAL_CAL_KICK)),
        0x1000_0000
    );
    // Verify chain 0 was gated to 0 at entry, between Step 1/2, and pre-VCO-cal, and ungated to 1 last
    let ch0_en_addr = PhyId::PhyA0_5gHi
        .iron2g_chain_reg(phy_regs::IRON2G_CH_SYNTH_EN, 0)
        .expect("ch0 en");
    let ch0_writes: Vec<u32> = synth_bus
        .writes
        .iter()
        .filter(|&&(a, _)| a == ch0_en_addr)
        .map(|&(_, v)| v)
        .collect();
    assert_eq!(ch0_writes, vec![0, 0, 0, 1]);
}

#[test]
fn rxdco_txlo_dpd_agc_caldb_address_math_and_controllers() {
    // RXDCO LUT address math: phyBase + 0x1e4000 + ch*0x8000 + tbl*0x400 + idx*4
    assert_eq!(
        RxdcoLut::entry_addr(PhyId::PhyA0_5gHi, 0, 0, 0),
        Ok(0x0c5e_4000)
    );
    assert_eq!(
        RxdcoLut::entry_addr(PhyId::PhyA0_5gHi, 3, 2, 16),
        Ok(0x0c40_0000 + 0x1e4000 + 3 * 0x8000 + 2 * 0x400 + 16 * 4)
    );
    assert_eq!(
        RxdcoLut::entry_addr(PhyId::PhyB_2g, 1, 4, 0),
        Err(RfCalError::InvalidRxdcoLutIndex {
            table_idx: 4,
            gain_idx: 0
        })
    );
    let packed = RxdcoLut::pack_iq(0x1ab, 0x0cd);
    assert_eq!(RxdcoLut::unpack_iq(packed), (0x1ab, 0x0cd));

    // DPD LUT address math: phyBase + 0x1b0190 + ch*0x4000 + type*0x600 + off*0x100 + idx*8
    assert_eq!(
        DpdController::lut_entry_addrs(PhyId::PhyA0_5gHi, 0, 0, 0, 0),
        Ok((0x0c5b_0190, 0x0c5b_0194))
    );
    assert_eq!(
        DpdController::lut_entry_addrs(PhyId::PhyA1_5gLo, 2, 1, 3, 5),
        Ok((
            0x0c60_0000 + 0x1b0190 + 2 * 0x4000 + 0x600 + 3 * 0x100 + 5 * 8,
            0x0c60_0000 + 0x1b0190 + 2 * 0x4000 + 0x600 + 3 * 0x100 + 5 * 8 + 4
        ))
    );
    assert_eq!(
        DpdController::lut_entry_addrs(PhyId::PhyA0_5gHi, 0, 0, 0, 32),
        Err(RfCalError::InvalidDpdLutIndex {
            table_type: 0,
            table_offset: 0,
            entry_idx: 32
        })
    );

    // DPD training status decoding (`+0x1a1a78`)
    let raw_dpd_st = (1 << 18) | (240 << 10) | (42 << 3) | (1 << 2);
    let st = DpdTrainStatus::decode(raw_dpd_st);
    assert!(st.agc2_size);
    assert_eq!(st.agc2_pwr_db, -16);
    assert_eq!(st.rx_gain_idx, 42);
    assert!(st.training_active);
    assert!(!st.training_incomplete);

    // TXLO/IQ register addresses & write
    let txlo_addrs = TxLoIqCoeffs::chain_reg_addrs(PhyId::PhyA0_5gHi, 2).expect("ch2 txlo");
    assert_eq!(
        txlo_addrs,
        [0x0c5b_b2a8, 0x0c5b_b2b0, 0x0c5b_b2b8, 0x0c5b_b2c0]
    );

    // AGC RSSI threshold packing
    let rssi_word = AgcAniController::pack_rssi_thresholds([-82, -80, -78, -75]);
    assert_eq!(
        AgcAniController::unpack_rssi_thresholds(rssi_word),
        [-82, -80, -78, -75]
    );

    // CalHwTrigger timeout behavior (clears DO_CALIBRATE bit on timeout)
    let mut stuck_bus = MockRfMmio::new();
    stuck_bus.cal_clear_after_reads = None;
    assert_eq!(
        CalHwTrigger::trigger_and_poll(&mut stuck_bus, PhyId::PhyA0_5gHi, 0x0f, 0, 4),
        Err(RfCalError::CalTimeout { polls: 4 })
    );
    assert_eq!(
        stuck_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_CAL_CTRL))
            & phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT,
        0
    );

    // CALDB XOR16 checksum update & verification (`0xd8`-byte header)
    let mut caldb = vec![0u8; CALDB_PHY_DESC_STRIDE * 2];
    let caldb_len = caldb.len() as u32;
    caldb[0..4].copy_from_slice(&0x0002_0001u32.to_le_bytes());
    caldb[4..8].copy_from_slice(&caldb_len.to_le_bytes());
    caldb[16] = 0x5a;
    caldb[37] = 0xa5;
    let cksum = CalDbHeader::update_checksum_in_place(&mut caldb).expect("update CALDB checksum");
    let hdr = CalDbHeader::parse_and_verify(&caldb).expect("verify CALDB checksum");
    assert_eq!(hdr.magic_ver, 0x0002_0001);
    assert_eq!(hdr.checksum16, cksum);
    assert_eq!(hdr.computed_xor16, BDF_XOR16_EXPECTED);
    assert_eq!(
        u16::from_le_bytes([
            caldb[CALDB_CHECKSUM_OFFSET],
            caldb[CALDB_CHECKSUM_OFFSET + 1]
        ]),
        cksum
    );

    // Corrupt a byte -> verify rejection
    caldb[20] ^= 0x01;
    assert!(matches!(
        CalDbHeader::parse_and_verify(&caldb),
        Err(RfCalError::CalDbInvalid { .. })
    ));

    // CalMask sanity
    assert!(CalMask::MINIMAL_BRINGUP.contains(CalMask::RXDCO));
    assert!(CalMask::MINIMAL_BRINGUP.contains(CalMask::NF));
    assert!(!CalMask::MINIMAL_BRINGUP.contains(CalMask::COMB_IQ));
}

#[test]
fn real_ipq8074_bdf_to_tpc_and_minimal_rf_bringup() {
    let board_dir = workspace_root()
        .join("unpacked")
        .join("IPQ8074")
        .join("hw2.0")
        .join("board");

    let qnap_bytes = fs::read(board_dir.join("006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin"))
        .expect("read board-id=658 BDF");
    let yuncore_bytes = fs::read(
        board_dir.join("010_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=255,variant=Yuncore-AX880.bin"),
    )
    .expect("read Yuncore-AX880 BDF");

    let qnap_bdf = BdfImage::parse(&qnap_bytes).expect("parse board-id=658");
    let yuncore_bdf = BdfImage::parse(&yuncore_bytes).expect("parse Yuncore-AX880");

    // Verify BDF Sec 2/12/13/20 extraction reflects real board differences (0x6c vs 0x50 target power)
    let p_qnap_5g = BdfTpcAgcParams::from_bdf(&qnap_bdf, PhyId::PhyA0_5gHi).expect("qnap 5G");
    let p_qnap_2g = BdfTpcAgcParams::from_bdf(&qnap_bdf, PhyId::PhyB_2g).expect("qnap 2G");
    let p_yuncore = BdfTpcAgcParams::from_bdf(&yuncore_bdf, PhyId::PhyA0_5gHi).expect("yuncore");

    assert_eq!(p_qnap_5g.bdf_tx_chain_mask, 0x0f);
    assert_eq!(p_qnap_2g.bdf_tx_chain_mask, 0x03);
    assert_eq!(p_qnap_5g.target_power_qdbm, 0x6c); // 27.0 dBm
    assert_eq!(p_yuncore.target_power_qdbm, 0x50); // 20.0 dBm
    assert!(p_qnap_5g.effective_power_qdbm > p_yuncore.effective_power_qdbm);
    assert_ne!(p_qnap_5g.rx_gain_lna_cal_0, 0);

    // End-to-end minimal RF bring-up on mock MMIO bus for 5 GHz (PHYA0) with real BDF
    let mut bus = MockRfMmio::new();
    bus.seed(
        PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID),
        0x1505_0210,
    );
    bus.seed(
        PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_NFCAL_MEASURED),
        0x0000_01a4,
    );
    // Pre-set DPD enable bit to confirm minimal bring-up explicitly clears/bypasses it.
    for ch in 0..4u8 {
        let reg = PhyId::PhyA0_5gHi
            .phyrf_chain_reg(phy_regs::PHYRF_CH_PAPRD_CTRL_L, ch)
            .expect("dpd ctrl");
        bus.seed(reg, 0x0000_0001);
    }

    let report =
        bring_up_phy_rf_minimal(&mut bus, PhyId::PhyA0_5gHi, 5180, 80, 0x0f, Some(&qnap_bdf))
            .expect("minimal 5G RF bring-up succeeds");
    assert_eq!(report.chip_id.major_ver, 2);
    assert_eq!(report.pll.pri_chan_idx, 36);
    assert_eq!(report.tpc_agc.target_power_qdbm, 0x6c);
    assert_eq!(report.rxdco_cal_polls, 1);
    assert_eq!(report.latched_nf, 0x0000_01a4);

    // Confirm DPD bypassed on all 4 chains, OLPC enabled, CLPC disabled, NF latched
    for ch in 0..4u8 {
        let reg = PhyId::PhyA0_5gHi
            .phyrf_chain_reg(phy_regs::PHYRF_CH_PAPRD_CTRL_L, ch)
            .expect("dpd ctrl");
        assert_eq!(bus.get(reg) & DpdController::DPD_ENABLE_BIT, 0);
    }
    assert_ne!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L))
            & TpcOlpcController::OLPC_MODE_BIT,
        0
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_TPC_CLPC_CTRL))
            & TpcOlpcController::CLPC_EN_BIT,
        0
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_NFCAL_LOAD)),
        0x0000_01a4
    );

    // End-to-end minimal RF bring-up for 2.4 GHz (PHYB) without BDF (conservative defaults)
    let mut bus_2g = MockRfMmio::new();
    bus_2g.seed(
        PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID),
        0x1502_0210,
    );
    let rep_2g = bring_up_phy_rf_minimal(&mut bus_2g, PhyId::PhyB_2g, 2437, 20, 0x03, None)
        .expect("minimal 2.4G RF bring-up succeeds");
    assert_eq!(rep_2g.pll.pri_chan_idx, 6);
    assert_eq!(rep_2g.tpc_agc.effective_power_qdbm, 56); // 14.0 dBm conservative default
}

#[test]
fn phyb_programs_ordered_chain_zero_measurements_before_unmute() {
    use ath11k_wcss_hw::bdf::BdfSectionId;
    use ath11k_wcss_hw::rf_cal::{enable_single_chain_tx_with_glut, TxGlut2g};

    let path = workspace_root()
        .join("unpacked/IPQ8074/hw2.0/board/006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin");
    let mut bytes = fs::read(path).expect("read IPQ8074 board");
    let bdf = BdfImage::parse(&bytes).unwrap();
    let phy = PhyId::PhyB_2g;
    let params = BdfTpcAgcParams::from_bdf(&bdf, phy).unwrap();
    let curve = TxGlut2g::from_bdf(&bdf).unwrap();
    let mut bus = MockRfMmio::new();
    bus.seed(phy.reg(0x1a0170), 1 << 19);
    bus.seed(phy.reg(0x1b2530), 0x1234);

    let report = enable_single_chain_tx_with_glut(&mut bus, phy, params, 80, Some((&curve, 2412)))
        .expect("arm 2 GHz");
    assert_eq!(report.target_power_qdbm, MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    assert_eq!(bus.get(phy.reg(0x1a0558)), (32 << 17) | (1 << 16) | 218);
    assert_eq!(bus.get(phy.reg(0x1a0590)), (2 << 17) | (1 << 16) | 0x1ef);
    assert_eq!(bus.get(phy.reg(0x1a0598)), 0);
    assert_eq!(bus.get(phy.reg(0x1a0170)) & (1 << 19), 0);
    assert_eq!(bus.get(phy.reg(0x1b2530)), 0x1234);
    for pair in 0..4 {
        assert_eq!(bus.get(phy.reg(0x1a01a8 + pair * 16)), 0x0202_0202);
        assert_eq!(bus.get(phy.reg(0x1a01b0 + pair * 16)), 0x0505_0505);
    }
    let position = |reg, value| {
        bus.writes
            .iter()
            .position(|&write| write == (phy.reg(reg), value))
            .unwrap()
    };
    assert!(position(0x118dc0, 0x8a78_4e25) < position(phy_regs::PHYRF_PAPRD_ABORT_CTRL, 0));

    enable_single_chain_tx_with_glut(&mut bus, phy, params, 40, Some((&curve, 2472))).unwrap();
    assert_eq!(bus.get(phy.reg(0x1a0558)), (31 << 17) | (1 << 16) | 217);
    assert!(
        enable_single_chain_tx_with_glut(&mut bus, phy, params, 40, Some((&curve, 5180))).is_err()
    );
    assert_eq!(
        bus.get(phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        phy_regs::PHYRF_PA_MUTE_BIT
    );

    let section = bdf.section_by_kind(BdfSectionId::CalPierData).unwrap();
    let first_gain = section.offset + 8 + 16;
    bytes[first_gain] = 0xff;
    let invalid = BdfImage::parse_unchecked_checksum(&bytes).unwrap();
    assert!(TxGlut2g::from_bdf(&invalid).is_none());
}

#[test]
fn dbs_safe_wake_rx_only_and_1chain_tx_sequences() {
    let mut bus = MockRfMmio::new();
    bus.seed(
        rfa_clk_regs::WCMN_PHY_SW_RESET,
        rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT | rfa_clk_regs::WCMN_PHYA_SBS_MODE_BIT,
    );
    bus.seed(
        PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID),
        0x4005_0510,
    );
    bus.seed(
        PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
        1 << 14,
    );
    bus.seed(
        PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_NFCAL_MEASURED),
        0x0000_ffa0,
    );

    // 1. `dbs_safe_rfa_wake` on PHYA0 clears ONLY WCMN bit[0]|bit[3] (NEVER bit[1] PHYA1!),
    //    enables 4-chain +0x1b3230/+0x1b3250=1 (matching `rfBootSeq_tix 0x4b3b78f8` &
    //    `rfaConfig_tix 0x4b3b80c8`), writes 5G link regs + DBS lane mux, and NEVER sets +0x1d430c bit[16].
    bus.seed(
        rfa_clk_regs::WCMN_PHY_SW_RESET,
        rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT
            | rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT
            | rfa_clk_regs::WCMN_PHYA_SBS_MODE_BIT,
    );
    dbs_safe_rfa_wake(&mut bus, PhyId::PhyA0_5gHi);
    assert_eq!(
        bus.get(rfa_clk_regs::WCMN_PHY_SW_RESET),
        rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT,
        "dbs_safe_rfa_wake(PhyA0) must preserve WCMN bit[1] (PHYA1 reset)"
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT)),
        1
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_LINK_CFG_2)),
        0x1108_c000
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_LANE_EN)),
        0x00e0_0000
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_BRIDGE_FRAME_CTRL)),
        0x03c0_0004
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_DBS_LANE_MUX_3)),
        0x0012_2203
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_WL_RFA_CTRL)) & (1 << 16),
        0
    );

    // 2. `bring_up_phy_rx_only` tunes PLL + RXTD support INI + `phySetRxChainMask` (`+0x1a007c`,
    //    `+0x1282d8/e0 = 0x0f`) + IRON2G RX FE BW + RXDCO + `phy_dev_NFCal` while keeping TX PA muted
    //    and NEVER writing M3 `PCSS_PDMEM` (`+0x0000..+0x7ffff`)!
    let rx_rep = bring_up_phy_rx_only(&mut bus, PhyId::PhyA0_5gHi, 5180, 20, 0x0f, None)
        .expect("PHYA0 RX-only bring-up");
    assert_eq!(rx_rep.chip_id.raw, 0x4005_0510);
    assert_eq!(rx_rep.pll.pri_chan_idx, 36);
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_EDCCA_THR_1)),
        0x002d_0035
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_EDCCA_THR_2)),
        0x09c4_002a
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_CH_RX_FE_BW)),
        phy_regs::IRON2G_RX_FE_BW_20M
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_RX_CHAIN_MASK)) & 0x000f_0000,
        0x000f_0000,
        "bring_up_phy_rx_only must program active RX chain mask into PHYRF_RX_CHAIN_MASK (+0x1a007c)"
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK)),
        0x0f
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A)),
        0x0f
    );
    assert_eq!(bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHY_BB_ID_CFG)), 0);
    assert_eq!(bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHY_BB_RX_EN)), 0);
    assert_eq!(bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHY_BB_ACTIVE_0)), 0);
    assert_eq!(bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHY_BB_ACTIVE_1)), 0);
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        1 << 14,
        "RX-only bring-up must NEVER clear PHYRF+0x1a1b4c TX PA mute"
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_CLK_PATH_EN)),
        0
    );

    // 3. `enable_single_chain_calibrated_tx` clamps power <= 40 qdBm (10 dBm) and arms chain 0 only!
    let tx_rep = enable_single_chain_calibrated_tx(&mut bus, PhyId::PhyA0_5gHi, None, 80)
        .expect("single-chain low-power TX arm");
    assert_eq!(tx_rep.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert_eq!(tx_rep.target_power_qdbm, MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    assert_eq!(
        (bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_CHAINMASK_CTRL)) >> 16) & 0x0f,
        u32::from(SINGLE_CHAIN_0_MASK)
    );
    assert_eq!(
        bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0
    );

    // 4. HK09 coupled 5 GHz (`PHYA0` digital master + `PHYA1` physical QCN5054 slave) 1-chain TX
    //    arm skips raw `DO_CALIBRATE` on `PHYA1`, clamps power <= 10 dBm, holds BOTH `PHYA0` &
    //    `PHYA1` aborted during setup, and clears `PHYA0` digital TX abort strictly after `PHYA1`.
    let mut hk09_bus = MockRfMmio::new();
    let hk09_rep =
        ath11k_wcss_hw::rf_cal::enable_hk09_5g_1chain_calibrated_tx(&mut hk09_bus, None, 80)
            .expect("HK09 coupled 5 GHz 1-chain TX arm");
    assert_eq!(hk09_rep.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert_eq!(hk09_rep.target_power_qdbm, MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    assert_eq!(hk09_rep.cal_polls, 0);
    assert_eq!(
        hk09_bus.get(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_CAL_CTRL)),
        0,
        "PHYA1 must NOT assert raw DO_CALIBRATE during Stage C TX arm (protects 5G RX_CLEAR)"
    );
    assert_eq!(
        hk09_bus.get(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0,
        "Slave PHYA1 must unmute PA after table setup"
    );
    assert_eq!(
        hk09_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0,
        "Master PHYA0 digital TX abort bit[14] must clear strictly last (no RFIC on PHYA0)"
    );
    ath11k_wcss_hw::rf_cal::mute_tx_pa_coupled(&mut hk09_bus, PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo);
    assert_eq!(
        hk09_bus.get(PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        phy_regs::PHYRF_PA_MUTE_BIT
    );
    assert_eq!(
        hk09_bus.get(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        phy_regs::PHYRF_PA_MUTE_BIT
    );
}

#[test]
fn phyb_2g_ofdm_tx_ini_and_txtd_setup_tables_are_loaded_only_in_tx_arm() {
    // 1. Passive RX bring-up on PHYB must NEVER write TXTD (+0x088xxx), TXFD (+0x118xxx),
    //    or TXFD_MAC (+0x0e8xxx) baseband TX tables.
    let mut rx_bus = MockRfMmio::new();
    rx_bus.write32(
        PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID),
        0x4005_0200,
    );
    rx_bus.write32(
        PhyId::PhyB_2g.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL),
        phy_regs::PHYRF_PA_MUTE_BIT,
    );
    rx_bus.write32(PhyId::PhyB_2g.reg(phy_regs::PHYRF_CAL_CTRL), 0);
    bring_up_phy_rx_only(&mut rx_bus, PhyId::PhyB_2g, 2412, 20, 0x0f, None)
        .expect("PHYB RX-only bring-up");
    assert_eq!(rx_bus.get(PhyId::PhyB_2g.reg(0x0008_8064)), 0);
    assert_eq!(rx_bus.get(PhyId::PhyB_2g.reg(0x0011_8df8)), 0);
    assert_eq!(rx_bus.get(PhyId::PhyB_2g.reg(0x000e_8428)), 0);
    assert_eq!(
        rx_bus.get(PhyId::PhyB_2g.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        phy_regs::PHYRF_PA_MUTE_BIT
    );

    // 2. Opt-in calibrated 1-chain TX arm on PHYB loads all 4 digital OFDM/HT20 TX INI blocks
    //    (`BB_INIT_0 desc[3..=5]`, `BB_MODE desc[3]` col 0) plus `txtd_setup` 2.4 GHz delay
    //    (`+0x088068..+0x088084`) and tone-notch mask (`+0x118e68..+0x118ea4`), while strictly
    //    preserving 1-chain <= 10 dBm caps.
    let mut tx_bus = MockRfMmio::new();
    let rep = enable_single_chain_calibrated_tx(&mut tx_bus, PhyId::PhyB_2g, None, 80)
        .expect("PHYB 1-chain calibrated TX arm");
    assert_eq!(rep.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert_eq!(rep.target_power_qdbm, MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    // BB_INIT_0 desc[3] TXTD control & OFDM interpolator FIR
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0008_8064)), 0x0000_0400);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0008_8498)), 0x001c_03fa);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0008_813c)), 0x0ff9_c0c1);
    // BB_INIT_0 desc[4] TXFD baseband control
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0011_8df8)), 0x0004_3f14);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0011_8e14)), 0x0100_0001);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0011_8eac)), 0x0000_0500);
    // BB_INIT_0 desc[5] TXFD_MAC mapper & BB_MODE desc[3] 2G col 0 tone LUT
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x000e_8068)), 0x0006_5900);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x000e_8428)), 0xf000_0000);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x000e_8424)), 0x0000_c5e5);
    // txtd_setup 2G delay words & TXFD tone-notch mask
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0008_8068)), 0x4646_484b);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0008_8084)), 0x3636_3636);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0011_8e68)), 0xeeee_eeee);
    assert_eq!(tx_bus.get(PhyId::PhyB_2g.reg(0x0011_8ea4)), 0x0000_0001);
    assert_eq!(
        tx_bus.get(PhyId::PhyB_2g.reg(phy_regs::TXTD_CHAINMASK_CTRL)),
        u32::from(SINGLE_CHAIN_0_MASK) << 16
    );
    assert_eq!(
        tx_bus.get(PhyId::PhyB_2g.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0
    );

    // 3. 5 GHz PHYA0 uses col 2 of BB_MODE desc[3] and zeroes the 2G TXFD tone-notch mask.
    let mut tx5_bus = MockRfMmio::new();
    enable_single_chain_calibrated_tx(&mut tx5_bus, PhyId::PhyA0_5gHi, None, 40)
        .expect("PHYA0 1-chain calibrated TX arm");
    assert_eq!(tx5_bus.get(PhyId::PhyA0_5gHi.reg(0x000e_8428)), 0x3333_3300);
    assert_eq!(tx5_bus.get(PhyId::PhyA0_5gHi.reg(0x000e_8424)), 0x0061_8c13);
    assert_eq!(tx5_bus.get(PhyId::PhyA0_5gHi.reg(0x0011_8e68)), 0);
}

#[test]
fn wave_3b1_2g_2chain_bdf_txglut_and_14dbm_cap() {
    use ath11k_wcss_hw::bdf::BdfImage;
    use ath11k_wcss_hw::rf_cal::{
        enable_2g_2chain_calibrated_tx_with_glut, BdfTpcAgcParams, TxGlut2g,
        MAX_SAFE_2CHAIN_TX_POWER_QDBM, TWO_CHAIN_01_MASK,
    };

    // Load real HK09 BDF 658 if unpacked in the repo (verifies all 4 chains' Section 8 curves).
    let bdf_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../unpacked/IPQ8074/hw2.0/board/006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin",
    );
    let raw = std::fs::read(&bdf_path).expect("HK09 BDF 658 fixture must exist");
    let bdf = BdfImage::parse(&raw).expect("parse HK09 BDF 658");
    let glut = TxGlut2g::from_bdf(&bdf).expect("HK09 BDF 658 4-chain Section 8 TxGlut2g");
    let tpc_agc = BdfTpcAgcParams::from_bdf(&bdf, PhyId::PhyB_2g).expect("PHYB BDF TPC params");

    let mut bus = MockRfMmio::new();
    bus.write32(PhyId::PhyB_2g.reg(0x001a_01f0), 0x4433_2211);
    let rep = enable_2g_2chain_calibrated_tx_with_glut(&mut bus, tpc_agc, 120, Some((&glut, 2437)))
        .expect("PHYB 2x2 calibrated TX arm");
    assert_eq!(rep.tx_chain_mask, TWO_CHAIN_01_MASK);
    assert_eq!(
        rep.target_power_qdbm, MAX_SAFE_2CHAIN_TX_POWER_QDBM,
        "2-chain TX power must be hard-clamped to 56 qdBm (14.0 dBm)"
    );
    // Both chain 0 (+0x1a0558) and chain 1 (+0x1a05d8) GLUT banks programmed with valid bit[16].
    assert_ne!(bus.get(PhyId::PhyB_2g.reg(0x001a_0558)) & (1 << 16), 0);
    assert_ne!(bus.get(PhyId::PhyB_2g.reg(0x001a_05d8)) & (1 << 16), 0);
    // Chains 2 (+0x1a0658) & 3 (+0x1a06d8) must remain untouched for 0x03 mask.
    assert_eq!(bus.get(PhyId::PhyB_2g.reg(0x001a_0658)), 0);
    assert_eq!(bus.get(PhyId::PhyB_2g.reg(0x001a_06d8)), 0);
    // 0x001a_01f0 clears bytes 0 & 1 for chains 0 & 1 while preserving bytes 2 & 3.
    assert_eq!(bus.get(PhyId::PhyB_2g.reg(0x001a_01f0)), 0x4433_0000);
    // TXTD active chainmask = 0x03, broadcast restored to 0, DPD bypassed, PA released.
    assert_eq!(
        bus.get(PhyId::PhyB_2g.reg(phy_regs::TXTD_CHAINMASK_CTRL)),
        u32::from(TWO_CHAIN_01_MASK) << 16
    );
    assert_eq!(
        bus.get(PhyId::PhyB_2g.reg(phy_regs::IRON2G_CH_BROADCAST_MASK)),
        0
    );
    assert_eq!(
        bus.get(PhyId::PhyB_2g.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)),
        0
    );
    for ch in 0..4u8 {
        let paprd = PhyId::PhyB_2g
            .phyrf_chain_reg(phy_regs::PHYRF_CH_PAPRD_CTRL_L, ch)
            .unwrap();
        assert_eq!(
            bus.get(paprd) & 1,
            0,
            "DPD must stay bypassed on chain {ch}"
        );
    }
}

#[test]
fn wave_4a_5g_txglut5g_all_11_bdfs_and_hk09_1chain_tx() {
    use ath11k_wcss_hw::bdf::BdfImage;
    use ath11k_wcss_hw::rf_cal::{enable_hk09_5g_1chain_tx_with_glut, BdfTpcAgcParams, TxGlut5g};

    // 1. Verify ALL 11 unpacked IPQ8074 BDFs parse valid 4-chain Section 8 TxGlut5g curves.
    let board_dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../unpacked/IPQ8074/hw2.0/board");
    let mut parsed_count = 0usize;
    for entry in std::fs::read_dir(&board_dir).expect("read IPQ8074 board dir") {
        let path = entry.unwrap().path();
        if path.extension().and_then(|e| e.to_str()) != Some("bin") {
            continue;
        }
        let raw = std::fs::read(&path).unwrap();
        if raw.len() != ath11k_wcss_hw::bdf::IPQ8074_BDF_SIZE {
            continue;
        }
        let bdf = BdfImage::parse(&raw).expect("parse IPQ8074 BDF");
        let glut = TxGlut5g::from_bdf(&bdf)
            .unwrap_or_else(|| panic!("TxGlut5g must parse {}", path.display()));
        assert!(glut.pier_count() >= 6);
        parsed_count += 1;
    }
    assert_eq!(parsed_count, 11, "all 11 real IPQ8074 BDFs must parse");

    // 2. Verify HK09 BDF 658 coupled 5 GHz 1-chain <= 10 dBm TX arm with open-loop TxGlut5g.
    let bdf_path = board_dir.join("006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin");
    let raw = std::fs::read(&bdf_path).expect("HK09 BDF 658");
    let bdf = BdfImage::parse(&raw).expect("parse BDF 658");
    let glut5g = TxGlut5g::from_bdf(&bdf).expect("HK09 BDF 658 TxGlut5g");
    assert_eq!(glut5g.pier_count(), 15);
    assert_eq!(glut5g.frequencies()[0], 5180);
    assert_eq!(glut5g.frequencies()[14], 5825);
    let tpc_agc = BdfTpcAgcParams::from_bdf(&bdf, PhyId::PhyA1_5gLo).expect("PHYA1 BDF TPC params");

    let mut bus = MockRfMmio::new();
    bus.write32(PhyId::PhyA1_5gLo.reg(0x001a_01f0), 0x4433_2211);
    bus.write32(PhyId::PhyA1_5gLo.reg(0x001a_0170), 1 << 19);
    let rep = enable_hk09_5g_1chain_tx_with_glut(&mut bus, tpc_agc, 100, Some((&glut5g, 5180)))
        .expect("HK09 5G 1-chain calibrated TxGlut5g arm");
    assert_eq!(rep.tx_chain_mask, SINGLE_CHAIN_0_MASK);
    assert_eq!(rep.target_power_qdbm, MAX_SAFE_1CHAIN_TX_POWER_QDBM);
    assert_eq!(rep.cal_polls, 0);
    // Both PHYA0 (digital TX_ABORT gate; unpopulated RFA) and PHYA1 (physical QCN5054 PA)
    // are held muted during setup and released strictly last after TxGlut5g commit, then
    // re-muted atomically by `mute_tx_pa_coupled`.
    let a0_abort = PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL);
    let a1_abort = PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL);
    let a0_mute_pos = bus
        .writes
        .iter()
        .position(|&(a, v)| a == a0_abort && v == phy_regs::PHYRF_PA_MUTE_BIT)
        .expect("PHYA0 held in digital TX abort during setup");
    let a1_unmute_pos = bus
        .writes
        .iter()
        .position(|&(a, v)| a == a1_abort && v == 0)
        .expect("PHYA1 PA unmuted after GLUT commit");
    let a0_unmute_pos = bus
        .writes
        .iter()
        .position(|&(a, v)| a == a0_abort && v == 0)
        .expect("PHYA0 digital TX abort cleared strictly last");
    assert!(a0_mute_pos < a1_unmute_pos && a1_unmute_pos < a0_unmute_pos);
    assert_eq!(bus.get(a0_abort), 0);
    assert_eq!(bus.get(a1_abort), 0);
    // PHYA1 chain 0 GLUT bank (+0x1a0558) programmed with valid bit[16]; chains 1..3 untouched.
    assert_ne!(bus.get(PhyId::PhyA1_5gLo.reg(0x001a_0558)) & (1 << 16), 0);
    assert_eq!(bus.get(PhyId::PhyA1_5gLo.reg(0x001a_05d8)), 0);
    // Open-loop TxGlut5g clears force_clpc bit[19] in +0x1a0170 and clears byte 0 of +0x1a01f0.
    assert_eq!(bus.get(PhyId::PhyA1_5gLo.reg(0x001a_0170)) & (1 << 19), 0);
    assert_eq!(bus.get(PhyId::PhyA1_5gLo.reg(0x001a_01f0)), 0x4433_2200);
    assert_eq!(
        bus.get(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_CAL_CTRL)),
        0,
        "PHYA1 must skip raw DO_CALIBRATE"
    );
    // Coupled mute re-asserts PA_MUTE_BIT on BOTH PHYA0 and PHYA1.
    ath11k_wcss_hw::rf_cal::mute_tx_pa_coupled(&mut bus, PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo);
    assert_eq!(bus.get(a0_abort), phy_regs::PHYRF_PA_MUTE_BIT);
    assert_eq!(bus.get(a1_abort), phy_regs::PHYRF_PA_MUTE_BIT);
}

#[test]
fn wave_4b1a_hk09_5g_2chain_and_4chain_txglut5g_safety() {
    use ath11k_wcss_hw::bdf::BdfImage;
    use ath11k_wcss_hw::rf_cal::{
        enable_hk09_5g_2chain_tx_with_glut, enable_hk09_5g_4chain_tx_with_glut, BdfTpcAgcParams,
        TxGlut5g, COUPLED_5G_2CHAIN_45_MASK, COUPLED_5G_4CHAIN_47_MASK, FOUR_CHAIN_03_MASK,
        MAX_SAFE_2CHAIN_TX_POWER_QDBM, MAX_SAFE_4CHAIN_TX_POWER_QDBM, TWO_CHAIN_01_MASK,
    };

    assert_eq!(COUPLED_5G_2CHAIN_45_MASK, 0x30);
    assert_eq!(COUPLED_5G_4CHAIN_47_MASK, 0xf0);
    assert_eq!(FOUR_CHAIN_03_MASK, 0x0f);
    assert_eq!(MAX_SAFE_4CHAIN_TX_POWER_QDBM, 70);

    let bdf_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(
        "../../unpacked/IPQ8074/hw2.0/board/006_bdf_bus=ahb,qmi-chip-id=0,qmi-board-id=658.bin",
    );
    let raw = std::fs::read(&bdf_path).expect("HK09 BDF 658");
    let bdf = BdfImage::parse(&raw).expect("parse BDF 658");
    let glut5g = TxGlut5g::from_bdf(&bdf).expect("HK09 BDF 658 TxGlut5g");
    let tpc_agc = BdfTpcAgcParams::from_bdf(&bdf, PhyId::PhyA1_5gLo).expect("PHYA1 BDF TPC params");

    // 1. Wave 4B-1A coupled 5 GHz 2x2 (`0x30` = PHYA1 CH0+CH1 `0x03`, <= 14.0 dBm = 56 qdBm).
    let mut bus2 = MockRfMmio::new();
    bus2.write32(PhyId::PhyA1_5gLo.reg(0x001a_01f0), 0x4433_2211);
    bus2.write32(PhyId::PhyA1_5gLo.reg(0x001a_0170), 1 << 19);
    let rep2 = enable_hk09_5g_2chain_tx_with_glut(&mut bus2, tpc_agc, 120, Some((&glut5g, 5180)))
        .expect("HK09 5G 2-chain TxGlut5g arm");
    assert_eq!(rep2.tx_chain_mask, TWO_CHAIN_01_MASK);
    assert_eq!(
        rep2.target_power_qdbm, MAX_SAFE_2CHAIN_TX_POWER_QDBM,
        "5G 2x2 TX power must hard-clamp to 56 qdBm (14.0 dBm)"
    );
    assert_eq!(rep2.cal_polls, 0);

    // ZERO writes to unpopulated PHYA0 RFA (`0x0c5c_0000..0x0c60_0000`).
    assert!(
        bus2.writes
            .iter()
            .all(|&(addr, _)| !(0x0c5c_0000..0x0c60_0000).contains(&addr)),
        "PHYA0 RFA must NEVER be touched on HK09"
    );

    // PHYA1 CH0 (+0x1a0558) and CH1 (+0x1a05d8) GLUT banks programmed; CH2/CH3 untouched.
    assert_ne!(bus2.get(PhyId::PhyA1_5gLo.reg(0x001a_0558)) & (1 << 16), 0);
    assert_ne!(bus2.get(PhyId::PhyA1_5gLo.reg(0x001a_05d8)) & (1 << 16), 0);
    assert_eq!(bus2.get(PhyId::PhyA1_5gLo.reg(0x001a_0658)), 0);
    assert_eq!(bus2.get(PhyId::PhyA1_5gLo.reg(0x001a_06d8)), 0);
    assert_eq!(bus2.get(PhyId::PhyA1_5gLo.reg(0x001a_01f0)), 0x4433_0000);
    assert_eq!(bus2.get(PhyId::PhyA1_5gLo.reg(0x001a_0170)) & (1 << 19), 0);

    // Both PHYA0 & PHYA1 TXTD chainmask = 0x03, broadcast restored to 0, DPD bypassed on all 4 chains.
    assert_eq!(
        bus2.get(PhyId::PhyA0_5gHi.reg(phy_regs::TXTD_CHAINMASK_CTRL)),
        u32::from(TWO_CHAIN_01_MASK) << 16
    );
    assert_eq!(
        bus2.get(PhyId::PhyA1_5gLo.reg(phy_regs::TXTD_CHAINMASK_CTRL)),
        u32::from(TWO_CHAIN_01_MASK) << 16
    );
    let bcast_reg = PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_CH_BROADCAST_MASK);
    assert!(bus2
        .writes
        .iter()
        .any(|&(a, v)| a == bcast_reg && v == u32::from(TWO_CHAIN_01_MASK)));
    assert_eq!(bus2.get(bcast_reg), 0);
    for phy in [PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo] {
        for ch in 0..4u8 {
            let paprd = phy
                .phyrf_chain_reg(phy_regs::PHYRF_CH_PAPRD_CTRL_L, ch)
                .unwrap();
            assert_eq!(bus2.get(paprd) & 1, 0, "DPD must stay bypassed");
        }
    }

    // PHYA1 PA released strictly before PHYA0 digital TX abort clear, and mute_tx_pa_coupled re-mutes both.
    let a0_abort = PhyId::PhyA0_5gHi.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL);
    let a1_abort = PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL);
    let a1_unmute = bus2
        .writes
        .iter()
        .position(|&(a, v)| a == a1_abort && v == 0)
        .expect("PHYA1 PA unmuted");
    let a0_unmute = bus2
        .writes
        .iter()
        .position(|&(a, v)| a == a0_abort && v == 0)
        .expect("PHYA0 digital TX abort cleared last");
    assert!(a1_unmute < a0_unmute);
    ath11k_wcss_hw::rf_cal::mute_tx_pa_coupled(&mut bus2, PhyId::PhyA0_5gHi, PhyId::PhyA1_5gLo);
    assert_eq!(bus2.get(a0_abort), phy_regs::PHYRF_PA_MUTE_BIT);
    assert_eq!(bus2.get(a1_abort), phy_regs::PHYRF_PA_MUTE_BIT);

    // 2. Wave 4B-2 coupled 5 GHz 4x4 (`0xF0` = PHYA1 CH0..3 `0x0F`, <= 17.5 dBm = 70 qdBm).
    let mut bus4 = MockRfMmio::new();
    bus4.write32(PhyId::PhyA1_5gLo.reg(0x001a_01f0), 0x4433_2211);
    let rep4 = enable_hk09_5g_4chain_tx_with_glut(&mut bus4, tpc_agc, 120, Some((&glut5g, 5180)))
        .expect("HK09 5G 4-chain TxGlut5g arm");
    assert_eq!(rep4.tx_chain_mask, FOUR_CHAIN_03_MASK);
    assert_eq!(rep4.target_power_qdbm, MAX_SAFE_4CHAIN_TX_POWER_QDBM);
    assert!(bus4
        .writes
        .iter()
        .all(|&(addr, _)| !(0x0c5c_0000..0x0c60_0000).contains(&addr)));
    for off in [0x001a_0558u32, 0x001a_05d8, 0x001a_0658, 0x001a_06d8] {
        assert_ne!(bus4.get(PhyId::PhyA1_5gLo.reg(off)) & (1 << 16), 0);
    }
    assert_eq!(bus4.get(PhyId::PhyA1_5gLo.reg(0x001a_01f0)), 0);
}

#[test]
fn hk09_coupled_rx_chain_mask_20mhz_sets_full_rate_and_nfcal_sample_en() {
    let mut bus = MockRfMmio::new();
    let phya0 = PhyId::PhyA0_5gHi;
    let phya1 = PhyId::PhyA1_5gLo;
    bus.seed(phya0.reg(phy_regs::PCSS_GLOBAL_CONFIG_L), 0x0bdf);
    bus.seed(phya1.reg(phy_regs::PCSS_GLOBAL_CONFIG_L), 0x0bdf);

    ath11k_wcss_hw::rf_cal::apply_hk09_coupled_rx_chain_mask(&mut bus, 20, 0);

    // Full-rate clock bits[1:0] cleared on BOTH PHYA0 & PHYA1 even on 20 MHz NOHT!
    assert_eq!(bus.get(phya0.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)), 0x0bdc);
    assert_eq!(bus.get(phya1.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)), 0x0bdc);
    // RXTD_NFCAL_SAMPLE_EN programmed to `0x003f_fc06` on BOTH PHYA0 & PHYA1 on 20 MHz
    // (`0x013f_fc06` is 160 MHz only); SEC80 & PHYA1 active chain masks left untouched.
    assert_eq!(
        bus.get(phya0.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN)),
        0x003f_fc06
    );
    assert_eq!(
        bus.get(phya1.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN)),
        0x003f_fc06
    );
    assert_eq!(
        bus.get(phya0.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK)),
        0x0400_000f
    );
    assert_eq!(bus.get(phya1.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK)), 0);
    assert_eq!(
        bus.get(phya1.reg(phy_regs::DEMFRONT_RX_CHAIN_PRI20)) & 0x000f_0000,
        0
    );
    assert_eq!(bus.get(phya0.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN_SEC80)), 0);
    // Coupled XBAR on PHYA0 (+0x1a0138/+0x1a0140) and slave forwarding on PHYA1 (+0x1a0060).
    assert_eq!(
        bus.get(phya0.reg(phy_regs::PHYRF_CHAIN_ADC_MAP)),
        0x0068_8fac
    );
    assert_eq!(
        bus.get(phya0.reg(phy_regs::PHYRF_RX_CHAIN_RF_MAP)),
        0x0068_8fac << 1
    );
    assert_eq!(
        bus.get(phya1.reg(phy_regs::PHYRF_COUPLED_SLAVE_CTRL)),
        0x000c_0002
    );

    // 5 GHz 20 MHz BB_MODE (col 2), RXTD_BAND_MODE_CTRL (`0x150`), RFA_5G_COMMON (col 2 = 20 MHz),
    // and TXFD BB_MODE desc[2] checks.
    let mut bw20_bus = MockRfMmio::new();
    ath11k_wcss_hw::rf_cal::apply_phya_5g_rx_bb_ini_for_bw(&mut bw20_bus, phya0, 20);
    assert_eq!(
        bw20_bus.get(phya0.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)),
        0x0000_09c0
    );
    assert_eq!(
        bw20_bus.get(phya0.reg(phy_regs::RXTD_BAND_MODE_CTRL)),
        0x0000_0150
    );
    assert_eq!(bw20_bus.get(phya0.reg(0x001a_0068)), 0x0012_0002);
    assert_eq!(bw20_bus.get(phya0.reg(0x001a_0088)), 0x0000_01ff);
    assert_eq!(bw20_bus.get(phya0.reg(0x0012_211c)), 0x0001_0000);
    assert_eq!(
        bw20_bus.get(phya0.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN_SEC80)),
        0
    );
    // 5 GHz `phySetRxfePerNrx` (`0x4b375980..0x4b375b04`): keep `+0x128308` at `BB_INIT_0` (`0xca`,
    // NOT 2.4G's `0xc1`) and program `+0x1281bc` `[26:18]=0xe6, [17:9]=0x80, [8:0]=0x46`.
    assert_eq!(
        bw20_bus.get(phya0.reg(phy_regs::RXTD_RXFE_NRX_GAIN)),
        0x7c00_00ca
    );
    assert_eq!(
        bw20_bus.get(phya0.reg(phy_regs::RXTD_AGC_CCA_TIMING)),
        (0xe6u32 << 18) | (0x80u32 << 9) | 0x46u32
    );
    ath11k_wcss_hw::rf_cal::apply_phya1_5g_160_rx_rfa_ini(&mut bw20_bus, 20);
    assert_eq!(bw20_bus.get(phya1.reg(0x001d_6140)), 0xe60e_8000);
    assert_eq!(
        bw20_bus.get(phya1.reg(phy_regs::IRON2G_CH_RX_FE_BW)),
        phy_regs::IRON2G_5G_RX_FE_BW_20M
    );
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_0400)), 0x0491_0000);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_0404)), 0x4491_0000);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_040c)), 0x4bc3_9c80);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_0464)), 0x2222_4000);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_0468)), 0x4400_0000);
    // Verify `0x1e0080`/`0x1e0084` are written AFTER the last RX Gain LUT SRAM word (`0x1e55fc`).
    let last_lut_pos = bw20_bus
        .writes
        .iter()
        .rposition(|(a, _)| *a == phya1.reg(phy_regs::IRON2G_CH_RXGAIN_20M_LUT_BASE + 383 * 4))
        .expect("RX Gain LUT must be written");
    let gain_ctrl_pos = bw20_bus
        .writes
        .iter()
        .rposition(|(a, v)| *a == phya1.reg(phy_regs::IRON2G_CH_RX_GAIN_CTRL) && *v == 0xbff4_0000)
        .expect("0x1e0084 = 0xbff4_0000 must be written");
    assert!(gain_ctrl_pos > last_lut_pos);
    // Verify 40M/80M/160M 5 GHz `RFA_5G_FE` columns (`0xc040_0000` / `0xd040_0000`).
    let mut bw40_bus = MockRfMmio::new();
    ath11k_wcss_hw::rf_cal::apply_phya1_5g_160_rx_rfa_ini(&mut bw40_bus, 40);
    assert_eq!(
        bw40_bus.get(phya1.reg(phy_regs::IRON2G_CH_RX_FE_BW)),
        phy_regs::IRON2G_5G_RX_FE_BW_40M
    );
    let mut bw80_bus = MockRfMmio::new();
    ath11k_wcss_hw::rf_cal::apply_phya1_5g_160_rx_rfa_ini(&mut bw80_bus, 80);
    assert_eq!(
        bw80_bus.get(phya1.reg(phy_regs::IRON2G_CH_RX_FE_BW)),
        phy_regs::IRON2G_5G_RX_FE_BW_80M
    );
    ath11k_wcss_hw::rf_cal::apply_txfd_tx_ini(&mut bw20_bus, phya0);
    assert_eq!(bw20_bus.get(phya0.reg(0x0011_8dc0)), 0xbea5_6b33);
    assert_eq!(bw20_bus.get(phya0.reg(0x0011_8dbc)), 0x1306_0100);
    // Verify 5 GHz calibrated TX seeds `TPC_GEN_CTRL` and programs all 48 5G-only TX RFA regs.
    let rep_5g = ath11k_wcss_hw::rf_cal::enable_hk09_5g_1chain_tx_with_glut(
        &mut bw20_bus,
        BdfTpcAgcParams::conservative_defaults(0x01),
        40,
        None,
    )
    .expect("5G 1-chain TX arm must succeed");
    assert_eq!(rep_5g.target_power_qdbm, 40);
    assert_eq!(
        bw20_bus.get(phya0.reg(phy_regs::PHYRF_TPC_GEN_CTRL_L)),
        0x0543_9f00
    );
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_1180)), 0x7410_624b);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_119c)), 0xb413_f04a);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_11c0)), 0x9e00_0000);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_11dc)), 0x0000_0000);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_1480)), 0x0006_0000);
    assert_eq!(bw20_bus.get(phya1.reg(0x001e_14fc)), 0x00ff_0000);

    // Full 5 GHz 20 MHz HK09 bring-up: verify `0xf000_2424` synth chan cfg (SYNTH0 lock),
    // `PHYA0`+`PHYA1` `apply_rfa_support_rx_ini` + `phyReset` tail EDCCA (`0x0007_c013`,
    // `0x209c_402a`), zero `PHYA0` RFA writes, `PHYA1 + 0x1284b8 = 0x003f_fc06`, and
    // `PHYA0`-first NFCal latch in 0.5 dBm Q9.1 units (`-120.0..=-60.0 dBm` = `-240..=-120`
    // half-dBm; nominal `-95.0 dBm = 0x0342`).
    let mut hk20_bus = MockRfMmio::new();
    hk20_bus.seed(rfa_clk_regs::WCMN_PHY_SW_RESET, 0);
    hk20_bus.seed(phya1.reg(phy_regs::IRON2G_RFA_CHIP_ID), 0x1505_0210);
    hk20_bus.seed(phya0.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED), 0x0346); // -93.0 dBm (-186 half-dBm) on PHYA0
    hk20_bus.seed(phya1.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED), 0x0010); // bogus +8.0 dBm on PHYA1
    let hk20_rep = ath11k_wcss_hw::rf_cal::bring_up_hk09_5g_phya1_rx_only_on_channel(
        &mut hk20_bus,
        5180,
        20,
        0,
        0x0f,
        BdfTpcAgcParams::conservative_defaults(0x0f),
    )
    .expect("HK09 5G 20 MHz bring-up");
    assert_eq!(hk20_rep.pll.reg_synth_chan_cfg, 0xf000_2424);
    assert_eq!(
        hk20_bus.get(phya1.reg(phy_regs::IRON2G_SYNTH_CHAN_CFG)),
        0xf000_2424
    );
    assert_eq!(
        hk20_bus.get(phya0.reg(phy_regs::RXTD_EDCCA_THR_0)),
        0x0007_c013
    );
    assert_eq!(
        hk20_bus.get(phya1.reg(phy_regs::RXTD_EDCCA_THR_0)),
        0x0007_c013
    );
    assert_eq!(
        hk20_bus.get(phya0.reg(phy_regs::RXTD_EDCCA_THR_2)),
        0x209c_402a
    );
    assert_eq!(
        hk20_bus.get(phya1.reg(phy_regs::RXTD_EDCCA_THR_2)),
        0x209c_402a
    );
    assert_eq!(
        hk20_bus.get(phya0.reg(phy_regs::PHYRF_CH_RFA_SUPPORT_LANE)),
        phy_regs::PHYRF_CH_RFA_SUPPORT_LANE_VAL
    );
    assert_eq!(
        hk20_bus.get(phya1.reg(phy_regs::RXTD_NFCAL_SAMPLE_EN)),
        0x003f_fc06
    );
    assert_eq!(hk20_rep.latched_nf, 0x0346);
    // Out-of-range cold-reset (`0x039c` = -50.0 dBm) falls back to nominal `-95.0 dBm` (`0x0342`).
    let mut nf_fb_bus = MockRfMmio::new();
    nf_fb_bus.seed(phya0.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED), 0x039c);
    nf_fb_bus.seed(phya1.reg(phy_regs::RXTD_CH0_NFCAL_MEASURED), 0x039c);
    let (_, _, fb_nf10) =
        AgcAniController::trigger_and_latch_nf_cal_coupled(&mut nf_fb_bus, phya0, phya1, 10);
    assert_eq!(fb_nf10, 0x0342);
    // Zero `PHYA0` RFA writes (`0x0c5c_0000..0x0c60_0000`).
    assert!(
        !hk20_bus
            .writes
            .iter()
            .any(|&(a, _)| (0x0c5c_0000..0x0c60_0000).contains(&a)),
        "PHYA0 has no RFIC populated and must receive zero RFA writes"
    );
}
