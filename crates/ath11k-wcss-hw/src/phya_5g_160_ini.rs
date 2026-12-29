//! Strictly Zero-PA 5 GHz 160 MHz (`PHYA0` `0x0c40_0000` + `PHYA1` `0x0c60_0000`, QCN5054)
//! Passive-RX Baseband & RFA INI register tables extracted directly from stock IPQ8074 hw2.0
//! `q6_fw.elf` (`phyRegIni` `0x4b373f70`, `BB_MODE` `0x4b4f4db0 col=5`, `rfaConfig` `0x4b3a34f0`,
//! `RFA_5G_COLD_v210` `0x4b4e89f8`, `RFA_5G_COMMON` `0x4b4eb0f0 col=4`, `POST_SYNTH_5G`
//! `0x4b4ee0c0`/`0x4b4ee180`), plus opt-in Stage 2B single-chain calibrated TX PA ramp/bias tables.
//!
//! ## Safety Invariants (Zero-PA RX Mode)
//! - Every Baseband offset is `>= 0x0008_0000` (`WFAX_PCSS_GLOBAL_CONFIG_L`): **ZERO** `PCSS_PDMEM`
//!   (`+0x000000..+0x07ffff`) writes.
//! - **ZERO** `WMAC2` (`0x0cb0_0000`) accesses.
//! - **ZERO** `TXTD` (`+0x088xxx`), **ZERO** `TXFD` (`+0x0exxx`/`+0x11xxxx`),
//!   **ZERO** `PHYRF + 0x1a0148` (`TPC_GEN_CTRL`), **ZERO** `PHYRF + 0x1a1b4c` clear in RX tables.
//! - All QCN5054 RFA tables (`+0x1d4xxx..+0x1fxxxx`) MUST be written **EXCLUSIVELY to `PHYA1`**
//!   (`0x0c60_0000`) on HK09 (`BDF[+0x3a] == 0x92`), NEVER to `PHYA0`.

/// Stock `BB_INIT_0` (`0x4b4f4148`, shared cold RX-only subset) applied to BOTH `PHYA0` & `PHYA1`.
/// Strictly omits `+0x1a0148` (`TPC_GEN_CTRL`), `TXTD`, and `TXFD` for Zero-PA RX safety.
pub const PHYA_5G_BB_INIT_RX_ONLY: &[(u32, u32)] = crate::phyb_2g_rx_ini::PHYB_2G_BB_INIT_RX_ONLY;

/// Stock `BB_MODE` (`0x4b4f4db0`, **col 2 = 5 GHz 20 MHz**) RX-only subset (`PCSS_GLOBAL_CONFIG_L`,
/// `RXTD`, `PHYRF`, `ROBE`). Applied to BOTH `PHYA0` (`0x0c40_0000`) and `PHYA1` (`0x0c60_0000`).
pub const PHYA_5G_BB_MODE_20M_RX_ONLY: &[(u32, u32)] = &[
    (0x080000, 0x0000_09c0), // WFAX_PCSS_GLOBAL_CONFIG_L (5 GHz 20 MHz mode)
    (0x1281ac, 0x0004_0508), // RXTD_DET_CTRL
    (0x12828c, 0x0018_0000), // RXTD_BW_CTRL (20 MHz)
    (0x128040, 0x0000_0000), // RXTD_GLOBAL_CTRL (bit[8]=0 => 5 GHz band)
    (0x128078, 0x01cf_ffff), // RXTD_SYNC_CTRL
    (0x1280a8, 0x0793_b9ec), // RXTD_DCO_CTRL (20 MHz DCO tracking BW)
    (0x1280c8, 0x1202_0020), // RXTD_AGC_CTRL_0
    (0x1280d8, 0x9580_0000), // RXTD_AGC_CTRL_1
    (0x128198, 0x0006_eb91), // RXTD_CCA_CTRL (5 GHz 20 MHz CCA/EDCCA)
    (0x128498, 0x0101_1410), // RXTD_AGC_SNAP0
    (0x1a00c8, 0x0000_0000), // PHYRF_ADC_CLK_CFG
    (0x1a0068, 0x0012_0002), // PHYRF_MODE_CTRL (5 GHz 20 MHz)
    (0x1a0088, 0x0000_01ff), // PHYRF_BAND_CFG (20/40 MHz)
    (0x12211c, 0x0001_0000), // ROBE_EXT_CFG (20 MHz)
    (0x120090, 0xffff_01ff), // ROBE_CTRL
];

/// Stock `BB_MODE` (`0x4b4f4db0`, **col 3 = 5 GHz 40 MHz**) RX-only subset.
pub const PHYA_5G_BB_MODE_40M_RX_ONLY: &[(u32, u32)] = &[
    (0x080000, 0x0000_0ac4), // WFAX_PCSS_GLOBAL_CONFIG_L (5 GHz 40 MHz mode)
    (0x1281ac, 0x0006_0708),
    (0x12828c, 0x001a_0000),
    (0x128040, 0x0000_0000),
    (0x128078, 0x020f_ffff),
    (0x1280a8, 0x0783_ade6),
    (0x1280c8, 0x1204_0040),
    (0x1280d8, 0x9580_0000),
    (0x128198, 0x0020_0c91),
    (0x128498, 0x0101_1410),
    (0x1a00c8, 0x0000_0000),
    (0x1a0068, 0x0024_0004),
    (0x1a0088, 0x0000_01ff),
    (0x12211c, 0x0000_0000),
    (0x120090, 0xffff_01ff),
];

/// Stock `BB_MODE` (`0x4b4f4db0`, **col 4 = 5 GHz 80 MHz**) RX-only subset.
pub const PHYA_5G_BB_MODE_80M_RX_ONLY: &[(u32, u32)] = &[
    (0x080000, 0x0000_0bc8), // WFAX_PCSS_GLOBAL_CONFIG_L (5 GHz 80 MHz mode)
    (0x1281ac, 0x0006_0708),
    (0x12828c, 0x001c_0000),
    (0x128040, 0x0000_0000),
    (0x128078, 0x020f_ffff),
    (0x1280a8, 0x076b_a1e0),
    (0x1280c8, 0x1208_0080),
    (0x1280d8, 0x9580_0000),
    (0x128198, 0x0020_0c91),
    (0x128498, 0x0101_1410),
    (0x1a00c8, 0x0000_0000),
    (0x1a0068, 0x0036_0006),
    (0x1a0088, 0x0000_0000),
    (0x12211c, 0x0000_0000),
    (0x120090, 0xffff_01ff),
];

/// Stock `BB_MODE` (`0x4b4f4db0`, **col 5 = 5 GHz 160 MHz**) RX-only subset (`PCSS_GLOBAL_CONFIG_L`,
/// `RXTD`, `PHYRF`, `ROBE`). Applied to BOTH `PHYA0` (`0x0c40_0000`) and `PHYA1` (`0x0c60_0000`).
pub const PHYA_5G_BB_MODE_160M_RX_ONLY: &[(u32, u32)] = &[
    (0x080000, 0x0000_0bdc), // WFAX_PCSS_GLOBAL_CONFIG_L (5 GHz 160 MHz mode)
    (0x1281ac, 0x0006_0708), // RXTD_DET_CTRL
    (0x12828c, 0x001c_0000), // RXTD_160M_CTRL
    (0x128040, 0x0000_0000), // RXTD_GLOBAL_CTRL (bit[8]=0 => 5 GHz band)
    (0x128078, 0x020f_ffff), // RXTD_SYNC_CTRL
    (0x1280a8, 0x076b_a1e0), // RXTD_DCO_CTRL (160 MHz DCO tracking BW)
    (0x1280c8, 0x1208_0080), // RXTD_AGC_CTRL_0
    (0x1280d8, 0x9580_0000), // RXTD_AGC_CTRL_1
    (0x128198, 0x0020_0c91), // RXTD_CCA_CTRL (5 GHz 160 MHz CCA/EDCCA)
    (0x128498, 0x0101_1410), // RXTD_AGC_SNAP0
    (0x1a00c8, 0x0000_0000), // PHYRF_ADC_CLK_CFG
    (0x1a0068, 0x0036_0006), // PHYRF_MODE_CTRL (5 GHz 160 MHz)
    (0x1a0088, 0x0000_0000), // PHYRF_BAND_CFG
    (0x12211c, 0x0000_0000), // ROBE_EXT_CFG
    (0x120090, 0xffff_01ff), // ROBE_CTRL
];

/// Stock `BB_POST` (`0x4b4fcd28`) + shared `BB_4b536540[1]` (`0x4b4fb4a8`, 12 regs) RXTD AGC/CCA
/// threshold table for 5 GHz (`PHYA0` & `PHYA1`).
pub const PHYA_5G_BB_POST_RX_ONLY: &[(u32, u32)] = &[
    (0x1280d0, 0x0c88_0a14), // RXTD_RSSI_THR_L
    (0x1284f8, 0x02d0_8c0a),
    (0x1284b8, 0x003f_fc06),
    (0x1284bc, 0x01a6_8078),
    (0x1284d0, 0x841f_420b),
    (0x128500, 0x0081_2850),
    (0x1284c8, 0x1383_b464),
    (0x1284cc, 0x0c80_53b9),
    (0x1284f0, 0x3b19_a815),
    (0x1284e8, 0x2011_0e23),
    (0x1284ec, 0x0403_1805),
    (0x1284e0, 0xfd1d_170c),
    (0x1284e4, 0x0000_00a3),
];

/// Stock `BB_4b536540[12]` (`0x4b4fb578`, 12 regs) secondary-80 MHz segment RXTD AGC/CCA threshold
/// table (`+0x1295c8..+0x129610`) applied in 160 MHz coupled mode on `PHYA0` & `PHYA1`
/// (`q6_fw.elf phyRegIni 0x4b374674..0x4b3746f4`). Without these 12 registers, the secondary 80 MHz
/// CCA detector stays uninitialized and latches `RXTD_LIVE_CCA bit[31] = 1` (`0x8002_0300`).
pub const PHYA_5G_BB_SEC80_AGC_CCA: &[(u32, u32)] = &[
    (0x129608, 0x02d0_8c0a),
    (0x1295c8, 0x00ff_fc06),
    (0x1295cc, 0x01a6_8078),
    (0x1295e0, 0x841f_420b),
    (0x129610, 0x0081_2850),
    (0x1295d8, 0x1383_b464),
    (0x1295dc, 0x0c80_53b9),
    (0x129600, 0x3b19_a815),
    (0x1295f8, 0x2011_0e23),
    (0x1295fc, 0x0403_1805),
    (0x1295f0, 0x951d_170c),
    (0x1295f4, 0x0000_00a3),
];

/// Stock `RFA_5G_COLD_v210` (`0x4b4e89f8`) global QCN5054 5 GHz Synth0/Synth1 VCO, PLL bias,
/// FEM LUT (`+0x1d4080..8c = 0x0412_2200`), and RFA bridge registers (written ONLY to `PHYA1` `0x0c60_0000`).
pub const RFA_5G_COLD_GLOBAL_RX_ONLY: &[(u32, u32)] = &[
    (0x1d4124, 0x5566_6665),
    (0x1d4128, 0x6667_5666),
    (0x1d4104, 0x000f_fff0),
    (0x1d418c, 0x0010_0000),
    (0x1d4080, 0x0412_2200),
    (0x1d4084, 0x0412_2200),
    (0x1d4088, 0x0412_2200),
    (0x1d408c, 0x0412_2200),
    (0x1d4184, 0x0000_0800),
    // Synth0 VCO tank LUT & charge-pump/loop-filter bias
    (0x1d614c, 0x853d_08f1),
    (0x1d6140, 0x8a0e_8800),
    (0x1d6168, 0x11c8_9a00),
    (0x1d6148, 0x6db7_6db4),
    (0x1d6144, 0x0000_36dd),
    (0x1d616c, 0x1643_e000),
    (0x1d6174, 0x5a87_e000),
    (0x1d617c, 0x1643_e000),
    (0x1d6184, 0x1643_e000),
    (0x1d620c, 0x0000_0000),
    (0x1d6210, 0x6c00_0000),
    (0x1d6214, 0xb400_0000),
    (0x1d6218, 0xfc00_0000),
    (0x1d6100, 0xaf89_a3e0),
    (0x1d6104, 0x8f89_1b60),
    (0x1d6108, 0x6f88_92e0),
    (0x1d610c, 0x6f88_0a60),
    (0x1d6110, 0x8f80_03e0),
    (0x1d6144, 0x0000_365d),
    (0x1d6140, 0xe60e_8000), // RFA_5G_COLD_v210 row 298: Synth0 final bias (mirrors 0x1d6940)
    // Synth1 (secondary 80+80 / 160 MHz LO)
    (0x1d6948, 0x6db7_6db4),
    (0x1d6944, 0x0000_36dd),
    (0x1d696c, 0x1643_e000),
    (0x1d6974, 0x5a87_e000),
    (0x1d697c, 0x1643_e000),
    (0x1d6984, 0x1643_e000),
    (0x1d6940, 0xe60e_8000),
    (0x1d6a0c, 0x0000_0000),
    (0x1d6a10, 0x0000_0000),
    (0x1d6a14, 0x6c00_0000),
    (0x1d6a18, 0x6c00_0000),
    (0x1d6a1c, 0xb400_0000),
    (0x1d6a20, 0xb400_0000),
    (0x1d6a24, 0xfc00_0000),
    (0x1d6a28, 0xfc00_0000),
    (0x1d6900, 0xaf89_a3e0),
    (0x1d6904, 0x8f89_1b60),
    (0x1d6908, 0x6f88_92e0),
    (0x1d690c, 0x6f88_0a60),
    (0x1d6910, 0x8f80_03e0),
    (0x1d6944, 0x0000_365d),
];

/// Stock `RFA_5G_COLD_v210` (`0x4b4e89f8`) strictly RX-only per-chain registers (broadcast across
/// active chains via `PHYA1 + 0x1d4008 = 0x0f`). Strictly omits ALL TX PA gain/bias registers
/// (`+0x1e1300..+0x1e137c`, `+0x1e1480..+0x1e14fc`, `+0x1e1040..+0x1e105c`, `+0x1e1180..+0x1e11dc`,
/// `+0x1e1098`, `+0x1e1218`).
pub const RFA_5G_COLD_CH_RX_ONLY: &[(u32, u32)] = &[
    (0x1e10a8, 0x1d8c_0000),
    (0x1e10b8, 0x0000_0000),
    (0x1e0484, 0x0000_0000),
    (0x1e1438, 0xfc00_0000),
    (0x1e1414, 0x4004_0000),
    (0x1e1588, 0x6f17_4000),
    (0x1e160c, 0x0000_1600),
    // QCN5054 5 GHz non-TX-PA per-chain RFA gain/filter step table (`RFA_5G_COLD_v210 0x4b4e8a88`)
    (0x1e1680, 0x0000_0000),
    (0x1e1684, 0x0000_0000),
    (0x1e1688, 0x0000_0003),
    (0x1e168c, 0x0000_0003),
    (0x1e1690, 0x0000_0005),
    (0x1e1694, 0x0000_0005),
    (0x1e1698, 0x0000_0007),
    (0x1e169c, 0x0000_0007),
    (0x1e000c, 0x0000_0016),
    (0x1e0084, 0xc8f0_5454), // TX/RX LO buffer
    (0x1e0094, 0x0016_0100),
    (0x1e0454, 0x1608_0000),
    (0x1e0460, 0x4413_f300),
    // RX LNA stages
    (0x1e0800, 0xa51e_e000),
    (0x1e0804, 0x428c_b000),
    (0x1e0808, 0x4240_9000),
    (0x1e080c, 0xa432_9000),
    (0x1e0810, 0x421e_8000),
    (0x1e0814, 0x4212_8000),
    // RX mixer / TIA stages
    (0x1e0820, 0xb490_0000),
    (0x1e0824, 0x5890_0000),
    (0x1e0828, 0x2788_0000),
    (0x1e082c, 0x1d88_0000),
    (0x1e0830, 0x1080_0000),
    (0x1e0834, 0x0cc0_0000),
    // Per-chain RX analog/AGC front-end bias (matches `RFA_5G_COLD_v210` rows 12..39)
    (0x1e2170, 0x0000_0001),
    (0x1e2084, 0x00f8_0101),
    (0x1e2080, 0x8600_e8b6),
    (0x1e209c, 0x0000_1010),
];

/// Stock `RFA_5G_COMMON` (`0x4b4eb0f0`, **col 2 = 20 MHz**) RXBB/TXBB filter & ADC/DAC rate regs
/// (`rfaConfig` `0x4b3a3578..0x4b3a35bc`: `col 0 = 5 MHz`, `col 1 = 10 MHz`, `col 2 = 20 MHz`,
/// `col 3 = 40 MHz`, `col 4 = 80/80+80/160 MHz`; broadcast via `PHYA1 + 0x1d4008 = 0x0f`).
pub const RFA_5G_COMMON_20M_CH: &[(u32, u32)] = &[
    (0x1e0408, 0x4490_0000),
    (0x1e0404, 0x4491_0000),
    (0x1e0400, 0x0491_0000),
    (0x1e041c, 0x4bc3_9c80),
    (0x1e0418, 0x4bc3_9c80),
    (0x1e0414, 0x4bc3_9c80),
    (0x1e0410, 0x4bc3_9c80),
    (0x1e040c, 0x4bc3_9c80),
    (0x1e0464, 0x2222_4000),
    (0x1e043c, 0x4640_8000),
    (0x1e0438, 0x4640_8000),
    (0x1e0434, 0x4640_8000),
    (0x1e0430, 0x4640_8000),
    (0x1e042c, 0x4640_8000),
    (0x1e0428, 0x4640_8000),
    (0x1e0424, 0x4640_8000),
    (0x1e0420, 0x4640_8000),
    (0x1e0468, 0x4400_0000),
    (0x1e045c, 0x0000_0000),
];

/// Stock `RFA_5G_COMMON` (`0x4b4eb0f0`, **col 3 = 40 MHz**) RXBB/TXBB filter & ADC/DAC rate regs.
pub const RFA_5G_COMMON_40M_CH: &[(u32, u32)] = &[
    (0x1e0408, 0x6a00_0000),
    (0x1e0404, 0x6a00_0000),
    (0x1e0400, 0x6a01_0000),
    (0x1e041c, 0x6c83_9cc0),
    (0x1e0418, 0x6c83_9cc0),
    (0x1e0414, 0x6c83_9cc0),
    (0x1e0410, 0x6c83_9cc0),
    (0x1e040c, 0x6c83_9cc0),
    (0x1e0464, 0x8882_4000),
    (0x1e043c, 0x6200_8000),
    (0x1e0438, 0x6200_8000),
    (0x1e0434, 0x6200_8000),
    (0x1e0430, 0x6200_8000),
    (0x1e042c, 0x6200_8000),
    (0x1e0428, 0x6200_8000),
    (0x1e0424, 0x6200_8000),
    (0x1e0420, 0x6200_8000),
    (0x1e0468, 0x6600_0000),
    (0x1e045c, 0x0000_0000),
];

/// Stock `RFA_5G_COMMON` (`0x4b4eb0f0`, **col 4 = 80/80+80/160 MHz**) RXBB/TXBB filter & ADC/DAC regs.
pub const RFA_5G_COMMON_80M_CH: &[(u32, u32)] = RFA_5G_COMMON_160M_CH;

pub const RFA_5G_COMMON_160M_CH: &[(u32, u32)] = &[
    (0x1e0400, 0x8490_8000),
    (0x1e0404, 0x8490_0000),
    (0x1e0408, 0x8490_0000),
    (0x1e040c, 0x8963_9d00),
    (0x1e0410, 0x8963_9d00),
    (0x1e0414, 0x8963_9d00),
    (0x1e0418, 0x8963_9d00),
    (0x1e041c, 0x8963_9d00),
    (0x1e0420, 0x8200_8000),
    (0x1e0424, 0x8200_8000),
    (0x1e0428, 0x8200_8000),
    (0x1e042c, 0x8200_8000),
    (0x1e0430, 0x8200_8000),
    (0x1e0434, 0x8200_8000),
    (0x1e0438, 0x8200_8000),
    (0x1e043c, 0x8200_8000),
    (0x1e045c, 0x0000_0000),
    (0x1e0464, 0xbbb2_4000),
    (0x1e0468, 0xdd00_0000),
];

/// Stock `POST_SYNTH_5G` (`0x4b4ee0c0` + `0x4b4ee180`) bridge commit registers for QCN5054 on `PHYA1`.
/// Note `+0x1d481c = 0x0c30_0000` (`mode == 1` on `PHYA1`, NO `+0x1d4834`).
pub const RFA_5G_POST_SYNTH: &[(u32, u32)] = &[
    (0x1d410c, 0x87a0_a074),
    (0x1d4110, 0x75d7_4000),
    (0x1d4118, 0x1108_c000),
    (0x1d4838, 0x00e0_0000),
    (0x1d4890, 0x03c0_0004),
    (0x1d481c, 0x0c30_0000),
];

/// One 64-word sub-band bank of `RFA_5G_COLD` RX Gain dB LUT (`+0x1e5c00..+0x1e5efc`, repeated 3x =
/// 192 words verbatim from `q6_fw.elf 0x4b4e83f0`).
pub const RFA_5G_RXGAIN_DB_LUT_BANK64: [u32; 64] = [
    0x0007_4040,
    0x0008_4040,
    0x0009_4040,
    0x000b_4040,
    0x000c_4040,
    0x000e_4040,
    0x000e_4080,
    0x0010_4080,
    0x0013_4080,
    0x0011_40c0,
    0x0011_4100,
    0x0012_4140,
    0x0015_4140,
    0x0016_4180,
    0x0016_41c0,
    0x0016_4200,
    0x0016_4240,
    0x0016_4280,
    0x0016_42c0,
    0x0016_4300,
    0x0016_4340,
    0x0016_4380,
    0x0016_43c0,
    0x0016_4400,
    0x0016_4440,
    0x0016_4480,
    0x0016_44c0,
    0x0016_4500,
    0x0016_4540,
    0x0016_4580,
    0x0016_45c0,
    0x0016_4600,
    0x0016_4640,
    0x0016_4680,
    0x0016_46c0,
    0x0016_4700,
    0x0019_4700,
    0x0019_4740,
    0x001d_4740,
    0x0021_4740,
    0x0027_4740,
    0x0027_4780,
    0x0027_47c0,
    0x002d_47c0,
    0x0034_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
    0x003d_47c0,
];

/// One 128-word sub-band bank of `RFA_5G_BW` (`0x4b4ec610` col 1 = 20 MHz) RX LNA/TIA/PGA Gain LUT
/// (`+0x1e5000..+0x1e55fc`, repeated 3x = 384 words).
pub const RFA_5G_RXGAIN_20M_LUT_BANK128: [u32; 128] = [
    0x1882_1881,
    0x1a81_1a80,
    0x2881_2880,
    0x2a80_2882,
    0x3682_2a81,
    0x3881_3880,
    0x4680_3882,
    0x4682_4681,
    0x4881_4880,
    0x4a80_4882,
    0x9881_9880,
    0x9a80_9882,
    0xa880_9a81,
    0xa882_a881,
    0xaa81_aa80,
    0xb880_b682,
    0xb882_b881,
    0xc681_c680,
    0xc880_c682,
    0xc882_c881,
    0xca81_ca80,
    0xcc80_ca82,
    0xcc82_cc81,
    0xda81_da80,
    0xdc80_da82,
    0xdc82_dc81,
    0xdc91_dc90,
    0xdca0_dc92,
    0xdca2_dca1,
    0xdcb1_dcb0,
    0xdcc0_dcb2,
    0x1881_dcc1,
    0x1a80_1882,
    0x2880_1a81,
    0x2882_2881,
    0x2a81_2a80,
    0x3880_3682,
    0x3882_3881,
    0x4681_4680,
    0x4880_4682,
    0x4882_4881,
    0x9880_4a80,
    0x9882_9881,
    0x9a81_9a80,
    0xa881_a880,
    0xaa80_a882,
    0xb492_aa81,
    0xb4a1_b4a0,
    0xb4b0_b4a2,
    0xb4b2_b4b1,
    0xb4c1_b4c0,
    0xb4c3_b4c2,
    0xb4c5_b4c4,
    0xb4c7_b4c6,
    0xb6c6_b6c5,
    0xb8c5_b6c7,
    0xb8c7_b8c6,
    0xbac6_bac5,
    0xbcc5_bac7,
    0xbcc7_bcc6,
    0xbd43_bd42,
    0xbd45_bd44,
    0xbd45_bd45,
    0x0000_0000,
    0x1882_1881,
    0x1a81_1a80,
    0x2881_2880,
    0x2a80_2882,
    0x3682_2a81,
    0x3881_3880,
    0x4680_3882,
    0x4492_4681,
    0x44a1_44a0,
    0x44b0_44a2,
    0x44b2_44b1,
    0x44b4_44b3,
    0x44b6_44b5,
    0x54b5_44b7,
    0x54b7_54b6,
    0x54c6_54c5,
    0x56c5_54c7,
    0x56c7_56c6,
    0x58c6_58c5,
    0x5ac5_58c7,
    0x5ac7_5ac6,
    0x5cc6_5cc5,
    0x5d42_5cc7,
    0x5d44_5d43,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x0602_5d45,
    0x0801_0800,
    0x0803_0802,
    0x0805_0804,
    0x0881_0880,
    0x0883_0882,
    0x0885_0884,
    0x0901_0900,
    0x00a0_0902,
    0x00a2_00a1,
    0x0290_00a3,
    0x0292_0291,
    0x0481_0480,
    0x0680_0482,
    0x0682_0681,
    0x0881_0880,
    0x0883_0882,
    0x0892_0891,
    0x0901_0900,
    0x0aa0_0902,
    0x0aa2_0aa1,
    0x0b11_0b10,
    0x0c90_0b12,
    0x0c92_0c91,
    0x0d01_0d00,
    0x0d10_0d02,
    0x0d12_0d11,
    0x0d14_0d13,
    0x0d16_0d15,
    0x0d25_0d17,
    0x0000_0000,
    0x0000_0000,
    0x0000_0000,
];

/// One 128-word sub-band bank of `RFA_5G_BW` (`0x4b4ec610` col 2 = 40/80/160 MHz) RX LNA/TIA/PGA
/// Gain LUT (`+0x1e5000..+0x1e55fc`, repeated 3x = 384 words).
pub const RFA_5G_RXGAIN_160M_LUT_BANK128: [u32; 128] = [
    0x2a00_1c01,
    0x2a02_2a01,
    0x2c01_2c00,
    0x3a00_2c02,
    0x3a02_3a01,
    0x3c01_3c00,
    0x4a00_3c02,
    0x4a02_4a01,
    0x4c01_4c00,
    0x9a02_4c02,
    0x9c01_9c00,
    0xaa01_aa00,
    0xac00_aa02,
    0xac02_ac01,
    0xba01_ba00,
    0xbc00_ba02,
    0xbc02_bc01,
    0xca01_ca00,
    0xcc00_ca02,
    0xcc02_cc01,
    0xda01_da00,
    0xdc00_da02,
    0xdc02_dc01,
    0xdc11_dc10,
    0xdc80_dc12,
    0xdc82_dc81,
    0xdc91_dc90,
    0xdca0_dc92,
    0xdca2_dca1,
    0xdcb1_dcb0,
    0xdcc0_dcb2,
    0x1c01_dcc1,
    0x2a01_2a00,
    0x2c00_2a02,
    0x2c02_2c01,
    0x3a01_3a00,
    0x3c00_3a02,
    0x3c02_3c01,
    0x4a01_4a00,
    0x4c00_4a02,
    0x4c02_4c01,
    0x9c00_9a02,
    0xaa00_9c01,
    0xaa02_aa01,
    0xac01_ac00,
    0xba00_ac02,
    0xba02_ba01,
    0xba04_ba03,
    0xba06_ba05,
    0xbc05_ba07,
    0xbc07_bc06,
    0xbc83_bc82,
    0xbc85_bc84,
    0xbc87_bc86,
    0xbc96_bc95,
    0xbca5_bc97,
    0xbca7_bca6,
    0xbcb6_bcb5,
    0xbcc5_bcb7,
    0xbcc7_bcc6,
    0xbd43_bd42,
    0xbd45_bd44,
    0xbd45_bd45,
    0x0000_0000,
    0x2a00_1c01,
    0x2a02_2a01,
    0x2c01_2c00,
    0x3a00_2c02,
    0x3a02_3a01,
    0x3c01_3c00,
    0x4a00_3c02,
    0x4a02_4a01,
    0x4a04_4a03,
    0x4a06_4a05,
    0x5a05_4a07,
    0x5a07_5a06,
    0x5c06_5c05,
    0x5c15_5c07,
    0x5c17_5c16,
    0x5c26_5c25,
    0x5c35_5c27,
    0x5c37_5c36,
    0x5c46_5c45,
    0x5cc2_5c47,
    0x5cc4_5cc3,
    0x5cc6_5cc5,
    0x5d42_5cc7,
    0x5d44_5d43,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x5d45_5d45,
    0x0601_5d45,
    0x0800_0602,
    0x0802_0801,
    0x0804_0803,
    0x0880_0805,
    0x0882_0881,
    0x0884_0883,
    0x0900_0885,
    0x0013_0901,
    0x0201_0200,
    0x0210_0202,
    0x0212_0211,
    0x0401_0400,
    0x0600_0402,
    0x0602_0601,
    0x0801_0800,
    0x0803_0802,
    0x0812_0811,
    0x0881_0880,
    0x0a80_0882,
    0x0a82_0a81,
    0x0a91_0a90,
    0x0b00_0a92,
    0x0b02_0b01,
    0x0d01_0d00,
    0x0d10_0d02,
    0x0d12_0d11,
    0x0d14_0d13,
    0x0d16_0d15,
    0x0d25_0d17,
    0x0d27_0d26,
    0x0d36_0d35,
    0x0000_0000,
];

/// Stock 32-step exponential RFA TX PA gain ramp (`+0x1e1300..+0x1e137c`) shared by QCN5024 (2.4G)
/// and QCN5054 (5G). **ONLY used in Stage 2B calibrated TX (`experimental_ota_tx_1chain`) — NEVER
/// written during Zero-PA passive RX!**
pub const RFA_TX_PA_GAIN_RAMP_32: [u32; 32] = [
    0x0006_0000,
    0x0007_0000,
    0x0008_0000,
    0x0009_0000,
    0x000a_0000,
    0x000b_0000,
    0x000d_0000,
    0x000f_0000,
    0x0011_0000,
    0x0013_0000,
    0x0016_0000,
    0x0019_0000,
    0x001c_0000,
    0x0020_0000,
    0x0024_0000,
    0x0028_0000,
    0x002d_0000,
    0x0032_0000,
    0x0038_0000,
    0x003f_0000,
    0x0045_0000,
    0x004d_0000,
    0x0057_0000,
    0x0061_0000,
    0x006d_0000,
    0x007b_0000,
    0x008a_0000,
    0x009b_0000,
    0x00b0_0000,
    0x00c7_0000,
    0x00e1_0000,
    0x00ff_0000,
];

/// Stock 8-step RFA TX PA bias word (`+0x1e1040..+0x1e105c`). ONLY used in calibrated TX!
pub const RFA_TX_PA_BIAS_VAL: u32 = 0x9e00_0000;

/// Stock 5 GHz-exclusive QCN5054 TX driver/PA stage table (`RFA_5G_COLD_v210 0x4b4e8a88` rows
/// 347..354, `+0x1e1180..+0x1e119c`). ONLY used in opt-in calibrated 5 GHz TX!
pub const RFA_5G_TX_DRIVER_CFG_8: [u32; 8] = [
    0x7410_624b,
    0x7410_c24b,
    0x7411_b24b,
    0xb410_624a,
    0xb410_c24a,
    0xb412_b04a,
    0xb413_204a,
    0xb413_f04a,
];

/// Stock 5 GHz-exclusive QCN5054 TX PA bias bank B (`RFA_5G_COLD_v210 0x4b4e8a88` rows
/// 339..346, `+0x1e11c0..+0x1e11dc`). ONLY used in opt-in calibrated 5 GHz TX!
pub const RFA_5G_TX_BIAS_B_8: [u32; 8] = [
    0x9e00_0000,
    0x9c00_0000,
    0x9c00_0000,
    0x6200_0000,
    0x6200_0000,
    0x4000_0000,
    0x4000_0000,
    0x0000_0000,
];

/// Stock 5 GHz-exclusive QCN5054 32-step TX gain ramp bank B (`RFA_5G_COLD_v210 0x4b4e8a88` rows
/// 355..386, `+0x1e1480..+0x1e14fc`). ONLY used in opt-in calibrated 5 GHz TX!
pub const RFA_5G_TX_GAIN_RAMP_B_32: [u32; 32] = [
    0x0006_0000,
    0x0007_0000,
    0x0008_0000,
    0x000a_0000,
    0x000b_0000,
    0x000c_0000,
    0x000d_0000,
    0x000e_0000,
    0x0012_0000,
    0x0014_0000,
    0x0017_0000,
    0x001a_0000,
    0x001d_0000,
    0x0020_0000,
    0x0024_0000,
    0x0028_0000,
    0x002d_0000,
    0x0033_0000,
    0x0039_0000,
    0x0040_0000,
    0x0048_0000,
    0x0051_0000,
    0x005a_0000,
    0x0066_0000,
    0x0072_0000,
    0x0080_0000,
    0x008f_0000,
    0x00a1_0000,
    0x00b5_0000,
    0x00b9_0000,
    0x00dc_0000,
    0x00ff_0000,
];
