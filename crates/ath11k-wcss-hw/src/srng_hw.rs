//! IPQ8074 (Hawkeye hw2.0) UMAC HAL SRNG R0/R2 hardware register definitions
//! (`TCL`, `REO`, `WBM`, `TQM`, `UMCMN`, and per-LMAC `RXDMA0`/`RXDMA1`).
//!
//! All offsets are verified against `q6_fw.elf` disassembly and mainline Linux `ath11k`
//! `ipq8074_regs`. Note in particular that IPQ8074 WBM uses `+0x0860` (`WBM_IDLE_LINK`)
//! and `+0x0910` (`WBM2SW0`), **not** QCN9074's `+0x14`-shifted `0x0874`/`0x0924`.

use crate::{HwError, Result};

/// Standard byte stride between consecutive SRNG R0 ring register blocks (`88` bytes).
pub const SRNG_R0_RING_STRIDE: u32 = 0x0058;

/// Standard byte stride between consecutive SRNG R2 HP/TP pointer pairs (`8` bytes).
pub const SRNG_R2_RING_STRIDE: u32 = 0x0008;

/// Mask for 20-bit SRNG R2 HP/TP dword offsets (`extractu(r2, #0x14, #0x0)` in `q6_fw.elf`).
pub const SRNG_HP_TP_MASK: u32 = 0x000f_ffff;

/// Whether IPQ8074 AHB uses PCIe shadow HP/TP registers (`false` on IPQ8074 AHB).
pub const IPQ8074_SUPPORTS_SHADOW_REGS: bool = false;

/// Shadow register base offset on PCIe targets (documented for reference only; unused on IPQ8074 AHB).
pub const HAL_SHADOW_BASE_ADDR: u32 = 0x0000_08fc;
pub const HAL_SHADOW_NUM_REGS: usize = 36;

/// Standard offsets within any `0x58`-byte SRNG R0 ring configuration block.
///
/// Verified against `q6_fw.elf` `whal_srng_hw_init` (`0x4b1a42f0..0x4b1a43dc`):
/// - SRC rings (`r17 == 0`, e.g. `LOCAL_PKT`): `TP_ADDR_LSB/MSB` at `+0x14/+0x18`, clear `+0x2c = 0`.
/// - DST rings (`r17 == 1`, e.g. `FW_DEST`): `HP_ADDR_LSB/MSB` at `+0x1c/+0x20`, clear `+0x3c = 0`.
pub mod r0_field {
    pub const BASE_LSB: u32 = 0x00;
    pub const BASE_MSB: u32 = 0x04;
    pub const ID: u32 = 0x08;
    pub const MISC: u32 = 0x10;
    /// Legacy alias for SRC `TP_ADDR_LSB` (`+0x14`).
    pub const PTR_ADDR_LSB: u32 = 0x14;
    /// Legacy alias for SRC `TP_ADDR_MSB` (`+0x18`).
    pub const PTR_ADDR_MSB: u32 = 0x18;
    /// SRC ring consumer tail-pointer writeback physical address `[31:0]` (`0x4b1a43d4`).
    pub const SRC_TP_ADDR_LSB: u32 = 0x14;
    /// SRC ring consumer tail-pointer writeback physical address `[39:32]` (`0x4b1a43d4`).
    pub const SRC_TP_ADDR_MSB: u32 = 0x18;
    /// DST ring producer head-pointer writeback physical address `[31:0]` (`0x4b1a43a0`).
    pub const DST_HP_ADDR_LSB: u32 = 0x1c;
    /// DST ring producer head-pointer writeback physical address `[39:32]` (`0x4b1a43a0`).
    pub const DST_HP_ADDR_MSB: u32 = 0x20;
    pub const CONSUMER_INT_SETUP_IX0: u32 = 0x1c;
    pub const CONSUMER_INT_SETUP_IX1: u32 = 0x20;
    pub const PRODUCER_INT_SETUP: u32 = 0x28;
    /// SRC ring init clear register (`memw(r0 + 0x2c) = 0` at `0x4b1a43dc`).
    pub const SRC_DONE_CLEAR: u32 = 0x2c;
    /// DST ring init clear register (`memw(r0 + 0x3c) = 0` at `0x4b1a43a8`).
    pub const DST_DONE_CLEAR: u32 = 0x3c;
}

/// Complete physical MMIO descriptor for a single IPQ8074 UMAC SRNG ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SrngRingMmio {
    pub name: &'static str,
    pub engine_phys_base: u32,
    pub r0_base_lsb_offset: u32,
    pub r2_hp_offset: u32,
}

impl SrngRingMmio {
    /// Construct a new `SrngRingMmio` entry.
    pub const fn new(
        name: &'static str,
        engine_phys_base: u32,
        r0_base_lsb_offset: u32,
        r2_hp_offset: u32,
    ) -> Self {
        Self {
            name,
            engine_phys_base,
            r0_base_lsb_offset,
            r2_hp_offset,
        }
    }

    /// Physical address of `*_RING_BASE_LSB` (`R0 + 0x00`).
    pub const fn r0_base_lsb_phys(&self) -> u32 {
        self.engine_phys_base + self.r0_base_lsb_offset
    }

    /// Physical address of `*_RING_BASE_MSB` (`R0 + 0x04`).
    pub const fn r0_base_msb_phys(&self) -> u32 {
        self.r0_base_lsb_phys() + r0_field::BASE_MSB
    }

    /// Physical address of `*_RING_ID` (`R0 + 0x08`).
    pub const fn r0_id_phys(&self) -> u32 {
        self.r0_base_lsb_phys() + r0_field::ID
    }

    /// Physical address of `*_RING_MISC` (`R0 + 0x10`).
    pub const fn r0_misc_phys(&self) -> u32 {
        self.r0_base_lsb_phys() + r0_field::MISC
    }

    /// Physical address of `*_RING_HP` (`R2 + 0x00`).
    pub const fn r2_hp_phys(&self) -> u32 {
        self.engine_phys_base + self.r2_hp_offset
    }

    /// Physical address of `*_RING_TP` (`R2 + 0x04`).
    pub const fn r2_tp_phys(&self) -> u32 {
        self.engine_phys_base + self.r2_hp_offset + 4
    }
}

/// IPQ8074 `UMAC_MAC_TCL_REG` (`0x0ca4_4000`) register offsets.
pub mod tcl {
    use super::{SrngRingMmio, SRNG_R0_RING_STRIDE, SRNG_R2_RING_STRIDE};
    use crate::hwio::wcss;
    use crate::{HwError, Result};

    pub const BASE: u32 = wcss::UMAC_TCL_BASE;
    pub const CONS_RING_CMN_CTRL: u32 = 0x0014;
    pub const MISC_CTRL: u32 = 0x0028;

    pub const SW2TCL1_BASE_LSB: u32 = 0x0510;
    pub const SW2TCL2_BASE_LSB: u32 = SW2TCL1_BASE_LSB + SRNG_R0_RING_STRIDE;
    pub const SW2TCL3_BASE_LSB: u32 = SW2TCL1_BASE_LSB + 2 * SRNG_R0_RING_STRIDE;
    pub const SW2TCL4_BASE_LSB: u32 = SW2TCL1_BASE_LSB + 3 * SRNG_R0_RING_STRIDE;
    pub const SW2TCL_CMD_BASE_LSB: u32 = 0x0670;
    pub const FW2TCL1_BASE_LSB: u32 = 0x06c8;
    pub const STATUS_BASE_LSB: u32 = 0x0720;

    pub const SW2TCL1_HP: u32 = 0x2000;
    pub const SW2TCL2_HP: u32 = SW2TCL1_HP + SRNG_R2_RING_STRIDE;
    pub const SW2TCL3_HP: u32 = SW2TCL1_HP + 2 * SRNG_R2_RING_STRIDE;
    pub const SW2TCL4_HP: u32 = SW2TCL1_HP + 3 * SRNG_R2_RING_STRIDE;
    pub const SW2TCL_CMD_HP: u32 = 0x2020;
    pub const FW2TCL1_HP: u32 = 0x2028;
    pub const STATUS_HP: u32 = 0x2030;

    pub const SW2TCL1: SrngRingMmio =
        SrngRingMmio::new("SW2TCL1", BASE, SW2TCL1_BASE_LSB, SW2TCL1_HP);
    pub const SW2TCL2: SrngRingMmio =
        SrngRingMmio::new("SW2TCL2", BASE, SW2TCL2_BASE_LSB, SW2TCL2_HP);
    pub const SW2TCL3: SrngRingMmio =
        SrngRingMmio::new("SW2TCL3", BASE, SW2TCL3_BASE_LSB, SW2TCL3_HP);
    pub const SW2TCL4: SrngRingMmio =
        SrngRingMmio::new("SW2TCL4", BASE, SW2TCL4_BASE_LSB, SW2TCL4_HP);
    pub const SW2TCL_CMD: SrngRingMmio =
        SrngRingMmio::new("SW2TCL_CMD", BASE, SW2TCL_CMD_BASE_LSB, SW2TCL_CMD_HP);
    pub const FW2TCL1: SrngRingMmio =
        SrngRingMmio::new("FW2TCL1", BASE, FW2TCL1_BASE_LSB, FW2TCL1_HP);
    pub const TCL_STATUS: SrngRingMmio =
        SrngRingMmio::new("TCL_STATUS", BASE, STATUS_BASE_LSB, STATUS_HP);

    /// Return `SW2TCL(idx + 1)` for `idx` in `0..4`.
    pub const fn sw2tcl_data_ring(idx: u8) -> Result<SrngRingMmio> {
        match idx {
            0 => Ok(SW2TCL1),
            1 => Ok(SW2TCL2),
            2 => Ok(SW2TCL3),
            3 => Ok(SW2TCL4),
            _ => Err(HwError::InvalidRingIndex(idx)),
        }
    }
}

/// IPQ8074 `UMAC_REO_REG` (`0x0ca3_8000`) register offsets.
pub mod reo {
    use super::{SrngRingMmio, SRNG_R0_RING_STRIDE, SRNG_R2_RING_STRIDE};
    use crate::hwio::wcss;
    use crate::{HwError, Result};

    pub const BASE: u32 = wcss::UMAC_REO_BASE;
    pub const GEN_ENABLE: u32 = 0x0000;
    pub const QDESC_LUT_BASE0: u32 = 0x067c;
    pub const QDESC_LUT_BASE1: u32 = 0x0680;
    pub const MISC_CTL: u32 = 0x0688;

    pub const REO2SW1_BASE_LSB: u32 = 0x029c;
    pub const REO2SW2_BASE_LSB: u32 = REO2SW1_BASE_LSB + SRNG_R0_RING_STRIDE;
    pub const REO2SW3_BASE_LSB: u32 = REO2SW1_BASE_LSB + 2 * SRNG_R0_RING_STRIDE;
    pub const REO2SW4_BASE_LSB: u32 = REO2SW1_BASE_LSB + 3 * SRNG_R0_RING_STRIDE;
    pub const REO_EXCEPTION_BASE_LSB: u32 = 0x03fc;
    pub const SW2REO_REINJECT_BASE_LSB: u32 = 0x0454;
    pub const REO_CMD_BASE_LSB: u32 = 0x04ac;
    pub const REO_STATUS_BASE_LSB: u32 = 0x0504;

    pub const REO2SW1_HP: u32 = 0x3038;
    pub const REO2SW2_HP: u32 = REO2SW1_HP + SRNG_R2_RING_STRIDE;
    pub const REO2SW3_HP: u32 = REO2SW1_HP + 2 * SRNG_R2_RING_STRIDE;
    pub const REO2SW4_HP: u32 = REO2SW1_HP + 3 * SRNG_R2_RING_STRIDE;
    pub const REO_EXCEPTION_HP: u32 = 0x3058;
    pub const SW2REO_REINJECT_HP: u32 = 0x3060;
    pub const REO_CMD_HP: u32 = 0x3068;
    pub const REO_STATUS_HP: u32 = 0x3070;

    pub const REO2SW1: SrngRingMmio =
        SrngRingMmio::new("REO2SW1", BASE, REO2SW1_BASE_LSB, REO2SW1_HP);
    pub const REO2SW2: SrngRingMmio =
        SrngRingMmio::new("REO2SW2", BASE, REO2SW2_BASE_LSB, REO2SW2_HP);
    pub const REO2SW3: SrngRingMmio =
        SrngRingMmio::new("REO2SW3", BASE, REO2SW3_BASE_LSB, REO2SW3_HP);
    pub const REO2SW4: SrngRingMmio =
        SrngRingMmio::new("REO2SW4", BASE, REO2SW4_BASE_LSB, REO2SW4_HP);
    pub const REO_EXCEPTION: SrngRingMmio = SrngRingMmio::new(
        "REO_EXCEPTION",
        BASE,
        REO_EXCEPTION_BASE_LSB,
        REO_EXCEPTION_HP,
    );
    pub const REO_REINJECT: SrngRingMmio = SrngRingMmio::new(
        "REO_REINJECT",
        BASE,
        SW2REO_REINJECT_BASE_LSB,
        SW2REO_REINJECT_HP,
    );
    pub const REO_CMD: SrngRingMmio =
        SrngRingMmio::new("REO_CMD", BASE, REO_CMD_BASE_LSB, REO_CMD_HP);
    pub const REO_STATUS: SrngRingMmio =
        SrngRingMmio::new("REO_STATUS", BASE, REO_STATUS_BASE_LSB, REO_STATUS_HP);

    /// Return `REO2SW(idx + 1)` for `idx` in `0..4`.
    pub const fn reo_dst_ring(idx: u8) -> Result<SrngRingMmio> {
        match idx {
            0 => Ok(REO2SW1),
            1 => Ok(REO2SW2),
            2 => Ok(REO2SW3),
            3 => Ok(REO2SW4),
            _ => Err(HwError::InvalidRingIndex(idx)),
        }
    }
}

/// IPQ8074 `UMAC_WBM_REG` (`0x0ca3_4000`) register offsets (verified IPQ8074 `0x0860`/`0x0910` layout).
pub mod wbm {
    use super::{SrngRingMmio, SRNG_R0_RING_STRIDE, SRNG_R2_RING_STRIDE};
    use crate::hwio::wcss;
    use crate::{HwError, Result};

    pub const BASE: u32 = wcss::UMAC_WBM_BASE;
    pub const IDLE_LIST_CONTROL: u32 = 0x0000;
    pub const IDLE_LIST_SIZE: u32 = 0x0004;
    pub const SCATTER_GATHER_CFG: u32 = 0x000c;

    pub const IDLE_LINK_BASE_LSB: u32 = 0x0860;
    pub const IDLE_LINK_MISC: u32 = 0x0870;
    pub const SW2WBM_RELEASE_BASE_LSB: u32 = 0x08b8;
    pub const WBM2SW0_RELEASE_BASE_LSB: u32 = 0x0910;
    pub const WBM2SW1_RELEASE_BASE_LSB: u32 = WBM2SW0_RELEASE_BASE_LSB + SRNG_R0_RING_STRIDE;
    pub const WBM2SW2_RELEASE_BASE_LSB: u32 = WBM2SW0_RELEASE_BASE_LSB + 2 * SRNG_R0_RING_STRIDE;
    pub const WBM2SW3_RELEASE_BASE_LSB: u32 = WBM2SW0_RELEASE_BASE_LSB + 3 * SRNG_R0_RING_STRIDE;
    pub const WBM2SW4_RELEASE_BASE_LSB: u32 = WBM2SW0_RELEASE_BASE_LSB + 4 * SRNG_R0_RING_STRIDE;

    pub const IDLE_LINK_HP: u32 = 0x30b0;
    pub const SW2WBM_RELEASE_HP: u32 = 0x30b8;
    pub const WBM2SW0_RELEASE_HP: u32 = 0x30c0;
    pub const WBM2SW1_RELEASE_HP: u32 = WBM2SW0_RELEASE_HP + SRNG_R2_RING_STRIDE;
    pub const WBM2SW2_RELEASE_HP: u32 = WBM2SW0_RELEASE_HP + 2 * SRNG_R2_RING_STRIDE;
    pub const WBM2SW3_RELEASE_HP: u32 = WBM2SW0_RELEASE_HP + 3 * SRNG_R2_RING_STRIDE;
    pub const WBM2SW4_RELEASE_HP: u32 = WBM2SW0_RELEASE_HP + 4 * SRNG_R2_RING_STRIDE;

    pub const IDLE_LINK: SrngRingMmio =
        SrngRingMmio::new("WBM_IDLE_LINK", BASE, IDLE_LINK_BASE_LSB, IDLE_LINK_HP);
    pub const SW2WBM_RELEASE: SrngRingMmio = SrngRingMmio::new(
        "SW2WBM_RELEASE",
        BASE,
        SW2WBM_RELEASE_BASE_LSB,
        SW2WBM_RELEASE_HP,
    );
    pub const WBM2SW0: SrngRingMmio = SrngRingMmio::new(
        "WBM2SW0",
        BASE,
        WBM2SW0_RELEASE_BASE_LSB,
        WBM2SW0_RELEASE_HP,
    );
    pub const WBM2SW1: SrngRingMmio = SrngRingMmio::new(
        "WBM2SW1",
        BASE,
        WBM2SW1_RELEASE_BASE_LSB,
        WBM2SW1_RELEASE_HP,
    );
    pub const WBM2SW2: SrngRingMmio = SrngRingMmio::new(
        "WBM2SW2",
        BASE,
        WBM2SW2_RELEASE_BASE_LSB,
        WBM2SW2_RELEASE_HP,
    );
    pub const WBM2SW3: SrngRingMmio = SrngRingMmio::new(
        "WBM2SW3",
        BASE,
        WBM2SW3_RELEASE_BASE_LSB,
        WBM2SW3_RELEASE_HP,
    );
    pub const WBM2SW4: SrngRingMmio = SrngRingMmio::new(
        "WBM2SW4",
        BASE,
        WBM2SW4_RELEASE_BASE_LSB,
        WBM2SW4_RELEASE_HP,
    );

    /// Return `WBM2SW(idx)` release ring for `idx` in `0..5`.
    pub const fn wbm2sw_release_ring(idx: u8) -> Result<SrngRingMmio> {
        match idx {
            0 => Ok(WBM2SW0),
            1 => Ok(WBM2SW1),
            2 => Ok(WBM2SW2),
            3 => Ok(WBM2SW3),
            4 => Ok(WBM2SW4),
            _ => Err(HwError::InvalidRingIndex(idx)),
        }
    }
}

/// IPQ8074 `UMAC_TQM_REG` (`0x0ca3_c000`) register ranges (Q6-owned TX queue manager).
pub mod tqm {
    use crate::hwio::wcss;

    pub const BASE: u32 = wcss::UMAC_TQM_BASE;
    pub const R0_BASE: u32 = BASE;
    pub const R1_BASE: u32 = BASE + 0x2000;
    pub const R2_HP_TP_BASE: u32 = BASE + 0x3000;
    pub const GEN_CTRL: u32 = 0x0000;
    pub const R0_RING_CFG_END: u32 = 0x0960;
    pub const R2_RING_HP_END: u32 = 0x305c;
}

/// IPQ8074 `UMAC_MAC_UMCMN_REG` (`0x0ca4_0000`) common IRQ / ring routing offsets.
pub mod umcmn {
    use crate::hwio::wcss;

    pub const BASE: u32 = wcss::UMAC_UMCMN_BASE;
    pub const GLOBAL_CFG: u32 = 0x0004;
    pub const RING_ROUTING_CTRL: u32 = 0x0010;
    pub const IRQ_MUX_START: u32 = 0x0038;
    pub const IRQ_MUX_END: u32 = 0x00c4;
    pub const MISC_STATUS: u32 = 0x0438;
}

/// Per-LMAC `RXDMA0` and `RXDMA1` physical base addresses (programmed by Q6 upon `HTT_H2T_SRING_SETUP`).
pub mod rxdma {
    use crate::hwio::wcss;
    use crate::{HwError, Result};

    pub const RXDMA0_LMAC_OFFSET: u32 = 0x0000_6000;
    pub const RXDMA1_LMAC_OFFSET: u32 = 0x0003_6000;

    /// Return `(RXDMA0_base, RXDMA1_base)` for LMAC `mac_id` (`0..3`).
    pub const fn bases_for_mac(mac_id: u8) -> Result<(u32, u32)> {
        if mac_id >= 3 {
            return Err(HwError::InvalidRadioIndex(mac_id));
        }
        let mac_base = wcss::WMAC0_BASE + (mac_id as u32) * wcss::WMAC_STRIDE;
        Ok((mac_base + RXDMA0_LMAC_OFFSET, mac_base + RXDMA1_LMAC_OFFSET))
    }
}

/// All primary host-visible UMAC SRNG rings on IPQ8074 (`ipq8074_regs`).
pub const IPQ8074_UMAC_SRNGS: &[SrngRingMmio] = &[
    tcl::SW2TCL1,
    tcl::SW2TCL2,
    tcl::SW2TCL3,
    tcl::SW2TCL4,
    tcl::SW2TCL_CMD,
    tcl::FW2TCL1,
    tcl::TCL_STATUS,
    reo::REO2SW1,
    reo::REO2SW2,
    reo::REO2SW3,
    reo::REO2SW4,
    reo::REO_EXCEPTION,
    reo::REO_REINJECT,
    reo::REO_CMD,
    reo::REO_STATUS,
    wbm::IDLE_LINK,
    wbm::SW2WBM_RELEASE,
    wbm::WBM2SW0,
    wbm::WBM2SW1,
    wbm::WBM2SW2,
    wbm::WBM2SW3,
    wbm::WBM2SW4,
];

/// Look up any UMAC SRNG ring descriptor by exact name (e.g. `"REO2SW1"`, `"WBM2SW0"`).
pub fn find_umac_srng(name: &str) -> Result<SrngRingMmio> {
    let mut i = 0usize;
    while i < IPQ8074_UMAC_SRNGS.len() {
        let ring = IPQ8074_UMAC_SRNGS[i];
        if ring.name == name {
            return Ok(ring);
        }
        i += 1;
    }
    Err(HwError::InvalidRingIndex(u8::MAX))
}
