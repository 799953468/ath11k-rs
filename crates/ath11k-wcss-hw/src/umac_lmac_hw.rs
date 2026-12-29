//! Typed `#![no_std]` UMAC data-path (`TQM`, `TCL`, `REO`, `WBM`, `UMCMN`, `RXDMA0/1`)
//! and LMAC hardware MAC (`WMAC0/1/2`: `HWSCH`, `PDG`, `TXDMA`, `MCMN`, `RXPCU`, `TXPCU`,
//! `AMPI`, `CRYPTO`, `RXOLE`, `TXOLE`) register drivers & descriptors for **Qualcomm IPQ8074 (Hawkeye hw2.0)**.
//!
//! Every register offset, bitmask, initialization write, and descriptor field is verified
//! directly against `q6_fw.elf` (`WLAN.HK.2.9.0.1-02146`) and Linux 7.3.9 `ath11k.ko`
//! (see `docs/ipq8074-lmac-umac-re.md`).

use crate::hwio;
use crate::lmac::{WmacId, WmacSubBlock};
use crate::srng_hw::{self, r0_field, SrngRingMmio};
use crate::{HwError, Result};

/// Abstraction over 32-bit MMIO register accesses so every hardware controller runs
/// zero-cost on bare-metal Hexagon Q6 (`PhysMmio`) and is fully unit-testable on host.
pub trait RegIo {
    /// Read a 32-bit hardware register at physical address `phys_addr`.
    fn read32(&self, phys_addr: u32) -> u32;

    /// Write a 32-bit value to hardware register at physical address `phys_addr`.
    fn write32(&mut self, phys_addr: u32, value: u32);

    /// Issue a full memory / device ordering barrier.
    fn barrier(&self) {
        hwio::mmio_barrier();
    }

    /// Write a 32-bit value followed by a device ordering barrier.
    fn write32_barrier(&mut self, phys_addr: u32, value: u32) {
        self.write32(phys_addr, value);
        self.barrier();
    }

    /// Read-modify-write register `phys_addr`: `(old & keep_mask) | set_bits`.
    fn rmw_keep(&mut self, phys_addr: u32, keep_mask: u32, set_bits: u32) -> u32 {
        let old = self.read32(phys_addr);
        let updated = (old & keep_mask) | set_bits;
        self.write32(phys_addr, updated);
        updated
    }
}

/// Zero-sized direct physical MMIO backend for bare-metal IPQ8074 Q6 execution
/// (1:1 physical address space `0x0c00_0000..0x0dff_ffff`).
#[derive(Debug, Clone, Copy, Default)]
pub struct PhysMmio;

impl RegIo for PhysMmio {
    #[inline(always)]
    fn read32(&self, phys_addr: u32) -> u32 {
        // SAFETY: Callers using `PhysMmio` execute on IPQ8074 Q6 with WCSS clocks ungated
        // and 4-byte-aligned register offsets from the verified hardware map.
        unsafe { hwio::mmio_read32(phys_addr as usize) }
    }

    #[inline(always)]
    fn write32(&mut self, phys_addr: u32, value: u32) {
        // SAFETY: Same preconditions as `read32`.
        unsafe { hwio::mmio_write32(phys_addr as usize, value) }
    }

    #[inline(always)]
    fn barrier(&self) {
        hwio::mmio_barrier();
    }
}

// ============================================================================
// 1. UMAC Register Offset Constants (Verified from q6_fw.elf `wal_dev_init.c`)
// ============================================================================

/// `UMAC_TQM_REG` (`0x0ca3_c000`) register offsets & masks.
pub mod tqm_reg {
    use crate::hwio::wcss;

    pub const BASE: u32 = wcss::UMAC_TQM_BASE;
    pub const GEN_CONTROL: u32 = 0x0000;
    pub const TCL2TQM_ENT_RING_BASE_LSB: u32 = 0x0010;
    pub const CMD_RING0_BASE_LSB: u32 = 0x00c0;
    pub const TQM2WBM_REL_RING_BASE_LSB: u32 = 0x02d0;
    pub const WBM2TQM_DESC_RING_BASE_LSB: u32 = 0x0328;
    pub const FLOW_QUEUE_CTRL: u32 = 0x046c;
    pub const TX_COMP_ROUTING: u32 = 0x04e0;
    pub const AGING_TIMER_CTRL: u32 = 0x0530;
    pub const QDESC_CACHE_CFG0: u32 = 0x0604;
    pub const QDESC_CACHE_CFG1: u32 = 0x069c;
    pub const QDESC_CACHE_CFG2: u32 = 0x0734;
    pub const HW_RING_SYNC: u32 = 0x0960;

    pub const R2_TCL2TQM_HP: u32 = 0x3000;
    pub const R2_CMD_RING0_HP: u32 = 0x3010;
    pub const R2_TQM2WBM_HP: u32 = 0x3040;
    pub const R2_WBM2TQM_HP: u32 = 0x3048;
    pub const R2_WBM2TQM_TP: u32 = 0x304c;

    pub const TX_COMP_ROUTING_KEEP_MASK: u32 = 0x0007_efbf;
    pub const TX_COMP_ROUTING_SET_VAL: u32 = 0x0038_1000;
    pub const FLOW_QUEUE_CACHE_DISABLE_BIT: u32 = 1 << 17;
    pub const AGING_TIMER_PERIOD_DEFAULT: u32 = 0x0000_6400;
    pub const AGING_TIMER_ENABLE_BIT: u32 = 1 << 31;
}

/// `UMAC_MAC_TCL_REG` (`0x0ca4_4000`) & `CMN_PARSER` (`0x0ca4_7000`) register offsets.
pub mod tcl_reg {
    use crate::hwio::wcss;

    pub const BASE: u32 = wcss::UMAC_TCL_BASE;
    pub const CMN_PARSER_BASE: u32 = wcss::UMAC_CMN_PARSER_BASE;

    pub const CONS_RING_CMN_CTRL: u32 = 0x0014;
    pub const MISC_CTRL: u32 = 0x0028;
    pub const CONFIG_SEARCH_QUEUE: u32 = 0x04e4;
    pub const AST_BASE_ADDR_LSB: u32 = 0x0864;
    pub const AST_BASE_ADDR_MSB: u32 = 0x0868;
    pub const AST_HASH_ENTRY_COUNT: u32 = 0x086c;
    pub const ASE_SEARCH_CTRL: u32 = 0x0870;

    pub const CMN_PARSER_ENABLE: u32 = 0x004c;

    pub const SW_RING_HALT_MASK: u32 = (1 << 7) | (7 << 3);
    pub const HEADER_FORWARD: u32 = (1 << 2) | (1 << 1);
    pub const MISC_CTRL_TO_FW: u32 = 1 << 1;
    pub const MISC_CTRL_CCE_EN: u32 = 1 << 3;
    pub const MISC_CTRL_TQM_ROUTE_VAL: u32 = 0x0114_0000;
}

/// `UMAC_REO_REG` (`0x0ca3_8000`) register offsets (Q6-owned vs host-owned clearly separated).
pub mod reo_reg {
    use crate::hwio::wcss;

    pub const BASE: u32 = wcss::UMAC_REO_BASE;
    pub const GEN_ENABLE: u32 = 0x0000;

    /// Host-owned (`ath11k_hw_ipq8074_reo_setup`) — Q6 MUST NOT overwrite these!
    pub const HOST_DEST_RING_CTRL_IX_0: u32 = 0x0004;
    pub const HOST_DEST_RING_CTRL_IX_1: u32 = 0x0008;
    pub const HOST_DEST_RING_CTRL_IX_2: u32 = 0x000c;
    pub const HOST_DEST_RING_CTRL_IX_3: u32 = 0x0010;
    pub const HOST_AGING_THRESHOLD_IX_0: u32 = 0x0564;
    pub const HOST_AGING_THRESHOLD_IX_1: u32 = 0x0568;
    pub const HOST_AGING_THRESHOLD_IX_2: u32 = 0x056c;
    pub const HOST_AGING_THRESHOLD_IX_3: u32 = 0x0570;

    /// `(BASE_MSB offset, REO_GEN_ENABLE bit)` pairs scanned by Q6 at `0x4b365814..0x4b365a7c`.
    pub const RING_ENABLE_MAP: [(u32, u32); 15] = [
        (0x0038, 1 << 8),  // RXDMA2REO0
        (0x0090, 1 << 9),  // RXDMA2REO1
        (0x00e8, 1 << 10), // RXDMA2REO2
        (0x0140, 1 << 11), // WBM2REO_LINK
        (0x02a0, 1 << 12), // REO2SW1
        (0x02f8, 1 << 13), // REO2SW2
        (0x0350, 1 << 14), // REO2SW3
        (0x03a8, 1 << 15), // REO2SW4
        (0x0458, 1 << 16), // REO2FW
        (0x0400, 1 << 17), // REO2TCL / host exception
        (0x04b0, 1 << 18), // REO_RELEASE
        (0x0508, 1 << 19), // REO_STATUS
        (0x0198, 1 << 20), // REO_CMD
        (0x01f0, 1 << 21), // SW2REO_REINJECT
        (0x0248, 1 << 22), // SW2REO1
    ];

    pub const GEN_ENABLE_GLOBAL_BIT: u32 = 1 << 0;
    pub const RING_SIZE_MSB_MASK: u32 = 0x00ff_ff00;
    pub const DEST_RING_SIZE_MSB_MASK: u32 = 0x0fff_ff00;
}

/// `UMAC_WBM_REG` (`0x0ca3_4000`) & `UMAC_MAC_UMCMN_REG` (`0x0ca4_0000`) register offsets.
pub mod wbm_umcmn_reg {
    use crate::hwio::wcss;

    pub const WBM_BASE: u32 = wcss::UMAC_WBM_BASE;
    pub const WBM_IDLE_LIST_CONTROL: u32 = 0x0000;
    pub const WBM_RELEASE_RING_ENABLE: u32 = 0x0004;
    pub const WBM_LINK_RING_ENABLE: u32 = 0x000c;
    pub const WBM_SW_RELEASE_RING_ENABLE: u32 = 0x0010;

    pub const WBM_IDLE_CTRL_KEEP_MASK: u32 = 0x0000_0082;
    pub const WBM_IDLE_CTRL_SET_VAL: u32 = 0x0000_007d;

    /// `(BASE_MSB offset, enable bit)` for `WBM+0x0004`.
    pub const RELEASE_RING_ENABLE_MAP: [(u32, u32); 8] = [
        (0x00d4, 1 << 0), // PPE
        (0x012c, 1 << 1), // TQM
        (0x0184, 1 << 2), // REO
        (0x01dc, 1 << 3), // SW
        (0x0234, 1 << 4), // FW
        (0x028c, 1 << 5), // RXDMA0
        (0x02e4, 1 << 6), // RXDMA1
        (0x033c, 1 << 7), // RXDMA2
    ];

    /// `(BASE_MSB offset, enable bit)` for `WBM+0x000c`.
    pub const LINK_RING_ENABLE_MAP: [(u32, u32); 7] = [
        (0x05a4, 1 << 0), // WBM2TQM
        (0x05fc, 1 << 1), // WBM2REO
        (0x0654, 1 << 2), // WBM2SW
        (0x06ac, 1 << 3), // WBM2FW
        (0x0704, 1 << 4), // WBM2RXDMA0
        (0x075c, 1 << 5), // WBM2RXDMA1
        (0x07b4, 1 << 6), // WBM2RXDMA2
    ];

    /// `(BASE_MSB offset, enable bit)` for `WBM+0x0010`.
    pub const SW_RELEASE_RING_ENABLE_MAP: [(u32, u32); 6] = [
        (0x08bc, 1 << 0), // WBM2FW_RELEASE
        (0x0914, 1 << 1), // WBM2SW0 (TX_COMP 0)
        (0x096c, 1 << 2), // WBM2SW1 (TX_COMP 1)
        (0x09c4, 1 << 3), // WBM2SW2 (TX_COMP 2)
        (0x0a1c, 1 << 4), // WBM2SW3 (RX_ERR / REL)
        (0x0a74, 1 << 5), // WBM2SW4 (aux)
    ];

    pub const UMCMN_BASE: u32 = wcss::UMAC_UMCMN_BASE;

    /// Verified `UMCMN` IRQ mux init table (`0x4b365d40..0x4b365e50`).
    pub const UMCMN_IRQ_MUX_INIT: [(u32, u32); 13] = [
        (0x0080, 0x0001_ffff),
        (0x0084, 0x00ff_ffff),
        (0x0088, 0x0001_007f),
        (0x008c, 0x0000_000f),
        (0x0090, 0xff3f_ffff),
        (0x0094, 0x1fff_ffff),
        (0x0098, 0x1fff_ffff),
        (0x009c, 0x0000_7fff),
        (0x00a0, 0xffff_000f),
        (0x00a4, 0xffff_ff7f),
        (0x00a8, 0x00ff_ffff),
        (0x00ac, 0x0000_ffff),
        (0x00b0, 0x0003_ffff),
    ];
}

// ============================================================================
// 2. UMAC Hardware Controllers (`TQM`, `TCL`, `REO`, `WBM`, `UMCMN`, `RXDMA0/1`)
// ============================================================================

/// Transmit Queue Manager (`TQM`, `0x0ca3_c000`) controller.
#[derive(Debug, Clone, Copy, Default)]
pub struct TqmController;

impl TqmController {
    /// Physical base address of `UMAC_TQM_REG`.
    pub const fn phys_base() -> u32 {
        tqm_reg::BASE
    }

    /// Physical address of a `TQM` register at `offset`.
    pub const fn reg(offset: u32) -> u32 {
        tqm_reg::BASE + offset
    }

    /// Execute the exact Q6 `TQM` global initialization sequence (`0x4b1a58b0` & `0x4b3657c4`).
    pub fn init<IO: RegIo>(&self, io: &mut IO) {
        // 1. Route TX completions to WBM and configure descriptor cache policy (`TQM+0x04e0`).
        io.rmw_keep(
            Self::reg(tqm_reg::TX_COMP_ROUTING),
            tqm_reg::TX_COMP_ROUTING_KEEP_MASK,
            tqm_reg::TX_COMP_ROUTING_SET_VAL,
        );

        // 2. Clear reset/halt bits in `TQM+0x0000`, then set bit 0 (`TQM_ENABLE`).
        let gen0 = io.read32(Self::reg(tqm_reg::GEN_CONTROL));
        let gen1 = gen0 & 0x0000_001b;
        io.write32(Self::reg(tqm_reg::GEN_CONTROL), gen1);
        let gen2 = gen1 & 0x0000_001d;
        io.write32(Self::reg(tqm_reg::GEN_CONTROL), gen2);
        let gen3 = (io.read32(Self::reg(tqm_reg::GEN_CONTROL)) & 0x0000_001e) | 0x0000_0001;
        io.write32(Self::reg(tqm_reg::GEN_CONTROL), gen3);

        // 3. Enable hardware flow-queue cache by clearing bit 17 (`TQM+0x046c`).
        let fq_ctrl = io.read32(Self::reg(tqm_reg::FLOW_QUEUE_CTRL));
        io.write32(
            Self::reg(tqm_reg::FLOW_QUEUE_CTRL),
            fq_ctrl & !tqm_reg::FLOW_QUEUE_CACHE_DISABLE_BIT,
        );

        // 4. Arm TQM aging/watchdog timer (`TQM+0x0530 = 0x8000_6400`).
        let cur = io.read32(Self::reg(tqm_reg::AGING_TIMER_CTRL));
        let with_period = (cur & 0xf000_0000) | tqm_reg::AGING_TIMER_PERIOD_DEFAULT;
        let masked = with_period & 0x73ff_ffff;
        io.write32_barrier(
            Self::reg(tqm_reg::AGING_TIMER_CTRL),
            masked | tqm_reg::AGING_TIMER_ENABLE_BIT,
        );
    }

    /// Program the 3 flow-queue / MPDU-queue descriptor cache control registers (`+0x0604/+0x069c/+0x0734`).
    pub fn configure_flow_queue_cache<IO: RegIo>(
        &self,
        io: &mut IO,
        cfg0: u32,
        cfg1: u32,
        cfg2: u32,
    ) {
        io.write32(Self::reg(tqm_reg::QDESC_CACHE_CFG0), cfg0);
        io.write32(Self::reg(tqm_reg::QDESC_CACHE_CFG1), cfg1);
        io.write32_barrier(Self::reg(tqm_reg::QDESC_CACHE_CFG2), cfg2);
    }
}

/// Transmit Classification Layer (`TCL`, `0x0ca4_4000`) & `CMN_PARSER` (`0x0ca4_7000`) controller.
#[derive(Debug, Clone, Copy, Default)]
pub struct TclController;

impl TclController {
    /// Physical base address of `UMAC_MAC_TCL_REG`.
    pub const fn phys_base() -> u32 {
        tcl_reg::BASE
    }

    /// Physical address of a `TCL` register at `offset`.
    pub const fn reg(offset: u32) -> u32 {
        tcl_reg::BASE + offset
    }

    /// Program the address search table and the maximum number of hash probes.
    pub fn configure_ast<IO: RegIo>(
        &self,
        io: &mut IO,
        ast_base_paddr: u64,
        ast_entries: u16,
        max_search: u8,
    ) {
        let base_lo = ast_base_paddr as u32;
        let base_hi = ((ast_base_paddr >> 32) as u32) & 0x0000_00ff;
        io.write32(Self::reg(tcl_reg::AST_BASE_ADDR_LSB), base_lo);
        io.write32(Self::reg(tcl_reg::AST_BASE_ADDR_MSB), base_hi);
        io.write32(
            Self::reg(tcl_reg::AST_HASH_ENTRY_COUNT),
            u32::from(ast_entries),
        );
        io.rmw_keep(
            Self::reg(tcl_reg::ASE_SEARCH_CTRL),
            !0xff,
            u32::from(max_search),
        );
        io.barrier();
    }

    /// Configure classification before releasing the host command and data rings.
    pub fn init<IO: RegIo>(&self, io: &mut IO, enable_cce: bool) {
        let cce = if enable_cce {
            tcl_reg::MISC_CTRL_CCE_EN
        } else {
            0
        };
        io.rmw_keep(
            Self::reg(tcl_reg::MISC_CTRL),
            0xfeeb_f1e1,
            tcl_reg::MISC_CTRL_TQM_ROUTE_VAL | cce,
        );
        io.rmw_keep(Self::reg(tcl_reg::CONFIG_SEARCH_QUEUE), 0x00ff_fc3c, 1 << 8);
        io.rmw_keep(Self::reg(tcl_reg::CONFIG_SEARCH_QUEUE), 0x00ff_fdcc, 1 << 5);
        io.rmw_keep(
            tcl_reg::CMN_PARSER_BASE + tcl_reg::CMN_PARSER_ENABLE,
            0x0000_0f00,
            0x0000_00ff,
        );

        // Bits 7 and 3..5 request a halt. The corresponding status bits 12
        // and 8..10 are read-only and share this register.
        io.rmw_keep(
            Self::reg(tcl_reg::CONS_RING_CMN_CTRL),
            0x000f_ffff & !tcl_reg::SW_RING_HALT_MASK,
            tcl_reg::HEADER_FORWARD,
        );
        io.barrier();
    }
}

/// Receive Reorder Engine (`REO`, `0x0ca3_8000`) Q6-side controller.
///
/// Strictly avoids overwriting host-owned `DEST_RING_CTRL_IX_0..3` (`+0x0004..+0x0010`)
/// and `AGING_THRESHOLD_IX_0..3` (`+0x0564..+0x0570`) programmed by Linux `ath11k.ko`.
#[derive(Debug, Clone, Copy, Default)]
pub struct ReoController;

impl ReoController {
    /// Physical base address of `UMAC_REO_REG`.
    pub const fn phys_base() -> u32 {
        reo_reg::BASE
    }

    /// Physical address of a `REO` register at `offset`.
    pub const fn reg(offset: u32) -> u32 {
        reo_reg::BASE + offset
    }

    /// Preserve host aging, fragment routing and PN checking when enabling rings.
    pub fn enable_configured_rings<IO: RegIo>(&self, io: &mut IO) -> u32 {
        let mut gen_en = io.read32(Self::reg(reo_reg::GEN_ENABLE)) & 0x7fff_ffff;
        let mut i = 0usize;
        while i < reo_reg::RING_ENABLE_MAP.len() {
            let (msb_off, en_bit) = reo_reg::RING_ENABLE_MAP[i];
            let msb = io.read32(Self::reg(msb_off));
            let size_mask = if (0x02a0..=0x0400).contains(&msb_off) {
                reo_reg::DEST_RING_SIZE_MSB_MASK
            } else {
                reo_reg::RING_SIZE_MSB_MASK
            };
            if msb & size_mask != 0 {
                gen_en |= en_bit;
            }
            i += 1;
        }
        gen_en |= reo_reg::GEN_ENABLE_GLOBAL_BIT;
        io.write32_barrier(Self::reg(reo_reg::GEN_ENABLE), gen_en);
        gen_en
    }
}

/// Wireless Buffer Manager (`WBM`, `0x0ca3_4000`) & `UMCMN` (`0x0ca4_0000`) controller.
#[derive(Debug, Clone, Copy, Default)]
pub struct WbmController;

impl WbmController {
    /// Physical base address of `UMAC_WBM_REG`.
    pub const fn phys_base() -> u32 {
        wbm_umcmn_reg::WBM_BASE
    }

    /// Physical address of a `WBM` register at `offset`.
    pub const fn reg(offset: u32) -> u32 {
        wbm_umcmn_reg::WBM_BASE + offset
    }

    /// Physical address of a `UMCMN` register at `offset`.
    pub const fn umcmn_reg(offset: u32) -> u32 {
        wbm_umcmn_reg::UMCMN_BASE + offset
    }

    /// Execute the exact Q6 `WBM` global & ring-mask enable sequence (`0x4b365a88..0x4b365bfc`).
    /// Returns `(link_mask, release_mask, sw_release_mask)`.
    pub fn enable_configured_rings<IO: RegIo>(&self, io: &mut IO) -> (u32, u32, u32) {
        // 1. `WBM+0x0000`: `(old & 0x82) | 0x7d`.
        io.rmw_keep(
            Self::reg(wbm_umcmn_reg::WBM_IDLE_LIST_CONTROL),
            wbm_umcmn_reg::WBM_IDLE_CTRL_KEEP_MASK,
            wbm_umcmn_reg::WBM_IDLE_CTRL_SET_VAL,
        );

        // 2. `WBM+0x000c`: WBM -> Consumer link rings.
        let mut link_mask = 0u32;
        let mut i = 0usize;
        while i < wbm_umcmn_reg::LINK_RING_ENABLE_MAP.len() {
            let (msb_off, bit) = wbm_umcmn_reg::LINK_RING_ENABLE_MAP[i];
            if (io.read32(Self::reg(msb_off)) & reo_reg::RING_SIZE_MSB_MASK) != 0 {
                link_mask |= bit;
            }
            i += 1;
        }
        io.write32(Self::reg(wbm_umcmn_reg::WBM_LINK_RING_ENABLE), link_mask);

        // 3. `WBM+0x0004`: Producer -> WBM release rings.
        let mut rel_mask = 0u32;
        let mut j = 0usize;
        while j < wbm_umcmn_reg::RELEASE_RING_ENABLE_MAP.len() {
            let (msb_off, bit) = wbm_umcmn_reg::RELEASE_RING_ENABLE_MAP[j];
            if (io.read32(Self::reg(msb_off)) & reo_reg::RING_SIZE_MSB_MASK) != 0 {
                rel_mask |= bit;
            }
            j += 1;
        }
        io.write32(Self::reg(wbm_umcmn_reg::WBM_RELEASE_RING_ENABLE), rel_mask);

        // 4. `WBM+0x0010`: Host SW release / TX completion rings (`SW2WBM`, `WBM2SW0..4`).
        let mut sw_mask = 0u32;
        let mut k = 0usize;
        while k < wbm_umcmn_reg::SW_RELEASE_RING_ENABLE_MAP.len() {
            let (msb_off, bit) = wbm_umcmn_reg::SW_RELEASE_RING_ENABLE_MAP[k];
            // WBM2SW has a 20-bit size. Linux allocates 32768 x 8 DWORDs,
            // so reading just the low 16 bits would disable all TX completions.
            let size_mask = if bit == 1 { 0x00ff_ff00 } else { 0x0fff_ff00 };
            if io.read32(Self::reg(msb_off)) & size_mask != 0 {
                sw_mask |= bit;
            }
            k += 1;
        }
        io.write32_barrier(
            Self::reg(wbm_umcmn_reg::WBM_SW_RELEASE_RING_ENABLE),
            sw_mask,
        );

        (link_mask, rel_mask, sw_mask)
    }

    /// Program all 13 `UMCMN` (`0x0ca4_0080..0x0ca4_00b0`) UMAC SRNG interrupt mux masks.
    pub fn init_umcmn_irq_mux<IO: RegIo>(&self, io: &mut IO) {
        let mut i = 0usize;
        while i < wbm_umcmn_reg::UMCMN_IRQ_MUX_INIT.len() {
            let (off, val) = wbm_umcmn_reg::UMCMN_IRQ_MUX_INIT[i];
            io.write32(Self::umcmn_reg(off), val);
            i += 1;
        }
        io.barrier();
    }
}

/// Summary report returned by [`init_umac_datapath`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UmacInitStatus {
    pub reo_gen_enable: u32,
    pub wbm_link_mask: u32,
    pub wbm_release_mask: u32,
    pub wbm_sw_release_mask: u32,
}

/// Safe master UMAC hardware data-path initializer (`TCL`, `TQM`, `REO`, `WBM`, `UMCMN`).
///
/// Follows Q6's verified bring-up order (`0x4b365094..0x4b365e50`) while strictly
/// preserving host-owned `REO` aging (`+0x0564..+0x0570`) and destination ring hash
/// (`+0x0004..+0x0010`) registers.
pub fn init_umac_datapath<IO: RegIo>(
    io: &mut IO,
    ast_base_paddr: u64,
    ast_entries: u16,
) -> Result<UmacInitStatus> {
    if ast_entries == 0 || ast_entries > 4096 {
        return Err(HwError::InvalidLength {
            expected: 4096,
            actual: usize::from(ast_entries),
        });
    }

    let tcl = TclController;
    let tqm = TqmController;
    let reo = ReoController;
    let wbm = WbmController;

    // 1. TCL AST base + global TQM routing + CMN_PARSER + SW2TCL enable.
    tcl.configure_ast(io, ast_base_paddr, ast_entries, 1);
    tcl.init(io, false);

    // 2. TQM global enable + TX comp routing + flow-queue cache + watchdog.
    tqm.init(io);

    // 3. REO global + configured ring enable (preserving host aging & hash regs).
    let reo_gen_enable = reo.enable_configured_rings(io);

    // 4. WBM global + link/release/SW-release masks.
    let (wbm_link_mask, wbm_release_mask, wbm_sw_release_mask) = wbm.enable_configured_rings(io);

    // 5. UMCMN IRQ mux masks.
    wbm.init_umcmn_irq_mux(io);

    Ok(UmacInitStatus {
        reo_gen_enable,
        wbm_link_mask,
        wbm_release_mask,
        wbm_sw_release_mask,
    })
}

// ============================================================================
// 3. Per-LMAC `RXDMA0` (+0x06000) & `RXDMA1` (+0x36000) Controller
// ============================================================================

/// LMAC RXDMA hardware ring selector (matching `HTT_H2T_MSG_TYPE_SRING_SETUP` and `whal_recv.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RxdmaRingKind {
    /// `RXDMA0 + 0x0070` / R2 `+0x2008` (`RX_SRC_RING_LOCAL_PKT`, Q6 mgmt/FW RX).
    LocalPkt,
    /// `RXDMA0 + 0x00e0` / R2 `+0x2010` (`HAL_RXDMA_BUF`, Host/NSS data RX refill, `ring_type=0x0e`).
    RemotePktBuf,
    /// FW2RXDMA status buffers.
    LocalDesc,
    /// WBM2RXDMA link descriptors for host traffic.
    WbmLink,
    /// FW2RXDMA link descriptors for local traffic.
    LocalLink,
    /// RXDMA error and flush releases to WBM.
    WbmDest,
    /// RXDMA to REO entrance ring.
    ReoDest,
    /// `RXDMA0 + 0x02bc` / R2 `+0x2038` (`RX_DEST_RING_HOST_DEST`).
    HostDest,
    /// `RXDMA0 + 0x0314` / R2 `+0x2040` (`RX_DEST_RING_FW_DEST`, Q6 OTA Mgmt/FW RX).
    FwDest,
    /// `RXDMA1 + 0x00e0` / R2 `+0x2010` (`HAL_RXDMA_MONITOR_BUF`, `ring_type=0x10`).
    MonitorPktBuf,
    /// `RXDMA1 + 0x0150` / R2 `+0x2018` (`HAL_RXDMA_MONITOR_STATUS`, `ring_type=0x0f`).
    MonitorStatus,
    /// FW2RXDMA1 monitor link descriptors.
    MonitorDesc,
    /// `RXDMA1 + 0x02bc` / R2 `+0x2038` (`HAL_RXDMA_MONITOR_DST`, `ring_type=0x11`).
    MonitorDest,
}

impl RxdmaRingKind {
    /// Decode an `HTT_H2T_MSG_TYPE_SRING_SETUP` `ring_type` byte into an LMAC RXDMA ring.
    /// Supports both legacy HAL ring-type IDs (`0x0e..=0x11`) and stock `q6_fw.elf` `0x4b4365bc`
    /// jump-table ring types (`0..=7, 14`).
    pub const fn from_htt_ring_type(ring_type: u8) -> Option<Self> {
        match ring_type {
            0 | 6 => Some(RxdmaRingKind::ReoDest),
            1 | 0x0e => Some(RxdmaRingKind::RemotePktBuf),
            2 | 7 | 0x10 => Some(RxdmaRingKind::MonitorPktBuf),
            3 | 0x11 => Some(RxdmaRingKind::MonitorDest),
            4 | 0x0f => Some(RxdmaRingKind::MonitorStatus),
            5 => Some(RxdmaRingKind::HostDest),
            _ => None,
        }
    }

    /// Linux HTT packs the ring ID in byte 2 and the direction in byte 3.
    pub const fn from_htt_setup(ring_type: u8, ring_id: u8) -> Option<Self> {
        match (ring_type, ring_id) {
            // Linux `ath11k` `enum htt_srng_ring_type` (0=HW_TO_SW, 1=SW_TO_HW, 2=SW_TO_SW) +
            // `enum htt_srng_ring_id`:
            // - 0: HTT_RXDMA_HOST_BUF_RING (SW_TO_HW -> RXDMA0 RemotePktBuf)
            // - 1: HTT_RXDMA_MONITOR_STATUS_RING (SW_TO_HW -> RXDMA1 MonitorStatus)
            // - 2: HTT_RXDMA_MONITOR_BUF_RING (SW_TO_HW / SW_TO_SW -> RXDMA1 MonitorPktBuf)
            // - 3: HTT_RXDMA_MONITOR_DESC_RING (SW_TO_HW -> RXDMA1 MonitorDesc)
            // - 4: HTT_RXDMA_MONITOR_DEST_RING (HW_TO_SW -> RXDMA1 MonitorDest)
            // - 7: HTT_RXDMA_NON_MONITOR_DEST_RING (HW_TO_SW -> RXDMA0 HostDest)
            (1, 0) => Some(RxdmaRingKind::RemotePktBuf),
            (1, 1) => Some(RxdmaRingKind::MonitorStatus),
            (1, 3) => Some(RxdmaRingKind::MonitorDesc),
            (1, 2) | (2, 2) => Some(RxdmaRingKind::MonitorPktBuf),
            (0, 4) => Some(RxdmaRingKind::MonitorDest),
            (0, 7) => Some(RxdmaRingKind::HostDest),
            // Legacy HAL ring-type IDs (`0x0e..=0x11`) & stock jump-table aliases:
            (0, 0x0e) | (1, 0x0e) | (0x0e, _) => Some(RxdmaRingKind::RemotePktBuf),
            (0, 0x0f) | (1, 0x0f) | (4, _) | (0x0f, _) => Some(RxdmaRingKind::MonitorStatus),
            (2, 0x10) | (7, _) | (0x10, _) => Some(RxdmaRingKind::MonitorPktBuf),
            (0, 0x11) | (2, 0x11) | (3, _) | (0x11, _) => Some(RxdmaRingKind::MonitorDest),
            (0, 0) | (6, _) => Some(RxdmaRingKind::ReoDest),
            (5, _) => Some(RxdmaRingKind::HostDest),
            (1, _) => Some(RxdmaRingKind::RemotePktBuf),
            (2, _) => Some(RxdmaRingKind::MonitorPktBuf),
            _ => None,
        }
    }

    /// A hardware producer reports HP. A hardware consumer reports TP.
    pub const fn is_dst_ring(self) -> bool {
        matches!(
            self,
            RxdmaRingKind::WbmDest
                | RxdmaRingKind::ReoDest
                | RxdmaRingKind::HostDest
                | RxdmaRingKind::FwDest
                | RxdmaRingKind::MonitorDest
        )
    }

    /// Target LMAC sub-block (`Rxdma0` or `Rxdma1`).
    pub const fn sub_block(self) -> WmacSubBlock {
        match self {
            RxdmaRingKind::LocalPkt
            | RxdmaRingKind::RemotePktBuf
            | RxdmaRingKind::LocalDesc
            | RxdmaRingKind::LocalLink
            | RxdmaRingKind::WbmLink
            | RxdmaRingKind::WbmDest
            | RxdmaRingKind::ReoDest
            | RxdmaRingKind::HostDest
            | RxdmaRingKind::FwDest => WmacSubBlock::Rxdma0,
            RxdmaRingKind::MonitorPktBuf
            | RxdmaRingKind::MonitorStatus
            | RxdmaRingKind::MonitorDesc
            | RxdmaRingKind::MonitorDest => WmacSubBlock::Rxdma1,
        }
    }

    /// R0 `BASE_LSB` offset relative to the owning `RXDMA0` or `RXDMA1` sub-block
    /// (verified from `wal_rx` ring table `0x4b2104c0..0x4b2105b4`).
    pub const fn r0_base_lsb_offset(self) -> u32 {
        match self {
            RxdmaRingKind::LocalPkt => 0x0070,
            RxdmaRingKind::RemotePktBuf => 0x00e0,
            RxdmaRingKind::LocalDesc => 0x0150,
            RxdmaRingKind::WbmLink => 0x01ac,
            RxdmaRingKind::LocalLink | RxdmaRingKind::MonitorDesc => 0x0208,
            RxdmaRingKind::ReoDest => 0x0264,
            RxdmaRingKind::WbmDest => 0x036c,
            RxdmaRingKind::HostDest => 0x02bc,
            RxdmaRingKind::FwDest => 0x0314,
            RxdmaRingKind::MonitorPktBuf => 0x00e0,
            RxdmaRingKind::MonitorStatus => 0x0150,
            RxdmaRingKind::MonitorDest => 0x02bc,
        }
    }

    /// R2 `HP` offset relative to the owning `RXDMA0` or `RXDMA1` sub-block (`TP` is `+4`,
    /// verified from `wal_rx` `0x4b2104c0..0x4b2105b4`).
    pub const fn r2_hp_offset(self) -> u32 {
        match self {
            RxdmaRingKind::LocalPkt => 0x2008,
            RxdmaRingKind::RemotePktBuf => 0x2010,
            RxdmaRingKind::LocalDesc => 0x2018,
            RxdmaRingKind::WbmLink => 0x2020,
            RxdmaRingKind::LocalLink | RxdmaRingKind::MonitorDesc => 0x2028,
            RxdmaRingKind::ReoDest => 0x2030,
            RxdmaRingKind::WbmDest => 0x2048,
            RxdmaRingKind::HostDest => 0x2038,
            RxdmaRingKind::FwDest => 0x2040,
            RxdmaRingKind::MonitorPktBuf => 0x2010,
            RxdmaRingKind::MonitorStatus => 0x2018,
            RxdmaRingKind::MonitorDest => 0x2038,
        }
    }
}

/// Parameters extracted from `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)` to program an LMAC RXDMA ring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxdmaRingConfig {
    pub kind: RxdmaRingKind,
    pub ring_id: u8,
    pub base_paddr: u64,
    pub ring_size_dwords: u16,
    pub entry_size_dwords: u8,
    /// Host/Consumer DDR writeback physical address for HP (DST rings) or TP (SRC rings).
    pub ptr_writeback_paddr: u64,
    pub misc_flags: u32,
}

/// Full 52-byte `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)` wire record (`0x4b1fbd50..0x4b1fc100`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttSringSetupParams {
    pub pdev_id: u8,
    pub ring_type: u8,
    pub ring_id: u8,
    pub base_paddr: u64,
    pub ring_size_dwords: u16,
    pub entry_size_dwords: u8,
    pub ring_misc_cfg: u8,
    pub head_off32_remote_paddr: u64,
    pub tail_off32_remote_paddr: u64,
    pub msi_paddr: u64,
    pub msi_data: u32,
    pub intr_timer_thres_us: u16,
    pub intr_batch_cntr_thres: u16,
    pub low_threshold: u16,
    pub ring_misc_cfg_2: u16,
}

impl HttSringSetupParams {
    /// Parse a raw `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)` payload (`>= 16` bytes; full wire is 52 B).
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 16 || payload[0] != 0x0b {
            return None;
        }
        let ru16 = |off: usize| -> u16 {
            if off + 2 <= payload.len() {
                u16::from_le_bytes([payload[off], payload[off + 1]])
            } else {
                0
            }
        };
        let ru32 = |off: usize| -> u32 {
            if off + 4 <= payload.len() {
                u32::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ])
            } else {
                0
            }
        };
        let ru64 = |off: usize| -> u64 { u64::from(ru32(off)) | (u64::from(ru32(off + 4)) << 32) };

        Some(Self {
            pdev_id: payload[1],
            ring_id: payload[2],
            ring_type: payload[3],
            base_paddr: ru64(0x04),
            ring_size_dwords: ru16(0x0c),
            entry_size_dwords: payload[0x0e],
            ring_misc_cfg: payload[0x0f],
            head_off32_remote_paddr: ru64(0x10),
            tail_off32_remote_paddr: ru64(0x18),
            msi_paddr: ru64(0x20),
            msi_data: ru32(0x28),
            intr_batch_cntr_thres: ru16(0x2c),
            intr_timer_thres_us: ru16(0x2e),
            low_threshold: ru16(0x30),
            ring_misc_cfg_2: ru16(0x32),
        })
    }

    /// Encode this `HttSringSetupParams` into the exact 52-byte `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)`
    /// wire format used by Linux 7.3.10 `ath11k.ko` (`ath11k_dp_tx_htt_srng_setup`).
    pub fn encode(&self) -> [u8; 52] {
        let mut out = [0u8; 52];
        out[0x00] = 0x0b;
        out[0x01] = self.pdev_id;
        out[0x02] = self.ring_id;
        out[0x03] = self.ring_type;
        let write_u16 = |buf: &mut [u8], off: usize, v: u16| {
            let b = v.to_le_bytes();
            buf[off] = b[0];
            buf[off + 1] = b[1];
        };
        let write_u32 = |buf: &mut [u8], off: usize, v: u32| {
            let b = v.to_le_bytes();
            buf[off] = b[0];
            buf[off + 1] = b[1];
            buf[off + 2] = b[2];
            buf[off + 3] = b[3];
        };
        let write_u64 = |buf: &mut [u8], off: usize, v: u64| {
            write_u32(buf, off, v as u32);
            write_u32(buf, off + 4, (v >> 32) as u32);
        };
        write_u64(&mut out, 0x04, self.base_paddr);
        write_u16(&mut out, 0x0c, self.ring_size_dwords);
        out[0x0e] = self.entry_size_dwords;
        out[0x0f] = self.ring_misc_cfg;
        write_u64(&mut out, 0x10, self.head_off32_remote_paddr);
        write_u64(&mut out, 0x18, self.tail_off32_remote_paddr);
        write_u64(&mut out, 0x20, self.msi_paddr);
        write_u32(&mut out, 0x28, self.msi_data);
        write_u16(&mut out, 0x2c, self.intr_batch_cntr_thres);
        write_u16(&mut out, 0x2e, self.intr_timer_thres_us);
        write_u16(&mut out, 0x30, self.low_threshold);
        write_u16(&mut out, 0x32, self.ring_misc_cfg_2);
        out
    }

    /// Resolve whether this `HTT_H2T_MSG_TYPE_SRING_SETUP` targets a SOC-wide UMAC data ring
    /// (`pdev_id == 0`: `SW2TCL1..3`, `REO2SW1..4`, `WBM2SW0..4`, `WBM_IDLE_LINK`) or a per-LMAC
    /// `RXDMA0`/`RXDMA1` ring (`pdev_id >= 1`).
    pub const fn resolve_target(&self) -> Option<HttSringTarget> {
        if self.pdev_id == 0 {
            return match UmacSringTarget::from_hal_ring(self.ring_type, self.ring_id) {
                Some(umac) => Some(HttSringTarget::Umac(umac)),
                None => None,
            };
        }
        if let Some(lmac) = RxdmaRingKind::from_htt_setup(self.ring_type, self.ring_id) {
            return Some(HttSringTarget::LmacRxdma(lmac));
        }
        None
    }

    fn configure_interrupts<IO: RegIo>(&self, io: &mut IO, r0: u32, is_dst: bool) {
        let timer_and_batch =
            (u32::from(self.intr_timer_thres_us) << 16) | u32::from(self.intr_batch_cntr_thres);
        if is_dst {
            io.write32(r0 + r0_field::PRODUCER_INT_SETUP, timer_and_batch);
        } else {
            io.write32(r0 + r0_field::CONSUMER_INT_SETUP_IX0, timer_and_batch);
            io.write32(
                r0 + r0_field::CONSUMER_INT_SETUP_IX1,
                u32::from(self.low_threshold),
            );
        }
        if self.msi_paddr != 0 {
            io.write32(r0 + r0_field::MSI_BASE_LSB, self.msi_paddr as u32);
            io.write32(r0 + r0_field::MSI_DATA, self.msi_data);
            io.write32(
                r0 + r0_field::MSI_BASE_MSB,
                ((self.msi_paddr >> 32) as u32 & 0xff) | (1 << 8),
            );
        }
    }
}

/// SOC-wide UMAC data-plane SRNG target (`TCL`, `REO`, `WBM`), matching Linux `ath11k/hal.h`
/// `enum hal_ring_type` and IPQ8074 `srng_hw` register maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UmacSringTarget {
    /// `HAL_TCL_DATA (5)`: `SW2TCL1..3` (`idx = 0..2`, Host/NSS TX Data -> TCL -> TQM).
    Sw2Tcl(u8),
    /// `HAL_TCL_CMD (6)`: `SW2TCL_CMD` (GSE AST commands).
    TclCmd,
    /// `HAL_TCL_STATUS (7)`: `TCL_STATUS`.
    TclStatus,
    /// `HAL_REO_DST (0)`: `REO2SW1..4` (`idx = 0..3`, REO -> Host/NSS RX Data).
    Reo2Sw(u8),
    /// `HAL_REO_EXCEPTION (1)`: `REO_EXCEPTION`.
    ReoException,
    /// `HAL_REO_REINJECT (2)`: `SW2REO_REINJECT`.
    ReoReinject,
    /// `HAL_REO_CMD (3)`: `REO_CMD`.
    ReoCmd,
    /// `HAL_REO_STATUS (4)`: `REO_STATUS`.
    ReoStatus,
    /// `HAL_WBM_IDLE_LINK (10)`: `WBM_IDLE_LINK` (link-descriptor refill pool).
    WbmIdleLink,
    /// `HAL_SW2WBM_RELEASE (11)`: `SW2WBM_RELEASE` (Host buffer return -> WBM).
    Sw2WbmRelease,
    /// `HAL_WBM2SW_RELEASE (12)`: `WBM2SW0..4` (`idx = 0..4`, TX completion / RX err -> Host/NSS).
    Wbm2SwRelease(u8),
}

impl UmacSringTarget {
    /// Linux `ath11k/hal.h` `enum hal_ring_type` wire constants for UMAC data rings.
    pub const HAL_REO_DST: u8 = 0;
    pub const HAL_REO_EXCEPTION: u8 = 1;
    pub const HAL_REO_REINJECT: u8 = 2;
    pub const HAL_REO_CMD: u8 = 3;
    pub const HAL_REO_STATUS: u8 = 4;
    pub const HAL_TCL_DATA: u8 = 5;
    pub const HAL_TCL_CMD: u8 = 6;
    pub const HAL_TCL_STATUS: u8 = 7;
    pub const HAL_WBM_IDLE_LINK: u8 = 10;
    pub const HAL_SW2WBM_RELEASE: u8 = 11;
    pub const HAL_WBM2SW_RELEASE: u8 = 12;

    /// Decode `(hal_ring_type, ring_id)` into a typed IPQ8074 UMAC SRNG target.
    pub const fn from_hal_ring(hal_ring_type: u8, ring_id: u8) -> Option<Self> {
        match hal_ring_type {
            Self::HAL_REO_DST => {
                if ring_id < 4 {
                    Some(Self::Reo2Sw(ring_id))
                } else {
                    None
                }
            }
            Self::HAL_REO_EXCEPTION => Some(Self::ReoException),
            Self::HAL_REO_REINJECT => Some(Self::ReoReinject),
            Self::HAL_REO_CMD => Some(Self::ReoCmd),
            Self::HAL_REO_STATUS => Some(Self::ReoStatus),
            Self::HAL_TCL_DATA => {
                if ring_id < 3 {
                    Some(Self::Sw2Tcl(ring_id))
                } else {
                    None
                }
            }
            Self::HAL_TCL_CMD => Some(Self::TclCmd),
            Self::HAL_TCL_STATUS => Some(Self::TclStatus),
            Self::HAL_WBM_IDLE_LINK => Some(Self::WbmIdleLink),
            Self::HAL_SW2WBM_RELEASE => Some(Self::Sw2WbmRelease),
            Self::HAL_WBM2SW_RELEASE => {
                if ring_id < 5 {
                    Some(Self::Wbm2SwRelease(ring_id))
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    /// Hardware producers update HP, hardware consumers update TP.
    pub const fn is_dst_ring(self) -> bool {
        matches!(
            self,
            Self::TclStatus
                | Self::Reo2Sw(_)
                | Self::ReoException
                | Self::ReoStatus
                | Self::Wbm2SwRelease(_)
        )
    }

    /// Return the exact verified IPQ8074 [`SrngRingMmio`] physical descriptor for this ring.
    pub const fn mmio(self) -> Option<SrngRingMmio> {
        match self {
            Self::Sw2Tcl(0) => Some(srng_hw::tcl::SW2TCL1),
            Self::Sw2Tcl(1) => Some(srng_hw::tcl::SW2TCL2),
            Self::Sw2Tcl(2) => Some(srng_hw::tcl::SW2TCL3),
            Self::TclCmd => Some(srng_hw::tcl::SW2TCL_CMD),
            Self::TclStatus => Some(srng_hw::tcl::TCL_STATUS),
            Self::Reo2Sw(0) => Some(srng_hw::reo::REO2SW1),
            Self::Reo2Sw(1) => Some(srng_hw::reo::REO2SW2),
            Self::Reo2Sw(2) => Some(srng_hw::reo::REO2SW3),
            Self::Reo2Sw(3) => Some(srng_hw::reo::REO2SW4),
            Self::ReoException => Some(srng_hw::reo::REO_EXCEPTION),
            Self::ReoReinject => Some(srng_hw::reo::REO_REINJECT),
            Self::ReoCmd => Some(srng_hw::reo::REO_CMD),
            Self::ReoStatus => Some(srng_hw::reo::REO_STATUS),
            Self::WbmIdleLink => Some(srng_hw::wbm::IDLE_LINK),
            Self::Sw2WbmRelease => Some(srng_hw::wbm::SW2WBM_RELEASE),
            Self::Wbm2SwRelease(0) => Some(srng_hw::wbm::WBM2SW0),
            Self::Wbm2SwRelease(1) => Some(srng_hw::wbm::WBM2SW1),
            Self::Wbm2SwRelease(2) => Some(srng_hw::wbm::WBM2SW2),
            Self::Wbm2SwRelease(3) => Some(srng_hw::wbm::WBM2SW3),
            Self::Wbm2SwRelease(4) => Some(srng_hw::wbm::WBM2SW4),
            _ => None,
        }
    }
}

/// Unified decoded target of a 52-byte `HTT_H2T_MSG_TYPE_SRING_SETUP (0x0b)` command.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttSringTarget {
    /// SOC-wide UMAC ring (`TCL`, `REO`, `WBM`).
    Umac(UmacSringTarget),
    /// Per-LMAC `RXDMA0` / `RXDMA1` ring.
    LmacRxdma(RxdmaRingKind),
}

/// SOC-wide UMAC SRNG programmer (`TCL1_DATA` / `SW2TCL1..3`, `REO2SW1..3`, `WBM2SW_RELEASE`,
/// `WBM_IDLE_LINK`) strictly preserving host-owned `REO` hash/aging registers (`+0x0004..+0x0010`
/// and `+0x0564..+0x0570`).
#[derive(Debug, Clone, Copy, Default)]
pub struct UmacSringController;

impl UmacSringController {
    /// Program a SOC-wide UMAC SRNG from a 52-byte [`HttSringSetupParams`] and synchronize
    /// `REO`/`WBM`/`TCL` hardware enable masks without overwriting host-owned `REO` hash/aging regs.
    pub fn setup_ring_from_htt<IO: RegIo>(
        &self,
        io: &mut IO,
        target: UmacSringTarget,
        params: &HttSringSetupParams,
    ) -> Option<SrngRingMmio> {
        let mmio = target.mmio()?;
        let r0 = mmio.r0_base_lsb_phys();
        let hp_reg = mmio.r2_hp_phys();
        let tp_reg = mmio.r2_tp_phys();

        // Quiesce ring prefetch before reprogramming BASE/SIZE/HP/TP.
        io.write32_barrier(r0 + r0_field::MISC, 0);
        io.write32(hp_reg, 0);
        io.write32(tp_reg, 0);

        let base_lo = params.base_paddr as u32;
        let base_msb =
            (((params.base_paddr >> 32) as u32) & 0xff) | (u32::from(params.ring_size_dwords) << 8);
        let id_val = (u32::from(params.ring_id) << 8) | u32::from(params.entry_size_dwords);
        let is_dst = target.is_dst_ring();
        let ptr_wb = if is_dst {
            params.head_off32_remote_paddr
        } else if params.tail_off32_remote_paddr != 0 {
            params.tail_off32_remote_paddr
        } else {
            params.head_off32_remote_paddr
        };
        let wb_lo = ptr_wb as u32;
        let wb_hi = ((ptr_wb >> 32) as u32) & 0xff;
        let misc = 0x40 | u32::from(params.ring_misc_cfg & 0x3f);

        io.write32(r0 + r0_field::BASE_LSB, base_lo);
        io.write32(r0 + r0_field::BASE_MSB, base_msb);
        io.write32(r0 + r0_field::ID, id_val);
        if is_dst {
            io.write32(r0 + r0_field::DST_HP_ADDR_LSB, wb_lo);
            io.write32(r0 + r0_field::DST_HP_ADDR_MSB, wb_hi);
            io.write32(r0 + r0_field::DST_DONE_CLEAR, 0);
        } else {
            io.write32(r0 + r0_field::SRC_TP_ADDR_LSB, wb_lo);
            io.write32(r0 + r0_field::SRC_TP_ADDR_MSB, wb_hi);
            io.write32(r0 + r0_field::SRC_DONE_CLEAR, 0);
        }
        params.configure_interrupts(io, r0, is_dst);
        io.write32_barrier(r0 + r0_field::MISC, misc);

        // Re-synchronize engine-level enable masks so newly wired UMAC rings are immediately live.
        self.sync_umac_ring_enables(io);
        Some(mmio)
    }

    /// Re-scan host-configured `REO` and `WBM` ring `BASE_MSB` registers and assert their enable
    /// bits in `REO+0x0000` and `WBM+0x0004/0c/10` (preserving host-owned `REO` hash/aging regs).
    pub fn sync_umac_ring_enables<IO: RegIo>(&self, io: &mut IO) -> (u32, u32, u32, u32) {
        let reo_gen = ReoController.enable_configured_rings(io);
        let (wbm_link, wbm_rel, wbm_sw_rel) = WbmController.enable_configured_rings(io);
        (reo_gen, wbm_link, wbm_rel, wbm_sw_rel)
    }
}

/// Full 56-byte `HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG (0x0c)` wire record (`0x4b1fca98..0x4b1fce64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttRxRingSelectionCfg {
    pub pdev_id: u8,
    pub ring_type: u8,
    pub flags: u8,
    pub rx_buf_size: u16,
    pub status_tlv_en: bool,
    pub pkt_type_en_flags: [u32; 4],
    pub rx_filter_tlv: u32,
    pub rx_packet_offset: u16,
    pub rx_header_offset: u16,
    pub rx_mpdu_start_offset: u16,
    pub rx_msdu_end_offset: u16,
    pub rx_attention_offset: u16,
    pub rx_mpdu_end_offset: u16,
    pub rx_msdu_start_offset: u16,
    pub rx_drop_threshold: u16,
}

impl HttRxRingSelectionCfg {
    /// Parse a raw `HTT_H2T_MSG_TYPE_RX_RING_SELECTION_CFG (0x0c)` payload (`>= 28` bytes; full 56 B).
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < 28 || payload[0] != 0x0c {
            return None;
        }
        if payload[3] & 4 != 0 && payload.len() < 0x2a {
            return None;
        }
        let ru16 = |off: usize| -> u16 {
            if off + 2 <= payload.len() {
                u16::from_le_bytes([payload[off], payload[off + 1]])
            } else {
                0
            }
        };
        let ru32 = |off: usize| -> u32 {
            if off + 4 <= payload.len() {
                u32::from_le_bytes([
                    payload[off],
                    payload[off + 1],
                    payload[off + 2],
                    payload[off + 3],
                ])
            } else {
                0
            }
        };
        let word1 = ru32(0x04);
        Some(Self {
            pdev_id: payload[1],
            ring_type: payload[2],
            flags: payload[3],
            rx_buf_size: (word1 & 0xffff) as u16,
            status_tlv_en: ((word1 >> 27) & 1) != 0,
            pkt_type_en_flags: [ru32(0x08), ru32(0x0c), ru32(0x10), ru32(0x14)],
            rx_filter_tlv: ru32(0x18),
            rx_packet_offset: ru16(0x1c),
            rx_header_offset: ru16(0x1e),
            rx_mpdu_end_offset: ru16(0x20),
            rx_mpdu_start_offset: ru16(0x22),
            rx_msdu_end_offset: ru16(0x24),
            rx_msdu_start_offset: ru16(0x26),
            rx_attention_offset: ru16(0x28),
            rx_drop_threshold: ru16(0x2c) & 0x03ff,
        })
    }

    /// Stock per-pdev software bookkeeping at +0x434 (0x4b1fcda4).
    /// RXOLE accepts the HTT bit order directly.
    pub const fn rxdma0_tlv_mask_0x434(&self) -> u32 {
        let b = (self.rx_filter_tlv & 0xff) as u8;
        let mut out = 0u32;
        if (b & (1 << 7)) != 0 {
            out |= 1 << 0;
        }
        if (b & (1 << 0)) != 0 {
            out |= 1 << 1;
        }
        if (b & (1 << 1)) != 0 {
            out |= 1 << 2;
        }
        if (b & (1 << 3)) != 0 {
            out |= 1 << 3;
        }
        if (b & (1 << 4)) != 0 {
            out |= 1 << 4;
        }
        if (b & (1 << 5)) != 0 {
            out |= 1 << 5;
        }
        if (b & (1 << 2)) != 0 {
            out |= 1 << 6;
        }
        out
    }
}

/// Per-LMAC `RXDMA0` (`+0x06000`) & `RXDMA1` (`+0x36000`) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxdmaController {
    mac: WmacId,
}

impl RxdmaController {
    pub const LOCAL_PKT_BUF_SIZE: u32 = 0x00c8;
    pub const LOCAL_PKT_HDR_OFF0: u32 = 0x00d0;
    pub const LOCAL_PKT_HDR_OFF1: u32 = 0x00d4;
    pub const LOCAL_PKT_HDR_OFF2: u32 = 0x00d8;
    pub const LOCAL_PKT_HDR_OFF3: u32 = 0x00dc;
    /// Stock `wal_rx_setup` (`0x4b1e5ffc`, `0x4b1e61d0`) FW-owned `LOCAL_STATUS` (`r18 == 0`,
    /// `R0 = +0x0150`) and `LOCAL_LINK_DESC` (`r18 == 3`, `R0 = +0x0208`) buffer size registers.
    pub const LOCAL_STATUS_BUF_SIZE: u32 = 0x01a8;
    pub const LOCAL_LINK_DESC_BUF_SIZE: u32 = 0x0260;
    /// Host/Remote RX buffer size & TLV offsets (`whal_recv_setup_filter_ring` `0x4b19f590..0x4b19f63c`:
    /// `WMAC + 0x6138` = `RXDMA0 + 0x0138`, `WMAC + 0x6140..0x614c` = `RXDMA0 + 0x0140..0x014c`),
    /// completely separate from Q6 `LOCAL_PKT` (`+0x00c8..0x00dc`) and `REMOTE_PKT_BUF` R0 (`+0x00e0..0x0134`)!
    pub const REMOTE_PKT_BUF_SIZE: u32 = 0x0138;
    pub const REMOTE_PKT_HDR_OFF0: u32 = 0x0140;
    pub const REMOTE_PKT_HDR_OFF1: u32 = 0x0144;
    pub const REMOTE_PKT_HDR_OFF2: u32 = 0x0148;
    pub const REMOTE_PKT_HDR_OFF3: u32 = 0x014c;
    pub const REMOTE_PKT_SWAP: u32 = 0x013c;
    pub const LINK_SOURCE_SELECT: u32 = 0x03c4;
    pub const SW_ERROR_ROUTE_0: u32 = 0x03d4;
    pub const SW_ERROR_ROUTE_1: u32 = 0x03d8;
    pub const RXDMA_MODE_CFG: u32 = 0x03c8;
    /// `RXDMA0 + 0x03dc` / `+0x03e0`: 15 x 3-bit `LOCAL_PKT` destination-ring routing map
    /// (`wal_rx_setup 0x4b1e6068..0x4b1e60b8`: `0x0924_9249` / `0x0000_1249` routes all 15 slots
    /// to `1 = FW_DEST` `+0x0314`; Host/NSS `REMOTE_PKT` map at `+0x03d4/+0x03d8` is untouched).
    pub const LOCAL_DST_RING_MAP0: u32 = 0x03dc;
    pub const LOCAL_DST_RING_MAP1: u32 = 0x03e0;
    pub const LOCAL_DST_RING_MAP0_FW: u32 = 0x0924_9249;
    pub const LOCAL_DST_RING_MAP1_FW: u32 = 0x0000_1249;
    pub const RXDMA0_ENABLE: u32 = 0x03e8;
    pub const RXDMA0_USER_STATS: u32 = 0x0434;

    pub const RXDMA1_FILTER_CFG0: u32 = 0x0138;
    pub const RXDMA1_FILTER_CFG1: u32 = 0x013c;
    pub const RXDMA1_FILTER_CFG2: u32 = 0x014c;
    pub const RXDMA1_MISC_ENABLE: u32 = 0x03e8;

    /// Verified `RXDMA_MODE_CFG` (`+0x03c8`) values (`0x4b19e21c..0x4b19e288`).
    pub const RXDMA0_MODE_VAL: u32 = 0x0000_0002;
    pub const RXDMA1_MODE_VAL: u32 = 0x0000_0003;

    /// Verified stock `LOCAL_PKT` TLV byte-offset packing (`whal_recv_setup_filter_ring 0x4b19f4b8..0x4b19f500`
    /// + `wal_rx_setup 0x4b1e63f0..0x4b1e6444`, with `base_hdr = 0x08` matching `rx_local_pkt_off`):
    /// - `HDR_OFF0 (+0x00d0)`: `(payload=0x114 << 16) | (rx_pkt_hdr=0x0f4)`
    /// - `HDR_OFF1 (+0x00d4)`: `(rx_mpdu_end=0x0e8 << 16) | (rx_msdu_start=0x018)`
    /// - `HDR_OFF2 (+0x00d8)`: `(rx_msdu_end=0x0a0 << 16) | (rx_mpdu_start=0x07c)`
    /// - `HDR_OFF3 (+0x00dc)`: `rx_attention=0x008`
    pub const LOCAL_PKT_HDR_OFF0_DEFAULT: u32 = 0x0114_00f4;
    pub const LOCAL_PKT_HDR_OFF1_DEFAULT: u32 = 0x00e8_0018;
    pub const LOCAL_PKT_HDR_OFF2_DEFAULT: u32 = 0x00a0_007c;
    pub const LOCAL_PKT_HDR_OFF3_DEFAULT: u32 = 0x0000_0008;

    /// Create an `RxdmaController` bound to `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical base address of `RXDMA0` (`WMACn + 0x06000`).
    pub const fn rxdma0_base(&self) -> u32 {
        WmacSubBlock::Rxdma0.phys_base(self.mac)
    }

    /// Physical base address of `RXDMA1` (`WMACn + 0x36000`).
    pub const fn rxdma1_base(&self) -> u32 {
        WmacSubBlock::Rxdma1.phys_base(self.mac)
    }

    /// Physical address of `BASE_LSB` for `kind`.
    pub const fn ring_r0_base_lsb(&self, kind: RxdmaRingKind) -> u32 {
        kind.sub_block().phys_base(self.mac) + kind.r0_base_lsb_offset()
    }

    /// Physical address of R2 `(HP, TP)` for `kind`.
    pub const fn ring_r2_hp_tp(&self, kind: RxdmaRingKind) -> (u32, u32) {
        let hp = kind.sub_block().phys_base(self.mac) + kind.r2_hp_offset();
        (hp, hp + 4)
    }

    /// Program the ring memory, reset HP/TP and set up the DMA writeback pointer.
    /// - Enables the ring via `MISC` (`+0x10`) last with a memory barrier.
    pub fn setup_ring<IO: RegIo>(&self, io: &mut IO, cfg: &RxdmaRingConfig) {
        self.setup_ring_mode(io, cfg, None);
    }

    fn setup_ring_mode<IO: RegIo>(
        &self,
        io: &mut IO,
        cfg: &RxdmaRingConfig,
        params: Option<&HttSringSetupParams>,
    ) {
        let is_dst = cfg.kind.is_dst_ring();
        let r0 = self.ring_r0_base_lsb(cfg.kind);
        let (hp_reg, tp_reg) = self.ring_r2_hp_tp(cfg.kind);

        // Disable & reset SRNG prefetch/FIFO state before reprogramming BASE/SIZE/HP/TP
        // so warm `q6wcss` reload always starts cleanly from `HP=0, TP=0`.
        io.write32_barrier(r0 + r0_field::MISC, 0);

        // Zero HP/TP before enabling ring.
        io.write32(hp_reg, 0);
        io.write32(tp_reg, 0);

        let base_lo = cfg.base_paddr as u32;
        let base_msb =
            (((cfg.base_paddr >> 32) as u32) & 0xff) | (u32::from(cfg.ring_size_dwords) << 8);
        let id_val = (u32::from(cfg.ring_id) << 8) | u32::from(cfg.entry_size_dwords);
        let wb_lo = cfg.ptr_writeback_paddr as u32;
        let wb_hi = ((cfg.ptr_writeback_paddr >> 32) as u32) & 0xff;

        io.write32(r0 + r0_field::BASE_LSB, base_lo);
        io.write32(r0 + r0_field::BASE_MSB, base_msb);
        io.write32(r0 + r0_field::ID, id_val);
        if is_dst {
            io.write32(r0 + r0_field::DST_HP_ADDR_LSB, wb_lo);
            io.write32(r0 + r0_field::DST_HP_ADDR_MSB, wb_hi);
            io.write32(r0 + r0_field::DST_DONE_CLEAR, 0);
        } else {
            io.write32(r0 + r0_field::SRC_TP_ADDR_LSB, wb_lo);
            io.write32(r0 + r0_field::SRC_TP_ADDR_MSB, wb_hi);
            io.write32(r0 + r0_field::SRC_DONE_CLEAR, 0);
        }
        if let Some(params) = params {
            params.configure_interrupts(io, r0, is_dst);
        }
        io.write32_barrier(r0 + r0_field::MISC, cfg.misc_flags);
    }

    /// Program an LMAC `RXDMA0`/`RXDMA1` SRNG from a full 52-byte [`HttSringSetupParams`],
    /// preserving Q6's `LOCAL_PKT`/`FW_DEST` rings and selecting `tail_off32_remote_paddr` (SRC)
    /// vs `head_off32_remote_paddr` (DST) plus MSI and coalescing/low-threshold fields.
    pub fn setup_ring_from_htt<IO: RegIo>(
        &self,
        io: &mut IO,
        params: &HttSringSetupParams,
    ) -> Option<RxdmaRingKind> {
        let kind = RxdmaRingKind::from_htt_setup(params.ring_type, params.ring_id)?;
        let ptr_wb = if kind.is_dst_ring() {
            params.head_off32_remote_paddr
        } else if params.tail_off32_remote_paddr != 0 {
            params.tail_off32_remote_paddr
        } else {
            params.head_off32_remote_paddr
        };
        let misc = 0x40 | u32::from(params.ring_misc_cfg & 0x3f);
        let cfg = RxdmaRingConfig {
            kind,
            ring_id: params.ring_id,
            base_paddr: params.base_paddr,
            ring_size_dwords: params.ring_size_dwords,
            entry_size_dwords: params.entry_size_dwords,
            ptr_writeback_paddr: ptr_wb,
            misc_flags: misc,
        };
        self.setup_ring_mode(io, &cfg, Some(params));
        Some(kind)
    }

    /// Select WBM link descriptors for SW buffers, keeping local FW buffers
    /// on the FW link pool. RXDMA errors go to the WBM release ring.
    pub fn configure_host_links(&self, io: &mut impl RegIo) {
        let base = self.rxdma0_base();
        io.rmw_keep(base + Self::LINK_SOURCE_SELECT, !(1 << 2), 0);
        io.write32(base + Self::SW_ERROR_ROUTE_0, 0);
        io.write32(base + Self::SW_ERROR_ROUTE_1, 0);

        // Linux IPQ8074 uses a fixed 384-byte hal_rx_desc_ipq8074 before
        // the MSDU payload. Preserve a host-supplied selection across vdev up.
        if io.read32(base + Self::REMOTE_PKT_BUF_SIZE) == 0 {
            self.configure_linux_rx(io, 2048);
        }
        io.barrier();
    }

    fn configure_linux_rx(&self, io: &mut impl RegIo, buffer_size: u32) {
        let base = self.rxdma0_base();
        let rxole = RxOleController::new(self.mac).phys_base();
        io.write32(base + Self::REMOTE_PKT_BUF_SIZE, buffer_size);
        io.write32(base + Self::REMOTE_PKT_SWAP, 0);
        io.write32(base + Self::REMOTE_PKT_HDR_OFF0, 0x0180_0100);
        io.write32(base + Self::REMOTE_PKT_HDR_OFF1, 0x00e4_0080);
        io.write32(base + Self::REMOTE_PKT_HDR_OFF2, 0x0000_0058);
        io.write32(base + Self::REMOTE_PKT_HDR_OFF3, 0x48);
        io.rmw_keep(rxole + 0x04, !0x0003_f000, 0);
        io.write32(rxole + 0x60, 0xbf);
    }

    /// Apply HTT host RX selection. Monitor TLVs and lengths describe
    /// separate buffers and must never change RXDMA0's packet layout.
    pub fn apply_rx_ring_selection_cfg<IO: RegIo>(&self, io: &mut IO, cfg: &HttRxRingSelectionCfg) {
        if cfg.ring_type != 0 && cfg.ring_type != 0x0e {
            return;
        }
        let base = self.rxdma0_base();
        let rxole = RxOleController::new(self.mac).phys_base();
        let buffer_size = u32::from(cfg.rx_buf_size);
        if cfg.flags & 4 != 0 {
            let pair = |upper: u16, lower: u16| {
                ((u32::from(upper) << 16) | u32::from(lower)) & 0x0ffc_0ffc
            };
            let packet_offset = u32::from(cfg.rx_packet_offset);
            io.rmw_keep(rxole + 0x04, !0x0003_f000, (packet_offset & 0xfc) << 10);
            io.write32(
                base + Self::REMOTE_PKT_HDR_OFF0,
                pair(cfg.rx_packet_offset, cfg.rx_header_offset),
            );
            io.write32(
                base + Self::REMOTE_PKT_HDR_OFF1,
                pair(cfg.rx_mpdu_end_offset, cfg.rx_mpdu_start_offset),
            );
            io.write32(
                base + Self::REMOTE_PKT_HDR_OFF2,
                pair(cfg.rx_msdu_end_offset, cfg.rx_msdu_start_offset),
            );
            io.write32(
                base + Self::REMOTE_PKT_HDR_OFF3,
                u32::from(cfg.rx_attention_offset) & 0xffc,
            );
            if buffer_size != 0 {
                io.write32(base + Self::REMOTE_PKT_BUF_SIZE, buffer_size);
            }
        } else if buffer_size != 0 {
            self.configure_linux_rx(io, buffer_size);
        }
        io.write32(base + Self::REMOTE_PKT_SWAP, u32::from(cfg.flags & 3));
        if cfg.rx_filter_tlv != 0 {
            io.write32(rxole + 0x60, cfg.rx_filter_tlv & 0xff);
        }
        io.barrier();
    }

    /// Configure SW-buffer error destinations and enable RXDMA0.
    pub fn enable_rxdma0_reo_routing<IO: RegIo>(
        &self,
        io: &mut IO,
        reo_route0: u32,
        reo_route1: u32,
    ) {
        let base = self.rxdma0_base();
        io.write32(base + Self::SW_ERROR_ROUTE_0, reo_route0);
        io.write32(base + Self::SW_ERROR_ROUTE_1, reo_route1);
        io.write32(base + Self::RXDMA_MODE_CFG, Self::RXDMA0_MODE_VAL);
        io.rmw_keep(base + Self::RXDMA0_ENABLE, !0x1, 0x1);
        io.barrier();
    }

    /// Enable `RXDMA0` local packet buffer size (`+0x00c8`), local TLV byte offsets
    /// (`+0x00d0..+0x00dc`, matching `whal_recv_setup_filter_ring 0x4b19f4b8..0x4b19f500`),
    /// FW link source (`+0x03c4 |= 2`), FW destination-ring routing map (`+0x03dc = 0x0924_9249`,
    /// `+0x03e0 = 0x0000_1249` from `wal_rx_setup 0x4b1e6068..0x4b1e60b8`), mode (`+0x03c8 = 2`),
    /// and global RXDMA0 enable (`+0x03e8 |= 1`) for Q6 OTA Management RX.
    pub fn enable_rxdma0_local_fw_rx<IO: RegIo>(&self, io: &mut IO, buf_size_bytes: u32) {
        let base = self.rxdma0_base();
        io.write32(base + Self::LOCAL_PKT_BUF_SIZE, buf_size_bytes);
        io.write32(
            base + Self::LOCAL_PKT_HDR_OFF0,
            Self::LOCAL_PKT_HDR_OFF0_DEFAULT,
        );
        io.write32(
            base + Self::LOCAL_PKT_HDR_OFF1,
            Self::LOCAL_PKT_HDR_OFF1_DEFAULT,
        );
        io.write32(
            base + Self::LOCAL_PKT_HDR_OFF2,
            Self::LOCAL_PKT_HDR_OFF2_DEFAULT,
        );
        io.write32(
            base + Self::LOCAL_PKT_HDR_OFF3,
            Self::LOCAL_PKT_HDR_OFF3_DEFAULT,
        );
        io.rmw_keep(base + Self::LINK_SOURCE_SELECT, !0x2, 0x2);
        io.write32(
            base + Self::LOCAL_DST_RING_MAP0,
            Self::LOCAL_DST_RING_MAP0_FW,
        );
        io.write32(
            base + Self::LOCAL_DST_RING_MAP1,
            Self::LOCAL_DST_RING_MAP1_FW,
        );
        io.write32(base + Self::RXDMA_MODE_CFG, Self::RXDMA0_MODE_VAL);
        io.rmw_keep(base + Self::RXDMA0_ENABLE, !0x1, 0x1);
        io.barrier();
    }

    /// Quiesce FW-owned `RXDMA0` (`+0x03e8 bit[0] = 0`, `+0x03c8 bit[1] = 0`, matching stock
    /// `0x4b19e21c..0x4b19e254`) before resetting and reprogramming FW SRNGs on warm reload.
    /// Strictly touches `RXDMA0` — NEVER touches host/NSS `RXDMA1` (`+0x36000`).
    pub fn disable_rxdma0_for_reset<IO: RegIo>(&self, io: &mut IO) {
        let base = self.rxdma0_base();
        io.rmw_keep(base + Self::RXDMA0_ENABLE, !0x1, 0);
        io.rmw_keep(base + Self::RXDMA_MODE_CFG, 0x0000_0001, 0);
        io.barrier();
    }

    /// Program FW-owned `LOCAL_STATUS` (`+0x01a8`, `r18 == 0`) and `LOCAL_LINK_DESC` (`+0x0260`,
    /// `r18 == 3`, `128` B) buffer sizes (`wal_rx_setup 0x4b1e5ffc` & `0x4b1e61d0`).
    pub fn configure_local_aux_buf_sizes<IO: RegIo>(
        &self,
        io: &mut IO,
        status_buf_size_bytes: u32,
        link_desc_buf_size_bytes: u32,
    ) {
        let base = self.rxdma0_base();
        io.write32(base + Self::LOCAL_STATUS_BUF_SIZE, status_buf_size_bytes);
        io.write32(
            base + Self::LOCAL_LINK_DESC_BUF_SIZE,
            link_desc_buf_size_bytes,
        );
        io.barrier();
    }

    /// Read R2 `TP` dword index (`bits[15:0]`) of `kind`.
    pub fn read_ring_tp<IO: RegIo>(&self, io: &IO, kind: RxdmaRingKind) -> u16 {
        let (_, tp_reg) = self.ring_r2_hp_tp(kind);
        (io.read32(tp_reg) & 0xffff) as u16
    }

    /// Enable `RXDMA1` monitor engine (`+0x03c8 = 3`, `+0x03e8 |= 1`).
    pub fn enable_rxdma1_monitor<IO: RegIo>(&self, io: &mut IO) {
        let base = self.rxdma1_base();
        io.write32(base + Self::RXDMA_MODE_CFG, Self::RXDMA1_MODE_VAL);
        io.rmw_keep(base + Self::RXDMA1_MISC_ENABLE, !0x1, 0x1);
        io.barrier();
    }

    /// Read R2 `HP` dword index (`bits[19:0]`) of `kind`.
    pub fn read_ring_hp<IO: RegIo>(&self, io: &IO, kind: RxdmaRingKind) -> u16 {
        let (hp_reg, _) = self.ring_r2_hp_tp(kind);
        (io.read32(hp_reg) & 0xffff) as u16
    }

    /// Write R2 `HP` dword index of a producer SRC ring (`LocalPkt`).
    pub fn write_ring_hp<IO: RegIo>(&self, io: &mut IO, kind: RxdmaRingKind, hp_dwords: u16) {
        let (hp_reg, _) = self.ring_r2_hp_tp(kind);
        io.write32_barrier(hp_reg, u32::from(hp_dwords));
    }

    /// Write R2 `TP` dword index of a consumer DST ring (`FwDest`).
    pub fn write_ring_tp<IO: RegIo>(&self, io: &mut IO, kind: RxdmaRingKind, tp_dwords: u16) {
        let (_, tp_reg) = self.ring_r2_hp_tp(kind);
        io.write32_barrier(tp_reg, u32::from(tp_dwords));
    }
}

/// Exact 8-byte `RX_SRC_RING_LOCAL_PKT` buffer descriptor (`hal_buf_info`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct RxLocalPktSrcDesc {
    pub paddr_lo: u32,
    pub paddr_hi_and_cookie: u32,
}

const _: () = assert!(core::mem::size_of::<RxLocalPktSrcDesc>() == 8);

impl RxLocalPktSrcDesc {
    /// Construct a `LOCAL_PKT` refill descriptor with 20-bit software cookie.
    pub const fn new(paddr: u64, cookie: u32) -> Self {
        Self {
            paddr_lo: paddr as u32,
            paddr_hi_and_cookie: (((paddr >> 32) as u32) & 0xff) | ((cookie & 0x000f_ffff) << 12),
        }
    }

    /// Construct an exact stock `q6_fw.elf` `0x4b1a03f4` FW-owned `RXDMA0` SRC descriptor
    /// (`RBM = 2` at `bits[10:8]`, 11-bit `cookie` at `bits[21:11]`, 2-bit `pool_id` at
    /// `bits[23:22]` where `0 = LocalStatus`, `1 = LocalPkt`, `3 = LocalLinkDesc`, and `0x68`
    /// signature at `bits[31:24]`).
    pub const fn new_stock_fw(paddr: u64, cookie: u32, pool_id: u8) -> Self {
        Self {
            paddr_lo: paddr as u32,
            paddr_hi_and_cookie: (((paddr >> 32) as u32) & 0xff)
                | 0x6800_0200
                | (((pool_id & 0x03) as u32) << 22)
                | ((cookie & 0x07ff) << 11),
        }
    }
}

/// Exact 32-byte (`8`-dword) `RX_DEST_RING_FW_DEST` hardware descriptor (`hal_reo_entrance_ring`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct RxFwDestDesc {
    pub buf_paddr_lo: u32,
    pub buf_paddr_hi_and_cookie: u32,
    pub rx_mpdu_info: [u32; 2],
    pub rx_msdu_info: [u32; 2],
    pub reserved: [u32; 2],
}

const _: () = assert!(core::mem::size_of::<RxFwDestDesc>() == 32);

impl RxFwDestDesc {
    /// Extract the 40-bit buffer physical address.
    pub const fn buf_paddr(&self) -> u64 {
        (self.buf_paddr_lo as u64) | (((self.buf_paddr_hi_and_cookie & 0xff) as u64) << 32)
    }

    /// Extract the 20-bit `sw_buffer_cookie` posted in `LOCAL_PKT`.
    pub const fn sw_cookie(&self) -> u32 {
        (self.buf_paddr_hi_and_cookie >> 12) & 0x000f_ffff
    }

    /// Extract the 14-bit MSDU byte length hint (`rx_msdu_info[0] bits[13:0]`).
    pub const fn msdu_len_hint(&self) -> u16 {
        (self.rx_msdu_info[0] & 0x3fff) as u16
    }
}

/// Hardware authentication and replay metadata for a unicast robust management MPDU.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MgmtRxProtection {
    pub sw_peer_id: u16,
    cipher: u8,
    key_id: u8,
    pn: u64,
}

impl MgmtRxProtection {
    /// Management frames bypass the per-TID REO queues. Commit the management
    /// receive counter only after matching the live PTK and its transmitter.
    pub fn accept(self, peer: &mut HwPeerEntry, vdev_id: u8, transmitter: [u8; 6]) -> bool {
        if !peer.matches_peer(vdev_id, self.sw_peer_id, transmitter)
            || peer.flags & (HwPeerEntry::FLAG_PAIRWISE | HwPeerEntry::FLAG_PTK_RETIRED)
                != HwPeerEntry::FLAG_PAIRWISE
            || peer.key_id != self.key_id
            || peer.key_type != self.cipher
            || self.pn <= u64::from_le_bytes(peer.rx_pn)
        {
            return false;
        }
        peer.rx_pn = self.pn.to_le_bytes();
        true
    }
}

fn mgmt_mic_len(cipher: u8) -> Option<usize> {
    match cipher {
        t if t == HwCipherType::Ccmp128 as u8 => Some(8),
        t if t == HwCipherType::Ccmp256 as u8
            || t == HwCipherType::Gcmp128 as u8
            || t == HwCipherType::Gcmp256 as u8 =>
        {
            Some(16)
        }
        _ => None,
    }
}

fn mgmt_iv_pn(iv: &[u8]) -> u64 {
    u64::from_le_bytes([iv[0], iv[1], iv[4], iv[5], iv[6], iv[7], 0, 0])
}

// The Linux WMI management path marks protected unicast frames decrypted.
// Require both RX_ATTENTION and RX_MPDU_END to report authenticated plaintext.
fn parse_protected_mgmt(buf: &[u8], frame: &[u8], fc: u16) -> Option<MgmtRxProtection> {
    let read = |offset| read_u32_le_slice(buf, offset);
    let mpdu_end = read(0xf0);
    let info1 = read(0x24);
    let info5 = read(0x4c);
    let sw_peer_id = (read(0x20) >> 16) as u16;
    let cipher = ((read(0x28) >> 2) & 0xf) as u8;
    let mic_len = mgmt_mic_len(cipher)?;
    let header_len = if fc & 0x8000 != 0 { 28 } else { 24 };
    let header_valid = (1 << 18) | (1 << 9) | 1;
    if !matches!(fc & 0xff, 0xa0 | 0xc0 | 0xd0)
        || fc & 0x0700 != 0
        || frame[22] & 0xf != 0
        || frame.len() < header_len + 8 + 2 + mic_len
        || read(0x10) & (1 << 23) != 0
        || read(0x14) & (7 << 10) != 0
        || mpdu_end & ((7 << 25) | (1 << 18) | (3 << 11)) != 1 << 18
        || read(0x1c) & (1 << 13) == 0
        || sw_peer_id == 0
        || info1 & header_valid != header_valid
        || info5 & (1 << 9) == 0
        || read(0x54) as u16 != fc
    {
        return None;
    }

    let iv = &frame[header_len..header_len + 8];
    let pn = mgmt_iv_pn(iv);
    let rx_pn = u64::from(read(0x2c)) | (u64::from(read(0x30) & 0xffff) << 32);
    if iv[2] != 0 || iv[3] & 0x3f != 0x20 || iv[3] != info5 as u8 || pn == 0 || pn != rx_pn {
        return None;
    }
    Some(MgmtRxProtection {
        sw_peer_id,
        cipher,
        key_id: iv[3] >> 6,
        pn,
    })
}

/// Parsed over-the-air 802.11 Management frame extracted from an `RXDMA0` `LOCAL_PKT` buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedRxMgmtFrame {
    /// Byte offset inside the `LOCAL_PKT` buffer where the raw 802.11 MAC header begins.
    pub payload_offset: usize,
    /// Raw 802.11 Management frame length in bytes **with trailing 4-byte FCS stripped**.
    pub frame_len_no_fcs: usize,
    /// Combined RSSI in dBm (e.g. `-55`).
    pub rssi_dbm: i32,
    /// SNR above -96 dBm noise floor (`rssi_dbm + 96`, matching `0x4b135e88`).
    pub snr_db: i32,
    /// Legacy PHY rate from the tagged IPQ8074 RX_MSDU_START descriptor.
    pub legacy_rate_kbps: Option<u32>,
    /// Lower 32 bits of the PPDU timestamp.
    pub tsf_l32: u32,
    /// 802.11 Frame Control field (first 2 bytes of payload).
    pub frame_ctl: u16,
    /// Present only for authenticated unicast robust management frames.
    pub protection: Option<MgmtRxProtection>,
}

/// Offsets in the untagged LOCAL_PKT format. Tagged IPQ8074 descriptors
/// include their TLV headers and place MPDU_START before MSDU_START.
pub mod rx_local_pkt_off {
    pub const RX_ATTENTION: usize = 0x0008;
    /// `rx_attention` dword 1 (`+0x08 + 4 = +0x0c`): `BIT(31) = RX_ATTENTION_INFO1_FCS_ERR`.
    pub const RX_ATTENTION_INFO1: usize = 0x000c;
    pub const RX_MSDU_START: usize = 0x0018;
    /// `rx_msdu_start_ipq8074` dword 1 (`+0x18 + 4 = +0x1c`): `GENMASK(13, 0) = msdu_length`.
    pub const RX_MSDU_START_INFO1: usize = 0x001c;
    pub const RX_MPDU_START: usize = 0x007c;
    pub const RX_MSDU_END: usize = 0x00a0;
    pub const RX_MSDU_END_TSF: usize = 0x00d0;
    pub const RX_MSDU_END_PHY_META: usize = 0x00d4;
    pub const RX_MPDU_END: usize = 0x00e8;
    /// `rx_mpdu_end` dword 1 (`+0xe8 + 4 = +0xec`).
    pub const RX_MPDU_END_INFO1: usize = 0x00ec;
    /// `RXDMA0 + 0x00d0 lo16 = 0x00f4` (`RX_HDR_STATUS` 32 B; also legacy unit-test offset).
    pub const RX_PKT_HDR_DEFAULT: usize = 0x00f4;
    /// `RXDMA0 + 0x00d0 hi16 = 0x0114` (`RX_PACKET` raw 802.11 `msdu_payload[]`).
    pub const RX_PKT_HDR_ALT: usize = 0x0114;
    /// `RX_ATTENTION_INFO1_FCS_ERR = BIT(31)` (Linux `ath11k/rx_desc.h`).
    pub const FCS_ERR_BIT: u32 = 1 << 31;
}

#[inline]
fn read_u32_le_slice(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([buf[off], buf[off + 1], buf[off + 2], buf[off + 3]])
}

#[inline]
fn is_valid_80211_mgmt_hdr(buf: &[u8], off: usize) -> bool {
    if off + 24 > buf.len() {
        return false;
    }
    let fc = u16::from_le_bytes([buf[off], buf[off + 1]]);
    // Protocol version (bits[1:0]) == 0, Type (bits[3:2]) == 0 (Management),
    // Subtype (bits[7:4]) in 0x0..=0xE (0xF is reserved).
    if (fc & 0x000f) != 0x0000 || ((fc >> 4) & 0x000f) == 0x000f {
        return false;
    }
    // Reject all-zero unpopulated memory (fc=0, dur=0, addr1=00:00:00:00:00:00).
    if fc != 0 {
        return true;
    }
    let mut i = 2usize;
    while i < 10 {
        if buf[off + i] != 0 {
            return true;
        }
        i += 1;
    }
    false
}

#[inline]
fn find_rxdma_mgmt_payload_offset(buf: &[u8], tagged: bool) -> Option<usize> {
    let pkt_off = rx_local_pkt_off::RX_PKT_HDR_ALT;
    if is_valid_80211_mgmt_hdr(buf, pkt_off) {
        return Some(pkt_off);
    }
    // Support optional 2-byte L3 alignment padding (`buf[0x114..0x116] == [0, 0]`).
    if buf[pkt_off] == 0 && buf[pkt_off + 1] == 0 && is_valid_80211_mgmt_hdr(buf, pkt_off + 2) {
        return Some(pkt_off + 2);
    }
    // Legacy/unit-test fallback at `+0x00f4` ONLY when `+0x0114..+0x0118` is unpopulated zero,
    // so non-management Data/Control frames sitting at `+0x0114` can never be misclassified.
    if !tagged
        && buf[pkt_off] == 0
        && buf[pkt_off + 1] == 0
        && buf[pkt_off + 2] == 0
        && buf[pkt_off + 3] == 0
        && is_valid_80211_mgmt_hdr(buf, rx_local_pkt_off::RX_PKT_HDR_DEFAULT)
    {
        return Some(rx_local_pkt_off::RX_PKT_HDR_DEFAULT);
    }
    None
}

#[inline]
fn resolve_rxdma_raw_len(buf: &[u8], msdu_len_hint: u16) -> usize {
    let hint = usize::from(msdu_len_hint);
    let max_payload = buf.len().saturating_sub(rx_local_pkt_off::RX_PKT_HDR_ALT);
    // Prefer silicon-verified `RX_MSDU_LINK` `hal_rx_msdu_details.info0[16:3]` (`msdu_len_hint`)
    // whenever valid (`24..=max_payload`), falling back to `rx_msdu_start.info1` (`+0x001c`).
    if hint >= 24 && hint <= max_payload {
        return hint;
    }
    (read_u32_le_slice(buf, rx_local_pkt_off::RX_MSDU_START_INFO1) & 0x3fff) as usize
}

/// Compact 32-bit diagnostic word explaining why [`parse_rxdma_local_pkt_buffer`] rejected a
/// `LOCAL_PKT` buffer (`bits[31:28]` = reject reason `1..=5`, `bits[27:16]` = 12-bit `raw_len`,
/// `bits[15:0]` = first 16 bits at `+0x0114`). Returns `0` when the buffer is valid.
pub fn diagnose_rxdma_local_pkt_reject(buf: &[u8], msdu_len_hint: u16) -> u32 {
    parse_local_mgmt(buf, msdu_len_hint).err().unwrap_or(0)
}

/// Validate an RXDMA0 LOCAL_PKT and locate its FCS-stripped management frame.
pub fn parse_rxdma_local_pkt_buffer(buf: &[u8], msdu_len_hint: u16) -> Option<ParsedRxMgmtFrame> {
    parse_local_mgmt(buf, msdu_len_hint).ok()
}

fn legacy_rx_rate_kbps(info3: u32) -> Option<u32> {
    // The hardware indexes rates by modulation and coding. CCK codes
    // 4 through 6 carry the short-preamble variants of rates 0 through 2.
    const OFDM: [u32; 8] = [48_000, 24_000, 12_000, 6_000, 54_000, 36_000, 18_000, 9_000];
    const CCK: [u32; 7] = [11_000, 5_500, 2_000, 1_000, 11_000, 5_500, 2_000];

    let rate = ((info3 >> 15) & 0xf) as usize;
    match (info3 >> 8) & 0xf {
        0 => OFDM.get(rate).copied(),
        1 => CCK.get(rate).copied(),
        _ => None,
    }
}

fn parse_local_mgmt(
    buf: &[u8],
    msdu_len_hint: u16,
) -> core::result::Result<ParsedRxMgmtFrame, u32> {
    use rx_local_pkt_off as off;

    if buf.len() < off::RX_PKT_HDR_ALT + 24 {
        return Err(0x1000_0000);
    }
    let first = u16::from_le_bytes([buf[off::RX_PKT_HDR_ALT], buf[off::RX_PKT_HDR_ALT + 1]]);
    let reject = |reason: u32, length: usize| {
        (reason << 28) | (((length as u32) & 0x0fff) << 16) | u32::from(first)
    };
    let hint = usize::from(msdu_len_hint);
    let read = |offset| read_u32_le_slice(buf, offset);
    let (tag, len, _) = decode_hw_tlv_header(read(off::RX_ATTENTION));
    let tagged = tag == 0xd3;
    let (raw_len, tsf_l32, rssi_raw, legacy_rate_kbps) = if tagged {
        // LOCAL_PKT on IPQ8074 carries a 4-byte tag before each descriptor.
        // The PPDU ID occupies the high half of +0x0c, including bit 31.
        if len != 12
            || decode_hw_tlv_header(read(0x18)).0 != 0xcf
            || decode_hw_tlv_header(read(0x7c)).0 != 0xd1
            || decode_hw_tlv_header(read(0xa0)).0 != 0xd2
            || decode_hw_tlv_header(read(0xe8)).0 != 0xd0
        {
            return Err(reject(2, hint));
        }
        let attention = read(0x10);
        let done = read(0x14) & (1 << 31) != 0;
        let mpdu_end = read(0xf0);
        // FCS, MPDU/MSDU length, overflow, MIC and decrypt failures.
        if !done || attention & 0xf803_0000 != 0 || mpdu_end & 0x001b_e000 != 0 {
            return Err(reject(2, hint));
        }
        let msdu_len = (read(0x84) & 0x3fff) as usize;
        if msdu_len < 28 || (hint != 0 && hint != msdu_len) {
            return Err(reject(3, msdu_len));
        }
        let info3 = read(0x94);
        (
            msdu_len,
            read(0x98),
            info3 as i8,
            legacy_rx_rate_kbps(info3),
        )
    } else {
        if read(off::RX_ATTENTION_INFO1) & off::FCS_ERR_BIT != 0 {
            return Err(reject(2, hint));
        }
        let length = resolve_rxdma_raw_len(buf, msdu_len_hint);
        if length < 24 {
            return Err(reject(3, length));
        }
        (
            length,
            read(off::RX_MSDU_END_TSF),
            read(off::RX_MSDU_END_PHY_META) as i8,
            None,
        )
    };
    let payload_offset =
        find_rxdma_mgmt_payload_offset(buf, tagged).ok_or_else(|| reject(4, raw_len))?;
    let frame_len_no_fcs = if raw_len >= 28 { raw_len - 4 } else { raw_len };
    let required = if tagged { raw_len } else { frame_len_no_fcs };
    if payload_offset + required > buf.len() {
        return Err(reject(5, raw_len));
    }
    let frame_ctl = u16::from_le_bytes([buf[payload_offset], buf[payload_offset + 1]]);
    let frame = &buf[payload_offset..payload_offset + frame_len_no_fcs];
    let protection = if frame_ctl & 0x4000 != 0 && frame[4] & 1 == 0 {
        if !tagged
            || decode_hw_tlv_header(read(0x18)).1 != 96
            || decode_hw_tlv_header(read(0xe8)).1 != 8
        {
            return Err(reject(6, raw_len));
        }
        Some(parse_protected_mgmt(buf, frame, frame_ctl).ok_or_else(|| reject(6, raw_len))?)
    } else {
        None
    };
    let rssi_dbm = if rssi_raw == 0 || rssi_raw == -128 {
        -55i32
    } else if rssi_raw > 0 {
        i32::from(rssi_raw) - 96
    } else {
        i32::from(rssi_raw)
    };
    let snr_db = (rssi_dbm + 96).clamp(1, 95);

    Ok(ParsedRxMgmtFrame {
        payload_offset,
        frame_len_no_fcs,
        rssi_dbm,
        snr_db,
        legacy_rate_kbps,
        tsf_l32,
        frame_ctl,
        protection,
    })
}

// ============================================================================
// 4. LMAC `HWSCH` (+0x2a000) — FES Command Rings, EDCA, TSF1/2 & TBTT/SWBA
// ============================================================================

/// Hardware TSF timer selector inside `HWSCH`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TsfTimerId {
    /// `TSF1`: load regs `+0x02bc..+0x02c8`, enable bit 17 in `HWSCH+0x0118`, TBTT bit 0 in `+0x033c`.
    Tsf1 = 0,
    /// `TSF2`: load regs `+0x02fc..+0x0308`, enable bit 18 in `HWSCH+0x0118`, TBTT bit 4 in `+0x033c`.
    Tsf2 = 1,
}

/// Hardware Scheduler (`HWSCH`, `WMACn + 0x2a000`) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwschController {
    mac: WmacId,
}

impl HwschController {
    pub const MAX_FES_RINGS: u8 = 16;
    pub const MAX_EDCA_TIMERS: u8 = 4;

    pub const SCHED_CMD_RING_CFG_BASE: u32 = 0x0000;
    pub const GLOBAL_CTRL: u32 = 0x0024;
    pub const QCU_CW_CFG_BASE: u32 = 0x00b8;
    /// Stock `whal_init` (`0x4b1be624..0x4b1be630`, `WMAC + 0x2a0f8 = 0x0303_0300`).
    pub const SCHED_ARB_MISC_00F8: u32 = 0x00f8;
    pub const SCHED_ENABLE: u32 = 0x0108;
    pub const RING_PAUSE_CTRL_INIT: u32 = 0x010c;
    pub const RING_PAUSE_CTRL0: u32 = 0x0110;
    pub const RING_PAUSE_CTRL1: u32 = 0x0114;
    pub const TSF_AND_RING_CTRL: u32 = 0x0118;
    pub const FES_CTRL: u32 = 0x011c;
    pub const RING_PRI_MAP0: u32 = 0x0120;
    pub const RING_PRI_MAP1: u32 = 0x0124;
    pub const RING_SCHED_TYPE0: u32 = 0x0128;
    pub const RING_SCHED_TYPE1: u32 = 0x012c;
    /// Stock `whal_init` (`0x4b1be63c..0x4b1be694`) scheduler timing/config (`+0x0130`).
    pub const RING_SCHED_MISC_CFG: u32 = 0x0130;
    pub const IFS_SLOT_CFG0: u32 = 0x0134;
    pub const RING_ENABLE_MASK0: u32 = 0x0138;
    /// Stock `whal_init` (`0x4b1be01c..0x4b1be26c`, `WMAC + 0x2a13c..+0x2a148 = 0xaaaa_aaaa`).
    pub const RING_PRIO_WEIGHT_013C: u32 = 0x013c;
    pub const IFS_SLOT_CFG1: u32 = 0x014c;
    /// Stock `whal_reset` (`0x4b199aa0..0x4b199b30`, `0x4b1c01d0`): ring hold/unmask & commit.
    pub const RING_HOLD_MASK_0158: u32 = 0x0158;
    pub const RING_HOLD_COMMIT_026C: u32 = 0x026c;
    /// Live `HWSCH_R0_SCH_STATUS` (`WMAC + 0x2a268`, `0x4b19a1c8`).
    pub const R0_SCH_STATUS: u32 = 0x0268;

    /// Real `HWSCH` CMD ring base/size/mode registers (`whal_hwsch_setup_cmd_ring 0x4b1ed2a8`, stride 4).
    pub const CMD_RING_BASE_LSB_BASE: u32 = 0x0160;
    pub const CMD_RING_SIZE_BASE: u32 = 0x01a0;
    pub const CMD_RING_MODE_BASE: u32 = 0x01e0;
    pub const STATUS_RING_BASE_LSB: u32 = 0x0220;
    pub const STATUS_RING_SIZE_DWORDS: u32 = 0x0224;
    pub const STATUS_RING_WATERMARK: u32 = 0x0228;
    pub const RING_WDOG_CFG0: u32 = 0x022c;
    pub const RING_WDOG_CFG1: u32 = 0x0230;
    /// Live `HWSCH` paused/halted CMD ring bitmask (`bits[15:0]`, `1 = PAUSED`, `0 = RUNNING`,
    /// W1C-clearable per `0x4b199888..0x4b19993c`, `0x4b1a6944`).
    pub const RING_PAUSED_STATUS: u32 = 0x0234;
    /// Backwards-compatible alias for [`Self::RING_PAUSED_STATUS`].
    pub const RING_ACTIVE_STATUS: u32 = Self::RING_PAUSED_STATUS;
    /// `HWSCH_R0_SCH_PAUSE_CMD_RING` (`bits[15:0]` = per-ring PAUSE request mask `1=PAUSE, 0=UNPAUSE`,
    /// `bit[31]` = global pause/unpause commit strobe; `0x8000_0000` = UNPAUSE ALL 16 rings,
    /// verified `whal_hwsch_pause 0x4b1a688c..0x4b1a68e8` & `whal_hwsch_resume 0x4b1a6a38..0x4b1a6ac8`).
    pub const SCH_PAUSE_CMD_RING: u32 = 0x023c;
    /// `HWSCH_R0_SCH_PAUSE_DONE` (`bit[0] == 1` ack after SW clears to `0` and commits `+0x023c`,
    /// verified `0x4b1a68bc`, `0x4b1a6914`, `0x4b1a6a70`, `0x4b1a6a8c`).
    pub const SCH_PAUSE_DONE: u32 = 0x0240;
    /// Stock `whal_hwsch_init` (`0x4b1b31f4..0x4b1b3204`, `WMAC + 0x2b220`): sets `bit[3]`.
    pub const R1_SCHED_ENABLE_MISC: u32 = 0x1220;
    pub const SCH_UNPAUSE_ALL_COMMIT: u32 = 0x8000_0000;
    pub const DEFAULT_RESUME_POLLS: u32 = 1_000;
    pub const EDCA_BACKOFF_TIMER_BASE: u32 = 0x0244;
    /// Per-ring scheduler QCU/pause byte (`+0x0254 + (r & !3)`, lane `(r & 3) * 8`):
    /// - `bit[3]` (`0x08`): ring QCU valid/enabled (`whal_hwsch_setup_qcu 0x4b1a7ac0`).
    /// - `bit[2]` (`0x04`): **`SW_RING_PAUSE` (`1 = PAUSED`, `0 = RUNNING`)**, proven by
    ///   `whal_hwsch_set_ring_pause` (`0x4b19a2f4..0x4b19a468`), `whal_hwsch_is_ring_paused`
    ///   (`0x4b19a4a0`), and `whal_hwsch_assert_ring_pause_sync` (`0x4b19a4e0..0x4b19a568`).
    /// - `bits[1:0]`: `0x0` (`0x08`) for Beacon QCU, `0x3` (`0x0b`) for EDCA/Mgmt QCU (`0x4b1a79f4`).
    /// - `bit[7:6]`: peer/vdev pause bits (`0x4b1a8070..0x4b1a8128`, must be `0`).
    pub const CMD_RING_PAUSE_BASE: u32 = 0x0254;
    /// Unpaused Beacon QCU per-ring lane byte (`bit[3] = 1, bit[2] = 0` = `0x08`).
    pub const CMD_RING_LANE_ENABLED: u32 = 0x08;
    /// Unpaused EDCA/Mgmt QCU per-ring lane byte (`bit[3] = 1, bit[2] = 0, bits[1:0] = 3` = `0x0b`).
    pub const CMD_RING_LANE_EDCA_ENABLED: u32 = 0x0b;
    /// Inverted per-ring disable/pause mask in `bits[31:16]` (`0 = ENABLED`, `1 = DISABLED`,
    /// verified `0x4b199a14..0x4b199a34`: `r3 = 0xffff_0000 ^ (cur[13:0] | (mask << 16))`) plus
    /// `HWSCH` core config bits in `bits[13:0]` (`0x0603`, `0x4b1be270..0x4b1be2b4`).
    pub const SCHED_CMD_RING_EN: u32 = 0x0264;
    pub const RING_IRQ_CLR: u32 = 0x0274;
    pub const CMD_RING_BASE_MSB_BASE: u32 = 0x0278;
    pub const STATUS_RING_BASE_MSB: u32 = 0x02b8;
    pub const TSF1_NEXT_TBTT_LO: u32 = 0x02bc;
    pub const TSF1_NEXT_TBTT_HI: u32 = 0x02c0;
    pub const TSF1_PERIOD: u32 = 0x02c4;
    pub const TSF1_CTRL: u32 = 0x02c8;
    pub const TSF2_NEXT_TBTT_LO: u32 = 0x02fc;
    pub const TSF2_NEXT_TBTT_HI: u32 = 0x0300;
    pub const TSF2_PERIOD: u32 = 0x0304;
    pub const TSF2_CTRL: u32 = 0x0308;
    pub const TBTT_TIMER_CTRL: u32 = 0x033c;
    pub const SWBA_CTRL: u32 = 0x0354;
    /// Stock `whal_init` (`0x4b1be830..0x4b1be878`, `WMAC + 0x2a358`: clear bits[7:0], set `bit[0] = 1`).
    pub const NAV_CCA_MISC_0358: u32 = 0x0358;
    pub const NAV_CCA_CTRL: u32 = 0x035c;
    /// Live 64-bit hardware `TSF1` counter (`WMAC + 0x2a360/+0x2a364`, verified `0x4b356fcc..0x4b3570d8`).
    pub const TSF1_LIVE_LO: u32 = 0x0360;
    pub const TSF1_LIVE_HI: u32 = 0x0364;
    /// Live `HWSCH_R0_WDOG_STATUS` (`WMAC + 0x2a270`: `[28:16]` global WDOG, `[15:0]` per-ring WDOG, `0x4b1d1a78`).
    pub const R0_WDOG_STATUS: u32 = 0x0270;
    pub const CMD_RING_ENTRY_SIZE_BYTES: u32 = 0x03b8;
    /// Stock `whal_chan_cfg` (`0x4b1a2350..0x4b1a23a0`, `WMAC + 0x2a3c0 = 0x0000_61a8`).
    pub const SCHED_TIMER_LIMIT_03C0: u32 = 0x03c0;
    /// Stock `whal_hwsch_init_rings` (`0x4b35fdc0..0x4b35fe80`, `gp+0x1f90 = 0x0020_000c`):
    /// Second `HWSCH` hardware SRC SRNG (`32` entries × `12` dwords = `384` dwords = `1536` B,
    /// `HP = WMAC + 0x2f088`, `TP = WMAC + 0x2f08c`) at `WMAC + 0x2a3c4..+0x2a3f0`.
    pub const AUX_SRNG_BASE_LSB: u32 = 0x03c4;
    pub const AUX_SRNG_BASE_MSB: u32 = 0x03c8;
    pub const AUX_SRNG_ENTRY_SIZE: u32 = 0x03cc;
    pub const AUX_SRNG_MISC: u32 = 0x03d4;
    pub const AUX_SRNG_TP_ADDR_LSB: u32 = 0x03d8;
    pub const AUX_SRNG_TP_ADDR_MSB: u32 = 0x03dc;
    pub const AUX_SRNG_WATERMARK: u32 = 0x03e8;
    pub const AUX_SRNG_INTR_CLR: u32 = 0x03f0;
    pub const AUX_SRNG_NUM_ENTRIES: u32 = 32;
    pub const AUX_SRNG_ENTRY_DWORDS: u32 = 12;
    pub const AUX_SRNG_SIZE_DWORDS: u32 = Self::AUX_SRNG_NUM_ENTRIES * Self::AUX_SRNG_ENTRY_DWORDS;
    pub const AUX_SRNG_SIZE_BYTES: usize = (Self::AUX_SRNG_SIZE_DWORDS as usize) * 4;
    pub const AUX_SRNG_MISC_ENABLE: u32 = 0x0000_0043;
    pub const AUX_SRNG_WATERMARK_DEFAULT: u32 = 0x0040_000c;

    /// Static R2 per-ring burst/timeout config (`16` rings x `8` bytes = `0x2468..0x24e7`):
    /// Normal non-OBSS-PD TX uses `{0x0100_0000, 0x0006_0000}` for ALL 16 rings (verified from
    /// `whal_init 0x4b1be4ac..a4` & `whal_hwsch_setup_qcu 0x4b1a79ac..c0 -> 0x4b1a7eec..70`).
    /// `{0x0000_0000, 0x000e_0000}` is ONLY for OBSS-PD Spatial Reuse (`0x4b199b7c(enable=1)`).
    pub const R2_CMD_RING_BASE: u32 = 0x2468;
    pub const R2_CMD_RING_STRIDE: u32 = 0x0008;
    pub const R2_CMD_RING_CFG0_DEFAULT: u32 = 0x0100_0000;
    pub const R2_CMD_RING_CFG1_DEFAULT: u32 = 0x0006_0000;
    pub const R2_CMD_RING_CFG0_ENABLED: u32 = 0x0100_0000;
    pub const R2_CMD_RING_CFG1_ENABLED: u32 = 0x0006_0000;
    pub const R2_CMD_RING_CLEAR_24E8: u32 = 0x24e8;
    pub const R2_CMD_RING_CLEAR_24EC: u32 = 0x24ec;
    pub const R2_CMD_RING_CLEAR_24F0: u32 = 0x24f0;
    pub const R2_CMD_RING_FLUSH0: u32 = 0x24f4;
    pub const R2_CMD_RING_FLUSH1: u32 = 0x24fc;
    /// Stock `whal_coex_enable_hwsch_coex` (`0x4b35aefc..0x4b35af58`): `0x0000_0000` when BTCOEX
    /// is disabled (`0x0000_04c0` when enabled; `whal_init 0x4b1be4a4` boot default `0x0000_0180`
    /// is overwritten to `0` by COEX-off init so `HWSCH` never blocks on `CXC` TX_ALLOW).
    pub const R2_SCHED_CTRL_2508: u32 = 0x2508;
    pub const R2_RING_ARB_WEIGHT0: u32 = 0x2510;
    pub const R2_RING_ARB_WEIGHT1: u32 = 0x2514;
    pub const R2_RING_ARB_CFG_251C: u32 = 0x251c;
    pub const R2_STATUS_RING_HP_SHADOW_MSB: u32 = 0x2548;
    pub const R2_STATUS_RING_HP_SHADOW_LSB: u32 = 0x254c;
    pub const R2_SCHED_CTRL_2550: u32 = 0x2550;
    pub const R2_SCHED_RING_STATUS: u32 = 0x2574;
    pub const R2_SCHED_ENABLE_257C: u32 = 0x257c;
    pub const R2_SCHED_ENABLE_258C: u32 = 0x258c;
    /// Stock `whal_init` (`0x4b1be3a4..0x4b1be3b4`, `WMAC + 0x2c590` = `0x0808_0809`).
    pub const R2_SCHED_MISC_2590: u32 = 0x2590;
    pub const R2_RING_UNMASK0: u32 = 0x2598;
    pub const R2_RING_UNMASK1: u32 = 0x25a0;
    /// Per-ring byte mask cleared in `whal_hwsch_setup_qcu` (`0x4b1a7c04..0x4b1a7c54`, `+0x25a4 + (r & !3)`).
    pub const R2_RING_LANE_CLR_BASE: u32 = 0x25a4;
    /// Stock `whal_init` (`0x4b1be7d8..0x4b1be82c`, `WMAC + 0x2c5b8 = 0x000e_0fa0`).
    pub const R2_SCHED_TIMER_25B8: u32 = 0x25b8;
    pub const R2_SCHED_CTRL_25D0: u32 = 0x25d0;
    pub const R2_CMD_RING_GLOBAL_EN: u32 = 0x25e4;
    /// Stock `whal_hwsch_init` (`0x4b1b3188..0x4b1b3190`, `WMAC + 0x2c5e8 = 0`).
    pub const R2_CMD_RING_GLOBAL_EN1: u32 = 0x25e8;
    pub const R2_RING_HP_TP_CFG_BASE: u32 = 0x25ec;
    /// Stock `whal_init` (`0x4b1be888..0x4b1be88c`, `WMAC + 0x2e020 = 0x0000_0100`).
    pub const R2_DEBUG_MUX_4020: u32 = 0x4020;
    /// Live `HWSCH_R2_ACTIVE_STATUS` (`WMAC + 0x2e030`, `bits[12:9]` = active ring, `bits[4:0]` = FSM).
    pub const R2_ACTIVE_STATUS: u32 = 0x4030;
    /// Live `HWSCH_R2_FES_STATUS` (`WMAC + 0x2e0b8`, `0x4b19a1d0`).
    pub const R2_FES_STATUS: u32 = 0x40b8;
    /// Stock `whal_init` (`0x4b1be310..1c`, `0x4b1be60c..20`) HWSCH R2 misc timing/enable regs.
    pub const R2_CMD_MISC_412C: u32 = 0x412c;
    pub const R2_CMD_MISC_4194: u32 = 0x4194;

    /// Real `HWSCH` R2 CMD Ring HP/TP (`WMAC + 0x2f000 + r*4` / `+0x2f040 + r*4`), Status Ring HP/TP
    /// (`+0x2f080/+0x2f084`), and Aux SRC SRNG HP/TP (`+0x2f088/+0x2f08c`, `0x4b1bff18..28`).
    pub const R2_CMD_RING_HP_BASE: u32 = 0x5000;
    pub const R2_CMD_RING_TP_BASE: u32 = 0x5040;
    pub const R2_STATUS_RING_HP: u32 = 0x5080;
    pub const R2_STATUS_RING_TP: u32 = 0x5084;
    pub const R2_AUX_SRNG_HP: u32 = 0x5088;
    pub const R2_AUX_SRNG_TP: u32 = 0x508c;

    /// Normal non-OBSS-PD defaults (`whal_hwsch_init 0x4b1b3184..c8`, OBSS-PD-off `0x4b199c90..f0`):
    /// NEVER program `0x0100_0001` / `0xf0f0_aaaa` / `0xffff_fffe` (those belong to OBSS-PD Spatial Reuse!).
    pub const ARB_WEIGHT_DEFAULT: u32 = 0x0000_0000;
    pub const ARB_WEIGHT1_DEFAULT: u32 = 0x4444_4444;
    pub const OBSS_PD_OFF_CFG_EVEN: u32 = 0xf000_8888;
    pub const OBSS_PD_OFF_CFG_ODD: u32 = 0xf000_0000;
    pub const CMD_RING_GLOBAL_EN_VAL: u32 = 0x0000_0000;
    pub const SCHED_CMD_RING_EN_LO_DEFAULT: u32 = 0x0000_0603;
    pub const STATUS_RING_DEFAULT_DWORDS: u32 = 0x0000_0800;
    pub const STATUS_RING_DEFAULT_WATERMARK: u32 = 0x0029_0014;
    pub const SCHEDULER_CMD_BYTES: u32 = 0x0000_0028;
    pub const PM_CACHE_ENTRIES: usize = 18;

    /// Create an `HwschController` for `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical base address of `MAC_HWSCH_REG` (`WMACn + 0x2a000`).
    pub const fn phys_base(&self) -> u32 {
        WmacSubBlock::Hwsch.phys_base(self.mac)
    }

    /// Physical address of an `HWSCH` register at `offset`.
    pub const fn reg(&self, offset: u32) -> u32 {
        self.phys_base() + offset
    }

    /// Snapshot the power-save entries used by HWSCH for QCU filtering.
    /// A station can leave the table entirely when it exits doze.
    pub fn sleeping_peers(&self, io: &impl RegIo) -> [u16; Self::PM_CACHE_ENTRIES] {
        const SW_RD_RX_PM_INFO: u32 = 0x241c;
        const VALID: u32 = 1 << 23;
        const PM_SETTING: u32 = 1 << 16;
        let mut peers = [0; Self::PM_CACHE_ENTRIES];
        for (index, peer) in peers.iter_mut().enumerate() {
            let info = io.read32(self.reg(SW_RD_RX_PM_INFO + 4 * index as u32));
            if info & (VALID | PM_SETTING) == (VALID | PM_SETTING) {
                *peer = info as u16;
            }
        }
        peers
    }

    /// Physical address pair `(word0_addr, word1_addr)` for FES command ring `ring_idx` (`0..16`).
    pub const fn fes_ring_addrs(&self, ring_idx: u8) -> Result<(u32, u32)> {
        if ring_idx >= Self::MAX_FES_RINGS {
            return Err(HwError::InvalidRingIndex(ring_idx));
        }
        let base = self.phys_base()
            + Self::R2_CMD_RING_BASE
            + (ring_idx as u32) * Self::R2_CMD_RING_STRIDE;
        Ok((base, base + 4))
    }

    /// Initialize `HWSCH` rings, static `R2_CMD_RING_CFG0/1`, 40-byte entry size (`+0x03b8 = 0x28`),
    /// arbitration weights, stock `whal_init`/`whal_hwsch_init` control enables, and unpause all
    /// rings via exact stock `whal_hwsch_resume` (`0x4b1999b0..0x4b199c50`, `0x4b1a6a38..0x4b1a6ac8`,
    /// `0x4b1b315c..0x4b1b3228`, `0x4b1be270..0x4b1be638`).
    pub fn init_fes_scheduler<IO: RegIo>(&self, io: &mut IO, ring_enable_mask: u16) {
        io.write32(self.reg(Self::RING_PAUSE_CTRL_INIT), 0);
        io.write32(self.reg(Self::RING_PAUSE_CTRL0), 0);
        io.write32(self.reg(Self::RING_PAUSE_CTRL1), 0);
        io.write32(self.reg(Self::R2_CMD_RING_FLUSH0), 0);
        io.write32(self.reg(Self::R2_CMD_RING_FLUSH1), 0);
        io.write32(self.reg(Self::SCH_PAUSE_DONE), 0);
        io.write32(self.reg(Self::RING_IRQ_CLR), 0xffff_ffff);

        // Stock `whal_hwsch_init` (`0x4b1b315c..0x4b1b3228`) + `whal_init` (`0x4b1bddb4..0x4b1be890`):
        // - `HWSCH + 0x0028` (`0x4b3577e0`/`0x4b357828`/`0x4b357848`): clear BTCOEX/quiet HOLD
        //   bits `[7:6]` AND `[2:0]` (`&= 0x0f38`) so COEX never stalls `HWSCH`.
        // - `HWSCH + 0x0020` (`0x4b1be2b8..e0`): slot/SIFS base (`0x1909` 5G / `0x1309` 2.4G).
        // - `HWSCH + 0x0024` (`0x4b1be2f4..fc`): PHY RX delay (`0x005c` = 92 cycles).
        // - `HWSCH + 0x0104` (`0x4b1be320..70`): SIFS cycle countdown (`0x000f_0005` 5G / `0x0007_8005` 2.4G).
        // - `FES_CTRL (+0x011c)` (`0x4b1be0cc`, `0x4b1be5b8..0x4b1be600`):
        //   `(3 * 320) << 10 | bit[9] | 0x10 (5G) / 0x0d (2.4G)` (`0x000f_0210` / `0x000f_020d`).
        // - `TSF_AND_RING_CTRL (+0x0118)`: set `bit[21]` (`0x0020_0000`).
        // - `WMAC + 0x2b220 (+0x1220)`: set `bit[3]` (`0x8`).
        // - `SCHED_ARB_MISC_00F8 (+0x00f8)` & `+0x0254`: `0x0303_0300` (`0x4b1be630..38`), clearing
        //   all per-ring pause words `+0x0258/+0x025c/+0x0260` so no warm-reload pause bits survive.
        // - `RING_SCHED_MISC_CFG (+0x0130)`: exact stock `0x0894_5032` (`0x4b1be63c..0x4b1be694`).
        // - `IFS_SLOT_CFG0 (+0x0134)`: exact stock `0x1144_0109` (`0x4b1be3c4..0x4b1be41c`).
        // - `RING_PRIO_WEIGHT_013C..+0x0148`: exact stock `0xaaaa_aaaa` (`0x4b1be020`, `0x4b1be254..6c`).
        // - `IFS_SLOT_CFG1 (+0x014c)`: `clock_mhz * sifs_us` (`320 * 16 = 0x1400` 5G / `320 * 10 = 0x0c80` 2.4G).
        io.rmw_keep(self.reg(0x0028), 0x0000_0f38, 0);
        let (slot_sifs_0020, sifs_cyc_0104, fes_ctrl_011c) = match self.mac {
            WmacId::Wmac2 => (0x0000_1309u32, 0x0007_8005u32, 0x000f_020du32),
            WmacId::Wmac0 | WmacId::Wmac1 => (0x0000_1909u32, 0x000f_0005u32, 0x000f_0210u32),
        };
        io.rmw_keep(self.reg(0x0020), 0x0002_0000, slot_sifs_0020);
        io.write32(self.reg(Self::GLOBAL_CTRL), 0x0000_005c);
        io.rmw_keep(self.reg(0x0104), !0x007f_ffff, sifs_cyc_0104);
        io.write32(self.reg(Self::FES_CTRL), fes_ctrl_011c);
        io.write32(self.reg(Self::R0_SCH_STATUS), 0);
        io.rmw_keep(self.reg(Self::TSF_AND_RING_CTRL), 0x03c7_ffff, 1u32 << 21);
        io.rmw_keep(self.reg(Self::R1_SCHED_ENABLE_MISC), 0x0000_0017, 1u32 << 3);
        io.write32(self.reg(Self::SCHED_ARB_MISC_00F8), 0x0303_0300);
        io.write32(self.reg(Self::CMD_RING_PAUSE_BASE), 0x0303_0300);
        io.write32(self.reg(Self::CMD_RING_PAUSE_BASE + 4), 0);
        io.write32(self.reg(Self::CMD_RING_PAUSE_BASE + 8), 0);
        io.write32(self.reg(Self::CMD_RING_PAUSE_BASE + 12), 0);
        io.write32(self.reg(Self::RING_SCHED_MISC_CFG), 0x0894_5032);
        let ifs_slot_cfg0 = match self.mac {
            WmacId::Wmac2 => 0x1144_010a,
            WmacId::Wmac0 | WmacId::Wmac1 => 0x1144_0111,
        };
        io.rmw_keep(self.reg(Self::IFS_SLOT_CFG0), 0x0000_0000, ifs_slot_cfg0);
        io.write32(self.reg(Self::RING_PRIO_WEIGHT_013C), 0xaaaa_aaaa);
        io.write32(self.reg(Self::RING_PRIO_WEIGHT_013C + 4), 0xaaaa_aaaa);
        io.write32(self.reg(Self::RING_PRIO_WEIGHT_013C + 8), 0xaaaa_aaaa);
        io.write32(self.reg(Self::RING_PRIO_WEIGHT_013C + 12), 0xaaaa_aaaa);
        let sifs_cycles = match self.mac {
            WmacId::Wmac2 => 0x0000_0c80,
            WmacId::Wmac0 | WmacId::Wmac1 => 0x0000_1400,
        };
        io.write32(self.reg(Self::IFS_SLOT_CFG1), sifs_cycles);
        io.write32(self.reg(Self::R2_SCHED_MISC_2590), 0x0808_0809);

        // Stock `whal_hwsch_init` (`0x4b1b31bc..c8`), `whal_init` (`0x4b1be5cc..0x4b1be88c`,
        // `0x4b1bfcc0`), `whal_coex_enable_hwsch_coex(mac, 0)` (`0x4b35aefc..0x4b35af58`), and
        // `whal_chan_cfg` (`0x4b1a2350..c0`):
        // - priority map (`0x4444_4444`), watchdog timers (`+0x022c = 0x0100`, `+0x0230 = 0x01f4`),
        // - `+0x0358 = (cur & 0x0100) | 0x0001` (`0x4b1be864..78` clears `bits[7:0]` including
        //   `bit[5]`/`bit[3]` before setting ONLY `bit[0] = 1`!), 320 MHz prescaler (`+0x035c = 0x013f`),
        // - `+0x03c0 = 0x61a8`, BTCOEX-off `+0x2508 = 0x0000_0000`, R2 ring unmask & timers.
        // NEVER write `0x0000_ffff` to `+0x023c` (`SCH_PAUSE_CMD_RING`): bits[15:0] PAUSE rings!
        io.write32(self.reg(Self::RING_PRI_MAP0), Self::ARB_WEIGHT1_DEFAULT);
        io.write32(self.reg(Self::RING_PRI_MAP1), Self::ARB_WEIGHT1_DEFAULT);
        io.write32(self.reg(Self::RING_WDOG_CFG0), 0x0000_0100);
        io.write32(self.reg(Self::RING_WDOG_CFG1), 0x0000_01f4);
        io.rmw_keep(self.reg(Self::NAV_CCA_MISC_0358), 0x0000_0100, 0x0000_0001);
        io.write32(self.reg(Self::NAV_CCA_CTRL), 0x0000_013f);
        io.write32(self.reg(Self::SCHED_TIMER_LIMIT_03C0), 0x0000_61a8);
        io.write32(self.reg(Self::R2_SCHED_CTRL_2508), 0x0000_0000);
        io.write32(self.reg(Self::R2_RING_UNMASK0), 0x0000_fffe);
        io.write32(self.reg(Self::R2_RING_UNMASK1), 0x0000_fffe);
        io.write32(self.reg(Self::R2_SCHED_TIMER_25B8), 0x000e_0fa0);
        io.write32(self.reg(Self::R2_DEBUG_MUX_4020), 0x0000_0100);
        io.write32(self.reg(Self::R2_CMD_MISC_4194), 0xd035_007e);
        io.rmw_keep(self.reg(Self::R2_CMD_MISC_412C), 0x0000_ffff, 1u32 << 31);

        // Program 40-byte SCHEDULER_CMD entry size (`+0x03b8 = 0x28`).
        io.write32(
            self.reg(Self::CMD_RING_ENTRY_SIZE_BYTES),
            Self::SCHEDULER_CMD_BYTES,
        );

        // Initialize all 16 R2_CMD_RING_CFG0/1 entries to normal non-OBSS-PD stock defaults
        // `{0x0100_0000, 0x0006_0000}` (`whal_init 0x4b1be4ac..a4`, `whal_hwsch_setup_qcu 0x4b1a79ac..c0`).
        // NEVER write OBSS-PD Spatial Reuse `{0x0000_0000, 0x000e_0000}` (`0x4b199b7c(enable=1)`)!
        let mut r = 0u8;
        while r < Self::MAX_FES_RINGS {
            let base =
                self.phys_base() + Self::R2_CMD_RING_BASE + u32::from(r) * Self::R2_CMD_RING_STRIDE;
            io.write32(base, Self::R2_CMD_RING_CFG0_DEFAULT);
            io.write32(base + 4, Self::R2_CMD_RING_CFG1_DEFAULT);
            r += 1;
        }

        // Stock `whal_reset` (`0x4b1c014c..0x4b1c0394`), `whal_init` (`0x4b1be0a4..0x4b1be6cc`),
        // `whal_chan_cfg` (`0x4b1a2650`), and `whal_rx_global_en` (`0x4b19b124..44`) HWSCH R2
        // fetch/arb/filter enables:
        // - `+0x2c4ec = 0x0001_0000`, `+0x2c4f4 = 0x0002_0000` (`0x4b1c01b0`/`c8`)
        // - `+0x2c500 = 0x0100_0000`, `+0x2c504 = 0x0006_0000` (`0x4b1be5ac`/`b4`)
        // - `+0x2c50c = 0x0000_0003` (`0x4b1be49c`, `0x4b1a2650`)
        // - `+0x2c544 = 0xffff_ff1d` (`0x4b19b124..44`)
        // - `+0x2c550 = (cur & 0xc000_0200) | 0x0000_01fd` (`0x4b1be460..80` + `0x4b1c0154..70`)
        // - `+0x2c55c = 0x0094_1032` (`0x4b1be698..cc`), `+0x2c580 = 0`, `+0x2c594 &= ~(1<<19)`,
        //   `+0x2c5d8 &= 0xc0ff_ffff` (`0x4b1c02a4..0x4b1c0368`).
        io.write32(self.reg(Self::R2_CMD_RING_CLEAR_24E8), 0);
        io.write32(self.reg(Self::R2_CMD_RING_CLEAR_24EC), 0x0001_0000);
        io.write32(self.reg(Self::R2_CMD_RING_CLEAR_24F0), 0);
        io.write32(self.reg(Self::R2_CMD_RING_FLUSH0), 0x0002_0000);
        io.write32(self.reg(0x2500), Self::R2_CMD_RING_CFG0_DEFAULT);
        io.write32(self.reg(0x2504), Self::R2_CMD_RING_CFG1_DEFAULT);
        io.write32(self.reg(0x250c), 0x0000_0003);
        io.write32(self.reg(0x2544), 0xffff_ff1d);
        io.rmw_keep(self.reg(Self::R2_SCHED_CTRL_2550), 0xc000_0200, 0x0000_01fd);
        io.write32(self.reg(0x255c), 0x0094_1032);
        io.write32(self.reg(Self::R2_RING_ARB_CFG_251C), 0x0000_00c1);
        io.rmw_keep(self.reg(Self::R2_SCHED_ENABLE_257C), 0x0000_000e, 1u32 << 0);
        io.write32(self.reg(0x2580), 0);
        io.rmw_keep(
            self.reg(Self::R2_SCHED_ENABLE_258C),
            !(1u32 << 2),
            1u32 << 2,
        );
        io.rmw_keep(self.reg(0x2594), !(1u32 << 19), 0);
        io.rmw_keep(self.reg(Self::R2_SCHED_CTRL_25D0), 0x0efc_ffff, 1u32 << 17);
        io.rmw_keep(self.reg(0x25d8), 0xc0ff_ffff, 0);
        // Stock `0x4b199aa0` / `0x4b1c01d0`: clear hold mask `+0x0158[15:0] = 0` & W1C `+0x026c = 0xf`.
        io.rmw_keep(self.reg(Self::RING_HOLD_MASK_0158), 0xffff_0000, 0);
        io.write32(self.reg(Self::RING_HOLD_COMMIT_026C), 0x0000_000f);

        // Normal non-OBSS-PD `whal_hwsch_init` (`0x4b1b3184..b0`) & OBSS-PD-off (`0x4b199c90..f0`):
        io.write32(
            self.reg(Self::R2_CMD_RING_GLOBAL_EN),
            Self::CMD_RING_GLOBAL_EN_VAL,
        );
        io.write32(self.reg(Self::R2_CMD_RING_GLOBAL_EN1), 0x0000_0000);
        io.write32(
            self.reg(Self::R2_RING_ARB_WEIGHT0),
            Self::ARB_WEIGHT_DEFAULT,
        );
        io.write32(
            self.reg(Self::R2_RING_ARB_WEIGHT1),
            Self::ARB_WEIGHT1_DEFAULT,
        );

        let mut i = 0u32;
        while i < 6 {
            let val = if (i & 1) == 0 {
                Self::OBSS_PD_OFF_CFG_EVEN
            } else {
                Self::OBSS_PD_OFF_CFG_ODD
            };
            io.write32(self.reg(Self::R2_RING_HP_TP_CFG_BASE + i * 4), val);
            i += 1;
        }

        // Enable selected FES rings:
        // - `HWSCH+0x0138[26:16]` carries stock `0x06d2_0000` (`0x4b1be6d0..0x4b1be74c`);
        //   `bits[15:0]` is active-HIGH (`1 = ENABLE`, `0x4b1a7e90..0x4b1a7ea8`).
        // - `HWSCH+0x0264[31:16]` is INVERTED active-LOW (`0 = ENABLE`, `1 = PAUSE/DISABLE`,
        //   verified `0x4b199a14..0x4b199a34`), `bits[15:13]` MUST be `0` (clear pause request,
        //   `0x4b1bfe50..0x4b1bfe6c`), and `bits[12:0]` include `0x0603` (`0x4b1be270..0x4b1be2b4`).
        io.write32(
            self.reg(Self::RING_ENABLE_MASK0),
            0x06d2_0000u32 | u32::from(ring_enable_mask),
        );
        let cur_lo = (io.read32(self.reg(Self::SCHED_CMD_RING_EN)) & 0x0000_1fff)
            | Self::SCHED_CMD_RING_EN_LO_DEFAULT;
        let inv_hi = (!u32::from(ring_enable_mask) & 0x0000_ffff) << 16;
        io.write32(self.reg(Self::SCHED_CMD_RING_EN), inv_hi | cur_lo);
        // Stock `0x4b199a38..0x4b199a50` + `0x4b35f8cc`: clear `R2_SCHED_RING_STATUS` bit[0].
        io.rmw_keep(self.reg(Self::R2_SCHED_RING_STATUS), 0x0000_007e, 0);

        // Master scheduler enable (`HWSCH+0x0108`, `0x4b1be750..0x4b1be7d4`):
        // stock sets `bits[18:16] = 0x7`, `bits[15:1] = (25-16-2-1)*320 << 1 = 0x0f00`, and `bit[0] = 1`.
        io.write32(self.reg(Self::SCHED_ENABLE), 0x0007_0f01);

        // Unpause all 16 CMD rings via exact stock `whal_hwsch_resume` (`0x4b1a6a38..0x4b1a6ac8`).
        let _ = self.resume_all_rings(io, Self::DEFAULT_RESUME_POLLS);
    }

    /// Execute exact stock `whal_hwsch_resume` (`0x4b1a6a38..0x4b1a6ac8`) + W1C clear of any
    /// latched paused ring bits (`0x4b19993c`) so `HWSCH` actively fetches enabled CMD rings.
    ///
    /// Returns `true` when `SCH_PAUSE_DONE` (`+0x0240 bit[0]`) acknowledged within `max_polls`.
    pub fn resume_all_rings<IO: RegIo>(&self, io: &mut IO, max_polls: u32) -> bool {
        // Ensure pause-request `bits[15:13]` in `SCHED_CMD_RING_EN` (`+0x0264`) are cleared.
        io.rmw_keep(self.reg(Self::SCHED_CMD_RING_EN), !0x0000_e000, 0);

        // Stock `0x4b1a6a6c..0x4b1a6a80`: clear `+0x0240 = 0`, then write `0x8000_0000` to
        // `+0x023c` (`SCH_PAUSE_CMD_RING`) twice (matching `r1 != 0` nested-pause release).
        io.write32(self.reg(Self::SCH_PAUSE_DONE), 0);
        io.write32(
            self.reg(Self::SCH_PAUSE_CMD_RING),
            Self::SCH_UNPAUSE_ALL_COMMIT,
        );
        io.write32_barrier(
            self.reg(Self::SCH_PAUSE_CMD_RING),
            Self::SCH_UNPAUSE_ALL_COMMIT,
        );

        let mut polls = 0u32;
        let mut ack = false;
        while polls < max_polls {
            if (io.read32(self.reg(Self::SCH_PAUSE_DONE)) & 1) != 0 {
                ack = true;
                break;
            }
            polls += 1;
        }

        // Stock `0x4b19993c` & `0x4b1bdf40`: W1C clear residual paused ring bits (`+0x0234`)
        // and stale HWSCH IRQ/WDOG status (`+0x0274`, `+0x026c`).
        let paused = io.read32(self.reg(Self::RING_PAUSED_STATUS)) & 0x0000_ffff;
        if paused != 0 {
            io.write32(self.reg(Self::RING_PAUSED_STATUS), paused);
        }
        io.write32(self.reg(Self::RING_IRQ_CLR), 0xffff_ffff);
        io.write32(self.reg(Self::RING_HOLD_COMMIT_026C), 0x0000_000f);
        io.barrier();
        ack
    }

    /// Program the real `HWSCH` CMD ring (`r = 0..16`) base, size (entry count), mode, per-ring
    /// EDCA/QCU filter & sched-type nibbles, active-LOW/HIGH ring enables, and zero R2 HP/TP
    /// (`whal_hwsch_setup_cmd_ring 0x4b1ed2a8..0x4b1ed324`, `whal_hwsch_setup_qcu 0x4b1a7ac0..0x4b1a7ea8`).
    pub fn setup_cmd_ring<IO: RegIo>(
        &self,
        io: &mut IO,
        ring_idx: u8,
        base_paddr: u64,
        num_entries: u16,
        mode: u32,
    ) -> Result<()> {
        if ring_idx >= Self::MAX_FES_RINGS {
            return Err(HwError::InvalidRingIndex(ring_idx));
        }
        let off = u32::from(ring_idx) * 4;
        io.write32(
            self.reg(Self::CMD_RING_BASE_LSB_BASE + off),
            base_paddr as u32,
        );
        io.write32(
            self.reg(Self::CMD_RING_BASE_MSB_BASE + off),
            ((base_paddr >> 32) as u32) & 0xff,
        );
        io.write32(
            self.reg(Self::CMD_RING_SIZE_BASE + off),
            u32::from(num_entries),
        );
        io.write32(self.reg(Self::CMD_RING_MODE_BASE + off), mode);

        // Stock `whal_hwsch_setup_qcu` (`0x4b1a7a58..0x4b1a7ea8`):
        // 1. Per-ring AIFS in microseconds (`+0x0000 + (r/2)*4`, 16-bit halfword):
        //    - Ring 8 (Beacon): `16 µs` (`0x0010`) on 5G (`Wmac0/1`) / `10 µs` (`0x000a`) on 2.4G (`Wmac2`).
        //    - Non-Beacon (Mgmt, `aifsn=2, slot=9`): `34 µs` (`0x0022`) 5G / `28 µs` (`0x001c`) 2.4G.
        let is_2g = matches!(self.mac, WmacId::Wmac2);
        let aifs_us: u32 = if ring_idx == 8 {
            if is_2g {
                0x000a
            } else {
                0x0010
            }
        } else if is_2g {
            0x001c
        } else {
            0x0022
        };
        let ifs_reg = self.reg(Self::SCHED_CMD_RING_CFG_BASE + u32::from(ring_idx >> 1) * 4);
        let ifs_shift = u32::from(ring_idx & 1) * 16;
        io.rmw_keep(ifs_reg, !(0xffffu32 << ifs_shift), aifs_us << ifs_shift);

        // 2. Per-ring CWmin/CWmax (`+0x00b8 + r*4`, `0x4b1a7a74..88, 0x4b1a7d6c..9c`):
        //    Ring 8 (Beacon) uses `0x0000_0000` (`cwmin=0, cwmax=0`); Mgmt keeps `0x000f_0003`.
        let cw_cfg = if ring_idx == 8 {
            0x0000_0000u32
        } else {
            0x000f_0003u32
        };
        io.write32(self.reg(Self::QCU_CW_CFG_BASE + off), cw_cfg);

        // 3. Per-ring scheduler QCU/pause byte (`+0x0254 + (r & !3)`, lane `(r & 3) * 8`):
        //    write `0x08` (Beacon ring 8, `0x4b1a7ac0`) or `0x0B` (EDCA/Mgmt ring, `0x4b1a79f4`)
        //    with `bit[3] = 1` (valid/enabled) and **`bit[2] = 0` (UNPAUSED)** — `bit[2] = 1`
        //    is `SW_RING_PAUSE` (`0x4b19a2f4..0x4b19a568`), which hardware-pauses the ring!
        //    Also clear `+0x25a4 + (r & !3)` lane byte to `0` (`0x4b1a7c04..0x4b1a7c54`).
        let pause_reg = self.reg(Self::CMD_RING_PAUSE_BASE + u32::from(ring_idx & !3));
        let lane_shift = u32::from(ring_idx & 3) * 8;
        let lane_val = if ring_idx == 8 {
            Self::CMD_RING_LANE_ENABLED
        } else {
            Self::CMD_RING_LANE_EDCA_ENABLED
        };
        io.rmw_keep(pause_reg, !(0xffu32 << lane_shift), lane_val << lane_shift);
        let lane_clr_reg = self.reg(Self::R2_RING_LANE_CLR_BASE + u32::from(ring_idx & !3));
        io.rmw_keep(lane_clr_reg, !(0xffu32 << lane_shift), 0);

        // 4. Per-ring scheduler queue type nibble (`+0x0128 + ((r >> 3) * 4)`, nibble `(r & 7) * 4`):
        //    - Ring 8 (Beacon): `0x0` (immediate Beacon QCU, `whal_hwsch_setup_qcu 0x4b1a7e14..28`).
        //    - Non-Beacon (Mgmt/EDCA): `0x4` (`0x4b1a7e40..5c`).
        let sched_type_reg = self.reg(Self::RING_SCHED_TYPE0 + u32::from(ring_idx >> 3) * 4);
        let nib_shift = u32::from(ring_idx & 7) * 4;
        let sched_nib = if ring_idx == 8 { 0x0u32 } else { 0x4u32 };
        io.rmw_keep(
            sched_type_reg,
            !(0xfu32 << nib_shift),
            sched_nib << nib_shift,
        );

        // 5. Ensure ring `ring_idx` is enabled in active-HIGH `+0x0138[15:0]`, active-LOW
        //    `+0x0264[31:16]`, and normal non-OBSS-PD R2 ring config `{0x0100_0000, 0x0006_0000}`.
        let ring_bit = 1u32 << u32::from(ring_idx);
        io.rmw_keep(self.reg(Self::RING_ENABLE_MASK0), !ring_bit, ring_bit);
        let inv_ring_bit = ring_bit << 16;
        io.rmw_keep(self.reg(Self::SCHED_CMD_RING_EN), !inv_ring_bit, 0);
        let r2_cfg_base = self.phys_base()
            + Self::R2_CMD_RING_BASE
            + u32::from(ring_idx) * Self::R2_CMD_RING_STRIDE;
        io.write32(r2_cfg_base, Self::R2_CMD_RING_CFG0_DEFAULT);
        io.write32(r2_cfg_base + 4, Self::R2_CMD_RING_CFG1_DEFAULT);

        // Zero R2 HP/TP (`WMAC + 0x2f000 + r*4`, `+0x2f040 + r*4`).
        io.write32(self.reg(Self::R2_CMD_RING_HP_BASE + off), 0);
        io.write32_barrier(self.reg(Self::R2_CMD_RING_TP_BASE + off), 0);
        Ok(())
    }

    /// Read live `HWSCH` internal scheduler & FES FSM status (`+0x0268[15:0] << 16 | +0x40b8[15:0]`,
    /// `0x4b19a1c8..d0`).
    pub fn read_sch_fsm_xray<IO: RegIo>(&self, io: &IO) -> u32 {
        let sch_st = io.read32(self.reg(Self::R0_SCH_STATUS)) & 0xffff;
        let fes_st = io.read32(self.reg(Self::R2_FES_STATUS)) & 0xffff;
        (sch_st << 16) | fes_st
    }

    /// Sample stock `HWSCH` internal debug mux (`WMAC + 0x2e020` / `+0x2e028`, `0x4b19a264..a8`,
    /// `0x4b35b324..58`) + Ring 8 FSM (`+0x2e054`, `0x4b1d2928`), then restore mux `0x0100`:
    /// `(MUX[0x2800][7:0] << 24) | (MUX[0x2802][7:0] << 16) | (MUX[0x1b00][7:0] << 8) | (+0x2e054[7:0])`.
    pub fn read_debug_mux_xray<IO: RegIo>(&self, io: &mut IO) -> u32 {
        let mux_sel = self.reg(Self::R2_DEBUG_MUX_4020);
        let mux_out = self.reg(0x4028);
        io.write32(mux_sel, 0x2800);
        let m2800 = io.read32(mux_out) & 0xff;
        io.write32(mux_sel, 0x2802);
        let m2802 = io.read32(mux_out) & 0xff;
        io.write32(mux_sel, 0x1b00);
        let m1b00 = io.read32(mux_out) & 0xff;
        io.write32(mux_sel, 0x0100);
        let r8_fsm = io.read32(self.reg(0x4054)) & 0xff;
        (m2800 << 24) | (m2802 << 16) | (m1b00 << 8) | r8_fsm
    }

    /// Read live `HWSCH` active/pending ring bitmask (`WMAC + 0x2a234[15:0]`).
    pub fn read_active_ring_mask<IO: RegIo>(&self, io: &IO) -> u16 {
        (io.read32(self.reg(Self::RING_ACTIVE_STATUS)) & 0xffff) as u16
    }

    /// Read live `HWSCH` `SCHED_CMD_RING_EN` register (`WMAC + 0x2a264`).
    pub fn read_cmd_ring_en_reg<IO: RegIo>(&self, io: &IO) -> u32 {
        io.read32(self.reg(Self::SCHED_CMD_RING_EN))
    }

    /// Kick `HWSCH` CMD ring `ring_idx` by writing its new 16-bit entry index `hp` to
    /// `WMAC + 0x2f000 + r*4` (`0x4b199624`).
    pub fn write_cmd_ring_hp<IO: RegIo>(&self, io: &mut IO, ring_idx: u8, hp: u16) -> Result<()> {
        if ring_idx >= Self::MAX_FES_RINGS {
            return Err(HwError::InvalidRingIndex(ring_idx));
        }
        let off = u32::from(ring_idx) * 4;
        io.write32_barrier(self.reg(Self::R2_CMD_RING_HP_BASE + off), u32::from(hp));
        Ok(())
    }

    /// Read hardware-updated 16-bit entry index `TP` from `WMAC + 0x2f040 + r*4` (`0x4b199468`).
    pub fn read_cmd_ring_tp<IO: RegIo>(&self, io: &IO, ring_idx: u8) -> Result<u16> {
        if ring_idx >= Self::MAX_FES_RINGS {
            return Err(HwError::InvalidRingIndex(ring_idx));
        }
        let off = u32::from(ring_idx) * 4;
        Ok((io.read32(self.reg(Self::R2_CMD_RING_TP_BASE + off)) & 0xffff) as u16)
    }

    /// Program the `HWSCH` Status TLV ring (`0x4b35fe80..0x4b35ffe8`).
    pub fn setup_status_ring<IO: RegIo>(
        &self,
        io: &mut IO,
        base_paddr: u64,
        size_dwords: u32,
        hp_shadow_paddr: u64,
    ) {
        io.write32(self.reg(Self::STATUS_RING_BASE_LSB), base_paddr as u32);
        io.write32(
            self.reg(Self::STATUS_RING_BASE_MSB),
            ((base_paddr >> 32) as u32) & 0xff,
        );
        io.write32(self.reg(Self::STATUS_RING_SIZE_DWORDS), size_dwords);
        io.write32(
            self.reg(Self::STATUS_RING_WATERMARK),
            Self::STATUS_RING_DEFAULT_WATERMARK,
        );
        io.write32(
            self.reg(Self::R2_STATUS_RING_HP_SHADOW_LSB),
            hp_shadow_paddr as u32,
        );
        io.write32(
            self.reg(Self::R2_STATUS_RING_HP_SHADOW_MSB),
            ((hp_shadow_paddr >> 32) as u32) & 0xff,
        );
        io.write32(self.reg(Self::R2_STATUS_RING_HP), 0);
        io.write32_barrier(self.reg(Self::R2_STATUS_RING_TP), 0);
    }

    /// Program the second `HWSCH` hardware SRC SRNG at `WMAC + 0x2a3c4..+0x2a3f0` (`HP=+0x2f088`,
    /// `TP=+0x2f08c`), verified 100% from stock `whal_hwsch_init_rings` (`0x4b35fdc0..0x4b35fe80`),
    /// `whal_srng_hw_init` (`0x4b1a42f0..0x4b1a43e0`), and `gp+0x1f90 = 0x0020_000c` (`32` entries
    /// × `12` dwords = `384` dwords = `1536` B, 32-byte aligned uncached DDR).
    pub fn setup_aux_status_srng<IO: RegIo>(
        &self,
        io: &mut IO,
        base_paddr: u64,
        tp_shadow_paddr: u64,
    ) {
        io.write32(self.reg(Self::AUX_SRNG_MISC), 0);
        io.write32(self.reg(Self::R2_AUX_SRNG_HP), 0);
        io.write32(self.reg(Self::R2_AUX_SRNG_TP), 0);
        io.write32(self.reg(Self::AUX_SRNG_BASE_LSB), base_paddr as u32);
        io.write32(
            self.reg(Self::AUX_SRNG_BASE_MSB),
            ((Self::AUX_SRNG_SIZE_DWORDS & 0x0000_ffff) << 8)
                | (((base_paddr >> 32) as u32) & 0xff),
        );
        io.write32(
            self.reg(Self::AUX_SRNG_ENTRY_SIZE),
            Self::AUX_SRNG_ENTRY_DWORDS,
        );
        io.write32(self.reg(Self::AUX_SRNG_TP_ADDR_LSB), tp_shadow_paddr as u32);
        io.write32(
            self.reg(Self::AUX_SRNG_TP_ADDR_MSB),
            ((tp_shadow_paddr >> 32) as u32) & 0xff,
        );
        io.write32(
            self.reg(Self::AUX_SRNG_WATERMARK),
            Self::AUX_SRNG_WATERMARK_DEFAULT,
        );
        io.write32(self.reg(Self::AUX_SRNG_INTR_CLR), 0);
        io.write32_barrier(self.reg(Self::AUX_SRNG_MISC), Self::AUX_SRNG_MISC_ENABLE);
    }

    /// Read live `HWSCH` Aux SRC SRNG (`WMAC + 0x2a3c4`) hardware `(HP, TP)` from `+0x2f088/+0x2f08c`.
    pub fn read_aux_srng_hp_tp<IO: RegIo>(&self, io: &IO) -> (u16, u16) {
        let hp = (io.read32(self.reg(Self::R2_AUX_SRNG_HP)) & 0xffff) as u16;
        let tp = (io.read32(self.reg(Self::R2_AUX_SRNG_TP)) & 0xffff) as u16;
        (hp, tp)
    }

    /// Write `HWSCH` Aux SRC SRNG (`WMAC + 0x2a3c4`) software consumer `TP` dword index (`WMAC + 0x2f08c`).
    pub fn write_aux_srng_tp<IO: RegIo>(&self, io: &mut IO, tp_dwords: u16) {
        io.write32_barrier(self.reg(Self::R2_AUX_SRNG_TP), u32::from(tp_dwords));
    }

    /// Read live 32-bit `TSF1_LO` (`WMAC + 0x2a360`, verified `0x4b356fcc`).
    pub fn read_tsf1_lo<IO: RegIo>(&self, io: &IO) -> u32 {
        io.read32(self.reg(Self::TSF1_LIVE_LO))
    }

    /// Read live `HWSCH_R0_WDOG_STATUS` (`WMAC + 0x2a270`, verified `0x4b1d1a78`).
    pub fn read_wdog_status<IO: RegIo>(&self, io: &IO) -> u32 {
        io.read32(self.reg(Self::R0_WDOG_STATUS))
    }

    /// Read `HWSCH` Status Ring hardware `HP` dword index (`WMAC + 0x2f080`).
    pub fn read_status_ring_hp<IO: RegIo>(&self, io: &IO) -> u16 {
        (io.read32(self.reg(Self::R2_STATUS_RING_HP)) & 0xffff) as u16
    }

    /// Write `HWSCH` Status Ring software `TP` dword index (`WMAC + 0x2f084`).
    pub fn write_status_ring_tp<IO: RegIo>(&self, io: &mut IO, tp_dwords: u16) {
        io.write32_barrier(self.reg(Self::R2_STATUS_RING_TP), u32::from(tp_dwords));
    }

    /// Program static R2 per-ring burst/timeout config (`+0x2468 + r*8`).
    pub fn configure_fes_ring<IO: RegIo>(
        &self,
        io: &mut IO,
        ring_idx: u8,
        cfg0: u32,
        cfg1: u32,
    ) -> Result<()> {
        let (w0, w1) = self.fes_ring_addrs(ring_idx)?;
        io.write32(w0, cfg0);
        io.write32_barrier(w1, cfg1);
        Ok(())
    }

    /// Program one of the 4 EDCA/AIFS backoff timers (`ac` in `0..4`, `+0x0244..+0x0250`).
    pub fn set_edca_backoff_timer<IO: RegIo>(&self, io: &mut IO, ac: u8, value: u16) -> Result<()> {
        if ac >= Self::MAX_EDCA_TIMERS {
            return Err(HwError::InvalidRingIndex(ac));
        }
        let reg_val = if value == 0 {
            0
        } else {
            let clamped = if value > 0x7fff { 0x7fff } else { value };
            (1u32 << 31) | u32::from(clamped)
        };
        io.write32_barrier(
            self.reg(Self::EDCA_BACKOFF_TIMER_BASE + u32::from(ac) * 4),
            reg_val,
        );
        Ok(())
    }

    /// Configure TSF1 or TSF2 next-TBTT, beacon period (in µs, e.g. `102_400`), pre-TBTT
    /// alert offset (in µs, 20-bit), and arm TBTT + SWBA (`0x4b1b4f60..0x4b1b5004`, `0x4b356bb0`).
    pub fn configure_beacon_tsf_tbtt<IO: RegIo>(
        &self,
        io: &mut IO,
        timer: TsfTimerId,
        next_tbtt_us: u64,
        beacon_period_us: u32,
        pre_tbtt_offset_us: u32,
    ) {
        let lo = next_tbtt_us as u32;
        let hi = (next_tbtt_us >> 32) as u32;

        match timer {
            TsfTimerId::Tsf1 => {
                io.rmw_keep(self.reg(Self::TBTT_TIMER_CTRL), !0x0000_0801, 0);
                io.write32(self.reg(Self::TSF1_NEXT_TBTT_LO), lo);
                io.write32(self.reg(Self::TSF1_NEXT_TBTT_HI), hi);
                io.write32(self.reg(Self::TSF1_PERIOD), beacon_period_us);
                io.write32(self.reg(Self::TSF1_CTRL), 0);
                let tbtt_val = ((pre_tbtt_offset_us & 0x000f_ffff) << 12) | (1 << 0);
                io.write32(self.reg(Self::TBTT_TIMER_CTRL), tbtt_val);
                io.rmw_keep(self.reg(Self::SWBA_CTRL), 0xffff_fffd, 0);
                io.rmw_keep(self.reg(Self::TSF_AND_RING_CTRL), !(1 << 17), 1 << 17);
            }
            TsfTimerId::Tsf2 => {
                io.rmw_keep(self.reg(Self::TBTT_TIMER_CTRL), !0x0000_0810, 0);
                io.write32(self.reg(Self::TSF2_NEXT_TBTT_LO), lo);
                io.write32(self.reg(Self::TSF2_NEXT_TBTT_HI), hi);
                io.write32(self.reg(Self::TSF2_PERIOD), beacon_period_us);
                io.write32(self.reg(Self::TSF2_CTRL), 0);
                let tbtt_val = ((pre_tbtt_offset_us & 0x000f_ffff) << 12) | (1 << 4);
                io.write32(self.reg(Self::TBTT_TIMER_CTRL), tbtt_val);
                io.rmw_keep(self.reg(Self::SWBA_CTRL), 0xffff_fffd, 1 << 1);
                io.rmw_keep(self.reg(Self::TSF_AND_RING_CTRL), !(1 << 18), 1 << 18);
            }
        }
        io.barrier();
    }

    /// Read the currently programmed 64-bit TSF next-TBTT counter (`LO` / `HI`).
    pub fn read_tsf_tbtt<IO: RegIo>(&self, io: &IO, timer: TsfTimerId) -> u64 {
        let (lo_off, hi_off) = match timer {
            TsfTimerId::Tsf1 => (Self::TSF1_NEXT_TBTT_LO, Self::TSF1_NEXT_TBTT_HI),
            TsfTimerId::Tsf2 => (Self::TSF2_NEXT_TBTT_LO, Self::TSF2_NEXT_TBTT_HI),
        };
        let lo = u64::from(io.read32(self.reg(lo_off)));
        let hi = u64::from(io.read32(self.reg(hi_off)));
        lo | (hi << 32)
    }

    /// Read which TSF timers are enabled in `HWSCH+0x0118[18:17]` (`bit 0 = TSF1`, `bit 1 = TSF2`).
    pub fn read_tsf_enable_mask<IO: RegIo>(&self, io: &IO) -> u8 {
        ((io.read32(self.reg(Self::TSF_AND_RING_CTRL)) >> 17) & 0x03) as u8
    }
}

// ============================================================================
// 4b. Exact 40-Byte `HwschSchedulerCmd`, `cmd_type = 2` TX TLV Chain & Status Poller
// ============================================================================

/// Required byte size of a `cmd_type = 2` (Beacon / Management) TX TLV + `TX_MSDU_LINK` buffer.
pub const HWSCH_CMD_TYPE2_TLV_BUF_SIZE: usize = 0x5a4;
/// Byte span of the hardware TLV stream (`+0x000..+0x480`, 9 × 128 B blocks).
pub const HWSCH_CMD_TYPE2_TLV_STREAM_LEN: usize = 0x480;
/// Offset of the 128-byte `TX_MSDU_LINK` struct inside the `cmd_type = 2` buffer.
pub const HWSCH_CMD_TYPE2_MSDU_LINK_OFF: usize = 0x4fc;
/// Maximum MPDUs supported in one `cmd_type = 2` HT20 A-MPDU (`TX_MSDU_LINK` holds 6 entries).
pub const HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS: usize = 6;
/// `WIFIPCU_PPDU_SETUP_INIT_E` word 0 `[7:3]` `response_type` for 64-bit Compressed BlockAck.
pub const PCU_RESPONSE_TYPE_BA_64BIT: u32 = 4;

/// Encode a 4-byte IPQ8074 LMAC hardware TLV header:
/// `((tag & 0x1ff) << 1) | ((len_bytes & 0xffff) << 10) | ((usr_id & 0x3f) << 26)`.
pub const fn hw_tlv_header(tag: u16, len_bytes: u16, usr_id: u8) -> u32 {
    (((tag as u32) & 0x1ff) << 1)
        | (((len_bytes as u32) & 0xffff) << 10)
        | (((usr_id as u32) & 0x3f) << 26)
}

/// Decode `(tag, len_bytes, usr_id)` from a 4-byte hardware TLV header.
pub const fn decode_hw_tlv_header(hdr: u32) -> (u16, u16, u8) {
    let tag = ((hdr >> 1) & 0x1ff) as u16;
    let len = ((hdr >> 10) & 0xffff) as u16;
    let usr = ((hdr >> 26) & 0x3f) as u8;
    (tag, len, usr)
}

/// Exact 40-byte (`0x28` B) `SCHEDULER_CMD` descriptor placed in an `HWSCH` CMD ring
/// (`0x4b1994a4`, `docs/ipq8074-ota-txrx-re.md` Sec 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(4))]
pub struct HwschSchedulerCmd {
    /// `+0x00`: `schedule_id` (`ppdu_id | ring_idx<<8 | sub_type<<13 | mac_id<<15 | vdev<<17`).
    pub schedule_id: u32,
    /// `+0x04`: FES control mode, MPDU source and backoff / SIFS selection.
    pub flags0: u32,
    /// `+0x08`: infrastructure Beacon (bit 7) and maximum TXOP (bits 29:16).
    pub flags1: u32,
    /// `+0x0c`: `start_time_lo` (`0` = immediate EDCA).
    pub start_time_lo: u32,
    /// `+0x10`: `start_time_hi`.
    pub start_time_hi: u32,
    /// `+0x14`: `window_us`.
    pub window_us: u32,
    /// `+0x18`: 32-bit DDR physical base of hardware TLV chain.
    pub tlv_chain_paddr_lo: u32,
    /// `+0x1c`: `[7:0]` paddr_hi, `[22:14]` & `[31:23]` = `blocks_128b`.
    pub tlv_chain_paddr_hi_and_len: u32,
    /// `+0x20`: reserved / `fes_time`.
    pub reserved0: u32,
    /// `+0x24`: reserved.
    pub reserved1: u32,
}

const _: () = assert!(core::mem::size_of::<HwschSchedulerCmd>() == 40);

/// Complete source of an IPQ8074 management frame. Long WMI commands carry
/// only the first bytes inline, with the full frame in host DMA memory.
#[derive(Debug, PartialEq, Eq)]
pub enum MgmtFrameSource<'a> {
    Inline(&'a [u8]),
    HostDdr(u32),
}

pub fn mgmt_frame_source(
    paddr: u64,
    frame_len: usize,
    inline: &[u8],
    slot_capacity: usize,
) -> Option<MgmtFrameSource<'_>> {
    if !(24..=slot_capacity).contains(&frame_len) {
        return None;
    }
    if let Some(frame) = inline.get(..frame_len) {
        return Some(MgmtFrameSource::Inline(frame));
    }
    let end = paddr.checked_add(frame_len as u64)?;
    if paddr < 0x4000_0000 || end > 0x8000_0000 {
        return None;
    }
    Some(MgmtFrameSource::HostDdr(paddr as u32))
}

/// Parameters for building a `cmd_type = 2` (Beacon or Management) TX TLV chain & `HwschSchedulerCmd`.
#[derive(Debug, Clone, Copy)]
pub struct HwschTxFrameParams {
    pub tlv_base_paddr: u64,
    pub frame_paddr: u64,
    pub frame_len_no_fcs: u16,
    pub ppdu_id: u8,
    pub ring_idx: u8,
    pub mac_id: u8,
    pub vdev_id: u8,
    pub is_5ghz: bool,
    pub is_beacon: bool,
    pub no_ack: bool,
    pub frame_ctl: u16,
    pub seq_num: u16,
    pub ra_mac: [u8; 6],
    pub ta_mac: [u8; 6],
    pub tx_chain_mask: u8,
    pub tx_power_half_dbm: u8,
}

#[inline]
fn write_u32_le_buf(buf: &mut [u8], off: usize, val: u32) {
    let b = val.to_le_bytes();
    buf[off] = b[0];
    buf[off + 1] = b[1];
    buf[off + 2] = b[2];
    buf[off + 3] = b[3];
}

/// Legacy 802.11b CCK and 802.11a/g OFDM transmit rates mapped directly to
/// IPQ8074 `PDG_FES_SETUP` (`pkt_type`, `rate_code`) hardware nibbles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LegacyTxRate {
    /// 802.11b 1 Mbps CCK (long preamble, hw code 3).
    Cck1M,
    /// 802.11b 2 Mbps CCK (long preamble, hw code 2).
    Cck2M,
    /// 802.11b 5.5 Mbps CCK (long preamble, hw code 1).
    Cck5_5M,
    /// 802.11b 11 Mbps CCK (long preamble, hw code 0).
    Cck11M,
    /// 802.11b 2 Mbps CCK (short preamble, hw code 6).
    Cck2MShort,
    /// 802.11b 5.5 Mbps CCK (short preamble, hw code 5).
    Cck5_5MShort,
    /// 802.11b 11 Mbps CCK (short preamble, hw code 4).
    Cck11MShort,
    /// 802.11a/g 6 Mbps OFDM (hw code 3).
    Ofdm6M,
    /// 802.11a/g 9 Mbps OFDM (hw code 7).
    Ofdm9M,
    /// 802.11a/g 12 Mbps OFDM (hw code 2).
    Ofdm12M,
    /// 802.11a/g 18 Mbps OFDM (hw code 6).
    Ofdm18M,
    /// 802.11a/g 24 Mbps OFDM (hw code 1).
    Ofdm24M,
    /// 802.11a/g 36 Mbps OFDM (hw code 5).
    Ofdm36M,
    /// 802.11a/g 48 Mbps OFDM (hw code 0).
    Ofdm48M,
    /// 802.11a/g 54 Mbps OFDM (hw code 4).
    Ofdm54M,
}

impl LegacyTxRate {
    /// Hardware `PDG_FES_SETUP` modulation class (`0 = 11a/g OFDM`, `1 = 11b CCK`).
    pub const fn pkt_type(self) -> PpduPktType {
        match self {
            Self::Cck1M
            | Self::Cck2M
            | Self::Cck5_5M
            | Self::Cck11M
            | Self::Cck2MShort
            | Self::Cck5_5MShort
            | Self::Cck11MShort => PpduPktType::Dot11b,
            Self::Ofdm6M
            | Self::Ofdm9M
            | Self::Ofdm12M
            | Self::Ofdm18M
            | Self::Ofdm24M
            | Self::Ofdm36M
            | Self::Ofdm48M
            | Self::Ofdm54M => PpduPktType::Dot11a,
        }
    }

    /// Hardware 4-bit `rate_code` matching `legacy_rx_rate_kbps` and `configure_2g_responses`.
    pub const fn hw_rate_code(self) -> u8 {
        match self {
            Self::Cck11M | Self::Ofdm48M => 0,
            Self::Cck5_5M | Self::Ofdm24M => 1,
            Self::Cck2M | Self::Ofdm12M => 2,
            Self::Cck1M | Self::Ofdm6M => 3,
            Self::Cck11MShort | Self::Ofdm54M => 4,
            Self::Cck5_5MShort | Self::Ofdm36M => 5,
            Self::Cck2MShort | Self::Ofdm18M => 6,
            Self::Ofdm9M => 7,
        }
    }

    /// Nominal PHY bitrate in kbps.
    pub const fn kbps(self) -> u32 {
        match self {
            Self::Cck1M => 1_000,
            Self::Cck2M | Self::Cck2MShort => 2_000,
            Self::Cck5_5M | Self::Cck5_5MShort => 5_500,
            Self::Cck11M | Self::Cck11MShort => 11_000,
            Self::Ofdm6M => 6_000,
            Self::Ofdm9M => 9_000,
            Self::Ofdm12M => 12_000,
            Self::Ofdm18M => 18_000,
            Self::Ofdm24M => 24_000,
            Self::Ofdm36M => 36_000,
            Self::Ofdm48M => 48_000,
            Self::Ofdm54M => 54_000,
        }
    }

    pub const fn is_ofdm(self) -> bool {
        matches!(self.pkt_type(), PpduPktType::Dot11a)
    }

    pub const fn is_cck(self) -> bool {
        matches!(self.pkt_type(), PpduPktType::Dot11b)
    }

    /// CCK is only legal on 2.4 GHz; OFDM is legal on both 2.4 GHz and 5 GHz.
    pub const fn is_valid_for_band(self, is_5ghz: bool) -> bool {
        !is_5ghz || self.is_ofdm()
    }

    /// Decode a standard nominal PHY rate in kbps (`1_000..=54_000`).
    pub const fn from_kbps(kbps: u32) -> Option<Self> {
        match kbps {
            1_000 => Some(Self::Cck1M),
            2_000 => Some(Self::Cck2M),
            5_500 => Some(Self::Cck5_5M),
            11_000 => Some(Self::Cck11M),
            6_000 => Some(Self::Ofdm6M),
            9_000 => Some(Self::Ofdm9M),
            12_000 => Some(Self::Ofdm12M),
            18_000 => Some(Self::Ofdm18M),
            24_000 => Some(Self::Ofdm24M),
            36_000 => Some(Self::Ofdm36M),
            48_000 => Some(Self::Ofdm48M),
            54_000 => Some(Self::Ofdm54M),
            _ => None,
        }
    }

    /// Decode an 802.11 Supported Rates / `WMI_PEER_ASSOC` rate byte (0.5 Mbps units,
    /// stripping the basic-rate MSB `0x80`).
    pub const fn from_ieee_rate_500kbps(raw: u8) -> Option<Self> {
        match raw & 0x7f {
            2 => Some(Self::Cck1M),
            4 => Some(Self::Cck2M),
            11 => Some(Self::Cck5_5M),
            22 => Some(Self::Cck11M),
            12 => Some(Self::Ofdm6M),
            18 => Some(Self::Ofdm9M),
            24 => Some(Self::Ofdm12M),
            36 => Some(Self::Ofdm18M),
            48 => Some(Self::Ofdm24M),
            72 => Some(Self::Ofdm36M),
            96 => Some(Self::Ofdm48M),
            108 => Some(Self::Ofdm54M),
            _ => None,
        }
    }

    /// Estimated PPDU airtime in microseconds (preamble + payload) for `mpdu_len_with_fcs`.
    pub const fn estimated_ppdu_us(self, mpdu_len_with_fcs: u16) -> u32 {
        let len = mpdu_len_with_fcs as u32;
        if self.is_ofdm() {
            let ndbps: u32 = match self {
                Self::Ofdm6M => 24,
                Self::Ofdm9M => 36,
                Self::Ofdm12M => 48,
                Self::Ofdm18M => 72,
                Self::Ofdm24M => 96,
                Self::Ofdm36M => 144,
                Self::Ofdm48M => 192,
                Self::Ofdm54M => 216,
                _ => 24,
            };
            let bits = len * 8 + 22;
            let syms = bits.div_ceil(ndbps);
            20 + syms * 4
        } else {
            let preamble = match self {
                Self::Cck2MShort | Self::Cck5_5MShort | Self::Cck11MShort => 96,
                _ => 192,
            };
            let kbps = self.kbps();
            preamble + (len * 8_000).div_ceil(kbps)
        }
    }

    /// Next lower robust step in the legacy rate fallback ladder for this band.
    pub const fn fallback(self, is_5ghz: bool) -> Option<Self> {
        match self {
            Self::Ofdm54M => Some(Self::Ofdm36M),
            Self::Ofdm48M => Some(Self::Ofdm36M),
            Self::Ofdm36M => Some(Self::Ofdm24M),
            Self::Ofdm24M => Some(Self::Ofdm18M),
            Self::Ofdm18M => Some(Self::Ofdm12M),
            Self::Ofdm12M => Some(Self::Ofdm6M),
            Self::Ofdm9M => Some(Self::Ofdm6M),
            Self::Ofdm6M => {
                if is_5ghz {
                    None
                } else {
                    Some(Self::Cck2M)
                }
            }
            Self::Cck11M | Self::Cck11MShort => Some(Self::Cck5_5M),
            Self::Cck5_5M | Self::Cck5_5MShort => Some(Self::Cck2M),
            Self::Cck2M | Self::Cck2MShort => Some(Self::Cck1M),
            Self::Cck1M => None,
        }
    }
}

/// One hardware-scheduled TX rate attempt (`rate` + up to 15 hardware retries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRateAttempt {
    pub rate: LegacyTxRate,
    pub retries: u8,
}

impl TxRateAttempt {
    pub const fn new(rate: LegacyTxRate, retries: u8) -> Self {
        Self {
            rate,
            retries: if retries > 15 { 15 } else { retries },
        }
    }
}

/// Bounded 4-stage legacy TX rate fallback series (zero-allocation, `no_std`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LegacyRateSeries {
    stages: [TxRateAttempt; 4],
    len: u8,
}

impl LegacyRateSeries {
    /// Single fixed rate with `retries` hardware reattempts.
    pub const fn single(rate: LegacyTxRate, retries: u8) -> Self {
        let a = TxRateAttempt::new(rate, retries);
        Self {
            stages: [a, a, a, a],
            len: 1,
        }
    }

    /// Build a 2.4 GHz 802.11g OFDM -> 11b CCK fallback ladder starting at `initial`.
    pub const fn for_2g_ofdm(initial: LegacyTxRate) -> Self {
        let s0 = TxRateAttempt::new(initial, 2);
        let r1 = match initial {
            LegacyTxRate::Ofdm54M | LegacyTxRate::Ofdm48M => LegacyTxRate::Ofdm24M,
            LegacyTxRate::Ofdm36M | LegacyTxRate::Ofdm24M => LegacyTxRate::Ofdm12M,
            LegacyTxRate::Ofdm18M | LegacyTxRate::Ofdm12M | LegacyTxRate::Ofdm9M => {
                LegacyTxRate::Ofdm6M
            }
            LegacyTxRate::Ofdm6M => LegacyTxRate::Cck2M,
            other => match other.fallback(false) {
                Some(next) => next,
                None => LegacyTxRate::Cck1M,
            },
        };
        let s1 = TxRateAttempt::new(r1, 2);
        let r2 = match r1 {
            LegacyTxRate::Ofdm24M | LegacyTxRate::Ofdm12M => LegacyTxRate::Ofdm6M,
            LegacyTxRate::Ofdm6M => LegacyTxRate::Cck2M,
            LegacyTxRate::Cck2M => LegacyTxRate::Cck1M,
            other => match other.fallback(false) {
                Some(next) => next,
                None => LegacyTxRate::Cck1M,
            },
        };
        let s2 = TxRateAttempt::new(r2, 2);
        let s3 = TxRateAttempt::new(LegacyTxRate::Cck2M, 2);
        let len = if matches!(initial, LegacyTxRate::Cck1M) {
            1
        } else if matches!(initial, LegacyTxRate::Cck2M | LegacyTxRate::Cck2MShort) {
            2
        } else if matches!(initial, LegacyTxRate::Ofdm6M) {
            3
        } else {
            4
        };
        Self {
            stages: [s0, s1, s2, s3],
            len,
        }
    }

    /// Build a 5 GHz 802.11a OFDM fallback ladder ending at 6 Mbps OFDM.
    pub const fn for_5g_ofdm(initial: LegacyTxRate) -> Self {
        let r0 = if initial.is_ofdm() {
            initial
        } else {
            LegacyTxRate::Ofdm6M
        };
        let s0 = TxRateAttempt::new(r0, 2);
        if matches!(r0, LegacyTxRate::Ofdm6M) {
            return Self::single(LegacyTxRate::Ofdm6M, 4);
        }
        let r1 = match r0 {
            LegacyTxRate::Ofdm54M | LegacyTxRate::Ofdm48M => LegacyTxRate::Ofdm24M,
            LegacyTxRate::Ofdm36M | LegacyTxRate::Ofdm24M => LegacyTxRate::Ofdm12M,
            _ => LegacyTxRate::Ofdm6M,
        };
        let s1 = TxRateAttempt::new(r1, 2);
        let s2 = TxRateAttempt::new(LegacyTxRate::Ofdm6M, 2);
        let len = if matches!(r1, LegacyTxRate::Ofdm6M) {
            2
        } else {
            3
        };
        Self {
            stages: [s0, s1, s2, s2],
            len,
        }
    }

    pub const fn len(self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    pub const fn initial(self) -> TxRateAttempt {
        self.stages[0]
    }

    pub const fn stage(self, index: usize) -> Option<TxRateAttempt> {
        if index < self.len as usize {
            Some(self.stages[index])
        } else {
            None
        }
    }
}

/// 802.11n HT20 1SS/2SS transmit rate (`MCS 0..=15`, Long/Short GI, BCC/LDPC) mapped directly
/// to IPQ8074 `PDG_FES_SETUP` / `PDG_USER_SETUP` (`pkt_type = 2`, `Dot11nHt`) fields.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtTxRate {
    mcs: u8,
    short_gi: bool,
    ldpc: bool,
}

impl HtTxRate {
    /// Construct an 802.11n HT20 1SS (`0..=7`) or 2SS (`8..=15`) rate.
    pub const fn new(mcs: u8, short_gi: bool, ldpc: bool) -> Option<Self> {
        if mcs <= 15 {
            Some(Self {
                mcs,
                short_gi,
                ldpc,
            })
        } else {
            None
        }
    }

    pub const fn mcs0() -> Self {
        Self {
            mcs: 0,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs1() -> Self {
        Self {
            mcs: 1,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs2() -> Self {
        Self {
            mcs: 2,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs3() -> Self {
        Self {
            mcs: 3,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs4() -> Self {
        Self {
            mcs: 4,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs5() -> Self {
        Self {
            mcs: 5,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs6() -> Self {
        Self {
            mcs: 6,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs7() -> Self {
        Self {
            mcs: 7,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs8() -> Self {
        Self {
            mcs: 8,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs9() -> Self {
        Self {
            mcs: 9,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs10() -> Self {
        Self {
            mcs: 10,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs11() -> Self {
        Self {
            mcs: 11,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs12() -> Self {
        Self {
            mcs: 12,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs13() -> Self {
        Self {
            mcs: 13,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs14() -> Self {
        Self {
            mcs: 14,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn mcs15() -> Self {
        Self {
            mcs: 15,
            short_gi: false,
            ldpc: false,
        }
    }

    pub const fn with_short_gi(mut self, short_gi: bool) -> Self {
        self.short_gi = short_gi;
        self
    }

    pub const fn with_ldpc(mut self, ldpc: bool) -> Self {
        self.ldpc = ldpc;
        self
    }

    pub const fn mcs(self) -> u8 {
        self.mcs
    }

    pub const fn short_gi(self) -> bool {
        self.short_gi
    }

    pub const fn ldpc(self) -> bool {
        self.ldpc
    }

    /// Spatial stream count (`1` for `MCS 0..=7`, `2` for `MCS 8..=15`).
    pub const fn nss(self) -> u8 {
        if self.mcs >= 8 {
            2
        } else {
            1
        }
    }

    /// Hardware `PDG_FES_SETUP` modulation class (`2 = 11n HT`).
    pub const fn pkt_type(self) -> PpduPktType {
        PpduPktType::Dot11nHt
    }

    /// Hardware 4-bit per-stream `rate_mcs` nibble (`0..=7`); spatial streams are encoded
    /// separately in `WIFIPDG_USER_SETUP_E + 0x08 bits[13:11] = nss - 1` (`q6_fw.elf 0x4b1b022c`).
    pub const fn hw_rate_code(self) -> u8 {
        self.mcs & 7
    }

    /// Coded data bits per 20 MHz 1SS/2SS HT OFDM symbol (52 data subcarriers per stream).
    pub const fn ndbps(self) -> u32 {
        let base = match self.mcs & 7 {
            0 => 26,
            1 => 52,
            2 => 78,
            3 => 104,
            4 => 156,
            5 => 208,
            6 => 234,
            _ => 260,
        };
        if self.mcs >= 8 {
            base * 2
        } else {
            base
        }
    }

    /// Nominal 802.11n HT20 1SS/2SS PHY bitrate in kbps (800 ns LGI vs 400 ns SGI).
    pub const fn kbps(self) -> u32 {
        if self.mcs >= 8 {
            if self.short_gi {
                match self.mcs {
                    8 => 14_400,
                    9 => 28_900,
                    10 => 43_300,
                    11 => 57_800,
                    12 => 86_700,
                    13 => 115_600,
                    14 => 130_000,
                    _ => 144_400,
                }
            } else {
                match self.mcs {
                    8 => 13_000,
                    9 => 26_000,
                    10 => 39_000,
                    11 => 52_000,
                    12 => 78_000,
                    13 => 104_000,
                    14 => 117_000,
                    _ => 130_000,
                }
            }
        } else if self.short_gi {
            match self.mcs {
                0 => 7_200,
                1 => 14_400,
                2 => 21_700,
                3 => 28_900,
                4 => 43_300,
                5 => 57_800,
                6 => 65_000,
                _ => 72_200,
            }
        } else {
            match self.mcs {
                0 => 6_500,
                1 => 13_000,
                2 => 19_500,
                3 => 26_000,
                4 => 39_000,
                5 => 52_000,
                6 => 58_500,
                _ => 65_000,
            }
        }
    }

    /// Estimated mixed-mode HT20 PPDU airtime in microseconds (`36 µs` 1SS / `40 µs` 2SS preamble + data).
    pub const fn estimated_ppdu_us(self, mpdu_len_with_fcs: u16) -> u32 {
        let overhead: u32 = if self.ldpc { 16 } else { 22 };
        let bits = (mpdu_len_with_fcs as u32) * 8 + overhead;
        let syms = bits.div_ceil(self.ndbps());
        let data_us = if self.short_gi {
            (syms * 36).div_ceil(10)
        } else {
            syms * 4
        };
        let preamble_us = if self.mcs >= 8 { 40 } else { 36 };
        preamble_us + data_us
    }

    /// Next lower HT20 MCS step (always clearing Short GI on fallback; `MCS 8` falls back to `MCS 0`).
    pub const fn fallback(self) -> Option<Self> {
        match self.mcs {
            0 => None,
            8 => Some(Self {
                mcs: 0,
                short_gi: false,
                ldpc: self.ldpc,
            }),
            m => Some(Self {
                mcs: m - 1,
                short_gi: false,
                ldpc: self.ldpc,
            }),
        }
    }
}

/// Unified transmit rate covering 802.11b CCK, 802.11a/g OFDM, and 802.11n HT20 1SS/2SS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TxRate {
    Legacy(LegacyTxRate),
    Ht20(HtTxRate),
}

impl From<LegacyTxRate> for TxRate {
    fn from(rate: LegacyTxRate) -> Self {
        Self::Legacy(rate)
    }
}

impl From<HtTxRate> for TxRate {
    fn from(rate: HtTxRate) -> Self {
        Self::Ht20(rate)
    }
}

impl TxRate {
    pub const fn pkt_type(self) -> PpduPktType {
        match self {
            Self::Legacy(r) => r.pkt_type(),
            Self::Ht20(r) => r.pkt_type(),
        }
    }

    pub const fn hw_rate_code(self) -> u8 {
        match self {
            Self::Legacy(r) => r.hw_rate_code(),
            Self::Ht20(r) => r.hw_rate_code(),
        }
    }

    pub const fn kbps(self) -> u32 {
        match self {
            Self::Legacy(r) => r.kbps(),
            Self::Ht20(r) => r.kbps(),
        }
    }

    pub const fn is_ht(self) -> bool {
        matches!(self, Self::Ht20(_))
    }

    pub const fn short_gi(self) -> bool {
        match self {
            Self::Legacy(_) => false,
            Self::Ht20(r) => r.short_gi(),
        }
    }

    pub const fn ldpc(self) -> bool {
        match self {
            Self::Legacy(_) => false,
            Self::Ht20(r) => r.ldpc(),
        }
    }

    pub const fn nss(self) -> u8 {
        match self {
            Self::Legacy(_) => 1,
            Self::Ht20(r) => r.nss(),
        }
    }

    pub const fn is_valid_for_band(self, is_5ghz: bool) -> bool {
        match self {
            Self::Legacy(r) => r.is_valid_for_band(is_5ghz),
            Self::Ht20(_) => true,
        }
    }

    pub const fn estimated_ppdu_us(self, mpdu_len_with_fcs: u16) -> u32 {
        match self {
            Self::Legacy(r) => r.estimated_ppdu_us(mpdu_len_with_fcs),
            Self::Ht20(r) => r.estimated_ppdu_us(mpdu_len_with_fcs),
        }
    }

    /// Next lower robust step in the unified HT20 -> Legacy OFDM -> CCK fallback ladder.
    pub const fn fallback(self, is_5ghz: bool) -> Option<Self> {
        match self {
            Self::Legacy(r) => match r.fallback(is_5ghz) {
                Some(next) => Some(Self::Legacy(next)),
                None => None,
            },
            Self::Ht20(ht) => match ht.fallback() {
                Some(next) => Some(Self::Ht20(next)),
                None => Some(Self::Legacy(LegacyTxRate::Ofdm6M)),
            },
        }
    }
}

/// One hardware-scheduled unified TX rate attempt (`TxRate` + up to 15 hardware retries).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxRateSpec {
    pub rate: TxRate,
    pub retries: u8,
}

impl From<TxRateAttempt> for TxRateSpec {
    fn from(attempt: TxRateAttempt) -> Self {
        Self::new(TxRate::Legacy(attempt.rate), attempt.retries)
    }
}

impl TxRateSpec {
    pub const fn new(rate: TxRate, retries: u8) -> Self {
        Self {
            rate,
            retries: if retries > 15 { 15 } else { retries },
        }
    }

    pub const fn ht20(rate: HtTxRate, retries: u8) -> Self {
        Self::new(TxRate::Ht20(rate), retries)
    }

    pub const fn legacy(rate: LegacyTxRate, retries: u8) -> Self {
        Self::new(TxRate::Legacy(rate), retries)
    }
}

/// Bounded 4-stage 802.11n HT20 -> Legacy OFDM/CCK TX fallback series (zero-allocation, `no_std`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HtRateSeries {
    stages: [TxRateSpec; 4],
    len: u8,
}

impl HtRateSeries {
    pub const fn single(rate: TxRate, retries: u8) -> Self {
        let s = TxRateSpec::new(rate, retries);
        Self {
            stages: [s, s, s, s],
            len: 1,
        }
    }

    /// Build a 2.4 GHz 802.11n HT20 (1SS or 2SS) -> 11g OFDM -> 11b CCK fallback ladder starting at `initial`.
    pub const fn for_2g_ht20(initial: HtTxRate) -> Self {
        let s0 = TxRateSpec::ht20(initial, 2);
        let ldpc = initial.ldpc();
        let (s1, s2, s3) = match initial.mcs() {
            15 | 14 => (
                TxRateSpec::ht20(HtTxRate::mcs12().with_ldpc(ldpc), 2),
                TxRateSpec::ht20(HtTxRate::mcs9().with_ldpc(ldpc), 2),
                TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
            ),
            13 | 12 => (
                TxRateSpec::ht20(HtTxRate::mcs10().with_ldpc(ldpc), 2),
                TxRateSpec::ht20(HtTxRate::mcs8().with_ldpc(ldpc), 2),
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
            ),
            11 | 10 => (
                TxRateSpec::ht20(HtTxRate::mcs8().with_ldpc(ldpc), 2),
                TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
            ),
            9 | 8 => (
                TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
                TxRateSpec::legacy(LegacyTxRate::Cck2M, 2),
            ),
            7 | 6 => (
                TxRateSpec::ht20(HtTxRate::mcs4().with_ldpc(ldpc), 2),
                TxRateSpec::ht20(HtTxRate::mcs1().with_ldpc(ldpc), 2),
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
            ),
            5 | 4 => (
                TxRateSpec::ht20(HtTxRate::mcs2().with_ldpc(ldpc), 2),
                TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
            ),
            3 | 2 => (
                TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
                TxRateSpec::legacy(LegacyTxRate::Cck2M, 2),
            ),
            1 => (
                TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
                TxRateSpec::legacy(LegacyTxRate::Cck2M, 2),
            ),
            _ => (
                TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2),
                TxRateSpec::legacy(LegacyTxRate::Cck2M, 2),
                TxRateSpec::legacy(LegacyTxRate::Cck1M, 2),
            ),
        };
        Self {
            stages: [s0, s1, s2, s3],
            len: 4,
        }
    }

    /// Build a 5 GHz 802.11n HT20 (1SS or 2SS) -> 11a OFDM fallback ladder ending at 6 Mbps OFDM.
    pub const fn for_5g_ht20(initial: HtTxRate) -> Self {
        let s0 = TxRateSpec::ht20(initial, 2);
        let ldpc = initial.ldpc();
        if initial.mcs() == 0 {
            let s1 = TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2);
            return Self {
                stages: [s0, s1, s1, s1],
                len: 2,
            };
        }
        let s1 = match initial.mcs() {
            15 | 14 => TxRateSpec::ht20(HtTxRate::mcs12().with_ldpc(ldpc), 2),
            13 | 12 => TxRateSpec::ht20(HtTxRate::mcs10().with_ldpc(ldpc), 2),
            11 | 10 => TxRateSpec::ht20(HtTxRate::mcs8().with_ldpc(ldpc), 2),
            9 | 8 => TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
            7 | 6 => TxRateSpec::ht20(HtTxRate::mcs4().with_ldpc(ldpc), 2),
            5 | 4 => TxRateSpec::ht20(HtTxRate::mcs2().with_ldpc(ldpc), 2),
            _ => TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2),
        };
        let s2 = if initial.mcs() >= 10 || (initial.mcs() >= 4 && initial.mcs() <= 7) {
            TxRateSpec::ht20(HtTxRate::mcs0().with_ldpc(ldpc), 2)
        } else {
            TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2)
        };
        let s3 = TxRateSpec::legacy(LegacyTxRate::Ofdm6M, 2);
        let len = if initial.mcs() >= 10 || (initial.mcs() >= 4 && initial.mcs() <= 7) {
            4
        } else {
            3
        };
        Self {
            stages: [s0, s1, s2, s3],
            len,
        }
    }

    pub const fn len(self) -> usize {
        self.len as usize
    }

    pub const fn is_empty(self) -> bool {
        self.len == 0
    }

    pub const fn initial(self) -> TxRateSpec {
        self.stages[0]
    }

    pub const fn stage(self, index: usize) -> Option<TxRateSpec> {
        if index < self.len as usize {
            Some(self.stages[index])
        } else {
            None
        }
    }
}

/// Populate the exact `cmd_type = 2` (Beacon / Management) hardware TX TLV stream (`+0x000..+0x480`)
/// and 128-byte `TX_MSDU_LINK` (`+0x4fc..+0x57b`) inside `out` (`len >= 0x5a4`) and return the
/// ready-to-submit 40-byte [`HwschSchedulerCmd`].
pub fn build_hwsch_cmd_type2_tx(
    out: &mut [u8],
    params: &HwschTxFrameParams,
) -> Result<HwschSchedulerCmd> {
    if params.frame_ctl & 0x4000 != 0 {
        return Err(HwError::InvalidTxProtection);
    }
    build_local_tx(out, params)
}

/// Explicit-rate variant of [`build_hwsch_cmd_type2_tx`] supporting 802.11b CCK (`1..11 Mbps`)
/// and 802.11a/g OFDM (`6..54 Mbps`) plus caller-controlled retry count.
pub fn build_hwsch_cmd_type2_tx_with_rate(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    attempt: TxRateAttempt,
) -> Result<HwschSchedulerCmd> {
    if params.frame_ctl & 0x4000 != 0 {
        return Err(HwError::InvalidTxProtection);
    }
    build_local_tx_with_rate(out, params, Some(attempt))
}

/// Unified-rate variant of [`build_hwsch_cmd_type2_tx`] supporting 802.11b CCK, 802.11a/g OFDM,
/// and 802.11n HT20 1SS (`MCS 0..=7`, Long/Short GI, BCC/LDPC). Beacons reject HT rates.
pub fn build_hwsch_cmd_type2_tx_with_tx_rate(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    spec: TxRateSpec,
) -> Result<HwschSchedulerCmd> {
    if params.frame_ctl & 0x4000 != 0 {
        return Err(HwError::InvalidTxProtection);
    }
    build_local_tx_with_tx_rate(out, params, Some(spec))
}

/// mac80211 increments its own key counter for protected management frames.
/// Ethernet encapsulation advances the device counter without involving
/// mac80211. Check host ordering separately, then use a fresh on-air PN
/// for both the staged ExtIV and TXCRYPTO.
pub fn build_hwsch_offloaded_mgmt_tx(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    peer: &mut HwPeerEntry,
    iv: [u8; 8],
) -> Result<(HwschSchedulerCmd, [u8; 8])> {
    build_hwsch_offloaded_mgmt_tx_with_rate_opt(out, params, peer, iv, None)
}

/// Explicit-rate variant of [`build_hwsch_offloaded_mgmt_tx`].
pub fn build_hwsch_offloaded_mgmt_tx_with_rate(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    peer: &mut HwPeerEntry,
    iv: [u8; 8],
    attempt: TxRateAttempt,
) -> Result<(HwschSchedulerCmd, [u8; 8])> {
    build_hwsch_offloaded_mgmt_tx_with_rate_opt(out, params, peer, iv, Some(attempt))
}

fn build_hwsch_offloaded_mgmt_tx_with_rate_opt(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    peer: &mut HwPeerEntry,
    mut iv: [u8; 8],
    attempt: Option<TxRateAttempt>,
) -> Result<(HwschSchedulerCmd, [u8; 8])> {
    let host_pn = mgmt_iv_pn(&iv);
    let next = u64::from_le_bytes(peer.tx_pn);
    if host_pn <= peer.last_mgmt_host_pn || next == 0 || next >= 1 << 48 {
        return Err(HwError::InvalidTxProtection);
    }
    if host_pn < next {
        let bytes = next.to_le_bytes();
        iv[..2].copy_from_slice(&bytes[..2]);
        iv[4..].copy_from_slice(&bytes[2..6]);
    }
    let cmd = build_hwsch_protected_mgmt_tx_with_rate_opt(out, params, peer, iv, attempt)?;
    peer.last_mgmt_host_pn = host_pn;
    Ok((cmd, iv))
}

/// mac80211 supplies the ExtIV and ath11k reserves the MIC at the end of the
/// RAW frame. TXOLE must preserve the IV while TXCRYPTO encrypts the payload.
pub fn build_hwsch_protected_mgmt_tx(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    peer: &mut HwPeerEntry,
    iv: [u8; 8],
) -> Result<HwschSchedulerCmd> {
    build_hwsch_protected_mgmt_tx_with_rate_opt(out, params, peer, iv, None)
}

/// Explicit-rate variant of [`build_hwsch_protected_mgmt_tx`].
pub fn build_hwsch_protected_mgmt_tx_with_rate(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    peer: &mut HwPeerEntry,
    iv: [u8; 8],
    attempt: TxRateAttempt,
) -> Result<HwschSchedulerCmd> {
    build_hwsch_protected_mgmt_tx_with_rate_opt(out, params, peer, iv, Some(attempt))
}

fn build_hwsch_protected_mgmt_tx_with_rate_opt(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    peer: &mut HwPeerEntry,
    iv: [u8; 8],
    attempt: Option<TxRateAttempt>,
) -> Result<HwschSchedulerCmd> {
    let required = HwPeerEntry::FLAG_VALID | HwPeerEntry::FLAG_PAIRWISE;
    let fc = params.frame_ctl;
    if !matches!(fc & 0xff, 0xa0 | 0xc0 | 0xd0)
        || fc & 0x4300 != 0x4000
        || params.is_beacon
        || params.no_ack
        || params.ra_mac[0] & 1 != 0
        || peer.flags & (required | HwPeerEntry::FLAG_PTK_RETIRED) != required
        || peer.sw_peer_id == 0
        || peer.vdev_id != params.vdev_id
        || peer.peer_mac != params.ra_mac
        || peer.key_id > 3
        || iv[2] != 0
        || iv[3] != (0x20 | (peer.key_id << 6))
    {
        return Err(HwError::InvalidTxProtection);
    }

    let mic_len = mgmt_mic_len(peer.key_type).ok_or(HwError::InvalidTxProtection)?;
    let header_len = if fc & 0x8000 != 0 { 28 } else { 24 };
    let minimum = header_len + iv.len() + 2 + mic_len;
    if usize::from(params.frame_len_no_fcs) < minimum {
        return Err(HwError::InvalidLength {
            expected: minimum,
            actual: usize::from(params.frame_len_no_fcs),
        });
    }

    let pn = mgmt_iv_pn(&iv);
    if pn == 0 || pn < u64::from_le_bytes(peer.tx_pn) {
        return Err(HwError::InvalidTxProtection);
    }
    let cmd = build_local_tx_with_rate(out, params, attempt)?;
    set_local_tx_key(out, peer, iv[3], pn);
    Ok(cmd)
}

pub(crate) fn set_local_tx_key(out: &mut [u8], peer: &mut HwPeerEntry, key_id: u8, pn: u64) {
    set_local_ampdu_tx_key(out, peer, key_id, &[pn]);
}

pub(crate) fn set_local_ampdu_tx_key(
    out: &mut [u8],
    peer: &mut HwPeerEntry,
    key_id: u8,
    pns: &[u64],
) {
    let peer_tag = u32::from(peer.sw_peer_id) << 16;
    write_u32_le_buf(out, 0x214, peer_tag | (u32::from(peer.key_type) << 4));
    if peer.key_type == HwCipherType::TkipWithMic as u8 {
        // mac80211 orders TK, TX MIC, RX MIC. TX CRYPTO reads its MIC from bits 255:192.
        out[0x218..0x228].copy_from_slice(&peer.key[..16]);
        out[0x230..0x238].copy_from_slice(&peer.key[16..24]);
    } else {
        out[0x218..0x238].copy_from_slice(&peer.key);
    }
    let user_w9 = u32::from_le_bytes([out[0x264], out[0x265], out[0x266], out[0x267]]);
    write_u32_le_buf(out, 0x264, (user_w9 & 0xffff) | peer_tag);
    write_u32_le_buf(out, 0x270, RAW_MGMT_MASK | (1 << 16));
    write_u32_le_buf(out, 0x280, u32::from(key_id) << 10);
    for (slot, &pn) in pns.iter().take(HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS).enumerate() {
        let slot_off = 0x3bc + slot * 24;
        write_u32_le_buf(out, slot_off + 0x10, pn as u32);
        write_u32_le_buf(out, slot_off + 0x14, (1 << 16) | (pn >> 32) as u32);
    }
    // Consume all PNs before publishing the command, including on submit errors.
    if let Some(&last_pn) = pns.last() {
        peer.tx_pn = (last_pn + 1).to_le_bytes();
    }
}

// Keep More Data and Protected from the original RAW frame control.
const RAW_MGMT_MASK: u32 = 0x0020_a487 | (1 << 5) | (1 << 6);

pub(crate) fn build_local_tx(
    out: &mut [u8],
    params: &HwschTxFrameParams,
) -> Result<HwschSchedulerCmd> {
    build_local_tx_with_rate(out, params, None)
}

pub(crate) fn build_local_tx_with_rate(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    rate_override: Option<TxRateAttempt>,
) -> Result<HwschSchedulerCmd> {
    build_local_tx_with_tx_rate(out, params, rate_override.map(TxRateSpec::from))
}

pub(crate) fn build_local_tx_with_tx_rate(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    rate_override: Option<TxRateSpec>,
) -> Result<HwschSchedulerCmd> {
    let single = [(params.frame_paddr, params.frame_len_no_fcs)];
    build_local_tx_core(out, params, rate_override, &single, false)
}

/// Build a `cmd_type = 2` HT20 A-MPDU (`1..=6` MPDUs in `TX_MSDU_LINK`, `response_type = 4`
/// `BA_64BIT`, sequential `seq_num + slot`, `WIFIPDG_USER_SETUP_E` aggregate byte count +
/// `mpdu_count = N`, `WIFIMPDU_INFO_BITMAP_E` SSN + `(1 << N) - 1`).
pub fn build_local_ampdu_tx_with_tx_rate(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    mpdu_addrs: &[(u32, u16)],
    rate_override: Option<TxRateSpec>,
) -> Result<HwschSchedulerCmd> {
    let count = mpdu_addrs.len();
    if count == 0 || count > HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS {
        return Err(HwError::InvalidLength {
            expected: HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS,
            actual: count,
        });
    }
    if params.is_beacon || params.no_ack {
        return Err(HwError::InvalidTxProtection);
    }
    let Some(spec) = rate_override else {
        return Err(HwError::InvalidTxProtection);
    };
    if !spec.rate.is_ht() || !spec.rate.is_valid_for_band(params.is_5ghz) {
        return Err(HwError::InvalidTxProtection);
    }
    let mut mpdus = [(0u64, 0u16); HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS];
    for (dst, &(paddr, len_no_fcs)) in mpdus.iter_mut().zip(mpdu_addrs.iter()) {
        if paddr == 0 || len_no_fcs < 24 || u32::from(len_no_fcs) + 4 > 0x3fff {
            return Err(HwError::InvalidTxProtection);
        }
        *dst = (u64::from(paddr), len_no_fcs);
    }
    build_local_tx_core(out, params, Some(spec), &mpdus[..count], true)
}

fn build_local_tx_core(
    out: &mut [u8],
    params: &HwschTxFrameParams,
    rate_override: Option<TxRateSpec>,
    mpdus: &[(u64, u16)],
    is_ampdu: bool,
) -> Result<HwschSchedulerCmd> {
    if out.len() < HWSCH_CMD_TYPE2_TLV_BUF_SIZE {
        return Err(HwError::InvalidLength {
            expected: HWSCH_CMD_TYPE2_TLV_BUF_SIZE,
            actual: out.len(),
        });
    }
    if let Some(spec) = rate_override {
        if !spec.rate.is_valid_for_band(params.is_5ghz)
            || (params.is_beacon && spec.rate.is_ht())
            || params.tx_chain_mask == 0
            || params.tx_chain_mask.count_ones() < u32::from(spec.rate.nss())
        {
            return Err(HwError::InvalidTxProtection);
        }
    }

    // Zero entire TLV + TX_MSDU_LINK buffer first so all reserved fields are deterministic.
    let mut i = 0usize;
    while i < HWSCH_CMD_TYPE2_TLV_BUF_SIZE {
        out[i] = 0;
        i += 1;
    }

    let schedule_id = u32::from(params.ppdu_id)
        | (u32::from(params.ring_idx & 0x1f) << 8)
        | (2u32 << 13) // cmd_sub_type = 2 (local/beacon/mgmt)
        | (u32::from(params.mac_id & 0x03) << 15)
        | (u32::from(params.vdev_id & 0x3f) << 17);

    let response_type = if is_ampdu {
        PCU_RESPONSE_TYPE_BA_64BIT
    } else {
        u32::from(!params.is_beacon && !params.no_ack)
    };
    let (pkt_type, rate_code, is_ht, short_gi, ldpc, nss_minus1) = if let Some(spec) = rate_override
    {
        (
            spec.rate.pkt_type() as u32,
            u32::from(spec.rate.hw_rate_code()),
            spec.rate.is_ht(),
            u32::from(spec.rate.short_gi()),
            u32::from(spec.rate.ldpc()),
            u32::from(spec.rate.nss().saturating_sub(1)),
        )
    } else if params.is_5ghz {
        (PpduPktType::Dot11a as u32, 3u32, false, 0u32, 0u32, 0u32) // 6 Mbps OFDM
    } else if params.frame_len_no_fcs > 384 {
        (PpduPktType::Dot11b as u32, 0u32, false, 0u32, 0u32, 0u32) // 11 Mbps CCK
    } else {
        (PpduPktType::Dot11b as u32, 2u32, false, 0u32, 0u32, 0u32) // 2 Mbps CCK
    };
    let (prot_pkt_type, prot_rate_code) = if is_ht {
        // 802.11n protection frames (RTS/CTS) always use legacy 6 Mbps OFDM.
        (PpduPktType::Dot11a as u32, 3u32)
    } else {
        (pkt_type, rate_code)
    };
    // Exact stock `q6_fw.elf` `0x4b1b0794..0x4b1b0830` + LUTs `0x4b4307c0` (OFDM) &
    // `0x4b430ab0` (HT/VHT/HE): `WIFIPDG_FES_SETUP_E + 0xe4` (`out + 0x124`, `bw20_response_rate`)
    // encodes `(resp_rate_2b << 4) | resp_pkt_type`:
    // - 11b CCK (`pkt_type == 1`): `0x31` (`(3 << 4) | 1` = 1 Mbps CCK mandatory ACK).
    // - 11a/g OFDM (`pkt_type == 0`): `pkt_type = 0`, 2-bit mandatory response rate
    //   `[1 (24M), 1 (24M), 2 (12M), 3 (6M), 1 (24M), 1 (24M), 2 (12M), 3 (6M)][rate_code & 7]`.
    // - 11n HT20 (`pkt_type == 2`): `pkt_type = 0` (OFDM, NEVER `2` HT!), 2-bit mandatory
    //   response rate `[3 (6M), 2 (12M), 2 (12M), 1 (24M), ...][mcs]`.
    const STOCK_OFDM_RESP_LUT: [u32; 8] = [1, 1, 2, 3, 1, 1, 2, 3];
    const STOCK_HT_RESP_LUT: [u32; 12] = [3, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1];
    let (resp_pkt_type, resp_rate_code) = if pkt_type == PpduPktType::Dot11b as u32 {
        (PpduPktType::Dot11b as u32, 3u32)
    } else if is_ht {
        let idx = (rate_code as usize).min(STOCK_HT_RESP_LUT.len() - 1);
        (PpduPktType::Dot11a as u32, STOCK_HT_RESP_LUT[idx])
    } else {
        (
            PpduPktType::Dot11a as u32,
            STOCK_OFDM_RESP_LUT[(rate_code & 7) as usize],
        )
    };
    let (pcu_resp_pkt_type, pcu_resp_rate_code) = if pkt_type == PpduPktType::Dot11b as u32 {
        (PpduPktType::Dot11b as u32, rate_code)
    } else {
        (resp_pkt_type, resp_rate_code)
    };
    let mpdu_count = mpdus.len();
    let total_pdg_bytes = if is_ampdu {
        let mut total = 0u32;
        for (idx, &(_, len_no_fcs)) in mpdus.iter().enumerate() {
            let with_fcs = u32::from(len_no_fcs) + 4;
            let subframe = if idx + 1 < mpdu_count {
                4 + ((with_fcs + 3) & !3)
            } else {
                4 + with_fcs
            };
            total = total.saturating_add(subframe);
        }
        total
    } else {
        u32::from(params.frame_len_no_fcs) + 4
    };
    // Full 8-bit TX chain mask (`0x01`/`0x03` on 2.4 GHz `PHYB`, `0x10` on HK09 coupled 5 GHz
    // `PHYA1` chain 4): every `WIFIPDG_FES_SETUP_E` / `WIFIPCU_PPDU_SETUP_INIT_E` chain_mask
    // field is 8 bits wide (`chains 0..7`).
    let chain_mask = u32::from(params.tx_chain_mask);
    let tpc = u32::from(params.tx_power_half_dbm);

    // +0x000: WIFISCHEDULER_TLV_E (tag=0x07b, len=0x47c)
    write_u32_le_buf(out, 0x000, hw_tlv_header(0x07b, 0x047c, 0));
    // +0x004: WIFIDUMMY_E (tag=0x06d, len=0)
    write_u32_le_buf(out, 0x004, hw_tlv_header(0x06d, 0, 0));

    // +0x008: WIFITX_FES_SETUP_E (tag=0x08a, len=36, verified `0x4b1abf74..0x4b1ac020` & `0x4b1adaa4..0x4b1adbc8`)
    write_u32_le_buf(out, 0x008, hw_tlv_header(0x08a, 36, 0));
    write_u32_le_buf(out, 0x00c, schedule_id);
    // word1: `number_of_users (1) << 23 | fes_control_mode (1) << 21 | (ring_idx & 0x1f) << 16`
    write_u32_le_buf(
        out,
        0x010,
        (1u32 << 23) | (1u32 << 21) | (u32::from(params.ring_idx & 0x1f) << 16),
    );
    // word2: stock `0x4b1adb60` & `0x4b1adbc8` (`bit[9] | bit[8]`)
    write_u32_le_buf(out, 0x014, (1u32 << 9) | (1u32 << 8));
    write_u32_le_buf(out, 0x018, 0);
    // A local frame has no TQM count update. Use the transmitting VIF for TSF.
    write_u32_le_buf(out, 0x01c, u32::from(params.vdev_id & 0xf) << 19);
    // CCA bitmaps for the primary channel.
    write_u32_le_buf(out, 0x020, 0x0000_4101);
    write_u32_le_buf(out, 0x024, 0x0004_1041);
    write_u32_le_buf(out, 0x028, 0x0104_1041);
    write_u32_le_buf(out, 0x02c, 0x0000_1041);

    // +0x030..+0x03b: WIFIDUMMY_E (len=8)
    write_u32_le_buf(out, 0x030, hw_tlv_header(0x06d, 8, 0));
    write_u32_le_buf(out, 0x034, hw_tlv_header(0x06d, 0, 0));
    write_u32_le_buf(out, 0x038, hw_tlv_header(0x06d, 0, 0));

    // +0x03c: WIFIPDG_FES_SETUP_E (tag=0x077, len=312, verified `0x4b1acb3c..0x4b1acebc`,
    // `0x4b1af570..0x4b1af66c`, `0x4b1b0450..0x4b1b0870`, `0x4b25bd20..0x4b25bd8c`)
    write_u32_le_buf(out, 0x03c, hw_tlv_header(0x077, 312, 0));
    // A single RAW MPDU has a known length. There is no beamforming calibration.
    write_u32_le_buf(out, 0x040, (1 << 20) | 0xffff);
    // Stock `0x4b1acd04..0x4b1acd30` & `0x4b1acb7c..0x4b1acb90`: max TXOP/BW duration defaults (`0xffff`).
    write_u32_le_buf(out, 0x044, 0xffff_ffff);
    write_u32_le_buf(out, 0x048, 0xffff_0000);
    write_u32_le_buf(out, 0x04c, 0xffff_ffff);
    write_u32_le_buf(out, 0x050, 0x0000_ffff);
    write_u32_le_buf(out, 0x054, 0x0000_0000);
    // Stock `0x4b1ace64` (`+0x18` bits[17:16] = 1) & `0x4b1acd0c` (`+0x1c` bit[16] = 1).
    write_u32_le_buf(out, 0x058, 0x0001_0000);
    write_u32_le_buf(out, 0x05c, 0x0001_0000);
    // BW20 protection rate/power entry inside `WIFIPDG_FES_SETUP_E` (`+0x064..+0x070`, stock `0x4b1af570..0x4b1af66c`)
    write_u32_le_buf(out, 0x064, chain_mask << 1);
    write_u32_le_buf(
        out,
        0x068,
        (chain_mask << 19) | ((tpc & 0xff) << 8) | (tpc & 0xff),
    );
    write_u32_le_buf(
        out,
        0x06c,
        ((tpc & 0xff) << 20)
            | ((tpc & 0xff) << 12)
            | ((prot_rate_code & 0x0f) << 8)
            | ((prot_pkt_type & 0x07) << 4),
    );
    write_u32_le_buf(
        out,
        0x070,
        (chain_mask << 16) | ((tpc & 0xff) << 8) | (tpc & 0xff),
    );
    // BW20 data rate/power entry (`+0x0e4..+0x0f0` & `+0x124`, verified `0x4b1b0518..0x4b1b0768`):
    // - `bit[29]` = 1 for 11n HT (`pkt_type == 2`, mixed-mode preamble),
    // - `bit[30]` = LDPC enable for HT (`0` = BCC, `1` = LDPC),
    // - `+0x0e8 bits[2:1]` = SGI (`0` = 800 ns LGI, `1` = 400 ns SGI).
    let ht_flags0 = if is_ht {
        (1u32 << 29) | (ldpc << 30)
    } else {
        0
    };
    write_u32_le_buf(out, 0x0e4, ht_flags0 | (pkt_type << 25) | (chain_mask << 1));
    write_u32_le_buf(
        out,
        0x0e8,
        1u32 | (short_gi << 1) | ((tpc & 0xff) << 3) | (chain_mask << 19),
    );
    write_u32_le_buf(out, 0x0ec, ((tpc & 0xff) << 8) | ((tpc & 0xff) << 24));
    write_u32_le_buf(out, 0x0f0, chain_mask << 8);
    write_u32_le_buf(out, 0x124, ((resp_rate_code & 0x03) << 4) | resp_pkt_type);

    // +0x178: WIFIPCU_PPDU_SETUP_INIT_E (tag=0x075, len=132, verified `0x4b1acc18..0x4b1acca4`, `0x4b1af710..0x4b1af984`, `0x4b1b02f4..0x4b1b0304`)
    write_u32_le_buf(out, 0x178, hw_tlv_header(0x075, 132, 0));
    // Single-user management requests only a normal ACK for unicast.
    write_u32_le_buf(out, 0x17c, response_type << 3);
    let insert_tsf = params.is_beacon || (params.frame_ctl & 0xfc) == 0x50;
    let allow_bw20 = 1u32 << 6;
    // Stock `q6_fw.elf` (`0x4b1af8c4..0x4b1af8f4`): set `out + 0x180 bit[10]` (`0x0400`) and
    // `out + 0x1f4` (`+0x78` = `0x02c0`) inside `WIFIPCU_PPDU_SETUP_INIT_E`.
    write_u32_le_buf(
        out,
        0x180,
        allow_bw20 | (1u32 << 10) | (u32::from(insert_tsf) << 12),
    );
    if insert_tsf {
        write_u32_le_buf(out, 0x184, (28 << 16) | 24);
    }
    // BW20 24-byte `pcu_ppdu_setup_init` response/protection rate entry (`+0x18c..+0x1a3`, stock `0x4b1af8c0..0x4b1af970`).
    // `+0x194` bits[6:4] = `nss` (`0` for 1-stream), bits[15:8] = `tpc`, bits[31:24] = `chain_mask`.
    // For HT20 and OFDM, encodes mandatory ERP-OFDM response rate (`pkt_type=0`, `6/12/24 Mbps`).
    write_u32_le_buf(
        out,
        0x18c,
        ((pcu_resp_pkt_type & 0x07) << 25) | (chain_mask << 1),
    );
    write_u32_le_buf(out, 0x194, (chain_mask << 24) | ((tpc & 0xff) << 8));
    write_u32_le_buf(
        out,
        0x198,
        ((tpc & 0xff) << 16) | ((pcu_resp_rate_code & 0x0f) << 10),
    );
    write_u32_le_buf(out, 0x19c, 1u32 << 12);
    write_u32_le_buf(out, 0x1f4, 0x0000_02c0);

    // +0x200: WIFISCH_CRITICAL_TLV_REFERENCE_E (tag=0x19c, len=0)
    write_u32_le_buf(out, 0x200, hw_tlv_header(0x19c, 0, 0));

    // +0x204: WIFITX_PEER_ENTRY_E (tag=0x09a, len=52, verified stock `0x4b1ae2c4..0x4b1ae360`):
    // - word0 (`+0x208`): `mac_addr_a_31_0` (`ra[0..4]`)
    // - word1 (`+0x20c`): `mac_addr_a_47_32` (`ra[4..6]`) | (`mac_addr_b_15_0` (`ta[0..2]`) << 16)
    // - word2 (`+0x210`): `mac_addr_b_47_16` (`ta[2..6]`)
    // - word3 (`+0x214`): `bits[7:4] = key_type = 7` (`0x70` = `NO_CIPHER`, stock `0x4b1ae2c4`!
    //                     Note: `0` is WEP-40, NOT Open, and previously writing `ta_hi` here
    //                     corrupted `key_type` / `use_ad_b` / `vlan` with AP MAC bytes!)
    write_u32_le_buf(out, 0x204, hw_tlv_header(0x09a, 52, 0));
    let (ra_lo, ra_hi) = pack_mac_addr_lo_hi(params.ra_mac);
    let (ta_lo, ta_hi) = pack_mac_addr_lo_hi(params.ta_mac);
    write_u32_le_buf(out, 0x208, ra_lo);
    write_u32_le_buf(
        out,
        0x208 + 0x04,
        (ra_hi & 0xffff) | ((ta_lo & 0xffff) << 16),
    );
    write_u32_le_buf(
        out,
        0x208 + 0x08,
        ((ta_lo >> 16) & 0xffff) | ((ta_hi & 0xffff) << 16),
    );
    write_u32_le_buf(out, 0x208 + 0x0c, 0x0000_0070); // key_type = 7 (NO_CIPHER / Open)
    write_u32_le_buf(out, 0x208 + 0x10, 0);

    // +0x23c: WIFIPDG_USER_SETUP_E (tag=0x097, len=44, verified stock `0x4b1afecc`,
    // `0x4b1b0224..0x4b1b02f0`, `0x4b1b0768`, `0x4b1b0c40..0x4b1b0c84`, `0x4b1b0d24`):
    // Program total user byte length (single MPDU+FCS or aggregate A-MPDU length) and MPDU count.
    write_u32_le_buf(out, 0x23c, hw_tlv_header(0x097, 44, 0));
    write_u32_le_buf(out, 0x240, 0x0020_0000);
    // `+0x240 + 0x08` (`+0x248`) `bits[13:11]` = BW20 `nss_minus1` (`0` = 1SS, `1` = 2SS),
    // verified verbatim from stock `q6_fw.elf` `0x4b1b022c` (`insert(nss_minus1, #3, #0xb)`).
    if nss_minus1 != 0 {
        write_u32_le_buf(out, 0x248, (nss_minus1 & 0x7) << 11);
    }
    write_u32_le_buf(out, 0x250, total_pdg_bytes);
    write_u32_le_buf(out, 0x254, total_pdg_bytes);
    write_u32_le_buf(out, 0x240 + 0x1c, 0x0640_0000 | (mpdu_count as u32));
    let start_rate_lo = rate_code & 0x0f;
    write_u32_le_buf(out, 0x240 + 0x20, start_rate_lo | (start_rate_lo << 16));
    if is_ht {
        // `+0x240 + 0x24` (`+0x264`) bit[12] = BW20 Short GI;
        // `+0x240 + 0x28` (`+0x268`) bit[2] = BW20 LDPC (`0x4b1b0258`, `0x4b1b0270`, `0x4b1b0768`).
        write_u32_le_buf(out, 0x240 + 0x24, short_gi << 12);
        write_u32_le_buf(out, 0x240 + 0x28, ldpc << 2);
    }

    write_u32_le_buf(out, 0x26c, hw_tlv_header(0x09b, 8, 0));
    write_u32_le_buf(out, 0x270, RAW_MGMT_MASK);

    // +0x278: WIFITX_QUEUE_EXTENSION_E (tag=0x119, len=40, word0 = frame_ctl)
    write_u32_le_buf(out, 0x278, hw_tlv_header(0x119, 40, 0));
    write_u32_le_buf(out, 0x27c, u32::from(params.frame_ctl));

    // +0x2a4: WIFIRXPCU_SETUP_E (tag=0x0e7, len=8, verified `0x4b1ab284..9c`, `0x4b1ac034`)
    // word0 (`+0x2a8`): `bits[5:0] = num_users (1)` | `bit[6] = 1` (`0x0000_0041`).
    write_u32_le_buf(out, 0x2a4, hw_tlv_header(0x0e7, 8, 0));
    write_u32_le_buf(out, 0x2a8, (1u32 << 6) | 1u32);
    write_u32_le_buf(out, 0x2ac, 0x0000_000c);

    // +0x2b0: WIFIRXPCU_USER_SETUP_E (tag=0x0e8, len=32, verified `0x4b1ae040`)
    // word1 (`+0x2b8`): `ra_hi | (1 << 19)` when no ext-link pointer is chained.
    write_u32_le_buf(out, 0x2b0, hw_tlv_header(0x0e8, 32, 0));
    write_u32_le_buf(out, 0x2b4, ra_lo);
    write_u32_le_buf(out, 0x2b8, ra_hi | (1u32 << 19));

    // +0x2d4: WIFIDUMMY_E (len=60)
    write_u32_le_buf(out, 0x2d4, hw_tlv_header(0x06d, 60, 0));
    // +0x314: WIFITX_FES_SETUP_COMPLETE_E (tag=0x0e4, len=0)
    write_u32_le_buf(out, 0x314, hw_tlv_header(0x0e4, 0, 0));
    // Type 2 reserves four pairs of dummy TLVs (0x4b1ab780..0x4b1ab7d8).
    // Keep TQM_SCH_INSTR_GLOBAL_END at 0x4b42f430[2] before MPDU_INFO.
    for slot in 0..4 {
        let offset = 0x318 + slot * 0x28;
        write_u32_le_buf(out, offset, hw_tlv_header(0x06d, 4, 0));
        write_u32_le_buf(out, offset + 8, hw_tlv_header(0x06d, 28, 0));
    }
    write_u32_le_buf(out, 0x3b8, hw_tlv_header(0x12c, 0, 0));

    // +0x3bc: WIFIMPDU_INFO_E slots 0..mpdu_count (tag=0x096, len=20, verified `0x4b1a8ec0..0x4b1a8f8c`,
    // `0x4b1a914c..0x4b1a9154`, `0x4b2383e4..0x4b238440`):
    // - word0 (`+0x04`): `msdu_link_paddr_lo`
    // - word1 (`+0x08`): `msdu_link_paddr_hi` (`bits[7:0]` ONLY; `bits[31:11]` = sw_buf_cookie = 0)
    // - word2 (`+0x0c`): `msdu_index` (`[2:0]`, entry `slot` at `TX_MSDU_LINK + 0x08 + slot*16`)
    //                    | `(mpdu_len_with_fcs << 4)` (`[17:4]`)
    //                    | `(seq_num << 18)` (`[29:18]`) | `bit[30]` (`BW20 restriction`)
    // - word3 (`+0x10`): `0` (or `pn_31_0` via `set_local_ampdu_tx_key`)
    // - word4 (`+0x14`): `1 << 16` (`byte +0x12 = 1` one MSDU, plus `pn_47_32` when encrypted)
    let msdu_link_paddr = params.tlv_base_paddr + (HWSCH_CMD_TYPE2_MSDU_LINK_OFF as u64);
    for (slot, &(_, len_no_fcs)) in mpdus.iter().enumerate() {
        let slot_off = 0x3bc + slot * 24;
        let len_with_fcs = u32::from(len_no_fcs) + 4;
        let seq = (u32::from(params.seq_num) + slot as u32) & 0x0fff;
        write_u32_le_buf(out, slot_off, hw_tlv_header(0x096, 20, 0));
        write_u32_le_buf(out, slot_off + 0x04, msdu_link_paddr as u32);
        write_u32_le_buf(
            out,
            slot_off + 0x08,
            ((msdu_link_paddr >> 32) as u32) & 0xff,
        );
        write_u32_le_buf(
            out,
            slot_off + 0x0c,
            (slot as u32 & 0x7) | ((len_with_fcs & 0x3fff) << 4) | (seq << 18) | (1u32 << 30),
        );
        write_u32_le_buf(out, slot_off + 0x10, 0);
        write_u32_le_buf(out, slot_off + 0x14, 1u32 << 16);
    }

    // Coalesce any remaining unused MPDU slots into one dummy TLV (0x4b1a8fb0..0x4b1a904c).
    if mpdu_count < HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS {
        let unused = HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS - mpdu_count;
        write_u32_le_buf(
            out,
            0x3bc + mpdu_count * 24,
            hw_tlv_header(0x06d, (unused * 24 - 4) as u16, 0),
        );
        for slot in (mpdu_count + 1)..HWSCH_CMD_TYPE2_MAX_AMPDU_MPDUS {
            write_u32_le_buf(out, 0x3bc + slot * 24, hw_tlv_header(0x06d, 20, 0));
        }
    }

    // +0x44c: WIFIMPDU_INFO_END_E (tag=0x117, len=0)
    write_u32_le_buf(out, 0x44c, hw_tlv_header(0x117, 0, 0));
    // +0x450: WIFIMPDU_INFO_BITMAP_E (tag=0x118, len=36, verified `0x4b1a9054..9c`, `0x4b23868c..a4`)
    // - word0 (`+0x454`): `starting_seq_num` (`bits[11:0]`)
    // - word1 (`+0x458`): `mpdu_bitmap_lo = (1 << mpdu_count) - 1`
    write_u32_le_buf(out, 0x450, hw_tlv_header(0x118, 36, 0));
    write_u32_le_buf(out, 0x454, u32::from(params.seq_num) & 0x0fff);
    write_u32_le_buf(out, 0x458, (1u32 << mpdu_count) - 1);
    // +0x478: WIFIMPDU_INFO_GLOBAL_END_E (tag=0x12b, len=0)
    write_u32_le_buf(out, 0x478, hw_tlv_header(0x12b, 0, 0));
    // +0x47c: WIFISCHEDULER_END_E (tag=0x183, len=0)
    write_u32_le_buf(out, 0x47c, hw_tlv_header(0x183, 0, 0));

    // +0x4fc: 128-byte TX_MSDU_LINK (entries 0..mpdu_count at +0x504 + slot * 16)
    for (slot, &(frame_paddr, len_no_fcs)) in mpdus.iter().enumerate() {
        let entry = HWSCH_CMD_TYPE2_MSDU_LINK_OFF + 0x08 + slot * 16;
        write_u32_le_buf(out, entry, frame_paddr as u32);
        write_u32_le_buf(out, entry + 0x04, ((frame_paddr >> 32) as u32) & 0xff);
        write_u32_le_buf(out, entry + 0x08, 1 << 29); // frame_not_from_tqm
        write_u32_le_buf(
            out,
            entry + 0x0c,
            (u32::from(len_no_fcs) << 3) | (1u32 << 1),
        );
    }

    // Build 40-byte HwschSchedulerCmd pointing to `tlv_base_paddr`.
    let blocks_128b = (((HWSCH_CMD_TYPE2_TLV_STREAM_LEN + 127) >> 7) as u32) & 0x1ff;
    // PDG mode, MPDU information embedded in the scheduler TLV, no SIFS burst.
    // Keep one schedule ID and sequence number over the configured retry budget.
    let retries = if response_type == 0 {
        0u32
    } else if let Some(attempt) = rate_override {
        u32::from(attempt.retries.min(15))
    } else if !params.is_5ghz {
        6u32
    } else {
        0u32
    };
    let flags0 = (1u32 << 22) | (retries << 25);
    let flags1 = (0x3fffu32 << 16) | (u32::from(params.is_beacon) << 7);
    let paddr_hi_and_len =
        (((params.tlv_base_paddr >> 32) as u32) & 0xff) | (blocks_128b << 14) | (blocks_128b << 23);

    Ok(HwschSchedulerCmd {
        schedule_id,
        flags0,
        flags1,
        start_time_lo: 0,
        start_time_hi: 0,
        window_us: 0,
        tlv_chain_paddr_lo: params.tlv_base_paddr as u32,
        tlv_chain_paddr_hi_and_len: paddr_hi_and_len,
        reserved0: 0,
        reserved1: 0,
    })
}

/// Decoded 12-dword (`48`-byte) `HWSCH` Aux SRC SRNG (`WMAC + 0x2a3c4`, `HP=+0x2f088`,
/// `TP=+0x2f08c`) completion record (`WIFISCH_CMD_STATUS_E`, TLV tag `0x0f9`, verified
/// `q6_fw.elf 0x4b25a080..0x4b25a370` & `0x4b23c1dc..0x4b23c298`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HwschAuxStatusEntry {
    pub w0: u32,
    pub w1: u32,
    pub w2: u32,
    pub w3: u32,
    pub w4: u32,
    pub w5: u32,
    pub w11: u32,
    pub tlv_tag: u16,
    pub schedule_id: u32,
    pub ring_id: u8,
    pub exec_status: u8,
    pub was_paused: bool,
    pub flush_reason: u16,
}

impl HwschAuxStatusEntry {
    /// Hardware TLV tag for `WIFISCH_CMD_STATUS_E` in Ring A (`0x4b25a0b0`, `bits[9:1] = 0x0f9`).
    pub const TAG_SCH_CMD_STATUS: u16 = 0x0f9;
    const CMD_STATUS_BYTES: u16 = (HwschController::AUX_SRNG_ENTRY_DWORDS as u16 - 1) * 4;

    /// Decode a 12-dword Ring A entry (`raw[0..12]`).
    ///
    /// Bitfield positions verified against stock IPQ8074 `q6_fw.elf`:
    /// - `w2[20:16]`: `schedule_cmd_ring_id` (`0x4b25a1bc`)
    /// - `w2[26:23]`: command ring stall status
    /// - `w2[30:27]`: `cmd_execution_status` (`0x4b25a2bc`, `7 = FLUSHED`)
    /// - `w2[31]`: data underrun warning, including on an otherwise successful command
    /// - `w3[25:18]`: `flush_req_reason` (`0x4b23cd04` & `0x4b253a54`: `extractu(w3, #8, #18)`,
    ///   e.g. `11 = txpcu_flreq_ppdu_allow_bw_fields_not_set`)
    pub const fn decode(raw: [u32; 12]) -> Self {
        let tlv_tag = ((raw[0] >> 1) & 0x1ff) as u16;
        let ring_id = ((raw[2] >> 16) & 0x1f) as u8;
        let exec_status = ((raw[2] >> 27) & 0x0f) as u8;
        let was_paused = ((raw[2] >> 23) & 0x0f) != 0;
        let flush_reason = ((raw[3] >> 18) & 0xff) as u16;
        Self {
            w0: raw[0],
            w1: raw[1],
            w2: raw[2],
            w3: raw[3],
            w4: raw[4],
            w5: raw[5],
            w11: raw[11],
            tlv_tag,
            schedule_id: raw[1],
            ring_id,
            exec_status,
            was_paused,
            flush_reason,
        }
    }

    /// Returns `true` when this record is `WIFISCH_CMD_STATUS_E (0x0f9)`.
    pub const fn is_cmd_status(&self) -> bool {
        self.tlv_tag == Self::TAG_SCH_CMD_STATUS
            && decode_hw_tlv_header(self.w0).1 == Self::CMD_STATUS_BYTES
    }

    /// TXDMA can underrun while the scheduler itself reports success.
    pub const fn command_status(&self) -> u8 {
        if self.exec_status == 0 && self.w2 & (1 << 31) != 0 {
            HWSCH_TX_UNDERRUN
        } else {
            self.exec_status
        }
    }

    pub const fn command_event(&self) -> HwschTxEvent {
        HwschTxEvent::Command {
            schedule_id: self.schedule_id,
            status: self.command_status(),
        }
    }
}

/// Hardware reports command retirement and the SU frame exchange on
/// independent rings. The latter is the source of the ACK indication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HwschTxEvent {
    Command { schedule_id: u32, status: u8 },
    Exchange { schedule_id: u32, acked: bool },
}

impl HwschTxEvent {
    pub const fn schedule_id(self) -> u32 {
        match self {
            Self::Command { schedule_id, .. } | Self::Exchange { schedule_id, .. } => schedule_id,
        }
    }
}

/// Values above the hardware's four-bit command result are local failures.
pub const HWSCH_TX_UNDERRUN: u8 = 0x10;
pub const HWSCH_TX_NO_ACK: u8 = 0x11;

#[derive(Debug, Clone, Copy)]
pub struct PendingHwschTx {
    pub schedule_id: u32,
    command_seen: bool,
    exchange_status: Option<u8>,
}

impl PendingHwschTx {
    pub const fn new(schedule_id: u32, needs_ack: bool) -> Self {
        Self {
            schedule_id,
            command_seen: false,
            // A group frame can retire on a clean scheduler completion alone.
            exchange_status: if needs_ack { None } else { Some(0) },
        }
    }

    /// The DMA buffers can be released once the command has retired.
    pub const fn command_seen(&self) -> bool {
        self.command_seen
    }

    /// The caller consumes this pending entry as soon as a result is returned.
    pub fn observe(&mut self, event: HwschTxEvent) -> Option<u8> {
        match event {
            HwschTxEvent::Command {
                schedule_id,
                status,
            } if schedule_id == self.schedule_id => {
                self.command_seen = true;
                if status != 0 {
                    return Some(status);
                }
            }
            HwschTxEvent::Exchange { schedule_id, acked } if schedule_id == self.schedule_id => {
                if acked {
                    self.exchange_status = Some(0);
                } else if self.exchange_status.is_none() {
                    self.exchange_status = Some(HWSCH_TX_NO_ACK);
                }
            }
            _ => return None,
        }
        if self.command_seen {
            self.exchange_status
        } else {
            None
        }
    }
}

/// Drain 12-dword hardware completion entries from `HWSCH` Aux SRC SRNG (`WMAC + 0x2a3c4`,
/// `384` dwords = `32 × 12`) from `tp_dw` up to `hp_dw` using volatile reads for uncached DDR.
/// Returns `(new_tp_dw, count_written)`.
pub fn drain_hwsch_aux_status_srng(
    ring_dwords: &[u32],
    tp_dw: u16,
    hp_dw: u16,
    out_entries: &mut [HwschAuxStatusEntry],
) -> (u16, usize) {
    let stride = HwschController::AUX_SRNG_ENTRY_DWORDS as usize;
    let ring_len = ring_dwords.len();
    if ring_len < stride || !ring_len.is_multiple_of(stride) {
        return (tp_dw, 0);
    }
    let base_ptr = ring_dwords.as_ptr();
    let mut cur = (usize::from(tp_dw) % ring_len) - ((usize::from(tp_dw) % ring_len) % stride);
    let target = (usize::from(hp_dw) % ring_len) - ((usize::from(hp_dw) % ring_len) % stride);
    let mut count = 0usize;
    let max_entries = ring_len / stride;
    let mut guard = 0usize;

    while cur != target && count < out_entries.len() && guard < max_entries {
        let mut raw = [0u32; 12];
        let mut i = 0usize;
        while i < stride {
            // SAFETY: `cur + i < ring_len` because `cur` is a multiple of `stride` and `ring_len` is a multiple of `stride`.
            raw[i] = unsafe { core::ptr::read_volatile(base_ptr.add(cur + i)) };
            i += 1;
        }
        out_entries[count] = HwschAuxStatusEntry::decode(raw);
        count += 1;
        cur = (cur + stride) % ring_len;
        guard += 1;
    }

    (cur as u16, count)
}

/// Summary of drained `HWSCH` Status Ring TLVs (`0x4b42c6c0`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct HwschStatusSummary {
    pub cmd_ok_count: u32,
    pub cmd_err_count: u32,
    pub fes_end_count: u32,
    pub last_schedule_id: u32,
    pub last_cmd_status: u8,
}

/// Drain hardware status TLVs from a circular `HWSCH` status dword ring from `tp_dw` up to `hp_dw`.
/// Returns `(new_tp_dw, summary)`.
///
/// Uses volatile reads for DMA-coherency on uncached DDR, handles arbitrary-length hardware TLVs
/// (`> 256` bytes without truncation desync), and resyncs to `hp_dw` if a corrupted TLV header
/// exceeds half the ring capacity so `HWSCH_STATUS_RING` can never permanently stall.
pub fn drain_hwsch_status_ring(
    ring_dwords: &[u32],
    tp_dw: u16,
    hp_dw: u16,
) -> (u16, HwschStatusSummary) {
    let mut dummy: [(u32, u8); 0] = [];
    let (new_tp, summary, _) =
        drain_hwsch_status_ring_events(ring_dwords, tp_dw, hp_dw, &mut dummy);
    (new_tp, summary)
}

/// Detailed variant of [`drain_hwsch_status_ring`] that also records up to `out_events.len()`
/// `(schedule_id, cmd_status)` pairs from `HAL_SCHEDULER_COMMAND_STATUS (0xf9)` TLVs so firmware can
/// distinguish Ring 8 Beacon vs Ring 9 Mgmt completions and emit exact `WMI_MGMT_TX_COMPLETION_EVENTID`.
pub fn drain_hwsch_status_ring_events(
    ring_dwords: &[u32],
    tp_dw: u16,
    hp_dw: u16,
    out_events: &mut [(u32, u8)],
) -> (u16, HwschStatusSummary, usize) {
    let mut ev_count = 0;
    let (new_tp, summary) = drain_hwsch_tx_events(ring_dwords, tp_dw, hp_dw, &mut None, |event| {
        if let HwschTxEvent::Command {
            schedule_id,
            status,
        } = event
        {
            if !out_events.is_empty() {
                let Some(slot) = out_events.get_mut(ev_count) else {
                    return false;
                };
                *slot = (schedule_id, status);
                ev_count += 1;
            }
        }
        true
    });
    (new_tp, summary, ev_count)
}

/// Keep the current TX_FES_STATUS_START ID across split DMA writes. A callback
/// returning false leaves the complete TLV pending for the next poll.
pub fn drain_hwsch_tx_events(
    ring_dwords: &[u32],
    tp_dw: u16,
    hp_dw: u16,
    current_fes: &mut Option<u32>,
    mut accept: impl FnMut(HwschTxEvent) -> bool,
) -> (u16, HwschStatusSummary) {
    let mut summary = HwschStatusSummary::default();
    let ring_len = ring_dwords.len();
    if ring_len == 0 {
        return (tp_dw, summary);
    }

    let base_ptr = ring_dwords.as_ptr();
    let max_valid_tlv_dw = (ring_len / 2).max(4);
    let mut cur = (tp_dw as usize) % ring_len;
    let target = (hp_dw as usize) % ring_len;
    let mut guard = 0usize;

    while cur != target && guard < ring_len {
        let avail = if target >= cur {
            target - cur
        } else {
            ring_len - cur + target
        };
        // SAFETY: `cur < ring_len`, pointing inside `ring_dwords`.
        let hdr = unsafe { core::ptr::read_volatile(base_ptr.add(cur)) };
        let (tag, len_bytes, _) = decode_hw_tlv_header(hdr);
        let payload_dw = usize::from(len_bytes).div_ceil(4);
        let total_dw = 1usize.saturating_add(payload_dw);
        if total_dw > max_valid_tlv_dw {
            // Corrupted TLV length header: resync consumer tail to `target` so the
            // status ring never wedges permanently.
            summary.cmd_err_count = summary.cmd_err_count.saturating_add(1);
            *current_fes = None;
            cur = target;
            break;
        }
        if total_dw > avail {
            break;
        }

        // SAFETY: Access is restricted to payload words of fully published TLVs.
        let word = |index: usize| unsafe {
            core::ptr::read_volatile(base_ptr.add((cur + index) % ring_len))
        };
        if tag == HwschAuxStatusEntry::TAG_SCH_CMD_STATUS
            && len_bytes == HwschAuxStatusEntry::CMD_STATUS_BYTES
        {
            let mut raw = [0u32; 12];
            for (index, value) in raw.iter_mut().enumerate() {
                *value = word(index);
            }
            let entry = HwschAuxStatusEntry::decode(raw);
            if !accept(entry.command_event()) {
                break;
            }
            let sched_id = entry.schedule_id;
            let cmd_status = entry.command_status();
            summary.last_schedule_id = sched_id;
            summary.last_cmd_status = cmd_status;
            if cmd_status == 0 {
                summary.cmd_ok_count = summary.cmd_ok_count.saturating_add(1);
            } else {
                summary.cmd_err_count = summary.cmd_err_count.saturating_add(1);
            }
        } else if tag == 0x0c3 {
            *current_fes = (len_bytes >= 12).then(|| word(1));
        } else if tag == 0x0c6 {
            if let Some(schedule_id) = *current_fes {
                // In SU mode only actual_received_ack_type=1 is a basic ACK.
                // A failed exchange or an underflow invalidates the response.
                let acked = if len_bytes >= 28 {
                    let result = word(1);
                    let underflow = result & (1 << 12) != 0;
                    let transmit_result = (result >> 13) & 0xf;
                    let ack_type = (result >> 20) & 7;
                    !underflow && transmit_result == 0 && ack_type == 1
                } else {
                    false
                };
                if !accept(HwschTxEvent::Exchange { schedule_id, acked }) {
                    break;
                }
            }
            *current_fes = None;
            summary.fes_end_count = summary.fes_end_count.saturating_add(1);
        }

        cur = (cur + total_dw) % ring_len;
        guard += total_dw;
    }

    (cur as u16, summary)
}

// ============================================================================
// 5. LMAC `RXPCU` (+0x0c000), `TXPCU` (+0x0f000), `MCMN` (+0x09000), `AMPI` (+0x12000)
// ============================================================================

/// Pack a 6-byte IEEE 802.11 MAC address into `(mac_lo, mac_hi)` little-endian register words.
pub const fn pack_mac_addr_lo_hi(mac: [u8; 6]) -> (u32, u32) {
    let lo = (mac[0] as u32)
        | ((mac[1] as u32) << 8)
        | ((mac[2] as u32) << 16)
        | ((mac[3] as u32) << 24);
    let hi = (mac[4] as u32) | ((mac[5] as u32) << 8);
    (lo, hi)
}

/// Unpack `(mac_lo, mac_hi)` register words back into a 6-byte IEEE 802.11 MAC address.
pub const fn unpack_mac_addr_lo_hi(lo: u32, hi: u32) -> [u8; 6] {
    [
        (lo & 0xff) as u8,
        ((lo >> 8) & 0xff) as u8,
        ((lo >> 16) & 0xff) as u8,
        ((lo >> 24) & 0xff) as u8,
        (hi & 0xff) as u8,
        ((hi >> 8) & 0xff) as u8,
    ]
}

/// Detect a frozen HK09 coupled receiver using hardware time and independent
/// WMAC and M3 activity. Only the passive 5 GHz path uses this monitor.
#[derive(Clone, Copy, Debug, Default)]
pub struct CoupledRxWatchdog {
    stalled_since: Option<(u32, u32, u32, u32)>,
}

impl CoupledRxWatchdog {
    pub const fn new() -> Self {
        Self {
            stalled_since: None,
        }
    }

    /// The 1 MHz MIB counter wraps. Allow a full beacon interval for normal idle gaps.
    pub fn needs_restart(&mut self, cycles: u32, clear: u32, irqs: u32, cca: u32) -> bool {
        const IDLE_TIMEOUT_US: u32 = 150_000;
        const LATCHED_TIMEOUT_US: u32 = 1_000_000;

        // RXTD can retain the last primary RSSI (e.g. 0x8080_cf00) after the
        // secondary lanes go idle. A change in any lane still indicates progress.
        if cca == 0 || (clear == 0 && irqs == 0) {
            self.stalled_since = None;
            return false;
        }
        if let Some((start, last_clear, last_irqs, last_cca)) = self.stalled_since {
            if clear == last_clear && irqs == last_irqs && cca == last_cca {
                // All three lanes can also latch a non-idle sample (0xf3ce_cd00).
                // Require a full second of identical samples before treating it as stuck.
                let timeout_us = if cca & 0xffff_00ff == 0x8080_0000 {
                    IDLE_TIMEOUT_US
                } else {
                    LATCHED_TIMEOUT_US
                };
                if cycles.wrapping_sub(start) < timeout_us {
                    return false;
                }
                self.stalled_since = None;
                return true;
            }
        }
        self.stalled_since = Some((cycles, clear, irqs, cca));
        false
    }
}

/// RX Protocol Control Unit (`RXPCU`, `WMACn + 0x0c000`) & `MCMN` (`+0x09000`) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxPcuController {
    mac: WmacId,
}

impl RxPcuController {
    pub const STA_MAC_ADDR_LO: u32 = 0x0010;
    pub const STA_MAC_ADDR_HI: u32 = 0x0014;
    pub const BSSID_LO: u32 = 0x0018;
    pub const BSSID_HI: u32 = 0x001c;
    pub const RX_FILTER_CTRL0: u32 = 0x0038;
    pub const RX_FILTER_CTRL1: u32 = 0x003c;
    pub const RX_FILTER_CTRL2: u32 = 0x0040;
    pub const RX_FILTER_CTRL3: u32 = 0x0044;
    pub const RX_FILTER_CTRL4: u32 = 0x0048;
    pub const RX_FILTER_CTRL5: u32 = 0x004c;
    pub const RX_FILTER_CTRL6: u32 = 0x0050;
    pub const RX_FILTER_CTRL7: u32 = 0x0054;
    pub const PHY_RX_ENABLE: u32 = 0x0060;
    pub const MISC_CTRL: u32 = 0x0064;
    pub const RX_CHAIN_EN: u32 = 0x0068;
    pub const FLUSH_CTRL: u32 = 0x006c;
    pub const BEACON_FILTER: u32 = 0x0074;
    pub const MGMT_FRAME_CTRL: u32 = 0x0088;
    pub const SELFGEN_RESPONSE_CTRL0: u32 = 0x0094;
    pub const SELFGEN_RESPONSE_CTRL1: u32 = 0x00b8;
    pub const SELFGEN_RESPONSE_CTRL2: u32 = 0x00c8;
    pub const TSF_TBTT_CFG: u32 = 0x014c;

    pub const TSF_TBTT_CFG_DEFAULT: u32 = 0x0005_0300;
    pub const MGMT_FRAME_CTRL_DEFAULT: u32 = 0x0400_2100;
    pub const MCMN_MAC_ACTIVE_CTRL: u32 = 0x1054;
    /// `WMAC + 0x09224` (`MCMN` RX enable `bit[1] = 1`, `whal_recv_enable 0x4b19e28c..0x4b19e2c4`).
    pub const MCMN_RX_ENABLE_WMAC_OFF: u32 = 0x09224;
    /// `WMAC + 0x09248` (`MCMN` RX-to-RXDMA0 global pipe enable `(cur & 0x1bdb) | 0x0424`,
    /// `whal_rx_global_en 0x4b19b148..0x4b19b16c`).
    pub const MCMN_RX_PIPE_EN_WMAC_OFF: u32 = 0x09248;
    pub const MCMN_RX_PIPE_KEEP_MASK: u32 = 0x0000_1bdb;
    pub const MCMN_RX_PIPE_SET_BITS: u32 = 0x0000_0424;

    /// `WMAC + 0x15000` RXPCU pause control (`bit[15] = 0` unpaused) and local TLV config (`+0x15004`).
    pub const RXPCU_PAUSE_WMAC_OFF: u32 = 0x15000;
    pub const RXPCU_LOCAL_TLV_CFG_WMAC_OFF: u32 = 0x15004;
    /// Host/REO-owned (`+0x15060`) vs FW-owned (`+0x15064`) RXPCU TLV enable bitmasks.
    pub const RXPCU_TLV_EN0_WMAC_OFF: u32 = 0x15060;
    pub const RXPCU_TLV_EN1_WMAC_OFF: u32 = 0x15064;
    pub const RXPCU_TLV_EN0_DEFAULT: u32 = 0x0100_9249;
    pub const RXPCU_TLV_EN1_DEFAULT: u32 = 0x0924_9249;
    /// Stock `wal_rx_setup` (`0x4b1e6448`, `0x4b19f478`) FW-owned `LOCAL_PKT` TLV enable mask:
    /// enables `RX_ATTENTION`, `RX_MSDU_START`, `RX_MPDU_START`, `RX_MSDU_END`, `RX_MPDU_END`, `RX_PKT_HDR`.
    pub const RXPCU_TLV_EN1_FW_LOCAL: u32 = 0x0000_00bf;

    /// Stock FW-owned (`ring_id == 1` = `LOCAL_PKT`/`FW_DEST`) 3-bit-per-subtype routing filters
    /// (`whal_recv_set_filters 0x4b19e7a8..0x4b19e978`). Host/REO filters at `+0x15074..+0x15090`
    /// are NEVER modified by `enable_nss_safe_fw_mgmt_rx`.
    pub const RXPCU_FW_DATA_FILTER_HI_WMAC_OFF: u32 = 0x15094;
    pub const RXPCU_FW_MGMT_FILTER0_WMAC_OFF: u32 = 0x15098;
    pub const RXPCU_FW_MGMT_FILTER1_WMAC_OFF: u32 = 0x1509c;
    pub const RXPCU_FW_CTRL_FILTER_WMAC_OFF: u32 = 0x150a0;
    pub const RXPCU_FW_DATA_FILTER_WMAC_OFF: u32 = 0x150a4;
    pub const RXPCU_FW_RING_TLV_EN0_WMAC_OFF: u32 = 0x150ac;
    pub const RXPCU_FW_RING_TLV_EN1_WMAC_OFF: u32 = 0x150b0;

    /// 3-bit-per-subtype `0b111` (`FP | MD | MO` -> `FW_DEST`) masks for 802.11 Management subtypes
    /// `0..9` & `10..15` (`whal_recv_set_filters 0x4b19e7a8..0x4b19e978`): enables Filter-Pass (`FP`),
    /// Monitor-Direct (`MD`), and Monitor-Other (`MO`) so over-the-air neighbor Beacons (`BSSID != our AP`)
    /// and promiscuous Probe Requests are delivered to FW `LOCAL_PKT`/`FW_DEST` instead of dropped in `RXOLE`!
    pub const RXPCU_FW_MGMT_ROUTE_LO: u32 = 0x3fff_ffff;
    pub const RXPCU_FW_MGMT_ROUTE_HI: u32 = 0x0103_ffff;
    /// Stock `whal_recv_set_filters` (`0x4b19e8c0..0x4b19e978`) `+0x150ac` TLV-enable mask when all
    /// 3 classes (`FP`, `MD`, `MO`) are enabled on FW `ring_id == 1`: `0xbf | (0xbf << 11) | (0xbf << 22)`.
    pub const RXPCU_FW_RING_TLV_EN0_FP_MD_MO: u32 = 0x2fc5_f8bf;

    /// RXOLE uses distinct 2-bit selectors. Source 0/1/2/3 is WBM/FW/SW/none.
    /// Destination 0/1/2/3 is WBM/FW/SW/REO (Q6 0x4b19f1d4 and 0x4b19f504).
    /// The public offset names predate identification of the two fields.
    pub const WMAC_RXOLE_DATA_RING_SEL_OFF: u32 = 0x1500c;
    pub const WMAC_RXOLE_DATA_BUF_SEL_OFF: u32 = 0x150b4;
    /// Stock reset fills the 20 buffer source words with no-buffer and the
    /// corresponding destinations with WBM release.
    pub const RXOLE_RING_SEL_DWORDS: u32 = 20;
    pub const WMAC_RXOLE_RING_SEL_BASE_OFF: u32 = 0x1500c;
    pub const WMAC_RXOLE_BUF_SEL_BASE_OFF: u32 = 0x150b4;
    pub const WMAC_RXOLE_MGMT_RING_SEL0_OFF: u32 = 0x15010;
    pub const WMAC_RXOLE_MGMT_RING_SEL1_OFF: u32 = 0x15014;
    pub const WMAC_RXOLE_MGMT_RING_SEL2_OFF: u32 = 0x15018;
    pub const WMAC_RXOLE_MGMT_RING_SEL3_OFF: u32 = 0x1501c;
    pub const WMAC_RXOLE_CTRL_RING_SEL0_OFF: u32 = 0x15020;
    pub const WMAC_RXOLE_CTRL_RING_SEL1_OFF: u32 = 0x15024;
    pub const WMAC_RXOLE_CTRL_RING_SEL2_OFF: u32 = 0x15028;
    pub const WMAC_RXOLE_CTRL_RING_SEL3_OFF: u32 = 0x1502c;
    pub const WMAC_RXOLE_OTHER_RING_SEL_OFF: u32 = 0x15030;
    pub const WMAC_RXOLE_MGMT_BUF_SEL0_OFF: u32 = 0x150b8;
    pub const WMAC_RXOLE_MGMT_BUF_SEL1_OFF: u32 = 0x150bc;
    pub const WMAC_RXOLE_MGMT_BUF_SEL2_OFF: u32 = 0x150c0;
    pub const WMAC_RXOLE_MGMT_BUF_SEL3_OFF: u32 = 0x150c4;
    pub const WMAC_RXOLE_CTRL_BUF_SEL0_OFF: u32 = 0x150c8;
    pub const WMAC_RXOLE_CTRL_BUF_SEL1_OFF: u32 = 0x150cc;
    pub const WMAC_RXOLE_CTRL_BUF_SEL2_OFF: u32 = 0x150d0;
    pub const WMAC_RXOLE_CTRL_BUF_SEL3_OFF: u32 = 0x150d4;
    pub const RXOLE_MGMT_RING_FW_WORD: u32 = 0x1555_5555;
    pub const RXOLE_MGMT_RING_FW_TAIL: u32 = 0x0000_0015;
    pub const RXOLE_MGMT_BUF_FW_WORD: u32 = 0x1555_5555;
    pub const RXOLE_MGMT_BUF_FW_TAIL: u32 = 0x0000_0015;
    /// `0b11` = DROP in `RXOLE` before `RXDMA0` (`whal_reset 0x4b1c09a8..bc`, `whal_recv_set_filters 0x4b19efe8`).
    pub const RXOLE_RING_DROP_WORD: u32 = 0x3fff_ffff;
    pub const RXOLE_RING_DROP_TAIL: u32 = 0x0000_003f;
    /// FP multicast, unicast and null data. MD and MO remain disabled.
    pub const RXOLE_FP_DATA_SLOT_MASK: u32 = 0x0000_30c3;
    pub const RXOLE_DATA_RING_FP_REO: u32 = !Self::RXOLE_FP_DATA_SLOT_MASK | 0x2082;
    pub const RXOLE_DATA_RING_DROP_ALL: u32 = 0xffff_ffff;
    pub const RXOLE_DATA_BUF_HOST_REO: u32 = Self::RXOLE_FP_DATA_SLOT_MASK;

    /// Stock `whal_init` / `whal_reset` / `whal_recv` WMAC RXPCU, RXOLE, RXDMA0 & MCMN registers
    /// (`0x4b1be118..0x4b1be24c`, `0x4b1bfc38..0x4b1bfd54`, `0x4b1c0870..0x4b1c08a8`, `0x4b19e108..0x4b19e378`).
    pub const WMAC_RXDMA0_THRESH_6190_OFF: u32 = 0x06190;
    pub const WMAC_RXDMA0_WDOG_LIMIT_OFF: u32 = 0x0647c;
    pub const WMAC_MCMN_FLUSH_STAT_904C_OFF: u32 = 0x0904c;
    pub const WMAC_MCMN_STA_LO_OFF: u32 = 0x0920c;
    pub const WMAC_MCMN_STA_HI_OFF: u32 = 0x09210;
    pub const MCMN_STA_AP: u32 = 1 << 16;
    pub const WMAC_MCMN_BSSID_LO_OFF: u32 = 0x09218;
    pub const WMAC_MCMN_BSSID_HI_OFF: u32 = 0x0921c;
    pub const WMAC_MCMN_CFG_9230_OFF: u32 = 0x09230;
    pub const WMAC_MCMN_PROMISC_928C_OFF: u32 = 0x0928c;
    pub const WMAC_RXPCU_ADDR4_MASK_LO_OFF: u32 = 0x0c050;
    pub const WMAC_RXPCU_ADDR4_MASK_HI_OFF: u32 = 0x0c054;
    pub const WMAC_RXPCU_CFG_094_OFF: u32 = 0x0c094;
    pub const WMAC_RXPCU_CFG_0C4_OFF: u32 = 0x0c0c4;
    pub const WMAC_RXPCU_CFG_0E0_OFF: u32 = 0x0c0e0;
    pub const WMAC_RXPCU_CFG_258_OFF: u32 = 0x0c258;
    pub const WMAC_RXPCU_WDOG_LIMIT_OFF: u32 = 0x0c26c;
    pub const WMAC_RXPCU_MAC2_LO_OFF: u32 = 0x0c340;
    pub const WMAC_RXPCU_MAC2_HI_OFF: u32 = 0x0c344;
    /// `WMAC + 0x0c46c`: `RXPCU_R0_RXPCU_FLUSH_CONTROL` (`bit[16]`=flush req, `bit[17]`=done, `0x4b19c940..0x4b19ca88`).
    pub const WMAC_RXPCU_FLUSH_CTRL_OFF: u32 = 0x0c46c;
    pub const WMAC_RXPCU_CORE_EN_518_OFF: u32 = 0x0c518;
    /// `WMAC + 0x0d194`: `RXPCU_R1_PMI_ERROR_STATUS` (`whal_interrupt 0x4b1d2e3c`).
    pub const WMAC_RXPCU_PMI_ERR_STAT_OFF: u32 = 0x0d194;
    pub const WMAC_RXOLE_CFG_15108_OFF: u32 = 0x15108;
    pub const WMAC_RXOLE_WDOG_LIMIT_OFF: u32 = 0x15118;
    pub const WMAC_RXOLE_CFG_15124_OFF: u32 = 0x15124;
    pub const WMAC_RXOLE_IRQ_CLR0_OFF: u32 = 0x151c0;
    pub const WMAC_RXOLE_IRQ_CLR1_OFF: u32 = 0x151dc;

    /// Verified stock WMAC MIB / RXPCU / MCMN diagnostic readback & control offsets
    /// (`whal_mib_get_cycle_counts 0x4b1a323c..0x4b1a337c`, `0x4b27ec1c..0x4b27ec74`,
    /// `whal_recv.c:startPcuReceive 0x4b19d024..0x4b19dba8`, `0x4b1c0138..0x4b1c0220`).
    /// `WMAC + 0x09288`: MCMN PHY_ON / RXPCU / AMPI ready status (`bitsset(val, 0x0ba0)` / `0x0300` in `0x4b19cd98`/`0x4b19d298`).
    pub const MCMN_PHY_ON_STATUS_WMAC_OFF: u32 = 0x09288;
    /// `WMAC + 0x0a220`: WMAC -> PHY `MACTX_PHY_OFF_CTRL` (`bit[1]=0` START PCU RX / `1`=STOP,
    /// `bit[3]=0` `MACTX_PHY_ON` / `1`=`PHY_OFF`+`FORCE_RX_ABORT`; `startPcuReceive 0x4b19cd20..0x4b19cf00`).
    pub const MACTX_PHY_ON_CTRL_WMAC_OFF: u32 = 0x0a220;
    /// `WMAC + 0x0fd18`: `TXPCU` PHY_ON/OFF event enable & status clear (`= 0xffff`, `0x4b1bdf18`, `0x4b1aa2b0`).
    pub const WMAC_TXPCU_PHY_EVT_CTRL_OFF: u32 = 0x0fd18;
    /// `WMAC + 0x0fd1c`: `TXPCU` PHY-ON/OFF ACK status (`bit[3] == 1` `PHY_ON_ACK` in `0x4b19cef0`,
    /// `bit[1] == 1` `PHY_OFF_ACK` in `0x4b19d1a0`).
    pub const WMAC_RX_READY_STATUS_OFF: u32 = 0x0fd1c;
    /// `WMAC + 0x12008`: `AMPI` control (`(cur & 0x0003_ffed) | (1 << 1)`, `whal_reset 0x4b1c0d14..0x4b1c0d2c`).
    pub const AMPI_CTRL_WMAC_OFF: u32 = 0x12008;
    /// `WMAC + 0x0c060/+0x0c064`: `RXPCU` 64-bit multicast hash filter (`whal_recv_set_mcast_filter 0x4b19df40`,
    /// stock writes `0xffff_ffff` / `0xffff_ffff` at `0x4b1c58f8`).
    pub const WMAC_RXPCU_MCAST_FILTER0_OFF: u32 = 0x0c060;
    pub const WMAC_RXPCU_MCAST_FILTER1_OFF: u32 = 0x0c064;
    /// `WMAC + 0x0c068/+0x0c06c`: `RXPCU_R0_RFF_RX_FILTER` & `FILTER2` (`whal_recv_set_rx_filter 0x4b19df80`
    /// + table `0x4b5105f0`: `bit[0]=UCAST, [1]=MCAST, [2]=BCAST, [3]=CTRL, [4]=BEACON, [5]=MYBEACON,
    /// [7]=PROMISC, [9]=PROBEREQ`, etc.). Writing `0x0f` clears BEACON/PROMISC/PROBEREQ!
    pub const WMAC_RXPCU_RFF_RX_FILTER_OFF: u32 = 0x0c068;
    pub const WMAC_RXPCU_RFF_RX_FILTER2_OFF: u32 = 0x0c06c;
    /// Stock `whal_recv_set_rx_filter` (`0x4b5105f0`) promiscuous + management + control mask (legacy).
    pub const RXPCU_RFF_RX_FILTER_PROMISC_MGMT: u32 = 0x6012_e6bf;
    /// RFF accepts unicast, multicast, broadcast, beacons and probe requests.
    /// Bit 7 is PROBE_REQ. PROMISC is controlled separately by MCMN.
    pub const RXPCU_RFF_RX_FILTER_MGMT_SAFE: u32 = 0x6012_e2b7;
    pub const RXPCU_RFF_RX_FILTER2_DEFAULT: u32 = 0x0000_4d00;
    /// Stock `whal_recv_set_filter_pass_mask` (`0x4b19e554..0x4b19e734`) & `whal_recv_set_rx_filter`
    /// (`0x4b19e098..0x4b19e0ec`) `MD`/`MO` drop masks (`+0x0c524..+0x0c534`, polarity `1 = DROP`,
    /// `0 = PASS` via `sub(#-1, mask)`!):
    /// - `0xffff_0000`: PASS all 16 MGMT subtypes (`bits[15:0]=0`), DROP all 16 CTRL subtypes (`bits[31:16]=1`).
    /// - `0xffff_ffff`: DROP all `MD`/`MO` DATA subtypes (my-BSS `FP` DATA is unaffected!).
    pub const RXPCU_FILTER_DROP_MASK_MGMT_ONLY: u32 = 0xffff_0000;
    pub const RXPCU_FILTER_DROP_MASK_DROP_ALL: u32 = 0xffff_ffff;
    /// Stock `whal_reset` (`0x4b1c0a00..0x4b1c0ab0`) & `whal_recv` (`0x4b19e734..0x4b19e86c`) RXPCU enables.
    pub const WMAC_RXPCU_CFG_08C_OFF: u32 = 0x0c08c;
    pub const WMAC_RXPCU_CFG_0B8_OFF: u32 = 0x0c0b8;
    pub const WMAC_RXPCU_CFG_0C8_OFF: u32 = 0x0c0c8;
    pub const WMAC_RXPCU_CFG_25C_OFF: u32 = 0x0c25c;
    pub const WMAC_RXPCU_CFG_264_OFF: u32 = 0x0c264;
    /// `WMAC + 0x0c2a4/+0x0c2a8`: global `RXPCU` PHY-error mask 0/1 (`0x4b19e860..0x4b19e86c`).
    pub const WMAC_RXPCU_PHY_ERR_MASK0_OFF: u32 = 0x0c2a4;
    pub const WMAC_RXPCU_PHY_ERR_MASK1_OFF: u32 = 0x0c2a8;
    /// `WMAC + 0x0c2c0[23:0]` (`CNT_1`, masks at `+0x0c2c4/+0x0c2c8`): hardware `RXPCU` PHY-error counter
    /// (`wal_rx_recovery_control.c 0x4b1e9784..0x4b1e9868`).
    pub const WMAC_RXPCU_PHY_ERR_CNT1_OFF: u32 = 0x0c2c0;
    pub const WMAC_RXPCU_PHY_ERR_CNT1_MASK0_OFF: u32 = 0x0c2c4;
    pub const WMAC_RXPCU_PHY_ERR_CNT1_MASK1_OFF: u32 = 0x0c2c8;
    /// `WMAC + 0x0c510`: hardware `RXPCU` SFM/MPDU drop counter (`wal_rx_recovery_control.c 0x4b1e9cc0`).
    pub const WMAC_RXPCU_SFM_MPDU_DROP_CNT_OFF: u32 = 0x0c510;
    /// `WMAC + 0x0c524..+0x0c534` (5 dwords = `0xffff_ffff`): `RXPCU` RFF subtype pass masks (`whal_reset 0x4b1c0a00..34`).
    pub const WMAC_RXPCU_FILTER_PASS_MASK0_OFF: u32 = 0x0c524;
    /// `WMAC + 0x150a8`: FW-ring `RXPCU` packet-type enable control (`(cur & 0x7) | 0x8`, `0x4b19e800..14`).
    pub const WMAC_RXPCU_FW_CTRL_150A8_OFF: u32 = 0x150a8;
    /// `WMAC + 0x0c038`: RXPCU RX abort/mask 0 (`= 0` in `startPcuReceive` `0x4b19dab0`).
    pub const WMAC_RXPCU_RX_ABORT0_OFF: u32 = 0x0c038;
    pub const WMAC_RXPCU_RX_STAT_OFF: u32 = 0x0c150;
    /// `WMAC + 0x0c284`: RXPCU RX/MIB clock-control (`(cur & 0xff07) | (1 << 3)` at `0x4b1c0204`).
    pub const WMAC_RXPCU_CLK_CTRL_OFF: u32 = 0x0c284;
    /// True Hawkeye `TXPCU_R1_DEBUG_RX_MESSAGE_COUNT 0/1/2` (`whal_recv.c` `0x4b19db78..0x4b19dba8`).
    pub const WMAC_RXPCU_FSM_STATUS0_OFF: u32 = 0x11074;
    pub const WMAC_RXPCU_FSM_STATUS1_OFF: u32 = 0x11078;
    pub const WMAC_RXPCU_FSM_STATUS2_OFF: u32 = 0x1107c;
    /// `WMAC + 0x0d138`: `RXPCU_R1_DEBUG_RX_MESSAGE_COUNT0` (`whal_recv.c` `0x4b19db98`).
    pub const WMAC_RXPCU_DEBUG_RX_MSG_CNT0_OFF: u32 = 0x0d138;
    /// `WMAC + 0x0d0b4`: `RXPCU_R1` pipeline debug stat 0 (`whal_recv.c` `0x4b19c6d0`).
    pub const WMAC_RXPCU_DEBUG_STAT0_OFF: u32 = 0x0d0b4;
    /// `WMAC + 0x0d15c` / `+0x0d160`: `RXPCU_R1` 16-bit hardware MPDU / FCS-err counters (`0x4b1e7a90..aa8`).
    pub const WMAC_RXPCU_MPDU_CNT_OFF: u32 = 0x0d15c;
    pub const WMAC_RXPCU_FCS_ERR_CNT_OFF: u32 = 0x0d160;
    /// `WMAC + 0x2a110`: Hawkeye `PCU_CYCLE_COUNT` (1 MHz timer tracking `+0x2c538`, `0x4b1a3274`).
    pub const WMAC_MIB_RX_FRAME_CNT_OFF: u32 = 0x2a110;
    /// `WMAC + 0x2c50c`: MIB filter/enable (`= 0x0000_0003` at `0x4b1a261c..0x4b1a2650`).
    pub const WMAC_MIB_MODE_CFG_OFF: u32 = 0x2c50c;
    /// `WMAC + 0x2c51c`: MIB counter mode (`= 0x0000_00c1` at `0x4b1c0140..0x4b1c017c`).
    pub const WMAC_MIB_CFG_OFF: u32 = 0x2c51c;
    /// `WMAC + 0x2c520`: Hawkeye `RX_CLEAR_PRI20_COUNT` (primary 20 MHz CCA clear cycles at 1.00 MHz, `0x4b1a3264`).
    pub const WMAC_MIB_RX_CLEAR_CNT_OFF: u32 = 0x2c520;
    /// `WMAC + 0x0c150`: True Hawkeye `RXPCU_RX_FRAME_COUNT` (`whal_mib_get_cycle_counts 0x4b1a32e4`,
    /// struct `+0x0c`; `+0x2c524` is `RX_CLEAR_EXT20_COUNT` at `0x4b1a3284`).
    pub const WMAC_MIB_RX_FRAME_CNT_TRUE_OFF: u32 = 0x0c150;
    /// `WMAC + 0x2c524`: Hawkeye `RX_CLEAR_EXT20_COUNT` (secondary 20 MHz CCA clear, `0x4b1a3284`).
    pub const WMAC_MIB_RX_CLEAR_EXT20_OFF: u32 = 0x2c524;
    /// `WMAC + 0x2c528`: Hawkeye `TX_FRAME_COUNT` (`0x4b1a32ac`).
    pub const WMAC_MIB_TX_FRAME_CNT_OFF: u32 = 0x2c528;
    /// `WMAC + 0x2c538`: Hawkeye `CYCLE_COUNT` (total 1.00 MHz WMAC clock ticks, `0x4b1a32c8`, `0x4b27ec34`).
    pub const WMAC_MIB_CYCLE_CNT_OFF: u32 = 0x2c538;
    /// `WMAC + 0x2c53c`: Hawkeye `MY_BSS_RX_CYCLE_COUNT` (`0x4b1a32d4`).
    pub const WMAC_MIB_MY_BSS_RX_CNT_OFF: u32 = 0x2c53c;
    /// `WMAC + 0x2c550`: MIB timer enable (`(cur & 0xc000_03fe) | 1` at `0x4b1c0154..0x4b1c0170`).
    pub const WMAC_MIB_TIMER_CTRL_OFF: u32 = 0x2c550;
    /// `WMAC + 0x2c57c`: `HWSCH_R2_MIB_CONTROL` (`(cur & 0x0e) | 1` -> `bit[0] = 1` enables
    /// `cycle_count`, `rx_clear_count`, `rx_frame_count` at `0x4b1c0184..0x4b1c0198`).
    pub const WMAC_MIB_CTRL_OFF: u32 = 0x2c57c;
    /// `WMAC + 0x2c58c`: MIB bank enable (`|= (1 << 2)` at `0x4b1c01e8..0x4b1c01f0`).
    pub const WMAC_MIB_BANK_EN_OFF: u32 = 0x2c58c;
    pub const WMAC_SFM_R0_AVAIL_BUFS_OFF: u32 = 0x330c0;
    /// Stock Hawkeye WMAC core clock frequency in MHz (`0x140` = 320 MHz, `0x4b1bdde0`).
    pub const WMAC_CORE_CLK_MHZ_DEFAULT: u32 = 0x0000_0140;

    /// Create an `RxPcuController` bound to `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical base address of `MAC_RXPCU_REG`.
    pub const fn phys_base(&self) -> u32 {
        WmacSubBlock::Rxpcu.phys_base(self.mac)
    }

    /// Physical address of an `RXPCU` register at `offset`.
    pub const fn reg(&self, offset: u32) -> u32 {
        self.phys_base() + offset
    }

    /// Physical address of `MCMN+0x1054` (`MAC_ACTIVE_CTRL`) for this LMAC.
    pub const fn mcmn_active_reg(&self) -> u32 {
        WmacSubBlock::Mcmn.phys_base(self.mac) + Self::MCMN_MAC_ACTIVE_CTRL
    }

    /// Physical address of `WMAC + offset`.
    pub const fn wmac_reg(&self, wmac_offset: u32) -> u32 {
        self.mac.phys_base() + wmac_offset
    }

    /// MCMN owns the primary receive address and BSSID. Preserve the upper
    /// control fields when replacing their 48-bit address portions.
    pub fn set_mac_and_bssid<IO: RegIo>(&self, io: &mut IO, sta_mac: [u8; 6], bssid: [u8; 6]) {
        let (mac_lo, mac_hi) = pack_mac_addr_lo_hi(sta_mac);
        let (bssid_lo, bssid_hi) = pack_mac_addr_lo_hi(bssid);
        io.write32(self.wmac_reg(Self::WMAC_MCMN_STA_LO_OFF), mac_lo);
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MCMN_STA_HI_OFF),
            0x000f_0000,
            mac_hi,
        );
        io.write32(self.wmac_reg(Self::WMAC_MCMN_BSSID_LO_OFF), bssid_lo);
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MCMN_BSSID_HI_OFF),
            0x5fff_0000,
            bssid_hi,
        );
        io.write32(self.wmac_reg(Self::WMAC_RXPCU_ADDR4_MASK_LO_OFF), u32::MAX);
        io.write32_barrier(self.wmac_reg(Self::WMAC_RXPCU_ADDR4_MASK_HI_OFF), 0xffff);
    }

    /// Set STA_AP on the primary address used for hardware ACK generation.
    pub fn set_ap_mode<IO: RegIo>(&self, io: &mut IO, enabled: bool) {
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MCMN_STA_HI_OFF),
            !Self::MCMN_STA_AP,
            u32::from(enabled) << 16,
        );
    }

    /// Program the 8 `RXPCU` 802.11 frame-type RX filter masks (`+0x0038..+0x0054`).
    pub fn set_rx_filters<IO: RegIo>(&self, io: &mut IO, filters: &[u32; 8]) {
        let mut i = 0usize;
        while i < 8 {
            io.write32(self.reg(Self::RX_FILTER_CTRL0 + (i as u32) * 4), filters[i]);
            i += 1;
        }
        io.barrier();
    }

    /// Enable hardware self-gen ACK / BlockAck / CTS responses & NAV/CCA (`+0x0094/+0x00b8/+0x00c8`).
    pub fn enable_selfgen_ack_ba_cts<IO: RegIo>(
        &self,
        io: &mut IO,
        ctrl0: u32,
        ctrl1: u32,
        ctrl2: u32,
    ) {
        io.write32(self.reg(Self::SELFGEN_RESPONSE_CTRL0), ctrl0);
        io.write32(self.reg(Self::SELFGEN_RESPONSE_CTRL1), ctrl1);
        io.write32_barrier(self.reg(Self::SELFGEN_RESPONSE_CTRL2), ctrl2);
    }

    /// Enable `RXPCU` PHY RX path, configure TBTT framing, and mark `MCMN+0x1054` active.
    pub fn enable_rx<IO: RegIo>(&self, io: &mut IO, enable: bool, chain_mask: u8) {
        let en_val = if enable { 1 } else { 0 };
        io.write32(self.reg(Self::TSF_TBTT_CFG), Self::TSF_TBTT_CFG_DEFAULT);
        io.write32(self.reg(Self::RX_CHAIN_EN), u32::from(chain_mask & 0x0f));
        io.write32(self.reg(Self::PHY_RX_ENABLE), en_val);
        io.write32_barrier(self.mcmn_active_reg(), en_val);
    }

    /// Unpause `RXPCU` (`WMAC + 0x15000 bit[15] = 0`), enable `RXPCU -> RXDMA` TLV masks
    /// (`+0x15060 = 0x0100_9249`, `+0x15064 = 0x0924_9249`), and program `+0x0c088 = 0x0400_2100`
    /// so received 802.11 Management frames flow into `RXDMA0 FW_DEST` (`0x4b1e6ae8`).
    pub fn enable_ota_mgmt_rx<IO: RegIo>(&self, io: &mut IO, chain_mask: u8) {
        io.rmw_keep(self.wmac_reg(Self::RXPCU_PAUSE_WMAC_OFF), !(1u32 << 15), 0);
        io.write32(
            self.wmac_reg(Self::RXPCU_TLV_EN0_WMAC_OFF),
            Self::RXPCU_TLV_EN0_DEFAULT,
        );
        io.write32(
            self.wmac_reg(Self::RXPCU_TLV_EN1_WMAC_OFF),
            Self::RXPCU_TLV_EN1_DEFAULT,
        );
        io.write32(
            self.reg(Self::MGMT_FRAME_CTRL),
            Self::MGMT_FRAME_CTRL_DEFAULT,
        );
        self.enable_rx(io, true, chain_mask);
    }

    /// NSS-safe passive management RX enable (`docs/ipq8074-safe-rx-tx-re.md` Sec 2.2 & Sec 4):
    /// - Configures `AMPI` PHY-to-MAC bridge (`WMAC + 0x12000 = 0x19` 5G / `0x1e` 2.4G, `+0x12004 = 0xffff_ffff`).
    /// - Enables `MCMN` global RX pipe (`WMAC + 0x09224 |= (1 << 1)`, `WMAC + 0x09248 = (cur & 0x1bdb) | 0x0424`).
    /// - Programs ONLY the FW-owned (`ring_id == 1` = `LOCAL_PKT`/`FW_DEST`) TLV & subtype routing
    ///   registers (`+0x15004`, `+0x15064 = 0xbf`, `+0x15098 = 0x0924_9249`, `+0x1509c = 0x0000_9249`,
    ///   `+0x150a0/a4/94 = 0`, `+0x150ac = 0xbf`, `+0x150b0 = 0`), leaving host/`nss-wifi-drv`-owned
    ///   `+0x15060` and `+0x15074..+0x15090` 100% untouched!
    /// - Programs `+0x0c088 = 0x0400_2100`, unpauses `RXPCU` (`+0x15000 bit[15] = 0`), and enables RX.
    ///
    /// MUST ONLY be called AFTER `WMI_VDEV_START_REQUEST_CMDID` + `WMI_VDEV_UP_CMDID`.
    pub fn enable_nss_safe_fw_mgmt_rx<IO: RegIo>(&self, io: &mut IO, chain_mask: u8) {
        // 1. Configure AMPI PHY-to-MAC bridge (`SLOT_SIFS` + all lanes enabled + `AMPI + 0x08 bit[1]=1`
        //    from `whal_reset 0x4b1c0d14..0x4b1c0d2c`, and arm `TXPCU + 0x0d18 = 0xffff` from `0x4b1bdf18` /
        //    `0x4b1aa2b0` so `WMAC + 0x0fd1c` latches M3 `PHY_ON_ACK`/`PHY_OFF_ACK`; zero TX PA!).
        let ampi_base = WmacSubBlock::Ampi.phys_base(self.mac);
        let ampi_slot_sifs = match self.mac {
            // IPQ8074 hardwires `WMAC2` (`0x0cb0_0000`, DOMAIN_B) to 2.4 GHz `PHYB`,
            // while `WMAC0` (`PHYA0`) and `WMAC1` (`PHYA1`) are 5 GHz (`0x4b190508..0x4b19057c`).
            WmacId::Wmac2 => TxPcuController::AMPI_SLOT_SIFS_2G,
            WmacId::Wmac0 | WmacId::Wmac1 => TxPcuController::AMPI_SLOT_SIFS_5G,
        };
        io.write32(
            ampi_base + TxPcuController::AMPI_PHY_IF_ENABLE,
            ampi_slot_sifs,
        );
        io.write32(ampi_base + TxPcuController::AMPI_LANE_MASK, 0xffff_ffff);
        io.rmw_keep(
            self.wmac_reg(Self::AMPI_CTRL_WMAC_OFF),
            0x0003_ffed,
            1u32 << 1,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_TXPCU_PHY_EVT_CTRL_OFF),
            0x0000_ffff,
        );

        // 2. Enable MCMN RX path & clear stale MCMN/AMPI interrupt latches (`0x4b19e28c`,
        //    `0x4b19b138..6c`, `0x4b1bde50..60`, `0x4b1be118..6c`, `0x4b19e108..1c`).
        io.write32(self.wmac_reg(0x0926c), 0xffff_ffff);
        io.write32(self.wmac_reg(0x09278), 0xffff_ffff);
        io.write32(self.wmac_reg(0x0927c), 0xffff_ffff);
        io.write32(self.wmac_reg(0x0925c), 0x0000_0003);
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MCMN_CFG_9230_OFF),
            0x0000_ffff,
            0xc000_0000,
        );
        io.rmw_keep(
            self.wmac_reg(Self::MCMN_RX_ENABLE_WMAC_OFF),
            !(1u32 << 1),
            1u32 << 1,
        );
        io.rmw_keep(
            self.wmac_reg(Self::MCMN_RX_PIPE_EN_WMAC_OFF),
            Self::MCMN_RX_PIPE_KEEP_MASK,
            Self::MCMN_RX_PIPE_SET_BITS,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MCMN_PROMISC_928C_OFF),
            0x0000_000b,
            0x0000_0004,
        );

        // 2b. Execute exact stock `whal_rx_pcu_flush` (`0x4b19c898..0x4b19ca88`) BEFORE re-arming
        //     `RXOLE`/`RXDMA0`/`RXPCU`: warm `q6wcss` `unbind`/`bind` does NOT hardware-reset `WMAC2`,
        //     so any sticky `PMI_ERROR_STATUS` (`+0x0d194`) wedges `RXPCU` until flushed via `+0x0c46c`!
        //     Strictly FW-owned `RXDMA0` (`+0x063c8`), NEVER host/NSS `RXDMA1` (`+0x363c8`).
        let phy_on_pre = self.wmac_reg(Self::MACTX_PHY_ON_CTRL_WMAC_OFF);
        let flush_reg = self.wmac_reg(Self::WMAC_RXPCU_FLUSH_CTRL_OFF);
        let mcmn_flush_stat = self.wmac_reg(Self::WMAC_MCMN_FLUSH_STAT_904C_OFF);
        io.rmw_keep(phy_on_pre, 0x0000_001d, 0x0000_0002);
        io.rmw_keep(self.wmac_reg(0x063c8), 0x0000_0001, 0);
        io.rmw_keep(flush_reg, 0x0006_ffff, 1u32 << 16);
        let mut flush_polls = 0u32;
        while flush_polls < 200 {
            let f_done = (io.read32(flush_reg) & (1u32 << 17)) != 0;
            let m_done = (io.read32(mcmn_flush_stat) & (1u32 << 7)) != 0;
            if f_done && m_done {
                break;
            }
            flush_polls += 1;
        }
        // Exact stock `whal_rx_pcu_flush` (`0x4b19ca40..0x4b19ca64`): restore `WMAC + 0x063c8 bit[1] = 1`
        // (`RXDMA0` mode = 2) BEFORE clearing `RXPCU` flush bit[16], so `RXDMA0` never stays wedged!
        io.rmw_keep(self.wmac_reg(0x063c8), 0x0000_0001, 0x0000_0002);
        io.rmw_keep(flush_reg, 0x0006_ffff, 0);

        // 3. Configure FW-owned (`LOCAL_PKT`/`FW_DEST`, `ring_id == 1`) RXOLE routing, TLV enable,
        //    and WDOG registers (`wal_rx_setup 0x4b1e6448`, `whal_recv_set_filters 0x4b19e7a8..0x4b19f3cc`,
        //    `whal_reset 0x4b1bfc48..0x4b1bfd54`, `0x4b1c09a8..0x4b1c09bc`).
        //    CRITICAL (`0.4rx9v` + `0.4rx10g`):
        // Reset each RXOLE buffer source to no-buffer and its destination to WBM.
        //    - Then route ONLY 802.11 Management (`FP | MD | MO`, subtypes `0..15`) to FW `ring_id == 1`
        //      (`+0x15098 = 0x3fff_ffff`, `+0x1509c = 0x0103_ffff`, `+0x150ac = 0x2fc5_f8bf`,
        //      `+0x15010..1c = 0x1555_5555`/`0x15`, `+0x150b8..c4 = 0x1555_5555`/`0x15`).
        //    - Host/NSS `+0x15060` and `+0x15074..+0x15090` stay 100% untouched!
        io.rmw_keep(
            self.wmac_reg(Self::RXPCU_LOCAL_TLV_CFG_WMAC_OFF),
            0x00ff_f03f,
            0,
        );
        io.write32(
            self.wmac_reg(Self::RXPCU_TLV_EN1_WMAC_OFF),
            Self::RXPCU_TLV_EN1_FW_LOCAL,
        );
        io.write32(
            self.wmac_reg(Self::RXPCU_FW_MGMT_FILTER0_WMAC_OFF),
            Self::RXPCU_FW_MGMT_ROUTE_LO,
        );
        io.write32(
            self.wmac_reg(Self::RXPCU_FW_MGMT_FILTER1_WMAC_OFF),
            Self::RXPCU_FW_MGMT_ROUTE_HI,
        );
        io.write32(self.wmac_reg(Self::RXPCU_FW_CTRL_FILTER_WMAC_OFF), 0);
        io.write32(self.wmac_reg(Self::RXPCU_FW_DATA_FILTER_WMAC_OFF), 0);
        io.write32(self.wmac_reg(Self::RXPCU_FW_DATA_FILTER_HI_WMAC_OFF), 0);
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_FW_CTRL_150A8_OFF),
            0x0000_0007,
            0x0000_0008,
        );
        io.write32(
            self.wmac_reg(Self::RXPCU_FW_RING_TLV_EN0_WMAC_OFF),
            Self::RXPCU_FW_RING_TLV_EN0_FP_MD_MO,
        );
        io.write32(self.wmac_reg(Self::RXPCU_FW_RING_TLV_EN1_WMAC_OFF), 0);
        let mut rxole_idx = 0u32;
        while rxole_idx < Self::RXOLE_RING_SEL_DWORDS {
            io.write32(
                self.wmac_reg(Self::WMAC_RXOLE_RING_SEL_BASE_OFF + rxole_idx * 4),
                0xffff_ffff,
            );
            io.write32(
                self.wmac_reg(Self::WMAC_RXOLE_BUF_SEL_BASE_OFF + rxole_idx * 4),
                0,
            );
            rxole_idx += 1;
        }
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_RING_SEL0_OFF),
            Self::RXOLE_MGMT_RING_FW_WORD,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_BUF_SEL0_OFF),
            Self::RXOLE_MGMT_BUF_FW_WORD,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_RING_SEL1_OFF),
            Self::RXOLE_MGMT_RING_FW_WORD,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_BUF_SEL1_OFF),
            Self::RXOLE_MGMT_BUF_FW_WORD,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_RING_SEL2_OFF),
            Self::RXOLE_MGMT_RING_FW_WORD,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_BUF_SEL2_OFF),
            Self::RXOLE_MGMT_BUF_FW_WORD,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_RING_SEL3_OFF),
            Self::RXOLE_MGMT_RING_FW_TAIL,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXOLE_MGMT_BUF_SEL3_OFF),
            Self::RXOLE_MGMT_BUF_FW_TAIL,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXOLE_CFG_15108_OFF),
            0x007f_0037,
            0,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXOLE_WDOG_LIMIT_OFF),
            0xffff_0000,
            0x0000_6590,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXOLE_CFG_15124_OFF),
            0x0000_036f,
            0,
        );
        io.write32(self.wmac_reg(Self::WMAC_RXOLE_IRQ_CLR0_OFF), 0xffff_ffff);
        io.write32(self.wmac_reg(Self::WMAC_RXOLE_IRQ_CLR1_OFF), 0xffff_ffff);

        // Clear unused secondary address slots only. RX is enabled after
        // WMI_VDEV_UP has populated the primary address in MCMN.
        io.write32(self.reg(Self::RX_FILTER_CTRL0), 0);
        io.rmw_keep(self.reg(Self::RX_FILTER_CTRL1), 0x8000_0000, 0);
        io.write32(self.reg(Self::RX_FILTER_CTRL2), 0);
        io.rmw_keep(self.reg(Self::RX_FILTER_CTRL3), 0x8000_0000, 0);
        io.write32(self.reg(Self::RX_FILTER_CTRL4), 0);
        io.rmw_keep(self.reg(Self::RX_FILTER_CTRL5), 0x8000_0000, 0);

        // 5. Unpause RXPCU, configure mgmt frame control, enable FW-owned RXDMA0 & stock `whal_init`/
        //    `whal_reset`/`whal_recv` RXPCU controls, then run exact stock `startPcuReceive`
        //    (`0x4b19cd20..0x4b19cf00`) on `WMAC + 0x0a220`.
        let _ = chain_mask;
        io.rmw_keep(self.wmac_reg(Self::RXPCU_PAUSE_WMAC_OFF), !(1u32 << 15), 0);
        // Stock `whal_reset` (`0x4b1c0a68..78`) & `whal_recv` (`0x4b19e1ac..d0`): preserve `bits[1:0]`
        // of `WMAC + 0x0c088` while programming `0x0400_2100`.
        io.rmw_keep(
            self.reg(Self::MGMT_FRAME_CTRL),
            0x0000_0003,
            Self::MGMT_FRAME_CTRL_DEFAULT,
        );
        io.write32(self.reg(Self::TSF_TBTT_CFG), Self::TSF_TBTT_CFG_DEFAULT);
        // Stock `whal_reset` (`0x4b1bfc38..40`, `0x4b1c0494`, `0x4b1c0a3c`), `whal_recv_enable`
        // (`0x4b19e21c..54`, strictly FW-owned `RXDMA0`, NEVER host/NSS `RXDMA1`), & `startPcuReceive`
        // (`0x4b19dbb0(pdev, 1)` `0x4b19dc0c`): program RXDMA0 WDOG limit (`0x5dc0`), enable
        // `RXDMA0 +0x03e8 bit[0]=1`, `+0x03c8 = 2`, clear `RXDMA0 + 0x0438 bit[0]` (`&= 0x3e`) to
        // unpause RXDMA0, and enable `RXDMA0 + 0x0414/+0x0484 = 0xffff_ffff`.
        io.write32(
            self.wmac_reg(Self::WMAC_RXDMA0_THRESH_6190_OFF),
            0x0000_4e20,
        );
        io.write32(self.wmac_reg(Self::WMAC_RXDMA0_WDOG_LIMIT_OFF), 0x0000_5dc0);
        if (io.read32(self.wmac_reg(0x06434)) & 0x0000_007f) == 0 {
            io.rmw_keep(self.wmac_reg(0x06434), !0x0000_007f, 0x0000_007f);
        }
        io.rmw_keep(self.wmac_reg(0x063e8), 0x0000_00fe, 0x0000_0001);
        io.write32(self.wmac_reg(0x063c8), 0x0000_0002);
        io.write32(self.wmac_reg(0x06414), 0xffff_ffff);
        io.write32(self.wmac_reg(0x06484), 0xffff_ffff);
        io.rmw_keep(self.wmac_reg(0x06438), 0x0000_003e, 0);

        // Accept management frames and my-BSS traffic through RFF.
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_MCAST_FILTER0_OFF),
            0xffff_ffff,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_MCAST_FILTER1_OFF),
            0xffff_ffff,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_RFF_RX_FILTER_OFF),
            0x1fe0_0000,
            Self::RXPCU_RFF_RX_FILTER_MGMT_SAFE,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_RFF_RX_FILTER2_OFF),
            0x000f_ff00,
            Self::RXPCU_RFF_RX_FILTER2_DEFAULT,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_FILTER_PASS_MASK0_OFF),
            Self::RXPCU_FILTER_DROP_MASK_MGMT_ONLY,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_FILTER_PASS_MASK0_OFF + 4),
            Self::RXPCU_FILTER_DROP_MASK_DROP_ALL,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_FILTER_PASS_MASK0_OFF + 8),
            Self::RXPCU_FILTER_DROP_MASK_MGMT_ONLY,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_FILTER_PASS_MASK0_OFF + 12),
            Self::RXPCU_FILTER_DROP_MASK_DROP_ALL,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_FILTER_PASS_MASK0_OFF + 16),
            Self::RXPCU_FILTER_DROP_MASK_DROP_ALL,
        );
        // Stock `whal_reset` (`0x4b1bfc68..74`, `0x4b1bfcd8..f8`): program `RXPCU_WDOG_LIMIT = 0x7530`
        // (`30,000`) and enable `WMAC + 0x0c518` (`bit[3]=1` then `bit[0]=1`).
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_WDOG_LIMIT_OFF),
            0xffff_0000,
            0x0000_7530,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CORE_EN_518_OFF),
            0x0000_0007,
            1u32 << 3,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CORE_EN_518_OFF),
            0x0000_000e,
            1u32 << 0,
        );
        // Stock `whal_init` (`0x4b1be17c..0x4b1be24c`) + `whal_reset` (`0x4b1c0870..a8`, `0x4b1c0a44..b0`)
        // + `whal_recv` (`0x4b19e320..78`, `0x4b19e734..48`).
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_0C8_OFF),
            0xffdf_8030,
            0x0000_5200,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_0C8_OFF),
            0xffcf_7e00,
            0x0010_8030,
        );
        io.write32(self.wmac_reg(Self::WMAC_RXPCU_CFG_0C4_OFF), 0x0003_2010);
        io.write32(self.wmac_reg(Self::WMAC_RXPCU_CFG_08C_OFF), 0xff00_0000);
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_0B8_OFF),
            0x3bff_ffff,
            1u32 << 26,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_0E0_OFF),
            0x0003_fc00,
            (1u32 << 30) | (1u32 << 24) | 0x0000_0005,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_258_OFF),
            0xe000_0001,
            (1u32 << 28) | (1u32 << 1),
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_25C_OFF),
            0x00c0_0000,
            0x0000_1496,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_264_OFF),
            0x057f_ff00,
            0x9000_0000,
        );
        io.write32(self.wmac_reg(0x0c1b4), 0xffff_ffff);
        io.write32(self.wmac_reg(0x0c324), 0xffff_ffff);
        io.write32(self.wmac_reg(0x1511c), 0xffff_ffff);
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CFG_094_OFF),
            0x0000_ff0f,
            0x5000_0008,
        );
        io.write32(self.wmac_reg(0x0c0a4), 0x0000_0177);
        io.write32(self.wmac_reg(0x0c0a8), 0x0000_0177);
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_PHY_ERR_MASK0_OFF),
            0xffff_ffff,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_PHY_ERR_MASK1_OFF),
            0xffff_ffff,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_PHY_ERR_CNT1_MASK0_OFF),
            0xffff_ffff,
        );
        io.write32(
            self.wmac_reg(Self::WMAC_RXPCU_PHY_ERR_CNT1_MASK1_OFF),
            0xffff_ffff,
        );
        io.write32(self.wmac_reg(Self::WMAC_RXPCU_PHY_ERR_CNT1_OFF), 0);
        self.restart_pcu_receive(io);
    }

    /// Repeat the PHY_OFF/PHY_ON handshake without reprogramming RX filters or counters.
    pub fn restart_pcu_receive<IO: RegIo>(&self, io: &mut IO) {
        let phy_on_reg = self.wmac_reg(Self::MACTX_PHY_ON_CTRL_WMAC_OFF);
        let phy_stat_reg = self.wmac_reg(Self::MCMN_PHY_ON_STATUS_WMAC_OFF);
        let fsm0_reg = self.wmac_reg(Self::WMAC_RXPCU_FSM_STATUS0_OFF);
        let rx_ready_reg = self.wmac_reg(Self::WMAC_RX_READY_STATUS_OFF);

        // Stock `startPcuReceive` (`0x4b19ce04..0x4b19cf00`) ONLY transmits the `MACTX_PHY_ON`
        // (`0x2c`) AMPI TLV on a `1 -> 0` edge of `WMAC + 0x0a220 bit[3]` (`PHY_OFF -> PHY_ON`),
        // and stock `StopPcuReceive` (`0x4b19d150..0x4b19d1a8`) waits for M3's `PHY_OFF_ACK`
        // (`WMAC + 0x11074[15:8]` increment AND `WMAC + 0x0fd1c bit[1] == 1`) before clearing `bit[3]`!
        // Always pulse `PHY_OFF (0x0a)` when `bit[3] == 0` so warm `q6wcss` reloads cleanly resync
        // `WMAC2` with freshly booted `PHYB` M3 instead of leaving stale `PMI_ERROR_STATUS` active!
        let init_on = io.read32(phy_on_reg);
        if (init_on & (1 << 3)) == 0 {
            let off_cnt_before = (io.read32(fsm0_reg) >> 8) & 0x0000_00ff;
            io.write32_barrier(phy_on_reg, (init_on & 0x0000_0015) | 0x0000_000a);
            let mut off_polls = 0u32;
            while off_polls < 4_000 {
                let off_cnt_now = (io.read32(fsm0_reg) >> 8) & 0x0000_00ff;
                let off_ack = (io.read32(rx_ready_reg) >> 1) & 1;
                if off_cnt_now != off_cnt_before && off_ack != 0 {
                    break;
                }
                off_polls += 1;
            }
            let mut mcmn_polls = 0u32;
            while mcmn_polls < 64 {
                if (io.read32(phy_stat_reg) & 0x0000_0300) == 0x0000_0300 {
                    break;
                }
                mcmn_polls += 1;
            }
        }

        let cur_on = io.read32(phy_on_reg);
        io.write32_barrier(phy_on_reg, cur_on & 0x0000_001d);

        let cur_on2 = io.read32(phy_on_reg);
        let was_phy_off = (cur_on2 & (1 << 3)) != 0;
        let fsm_before = io.read32(fsm0_reg) & 0x0000_00ff;
        io.write32_barrier(phy_on_reg, cur_on2 & 0x0000_0017);

        if was_phy_off || ((io.read32(rx_ready_reg) >> 3) & 1) == 0 {
            let mut polls = 0u32;
            while polls < 4_000 {
                let fsm_now = io.read32(fsm0_reg) & 0x0000_00ff;
                let ready = (io.read32(rx_ready_reg) >> 3) & 1;
                if fsm_now != fsm_before && ready != 0 {
                    break;
                }
                polls += 1;
            }
        }
    }

    /// Select host SW buffers and RXDMA2REO for associated data frames.
    /// Enable the source last and disable it first during teardown.
    pub fn set_rxole_fp_data_routing<IO: RegIo>(&self, io: &mut IO, enable_fp_data: bool) {
        let source = self.wmac_reg(Self::WMAC_RXOLE_DATA_RING_SEL_OFF);
        let destination = self.wmac_reg(Self::WMAC_RXOLE_DATA_BUF_SEL_OFF);
        if enable_fp_data {
            io.write32_barrier(destination, Self::RXOLE_DATA_BUF_HOST_REO);
            io.write32_barrier(source, Self::RXOLE_DATA_RING_FP_REO);
        } else {
            io.write32_barrier(source, Self::RXOLE_DATA_RING_DROP_ALL);
            io.write32_barrier(destination, 0);
        }
    }

    pub fn read_rxole_fp_data_routing_enabled<IO: RegIo>(&self, io: &IO) -> bool {
        let source = io.read32(self.wmac_reg(Self::WMAC_RXOLE_DATA_RING_SEL_OFF));
        let destination = io.read32(self.wmac_reg(Self::WMAC_RXOLE_DATA_BUF_SEL_OFF));
        (source & Self::RXOLE_FP_DATA_SLOT_MASK) == 0x2082
            && (destination & Self::RXOLE_FP_DATA_SLOT_MASK) == Self::RXOLE_DATA_BUF_HOST_REO
    }

    /// Execute stock `StopPcuReceive` (`0x4b19d150..0x4b19d1a8`) on `WLAN_MODE_OFF` / warm
    /// shutdown: asserts `WMAC + 0x0a220` (`MACTX_PHY_ON_CTRL`) `bit[3] = 1` (`0x0a`) so WMAC
    /// sends `MACTX_PHY_OFF` (`0x2B`) over AMPI to Cortex-M3 (cleanly disabling RX/IRQ 32 and
    /// clearing `CF_ACTIVE`), then waits bounded for `PHY_OFF_ACK` (`WMAC + 0x0fd1c bit[1]`).
    pub fn stop_pcu_receive<IO: RegIo>(&self, io: &mut IO) {
        let phy_on_reg = self.wmac_reg(Self::MACTX_PHY_ON_CTRL_WMAC_OFF);
        let fsm0_reg = self.wmac_reg(Self::WMAC_RXPCU_FSM_STATUS0_OFF);
        let rx_ready_reg = self.wmac_reg(Self::WMAC_RX_READY_STATUS_OFF);

        let cur = io.read32(phy_on_reg);
        let off_cnt_before = (io.read32(fsm0_reg) >> 8) & 0x0000_00ff;
        io.write32_barrier(phy_on_reg, (cur & 0x0000_0015) | 0x0000_000a);

        let mut polls = 0u32;
        while polls < 4_000 {
            let off_cnt_now = (io.read32(fsm0_reg) >> 8) & 0x0000_00ff;
            let off_ack = (io.read32(rx_ready_reg) >> 1) & 1;
            if off_cnt_now != off_cnt_before && off_ack != 0 {
                break;
            }
            polls += 1;
        }
    }

    /// Enable WMAC MIB cycle/CCA/RX counters and HWSCH core scheduler clock strictly inside
    /// clocked `WMAC0`/`WMAC1` (`q6_fw.elf` `0x4b1c0138..0x4b1c0220`, `0x4b1a261c..0x4b1a2650`,
    /// `0x4b1be2e4..0x4b1be3a0`) WITHOUT resetting the MAC, WITHOUT touching host/NSS rings,
    /// and WITHOUT enabling TX PA or TX FES rings:
    /// - `WMAC + 0x2a024` (`HWSCH_GLOBAL_CTRL`): program `320` MHz (`0x140`) if currently `0`.
    /// - `WMAC + 0x2a108` (`HWSCH_SCHED_ENABLE`): set `bit[0] = 1`.
    /// - `WMAC + 0x2c550` (`MIB_TIMER_CTRL`): `(cur & 0xc000_03fe) | 0x1`.
    /// - `WMAC + 0x2c51c` (`MIB_CFG`): `0x0000_00c1`.
    /// - `WMAC + 0x2c50c` (`MIB_MODE_CFG`): `0x0000_0003`.
    /// - `WMAC + 0x2c57c` (`HWSCH_R2_MIB_CONTROL`): `(cur & 0x0e) | 0x01` (starts `cycle_count`).
    /// - `WMAC + 0x2c58c` (`MIB_BANK_EN`): set `bit[2] = 1`.
    /// - `WMAC + 0x0c284` (`RXPCU_CLK_CTRL`): `(cur & 0xff07) | (1 << 3)`.
    pub fn enable_mib_counters_and_hwsch_clk<IO: RegIo>(&self, io: &mut IO) {
        let hwsch_global =
            self.wmac_reg(WmacSubBlock::Hwsch.offset() + HwschController::GLOBAL_CTRL);
        if io.read32(hwsch_global) == 0 {
            io.write32(hwsch_global, Self::WMAC_CORE_CLK_MHZ_DEFAULT);
        }
        let hwsch_en = self.wmac_reg(WmacSubBlock::Hwsch.offset() + HwschController::SCHED_ENABLE);
        io.rmw_keep(hwsch_en, !0x1, 0x1);

        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MIB_TIMER_CTRL_OFF),
            0xc000_03fe,
            0x1,
        );
        io.write32(self.wmac_reg(Self::WMAC_MIB_CFG_OFF), 0x0000_00c1);
        io.write32(self.wmac_reg(Self::WMAC_MIB_MODE_CFG_OFF), 0x0000_0003);
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MIB_CTRL_OFF),
            0x0000_000e,
            0x0000_0001,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_MIB_BANK_EN_OFF),
            !(1u32 << 2),
            1u32 << 2,
        );
        io.rmw_keep(
            self.wmac_reg(Self::WMAC_RXPCU_CLK_CTRL_OFF),
            0x0000_ff07,
            1u32 << 3,
        );
        io.barrier();
    }
}

/// Per-WMAC peer-counted dynamic `RXOLE` `FP` Data routing state machine (`#![no_std]`, zero heap).
///
/// Enforces the `0.4rx10g` invariant:
/// - `assoc_peer_count == 0`: `RXOLE +0x1500c = 0xffff_ffff` (Mgmt-only DROP-all so unrelated
///   neighbor CTRL/Data frames NEVER head-of-line block the 8-deep `RXOLE -> RXDMA0` FIFO).
/// - The first association enables SW buffers and the REO destination for FP data.
/// - `assoc_peer_count: 1 -> 0`: restores Mgmt-only DROP-all (`0xffff_ffff`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MacAssocPeerRouter {
    mac: WmacId,
    assoc_peer_count: u16,
    fp_data_enabled: bool,
}

impl MacAssocPeerRouter {
    /// Construct a new router starting in Mgmt-only DROP-all (`assoc_peer_count == 0`).
    pub const fn new(mac: WmacId) -> Self {
        Self {
            mac,
            assoc_peer_count: 0,
            fp_data_enabled: false,
        }
    }

    /// Owning hardware WMAC instance.
    pub const fn mac(&self) -> WmacId {
        self.mac
    }

    /// Current number of associated STAs on this WMAC.
    pub const fn assoc_peer_count(&self) -> u16 {
        self.assoc_peer_count
    }

    /// Returns `true` when `FP` my-BSS Data routing to `REO`/`SW` is currently enabled.
    pub const fn is_fp_data_enabled(&self) -> bool {
        self.fp_data_enabled
    }

    /// Record a newly associated STA (`WMI_PEER_ASSOC_CMDID`).
    /// On `0 -> 1` transition, enables `RXOLE` `FP` Data routing and returns `true`.
    pub fn on_peer_assoc<IO: RegIo>(&mut self, io: &mut IO) -> bool {
        let prev = self.assoc_peer_count;
        self.assoc_peer_count = self.assoc_peer_count.saturating_add(1);
        if prev == 0 || !self.fp_data_enabled {
            RxPcuController::new(self.mac).set_rxole_fp_data_routing(io, true);
            self.fp_data_enabled = true;
            return true;
        }
        false
    }

    /// Record disconnection of an associated STA (`WMI_PEER_DELETE_CMDID`).
    /// On `1 -> 0` transition, restores Mgmt-only `RXOLE` DROP-all and returns `true`.
    pub fn on_peer_delete<IO: RegIo>(&mut self, io: &mut IO) -> bool {
        if self.assoc_peer_count == 0 {
            if self.fp_data_enabled {
                RxPcuController::new(self.mac).set_rxole_fp_data_routing(io, false);
                self.fp_data_enabled = false;
                return true;
            }
            return false;
        }
        self.assoc_peer_count -= 1;
        if self.assoc_peer_count == 0 {
            RxPcuController::new(self.mac).set_rxole_fp_data_routing(io, false);
            self.fp_data_enabled = false;
            return true;
        }
        false
    }

    /// Synchronize `WMAC + 0x1500c` after `enable_nss_safe_fw_mgmt_rx` runs on `WMI_VDEV_UP`.
    pub fn sync_hw_after_vdev_up<IO: RegIo>(&mut self, io: &mut IO) {
        let should_enable = self.assoc_peer_count > 0;
        RxPcuController::new(self.mac).set_rxole_fp_data_routing(io, should_enable);
        self.fp_data_enabled = should_enable;
    }

    /// Reset associated peer count to `0` and unconditionally restore Mgmt-only `RXOLE` DROP-all.
    pub fn reset_to_mgmt_only<IO: RegIo>(&mut self, io: &mut IO) {
        self.assoc_peer_count = 0;
        self.fp_data_enabled = false;
        RxPcuController::new(self.mac).set_rxole_fp_data_routing(io, false);
    }
}

/// Shared Frame Memory (`SFM`, `WMACn + 0x33000..=0x330d8`) controller implementing exact stock
/// `whal_sfm_init` (`q6_fw.elf` `0x4b32d480..0x4b32d534`) and the 10-client allocation table
/// (`0x4b45d184`).
///
/// Without `init_sfm`, `SFM_R0_AVAILABLE_BUFFERS` (`WMAC + 0x330c0`) reads `0` and `RXPCU`
/// drops all incoming MPDUs because it has zero SFM buffers allocated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SfmController {
    mac: WmacId,
}

impl SfmController {
    /// Per-client minimum guaranteed buffer count registers (`+0x33000 + client * 4`, 10 clients).
    pub const CLIENT_MIN_BASE_WMAC_OFF: u32 = 0x33000;
    /// Per-client maximum allowed buffer count registers (`+0x33028 + client * 4`, 10 clients).
    pub const CLIENT_MAX_BASE_WMAC_OFF: u32 = 0x33028;
    /// `WMAC + 0x330c0`: `SFM_R0_AVAILABLE_BUFFERS` (non-zero after `init_sfm`).
    pub const R0_AVAIL_BUFS_WMAC_OFF: u32 = 0x330c0;
    /// `WMAC + 0x330d4`: `SFM_R0_INIT_CTRL` (`bit[0]` = trigger init, `bit[1]` = init done/ack).
    pub const R0_INIT_CTRL_WMAC_OFF: u32 = 0x330d4;
    /// `WMAC + 0x330d8`: `SFM_R0_TOTAL_BUFFERS` (`0x3ff` during init, `0x3fd` = `1021` operational).
    pub const R0_TOTAL_BUFS_WMAC_OFF: u32 = 0x330d8;

    pub const INIT_TOTAL_BUFS: u32 = 0x0000_03ff;
    pub const OPERATIONAL_TOTAL_BUFS: u32 = 0x0000_03fd;
    pub const INIT_START_BIT: u32 = 1 << 0;
    pub const INIT_DONE_BIT: u32 = 1 << 1;
    pub const DEFAULT_INIT_POLLS: u32 = 10_000;

    /// Exact stock 10-client `(min_bufs, max_bufs)` allocation table from `q6_fw.elf` `0x4b45d184`:
    /// 0=`RXPCU0`, 1=`RXPCU1`, 2=`TXPCU0`, 3=`TXPCU1`, 4=`HWSCH`,
    /// 5=`PDG`, 6=`TXDMA`, 7=`RXDMA0`, 8=`RXOLE`, 9=`RXDMA1`.
    /// Sum of `min_bufs` = `924`, leaving `1021 - 924 = 97` dynamic buffers in `SFM_R0_AVAIL`.
    pub const STOCK_CLIENT_ALLOC: [(u32, u32); 10] = [
        (0x004a, 0x0070), // 0: RXPCU0 (74..112)
        (0x0010, 0x0010), // 1: RXPCU1 (16..16)
        (0x0040, 0x0287), // 2: TXPCU0 (64..647)
        (0x0008, 0x001e), // 3: TXPCU1 (8..30)
        (0x0188, 0x0192), // 4: HWSCH  (392..402)
        (0x000a, 0x0025), // 5: PDG    (10..37)
        (0x0032, 0x006f), // 6: TXDMA  (50..111)
        (0x0008, 0x0032), // 7: RXDMA0 (8..50)
        (0x0126, 0x0130), // 8: RXOLE  (294..304)
        (0x0008, 0x0032), // 9: RXDMA1 (8..50)
    ];

    /// Create an `SfmController` bound to `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical address of `WMAC + wmac_offset`.
    pub const fn wmac_reg(&self, wmac_offset: u32) -> u32 {
        self.mac.phys_base() + wmac_offset
    }

    /// Read live `SFM_R0_AVAILABLE_BUFFERS` (`WMAC + 0x330c0`).
    pub fn read_avail_bufs<IO: RegIo>(&self, io: &IO) -> u32 {
        io.read32(self.wmac_reg(Self::R0_AVAIL_BUFS_WMAC_OFF))
    }

    /// Execute the exact stock `whal_sfm_init` (`0x4b32d480..0x4b32d534`) sequence strictly inside
    /// clocked `WMAC0`/`WMAC1` (`+0x33000..=0x330d8`) without touching host/NSS rings.
    ///
    /// Returns `(init_done, avail_bufs_after_init)`.
    pub fn init_sfm<IO: RegIo>(&self, io: &mut IO, max_polls: u32) -> (bool, u32) {
        // 1. Program all 10 client (min, max) buffer allocations (`+0x33000..+0x3304c`).
        let mut i = 0usize;
        while i < Self::STOCK_CLIENT_ALLOC.len() {
            let (min_bufs, max_bufs) = Self::STOCK_CLIENT_ALLOC[i];
            let off = (i as u32) * 4;
            io.write32(
                self.wmac_reg(Self::CLIENT_MIN_BASE_WMAC_OFF + off),
                min_bufs,
            );
            io.write32(
                self.wmac_reg(Self::CLIENT_MAX_BASE_WMAC_OFF + off),
                max_bufs,
            );
            i += 1;
        }

        // 2. Program total buffer pool (`0x3ff`) and trigger HW SFM init (`+0x330d4 bit[0] = 1`).
        let total_reg = self.wmac_reg(Self::R0_TOTAL_BUFS_WMAC_OFF);
        let init_reg = self.wmac_reg(Self::R0_INIT_CTRL_WMAC_OFF);
        io.write32(total_reg, Self::INIT_TOTAL_BUFS);
        let cur_init = io.read32(init_reg);
        io.write32_barrier(
            init_reg,
            (cur_init & Self::INIT_DONE_BIT) | Self::INIT_START_BIT,
        );

        // 3. Re-write client 8 (`RXOLE`) bounds (`0x126` / `0x130`, exact stock `0x4b32d4ec..fc`).
        io.write32(
            self.wmac_reg(Self::CLIENT_MIN_BASE_WMAC_OFF + 8 * 4),
            0x0126,
        );
        io.write32(
            self.wmac_reg(Self::CLIENT_MAX_BASE_WMAC_OFF + 8 * 4),
            0x0130,
        );

        // 4. Bounded poll for `SFM_INIT_DONE` (`+0x330d4 bit[1] == 1`).
        let mut polls = 0u32;
        let mut done = false;
        while polls < max_polls {
            if (io.read32(init_reg) & Self::INIT_DONE_BIT) != 0 {
                done = true;
                break;
            }
            polls += 1;
        }

        // 5. Commit operational total buffer pool (`0x3fd` = 1021), deassert bit[0], ack bit[1].
        io.write32(total_reg, Self::OPERATIONAL_TOTAL_BUFS);
        let st1 = io.read32(init_reg);
        io.write32(init_reg, st1 & Self::INIT_DONE_BIT);
        let st2 = io.read32(init_reg);
        io.write32_barrier(init_reg, Self::INIT_DONE_BIT | (st2 & Self::INIT_START_BIT));
        let _ = io.read32(init_reg);

        (done, self.read_avail_bufs(io))
    }
}

/// Non-destructive live hardware readback snapshot of a WMAC's passive-RX pipeline
/// (`MCMN` -> `AMPI` -> `RXPCU` -> `RXDMA0` -> MIB counters), exported via `pdev_stats` X-ray.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct LmacRxXraySnapshot {
    pub tx_frame_count: u32,
    pub rx_frame_count: u32,
    pub cycle_count: u32,
    pub rx_clear_count: u32,
    pub my_bss_rx_count: u32,
    pub rxpcu_rx_stat: u32,
    pub mcmn_rx_enable: u32,
    pub mcmn_rx_pipe_en: u32,
    pub mactx_phy_on_ctrl: u32,
    pub mcmn_phy_on_status: u32,
    pub rx_ready_status: u32,
    pub rxpcu_rx_abort0: u32,
    pub ampi_slot_sifs: u32,
    pub rxpcu_pause: u32,
    pub rxpcu_tlv_en1: u32,
    pub rxpcu_fw_mgmt_filter0: u32,
    pub rxpcu_fw_ring_tlv_en0: u32,
    pub rxpcu_fsm_status0: u32,
    pub rxpcu_fsm_status1: u32,
    pub rxpcu_fsm_status2: u32,
    pub rxpcu_debug_rx_msg_cnt0: u32,
    pub rxpcu_debug_stat0: u32,
    pub rxpcu_mpdu_fcs_cnt: u32,
    pub rxpcu_phy_err_cnt1: u32,
    pub rxpcu_rff_rx_filter: u32,
    pub rxpcu_sfm_mpdu_drop_cnt: u32,
    pub sfm_r0_avail_bufs: u32,
    pub rxdma0_enable: u32,
    pub rxdma0_local_hdr_off0: u32,
    pub local_pkt_hp: u16,
    pub local_pkt_tp: u16,
    pub fw_dest_hp: u16,
    pub fw_dest_tp: u16,
}

/// Sample non-destructive live LMAC MIB, `MCMN`, `AMPI`, `RXPCU`, and `RXDMA0` diagnostics for `mac`.
pub fn read_lmac_rx_xray<IO: RegIo>(io: &IO, mac: WmacId) -> LmacRxXraySnapshot {
    let base = mac.phys_base();
    let rxdma = RxdmaController::new(mac);
    let rxdma0 = rxdma.rxdma0_base();
    let ampi = WmacSubBlock::Ampi.phys_base(mac);
    LmacRxXraySnapshot {
        tx_frame_count: io.read32(base + RxPcuController::WMAC_MIB_TX_FRAME_CNT_OFF),
        rx_frame_count: io.read32(base + RxPcuController::WMAC_MIB_RX_FRAME_CNT_TRUE_OFF),
        cycle_count: io.read32(base + RxPcuController::WMAC_MIB_CYCLE_CNT_OFF),
        rx_clear_count: io.read32(base + RxPcuController::WMAC_MIB_RX_CLEAR_CNT_OFF),
        my_bss_rx_count: io.read32(base + RxPcuController::WMAC_MIB_MY_BSS_RX_CNT_OFF),
        rxpcu_rx_stat: io.read32(base + RxPcuController::WMAC_RXPCU_RX_STAT_OFF),
        mcmn_rx_enable: io.read32(base + RxPcuController::MCMN_RX_ENABLE_WMAC_OFF),
        mcmn_rx_pipe_en: io.read32(base + RxPcuController::MCMN_RX_PIPE_EN_WMAC_OFF),
        mactx_phy_on_ctrl: io.read32(base + RxPcuController::MACTX_PHY_ON_CTRL_WMAC_OFF),
        mcmn_phy_on_status: io.read32(base + RxPcuController::MCMN_PHY_ON_STATUS_WMAC_OFF),
        rx_ready_status: io.read32(base + RxPcuController::WMAC_RX_READY_STATUS_OFF),
        rxpcu_rx_abort0: io.read32(base + RxPcuController::WMAC_RXPCU_RX_ABORT0_OFF),
        ampi_slot_sifs: io.read32(ampi + TxPcuController::AMPI_PHY_IF_ENABLE),
        rxpcu_pause: io.read32(base + RxPcuController::RXPCU_PAUSE_WMAC_OFF),
        rxpcu_tlv_en1: io.read32(base + RxPcuController::RXPCU_TLV_EN1_WMAC_OFF),
        rxpcu_fw_mgmt_filter0: io.read32(base + RxPcuController::RXPCU_FW_MGMT_FILTER0_WMAC_OFF),
        rxpcu_fw_ring_tlv_en0: io.read32(base + RxPcuController::RXPCU_FW_RING_TLV_EN0_WMAC_OFF),
        rxpcu_fsm_status0: io.read32(base + RxPcuController::WMAC_RXPCU_FSM_STATUS0_OFF),
        rxpcu_fsm_status1: io.read32(base + RxPcuController::WMAC_RXPCU_FSM_STATUS1_OFF),
        rxpcu_fsm_status2: io.read32(base + RxPcuController::WMAC_RXPCU_FSM_STATUS2_OFF),
        rxpcu_debug_rx_msg_cnt0: io
            .read32(base + RxPcuController::WMAC_RXPCU_DEBUG_RX_MSG_CNT0_OFF),
        rxpcu_debug_stat0: io.read32(base + RxPcuController::WMAC_RXPCU_DEBUG_STAT0_OFF),
        rxpcu_mpdu_fcs_cnt: ((io.read32(base + RxPcuController::WMAC_RXPCU_FCS_ERR_CNT_OFF)
            & 0xffff)
            << 16)
            | (io.read32(base + RxPcuController::WMAC_RXPCU_MPDU_CNT_OFF) & 0xffff),
        rxpcu_phy_err_cnt1: io.read32(base + RxPcuController::WMAC_RXPCU_PHY_ERR_CNT1_OFF)
            & 0x00ff_ffff,
        rxpcu_rff_rx_filter: io.read32(base + RxPcuController::WMAC_RXPCU_RFF_RX_FILTER_OFF),
        rxpcu_sfm_mpdu_drop_cnt: io
            .read32(base + RxPcuController::WMAC_RXPCU_SFM_MPDU_DROP_CNT_OFF),
        sfm_r0_avail_bufs: io.read32(base + RxPcuController::WMAC_SFM_R0_AVAIL_BUFS_OFF),
        rxdma0_enable: io.read32(rxdma0 + RxdmaController::RXDMA0_ENABLE),
        rxdma0_local_hdr_off0: io.read32(rxdma0 + RxdmaController::LOCAL_PKT_HDR_OFF0),
        local_pkt_hp: rxdma.read_ring_hp(io, RxdmaRingKind::LocalPkt),
        local_pkt_tp: rxdma.read_ring_tp(io, RxdmaRingKind::LocalPkt),
        fw_dest_hp: rxdma.read_ring_hp(io, RxdmaRingKind::FwDest),
        fw_dest_tp: rxdma.read_ring_tp(io, RxdmaRingKind::FwDest),
    }
}

/// TX Protocol Control Unit (`TXPCU`, `WMACn + 0x0f000`) & `AMPI` (`+0x12000`) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxPcuController {
    mac: WmacId,
}

impl TxPcuController {
    /// `TXPCU + 0x0000` is SIFS/TX timing (`0x7070_2626` 5G, `0x3434_2020` 2.4G), NEVER `1`!
    pub const GLOBAL_CTRL: u32 = 0x0000;
    pub const DELIM_CFG: u32 = 0x0004;
    pub const PHY_TX_CTRL: u32 = 0x0008;
    pub const TX_ENABLE_CTRL: u32 = 0x001c;
    pub const SELFGEN_CTRL0: u32 = 0x0024;
    pub const SELFGEN_CTRL1: u32 = 0x0034;
    pub const USER_ENABLE: u32 = 0x0038;
    pub const HE_SIG_CFG_BASE: u32 = 0x02b0;
    pub const MISC_ENABLE: u32 = 0x0d18;

    pub const AMPI_PHY_IF_ENABLE: u32 = 0x0000;
    pub const AMPI_LANE_MASK: u32 = 0x0004;

    /// Verified stock SIFS/TX ACK/CTS RX-start timeout & AMPI slot+sifs constants
    /// (`whal_reset.c 0x4b1a1ec4..0x4b1a2678`):
    /// - `TXPCU + 0x0000` (`WMAC + 0x0f000`):
    ///   - `bits[31:16]`: CCK ACK/CTS RX-start timeout `(cck_us << 8) | cck_us` (`0x3434` = 52 us 2.4G)
    ///   - `bits[15:0]`: OFDM ACK/CTS RX-start timeout `(ofdm_us << 8) | ofdm_us`
    ///     (`0x2626` = 38 us 5G, `0x4c4c` = 76 us 5G/20M half-rate, `0x2020` = 32 us stock 2.4G).
    /// - On 2.4 GHz (`0.5tx175`), raise the OFDM RX-start timeout byte from `0x40` (`64 us`) to
    ///   `0x58` (`88 us`, `0x3434_5858`) so 14-byte 6 Mbps SIFS ACKs (`dt_us = 34..35 us`,
    ///   `sym 8 = 58..59 us`, `sym 9 = 62..63 us`, `sym 10 = 66..67 us`) complete ROBE4 Viterbi
    ///   traceback flush + ROBE CRC32 + `0x4F PHYRX_PKT_END` with >20 us headroom while keeping
    ///   CCK untouched at `52 us`.
    pub const TIMING_5G_DEFAULT: u32 = 0x7070_2626;
    pub const TIMING_5G_20M: u32 = 0x7474_4c4c;
    pub const TIMING_2G_DEFAULT: u32 = 0x3434_5858;
    pub const DELIM_CFG_DEFAULT: u32 = 0x0000_6040;
    pub const TX_ENABLE_BIT: u32 = 1 << 31;
    pub const AMPI_SLOT_SIFS_5G: u32 = 0x0000_0019;
    pub const AMPI_SLOT_SIFS_2G: u32 = 0x0000_001e;

    /// Create a `TxPcuController` bound to `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical base address of `MAC_TXPCU_REG`.
    pub const fn phys_base(&self) -> u32 {
        WmacSubBlock::Txpcu.phys_base(self.mac)
    }

    /// Physical address of a `TXPCU` register at `offset`.
    pub const fn reg(&self, offset: u32) -> u32 {
        self.phys_base() + offset
    }

    /// Physical address of `AMPI+0x0000` (`SLOT_SIFS`).
    pub const fn ampi_enable_reg(&self) -> u32 {
        WmacSubBlock::Ampi.phys_base(self.mac) + Self::AMPI_PHY_IF_ENABLE
    }

    /// Physical address of `AMPI+offset`.
    pub const fn ampi_reg(&self, offset: u32) -> u32 {
        WmacSubBlock::Ampi.phys_base(self.mac) + offset
    }

    /// Write raw `TXPCU` timing/PHY-ctrl and `AMPI` config words.
    pub fn enable_tx_and_phy_if<IO: RegIo>(
        &self,
        io: &mut IO,
        global_ctrl: u32,
        phy_tx_ctrl: u32,
        ampi_cfg: u32,
    ) {
        io.write32(self.reg(Self::GLOBAL_CTRL), global_ctrl);
        io.write32(self.reg(Self::PHY_TX_CTRL), phy_tx_ctrl);
        io.write32_barrier(self.ampi_enable_reg(), ampi_cfg);
    }

    /// Configure verified stock `TXPCU` & `AMPI` SIFS/slot timings and enable bits for OTA TX
    /// (`whal_reset.c 0x4b1a1f18..0x4b1a2678`, `whal_xmit.c 0x4b1aa228`, `0x4b1bde80..0x4b1bdf18`).
    pub fn configure_ota_tx<IO: RegIo>(&self, io: &mut IO, is_5ghz: bool) {
        let sifs_timing = if is_5ghz {
            Self::TIMING_5G_DEFAULT
        } else {
            Self::TIMING_2G_DEFAULT
        };
        let ampi_slot_sifs = if is_5ghz {
            Self::AMPI_SLOT_SIFS_5G
        } else {
            Self::AMPI_SLOT_SIFS_2G
        };
        io.write32(self.reg(Self::GLOBAL_CTRL), sifs_timing);
        io.write32(self.reg(Self::DELIM_CFG), Self::DELIM_CFG_DEFAULT);
        io.rmw_keep(
            self.reg(Self::TX_ENABLE_CTRL),
            !Self::TX_ENABLE_BIT,
            Self::TX_ENABLE_BIT,
        );
        io.write32(self.reg(Self::USER_ENABLE), 0x0000_ffff);
        io.write32(self.reg(Self::MISC_ENABLE), 0x0000_ffff);
        io.write32(self.ampi_reg(Self::AMPI_PHY_IF_ENABLE), ampi_slot_sifs);
        io.write32(self.ampi_reg(Self::AMPI_LANE_MASK), 0xffff_ffff);
        // Stock `whal_reset` (`0x4b1c0d14..0x4b1c0d30`): enable `AMPI + 0x0008` (`bit[1]=1, bit[4]=0`).
        io.rmw_keep(self.ampi_reg(0x0008), 0x0003_ffed, 1u32 << 1);
        io.barrier();
    }

    /// Configure verified stock `PDG`, `TXDMA`, `TXPCU` & `AMPI` SIFS/slot timings and fetch
    /// engines for single-user (`USER_ENABLE = 1`), single-chain calibrated low-power Beacon/Mgmt TX
    /// (`docs/ipq8074-safe-rx-tx-re.md` Sec 3.1, `whal_init 0x4b1be88c..0x4b1bfcd0`).
    pub fn configure_ota_tx_single_chain<IO: RegIo>(&self, io: &mut IO, is_5ghz: bool) {
        let wmac_base = self.mac.phys_base();
        let sifs_timing = if is_5ghz {
            Self::TIMING_5G_DEFAULT
        } else {
            Self::TIMING_2G_DEFAULT
        };
        let ampi_slot_sifs = if is_5ghz {
            Self::AMPI_SLOT_SIFS_5G
        } else {
            Self::AMPI_SLOT_SIFS_2G
        };

        // 1. Stock `whal_init` (`0x4b1bde8c`, `0x4b1be890..0x4b1be938`, `0x4b1bfa00`,
        //    `0x4b1bfc0c..18`) & `whal_set_timing` (`0x4b1a2630`) `PDG` (`WMAC + 0x00000`)
        //    W1C clear, TX enable, timing/power tables (`+0x18`, `+0x44`, `+0x70`,
        //    `+0x80..+0xb8`, `+0xe0`), limits, and R1 WDOG.
        io.write32(wmac_base + 0x00008, 0xffff_ffff);
        io.write32(
            wmac_base + 0x00018,
            if is_5ghz { 0x0000_1838 } else { 0x0000_0c1c },
        );
        io.write32(wmac_base + 0x00048, 0x0000_0001);
        io.rmw_keep(wmac_base + 0x00044, 0x0200_ff00, 0x009f_000a);
        io.rmw_keep(wmac_base + 0x00070, !0x0000_01ff, 0x0000_00ca);
        let mut pdg_off = 0x0080u32;
        while pdg_off <= 0x00ac {
            io.write32(wmac_base + pdg_off, 0x4040_4040);
            pdg_off += 4;
        }
        io.write32(wmac_base + 0x00b0, 0xecec_ecec);
        io.write32(wmac_base + 0x00b4, 0xecec_ecec);
        io.write32(wmac_base + 0x00b8, 0x0000_7f7f);
        io.write32(wmac_base + 0x000bc, 0x0000_6000);
        // Stock `whal_reset` (`0x4b1a9b40..54`): PDG rate/time limits `+0x000d4` & `+0x000e4`.
        io.write32(wmac_base + 0x000d4, 0x00fa_c688);
        io.write32(wmac_base + 0x000e0, 0x0000_00ff);
        io.write32(wmac_base + 0x000e4, 0x01fa_c688);
        io.write32(wmac_base + 0x000e8, 0x0000_0001);
        // Stock `whal_coex_enable_hwsch_coex(mac, 0)` (`0x4b35af2c`): clear `PDG+0x0010 bit[3]`
        // alongside `bits[15:13] = 0x3` (`0x6000`) so PDG never waits on BTCOEX grant.
        io.rmw_keep(wmac_base + 0x00010, !0x0000_e008, 0x0000_6000);
        io.rmw_keep(wmac_base + 0x0101c, 0xffff_0000, 0x0000_6d60);

        // 2. Stock `whal_init` (`0x4b1bde88..0x4b1be030`, `0x4b1be750..0x4b1be88c`,
        //    `0x4b1bfb18..0x4b1bfd14`) `TXDMA` (`WMAC + 0x03000`, WDOG `+0x03050 = 0x01f4`),
        //    `TXOLE` (`+0x1e004/+0x1e014 = 0x5dc0`), `TXOLE_PARSER` (`+0x21094 bit[8] = 1`),
        //    `CRYPTO` (`+0x27014/18`, `+0x2801c/80`), `HWSCH` (`+0x2a108/+0x2a11c/+0x2a26c`/
        //    `+0x2a274/+0x2e020` — preserving `0x4444_4444` ring priorities in `+0x2a120/+0x2a124`
        //    so both `mac0` and `mac1` fire FES!), `SFM`/`WBM` W1C, and `MAC_MXI_REG`.
        io.write32(wmac_base + 0x03054, 0xffff_ffff);
        io.write32(wmac_base + 0x03004, 0x0000_0340);
        io.write32(wmac_base + 0x04024, 0x0000_0340);
        io.write32(wmac_base + 0x03008, 0x0000_0050);
        io.rmw_keep(wmac_base + 0x0300c, 0xffff_0000, 0x0000_6590);
        io.write32(wmac_base + 0x03050, 0x0000_01f4);
        // TXDMA_MSDU_START_CFG1. Begin the first fetch with 16 free dwords
        // and request a 32-byte minimum final burst on BOTH 2.4 GHz and 5 GHz:
        // leaving 5 GHz at `0x7fff` (`final_burst = 0`) starves WMAC0 TXPCU on
        // the trailing `<32 B` bytes of every 5 GHz beacon/EAPOL frame and
        // triggers `MAC_ABORT (0x0100)` before `TXFD_PKT_DONE`!
        let msdu_start = (32 << 15) | (127 << 8) | 16;
        io.write32(wmac_base + 0x03088, msdu_start);
        io.write32(wmac_base + 0x1e004, 0xffff_ffff);
        io.write32(wmac_base + 0x1e010, 0x0000_0000);
        io.rmw_keep(wmac_base + 0x1e014, 0xffff_0000, 0x0000_5dc0);
        // Stock `whal_init` (`0x4b1be750..0x4b1be88c`) & `0x4b199b30` HWSCH scheduler enables
        // (`+0x2a108 bits[18:16]=7, bit[0]=1`) and latched W1C error clear (`+0x2a26c`/`+0x2a274`).
        io.rmw_keep(wmac_base + 0x2a108, 0x0000_ffff, 0x0007_0001);
        io.rmw_keep(
            wmac_base + 0x2a11c,
            0x2fff_fe00,
            if is_5ghz { 0x0000_0010 } else { 0x0000_000d },
        );
        io.write32(wmac_base + 0x2a26c, 0x0000_000f);
        io.write32(wmac_base + 0x2a274, 0xffff_ffff);
        io.write32(wmac_base + 0x2e020, 0x0000_0100);
        io.write32(wmac_base + 0x33868, 0xffff_ffff);
        io.write32(wmac_base + 0x39b08, 0xffff_ffff);
        io.write32(wmac_base + 0x39de4, 0xffff_ffff);
        io.write32(wmac_base + 0x21054, 0xffff_ffff);
        io.rmw_keep(wmac_base + 0x21094, 0x7fff_feff, 1u32 << 8);
        io.write32(wmac_base + 0x18054, 0xffff_ffff);
        io.rmw_keep(wmac_base + 0x18094, !(1u32 << 8), 1u32 << 8);
        io.write32(wmac_base + 0x27018, 0xffff_ffff);
        // A GTK can already be installed when a vdev restarts.
        let crypto_ctrl = wmac_base + 0x27014;
        let previous = io.read32(crypto_ctrl);
        let mode = if previous & 0x001f_0000 == CryptoController::GLOBAL_CTRL_ACTIVE_CFG {
            CryptoController::GLOBAL_CTRL_ACTIVE_CFG
        } else {
            CryptoController::GLOBAL_CTRL_BYPASS_CFG
        };
        io.write32(
            crypto_ctrl,
            (previous & CryptoController::GLOBAL_CTRL_KEEP_MASK) | (1 << 24) | mode,
        );
        io.write32(wmac_base + 0x27084, 0x0000_ff07);
        io.write32(wmac_base + 0x28018, 0x0000_55f0);
        io.write32(wmac_base + 0x2801c, 0x0000_7fff);
        io.write32(wmac_base + 0x28060, 0x0027_1000);
        io.write32(wmac_base + 0x28080, 0x0000_7d00);
        io.write32(wmac_base + 0x30000, 0xffff_ffff);
        io.write32(wmac_base + 0x30050, 0xffff_ffff);
        io.write32(wmac_base + 0x3005c, 0xffff_1818);
        // Stock `whal_init` (`0x4b1be050..0x4b1be114`): `MAC_MXI_REG` `+0x30060` sets BOTH
        // `bit[10] (0x0400)` and `bit[4] (0x0010)` (`0x0000_0410`), and `+0x30064` sets
        // `bit[21] (0x0020_0000)` alongside `bit[18] | 0x1e000 | 0x22` (`0x0025_e022`)!
        io.rmw_keep(wmac_base + 0x30060, 0xffff_0000, 0x0000_0410);
        io.rmw_keep(wmac_base + 0x30064, 0x0fd0_0001, 0x0025_e022);
        io.rmw_keep(wmac_base + 0x30068, 0x0000_0001, 0x1adb_0000);
        io.rmw_keep(wmac_base + 0x34000, 0xffff_0000, 0x0000_7d00);
        io.rmw_keep(wmac_base + 0x363f4, 0x0000_0ffe, 0x0000_0001);

        // 2b. Stock `whal_init` / `whal_reset` / `whal_rx_global_en` (`0x4b1be120..6c`,
        //     `0x4b1c040c/48`, `0x4b19b138`) `MCMN` timing & TX/event unmask (`+0x09230`,
        //     `+0x0925c`, `+0x0926c`, `+0x09278`).
        io.write32(wmac_base + 0x09230, 0xc000_0280);
        io.write32(wmac_base + 0x0925c, 0x0000_0003);
        io.write32(wmac_base + 0x0926c, 0x0003_ffff);
        io.write32(wmac_base + 0x09278, 0x0000_7fff);

        // 3. Stock `TXPCU` (`WMAC + 0x0f000`) SIFS/delimiter/WDOG (`+0x0010 = 0x4e20`),
        //    `+0x0034 bit[5] = 1`, `+0x0038 = 0xffff`, `+0x004c &= 0x01ff_ffff`, `+0x0050`,
        //    `+0x0fd24`, `+0x10db4`, `+0x110b4` (`whal_init 0x4b1be9bc..0x4b1bfaf4`), TX enable
        //    & `AMPI` (`+0x12000`). Do NOT write `0x0014_0038` to `TXPCU + 0x0008` — stock
        //    `q6_fw.elf` ONLY writes that in the 5 MHz quarter-rate (`SIFS=64 us`) branch
        //    (`0x4b1a219c..0x4b1a223c`) and leaves `+0x0008` at 20 MHz HW default otherwise.
        io.write32(self.reg(Self::GLOBAL_CTRL), sifs_timing);
        io.write32(self.reg(Self::DELIM_CFG), Self::DELIM_CFG_DEFAULT);
        io.rmw_keep(self.reg(0x0010), 0xffff_0000, 0x0000_4e20);
        io.rmw_keep(self.reg(0x0034), 0x0000_7fdf, 1u32 << 5);
        io.rmw_keep(self.reg(0x004c), 0x01ff_ffff, 0);
        io.rmw_keep(self.reg(0x0050), 0x0000_00ff, 0x0b40_0000);
        io.rmw_keep(
            self.reg(Self::TX_ENABLE_CTRL),
            !Self::TX_ENABLE_BIT,
            Self::TX_ENABLE_BIT,
        );
        // Stock `whal_hwsch_init_rings` (`0x4b35fd48..0x4b35fd94`):
        // - `WMAC + 0x0f024`: mask `&= 0x00fc_171f` while keeping `bit[12] | bit[23]` (`0x0080_1000`).
        // - `WMAC + 0x0c284`: `(cur & 0x0000_ff07) | 0x0000_0008`.
        // - `WMAC + 0x0c51c = 0x0001_ffff`, `WMAC + 0x0c520 = 0x000f_fffd`.
        io.rmw_keep(
            self.reg(Self::SELFGEN_CTRL0),
            0x00fc_171f & !((1u32 << 12) | (1u32 << 23)),
            (1u32 << 12) | (1u32 << 23),
        );
        io.rmw_keep(wmac_base + 0x0c284, 0x0000_ff07, 0x0000_0008);
        io.write32(wmac_base + 0x0c51c, 0x0001_ffff);
        io.write32(wmac_base + 0x0c520, 0x000f_fffd);
        io.write32(self.reg(Self::USER_ENABLE), 0x0000_ffff);
        io.write32(self.reg(0x0054), 0x0000_1000);
        // Stock `whal_init` (`0x4b1bfa70..0x4b1bfac4`, `r23` table `0x4b1bdde0..0x4b1bde48`):
        // `TXPCU + 0x0f064` & `+0x0f06c` low 16 bits = `(sifs_us - 4) * 320 MHz`
        // (`0x0f00` for 5 GHz 16 µs SIFS, `0x0780` for 2.4 GHz 10 µs SIFS), plus `0x4b32b650`
        // `TXPCU + 0x0f104..+0x0f11c` per-rate latency LUT.
        let txpcu_sifs_cycles = if is_5ghz { 0x0000_0f00 } else { 0x0000_0780 };
        io.rmw_keep(self.reg(0x0064), 0xffff_0000, txpcu_sifs_cycles);
        io.rmw_keep(self.reg(0x006c), 0xffff_0000, txpcu_sifs_cycles);
        io.write32(self.reg(0x0104), 0x0000_0000);
        io.write32(self.reg(0x0108), 0x0020_4081);
        io.write32(self.reg(0x010c), 0x0040_8102);
        io.write32(self.reg(0x0110), 0x0060_c183);
        io.write32(self.reg(0x0114), 0x0081_0204);
        io.write32(self.reg(0x0118), 0x00a1_4285);
        io.write32(self.reg(0x011c), 0x00c1_8306);
        io.write32(wmac_base + 0x100d0, 0x0000_000f);
        io.rmw_keep(wmac_base + 0x0fd24, 0xffff_0000, 0x0000_0fa0);
        io.rmw_keep(wmac_base + 0x10db4, 0x0001_0000, 0x0000_00ff);
        io.rmw_keep(
            wmac_base + 0x110b4,
            0x03ff_cfff,
            (1u32 << 13) | (1u32 << 12),
        );
        // Stock `q6_fw.elf` (`0x4b1aa2a0..0x4b1aa2b0`, `0x4b1bdf18`): `TXPCU + 0x0d18`
        // (`WMAC + 0x0fd18`) is the PHY_ON/OFF event-enable mask (`0x0000_ffff`); clearing
        // bits `[15:1]` would suppress `PHY_ON_ACK` (`bit[3]`) & `PHY_OFF_ACK` (`bit[1]`).
        io.write32(self.reg(Self::MISC_ENABLE), 0x0000_ffff);
        io.write32(self.ampi_reg(Self::AMPI_PHY_IF_ENABLE), ampi_slot_sifs);
        io.write32(self.ampi_reg(Self::AMPI_LANE_MASK), 0xffff_ffff);
        // Stock `whal_reset` (`0x4b1c0d14..0x4b1c0d30`): enable `AMPI + 0x0008` (`bit[1]=1, bit[4]=0`).
        io.rmw_keep(self.ampi_reg(0x0008), 0x0003_ffed, 1u32 << 1);
        io.barrier();
    }

    /// Program the 20 MHz response table used by TXPCU for hardware ACK and BA.
    /// IPQ8074 uses five words per entry and four 7-bit indices per rate map.
    pub fn configure_2g_responses<IO: RegIo>(&self, io: &mut IO, power_half_dbm: u8) {
        // The first seven slots match the long/short CCK maps at 0x104..0x11c.
        // Legacy OFDM and HT/VHT/HE frames select a 6, 12 or 24 Mbps reply.
        // Each tuple contains (CCK, hardware rate code, ACK time, BA time) in us.
        const RESPONSES: [(u32, u32, u32, u32); 10] = [
            (1, 0, 202, 215),
            (1, 1, 212, 238),
            (1, 2, 248, 320),
            (1, 3, 304, 448),
            (1, 4, 106, 119),
            (1, 5, 116, 142),
            (1, 6, 152, 224),
            (0, 3, 72, 96),
            (0, 2, 64, 76),
            (0, 1, 60, 64),
        ];
        let power = u32::from(power_half_dbm.min(20));
        for (slot, (cck, rate, ack_us, ba_us)) in RESPONSES.into_iter().enumerate() {
            let entry = self.reg(0x02b0 + 20 * slot as u32);
            io.write32(entry, (power << 24) | (cck << 11));
            io.write32(entry + 4, (rate << 24) | (1 << 16) | (power << 5));
            io.write32(entry + 8, 0);
            io.write32(entry + 12, 1 << 27);
            io.write32(entry + 16, (ba_us << 16) | ack_us);
        }

        const OFDM: [u32; 8] = [9, 9, 8, 7, 9, 9, 8, 7];
        const MCS: [u32; 12] = [7, 8, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9];
        for (offset, rates) in [
            (0x0120, &OFDM[..]),
            (0x0140, &MCS[..8]),
            (0x0160, &MCS[..]),
            (0x0190, &MCS[..]),
            (0x0270, &MCS[..]),
            (0x0e24, &MCS[..]),
        ] {
            for (slot, &index) in rates.iter().enumerate() {
                io.write32(self.reg(offset + 4 * slot as u32), index * 0x0020_4081);
            }
        }
        io.barrier();
    }

    /// Program the 5 GHz (`WMAC0`) 20/40/80/160 MHz OFDM hardware ACK/BA response table
    /// (`TXPCU + 0x02b0`, slots `7..=9` for 6/12/24 Mbps OFDM, `0x0120..0x0e24` rate LUTs) and
    /// stock `q6_fw.elf` `whal_set_timing` (`0x4b1a1f80..0x4b1a2640`) 5 GHz `RXPCU` & `PDG`
    /// timing registers (`IS_2G_BAND = 0`, `SIFS = 16 us`, `slot = 9 us`, `320 MHz` ref).
    ///
    /// Strictly clamps self-generated 1-chain response power to `<= 20` half-dBm (`10.0 dBm`).
    pub fn configure_5g_responses<IO: RegIo>(&self, io: &mut IO, power_half_dbm: u8) {
        self.configure_5g_responses_with_chain_mask(io, 0x01, power_half_dbm);
    }

    /// Same as [`Self::configure_5g_responses`], allowing an explicit 8-bit `chain_mask`:
    /// - 1-chain (`0x01` standalone, `0x10` HK09 coupled `PHYA1` ch 4): clamped to `<= 20` half-dBm (`10.0 dBm`).
    /// - 2-chain (`0x03` standalone, `0x30` HK09 coupled `PHYA1` ch 4+5): clamped to `<= 28` half-dBm (`14.0 dBm`).
    /// - 4-chain (`0x0F` standalone, `0xF0` HK09 coupled `PHYA1` ch 4..7): clamped to `<= 35` half-dBm (`17.5 dBm`).
    pub fn configure_5g_responses_with_chain_mask<IO: RegIo>(
        &self,
        io: &mut IO,
        chain_mask: u8,
        power_half_dbm: u8,
    ) {
        // Stock `whal_init` (`0x4b1bea84..0x4b1beb44`) OFDM response slots 7, 8, 9:
        // `(hw_rate_code, ack_us, ba_us)` for 6, 12, 24 Mbps 802.11a OFDM.
        const OFDM_RESPONSES: [(u32, u32, u32, u32); 3] = [
            (7, 3, 72, 96), // 6 Mbps OFDM (`0x0060_0048`)
            (8, 2, 64, 76), // 12 Mbps OFDM (`0x004c_0040`)
            (9, 1, 60, 64), // 24 Mbps OFDM (`0x0040_003c`)
        ];
        let (cm, max_power) = match chain_mask {
            0x01 | 0x10 => (u32::from(chain_mask), 20u8),
            0x03 | 0x30 => (u32::from(chain_mask), 28u8),
            0x0f | 0xf0 => (u32::from(chain_mask), 35u8),
            0 => (0x01u32, 20u8),
            other => (u32::from(other), 20u8),
        };
        let power = u32::from(power_half_dbm.clamp(2, max_power));
        for (slot, rate, ack_us, ba_us) in OFDM_RESPONSES {
            let entry = self.reg(0x02b0 + 20 * slot);
            io.write32(entry, power << 24);
            io.write32(entry + 4, (rate << 24) | (cm << 16) | (power << 5));
            io.write32(entry + 8, 0);
            io.write32(entry + 12, 1 << 27);
            io.write32(entry + 16, (ba_us << 16) | ack_us);
        }

        const OFDM: [u32; 8] = [9, 9, 8, 7, 9, 9, 8, 7];
        const MCS: [u32; 12] = [7, 8, 8, 9, 9, 9, 9, 9, 9, 9, 9, 9];
        for (offset, rates) in [
            (0x0120, &OFDM[..]),
            (0x0140, &MCS[..8]),
            (0x0160, &MCS[..]),
            (0x0190, &MCS[..]),
            (0x0270, &MCS[..]),
            (0x0e24, &MCS[..]),
        ] {
            for (slot, &index) in rates.iter().enumerate() {
                io.write32(self.reg(offset + 4 * slot as u32), index * 0x0020_4081);
            }
        }

        // Stock `q6_fw.elf` `whal_set_timing` (`0x4b1a1f80..0x4b1a2640`) 5 GHz `RXPCU` & `PDG`:
        // - `WMAC0 + 0x0c0b8 bit[25] = 0` (`IS_2G_BAND = 0`)
        // - `WMAC0 + 0x0c094 = 0x5000_2008` (`320 << 22 | 16 << 9 | 1 << 3`, 5G SIFS = 16 us)
        // - `WMAC0 + 0x0c0c8[31:22] = 319` (`320 MHz - 1`)
        // - `WMAC0 + 0x00000 = 0x10` (`PDG SIFS = 16 us`), `+0x0000c = 0x09` (`slot = 9 us`),
        //   `+0x0001c = 0x156c` (normal-rate PDG timing).
        let wmac_base = self.mac.phys_base();
        let cur_b8 = io.read32(wmac_base + 0x0c0b8);
        io.write32(wmac_base + 0x0c0b8, cur_b8 & 0x3dff_ffff);
        io.write32(wmac_base + 0x0c094, 0x5000_2008);
        let cur_c8 = io.read32(wmac_base + 0x0c0c8);
        io.write32(wmac_base + 0x0c0c8, (cur_c8 & 0x001f_fe30) | (319u32 << 22));
        io.write32(wmac_base, 0x0000_0010);
        io.write32(wmac_base + 0x0000c, 0x0000_0009);
        io.write32(wmac_base + 0x0001c, 0x0000_156c);
        io.barrier();
    }

    /// Read-only 1-shot TX pipeline FSM/status X-ray triple (`whal_dump_mac_regs` `0x4b1d16fc..0x4b1d3428`):
    /// - `word0`: `((PDG+0x1014 & 0xffff) << 16) | (TXDMA+0x4040 & 0xffff)`
    /// - `word1`: `((TXPCU+0x11014 & 0xffff) << 16) | (TXOLE+0x1f01c & 0xffff)`
    /// - `word2`: `((CRYPTO+0x28000 & 0xffff) << 16) | (TXPCU+0x11088 & 0xffff)`
    pub fn read_tx_pipeline_xray<IO: RegIo>(&self, io: &IO) -> (u32, u32, u32) {
        let wmac_base = self.mac.phys_base();
        let pdg_fsm = io.read32(wmac_base + 0x01014) & 0xffff;
        let txdma_fsm = io.read32(wmac_base + 0x04040) & 0xffff;
        let txpcu_fsm = io.read32(wmac_base + 0x11014) & 0xffff;
        let txole_fsm = io.read32(wmac_base + 0x1f01c) & 0xffff;
        let crypto_stat = io.read32(wmac_base + 0x28000) & 0xffff;
        let txpcu_stat2 = io.read32(wmac_base + 0x11088) & 0xffff;
        (
            (pdg_fsm << 16) | txdma_fsm,
            (txpcu_fsm << 16) | txole_fsm,
            (crypto_stat << 16) | txpcu_stat2,
        )
    }

    /// Quiesce `TXPCU` TX path (`TX_ENABLE_BIT = 0`, `USER_ENABLE = 0`) cleanly on `on_vdev_stop`
    /// or `WLAN_MODE_OFF` after re-muting `PHYRF + 0x1A1B4C`.
    pub fn disable_ota_tx<IO: RegIo>(&self, io: &mut IO) {
        io.rmw_keep(self.reg(Self::TX_ENABLE_CTRL), !Self::TX_ENABLE_BIT, 0);
        io.write32_barrier(self.reg(Self::USER_ENABLE), 0x0000_0000);
    }

    /// Configure 802.11ax HE-SIG-A / BSS Color register (`TXPCU+0x02b0`).
    pub fn set_bss_color<IO: RegIo>(&self, io: &mut IO, bss_color: u8, disabled: bool) {
        let color_bits = u32::from(bss_color & 0x3f);
        let dis_bit = if disabled { 1 << 6 } else { 0 };
        io.rmw_keep(
            self.reg(Self::HE_SIG_CFG_BASE),
            !0x0000_007f,
            color_bits | dis_bit,
        );
        io.barrier();
    }
}

// ============================================================================
// 6. LMAC CRYPTO and per-peer key state
// ============================================================================

/// Hawkeye hardware cipher identifier stored in `HwPeerEntry::key_type`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum HwCipherType {
    Wep40 = 0,
    Wep104 = 1,
    TkipNoMic = 2,
    Wep128 = 3,
    TkipWithMic = 4,
    Wapi = 5,
    Ccmp128 = 6,
    Open = 7,
    Ccmp256 = 8,
    Gcmp128 = 9,
    Gcmp256 = 10,
}

impl HwCipherType {
    /// Legacy simulator cipher IDs. Linux WMI commands also require the key length.
    pub const fn from_wmi_cipher(wmi_cipher: u32) -> Option<Self> {
        match wmi_cipher {
            0 => Some(HwCipherType::Open),
            1 => Some(HwCipherType::Wep104),
            2 => Some(HwCipherType::TkipWithMic),
            4 => Some(HwCipherType::Ccmp128),
            8 => Some(HwCipherType::Gcmp128),
            9 => Some(HwCipherType::Gcmp256),
            10 => Some(HwCipherType::Ccmp256),
            _ => None,
        }
    }

    /// Linux uses one cipher ID for both key sizes of each AES mode.
    pub const fn from_linux_wmi(cipher: u32, key_len: usize) -> Option<Self> {
        match (cipher, key_len) {
            (0, 0) => Some(Self::Open),
            (1, 5) => Some(Self::Wep40),
            (1, 13) => Some(Self::Wep104),
            (2, 32) => Some(Self::TkipWithMic),
            (4, 16) => Some(Self::Ccmp128),
            (4, 32) => Some(Self::Ccmp256),
            (9, 16) => Some(Self::Gcmp128),
            (9, 32) => Some(Self::Gcmp256),
            _ => None,
        }
    }

    /// Returns `true` for Linux WMI BIP (802.11w PMF IGTK) ciphers:
    /// `WMI_CIPHER_AES_CMAC (7)` and `WMI_CIPHER_AES_GMAC (10)` with 16- or 32-byte keys.
    pub const fn is_bip_linux_wmi(cipher: u32, key_len: usize) -> bool {
        matches!((cipher, key_len), (7, 16) | (7, 32) | (10, 16) | (10, 32))
    }

    /// Required key length in bytes (`0` for Open, `16` for 128-bit, `32` for 256-bit).
    pub const fn expected_key_len(self) -> usize {
        match self {
            HwCipherType::Open => 0,
            HwCipherType::Wep40 => 5,
            HwCipherType::Wep104 => 13,
            HwCipherType::Wep128 => 16,
            HwCipherType::Ccmp128 | HwCipherType::Gcmp128 => 16,
            HwCipherType::TkipNoMic
            | HwCipherType::TkipWithMic
            | HwCipherType::Ccmp256
            | HwCipherType::Gcmp256
            | HwCipherType::Wapi => 32,
        }
    }
}

/// Q6 shadow of the current transmit key and peer state. The receive
/// hardware consumes the independent descriptor in `crate::peer`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct HwPeerEntry {
    /// `+0x00`: Peer 6-byte MAC address.
    pub peer_mac: [u8; 6],
    /// `+0x06`: 12-bit Address Search Table index (`0..4095`).
    pub ast_idx: u16,
    /// `+0x08`: Virtual device ID (`0..15`).
    pub vdev_id: u8,
    /// `+0x09`: HAL cipher code, shared with the address search and RX/TX peer descriptors.
    pub key_type: u8,
    /// `+0x0a`: Key slot index (`0` PTK, `1..2` GTK, `4..5` IGTK).
    pub key_id: u8,
    /// `+0x0b`: Flags (`bit 0 = valid`, `bit 1 = pairwise`, `bit 2 = a_msdu_en`, `bit 3 = decap_eth`).
    pub flags: u8,
    /// `+0x0c`: Software peer ID (`sw_peer_id` reported in `HTT_PEER_MAP2`).
    pub sw_peer_id: u16,
    /// `+0x0e`: Hardware AST hash (`ast_hash` reported in `HTT_PEER_MAP2`).
    pub ast_hash: u16,
    /// `+0x10..+0x1f`: Reserved / `RX_REO_QUEUE` & `TQM` link metadata.
    pub metadata: [u32; 4],
    /// `+0x20..+0x3f`: Raw cipher key bytes (`0..15` for CCMP-128/GCMP-128; `0..31` for GCMP-256/CCMP-256).
    pub key: [u8; 32],
    /// Next admissible TX PN. A value of 2^48 denotes an exhausted key.
    pub tx_pn: [u8; 8],
    /// `+0x48..+0x4f`: 48-bit RX Replay Sequence Counter (`RX_PN[0..5]` + 2B pad).
    pub rx_pn: [u8; 8],
    /// `+0x50..+0x57`: 64-bit RX replay detection window bitmap.
    pub rx_replay_bitmap: u64,
    /// Last accepted mac80211 management ExtIV PN for this key.
    pub last_mgmt_host_pn: u64,
    /// Reserved hardware scratch at +0x60..+0x7f.
    pub reserved: [u32; 8],
}

const _: () = assert!(core::mem::size_of::<HwPeerEntry>() == 128);
const _: () = assert!(core::mem::align_of::<HwPeerEntry>() == 8);

impl HwPeerEntry {
    pub const FLAG_VALID: u8 = 1 << 0;
    pub const FLAG_PAIRWISE: u8 = 1 << 1;
    pub const FLAG_AMSDU_EN: u8 = 1 << 2;
    pub const FLAG_DECAP_ETH: u8 = 1 << 3;
    pub const FLAG_AUTHORIZED: u8 = 1 << 4;
    pub const FLAG_USE_4ADDR: u8 = 1 << 5;
    pub const FLAG_PTK_RETIRED: u8 = 1 << 6;
    pub const FLAG_ASSOCIATED: u8 = 1 << 7;

    /// Remove the previous association's PTK from hardware. Keep the CPU copy
    /// until DEL_KEY or replacement so a repeated install cannot reopen the port.
    pub fn retire_pairwise_key(&mut self) {
        if self.flags & Self::FLAG_PAIRWISE != 0 && self.key_type != HwCipherType::Open as u8 {
            self.flags |= Self::FLAG_PTK_RETIRED;
            self.set_authorized(false);
        }
    }

    /// Completely zeroed invalid `HwPeerEntry` used when freeing a peer slot on delete.
    pub const fn zeroed() -> Self {
        Self {
            peer_mac: [0; 6],
            ast_idx: 0,
            vdev_id: 0,
            key_type: 0,
            key_id: 0,
            flags: 0,
            sw_peer_id: 0,
            ast_hash: 0,
            metadata: [0; 4],
            key: [0; 32],
            tx_pn: [0; 8],
            rx_pn: [0; 8],
            rx_replay_bitmap: 0,
            last_mgmt_host_pn: 0,
            reserved: [0; 8],
        }
    }

    /// Create a zeroed Open (unencrypted) `HwPeerEntry` for `peer_mac`.
    pub const fn new_open(
        peer_mac: [u8; 6],
        vdev_id: u8,
        sw_peer_id: u16,
        ast_idx: u16,
        ast_hash: u16,
    ) -> Self {
        Self {
            peer_mac,
            ast_idx: ast_idx & 0x0fff,
            vdev_id,
            key_type: HwCipherType::Open as u8,
            key_id: 0,
            flags: Self::FLAG_VALID | Self::FLAG_DECAP_ETH,
            sw_peer_id,
            ast_hash,
            metadata: [0; 4],
            key: [0; 32],
            tx_pn: [0; 8],
            rx_pn: [0; 8],
            rx_replay_bitmap: 0,
            last_mgmt_host_pn: 0,
            reserved: [0; 8],
        }
    }

    pub fn matches_peer(&self, vdev_id: u8, sw_peer_id: u16, mac: [u8; 6]) -> bool {
        self.flags & Self::FLAG_VALID != 0
            && self.vdev_id == vdev_id
            && self.sw_peer_id == sw_peer_id
            && self.peer_mac == mac
    }

    /// Toggle the 802.1X / WPA2 / WPA3 peer authorization flag (`WMI_PEER_AUTHORIZE`).
    pub fn set_authorized(&mut self, authorized: bool) {
        if authorized {
            self.flags |= Self::FLAG_AUTHORIZED;
        } else {
            self.flags &= !Self::FLAG_AUTHORIZED;
        }
    }

    /// Toggle 4-address WDS mode (`WMI_PEER_USE_4ADDR`).
    pub fn set_use_4addr(&mut self, use_4addr: bool) {
        if use_4addr {
            self.flags |= Self::FLAG_USE_4ADDR;
        } else {
            self.flags &= !Self::FLAG_USE_4ADDR;
        }
    }

    /// Returns `true` when `key_id` addresses an 802.11w PMF IGTK slot (`4` or `5`).
    pub const fn is_igtk_key_id(key_id: u8) -> bool {
        matches!(key_id, 4 | 5)
    }

    /// Update only the selected key. A repeated install keeps the live packet
    /// counters, a late delete of the old GTK cannot clear its replacement,
    /// and group IGTK (`key_id` 4/5) BIP-CMAC/GMAC installs/deletes are
    /// accepted cleanly without mutating or corrupting GTK slots `0..=3`.
    pub fn apply_linux_key(
        &mut self,
        cipher: u32,
        key_id: u8,
        pairwise: bool,
        key: &[u8],
        rx_pn: [u8; 8],
    ) -> bool {
        if Self::is_igtk_key_id(key_id) {
            if pairwise {
                return false;
            }
            return (cipher == 0 && key.is_empty())
                || HwCipherType::is_bip_linux_wmi(cipher, key.len());
        }
        if key_id > 3 {
            return false;
        }
        let Some(mode) = HwCipherType::from_linux_wmi(cipher, key.len()) else {
            return false;
        };
        if mode == HwCipherType::Open {
            if self.key_id != key_id {
                return true;
            }
            if !pairwise {
                *self = Self::zeroed();
                return true;
            }
            self.set_authorized(false);
        } else if self.key_type == mode as u8
            && self.key[..key.len()] == *key
            && (self.flags & Self::FLAG_PAIRWISE != 0) == pairwise
        {
            if self.flags & Self::FLAG_PTK_RETIRED != 0 {
                return false;
            }
            self.key_id = key_id;
            if u64::from_le_bytes(rx_pn) > u64::from_le_bytes(self.rx_pn) {
                self.rx_pn = rx_pn;
            }
            return true;
        }
        if self.install_key(mode, key_id, pairwise, key).is_err() {
            return false;
        }
        if mode != HwCipherType::Open {
            self.rx_pn = rx_pn;
        }
        true
    }

    /// Install a hardware key (`Open`, `Ccmp128`, `Gcmp128`, `Gcmp256`, etc.) and reset TX/RX PN.
    pub fn install_key(
        &mut self,
        cipher: HwCipherType,
        key_id: u8,
        pairwise: bool,
        key_bytes: &[u8],
    ) -> Result<()> {
        let expected = cipher.expected_key_len();
        if key_bytes.len() != expected {
            return Err(HwError::InvalidLength {
                expected,
                actual: key_bytes.len(),
            });
        }

        self.key_type = cipher as u8;
        self.key_id = key_id;
        self.flags &= !Self::FLAG_PTK_RETIRED;
        if pairwise {
            self.flags |= Self::FLAG_PAIRWISE;
        } else {
            self.flags &= !Self::FLAG_PAIRWISE;
        }

        self.key = [0u8; 32];
        let mut i = 0usize;
        while i < key_bytes.len() {
            self.key[i] = key_bytes[i];
            i += 1;
        }

        // Start TX PN at 1 (802.11 requires non-zero PN on first encrypted MPDU).
        self.tx_pn = [1, 0, 0, 0, 0, 0, 0, 0];
        self.rx_pn = [0; 8];
        self.rx_replay_bitmap = 0;
        self.last_mgmt_host_pn = 0;
        Ok(())
    }
}

/// Software-tracked 802.11w PMF IGTK entry (`key_id` 4 or 5) kept separate from
/// the 4-slot hardware `RxPeerEntry` / `HwPeerEntry` PTK+GTK table (`0..=3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwIgtkEntry {
    pub vdev_id: u8,
    pub key_id: u8,
    pub cipher: u8,
    pub key_len: u8,
    pub valid: bool,
    pub key: [u8; 32],
    pub ipn: [u8; 6],
}

impl HwIgtkEntry {
    pub const fn zeroed() -> Self {
        Self {
            vdev_id: 0,
            key_id: 0,
            cipher: 0,
            key_len: 0,
            valid: false,
            key: [0; 32],
            ipn: [0; 6],
        }
    }

    /// Install or delete a Linux WMI IGTK (`key_id` 4 or 5, `!pairwise`, BIP-CMAC/GMAC).
    pub fn apply_linux_igtk(
        &mut self,
        vdev_id: u8,
        cipher: u32,
        key_id: u8,
        pairwise: bool,
        key: &[u8],
        rx_pn: [u8; 8],
    ) -> bool {
        if !HwPeerEntry::is_igtk_key_id(key_id) || pairwise {
            return false;
        }
        if cipher == 0 && key.is_empty() {
            if self.valid && self.vdev_id == vdev_id && self.key_id == key_id {
                *self = Self::zeroed();
            }
            return true;
        }
        if !HwCipherType::is_bip_linux_wmi(cipher, key.len()) {
            return false;
        }
        self.vdev_id = vdev_id;
        self.key_id = key_id;
        self.cipher = cipher as u8;
        self.key_len = key.len() as u8;
        self.valid = true;
        self.key = [0; 32];
        self.key[..key.len()].copy_from_slice(key);
        self.ipn.copy_from_slice(&rx_pn[..6]);
        true
    }
}

/// Hardware WLAN Crypto (`CRYPTO`, `WMACn + 0x27000`) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CryptoController {
    mac: WmacId,
}

impl CryptoController {
    pub const GLOBAL_CTRL: u32 = 0x0014;
    pub const CLOCK_GATE_DISABLE: u32 = 0x0018;
    pub const FIPS_CONTROL: u32 = 0x0020;
    pub const MISC_ENABLE: u32 = 0x0084;
    pub const R1_STATUS: u32 = 0x1000;

    pub const GLOBAL_CTRL_KEEP_MASK: u32 = 0x1f00_00ff;
    pub const GLOBAL_CTRL_BYPASS_CFG: u32 = 0x000f_0000;
    pub const GLOBAL_CTRL_ACTIVE_CFG: u32 = 0x0010_0000;

    /// Create a `CryptoController` bound to `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical base address of `MAC_CRYPTO_REG`.
    pub const fn phys_base(&self) -> u32 {
        WmacSubBlock::Crypto.phys_base(self.mac)
    }

    /// Physical address of a `CRYPTO` register at `offset`.
    pub const fn reg(&self, offset: u32) -> u32 {
        self.phys_base() + offset
    }

    /// Stock IPQ8074 Q6 at 0x4b1a1498 selects bit 20 for management QoS.
    pub fn enable_key_cache<IO: RegIo>(&self, io: &mut IO) {
        self.configure_global(io, false, Self::GLOBAL_CTRL_ACTIVE_CFG);
    }

    /// Configure `CRYPTO+0x0014` (`0x4b1a14cc..0x4b1a14dc`). Pass `bypass = true` to set
    /// `0x000f_0000`, or `bypass = false` with active `cfg`.
    pub fn configure_global<IO: RegIo>(&self, io: &mut IO, bypass: bool, cfg: u32) {
        let val = if bypass {
            Self::GLOBAL_CTRL_BYPASS_CFG
        } else {
            cfg & !Self::GLOBAL_CTRL_KEEP_MASK
        };
        io.rmw_keep(
            self.reg(Self::GLOBAL_CTRL),
            Self::GLOBAL_CTRL_KEEP_MASK,
            val,
        );
        io.barrier();
    }
}

// ============================================================================
// 7. LMAC `PDG` (+0x00000) / `TXDMA` (+0x03000) FES Descriptor Builder
// ============================================================================

/// 802.11 PPDU modulation type in `PDG_FES_SETUP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PpduPktType {
    Dot11a = 0,
    Dot11b = 1,
    Dot11nHt = 2,
    Dot11acVht = 3,
    Dot11axHe = 4,
}

/// 802.11 channel bandwidth in `PDG_FES_SETUP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum PpduBw {
    Bw20 = 0,
    Bw40 = 1,
    Bw80 = 2,
    Bw160 = 3,
}

/// Expected over-the-air response frame type in `PDG_FES_SETUP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum FesResponseType {
    NoResponse = 0,
    Ack = 1,
    Ba64 = 2,
    Ba256 = 3,
    Cts = 4,
}

/// Typed `#[repr(C)]` `PDG_FES_SETUP` + `TX_FES_SETUP` descriptor submitted on an `HWSCH` FES ring
/// to transmit a Beacon or 802.11 Management frame through `HWSCH -> PDG -> TXDMA -> TXPCU -> PHY`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct PdgFesSetupDesc {
    /// `+0x00`: Hardware TLV header (`len << 16 | tag`).
    pub tlv_hdr: u32,
    /// `+0x04`: Schedule ID (opaque Q6 token returned in `TX_FES_STATUS`).
    pub schedule_id: u32,
    /// `+0x08`: `[3:0]` pkt_type, `[5:4]` bw, `[11:8]` rate_mcs, `[13:12]` nss_minus1,
    ///          `[15:14]` gi_ltf, `[16]` ldpc, `[17]` stbc, `[21:18]` tx_chain_mask,
    ///          `[29:22]` tx_power_half_dbm, `[31:30]` reserved.
    pub rate_ctrl: u32,
    /// `+0x0c`: `[2:0]` response_type, `[7:4]` vdev_id, `[19:8]` ast_idx, `[20]` is_beacon,
    ///          `[21]` encrypt_en, `[22]` insert_tsf, `[31:24]` retry_limit.
    pub fes_ctrl: u32,
    /// `+0x10`: Physical DDR address `[31:0]` of the raw 802.11 frame buffer.
    pub frame_paddr_lo: u32,
    /// `+0x14`: Physical DDR address `[39:32]` of the raw 802.11 frame buffer.
    pub frame_paddr_hi: u32,
    /// `+0x18`: Exact frame length in bytes (excluding FCS; hardware appends 4-byte FCS).
    pub frame_len: u16,
    /// `+0x1a`: 802.11 Duration/ID override (0 = hardware `PDG` auto-calculates duration).
    pub duration_us: u16,
    /// `+0x1c`: Optional `desc_id` cookie (matches `WMI_MGMT_TX_SEND_CMDID::desc_id`).
    pub mgmt_desc_id: u32,
}

const _: () = assert!(core::mem::size_of::<PdgFesSetupDesc>() == 32);

/// Builder for [`PdgFesSetupDesc`] (Beacons, Probe Responses, Auth, Assoc, Action frames).
#[derive(Debug, Clone, Copy)]
pub struct PdgFesBuilder {
    schedule_id: u32,
    pkt_type: PpduPktType,
    bw: PpduBw,
    rate_mcs: u8,
    nss: u8,
    gi_ltf: u8,
    ldpc: bool,
    tx_chain_mask: u8,
    tx_power_half_dbm: u8,
    response_type: FesResponseType,
    vdev_id: u8,
    ast_idx: u16,
    is_beacon: bool,
    encrypt_en: bool,
    insert_tsf: bool,
    retry_limit: u8,
    frame_paddr: u64,
    frame_len: u16,
    mgmt_desc_id: u32,
}

impl PdgFesBuilder {
    /// Legacy 802.11a/g 6 Mbps OFDM rate code (`SIGNAL` nibble `0x3`).
    pub const RATE_OFDM_6M: u8 = 0x3;
    /// Legacy 802.11b 1 Mbps CCK rate code (`0x0`).
    pub const RATE_CCK_1M: u8 = 0x0;
    /// `PDG_FES_SETUP` TLV tag constant.
    pub const TLV_TAG_PDG_FES_SETUP: u32 = 0x0000_0048;

    /// Pre-configured builder for an 802.11 Beacon frame (`NoResponse`, hardware TSF stamp enabled).
    pub const fn for_beacon(vdev_id: u8, is_5ghz: bool, frame_paddr: u64, frame_len: u16) -> Self {
        let (pkt_type, rate_mcs) = if is_5ghz {
            (PpduPktType::Dot11a, Self::RATE_OFDM_6M)
        } else {
            (PpduPktType::Dot11b, Self::RATE_CCK_1M)
        };
        Self {
            schedule_id: 0,
            pkt_type,
            bw: PpduBw::Bw20,
            rate_mcs,
            nss: 1,
            gi_ltf: 0,
            ldpc: false,
            tx_chain_mask: 0x0f,
            tx_power_half_dbm: 40, // 20.0 dBm
            response_type: FesResponseType::NoResponse,
            vdev_id,
            ast_idx: 0,
            is_beacon: true,
            encrypt_en: false,
            insert_tsf: true,
            retry_limit: 1,
            frame_paddr,
            frame_len,
            mgmt_desc_id: 0,
        }
    }

    /// Pre-configured builder for a unicast 802.11 Management frame (`Ack` expected, retries = 7).
    pub const fn for_mgmt(
        vdev_id: u8,
        is_5ghz: bool,
        frame_paddr: u64,
        frame_len: u16,
        mgmt_desc_id: u32,
    ) -> Self {
        let (pkt_type, rate_mcs) = if is_5ghz {
            (PpduPktType::Dot11a, Self::RATE_OFDM_6M)
        } else {
            (PpduPktType::Dot11b, Self::RATE_CCK_1M)
        };
        Self {
            schedule_id: mgmt_desc_id,
            pkt_type,
            bw: PpduBw::Bw20,
            rate_mcs,
            nss: 1,
            gi_ltf: 0,
            ldpc: false,
            tx_chain_mask: 0x0f,
            tx_power_half_dbm: 40,
            response_type: FesResponseType::Ack,
            vdev_id,
            ast_idx: 0,
            is_beacon: false,
            encrypt_en: false,
            insert_tsf: false,
            retry_limit: 7,
            frame_paddr,
            frame_len,
            mgmt_desc_id,
        }
    }

    /// Override modulation type, bandwidth, MCS, spatial streams (`1..4`), and LDPC flag.
    pub const fn with_rate(
        mut self,
        pkt_type: PpduPktType,
        bw: PpduBw,
        rate_mcs: u8,
        nss: u8,
        ldpc: bool,
    ) -> Self {
        self.pkt_type = pkt_type;
        self.bw = bw;
        self.rate_mcs = rate_mcs;
        self.nss = if nss == 0 {
            1
        } else if nss > 4 {
            4
        } else {
            nss
        };
        self.ldpc = ldpc;
        self
    }

    /// Override TX chain mask (`0x01..0x0f`) and TX power in 0.5 dBm units.
    pub const fn with_rf(mut self, tx_chain_mask: u8, tx_power_half_dbm: u8) -> Self {
        self.tx_chain_mask = tx_chain_mask & 0x0f;
        self.tx_power_half_dbm = tx_power_half_dbm;
        self
    }

    /// Enable hardware encryption using `ast_idx` (`peer_entry` lookup).
    pub const fn with_crypto(mut self, ast_idx: u16, encrypt_en: bool) -> Self {
        self.ast_idx = ast_idx & 0x0fff;
        self.encrypt_en = encrypt_en;
        self
    }

    /// Override expected response type (`NoResponse`, `Ack`, `Ba64`, `Ba256`, `Cts`).
    pub const fn with_response(mut self, response_type: FesResponseType) -> Self {
        self.response_type = response_type;
        self
    }

    /// Finalize into a hardware-ready 32-byte [`PdgFesSetupDesc`].
    pub const fn build(self) -> PdgFesSetupDesc {
        let nss_minus1 = if self.nss == 0 {
            0
        } else {
            (self.nss - 1) & 0x03
        };
        let rate_ctrl = ((self.pkt_type as u32) & 0x0f)
            | (((self.bw as u32) & 0x03) << 4)
            | (((self.rate_mcs & 0x0f) as u32) << 8)
            | ((nss_minus1 as u32) << 12)
            | (((self.gi_ltf & 0x03) as u32) << 14)
            | (if self.ldpc { 1u32 << 16 } else { 0 })
            | (((self.tx_chain_mask & 0x0f) as u32) << 18)
            | ((self.tx_power_half_dbm as u32) << 22);

        let fes_ctrl = ((self.response_type as u32) & 0x07)
            | (((self.vdev_id & 0x0f) as u32) << 4)
            | (((self.ast_idx & 0x0fff) as u32) << 8)
            | (if self.is_beacon { 1u32 << 20 } else { 0 })
            | (if self.encrypt_en { 1u32 << 21 } else { 0 })
            | (if self.insert_tsf { 1u32 << 22 } else { 0 })
            | ((self.retry_limit as u32) << 24);

        let tlv_hdr = (28u32 << 16) | Self::TLV_TAG_PDG_FES_SETUP;

        PdgFesSetupDesc {
            tlv_hdr,
            schedule_id: self.schedule_id,
            rate_ctrl,
            fes_ctrl,
            frame_paddr_lo: self.frame_paddr as u32,
            frame_paddr_hi: ((self.frame_paddr >> 32) as u32) & 0xff,
            frame_len: self.frame_len,
            duration_us: 0,
            mgmt_desc_id: self.mgmt_desc_id,
        }
    }
}

// ============================================================================
// 8. LMAC `RXOLE` (+0x15000) & `TXOLE` (+0x1e000) Decap/Encap & Toeplitz RSS
// ============================================================================

/// 802.11 <-> 802.3 header translation mode for `RXOLE` and `TXOLE`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum OleTranslationMode {
    /// Raw 802.11 frames (no header translation).
    Raw = 0,
    /// Native Wi-Fi (802.11 header without QoS/LLC stripping).
    NativeWifi = 1,
    /// Ethernet II (802.11 <-> 802.3 + RFC 1042 SNAP/LLC; standard for `ath11k` & NSS).
    Ethernet = 2,
}

/// RX Offload Engine (`RXOLE`, `WMACn + 0x15000`) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RxOleController {
    mac: WmacId,
}

impl RxOleController {
    pub const GLOBAL_CFG: u32 = 0x0008;
    pub const DECAP_CFG: u32 = 0x000c;
    pub const AST_LOOKUP_CFG: u32 = 0x0010;
    pub const ROUTE_MASK0: u32 = 0x0060;
    pub const ROUTE_MASK1: u32 = 0x0064;
    pub const ROUTE_MASK2: u32 = 0x006c;
    pub const TOEPLITZ_ENABLE0: u32 = 0x0074;
    pub const TOEPLITZ_SEED0_BASE: u32 = 0x0078;
    pub const TOEPLITZ_ENABLE1: u32 = 0x0094;
    pub const TOEPLITZ_SEED1_BASE: u32 = 0x0098;
    pub const TOEPLITZ_GLOBAL_CTRL: u32 = 0x00a8;

    /// Create an `RxOleController` bound to `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical base address of `RXOLE_MAC_RXOLE_REG`.
    pub const fn phys_base(&self) -> u32 {
        WmacSubBlock::Rxole.phys_base(self.mac)
    }

    /// Physical address of an `RXOLE` register at `offset`.
    pub const fn reg(&self, offset: u32) -> u32 {
        self.phys_base() + offset
    }

    /// Configure 802.11 -> 802.3 decapsulation, checksum offload, and AST lookup.
    pub fn configure_decap<IO: RegIo>(
        &self,
        io: &mut IO,
        mode: OleTranslationMode,
        enable_ast_lookup: bool,
        enable_csum_offload: bool,
    ) {
        let mut global = 1u32; // RXOLE enable
        if enable_csum_offload {
            global |= 1 << 4;
        }
        io.write32(self.reg(Self::GLOBAL_CFG), global);
        io.write32(self.reg(Self::DECAP_CFG), mode as u32);
        let ast_val = if enable_ast_lookup { 1 } else { 0 };
        io.write32_barrier(self.reg(Self::AST_LOOKUP_CFG), ast_val);
    }

    /// Program the 128-bit Toeplitz RSS hash seed (IPv4/IPv6 banks `+0x0078..+0x0084`
    /// and `+0x0098..+0x00a4`) and enable RSS hashing for `REO2SW1..4` steering (`0x4b19e76c..0x4b19e814`).
    pub fn configure_toeplitz_rss<IO: RegIo>(
        &self,
        io: &mut IO,
        seed: &[u32; 4],
        enable_mask: u32,
    ) {
        let mut i = 0usize;
        while i < 4 {
            io.write32(
                self.reg(Self::TOEPLITZ_SEED0_BASE + (i as u32) * 4),
                seed[i],
            );
            io.write32(
                self.reg(Self::TOEPLITZ_SEED1_BASE + (i as u32) * 4),
                seed[i],
            );
            i += 1;
        }
        io.write32(self.reg(Self::TOEPLITZ_ENABLE0), enable_mask);
        io.write32(self.reg(Self::TOEPLITZ_ENABLE1), enable_mask);
        io.write32_barrier(Self::reg(self, Self::TOEPLITZ_GLOBAL_CTRL), enable_mask);
    }
}

/// TX Offload Engine (`TXOLE`, `WMACn + 0x1e000`) controller.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TxOleController {
    mac: WmacId,
}

impl TxOleController {
    pub const GLOBAL_CFG: u32 = 0x0004;
    pub const ENCAP_CFG: u32 = 0x0010;
    pub const TSO_CSUM_CFG: u32 = 0x0014;
    pub const R1_STATUS: u32 = 0x1000;

    /// Create a `TxOleController` bound to `mac`.
    pub const fn new(mac: WmacId) -> Self {
        Self { mac }
    }

    /// Physical base address of `TXOLE_MAC_TXOLE_REG`.
    pub const fn phys_base(&self) -> u32 {
        WmacSubBlock::Txole.phys_base(self.mac)
    }

    /// Physical address of a `TXOLE` register at `offset`.
    pub const fn reg(&self, offset: u32) -> u32 {
        self.phys_base() + offset
    }

    /// Configure 802.3 -> 802.11 encapsulation, TSO, and IP/TCP/UDP checksum insertion.
    pub fn configure_encap<IO: RegIo>(
        &self,
        io: &mut IO,
        mode: OleTranslationMode,
        enable_tso: bool,
        enable_csum: bool,
    ) {
        io.write32(self.reg(Self::GLOBAL_CFG), 1);
        io.write32(self.reg(Self::ENCAP_CFG), mode as u32);
        let mut offload = 0u32;
        if enable_tso {
            offload |= 1 << 0;
        }
        if enable_csum {
            offload |= 1 << 1;
        }
        io.write32_barrier(self.reg(Self::TSO_CSUM_CFG), offload);
    }
}

// ============================================================================
// 9. UMAC Peer Data-Plane Descriptors (`TCL` AST, `TQM` Flow/MPDU, `REO` LUT)
// ============================================================================

/// 16-byte hardware `TCL` Address Search Table (AST) entry written at `AST_DDR_BASE + ast_idx * 16`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct TclAstEntry {
    pub mac_lo: u32,
    pub mac_hi_vdev_valid: u32,
    pub sw_hw_peer_id: u32,
    pub flow_table_base_idx: u32,
}

const _: () = assert!(core::mem::size_of::<TclAstEntry>() == 16);

impl TclAstEntry {
    pub const fn zeroed() -> Self {
        Self {
            mac_lo: 0,
            mac_hi_vdev_valid: 0,
            sw_hw_peer_id: 0,
            flow_table_base_idx: 0,
        }
    }

    pub const fn new(
        mac: [u8; 6],
        vdev_id: u8,
        sw_peer_id: u16,
        hw_peer_id: u16,
        flow_table_base_idx: u32,
    ) -> Self {
        let mac_lo = u32::from_le_bytes([mac[0], mac[1], mac[2], mac[3]]);
        let mac_hi_vdev_valid =
            (mac[4] as u32) | ((mac[5] as u32) << 8) | ((vdev_id as u32) << 16) | (1u32 << 24);
        let sw_hw_peer_id = (sw_peer_id as u32) | (((hw_peer_id & 0x0fff) as u32) << 16);
        Self {
            mac_lo,
            mac_hi_vdev_valid,
            sw_hw_peer_id,
            flow_table_base_idx,
        }
    }

    /// Returns `true` when bit 24 (`valid`) is set in `mac_hi_vdev_valid`.
    pub const fn is_valid(&self) -> bool {
        (self.mac_hi_vdev_valid & (1u32 << 24)) != 0
    }
}

/// Compact 64-byte per-peer `TQM` `TX_MSDU_FLOW` descriptor (`0x4b2298b0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct TqmTxMsduFlowDesc {
    pub info0: u32,
    pub mpdu_queue_paddr_lo: u32,
    pub mpdu_queue_paddr_hi: u32,
    pub sw_peer_id_and_tid: u32,
    pub reserved: [u32; 12],
}

const _: () = assert!(core::mem::size_of::<TqmTxMsduFlowDesc>() == 64);

impl TqmTxMsduFlowDesc {
    /// Active TID 0..15 bitmask (`0xffff`).
    pub const ALL_TIDS_MASK: u16 = 0xffff;

    pub const fn zeroed() -> Self {
        Self {
            info0: 0,
            mpdu_queue_paddr_lo: 0,
            mpdu_queue_paddr_hi: 0,
            sw_peer_id_and_tid: 0,
            reserved: [0; 12],
        }
    }

    pub const fn new(sw_peer_id: u16, tid: u8, mpdu_queue_paddr: u64) -> Self {
        let flow_num = ((sw_peer_id as u32) << 4) | ((tid as u32) & 0x0f);
        Self {
            info0: 0x0000_0003 | (flow_num << 8), // descriptor_valid | flow_valid
            mpdu_queue_paddr_lo: mpdu_queue_paddr as u32,
            mpdu_queue_paddr_hi: ((mpdu_queue_paddr >> 32) as u32) & 0xff,
            sw_peer_id_and_tid: (sw_peer_id as u32) | (((tid & 0x0f) as u32) << 16),
            reserved: [0; 12],
        }
    }

    /// Record the active 16-bit TID (`0..=15`) bitmap handled by this peer's TQM flow block.
    pub fn set_tid_bitmap(&mut self, tid_mask: u16) {
        self.reserved[0] = u32::from(tid_mask);
    }

    /// Return the programmed 16-bit TID (`0..=15`) bitmap.
    pub const fn tid_bitmap(&self) -> u16 {
        (self.reserved[0] & 0xffff) as u16
    }

    /// Returns `true` when `descriptor_valid | flow_valid` bits are set.
    pub const fn is_valid(&self) -> bool {
        (self.info0 & 0x3) == 0x3
    }
}

/// Compact 64-byte per-peer `TQM` `TX_MPDU_QUEUE` descriptor (`0x4b2298b0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct TqmTxMpduQueueDesc {
    pub info0: u32,
    pub sw_peer_id_and_tid: u32,
    pub ba_window_and_sn: u32,
    pub reserved: [u32; 13],
}

const _: () = assert!(core::mem::size_of::<TqmTxMpduQueueDesc>() == 64);

impl TqmTxMpduQueueDesc {
    pub const fn zeroed() -> Self {
        Self {
            info0: 0,
            sw_peer_id_and_tid: 0,
            ba_window_and_sn: 0,
            reserved: [0; 13],
        }
    }

    pub const fn new(sw_peer_id: u16, tid: u8, ba_window_size: u16) -> Self {
        Self {
            info0: 0x0000_0001, // descriptor_valid
            sw_peer_id_and_tid: (sw_peer_id as u32) | (((tid & 0x0f) as u32) << 16),
            ba_window_and_sn: ba_window_size as u32,
            reserved: [0; 13],
        }
    }

    /// Record the active 16-bit TID (`0..=15`) bitmap handled by this peer's TQM MPDU queue block.
    pub fn set_tid_bitmap(&mut self, tid_mask: u16) {
        self.reserved[0] = u32::from(tid_mask);
    }

    /// Return the programmed 16-bit TID (`0..=15`) bitmap.
    pub const fn tid_bitmap(&self) -> u16 {
        (self.reserved[0] & 0xffff) as u16
    }

    /// Returns `true` when `descriptor_valid` is set.
    pub const fn is_valid(&self) -> bool {
        (self.info0 & 0x1) != 0
    }
}

/// 8-byte `REO` `QDESC_LUT` entry mapping `(hw_peer_id, tid)` -> Host `RX_REO_QUEUE` paddr
/// populated by `WMI_PEER_REORDER_QUEUE_SETUP_CMDID (0x0000_6013)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(C, align(8))]
pub struct ReoQdescLutEntry {
    pub queue_paddr_lo: u32,
    pub queue_paddr_hi_and_ctrl: u32,
}

const _: () = assert!(core::mem::size_of::<ReoQdescLutEntry>() == 8);

impl ReoQdescLutEntry {
    /// Total TID slots reserved per peer (`TID 0..=15` QoS + `16` non-QoS).
    pub const TIDS_PER_PEER: usize = 17;

    pub const fn zeroed() -> Self {
        Self {
            queue_paddr_lo: 0,
            queue_paddr_hi_and_ctrl: 0,
        }
    }

    pub const fn new(queue_paddr: u64, ba_window_size: u16) -> Self {
        Self {
            queue_paddr_lo: queue_paddr as u32,
            queue_paddr_hi_and_ctrl: (((queue_paddr >> 32) as u32) & 0xff)
                | (1u32 << 8) // valid
                | ((ba_window_size as u32) << 16),
        }
    }

    /// Compute the deterministic `REO_QDESC_LUT` slot index for `(sw_peer_id, tid)`.
    pub const fn lut_slot(sw_peer_id: u16, tid: u8, total_slots: usize) -> usize {
        if total_slots == 0 {
            return 0;
        }
        ((sw_peer_id as usize) * Self::TIDS_PER_PEER + ((tid & 0x1f) as usize)) % total_slots
    }

    /// Returns `true` when the `valid` bit (`bit[8]`) is set.
    pub const fn is_valid(&self) -> bool {
        (self.queue_paddr_hi_and_ctrl & (1u32 << 8)) != 0
    }
}

/// Linux `ath11k` `WMI_PEER_SET_PARAM_CMDID (0x0000_6004)` parameter identifiers (`wmi.h`).
pub mod wmi_peer_param {
    pub const SMPS_STATE: u32 = 0x1;
    pub const AMPDU: u32 = 0x2;
    pub const AUTHORIZE: u32 = 0x3;
    pub const CHWIDTH: u32 = 0x4;
    pub const NSS: u32 = 0x5;
    pub const USE_4ADDR: u32 = 0x6;
    pub const PHYMODE: u32 = 0x8;
}

/// Wire header for `HTT_T2H_MSG_TYPE_PPDU_STATS_IND (0x1d)` matching Linux `ath11k/dp.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttPpduStatsIndHeader {
    pub pdev_id: u8,
    pub payload_size: u16,
    pub ppdu_id: u32,
    pub timestamp_us: u32,
}

impl HttPpduStatsIndHeader {
    pub const MSG_TYPE: u8 = 0x1d;
    pub const HEADER_BYTES: usize = 12;

    /// Encode the 12-byte `HTT_T2H_MSG_TYPE_PPDU_STATS_IND` header (little-endian).
    pub fn encode(&self) -> [u8; Self::HEADER_BYTES] {
        let mut out = [0u8; Self::HEADER_BYTES];
        let w0 = u32::from(Self::MSG_TYPE)
            | (u32::from(self.pdev_id) << 8)
            | (u32::from(self.payload_size) << 16);
        let b0 = w0.to_le_bytes();
        let b1 = self.ppdu_id.to_le_bytes();
        let b2 = self.timestamp_us.to_le_bytes();
        out[0..4].copy_from_slice(&b0);
        out[4..8].copy_from_slice(&b1);
        out[8..12].copy_from_slice(&b2);
        out
    }

    /// Parse a 12-byte `HTT_T2H_MSG_TYPE_PPDU_STATS_IND` payload prefix.
    pub fn parse(payload: &[u8]) -> Option<Self> {
        if payload.len() < Self::HEADER_BYTES || payload[0] != Self::MSG_TYPE {
            return None;
        }
        let w0 = u32::from_le_bytes([payload[0], payload[1], payload[2], payload[3]]);
        let ppdu_id = u32::from_le_bytes([payload[4], payload[5], payload[6], payload[7]]);
        let timestamp_us = u32::from_le_bytes([payload[8], payload[9], payload[10], payload[11]]);
        Some(Self {
            pdev_id: ((w0 >> 8) & 0xff) as u8,
            payload_size: ((w0 >> 16) & 0xffff) as u16,
            ppdu_id,
            timestamp_us,
        })
    }
}

/// Thermal safety constants for `WMI_PDEV_TEMPERATURE_EVENTID (0x0000_4008)`.
pub mod pdev_thermal {
    /// Conservative passive-RX baseline temperature in degrees Celsius.
    pub const DEFAULT_BASELINE_TEMP_C: i32 = 45;
    /// Safe sustained TX thermal ceiling in degrees Celsius (`< 65°C` gate).
    pub const SAFE_TX_MAX_TEMP_C: i32 = 65;

    /// Returns `true` when `temp_c` is strictly below the safe TX ceiling (`< 65°C`).
    pub const fn is_within_safe_tx_limit(temp_c: i32) -> bool {
        temp_c < SAFE_TX_MAX_TEMP_C
    }
}
