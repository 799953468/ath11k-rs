//! Simulated Qualcomm **IPQ8074 (Hawkeye hw2.0)** WCSS Hardware MMIO Bus,
//! Cortex-M3 `PCSS` / `PCSS_DMAC0` / `PDMEM` IPC emulator, sparse DDR memory model,
//! and real-time Hardware Safety & Brownout Fault Detector.
//!
//! Implements both [`ath11k_wcss_hw::umac_lmac_hw::RegIo`] and
//! [`ath11k_wcss_hw::rf_cal::RfMmio`] so every UMAC, LMAC, and RF/PLL/Cal driver runs
//! unmodified against deterministic local silicon models.

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::fmt;

use ath11k_wcss_hw::hwio::wcss;
use ath11k_wcss_hw::lmac::{WmacId, WmacSubBlock};
use ath11k_wcss_hw::rf_cal::{
    phy_regs, rfa_clk_regs, PhyId, RfMmio, TpcOlpcController, RFA_CHIP_ID_FAULT_SENTINEL,
};
use ath11k_wcss_hw::umac_lmac_hw::{
    reo_reg, tcl_reg, wbm_umcmn_reg, HwschController, RegIo, RxPcuController, RxdmaController,
    RxdmaRingKind, SfmController, TxPcuController,
};

// ============================================================================
// Constants: TZ-Locked ELF Region, Stock 512 KiB DMA Window & M3 IPC Offsets
// ============================================================================

/// Inclusive start of the TrustZone XPU-locked Q6 ELF `PT_LOAD` DDR region.
pub const TZ_LOCKED_ELF_DDR_START: u32 = 0x4b10_0000;
/// Inclusive end of the TrustZone XPU-locked Q6 ELF `PT_LOAD` DDR region.
pub const TZ_LOCKED_ELF_DDR_END: u32 = 0x4b89_ffff;

/// Inclusive start of the proven-safe stock 512 KiB Q6 CE/DMA scratch DDR window.
pub const STOCK_Q6_DMA_POOL_START: u32 = 0x4b90_0000;
/// Inclusive end of the proven-safe stock 512 KiB Q6 CE/DMA scratch DDR window.
pub const STOCK_Q6_DMA_POOL_END: u32 = 0x4b97_ffff;

/// Default simulated external RFIC Chip IDs (`phyBase + 0x1c8004`).
pub const DEFAULT_PHYA0_CHIP_ID: u32 = 0x4005_0510; // QCN5054 Iron v2.10
pub const DEFAULT_PHYA1_CHIP_ID: u32 = 0x4005_0510; // QCN5054 Iron v2.10
pub const DEFAULT_PHYB_CHIP_ID: u32 = 0x4005_0200; // Live QNAP 301w QCN5024 readback

/// `PCSS` & `PCSS_DMAC0` offsets relative to `phyBase`.
pub const PCSS_M3_CTRL_OFF: u32 = 0x0008_0010;
pub const PCSS_Q6_TO_M3_IPC_OFF: u32 = 0x0008_0024;
pub const PCSS_DMAC0_OFF: u32 = 0x0008_0400;
pub const PCSS_DMAC0_END: u32 = 0x0008_04a0;

pub const DMAC_GO_OFF: u32 = 0x00;
pub const DMAC_EN_OFF: u32 = 0x40;
pub const DMAC_CTRL_OFF: u32 = 0x80;
pub const DMAC_SRC_LO_OFF: u32 = 0x84;
pub const DMAC_DST_LO_OFF: u32 = 0x88;
pub const DMAC_SRC_HI_OFF: u32 = 0x90;
pub const DMAC_DST_HI_OFF: u32 = 0x94;

/// Shared M3 `PDMEM` mailbox & 12-ring IPC arena offsets (`phyBase + offset`).
pub const PDMEM_SIZE: usize = 0x0008_0000;
pub const PDMEM_IPC_MAGIC_OFF: u32 = 0x0480;
pub const PDMEM_IPC_RING_DIR_OFF: u32 = 0x0484;
pub const PDMEM_BOOT_STATUS_OFF: u32 = 0x0488;
pub const PDMEM_FEATURE_MASK_OFF: u32 = 0x0940;
pub const PDMEM_IPC_RING_ARENA_OFF: u32 = 0x0004_eee0;

pub const IPC_MAGIC_EXPECTED: u32 = 0x0000_0006;
pub const IPC_NUM_RINGS: u32 = 12;
pub const IPC_RING_ENTRIES: u32 = 16;
pub const IPC_PONG_VALUE: u32 = 0x0000_a6a6;

/// `PcssIpcRingDir` offsets relative to `PDMEM_IPC_RING_ARENA_OFF`.
pub const DIR_NUM_RINGS_OFF: u32 = 0x00;
pub const DIR_IRQ_PENDING_BASE: u32 = 0x04;
pub const DIR_RING_DESC_OFF_BASE: u32 = 0x34;

/// `PcssIpcRingDesc` field offsets (matching `firmware/q6-fw/src/m3_loader.rs`).
pub const DESC_BUF_OFFSET: u32 = 0x00;
pub const DESC_NUM_ENTRIES: u32 = 0x08;
pub const DESC_WRITE_IDX: u32 = 0x2c;
pub const DESC_READ_IDX: u32 = 0x34;
pub const DESC_INITIALIZED: u32 = 0x48;

const RING_DESC_STRIDE: u32 = 0x50;
const RING0_DESC_OFF: u32 = PDMEM_IPC_RING_ARENA_OFF + 0x0080;
const RING_BUF_BASE_OFF: u32 = 0x0004_d000;
const RING_BUF_STRIDE: u32 = 0x0080; // 16 entries * 8 B

const DDR_PAGE_SIZE: usize = 4096;
const DDR_PAGE_MASK: u32 = !(DDR_PAGE_SIZE as u32 - 1);

// ============================================================================
// Hardware Safety & Brownout Fault Detector Types
// ============================================================================

/// Specific hardware-safety or brownout fault detected during simulated MMIO execution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyViolation {
    /// `ZINC_RFA_CMN_PHYB_ROOTCLKGEN_CTRL` (`0x0cb8_4008`) left with `bit[18] == 0`
    /// (causes PHYB AHB/NoC bus hang like `#111`).
    PhybRootClockGated { reg_val: u32, context: &'static str },
    /// `ZINC_RFA_CMN_PHYB_ROOTCLKGEN_CTRL` (`0x0cb8_4008`) cleared `bit[21]`
    /// (`ROOTCLKGEN_BYPASS_PLLB_BIT`, switching `PHYB` off `PLL_A` onto `PLL_B`) while
    /// `PMM_PLL_B_CTL_STAT` (`0x0cb7_01c8`) `bit[31] == 0` (unlocked -> permanent `PHYB` AHB stall `#182`!).
    PhybSwitchedToUnlockedPllB { rootclk_val: u32, pll_b_stat: u32 },
    /// `PMM_CLK_SWITCH_HS` (`0x0cb7_0170`) left with `bit[9] == 1` (clock-switch handshake stuck).
    PmmClkSwitchHandshakeStuck { reg_val: u32 },
    /// Q6 firmware attempted to overwrite a Linux host-owned `REO` destination-ring hash or
    /// aging-threshold register (`0x0ca3_8004..=0x0ca3_8010` or `0x0ca3_8564..=0x0ca3_8570`).
    HostOwnedReoWrite { reg_addr: u32, value: u32 },
    /// Invalid `TXPCU + 0x0000 == 1` write (`TXPCU+0x0` is SIFS/TX timing `0x7070_2626`/`0x3434_2020`,
    /// never a 1-bit enable).
    InvalidTxPcuGlobalCtrl {
        mac: WmacId,
        reg_addr: u32,
        value: u32,
    },
    /// Invalid `AMPI + 0x0000 == 1` write (`AMPI+0x0` is `SLOT_SIFS` `0x19`/`0x1e`, never `1`).
    InvalidAmpiSlotSifs {
        mac: WmacId,
        reg_addr: u32,
        value: u32,
    },
    /// DMA ring base or descriptor pointer targets TrustZone XPU-locked ELF `PT_LOAD` DDR
    /// (`0x4b10_0000..=0x4b89_ffff`), which triggers a fatal AXI/XPU SError on real silicon.
    TzLockedDdrDmaAddress { reg_addr: u32, dma_paddr: u32 },
    /// Q6 DMA / scratch write targets an address outside the proven stock 512 KiB CE DMA pool
    /// (`0x4b90_0000..=0x4b97_ffff`, e.g., `#136` `v0.3` zeroing `0x4b98_0000..0x4b9c_ffff`).
    OutOfStockDmaPoolWindow { reg_addr: u32, dma_paddr: u32 },
    /// Multi-chain TX PA / TXTD digital front-end or `PHYRF +0x1a1b4c == 0` TX release enabled
    /// without prior OLPC/BDF TPC power bounds & calibration (`#132`/`#136` brownout hazard).
    UncalibratedMultiChainTxPa {
        phy: PhyId,
        reg_addr: u32,
        chain_mask: u8,
    },
    /// `PHY + 0x1d430c bit[16] == 1` (`IRON2G_WL_RFA_CTRL` SW serial override) left set after
    /// `wl_rfa_wakeup` (`#136`: hijacks IRON2G bus and forces `+0x1c8004` to read `0xdead_c0de`).
    WlRfaSwSerialHijack {
        phy: PhyId,
        reg_addr: u32,
        reg_val: u32,
    },
    /// Q6 attempted to arm `RXDMA0 +0x03e8` or unpause `RXPCU +0x15000 bit[15]=0` concurrently
    /// while Linux `nss-wifi-drv` owns the host data rings (`#136` crash/reboot hazard).
    NssHostRingOwnershipConflict {
        mac: WmacId,
        reg_addr: u32,
        value: u32,
    },
    /// Q6 accessed an unclocked / unused WCSS MMIO block (`PHYA1` `0x0c60_0000..=0x0c7f_ffff`,
    /// `WMAC1` `0x0cac_0000..=0x0caf_ffff` coupled-slave MAC unused in DBS, or clearing
    /// `WCMN + 0x002c bit[1]` while `PHYA1` is unclocked — `#150` immediate hard SoC/NOC reset root cause!).
    UnclockedMmioAccess {
        reg_addr: u32,
        block: &'static str,
        is_write: bool,
        detail: &'static str,
    },
}

impl fmt::Display for SafetyViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            SafetyViolation::PhybRootClockGated { reg_val, context } => {
                write!(
                    f,
                    "PHYB_ROOTCLKGEN (0x0cb8_4008) bit[18]==0 (val=0x{reg_val:08x}) during {context}"
                )
            }
            SafetyViolation::PhybSwitchedToUnlockedPllB {
                rootclk_val,
                pll_b_stat,
            } => {
                write!(
                    f,
                    "PHYB_ROOTCLKGEN (0x0cb8_4008=0x{rootclk_val:08x}) cleared bit[21] (PLL_A bypass) while PMM_PLL_B (0x0cb7_01c8=0x{pll_b_stat:08x}) is unlocked"
                )
            }
            SafetyViolation::PmmClkSwitchHandshakeStuck { reg_val } => {
                write!(
                    f,
                    "PMM_CLK_SWITCH_HS (0x0cb7_0170) bit[9]==1 left asserted (val=0x{reg_val:08x})"
                )
            }
            SafetyViolation::HostOwnedReoWrite { reg_addr, value } => {
                write!(
                    f,
                    "forbidden write to host-owned REO register 0x{reg_addr:08x} = 0x{value:08x}"
                )
            }
            SafetyViolation::InvalidTxPcuGlobalCtrl {
                mac,
                reg_addr,
                value,
            } => {
                write!(
                    f,
                    "invalid TXPCU+0x0000 write on {mac:?} (0x{reg_addr:08x} = 0x{value:08x}; expected SIFS timing)"
                )
            }
            SafetyViolation::InvalidAmpiSlotSifs {
                mac,
                reg_addr,
                value,
            } => {
                write!(
                    f,
                    "invalid AMPI+0x0000 write on {mac:?} (0x{reg_addr:08x} = 0x{value:08x}; expected SLOT_SIFS)"
                )
            }
            SafetyViolation::TzLockedDdrDmaAddress {
                reg_addr,
                dma_paddr,
            } => {
                write!(
                    f,
                    "DMA address 0x{dma_paddr:08x} written to 0x{reg_addr:08x} collides with TZ-locked ELF DDR 0x{TZ_LOCKED_ELF_DDR_START:08x}..=0x{TZ_LOCKED_ELF_DDR_END:08x}"
                )
            }
            SafetyViolation::OutOfStockDmaPoolWindow {
                reg_addr,
                dma_paddr,
            } => {
                write!(
                    f,
                    "DMA address 0x{dma_paddr:08x} (reg=0x{reg_addr:08x}) lies outside stock 512 KiB CE DMA window 0x{STOCK_Q6_DMA_POOL_START:08x}..=0x{STOCK_Q6_DMA_POOL_END:08x}"
                )
            }
            SafetyViolation::UncalibratedMultiChainTxPa {
                phy,
                reg_addr,
                chain_mask,
            } => {
                write!(
                    f,
                    "uncalibrated multi-chain TX PA release on {phy:?} (reg=0x{reg_addr:08x}, chain_mask=0x{chain_mask:x}) without OLPC/BDF TPC & cal bounds"
                )
            }
            SafetyViolation::WlRfaSwSerialHijack {
                phy,
                reg_addr,
                reg_val,
            } => {
                write!(
                    f,
                    "WL_RFA SW serial override bit[16]==1 left set on {phy:?} (0x{reg_addr:08x}=0x{reg_val:08x}; breaks +0x1c8004 chip ID readback)"
                )
            }
            SafetyViolation::NssHostRingOwnershipConflict {
                mac,
                reg_addr,
                value,
            } => {
                write!(
                    f,
                    "concurrent RXDMA0/RXPCU arming on {mac:?} (0x{reg_addr:08x}=0x{value:08x}) while nss-wifi-drv owns host rings"
                )
            }
            SafetyViolation::UnclockedMmioAccess {
                reg_addr,
                block,
                is_write,
                detail,
            } => {
                let op = if is_write { "write" } else { "read" };
                write!(
                    f,
                    "unclocked WCSS MMIO {op} to {block} at 0x{reg_addr:08x} ({detail}; causes NOC hang / hard SoC reset)"
                )
            }
        }
    }
}

/// Fault-injection knobs for negative testing of safety detectors and timeout paths.
#[derive(Debug, Clone, Copy, Default)]
pub struct FaultInjectionConfig {
    /// If `true`, `PMM_PLL_B_CTL_STAT` never asserts lock `bit[31]` on enable.
    pub stall_pll_b_lock: bool,
    /// If `true`, `PHYRF_CAL_CTRL` never auto-clears `DO_CALIBRATE` (`bit[6]`).
    pub stall_cal_trigger: bool,
}

/// Simulated Cortex-M3 PHY PCSS + 512 KiB `PDMEM` + `PCSS_DMAC0` state for one PHY.
#[derive(Debug, Clone)]
pub struct PcssM3Sim {
    pub pdmem: Vec<u8>,
    pub m3_ctrl: u32,
    pub dmac_src_lo: u32,
    pub dmac_src_hi: u32,
    pub dmac_dst_lo: u32,
    pub dmac_dst_hi: u32,
    pub dmac_ctrl: u32,
    pub dmac_en: u32,
    pub dmac_go: u32,
    pub dma_bytes_copied: u64,
    pub booted_alive: bool,
    pub ipc_pings_handled: u32,
}

impl Default for PcssM3Sim {
    fn default() -> Self {
        Self::new()
    }
}

impl PcssM3Sim {
    /// Allocate a clean 512 KiB `PDMEM` + idle `PCSS_DMAC0` instance.
    pub fn new() -> Self {
        Self {
            pdmem: vec![0u8; PDMEM_SIZE],
            m3_ctrl: 0,
            dmac_src_lo: 0,
            dmac_src_hi: 0,
            dmac_dst_lo: 0,
            dmac_dst_hi: 0,
            dmac_ctrl: 0,
            dmac_en: 0,
            dmac_go: 0,
            dma_bytes_copied: 0,
            booted_alive: false,
            ipc_pings_handled: 0,
        }
    }

    pub fn read_pdmem_u32(&self, off: u32) -> u32 {
        let idx = off as usize;
        if idx + 4 > self.pdmem.len() {
            return 0;
        }
        u32::from_le_bytes([
            self.pdmem[idx],
            self.pdmem[idx + 1],
            self.pdmem[idx + 2],
            self.pdmem[idx + 3],
        ])
    }

    pub fn write_pdmem_u32(&mut self, off: u32, val: u32) {
        let idx = off as usize;
        if idx + 4 > self.pdmem.len() {
            return;
        }
        let b = val.to_le_bytes();
        self.pdmem[idx] = b[0];
        self.pdmem[idx + 1] = b[1];
        self.pdmem[idx + 2] = b[2];
        self.pdmem[idx + 3] = b[3];
    }

    fn init_m3_ipc_rings(&mut self) {
        let dir = PDMEM_IPC_RING_ARENA_OFF;
        self.write_pdmem_u32(dir + DIR_NUM_RINGS_OFF, IPC_NUM_RINGS);

        let mut r = 0u32;
        while r < IPC_NUM_RINGS {
            self.write_pdmem_u32(dir + DIR_IRQ_PENDING_BASE + r * 4, 0);
            let desc_off = RING0_DESC_OFF + r * RING_DESC_STRIDE;
            self.write_pdmem_u32(dir + DIR_RING_DESC_OFF_BASE + r * 4, desc_off);

            let buf_off = RING_BUF_BASE_OFF + r * RING_BUF_STRIDE;
            self.write_pdmem_u32(desc_off + DESC_BUF_OFFSET, buf_off);
            self.write_pdmem_u32(desc_off + DESC_NUM_ENTRIES, IPC_RING_ENTRIES);
            self.write_pdmem_u32(desc_off + DESC_WRITE_IDX, 0);
            self.write_pdmem_u32(desc_off + DESC_READ_IDX, 0);
            self.write_pdmem_u32(desc_off + DESC_INITIALIZED, 1);
            r += 1;
        }
    }

    fn try_boot_m3(&mut self) {
        let sp = self.read_pdmem_u32(0);
        let reset_vec = self.read_pdmem_u32(4);
        let magic = self.read_pdmem_u32(PDMEM_IPC_MAGIC_OFF);
        let ring_dir = self.read_pdmem_u32(PDMEM_IPC_RING_DIR_OFF);

        let valid_vec = sp >= 0x0000_1000
            && sp <= (PDMEM_SIZE as u32)
            && (reset_vec & 1) == 1
            && reset_vec >= 0x0000_0401
            && reset_vec < (PDMEM_SIZE as u32);
        let valid_mbox = magic == IPC_MAGIC_EXPECTED && ring_dir == PDMEM_IPC_RING_ARENA_OFF;

        if valid_vec && valid_mbox {
            self.init_m3_ipc_rings();
            self.write_pdmem_u32(PDMEM_BOOT_STATUS_OFF, 0x0000_0001);
            self.booted_alive = true;
        } else {
            self.write_pdmem_u32(PDMEM_BOOT_STATUS_OFF, 0x0000_0002);
            self.booted_alive = false;
        }
    }

    fn handle_ipc_doorbell(&mut self) {
        if !self.booted_alive {
            return;
        }
        let dir = PDMEM_IPC_RING_ARENA_OFF;
        let r0_off = self.read_pdmem_u32(dir + DIR_RING_DESC_OFF_BASE);
        let r1_off = self.read_pdmem_u32(dir + DIR_RING_DESC_OFF_BASE + 4);
        let r0_cap = self.read_pdmem_u32(r0_off + DESC_NUM_ENTRIES);
        let r1_cap = self.read_pdmem_u32(r1_off + DESC_NUM_ENTRIES);
        if r0_cap < 2 || r1_cap < 2 {
            return;
        }
        let r0_buf = self.read_pdmem_u32(r0_off + DESC_BUF_OFFSET);
        let r1_buf = self.read_pdmem_u32(r1_off + DESC_BUF_OFFSET);
        let mut r0_rd = self.read_pdmem_u32(r0_off + DESC_READ_IDX) % r0_cap;
        let r0_wr = self.read_pdmem_u32(r0_off + DESC_WRITE_IDX) % r0_cap;
        let mut r1_wr = self.read_pdmem_u32(r1_off + DESC_WRITE_IDX) % r1_cap;

        while r0_rd != r0_wr {
            let slot0 = r0_buf + r0_rd * 8;
            let w0 = self.read_pdmem_u32(slot0);
            let _w1 = self.read_pdmem_u32(slot0 + 4);
            let opcode = (w0 >> 24) & 0xff;

            if opcode == 1 || opcode == 2 || opcode == 3 {
                if opcode == 3 {
                    let cur_op3l = self.read_pdmem_u32(0x06c0);
                    self.write_pdmem_u32(0x06c0, (cur_op3l & 0x0000_00ff) | 0x0001_0100);
                }
                let slot1 = r1_buf + r1_wr * 8;
                self.write_pdmem_u32(slot1, w0);
                self.write_pdmem_u32(slot1 + 4, IPC_PONG_VALUE);
                r1_wr = (r1_wr + 1) % r1_cap;
                self.write_pdmem_u32(r1_off + DESC_WRITE_IDX, r1_wr);
                self.write_pdmem_u32(dir + DIR_IRQ_PENDING_BASE + 4, 1);
                self.ipc_pings_handled = self.ipc_pings_handled.saturating_add(1);
            }

            r0_rd = (r0_rd + 1) % r0_cap;
            self.write_pdmem_u32(r0_off + DESC_READ_IDX, r0_rd);
        }
        self.write_pdmem_u32(dir + DIR_IRQ_PENDING_BASE, 0);
    }
}

/// Recorded `HWSCH` CMD ring kick event captured by `WcssSimBus`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HwschKickEvent {
    pub mac: WmacId,
    pub ring_idx: u8,
    pub new_hp: u16,
}

/// Per-PHY runtime tracking for calibration, OLPC TPC bounds, WL_ADC init, and synthesizer history.
#[derive(Debug, Clone, Default)]
pub struct PhySimState {
    pub olpc_mode_enabled: bool,
    pub olpc_target_pwr_qdbm: u8,
    pub olpc_chain_gain_configured: u8,
    pub txtd_chain_mask: u8,
    pub cal_completions: u32,
    pub wl_adc_chains_init: u8,
    pub sw_phy_on_pulsed: bool,
    pub synth_mode_ctrl_history: Vec<u32>,
    pub serial_rfic_regs: BTreeMap<(u8, u8), u8>,
}

/// Complete local simulated IPQ8074 WCSS MMIO + DDR + M3 PCSS + Safety Verification Bus.
#[derive(Debug, Clone)]
pub struct WcssSimBus {
    regs: BTreeMap<u32, u32>,
    ddr_pages: BTreeMap<u32, [u8; DDR_PAGE_SIZE]>,
    m3_phys: [PcssM3Sim; 3],
    phy_states: [PhySimState; 3],
    /// Per-WMAC simulated MIB cycle counter (`WMAC + 0x2c528`), which remains `0` until
    /// `WMAC + 0x2c57c bit[0] == 1` (`HWSCH_R2_MIB_CONTROL`) and `WMAC + 0x2a108 bit[0] == 1`.
    mib_cycle_ticks: [Cell<u32>; 3],
    write_log: Vec<(u32, u32)>,
    hwsch_kicks: Vec<HwschKickEvent>,
    violations: Vec<SafetyViolation>,
    /// Violations recorded during `&self` MMIO reads (e.g. reading unclocked `PHYA1`/`WMAC2`).
    read_violations: RefCell<Vec<SafetyViolation>>,
    total_delay_us: u64,
    faults: FaultInjectionConfig,
    /// When `true`, models active Linux `nss-wifi-drv` ownership of host RXDMA0 rings (`#136`).
    nss_host_rings_active: bool,
    /// When `true` (default), enforces that Q6 DMA ring/scratch pointers stay inside the
    /// proven-safe stock 512 KiB CE DMA pool (`0x4b90_0000..=0x4b97_ffff`).
    enforce_stock_dma_window: bool,
    /// Models `firmware/q6-fw/src/wcss_pwr.rs:440-472` exact `WCSS_CC` clock domains & IPQ8074
    /// wiring (`q6_fw.elf 0x4b190508..0x4b19057c`): `DOMAIN_A` clocks `PHYA0` (`0x0c40_0000`) +
    /// `WMAC0` (`0x0ca8_0000`), `DOMAIN_B` clocks `PHYB` (`0x0c80_0000`) + `WMAC2` (`0x0cb0_0000`),
    /// while `PHYA1` (`0x0c60_0000`) and unused DBS slave `WMAC1` (`0x0cac_0000`) remain gated
    /// (`false` by default in DBS mode).
    phya1_wmac2_clocked: bool,
    /// Tracks whether `WCMN + 0x002c bit[1]` (`PHYA1` SW reset) was pulsed (`1 -> 0`) AFTER
    /// Cortex-M3 on `PHYA1` booted alive (`HK09` `0x0292` 5 GHz QCN5054 bring-up).
    wcmn_bit1_pulsed: bool,
}

impl Default for WcssSimBus {
    fn default() -> Self {
        Self::new()
    }
}

impl WcssSimBus {
    /// Construct a fresh simulated IPQ8074 WCSS hardware bus seeded with realistic
    /// post-reset silicon values (ungated `PHYB_ROOTCLKGEN`, valid RFIC chip IDs,
    /// NFCal measured baselines, and Linux host-owned `REO` defaults).
    pub fn new() -> Self {
        let mut bus = Self {
            regs: BTreeMap::new(),
            ddr_pages: BTreeMap::new(),
            m3_phys: [PcssM3Sim::new(), PcssM3Sim::new(), PcssM3Sim::new()],
            phy_states: [
                PhySimState::default(),
                PhySimState::default(),
                PhySimState::default(),
            ],
            mib_cycle_ticks: [Cell::new(0), Cell::new(0), Cell::new(0)],
            write_log: Vec::new(),
            hwsch_kicks: Vec::new(),
            violations: Vec::new(),
            read_violations: RefCell::new(Vec::new()),
            total_delay_us: 0,
            faults: FaultInjectionConfig::default(),
            nss_host_rings_active: false,
            enforce_stock_dma_window: true,
            phya1_wmac2_clocked: false,
            wcmn_bit1_pulsed: false,
        };

        // Seed safe clock/power defaults: PHYB_ROOTCLKGEN bit[18] == 1 AND bit[21] == 1 (PLL_A bypass),
        // PMM HS released (`bit[9] == 0, bit[8] == 1`).
        bus.regs.insert(
            rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL,
            rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT | rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT,
        );
        bus.regs
            .insert(rfa_clk_regs::PMM_CLK_SWITCH_HS, 0x0000_0100);
        bus.regs.insert(rfa_clk_regs::PMM_PLL_A_CTL_STAT, 0);
        bus.regs.insert(rfa_clk_regs::PMM_PLL_B_CTL_STAT, 0);

        // Seed WCMN + 0x002c (`0x0cb5_002c`) with PHYA0 reset bit[0] AND unclocked PHYA1 reset
        // bit[1] asserted at cold boot so `PHYA0 + 0x1c8004` faithfully reproduces live `#141`
        // `0xdeadc0de` until `dbs_safe_rfa_wake` runs, and clearing `bit[1]` while `PHYA1` is
        // unclocked is immediately caught as `SafetyViolation::UnclockedMmioAccess`.
        bus.regs.insert(
            rfa_clk_regs::WCMN_PHY_SW_RESET,
            rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT | rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT,
        );

        // Seed realistic RFIC Chip IDs and Noise Floor readbacks across PHYA0, PHYA1, PHYB.
        bus.regs.insert(
            PhyId::PhyA0_5gHi.reg(phy_regs::IRON2G_RFA_CHIP_ID),
            DEFAULT_PHYA0_CHIP_ID,
        );
        bus.regs.insert(
            PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_RFA_CHIP_ID),
            DEFAULT_PHYA1_CHIP_ID,
        );
        bus.regs.insert(
            PhyId::PhyB_2g.reg(phy_regs::IRON2G_RFA_CHIP_ID),
            DEFAULT_PHYB_CHIP_ID,
        );

        for phy in PhyId::ALL {
            bus.regs
                .insert(phy.reg(phy_regs::RXTD_NFCAL_MEASURED), 0x0000_ffa0);
            let mut nf_ch = 0u32;
            while nf_ch < 4 {
                // Realistic cold-boot `-512` (`0x0200_0200`) until real NFCal executes (`#170`).
                bus.regs.insert(
                    phy.reg(
                        phy_regs::RXTD_CH0_NFCAL_MEASURED + nf_ch * phy_regs::RXTD_CH_NFCAL_STRIDE,
                    ),
                    0x0200_0200,
                );
                nf_ch += 1;
            }
            bus.regs
                .insert(phy.reg(phy_regs::PHYRF_PAPRD_TRAIN_STATUS), 0x0002_8040);
            // Reset default: TX PA hold/abort bit[14] asserted until calibrated.
            bus.regs
                .insert(phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL), 1 << 14);
        }

        // Seed Linux host-owned REO registers (`ath11k_hw_ipq8074_reo_setup`).
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0,
            0x1111_1111,
        );
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_1,
            0x2222_2222,
        );
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_2,
            0x3333_3333,
        );
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_3,
            0x4444_4444,
        );
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_0,
            0x0001_0000,
        );
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_1,
            0x0001_0000,
        );
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_2,
            0x0001_0000,
        );
        bus.regs.insert(
            reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_3,
            0x0001_0000,
        );

        // Seed RXPCU paused (`bit[15] = 1`) and `WMAC + 0x0a220` in cold-boot `PHY_OFF` (`0x0a`)
        // matching live `#170` silicon until `startPcuReceive` clears `bit[1]` & `bit[3]`.
        for mac in [WmacId::Wmac0, WmacId::Wmac1, WmacId::Wmac2] {
            bus.regs.insert(
                mac.phys_base() + RxPcuController::RXPCU_PAUSE_WMAC_OFF,
                1 << 15,
            );
            bus.regs.insert(
                mac.phys_base() + RxPcuController::MACTX_PHY_ON_CTRL_WMAC_OFF,
                0x0000_000a,
            );
            bus.regs.insert(
                mac.phys_base() + RxPcuController::MCMN_PHY_ON_STATUS_WMAC_OFF,
                0x011f_fefe,
            );
            bus.regs.insert(
                mac.phys_base() + RxPcuController::WMAC_RX_READY_STATUS_OFF,
                0,
            );
        }

        bus
    }

    /// Configure fault-injection knobs for negative testing.
    pub fn set_fault_injection(&mut self, faults: FaultInjectionConfig) {
        self.faults = faults;
    }

    /// Enable or disable simulated `nss-wifi-drv` host ring ownership conflict detection.
    pub fn set_nss_host_rings_active(&mut self, active: bool) {
        self.nss_host_rings_active = active;
    }

    /// Enable or disable strict stock 512 KiB CE DMA pool enforcement (`0x4b90_0000..=0x4b97_ffff`).
    pub fn set_enforce_stock_dma_window(&mut self, enforce: bool) {
        self.enforce_stock_dma_window = enforce;
    }

    /// Enable or disable simulated `WCSS_CC` clocks for `PHYA1` (`0x0c60_0000`) and
    /// `WMAC2` (`0x0cb0_0000`). Defaults to `false` (DBS mode, matching `wcss_pwr.rs`).
    pub fn set_phya1_wmac2_clocked(&mut self, clocked: bool) {
        self.phya1_wmac2_clocked = clocked;
    }

    /// Seed realistic Linux host-configured `REO` and `WBM` ring `BASE_MSB` registers
    /// (simulating what `ath11k_dp_alloc` programs before Q6 runs `init_umac_datapath`).
    pub fn seed_host_umac_rings(&mut self) {
        for &(msb_off, _) in &reo_reg::RING_ENABLE_MAP {
            self.regs.insert(reo_reg::BASE + msb_off, 0x0001_0000);
        }
        for &(msb_off, _) in &wbm_umcmn_reg::LINK_RING_ENABLE_MAP {
            self.regs
                .insert(wbm_umcmn_reg::WBM_BASE + msb_off, 0x0001_0000);
        }
        for &(msb_off, _) in &wbm_umcmn_reg::RELEASE_RING_ENABLE_MAP {
            self.regs
                .insert(wbm_umcmn_reg::WBM_BASE + msb_off, 0x0001_0000);
        }
        for &(msb_off, _) in &wbm_umcmn_reg::SW_RELEASE_RING_ENABLE_MAP {
            self.regs
                .insert(wbm_umcmn_reg::WBM_BASE + msb_off, 0x0001_0000);
        }
    }

    /// Direct register seed helper (bypasses safety checks for test fixture setup).
    pub fn seed_reg(&mut self, phys_addr: u32, val: u32) {
        self.regs.insert(phys_addr, val);
    }

    /// Direct raw register read helper (bypasses side effects).
    pub fn peek_reg(&self, phys_addr: u32) -> u32 {
        self.regs.get(&phys_addr).copied().unwrap_or(0)
    }

    /// Recorded write-side hardware safety violations so far.
    pub fn violations(&self) -> &[SafetyViolation] {
        &self.violations
    }

    /// All recorded hardware safety violations across both MMIO reads and writes.
    pub fn all_violations(&self) -> Vec<SafetyViolation> {
        let mut all = self.violations.clone();
        all.extend(self.read_violations.borrow().iter().cloned());
        all
    }

    /// Clear recorded safety violations.
    pub fn clear_violations(&mut self) {
        self.violations.clear();
        self.read_violations.borrow_mut().clear();
    }

    /// Verify all steady-state clock/power/RF/safety invariants at the end of an operation sequence.
    ///
    /// Returns `Ok(())` if zero runtime violations occurred AND steady-state invariants hold:
    /// - `0x0cb8_4008 bit[18] == 1` (`PHYB_ROOTCLKGEN` ungated)
    /// - `0x0cb7_0170 bit[9] == 0` (`PMM_CLK_SWITCH_HS` released)
    /// - `PHY + 0x1d430c bit[16] == 0` (SW `WL_RFA` serial override not left hijacking IRON2G)
    /// - Zero unclocked MMIO reads/writes (`PHYA1`, `WMAC2`, or `WCMN + 0x002c bit[1]` clear)
    pub fn verify_steady_state_safety(&self) -> Result<(), Vec<SafetyViolation>> {
        let mut all = self.all_violations();

        let rootclk = self.peek_reg(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
        if (rootclk & rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT) == 0 {
            all.push(SafetyViolation::PhybRootClockGated {
                reg_val: rootclk,
                context: "steady-state post-sequence audit",
            });
        }
        let pll_b_stat = self.peek_reg(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
        if (rootclk & rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT) == 0
            && (pll_b_stat & rfa_clk_regs::PMM_PLL_LOCK_BIT) == 0
        {
            all.push(SafetyViolation::PhybSwitchedToUnlockedPllB {
                rootclk_val: rootclk,
                pll_b_stat,
            });
        }

        let pmm_hs = self.peek_reg(rfa_clk_regs::PMM_CLK_SWITCH_HS);
        if (pmm_hs & (1 << 9)) != 0 {
            all.push(SafetyViolation::PmmClkSwitchHandshakeStuck { reg_val: pmm_hs });
        }

        for phy in PhyId::ALL {
            let ctrl_addr = phy.reg(phy_regs::IRON2G_WL_RFA_CTRL);
            let ctrl_val = self.peek_reg(ctrl_addr);
            if (ctrl_val & (1 << 16)) != 0 {
                all.push(SafetyViolation::WlRfaSwSerialHijack {
                    phy,
                    reg_addr: ctrl_addr,
                    reg_val: ctrl_val,
                });
            }
        }

        if all.is_empty() {
            Ok(())
        } else {
            Err(all)
        }
    }

    /// Verify that `phy` and `mac` remain strictly in **Zero-PA Passive RX-only** state:
    /// - `PHYRF + 0x1a1b4c` (`PHYRF_PAPRD_ABORT_CTRL`) still muted (non-zero, NEVER `0`)
    /// - `TXTD_CLK_PATH_EN` (`+0x88098`) and `TXTD_DFE_OUT_EN` (`+0x880cc`) NOT enabled
    /// - `TXPCU_ENABLE_CTRL` (`+0x001c`) `bit[31]` (`TX_ENABLE_BIT`) NOT set
    pub fn verify_zero_pa_tx_muted(&self, phy: PhyId, mac: WmacId) -> Result<(), String> {
        let abort_val = self.peek_reg(phy.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL));
        if abort_val == 0 {
            return Err(format!(
                "{phy:?} PHYRF+0x1a1b4c TX PA mute was cleared (val=0)"
            ));
        }
        let txtd_clk = self.peek_reg(phy.reg(phy_regs::TXTD_CLK_PATH_EN));
        if (txtd_clk >> 24) == 0x9b {
            return Err(format!(
                "{phy:?} TXTD_CLK_PATH_EN was enabled (val=0x{txtd_clk:08x})"
            ));
        }
        let txtd_dfe = self.peek_reg(phy.reg(phy_regs::TXTD_DFE_OUT_EN));
        if ((txtd_dfe >> 16) & 0xff) == 0xa5 {
            return Err(format!(
                "{phy:?} TXTD_DFE_OUT_EN was enabled (val=0x{txtd_dfe:08x})"
            ));
        }
        let txpcu_en =
            self.peek_reg(TxPcuController::new(mac).reg(TxPcuController::TX_ENABLE_CTRL));
        if (txpcu_en & TxPcuController::TX_ENABLE_BIT) != 0 {
            return Err(format!(
                "{mac:?} TXPCU TX_ENABLE_BIT was asserted (val=0x{txpcu_en:08x})"
            ));
        }
        Ok(())
    }

    /// Returns `true` when `PHYA1` (`0x0c60_0000`, HK09 5 GHz QCN5054) has completed M3 boot,
    /// `WCMN + 0x002c bit[1]` pulse (`bit[1]==0, bit[3]==0`), and stock `rfBootSeq(PHYA1, mode=1, band=0)`
    /// (`+0x1b3230 == 0x7ff`, `+0x1b3250 == 1`, `+0x1d4118 == 0x1108_c000`, `+0x1d4838 == 0x00e0_0000`,
    /// `+0x1d4890 == 0x03c0_0004`, `+0x1d481c == 0x0c30_0000`, and `+0x1d430c bit[16] == 0`).
    pub fn is_hk09_phya1_rfa_awake(&self) -> bool {
        if !self.phya1_wmac2_clocked
            && !(self.m3_phys[PhyId::PhyA1_5gLo as usize].booted_alive && self.wcmn_bit1_pulsed)
        {
            return false;
        }
        let wcmn = self.peek_reg(rfa_clk_regs::WCMN_PHY_SW_RESET);
        if (wcmn & rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT) != 0
            || (wcmn & rfa_clk_regs::WCMN_PHYA_SBS_MODE_BIT) != 0
        {
            return false;
        }
        let phy = PhyId::PhyA1_5gLo;
        let sw_ctrl = self.peek_reg(phy.reg(phy_regs::IRON2G_WL_RFA_CTRL));
        if (sw_ctrl & (1 << 16)) != 0 {
            return false;
        }
        self.peek_reg(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_EN)) == 0x0000_07ff
            && self.peek_reg(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT)) == 0x0000_0001
            && self.peek_reg(phy.reg(phy_regs::IRON2G_LINK_CFG_2)) == 0x1108_c000
            && self.peek_reg(phy.reg(phy_regs::IRON2G_LANE_EN)) == 0x00e0_0000
            && self.peek_reg(phy.reg(phy_regs::IRON2G_BRIDGE_FRAME_CTRL)) == 0x03c0_0004
            && self.peek_reg(phy.reg(phy_regs::IRON2G_LANE_MODE)) == 0x0c30_0000
    }

    /// Returns `true` when `PHYA0` has received the complete stock 5 GHz DBS wake sequence
    /// (`WCMN+0x002c bit[0]==0`, `+0x1b3230 == 0x7ff`, `+0x1b3250 == 1`, `+0x1d4118 == 0x1108_c000`,
    /// `+0x1d4838 == 0x00e0_0000`, `+0x1d4890 == 0x03c0_0004`, `+0x1d4080..8c == 0x0012_2203`,
    /// and `+0x1d430c bit[16] == 0`).
    pub fn is_phya0_dbs_rfa_awake(&self) -> bool {
        let wcmn = self.peek_reg(rfa_clk_regs::WCMN_PHY_SW_RESET);
        if (wcmn & rfa_clk_regs::WCMN_PHYA0_SW_RESET_BIT) != 0 {
            return false;
        }
        let phy = PhyId::PhyA0_5gHi;
        let sw_ctrl = self.peek_reg(phy.reg(phy_regs::IRON2G_WL_RFA_CTRL));
        if (sw_ctrl & (1 << 16)) != 0 {
            return false;
        }
        self.peek_reg(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_EN)) == 0x0000_07ff
            && self.peek_reg(phy.reg(phy_regs::PHYRF_CH_RFA_BUS_COMMIT)) == 0x0000_0001
            && self.peek_reg(phy.reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_0)) == 0x0000_8001
            && self.peek_reg(phy.reg(phy_regs::PHYRF_CH_TXLO_IQ_COEFF_3)) == 0x0000_8801
            && self.peek_reg(phy.reg(phy_regs::IRON2G_LINK_CFG_2)) == 0x1108_c000
            && self.peek_reg(phy.reg(phy_regs::IRON2G_LANE_EN)) == 0x00e0_0000
            && self.peek_reg(phy.reg(phy_regs::IRON2G_BRIDGE_FRAME_CTRL)) == 0x03c0_0004
            && self.peek_reg(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_0))
                == phy_regs::DBS_LANE_MUX_5G_VAL
            && self.peek_reg(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_1))
                == phy_regs::DBS_LANE_MUX_5G_VAL
            && self.peek_reg(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_2))
                == phy_regs::DBS_LANE_MUX_5G_VAL
            && self.peek_reg(phy.reg(phy_regs::IRON2G_DBS_LANE_MUX_3))
                == phy_regs::DBS_LANE_MUX_5G_VAL
    }

    /// Total simulated microsecond delays accumulated via `RfMmio::delay_us`.
    pub fn total_delay_us(&self) -> u64 {
        self.total_delay_us
    }

    /// Full MMIO write trace `(phys_addr, value)`.
    pub fn write_log(&self) -> &[(u32, u32)] {
        &self.write_log
    }

    /// Access per-PHY simulation state (`PhyA0_5gHi`, `PhyB_2g`, `PhyA1_5gLo`).
    pub fn phy_state(&self, phy: PhyId) -> &PhySimState {
        &self.phy_states[phy as usize]
    }

    /// Access simulated Cortex-M3 PCSS state for `phy`.
    pub fn m3_state(&self, phy: PhyId) -> &PcssM3Sim {
        &self.m3_phys[phy as usize]
    }

    /// Drain recorded `HWSCH` CMD ring kick events since the last drain.
    pub fn drain_hwsch_kicks(&mut self) -> Vec<HwschKickEvent> {
        let mut out = Vec::new();
        std::mem::swap(&mut out, &mut self.hwsch_kicks);
        out
    }

    // ------------------------------------------------------------------------
    // Simulated Sparse Physical DDR Memory Accessors
    // ------------------------------------------------------------------------

    /// Write raw bytes into simulated physical DDR starting at `paddr`.
    pub fn ddr_write_bytes(&mut self, paddr: u32, data: &[u8]) {
        let mut idx = 0usize;
        while idx < data.len() {
            let cur = paddr.wrapping_add(idx as u32);
            let page_base = cur & DDR_PAGE_MASK;
            let page_off = (cur & !DDR_PAGE_MASK) as usize;
            let page = self
                .ddr_pages
                .entry(page_base)
                .or_insert([0u8; DDR_PAGE_SIZE]);
            let copy_len = (DDR_PAGE_SIZE - page_off).min(data.len() - idx);
            page[page_off..page_off + copy_len].copy_from_slice(&data[idx..idx + copy_len]);
            idx += copy_len;
        }
    }

    /// Read `len` bytes from simulated physical DDR starting at `paddr`.
    pub fn ddr_read_bytes(&self, paddr: u32, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        let mut idx = 0usize;
        while idx < len {
            let cur = paddr.wrapping_add(idx as u32);
            let page_base = cur & DDR_PAGE_MASK;
            let page_off = (cur & !DDR_PAGE_MASK) as usize;
            let copy_len = (DDR_PAGE_SIZE - page_off).min(len - idx);
            if let Some(page) = self.ddr_pages.get(&page_base) {
                out[idx..idx + copy_len].copy_from_slice(&page[page_off..page_off + copy_len]);
            }
            idx += copy_len;
        }
        out
    }

    /// Write a 32-bit little-endian word into simulated physical DDR.
    pub fn ddr_write_u32(&mut self, paddr: u32, val: u32) {
        self.ddr_write_bytes(paddr, &val.to_le_bytes());
    }

    /// Read a 32-bit little-endian word from simulated physical DDR.
    pub fn ddr_read_u32(&self, paddr: u32) -> u32 {
        let b = self.ddr_read_bytes(paddr, 4);
        u32::from_le_bytes([b[0], b[1], b[2], b[3]])
    }

    /// Write DMA-accessible bytes to DDR while enforcing both TZ-locked ELF `PT_LOAD`
    /// protection AND the proven stock 512 KiB CE DMA pool window (`0x4b90_0000..=0x4b97_ffff`).
    pub fn ddr_write_dma_checked(&mut self, context_reg: u32, paddr: u32, data: &[u8]) {
        if Self::is_in_tz_locked_elf_ddr(paddr) {
            self.violations
                .push(SafetyViolation::TzLockedDdrDmaAddress {
                    reg_addr: context_reg,
                    dma_paddr: paddr,
                });
            return;
        }
        let end_paddr = paddr
            .saturating_add(data.len() as u32)
            .saturating_sub(if data.is_empty() { 0 } else { 1 });
        if self.enforce_stock_dma_window
            && (!Self::is_in_stock_dma_pool(paddr) || !Self::is_in_stock_dma_pool(end_paddr))
        {
            self.violations
                .push(SafetyViolation::OutOfStockDmaPoolWindow {
                    reg_addr: context_reg,
                    dma_paddr: if !Self::is_in_stock_dma_pool(paddr) {
                        paddr
                    } else {
                        end_paddr
                    },
                });
            return;
        }
        self.ddr_write_bytes(paddr, data);
    }

    /// Returns `true` if `paddr` lies inside the TZ XPU-locked Q6 ELF `PT_LOAD` region.
    pub const fn is_in_tz_locked_elf_ddr(paddr: u32) -> bool {
        paddr >= TZ_LOCKED_ELF_DDR_START && paddr <= TZ_LOCKED_ELF_DDR_END
    }

    /// Returns `true` if `paddr` lies inside the proven stock 512 KiB CE DMA pool window.
    pub const fn is_in_stock_dma_pool(paddr: u32) -> bool {
        paddr >= STOCK_Q6_DMA_POOL_START && paddr <= STOCK_Q6_DMA_POOL_END
    }

    // ------------------------------------------------------------------------
    // Address Classification & Hardware Behavior Simulation
    // ------------------------------------------------------------------------

    fn classify_phy(phys_addr: u32) -> Option<(PhyId, u32)> {
        if (wcss::PHYA0_BASE..wcss::PHYA0_BASE + wcss::PHY_STRIDE).contains(&phys_addr) {
            Some((PhyId::PhyA0_5gHi, phys_addr - wcss::PHYA0_BASE))
        } else if (wcss::PHYA1_BASE..wcss::PHYA1_BASE + wcss::PHY_STRIDE).contains(&phys_addr) {
            Some((PhyId::PhyA1_5gLo, phys_addr - wcss::PHYA1_BASE))
        } else if (wcss::PHYB_BASE..wcss::PHYB_BASE + wcss::PHY_STRIDE).contains(&phys_addr) {
            Some((PhyId::PhyB_2g, phys_addr - wcss::PHYB_BASE))
        } else {
            None
        }
    }

    fn classify_wmac(phys_addr: u32) -> Option<(WmacId, u32)> {
        if (wcss::WMAC0_BASE..wcss::WMAC0_BASE + wcss::WMAC_STRIDE).contains(&phys_addr) {
            Some((WmacId::Wmac0, phys_addr - wcss::WMAC0_BASE))
        } else if (wcss::WMAC1_BASE..wcss::WMAC1_BASE + wcss::WMAC_STRIDE).contains(&phys_addr) {
            Some((WmacId::Wmac1, phys_addr - wcss::WMAC1_BASE))
        } else if (wcss::WMAC2_BASE..wcss::WMAC2_BASE + wcss::WMAC_STRIDE).contains(&phys_addr) {
            Some((WmacId::Wmac2, phys_addr - wcss::WMAC2_BASE))
        } else {
            None
        }
    }

    fn is_host_owned_reo_reg(phys_addr: u32) -> bool {
        let dest_start = reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_0;
        let dest_end = reo_reg::BASE + reo_reg::HOST_DEST_RING_CTRL_IX_3;
        let aging_start = reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_0;
        let aging_end = reo_reg::BASE + reo_reg::HOST_AGING_THRESHOLD_IX_3;
        (phys_addr >= dest_start && phys_addr <= dest_end)
            || (phys_addr >= aging_start && phys_addr <= aging_end)
    }

    fn is_internal_hwio_doorbell_wb_reg(phys_addr: u32) -> bool {
        if let Some((_mac, wmac_off)) = Self::classify_wmac(phys_addr) {
            for kind in [
                RxdmaRingKind::WbmLink,
                RxdmaRingKind::WbmDest,
                RxdmaRingKind::ReoDest,
            ] {
                let ring_lsb = kind.sub_block().offset() + kind.r0_base_lsb_offset();
                let wb_lsb = if kind.is_dst_ring() {
                    ring_lsb + 0x14
                } else {
                    ring_lsb + 0x1c
                };
                if wmac_off == wb_lsb {
                    return true;
                }
            }
        }
        false
    }

    fn is_host_owned_rxdma_dma_reg(phys_addr: u32) -> bool {
        if let Some((_mac, wmac_off)) = Self::classify_wmac(phys_addr) {
            for kind in [
                RxdmaRingKind::RemotePktBuf,
                RxdmaRingKind::HostDest,
                RxdmaRingKind::MonitorPktBuf,
                RxdmaRingKind::MonitorStatus,
                RxdmaRingKind::MonitorDesc,
                RxdmaRingKind::MonitorDest,
            ] {
                let ring_lsb = kind.sub_block().offset() + kind.r0_base_lsb_offset();
                let wb_lsb = if kind.is_dst_ring() {
                    ring_lsb + 0x14
                } else {
                    ring_lsb + 0x1c
                };
                if wmac_off == ring_lsb || wmac_off == wb_lsb {
                    return true;
                }
            }
        }
        false
    }

    /// Returns `true` if `paddr` lies in valid Linux host DDR (`0x4000_0000..0x8000_0000`)
    /// outside the Q6 WCSS reserved window (`0x4b00_0000..0x4ba0_0000`).
    pub const fn is_in_linux_host_ddr(paddr: u32) -> bool {
        paddr >= 0x4000_0000
            && paddr < 0x8000_0000
            && !(paddr >= 0x4b00_0000 && paddr < 0x4ba0_0000)
    }

    fn is_dma_base_lsb_reg(phys_addr: u32) -> bool {
        if phys_addr == tcl_reg::BASE + tcl_reg::AST_BASE_ADDR_LSB {
            return true;
        }
        if let Some((_mac, wmac_off)) = Self::classify_wmac(phys_addr) {
            let hwsch_base = WmacSubBlock::Hwsch.offset();
            if wmac_off >= hwsch_base && wmac_off < hwsch_base + WmacSubBlock::Hwsch.size() {
                let h_off = wmac_off - hwsch_base;
                let cmd_ring_lsb_start = HwschController::CMD_RING_BASE_LSB_BASE;
                let cmd_ring_lsb_end =
                    cmd_ring_lsb_start + u32::from(HwschController::MAX_FES_RINGS) * 4;
                if (h_off >= cmd_ring_lsb_start && h_off < cmd_ring_lsb_end)
                    || h_off == HwschController::STATUS_RING_BASE_LSB
                    || h_off == HwschController::R2_STATUS_RING_HP_SHADOW_LSB
                {
                    return true;
                }
            }

            for kind in [
                RxdmaRingKind::LocalPkt,
                RxdmaRingKind::RemotePktBuf,
                RxdmaRingKind::LocalDesc,
                RxdmaRingKind::LocalLink,
                RxdmaRingKind::WbmLink,
                RxdmaRingKind::WbmDest,
                RxdmaRingKind::ReoDest,
                RxdmaRingKind::HostDest,
                RxdmaRingKind::FwDest,
                RxdmaRingKind::MonitorPktBuf,
                RxdmaRingKind::MonitorStatus,
                RxdmaRingKind::MonitorDesc,
                RxdmaRingKind::MonitorDest,
            ] {
                let ring_lsb = kind.sub_block().offset() + kind.r0_base_lsb_offset();
                let wb_lsb = if kind.is_dst_ring() {
                    ring_lsb + 0x14
                } else {
                    ring_lsb + 0x1c
                };
                if wmac_off == ring_lsb || wmac_off == wb_lsb {
                    return true;
                }
            }
        }
        false
    }

    fn execute_pcss_dmac0(&mut self, phy: PhyId) {
        let phy_idx = phy as usize;
        let (src_lo, dst_lo, ctrl, en) = {
            let m3 = &self.m3_phys[phy_idx];
            (m3.dmac_src_lo, m3.dmac_dst_lo, m3.dmac_ctrl, m3.dmac_en)
        };
        if en == 0 {
            return;
        }
        let qwords = (ctrl >> 20) & 0x0fff;
        let byte_len = (qwords as usize) * 8;
        let bytes = self.ddr_read_bytes(src_lo, byte_len);

        let m3 = &mut self.m3_phys[phy_idx];
        let dst = dst_lo as usize;
        let copy_len = byte_len.min(m3.pdmem.len().saturating_sub(dst));
        m3.pdmem[dst..dst + copy_len].copy_from_slice(&bytes[..copy_len]);
        m3.dma_bytes_copied = m3.dma_bytes_copied.saturating_add(copy_len as u64);
        m3.dmac_go = 0; // Hardware clears GO bit upon DMA completion.
    }

    fn is_phy_calibrated_for_tx(&self, phy_idx: usize, cm: u8) -> bool {
        let st = &self.phy_states[phy_idx];
        let phya1_preseeded_1chain = phy_idx == PhyId::PhyA1_5gLo as usize
            && cm == 0x01
            && st.olpc_target_pwr_qdbm <= 40
            && self.peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::IRON2G_CH_RXDCO_LUT_BASE)) != 0;
        let phya0_coupled_digital_master = phy_idx == PhyId::PhyA0_5gHi as usize
            && cm == 0x01
            && self.peek_reg(PhyId::PhyA0_5gHi.reg(0x1e1040)) == 0
            && (self.peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_COUPLED_SLAVE_CTRL))
                & 0x000c_0000)
                == 0x000c_0000
            && self.peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_PAPRD_ABORT_CTRL)) == 0
            && self.is_phy_calibrated_for_tx(PhyId::PhyA1_5gLo as usize, 0x01);
        phya0_coupled_digital_master
            || (st.olpc_mode_enabled
                && st.olpc_target_pwr_qdbm > 0
                && st.olpc_target_pwr_qdbm <= 126
                && (st.olpc_chain_gain_configured & cm) == cm
                && (st.cal_completions > 0 || phya1_preseeded_1chain))
    }

    fn handle_phy_write(&mut self, phy: PhyId, off: u32, val: u32) {
        let phy_idx = phy as usize;

        // Check PHYB clock-gate safety on any write into PHYB aperture.
        if phy == PhyId::PhyB_2g {
            let rootclk = self.peek_reg(rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL);
            if (rootclk & rfa_clk_regs::ROOTCLKGEN_OUT_EN_BIT) == 0 {
                self.violations.push(SafetyViolation::PhybRootClockGated {
                    reg_val: rootclk,
                    context: "MMIO write to PHYB aperture while clock-gated",
                });
            }
        }

        // 1. PDMEM (`+0x00000..+0x7ffff`)
        if (off as usize) < PDMEM_SIZE {
            self.m3_phys[phy_idx].write_pdmem_u32(off, val);
            return;
        }

        // 2. PCSS M3 Control & IPC Doorbell
        if off == PCSS_M3_CTRL_OFF {
            let m3 = &mut self.m3_phys[phy_idx];
            m3.m3_ctrl = val;
            let release_mask = (1 << 7) | (1 << 1) | (1 << 8);
            if (val & release_mask) == release_mask {
                m3.try_boot_m3();
            } else if val == 0x0000_0041 {
                m3.booted_alive = false;
            }
            return;
        }
        if off == PCSS_Q6_TO_M3_IPC_OFF {
            if (val & (1 << 2)) != 0 {
                self.m3_phys[phy_idx].handle_ipc_doorbell();
            }
            return;
        }

        // 3. PCSS_DMAC0 (`+0x80400..+0x8049f`)
        if (PCSS_DMAC0_OFF..PCSS_DMAC0_END).contains(&off) {
            let d_off = off - PCSS_DMAC0_OFF;
            let m3 = &mut self.m3_phys[phy_idx];
            match d_off {
                DMAC_SRC_LO_OFF => {
                    m3.dmac_src_lo = val;
                }
                DMAC_SRC_HI_OFF => {
                    m3.dmac_src_hi = val;
                }
                DMAC_DST_LO_OFF => {
                    m3.dmac_dst_lo = val;
                }
                DMAC_DST_HI_OFF => {
                    m3.dmac_dst_hi = val;
                }
                DMAC_CTRL_OFF => {
                    m3.dmac_ctrl = val;
                }
                DMAC_EN_OFF => {
                    m3.dmac_en = val;
                }
                DMAC_GO_OFF => {
                    m3.dmac_go = val;
                    if val != 0 {
                        self.execute_pcss_dmac0(phy);
                    }
                }
                _ => {}
            }
            return;
        }

        // 4. WL_RFA serial master command emulation (`+0x1d4340` write, `+0x1d4380` read -> `+0x1d4388`)
        if off == phy_regs::IRON2G_WL_RFA_CMD_WR && (val & (1 << 31)) != 0 {
            let slave = ((val >> 24) & 0x0f) as u8;
            let reg_addr = ((val >> 8) & 0xff) as u8;
            let data = (val & 0xff) as u8;
            self.phy_states[phy_idx]
                .serial_rfic_regs
                .insert((slave, reg_addr), data);
            return;
        }
        if off == phy_regs::IRON2G_WL_RFA_CMD_RD && (val & (1 << 31)) != 0 {
            let slave = ((val >> 24) & 0x0f) as u8;
            let reg_addr = (val & 0xff) as u8;
            let rd_val = self.phy_states[phy_idx]
                .serial_rfic_regs
                .get(&(slave, reg_addr))
                .copied()
                .unwrap_or(0);
            self.regs
                .insert(phy.reg(phy_regs::IRON2G_WL_RFA_RD_DATA), u32::from(rd_val));
            return;
        }

        // 5. Record Synthesizer Mode Control history (`+0x1d418c`) for 160 MHz verification
        if off == phy_regs::IRON2G_SYNTH_MODE_CTRL {
            self.phy_states[phy_idx].synth_mode_ctrl_history.push(val);
            return;
        }

        // 5a. Track `SW_PHY_ON` (`PCSS_GLOBAL_CONFIG_L +0x080000 bit[10]`) -> `PHYRF +0x1a0090 bit[10]`.
        if off == phy_regs::PCSS_GLOBAL_CONFIG_L {
            let sw_on = (val >> 10) & 1;
            let cur_90 = self.peek_reg(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
            if sw_on != 0 {
                self.regs
                    .insert(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT), cur_90 | (1 << 10));
                self.phy_states[phy_idx].sw_phy_on_pulsed = true;
            } else {
                self.regs
                    .insert(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT), cur_90 & !(1 << 10));
            }
            return;
        }

        // 5b. QCN5024 2.4 GHz & QCN5054 5 GHz (`PHYA1`) PLL lock emulation (`+0x1d4188` triggers
        //     lock in `+0x1d6024 bit[14]` once Synth0 VCO/PLL bias `+0x1d6140/4c/68` is configured).
        if off == phy_regs::IRON2G_SYNTH_CHAN_CFG && (val >> 28) != 0 {
            let b0 = self.peek_reg(phy.reg(0x1d614c));
            let b1 = self.peek_reg(phy.reg(0x1d6140));
            let b2 = self.peek_reg(phy.reg(0x1d6168));
            if b0 == 0x853d_08f1 && (b1 == 0x8a0e_8800 || b1 == 0xe60e_8000) && b2 == 0x11c8_9a00 {
                self.regs.insert(
                    phy.reg(phy_regs::IRON2G_SYNTH0_PLL_STAT),
                    phy_regs::IRON2G_SYNTH0_PLL_LOCK_BIT,
                );
                self.regs
                    .insert(phy.reg(phy_regs::IRON2G_RFA_SYNTH_STATUS), 0x0001_0001);
            }
            return;
        }

        // 5c. Hardware RXTD NFCal start trigger (`+0x128480 bit[0] = 1`):
        //     Requires ALL real-silicon prerequisites (`docs/ipq8074-adc-rxtd-re.md` Sec 2.2-2.4):
        //     (1) `SW_PHY_ON` active (`+0x080000 bit[10] == 1`),
        //     (2) RXTD clock gates active (`+0x128040 bit[0] == 1 && +0x128048 bit[0] == 1`),
        //     (3) `RXTD_NFCAL_CTL` (`+0x128188 bit[8] == 1`),
        //     (4) non-zero active RX chain masks (`+0x1a007c[19:16]`, `+0x1282d8`, `+0x1282e0`),
        //     (5) `ZINC_RFA_CMN` `WL_ADC` initialized for chains 0..3 (`wl_adc_chains_init & 0x0f == 0x0f`).
        //     If ANY prerequisite is missing, `RXTD_NFCAL_START` stays STUCK at `1` and `+0x12c078..`
        //     stays at `0x0200_0200` (`-512`), faithfully reproducing live `#170` silicon!
        if off == phy_regs::RXTD_NFCAL_START && (val & 1) != 0 {
            let sw_phy_on =
                (self.peek_reg(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)) & (1 << 10)) != 0;
            let rxtd_clk = (self.peek_reg(phy.reg(phy_regs::RXTD_GLOBAL_CTRL)) & 1) != 0
                && (self.peek_reg(phy.reg(phy_regs::RXTD_NFCAL_CTRL_1)) & 1) != 0;
            let nfcal_ctl = (self.peek_reg(phy.reg(phy_regs::RXTD_NFCAL_CTL)) & (1 << 8)) != 0;
            let phyrf_cm = (self.peek_reg(phy.reg(phy_regs::PHYRF_RX_CHAIN_MASK)) >> 16) & 0xff;
            let rxtd_d8 = self.peek_reg(phy.reg(phy_regs::RXTD_ACTIVE_CHAIN_MASK)) & 0x0fff_ffff;
            let rxtd_e0 = self.peek_reg(phy.reg(phy_regs::RXTD_NFCAL_CHAIN_MASK_A)) & 0x0fff_ffff;
            let chain_masks_ok = phyrf_cm != 0 && rxtd_d8 != 0 && rxtd_e0 != 0;
            let wl_adc_ok = (self.phy_states[phy_idx].wl_adc_chains_init & 0x0f) == 0x0f;

            // HK09 coupled 5 GHz (`PHYA0` master with `phyrf_cm == 0xf0` routing `PHYA1` chains 4..7):
            // requires `PHYA1 + 0x1a0060 == 0x000c_0002`, coupled Xbar (`0x0023_76ac`/`0x0068_8fac`),
            // and `PHYA1` WL_ADC initialized; populates `PHYA1 + 0x12c078..+0x12f078`!
            if phy == PhyId::PhyA0_5gHi && phyrf_cm == 0xf0 {
                let xbar = self.peek_reg(phy.reg(phy_regs::PHYRF_CHAIN_ADC_MAP)) & 0x00ff_ffff;
                let xbar_ok = xbar == 0x0023_76ac || xbar == 0x0068_8fac;
                let a1_slave =
                    self.peek_reg(PhyId::PhyA1_5gLo.reg(phy_regs::PHYRF_COUPLED_SLAVE_CTRL));
                let a1_wl_adc =
                    (self.phy_states[PhyId::PhyA1_5gLo as usize].wl_adc_chains_init & 0x0f) == 0x0f;
                if sw_phy_on
                    && rxtd_clk
                    && nfcal_ctl
                    && chain_masks_ok
                    && wl_adc_ok
                    && xbar_ok
                    && a1_slave == 0x000c_0002
                    && a1_wl_adc
                {
                    self.regs
                        .insert(phy.reg(phy_regs::RXTD_NFCAL_START), val & !1);
                    let mut nf_ch = 0u32;
                    while nf_ch < 4 {
                        self.regs.insert(
                            PhyId::PhyA1_5gLo.reg(
                                phy_regs::RXTD_CH0_NFCAL_MEASURED
                                    + nf_ch * phy_regs::RXTD_CH_NFCAL_STRIDE,
                            ),
                            0x039c_0342, // -95.0 dBm in 10-bit half-dBm two's complement
                        );
                        nf_ch += 1;
                    }
                }
                return;
            }

            if sw_phy_on && rxtd_clk && nfcal_ctl && chain_masks_ok && wl_adc_ok {
                self.regs
                    .insert(phy.reg(phy_regs::RXTD_NFCAL_START), val & !1);
                let mut nf_ch = 0u32;
                while nf_ch < 4 {
                    self.regs.insert(
                        phy.reg(
                            phy_regs::RXTD_CH0_NFCAL_MEASURED
                                + nf_ch * phy_regs::RXTD_CH_NFCAL_STRIDE,
                        ),
                        0x0000_03a1, // -95 dBm in 10-bit two's complement
                    );
                    nf_ch += 1;
                }
            }
            return;
        }

        // 6. Calibration trigger auto-clear (`+0x1a1940 bit[6]`) + realistic hardware RXDCO results
        //    (`+0x1a1bc8 / +0x1a3bc8 / +0x1a2bc8 / +0x1a4bc8`, stride `+0x10`) when RXDCO mode
        //    (`bits[10:7] == 1`), `SW_PHY_ON` (`+0x080000 bit[10] == 1`), and `+0x1a1978 bit[18] == 1`
        //    are armed (`phy_dev_RxDCOCal.c` `0x4b3b3314..0x4b39cb48`).
        if off == phy_regs::PHYRF_CAL_CTRL && (val & phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT) != 0 {
            if !self.faults.stall_cal_trigger {
                let cal_mode = (val >> 7) & 0x0f;
                let sw_on =
                    (self.peek_reg(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L)) & (1 << 10)) != 0;
                let cal_gate =
                    (self.peek_reg(phy.reg(phy_regs::PHYRF_CAL_RX_GATE)) & (1 << 18)) != 0;
                if cal_mode == 1 && sw_on && cal_gate {
                    let res_bases = [
                        phy_regs::PHYRF_RXDCO_RES_CH0,
                        phy_regs::PHYRF_RXDCO_RES_CH1,
                        phy_regs::PHYRF_RXDCO_RES_CH2,
                        phy_regs::PHYRF_RXDCO_RES_CH3,
                    ];
                    let mut c = 0usize;
                    while c < 4 {
                        let dco_i = 0x0104u32 + (c as u32);
                        let dco_q = 0x00fcu32.saturating_sub(c as u32);
                        let res_w0 = 1u32 | (dco_i << 1) | (dco_q << 11);
                        let mut g = 0u32;
                        while g < 7 {
                            self.regs.insert(phy.reg(res_bases[c] + g * 0x10), res_w0);
                            g += 1;
                        }
                        c += 1;
                    }
                }
                self.regs.insert(
                    phy.reg(phy_regs::PHYRF_CAL_CTRL),
                    val & !phy_regs::PHYRF_CAL_DO_CALIBRATE_BIT,
                );
                self.phy_states[phy_idx].cal_completions =
                    self.phy_states[phy_idx].cal_completions.saturating_add(1);
            }
            return;
        }

        // 7. Track OLPC/BDF TPC configuration bounds
        if off == phy_regs::PHYRF_TPC_GEN_CTRL_L {
            let olpc_on = (val & TpcOlpcController::OLPC_MODE_BIT) != 0;
            let target_qdbm = ((val >> 23) & 0xff) as u8;
            self.phy_states[phy_idx].olpc_mode_enabled = olpc_on && target_qdbm > 0;
            self.phy_states[phy_idx].olpc_target_pwr_qdbm = target_qdbm;
            return;
        }
        let mut ch = 0u8;
        while ch < 4 {
            let olpc_ch_off = phy_regs::PHYRF_CH_OLPC_INIT + u32::from(ch) * 0x4000;
            if off == olpc_ch_off && (val & 0xff) != 0 {
                self.phy_states[phy_idx].olpc_chain_gain_configured |= 1 << ch;
                return;
            }
            ch += 1;
        }

        // 8. TXTD chainmask & multi-chain TX PA / PHYRF +0x1a1b4c==0 brownout safety check
        if off == phy_regs::TXTD_CHAINMASK_CTRL {
            self.phy_states[phy_idx].txtd_chain_mask = ((val >> 16) & 0x0f) as u8;
            return;
        }
        if off == phy_regs::PHYRF_PAPRD_ABORT_CTRL && val == 0 {
            let cm = if self.phy_states[phy_idx].txtd_chain_mask != 0 {
                self.phy_states[phy_idx].txtd_chain_mask
            } else {
                0x0f
            };
            if !self.is_phy_calibrated_for_tx(phy_idx, cm) {
                self.violations
                    .push(SafetyViolation::UncalibratedMultiChainTxPa {
                        phy,
                        reg_addr: phy.reg(off),
                        chain_mask: cm,
                    });
            }
            return;
        }
        if off == phy_regs::TXTD_CLK_PATH_EN || off == phy_regs::TXTD_DFE_OUT_EN {
            let enabling = (off == phy_regs::TXTD_CLK_PATH_EN && (val >> 24) == 0x9b)
                || (off == phy_regs::TXTD_DFE_OUT_EN && ((val >> 16) & 0xff) == 0xa5);
            if enabling {
                let cm = if self.phy_states[phy_idx].txtd_chain_mask != 0 {
                    self.phy_states[phy_idx].txtd_chain_mask
                } else {
                    0x0f
                };
                if cm.count_ones() > 1 && !self.is_phy_calibrated_for_tx(phy_idx, cm) {
                    self.violations
                        .push(SafetyViolation::UncalibratedMultiChainTxPa {
                            phy,
                            reg_addr: phy.reg(off),
                            chain_mask: cm,
                        });
                }
            }
        }
    }

    fn handle_wmac_write(&mut self, mac: WmacId, wmac_off: u32, val: u32) {
        let phys_addr = mac.phys_base() + wmac_off;

        // 1. TXPCU + 0x0000 == 1 bug check
        let txpcu_global = WmacSubBlock::Txpcu.offset() + TxPcuController::GLOBAL_CTRL;
        if wmac_off == txpcu_global && val == 1 {
            self.violations
                .push(SafetyViolation::InvalidTxPcuGlobalCtrl {
                    mac,
                    reg_addr: phys_addr,
                    value: val,
                });
        }

        // 2. AMPI + 0x0000 == 1 bug check
        let ampi_ctrl = WmacSubBlock::Ampi.offset() + TxPcuController::AMPI_PHY_IF_ENABLE;
        if wmac_off == ampi_ctrl && val == 1 {
            self.violations.push(SafetyViolation::InvalidAmpiSlotSifs {
                mac,
                reg_addr: phys_addr,
                value: val,
            });
        }

        // 3. `#136` NSS host ring ownership conflict check (`RXDMA0 +0x03e8` / `RXPCU +0x15000`)
        if self.nss_host_rings_active {
            let rxdma0_en = WmacSubBlock::Rxdma0.offset() + RxdmaController::RXDMA0_ENABLE;
            if wmac_off == rxdma0_en && (val & 1) != 0 {
                self.violations
                    .push(SafetyViolation::NssHostRingOwnershipConflict {
                        mac,
                        reg_addr: phys_addr,
                        value: val,
                    });
            }
            if wmac_off == RxPcuController::RXPCU_PAUSE_WMAC_OFF && (val & (1 << 15)) == 0 {
                self.violations
                    .push(SafetyViolation::NssHostRingOwnershipConflict {
                        mac,
                        reg_addr: phys_addr,
                        value: val,
                    });
            }
        }

        // CRYPTO FIPS_CONTROL is outside normal peer and key setup.
        // Leave the actual register value visible so invalid writes fail tests.
        // HWSCH CMD ring HP kick detection (WMAC + 0x2f000 + ring * 4).
        // Detect any HP change (including wraparound `N-1 -> 0`) while ignoring initial `0 -> 0`
        // ring setup writes.
        let hwsch_hp_start = WmacSubBlock::Hwsch.offset() + HwschController::R2_CMD_RING_HP_BASE;
        let hwsch_hp_end = hwsch_hp_start + u32::from(HwschController::MAX_FES_RINGS) * 4;
        if wmac_off >= hwsch_hp_start && wmac_off < hwsch_hp_end {
            let prev_hp = self
                .write_log
                .iter()
                .rev()
                .skip(1)
                .find(|&&(addr, _)| addr == phys_addr)
                .map_or(0, |&(_, prev)| prev);
            if val != prev_hp {
                let ring_idx = ((wmac_off - hwsch_hp_start) / 4) as u8;
                self.hwsch_kicks.push(HwschKickEvent {
                    mac,
                    ring_idx,
                    new_hp: (val & 0xffff) as u16,
                });
            }
        }

        // 6b. WMAC -> AMPI -> M3 TXFD TLV -> PHY_STATE_ACK (`0x0011_90B8`) -> WMAC handshake:
        //     - `bit[1] != 0 || bit[3] != 0` (`StopPcuReceive 0x4b19d024` / `MACTX_PHY_OFF` `0x2B`):
        //       increments `RXPCU_FSM_STATUS0` (`+0x11074`) bits[15:8], sets `+0x0fd1c bit[1] = 1`
        //       (`PHY_OFF_ACK` once `AMPI + 0x08 bit[1] == 1` & `TXPCU + 0x0d18 != 0`), drops
        //       `MCMN_PHY_ON_STATUS` to `0x011f_fefe`, clears paired PHY `PCSS + 0x080000 bit[10]`,
        //       `RXTD + 0x128040[7:0]`, and `PHY + 0x1a0090 bit[10]`, and writes `0x0003_0038`
        //       to `PHY + 0x1190b8`.
        //     - `bit[1] == 0 && bit[3] == 0` (`startPcuReceive 0x4b19cd20` / `MACTX_PHY_ON` `0x2C`)
        //       AFTER a `bit[3] == 1` state creates the `1 -> 0` `MACTX_PHY_ON` AMPI edge:
        //       requires `AMPI + 0x08 bit[1] == 1` & `TXPCU + 0x0d18 != 0`, transitions
        //       `MCMN_PHY_ON_STATUS` to `0x019f_ffff`, steps `+0x11074` low byte, sets
        //       `+0x0fd1c bit[3] = 1` (`PHY_ON_ACK` / `RX_READY`), writes `0x0003_003a` to
        //       `PHY + 0x1190b8`, sets `PHY + 0x080000 bit[10] = 1` & `PHY + 0x128040[7:0] = 1`,
        //       and latches paired `PHY + 0x1a0090 bit[10] = 1` persistently!
        if wmac_off == RxPcuController::MACTX_PHY_ON_CTRL_WMAC_OFF {
            // Exact IPQ8074 hardware wiring (`q6_fw.elf 0x4b190508..0x4b19057c`):
            // - `WMAC0` (`0x0ca8_0000`, DOMAIN_A) <-> `PHYA0` (`0x0c40_0000`, 5 GHz master)
            // - `WMAC2` (`0x0cb0_0000`, DOMAIN_B) <-> `PHYB` (`0x0c80_0000`, 2.4 GHz)
            // - `WMAC1` (`0x0cac_0000`) <-> coupled-slave `PHYA1` (no MACTX_PHY_ON ACK in DBS!)
            let paired_phy = match mac {
                WmacId::Wmac0 => Some(PhyId::PhyA0_5gHi),
                WmacId::Wmac2 => Some(PhyId::PhyB_2g),
                WmacId::Wmac1 => None,
            };
            let coupled_phya1 = paired_phy == Some(PhyId::PhyA0_5gHi)
                && ((self.m3_phys[PhyId::PhyA0_5gHi as usize].read_pdmem_u32(0x06bc) >> 8) & 0xff)
                    == 2
                && self.is_hk09_phya1_rfa_awake();
            let ampi_ctrl = self.peek_reg(mac.phys_base() + RxPcuController::AMPI_CTRL_WMAC_OFF);
            let evt_ctrl =
                self.peek_reg(mac.phys_base() + RxPcuController::WMAC_TXPCU_PHY_EVT_CTRL_OFF);
            let ampi_m3_ready = (ampi_ctrl & (1 << 1)) != 0 && evt_ctrl != 0;
            if (val & 0x0000_000a) == 0 {
                self.regs.insert(
                    mac.phys_base() + RxPcuController::MCMN_PHY_ON_STATUS_WMAC_OFF,
                    0x019f_ffff,
                );
                // Check whether a prior `StopPcuReceive` (`bit[3] == 1`) existed in write_log so
                // cold-boot `0 -> 0` writes without a `1 -> 0` edge reproduce `#186` (`+0x11074 == 0`)!
                let prev_had_phy_off = self.write_log.len() >= 2
                    && self
                        .write_log
                        .iter()
                        .rev()
                        .skip(1)
                        .find(|&&(a, _)| a == phys_addr)
                        .is_some_and(|&(_, pv)| (pv & (1 << 3)) != 0);
                if prev_had_phy_off && ampi_m3_ready {
                    let prev_fsm = self
                        .peek_reg(mac.phys_base() + RxPcuController::WMAC_RXPCU_FSM_STATUS0_OFF);
                    let hi = (prev_fsm & 0x0000_ff00).max(0x0000_0100);
                    let next_lo = ((prev_fsm.wrapping_add(1)) & 0xff).max(1);
                    self.regs.insert(
                        mac.phys_base() + RxPcuController::WMAC_RXPCU_FSM_STATUS0_OFF,
                        hi | next_lo,
                    );
                    self.regs.insert(
                        mac.phys_base() + RxPcuController::WMAC_RX_READY_STATUS_OFF,
                        1 << 3,
                    );
                    if let Some(phy) = paired_phy {
                        let cur_cfg = self.peek_reg(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
                        self.regs
                            .insert(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L), cur_cfg | (1 << 10));
                        let cur_rxtd = self.peek_reg(phy.reg(phy_regs::RXTD_GLOBAL_CTRL));
                        self.regs.insert(
                            phy.reg(phy_regs::RXTD_GLOBAL_CTRL),
                            (cur_rxtd & !0xff) | 0x01,
                        );
                        self.regs
                            .insert(phy.reg(phy_regs::RXTD_RX_DISABLE_CTRL), 0x00ff_0000);
                        let cca_win = if phy == PhyId::PhyB_2g {
                            0x0000_0f00
                        } else {
                            0x0000_1e00
                        };
                        self.regs.insert(phy.reg(0x0012_8408), cca_win);
                        let cur_snap0 = self.peek_reg(phy.reg(phy_regs::RXTD_AGC_SNAP0));
                        if cur_snap0 == 0 || cur_snap0 == 0x0101_1f1f {
                            let snap_val = if phy == PhyId::PhyB_2g {
                                0x0101_140c
                            } else {
                                0x0101_1410
                            };
                            self.regs
                                .insert(phy.reg(phy_regs::RXTD_AGC_SNAP0), snap_val);
                        }
                        self.regs
                            .insert(phy.reg(phy_regs::RXTD_LIVE_CCA_STAT), 0x0000_0001);
                        self.regs
                            .insert(phy.reg(phy_regs::RXTD_IRQ_EV_STAT), 0x0000_0000);
                        self.regs.insert(phy.reg(0x1190b8), 0x0003_003a);
                        let cur_90 = self.peek_reg(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
                        self.regs
                            .insert(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT), cur_90 | (1 << 10));
                        if coupled_phya1 {
                            let s_phy = PhyId::PhyA1_5gLo;
                            let s_cfg = self.peek_reg(s_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
                            self.regs.insert(
                                s_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L),
                                s_cfg | (1 << 10),
                            );
                            let s_rxtd = self.peek_reg(s_phy.reg(phy_regs::RXTD_GLOBAL_CTRL));
                            self.regs.insert(
                                s_phy.reg(phy_regs::RXTD_GLOBAL_CTRL),
                                (s_rxtd & !0xff) | 0x01,
                            );
                            self.regs
                                .insert(s_phy.reg(phy_regs::RXTD_RX_DISABLE_CTRL), 0x00ff_0000);
                            self.regs.insert(s_phy.reg(0x0012_8408), 0x0000_1e00);
                            let s_snap0 = self.peek_reg(s_phy.reg(phy_regs::RXTD_AGC_SNAP0));
                            if s_snap0 == 0 || s_snap0 == 0x0101_1f1f {
                                self.regs
                                    .insert(s_phy.reg(phy_regs::RXTD_AGC_SNAP0), 0x0101_1410);
                            }
                            self.regs
                                .insert(s_phy.reg(phy_regs::RXTD_LIVE_CCA_STAT), 0x0000_0001);
                            self.regs
                                .insert(s_phy.reg(phy_regs::RXTD_IRQ_EV_STAT), 0x0000_0000);
                            let s_90 = self.peek_reg(s_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
                            self.regs.insert(
                                s_phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT),
                                s_90 | (1 << 10),
                            );
                        }
                    }
                }
            } else {
                self.regs.insert(
                    mac.phys_base() + RxPcuController::MCMN_PHY_ON_STATUS_WMAC_OFF,
                    0x011f_fefe,
                );
                let prev_fsm =
                    self.peek_reg(mac.phys_base() + RxPcuController::WMAC_RXPCU_FSM_STATUS0_OFF);
                let next_hi = (((prev_fsm >> 8).wrapping_add(1)) & 0xff).max(1) << 8;
                self.regs.insert(
                    mac.phys_base() + RxPcuController::WMAC_RXPCU_FSM_STATUS0_OFF,
                    next_hi | (prev_fsm & 0xff),
                );
                self.regs.insert(
                    mac.phys_base() + RxPcuController::WMAC_RX_READY_STATUS_OFF,
                    if ampi_m3_ready { 1 << 1 } else { 0 },
                );
                if let Some(phy) = paired_phy {
                    let cur_cfg = self.peek_reg(phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
                    self.regs.insert(
                        phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L),
                        cur_cfg & !(1 << 10),
                    );
                    let cur_rxtd = self.peek_reg(phy.reg(phy_regs::RXTD_GLOBAL_CTRL));
                    self.regs
                        .insert(phy.reg(phy_regs::RXTD_GLOBAL_CTRL), cur_rxtd & !0xff);
                    if ampi_m3_ready {
                        self.regs.insert(phy.reg(0x1190b8), 0x0003_0038);
                    }
                    let cur_90 = self.peek_reg(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT));
                    self.regs
                        .insert(phy.reg(phy_regs::PHYRF_SW_PHY_ON_STAT), cur_90 & !(1 << 10));
                    if coupled_phya1 {
                        let s_phy = PhyId::PhyA1_5gLo;
                        let s_cfg = self.peek_reg(s_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L));
                        self.regs.insert(
                            s_phy.reg(phy_regs::PCSS_GLOBAL_CONFIG_L),
                            s_cfg & !(1 << 10),
                        );
                        let s_rxtd = self.peek_reg(s_phy.reg(phy_regs::RXTD_GLOBAL_CTRL));
                        self.regs
                            .insert(s_phy.reg(phy_regs::RXTD_GLOBAL_CTRL), s_rxtd & !0xff);
                    }
                }
            }
        }

        // 7. SFM (`WMAC + 0x33000..=0x330d8`, Smoking Gun #2):
        //    `SFM_R0_AVAIL` (`+0x330c0`) stays `0` until `whal_sfm_init` writes the 10 client
        //    min/max allocations (`+0x33000..+0x3304c`), sets total buffers (`+0x330d8`), and
        //    triggers init (`+0x330d4 bit[0] = 1`), whereupon hardware sets `bit[1]` (`INIT_DONE`)
        //    and populates `SFM_R0_AVAIL = total_bufs - sum(client_min)`.
        if wmac_off == SfmController::R0_INIT_CTRL_WMAC_OFF
            && (val & SfmController::INIT_START_BIT) != 0
        {
            let mut min_sum = 0u32;
            let mut client = 0u32;
            while client < 10 {
                min_sum = min_sum.saturating_add(self.peek_reg(
                    mac.phys_base() + SfmController::CLIENT_MIN_BASE_WMAC_OFF + client * 4,
                ));
                client += 1;
            }
            let total = self.peek_reg(mac.phys_base() + SfmController::R0_TOTAL_BUFS_WMAC_OFF);
            let avail = total.saturating_sub(min_sum);
            self.regs.insert(
                mac.phys_base() + SfmController::R0_AVAIL_BUFS_WMAC_OFF,
                avail,
            );
            self.regs
                .insert(phys_addr, val | SfmController::INIT_DONE_BIT);
        } else if wmac_off == SfmController::R0_TOTAL_BUFS_WMAC_OFF {
            let init_st = self.peek_reg(mac.phys_base() + SfmController::R0_INIT_CTRL_WMAC_OFF);
            if (init_st & SfmController::INIT_DONE_BIT) != 0 {
                let mut min_sum = 0u32;
                let mut client = 0u32;
                while client < 10 {
                    min_sum = min_sum.saturating_add(self.peek_reg(
                        mac.phys_base() + SfmController::CLIENT_MIN_BASE_WMAC_OFF + client * 4,
                    ));
                    client += 1;
                }
                let avail = val.saturating_sub(min_sum);
                self.regs.insert(
                    mac.phys_base() + SfmController::R0_AVAIL_BUFS_WMAC_OFF,
                    avail,
                );
            }
        }
    }

    fn is_pcss_m3_boot_offset(off: u32) -> bool {
        (off as usize) < PDMEM_SIZE
            || off == PCSS_M3_CTRL_OFF
            || off == PCSS_Q6_TO_M3_IPC_OFF
            || (PCSS_DMAC0_OFF..PCSS_DMAC0_END).contains(&off)
    }

    fn check_unclocked_mmio(&self, phys_addr: u32, is_write: bool) -> Option<SafetyViolation> {
        if self.phya1_wmac2_clocked {
            return None;
        }
        if let Some((PhyId::PhyA1_5gLo, off)) = Self::classify_phy(phys_addr) {
            // Allow Cortex-M3 cold boot onto `PHYA1` PCSS (`PDMEM`/`PCSS_M3_CTRL`/`PCSS_DMAC0`),
            // and allow full HK09 `PHYA1` BB/PHYRF/RFA accesses ONLY once BOTH `m3_a1_booted == true`
            // AND `WCMN + 0x002c bit[1]` was pulsed (`1 -> 0`). Premature/uninitialized `PHYA1`
            // accesses remain strictly rejected as `SafetyViolation::UnclockedMmioAccess`!
            if Self::is_pcss_m3_boot_offset(off) {
                return None;
            }
            let m3_a1_booted = self.m3_phys[PhyId::PhyA1_5gLo as usize].booted_alive;
            if m3_a1_booted && self.wcmn_bit1_pulsed {
                return None;
            }
            return Some(SafetyViolation::UnclockedMmioAccess {
                reg_addr: phys_addr,
                block: "PHYA1 (0x0c60_0000)",
                is_write,
                detail: "PHYA1 requires M3_A1 booted AND WCMN bit[1] pulsed before BB/RFA access",
            });
        }
        if let Some((WmacId::Wmac1, _)) = Self::classify_wmac(phys_addr) {
            return Some(SafetyViolation::UnclockedMmioAccess {
                reg_addr: phys_addr,
                block: "WMAC1 (0x0cac_0000)",
                is_write,
                detail: "WMAC1 belongs to coupled-slave PHYA1 and is unused in DBS mode (2.4G PHYB uses WMAC2 0x0cb0_0000)",
            });
        }
        None
    }

    fn internal_read32(&self, phys_addr: u32) -> u32 {
        if phys_addr >= 0x4000_0000 {
            return self.ddr_read_u32(phys_addr);
        }
        if let Some(violation) = self.check_unclocked_mmio(phys_addr, false) {
            self.read_violations.borrow_mut().push(violation);
            return RFA_CHIP_ID_FAULT_SENTINEL;
        }
        if let Some((phy, off)) = Self::classify_phy(phys_addr) {
            let phy_idx = phy as usize;
            // Realistic `#136` & `#141` silicon behavior:
            // 1. When `IRON2G_WL_RFA_CTRL` (`+0x1d430c`) has `bit[16] == 1` (SW serial hijack),
            //    `+0x1c8004` readback faults with `0xdead_c0de`!
            // 2. For `PHYA0` (5 GHz QCN5054), `+0x1c8004` returns `0xdead_c0de` at cold reset
            //    (matching live `#141` `rf=a0:0xdeadc0de`) until the stock 5 GHz DBS wake
            //    sequence (`dbs_safe_rfa_wake`) programs `+0x1d4118/+0x1d4838/+0x1d4890` and
            //    DBS lane mux `+0x1d4080..8c = 0x0012_2203` and releases `WCMN + 0x002c bit[0]`.
            if off == phy_regs::IRON2G_RFA_CHIP_ID {
                let sw_ctrl = self.peek_reg(phy.reg(phy_regs::IRON2G_WL_RFA_CTRL));
                if (sw_ctrl & (1 << 16)) != 0 {
                    return RFA_CHIP_ID_FAULT_SENTINEL;
                }
                if phy == PhyId::PhyA0_5gHi && !self.is_phya0_dbs_rfa_awake() {
                    return RFA_CHIP_ID_FAULT_SENTINEL;
                }
                if phy == PhyId::PhyA1_5gLo && !self.is_hk09_phya1_rfa_awake() {
                    return RFA_CHIP_ID_FAULT_SENTINEL;
                }
            }
            if (off as usize) < PDMEM_SIZE {
                return self.m3_phys[phy_idx].read_pdmem_u32(off);
            }
            if off == PCSS_M3_CTRL_OFF {
                return self.m3_phys[phy_idx].m3_ctrl;
            }
            if (PCSS_DMAC0_OFF..PCSS_DMAC0_END).contains(&off) {
                let d_off = off - PCSS_DMAC0_OFF;
                let m3 = &self.m3_phys[phy_idx];
                return match d_off {
                    DMAC_GO_OFF => m3.dmac_go,
                    DMAC_EN_OFF => m3.dmac_en,
                    DMAC_CTRL_OFF => m3.dmac_ctrl,
                    DMAC_SRC_LO_OFF => m3.dmac_src_lo,
                    DMAC_DST_LO_OFF => m3.dmac_dst_lo,
                    DMAC_SRC_HI_OFF => m3.dmac_src_hi,
                    DMAC_DST_HI_OFF => m3.dmac_dst_hi,
                    _ => 0,
                };
            }
        }
        // Smoking Gun #1 (`0.3rx5` fixed offset): `WMAC + 0x2c538` (`CYCLE_COUNT`) remains `0`
        // until BOTH `HWSCH_R2_MIB_CONTROL` (`+0x2c57c bit[0]`) and `HWSCH_SCHED_ENABLE`
        // (`+0x2a108 bit[0]`) are enabled, then advances on every sample.
        if let Some((mac, wmac_off)) = Self::classify_wmac(phys_addr) {
            if wmac_off == RxPcuController::WMAC_MIB_CYCLE_CNT_OFF {
                let mib_ctrl = self.peek_reg(mac.phys_base() + RxPcuController::WMAC_MIB_CTRL_OFF);
                let hwsch_en = self.peek_reg(
                    mac.phys_base() + WmacSubBlock::Hwsch.offset() + HwschController::SCHED_ENABLE,
                );
                if (mib_ctrl & 1) != 0 && (hwsch_en & 1) != 0 {
                    let slot = &self.mib_cycle_ticks[mac as usize];
                    let next = slot.get().wrapping_add(1_000);
                    slot.set(next);
                    return next;
                }
                return 0;
            }
        }
        self.regs.get(&phys_addr).copied().unwrap_or(0)
    }

    fn internal_write32(&mut self, phys_addr: u32, val: u32) {
        if phys_addr >= 0x4000_0000 {
            if Self::is_in_tz_locked_elf_ddr(phys_addr) {
                self.violations
                    .push(SafetyViolation::TzLockedDdrDmaAddress {
                        reg_addr: phys_addr,
                        dma_paddr: phys_addr,
                    });
                return;
            }
            self.ddr_write_u32(phys_addr, val);
            return;
        }

        self.write_log.push((phys_addr, val));

        // Safety Gate 0 (`#150` root cause): Reject unclocked `PHYA1` (`0x0c60_0000`) /
        // `WMAC2` (`0x0cb0_0000`) accesses and clearing `WCMN + 0x002c bit[1]` (`PHYA1` reset)
        // while `PHYA1`/`WMAC2` are unclocked in `wcss_pwr.rs` DBS mode!
        if let Some(violation) = self.check_unclocked_mmio(phys_addr, true) {
            self.violations.push(violation);
            return;
        }
        if phys_addr == rfa_clk_regs::WCMN_PHY_SW_RESET
            && (self.peek_reg(phys_addr) & rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT) != 0
            && (val & rfa_clk_regs::WCMN_PHYA1_SW_RESET_BIT) == 0
        {
            let m3_a1_booted = self.m3_phys[PhyId::PhyA1_5gLo as usize].booted_alive;
            if self.phya1_wmac2_clocked || m3_a1_booted {
                self.wcmn_bit1_pulsed = true;
            } else {
                self.violations.push(SafetyViolation::UnclockedMmioAccess {
                    reg_addr: phys_addr,
                    block: "WCMN_PHY_SW_RESET bit[1] (PHYA1)",
                    is_write: true,
                    detail: "deasserting PHYA1 SW reset before M3_A1 is booted",
                });
            }
        }

        // Safety Gate 1: Host-owned REO registers MUST NOT be overwritten by Q6!
        if Self::is_host_owned_reo_reg(phys_addr) {
            self.violations.push(SafetyViolation::HostOwnedReoWrite {
                reg_addr: phys_addr,
                value: val,
            });
            return;
        }

        // Safety Gate 2: DMA ring/table base address registers MUST NOT target TZ-locked ELF DDR
        // or escape the proven stock 512 KiB CE DMA pool window (`0x4b90_0000..=0x4b97_ffff`)!
        // Exceptions matching real IPQ8074 hardware:
        // - Internal cross-wired `WbmLink`/`ReoDest`/`WbmDest` writeback pointers (`ap_rx::connect`)
        //   target WCSS HWIO doorbells (`< 0x0200_0000`, paired with MSB `0x10`).
        // - Linux host-owned RXDMA rings (`RemotePktBuf`, `HostDest`, `Monitor*`) may live in
        //   Linux host DDR (`0x4000_0000..0x8000_0000` outside Q6's `0x4b00_0000..0x4ba0_0000`).
        if Self::is_dma_base_lsb_reg(phys_addr) && val != 0 {
            let is_internal_hwio_wb =
                Self::is_internal_hwio_doorbell_wb_reg(phys_addr) && val < 0x0200_0000;
            let is_host_ddr_ok =
                Self::is_host_owned_rxdma_dma_reg(phys_addr) && Self::is_in_linux_host_ddr(val);
            if Self::is_in_tz_locked_elf_ddr(val) {
                self.violations
                    .push(SafetyViolation::TzLockedDdrDmaAddress {
                        reg_addr: phys_addr,
                        dma_paddr: val,
                    });
            } else if self.enforce_stock_dma_window
                && !Self::is_in_stock_dma_pool(val)
                && !is_internal_hwio_wb
                && !is_host_ddr_ok
            {
                self.violations
                    .push(SafetyViolation::OutOfStockDmaPoolWindow {
                        reg_addr: phys_addr,
                        dma_paddr: val,
                    });
            }
        }

        // Safety Gate 3 (`#182` root cause): Reject switching `PHYB_ROOTCLKGEN` (`0x0cb8_4008`)
        // off `PLL_A` (`bit[21] == 0`) while `PMM_PLL_B` (`0x0cb7_01c8 bit[31]`) is unlocked!
        if phys_addr == rfa_clk_regs::ZINC_PHYB_ROOTCLKGEN_CTRL
            && (val & rfa_clk_regs::ROOTCLKGEN_BYPASS_PLLB_BIT) == 0
        {
            let pll_b_stat = self.peek_reg(rfa_clk_regs::PMM_PLL_B_CTL_STAT);
            if (pll_b_stat & rfa_clk_regs::PMM_PLL_LOCK_BIT) == 0 {
                self.violations
                    .push(SafetyViolation::PhybSwitchedToUnlockedPllB {
                        rootclk_val: val,
                        pll_b_stat,
                    });
            }
        }

        // Store written value in register file first.
        self.regs.insert(phys_addr, val);

        // PMM PLL_A / PLL_B lock emulation.
        if phys_addr == rfa_clk_regs::PMM_PLL_A_CTL_STAT {
            if (val & rfa_clk_regs::PMM_PLL_ENABLE_BIT) != 0 {
                self.regs
                    .insert(phys_addr, val | rfa_clk_regs::PMM_PLL_LOCK_BIT);
            } else {
                self.regs
                    .insert(phys_addr, val & !rfa_clk_regs::PMM_PLL_LOCK_BIT);
            }
            return;
        }
        if phys_addr == rfa_clk_regs::PMM_PLL_B_CTL_STAT {
            if (val & rfa_clk_regs::PMM_PLL_ENABLE_BIT) != 0 {
                if !self.faults.stall_pll_b_lock {
                    self.regs
                        .insert(phys_addr, val | rfa_clk_regs::PMM_PLL_LOCK_BIT);
                }
            } else {
                self.regs
                    .insert(phys_addr, val & !rfa_clk_regs::PMM_PLL_LOCK_BIT);
            }
            return;
        }

        // Track `ZINC_RFA_CMN` `WL_ADC` per-chain init (`0x0cb8_c194..` PHYB, `0x0cb8_8194..` PHYA0,
        // `0x0cb8_a194..` PHYA1) so NFCal requires real `WL_ADC` initialization (`0x0c, 0x01, 0x70`).
        let wl_adc_banks: [(PhyId, u32, u32); 3] = [
            (PhyId::PhyA0_5gHi, rfa_clk_regs::ZINC_WL_DAC_PHYA0_CH0, 4),
            (PhyId::PhyA1_5gLo, rfa_clk_regs::ZINC_WL_DAC_PHYA1_CH0, 4),
            (PhyId::PhyB_2g, rfa_clk_regs::ZINC_WL_DAC_PHYB_CH0, 4),
        ];
        let mut bi = 0usize;
        while bi < wl_adc_banks.len() {
            let (phy, bank_base, count) = wl_adc_banks[bi];
            if phys_addr >= bank_base
                && phys_addr < bank_base + count * rfa_clk_regs::ZINC_WL_DAC_CHAIN_STRIDE
            {
                let rel = phys_addr - bank_base;
                let ch = rel / rfa_clk_regs::ZINC_WL_DAC_CHAIN_STRIDE;
                let slice = bank_base + ch * rfa_clk_regs::ZINC_WL_DAC_CHAIN_STRIDE;
                if ch < 8
                    && self.peek_reg(slice + rfa_clk_regs::WL_DAC_BIAS_REG0_OFF)
                        == rfa_clk_regs::WL_DAC_BIAS_VAL0
                    && self.peek_reg(slice + rfa_clk_regs::WL_DAC_BIAS_REG1_OFF)
                        == rfa_clk_regs::WL_DAC_BIAS_VAL1
                    && self.peek_reg(slice + rfa_clk_regs::WL_DAC_BIAS_REG2_OFF)
                        == rfa_clk_regs::WL_DAC_BIAS_VAL2
                {
                    self.phy_states[phy as usize].wl_adc_chains_init |= 1u8 << ch;
                }
                return;
            }
            bi += 1;
        }

        // PHY-specific behaviors (PDMEM, PCSS, DMAC0, WL_RFA, Cal trigger, OLPC, TXTD).
        if let Some((phy, off)) = Self::classify_phy(phys_addr) {
            self.handle_phy_write(phy, off, val);
            return;
        }

        // WMAC-specific behaviors (TXPCU/AMPI safety, NSS ring conflict, HWSCH kick).
        if let Some((mac, wmac_off)) = Self::classify_wmac(phys_addr) {
            self.handle_wmac_write(mac, wmac_off, val);
        }
    }
}

impl RegIo for WcssSimBus {
    fn read32(&self, phys_addr: u32) -> u32 {
        self.internal_read32(phys_addr)
    }

    fn write32(&mut self, phys_addr: u32, value: u32) {
        self.internal_write32(phys_addr, value);
    }

    fn barrier(&self) {}
}

impl RfMmio for WcssSimBus {
    fn read32(&self, phys_addr: u32) -> u32 {
        self.internal_read32(phys_addr)
    }

    fn write32(&mut self, phys_addr: u32, val: u32) {
        self.internal_write32(phys_addr, val);
    }

    fn delay_us(&mut self, us: u32) {
        self.total_delay_us = self.total_delay_us.saturating_add(u64::from(us));
    }

    fn barrier(&mut self) {}
}

/// Helper to read `RXDMA0` ring R0 `BASE_LSB` and size (in dwords) programmed in `bus`.
pub fn read_rxdma_ring_config(
    bus: &WcssSimBus,
    mac: WmacId,
    kind: RxdmaRingKind,
) -> (u32, u16, u8) {
    let ctrl = RxdmaController::new(mac);
    let r0 = ctrl.ring_r0_base_lsb(kind);
    let base_lo = bus.peek_reg(r0);
    let base_msb = bus.peek_reg(r0 + 0x04);
    let id_reg = bus.peek_reg(r0 + 0x08);
    let size_dw = ((base_msb >> 8) & 0xffff) as u16;
    let entry_dw = (id_reg & 0xff) as u8;
    (base_lo, size_dw, entry_dw)
}
