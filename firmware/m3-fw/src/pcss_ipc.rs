//! Qualcomm PCSS Shared PDMEM Header (`0x0000_0480..0x0000_0A00`), 12-Ring IPC Arena
//! (`0x0004_EEE0` IPQ8074 / `0x0004_6EE0` IPQ6018), Build/Capabilities Footer (`0x0004_F6E0`),
//! RF Clock Switch Flag (`0x0003_F3F0`), and M3 Crash/Trace Reporting.
//!
//! Layout matches `docs/ipq8074-m3-pcss-re.md` byte-for-byte.

use core::cell::UnsafeCell;
use core::mem::{offset_of, size_of};
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{compiler_fence, Ordering};

use crate::pcss_baseband::{
    self, PhyBasebandState, IPC_M3_TO_Q6_ASSERT_BIT, IPC_M3_TO_Q6_RING_BIT,
};
use crate::systick::{self, ScbFaultRegs, SysTick};
use crate::version;

/// Expected PDMEM IPC schema magic at `+0x0480` (checked by `m3_fw.elf @0x2EA70`).
pub const PCSS_IPC_MAGIC: u32 = 0x0000_0006;
/// Number of shared IPC rings in `PcssIpcRingDir`.
pub const PCSS_NUM_RINGS: usize = 12;
/// Trace ring depth per channel published at `+0x0494`.
pub const PCSS_TRACE_RING_DEPTH: u32 = 8;
/// Response magic word written by M3 to Ring 1 `word1` (`0x4E68A`).
pub const PCSS_RING1_RESP_MAGIC: u32 = 0x0000_A6A6;

/// `PDMEM + 0x0488` boot status bits.
pub const BOOT_STATUS_IDLE_READY: u32 = 1 << 0;
#[allow(dead_code)]
pub const BOOT_STATUS_FAILURE: u32 = 1 << 1;

/// `PDMEM + 0x0508` M3 -> Q6 event flags.
#[allow(dead_code)]
pub const M3_EVENT_WARM_RST_REQ: u32 = 1 << 4;

/// `PDMEM + 0x0948` VREG `phyOff` request bit 24.
pub const VREG_PHYOFF_REQ_BIT: u32 = 1 << 24;

/// Number of inline 8-byte entries reserved for Ring 0 and Ring 1 inside the 2 KiB arena.
const INLINE_RING_ENTRIES: usize = 8;
/// Byte offset of Ring 0 descriptor relative to `PCSS_IPC_ARENA` base (`0x68` >= `0x64` dir size).
const RING0_DESC_REL_OFF: usize = 0x68;
/// Byte offset of Ring 0 entry array relative to `PCSS_IPC_ARENA` base (`0x68 + 0x50 = 0xB8`).
const RING0_BUF_REL_OFF: usize = 0xB8;
/// Byte offset of Ring 1 descriptor relative to `PCSS_IPC_ARENA` base (`0xB8 + 8*8 = 0xF8`).
const RING1_DESC_REL_OFF: usize = 0xF8;
/// Byte offset of Ring 1 entry array relative to `PCSS_IPC_ARENA` base (`0xF8 + 0x50 = 0x148`).
const RING1_BUF_REL_OFF: usize = 0x148;

/// Static null-terminated crash message string referenced by `M3CrashInfo.msg_str_off`.
#[used]
static M3_CRASH_MSG_FAULT: [u8; 32] = *b"ATH11K-RUST-M3: HARDFAULT/EXC\0\0\0";
#[used]
static M3_CRASH_MSG_PANIC: [u8; 32] = *b"ATH11K-RUST-M3: RUST PANIC\0\0\0\0\0\0";

// ============================================================================
// Exact Qualcomm Shared PDMEM Header (`0x0000_0480 .. 0x0000_0A00`, 0x580 B)
// ============================================================================

/// Exact Qualcomm PCSS Shared PDMEM Virtual Register Header (`0x0480..0x0A00`).
#[repr(C)]
pub struct PcssPdmemHeader {
    /// `+0x000` (`0x0480`): Init schema magic (`6`).
    pub ipc_magic: u32,
    /// `+0x004` (`0x0484`): Shared IPC Ring Directory offset (`0x4EEE0` / `0x46EE0`).
    pub ipc_ring_dir_off: u32,
    /// `+0x008` (`0x0488`): M3 Boot Status (`bit0`=idle/ready, `bit1`=boot fail).
    pub boot_status: u32,
    /// `+0x00C` (`0x048C`): Reserved.
    pub reserved_48c: u32,
    /// `+0x010` (`0x0490`): M3 Event Trace Ring base pointer (`M3TraceChannel`).
    pub trace_ring_base: u32,
    /// `+0x014` (`0x0494`): M3 Event Trace Ring depth (`8`).
    pub trace_ring_depth: u32,
    /// `+0x018..+0x023` (`0x0498..0x04A0`): Boot-zeroed status words.
    pub boot_zeroed: [u32; 3],
    /// `+0x024..+0x02F` (`0x04A4..0x04AF`): Reserved.
    pub reserved_4a4: [u32; 3],
    /// `+0x030` (`0x04B0`): Packed configuration flags (`m3Config.c`).
    pub cfg_flags: u32,
    /// `+0x034..+0x03F` (`0x04B4..0x04BF`): Reserved.
    pub reserved_4b4: [u32; 3],
    /// `+0x040` (`0x04C0`): Runtime control word (`bit 4` cleared on PHYON).
    pub runtime_ctrl: u32,
    /// `+0x044` (`0x04C4`): Reserved.
    pub reserved_4c4: u32,
    /// `+0x048` (`0x04C8`): `VR_Q6_TO_M3_10_L` (`PerformPhyOff`: Q6=1 -> M3 clears 0).
    pub perform_phy_off: u32,
    /// `+0x04C..+0x07F` (`0x04CC..0x04FF`): Reserved.
    pub reserved_4cc: [u32; 13],
    /// `+0x080` (`0x0500`): M3 Debug/Stats pointer.
    pub debug_stats_ptr: u32,
    /// `+0x084` (`0x0504`): M3 Crash Info struct pointer (`M3CrashInfo`).
    pub crash_info_ptr: u32,
    /// `+0x088` (`0x0508`): M3 -> Q6 event flags (`bit 4` = warm-reset request).
    pub m3_to_q6_events: u32,
    /// `+0x08C..+0x0D7` (`0x050C..0x0557`): Error/recovery counters.
    pub err_counters: [u32; 19],
    /// `+0x0D8..+0x0EA` (`0x0558..0x056A`): Reserved.
    pub reserved_558: [u8; 0x13],
    /// `+0x0EB` (`0x056B`): PHY mode flag.
    pub phy_mode_flag: u8,
    /// `+0x0EC..+0x167` (`0x056C..0x05E7`): Reserved.
    pub reserved_56c: [u32; 31],
    /// `+0x168` (`0x05E8`): Warm reset request counter.
    pub warm_rst_req_cnt: u32,
    /// `+0x16C..+0x23B` (`0x05EC..0x06BB`): Reserved / channel VRs.
    pub reserved_5ec: [u32; 52],
    /// `+0x23C` (`0x06BC`): Band/BW config byte.
    pub band_bw_cfg: u8,
    /// `+0x23D` (`0x06BD`): Coupled PHY / NOC bank mode byte.
    pub coupled_mode: u8,
    /// `+0x23E..+0x23F` (`0x06BE..0x06BF`): Reserved.
    pub reserved_6be: [u8; 2],
    /// `+0x240` (`0x06C0`): `WFAX_PCSS_VR_OP_PARAMS_3_L` (`+0x6C1` init_done, `+0x6C2` PHYON, `+0x6C3` PHYOFF).
    pub op_params_3_l: u32,
    /// `+0x244` (`0x06C4`): `WFAX_PCSS_VR_OP_PARAMS_3_U` (`bit0`=RX_DISABLE, `[31:24]`=CHANNEL_NUM).
    pub op_params_3_u: u32,
    /// `+0x248..+0x25B` (`0x06C8..0x06DB`): `OP_PARAMS_4..6`.
    pub op_params_4_6: [u32; 5],
    /// `+0x25C` (`0x06DC`): Reserved.
    pub reserved_6dc: u32,
    /// `+0x260` (`0x06E0`): `WFAX_PCSS_VR_RX_CONFIG_PARAMS_0_L` (`bit 8` = `DCN_COMP_EN`).
    pub rx_config_params_0_l: u32,
    /// `+0x264..+0x3C3` (`0x06E4..0x0843`): Remaining RX / DFS config VRs.
    pub rx_config_rest: [u32; 88],
    /// `+0x3C4` (`0x0844`): DFS detector 0 packet counter.
    pub dfs_det0_cnt: u32,
    /// `+0x3C8..+0x403` (`0x0848..0x0883`): DFS detector 0 stats.
    pub dfs_det0_rest: [u32; 15],
    /// `+0x404` (`0x0884`): DFS detector 1 packet counter.
    pub dfs_det1_cnt: u32,
    /// `+0x408..+0x443` (`0x0888..0x08C3`): DFS detector 1 stats.
    pub dfs_det1_rest: [u32; 15],
    /// `+0x444` (`0x08C4`): DFS detector 2 packet counter.
    pub dfs_det2_cnt: u32,
    /// `+0x448..+0x4BF` (`0x08C8..0x093F`): Reserved / band timing VRs.
    pub reserved_8c8: [u32; 30],
    /// `+0x4C0` (`0x0940`): Q6 Feature Enable Bitmask (ANDed with `0x4F6F0`).
    pub feature_enable_mask: u32,
    /// `+0x4C4` (`0x0944`): Reserved.
    pub reserved_944: u32,
    /// `+0x4C8` (`0x0948`): VREG `phyOff` request (`bit 24` = Q6 req -> M3 clears).
    pub vreg_phy_off: u32,
    /// `+0x4CC..+0x52B` (`0x094C..0x09AB`): Tail padding up to OFDM RX & TX descriptor X-rays.
    pub reserved_94c: [u32; 24],
    /// `+0x52C` (`0x09AC`): Live M3 `OfdmRxEngine` diagnostic counts (`0.5tx163`):
    /// `((ofdm_irq27_cnt & 0xFF) << 24) | ((ofdm_lsig_ok_cnt & 0xFF) << 16) | ((ofdm_len14_cnt & 0xFF) << 8) | (ofdm_done_cnt & 0xFF)`.
    pub rx_xray_ofdm_counts: u32,
    /// `+0x530` (`0x09B0`): Live M3 `OfdmRxEngine` detail counts (`0.5tx163`):
    /// `((ofdm_len30_cnt & 0xFF) << 24) | ((ofdm_bad_lsig_cnt & 0xFF) << 16) | ((ofdm_post_tx_sig_cnt & 0xFF) << 8) | (ofdm_abort_cnt & 0xFF)`.
    pub rx_xray_ofdm_detail: u32,
    /// `+0x534` (`0x09B4`): Live M3 `TXTD` IRQ 40 hardware detail word:
    /// `((TXTD_0040 & 0xFFFF) << 16) | ((TXFD_FA0 & 0xFF) << 8) | (TXFD_1098 & 0xFF)`.
    pub tx_xray_txtd_detail: u32,
    /// `+0x538` (`0x09B8`): Last raw `MACTX_PHY_DESC` word 1 captured by Stage C M3 TX.
    pub tx_phy_desc_w1: u32,
    /// `+0x53C` (`0x09BC`): Last raw `MACTX_PHY_DESC` word 2 captured by Stage C M3 TX.
    pub tx_phy_desc_w2: u32,
    /// `+0x540` (`0x09C0`): Live M3 opt-in `ota_tx_1chain` `TXTD` IRQ 40 & TLV progress word:
    /// `((last_txtd_irq40_stat & 0xFF) << 24) | ((last_txtd_underrun & 0xFF) << 16) | ((tx_lsig_a_seen & 0xFF) << 8) | (tx_common_seen & 0xFF)`.
    pub tx_xray_txtd_err: u32,
    /// `+0x544` (`0x09C4`): Live M3 opt-in `ota_tx_1chain` per-mode TX diagnostic word:
    /// `((last_tx_mode & 0xF) << 28) | ((last_tx_symbols & 0xFFF) << 16) | ((tx_ofdm_starts & 0xFF) << 8) | (tx_ht_starts & 0xFF)`.
    pub tx_xray_mode_diag: u32,
    /// `+0x548` (`0x09C8`): Live M3 opt-in `ota_tx_1chain` abort/error diagnostic word:
    /// `((last_txfd_abort_status & 0xFFFF) << 16) | ((txtd_err_cnt & 0xFF) << 8) | (tx_cck_starts & 0xFF)`.
    pub tx_xray_abort_diag: u32,
    /// `+0x54C` (`0x09CC`): Live M3 opt-in `ota_tx_1chain` TX status word (disjoint from `0x09D8..0x09FC`):
    /// `(tx_armed << 31) | (pa_muted << 30) | ((wdog_trips & 0x3F) << 24) | ((tx_abort & 0xFF) << 16) | ((tx_done & 0xFF) << 8) | (tx_start & 0xFF)`.
    pub tx_xray_status: u32,
    /// `+0x550` (`0x09D0`): Live M3 opt-in `ota_tx_1chain` 16-bit counter pair (disjoint from `0x09D8..0x09FC`):
    /// `((tx_done & 0xFFFF) << 16) | (tx_start & 0xFFFF)`.
    pub tx_xray_counts: u32,
    /// `+0x554` (`0x09D4`): Live M3 `RXTD` IRQ 24 latched status/abort word for Q6 X-ray:
    /// `((rxtd_irq_128018 & 0xFFFF) << 16) | (rxtd_abort_128028 & 0xFFFF)`.
    /// Offset `0x09D4` has zero references in stock `m3_fw.elf`.
    pub rxtd_irq_abort_xray: u32,
    /// `+0x558..+0x55F` (`0x09D8..0x09DF`): Tail padding up to `0x09E0`.
    pub reserved_9d8: [u32; 2],
    /// `+0x560` (`0x09E0`): Live M3-mirrored `DEMFRONT` (`0x0013_0018`) & `ROBE2` (`0x0012_2018`)
    /// IRQ status word for Q6 X-ray: `((demf_130018 & 0xFFFF) << 16) | (robe2_122018 & 0xFFFF)`.
    /// Under `cck_rx`, carries packed CCK armed/status/pkts/irq32 word.
    /// Offset `0x09E0` has zero references in stock `m3_fw.elf`.
    pub demf_robe_irq_xray: u32,
    /// `+0x564` (`0x09E4`): Under `cck_rx`, latest captured first 32-bit MAC header word `w0`
    /// (`RXTD + 0x478` on `word_idx == 0`) so Q6 X-ray can verify real 802.11 Frame Control live.
    /// Offset `0x09E4` has zero references in stock `m3_fw.elf`.
    pub cck_last_w0_xray: u32,
    /// `+0x568` (`0x09E8`): Under `cck_rx`, packed `((ROBE + 0x00C0)[31:16] << 16) | (psdu_len & 0xFFFF)`
    /// (`m3_fw.elf 0x1ee50` hardware ROBE PPDU counter + latest PSDU length).
    /// Offset `0x09E8` has zero references in stock `m3_fw.elf`.
    pub cck_robe_psdu_xray: u32,
    /// Sticky DEMF/ROBE status at 0x09EC, then IRQ 27/170 and active 170/178 counts.
    pub reserved_9ec: [u32; 4],
    /// `+0x57C` (`0x09FC`): Live M3 RX baseband IRQ telemetry packed for Q6 X-ray
    /// (`(rxtd_irqs << 16) | ((demfront_irqs & 0xFF) << 8) | (robe_irqs & 0xFF)`).
    /// Offset `0x09FC` has zero references in stock `m3_fw.elf`.
    pub rx_irq_xray_packed: u32,
}

// Compile-time byte-exact layout checks for `PcssPdmemHeader`.
const _: () = assert!(size_of::<PcssPdmemHeader>() == 0x580);
const _: () = assert!(offset_of!(PcssPdmemHeader, ipc_magic) == 0x000);
const _: () = assert!(offset_of!(PcssPdmemHeader, ipc_ring_dir_off) == 0x004);
const _: () = assert!(offset_of!(PcssPdmemHeader, boot_status) == 0x008);
const _: () = assert!(offset_of!(PcssPdmemHeader, trace_ring_base) == 0x010);
const _: () = assert!(offset_of!(PcssPdmemHeader, trace_ring_depth) == 0x014);
const _: () = assert!(offset_of!(PcssPdmemHeader, perform_phy_off) == 0x048);
const _: () = assert!(offset_of!(PcssPdmemHeader, debug_stats_ptr) == 0x080);
const _: () = assert!(offset_of!(PcssPdmemHeader, crash_info_ptr) == 0x084);
const _: () = assert!(offset_of!(PcssPdmemHeader, m3_to_q6_events) == 0x088);
const _: () = assert!(offset_of!(PcssPdmemHeader, phy_mode_flag) == 0x0EB);
const _: () = assert!(offset_of!(PcssPdmemHeader, coupled_mode) == 0x23D);
const _: () = assert!(offset_of!(PcssPdmemHeader, op_params_3_l) == 0x240);
const _: () = assert!(offset_of!(PcssPdmemHeader, op_params_3_u) == 0x244);
const _: () = assert!(offset_of!(PcssPdmemHeader, dfs_det0_cnt) == 0x3C4);
const _: () = assert!(offset_of!(PcssPdmemHeader, dfs_det1_cnt) == 0x404);
const _: () = assert!(offset_of!(PcssPdmemHeader, dfs_det2_cnt) == 0x444);
const _: () = assert!(offset_of!(PcssPdmemHeader, feature_enable_mask) == 0x4C0);
const _: () = assert!(offset_of!(PcssPdmemHeader, vreg_phy_off) == 0x4C8);
const _: () = assert!(offset_of!(PcssPdmemHeader, rx_xray_ofdm_counts) == 0x52C);
const _: () = assert!(offset_of!(PcssPdmemHeader, rx_xray_ofdm_detail) == 0x530);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_xray_txtd_detail) == 0x534);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_phy_desc_w1) == 0x538);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_phy_desc_w2) == 0x53C);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_xray_txtd_err) == 0x540);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_xray_mode_diag) == 0x544);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_xray_abort_diag) == 0x548);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_xray_status) == 0x54C);
const _: () = assert!(offset_of!(PcssPdmemHeader, tx_xray_counts) == 0x550);
const _: () = assert!(offset_of!(PcssPdmemHeader, rxtd_irq_abort_xray) == 0x554);
const _: () = assert!(offset_of!(PcssPdmemHeader, demf_robe_irq_xray) == 0x560);
const _: () = assert!(offset_of!(PcssPdmemHeader, cck_last_w0_xray) == 0x564);
const _: () = assert!(offset_of!(PcssPdmemHeader, cck_robe_psdu_xray) == 0x568);
const _: () = assert!(offset_of!(PcssPdmemHeader, rx_irq_xray_packed) == 0x57C);

impl PcssPdmemHeader {
    pub const fn zeroed() -> Self {
        Self {
            ipc_magic: 0,
            ipc_ring_dir_off: 0,
            boot_status: 0,
            reserved_48c: 0,
            trace_ring_base: 0,
            trace_ring_depth: 0,
            boot_zeroed: [0; 3],
            reserved_4a4: [0; 3],
            cfg_flags: 0,
            reserved_4b4: [0; 3],
            runtime_ctrl: 0,
            reserved_4c4: 0,
            perform_phy_off: 0,
            reserved_4cc: [0; 13],
            debug_stats_ptr: 0,
            crash_info_ptr: 0,
            m3_to_q6_events: 0,
            err_counters: [0; 19],
            reserved_558: [0; 0x13],
            phy_mode_flag: 0,
            reserved_56c: [0; 31],
            warm_rst_req_cnt: 0,
            reserved_5ec: [0; 52],
            band_bw_cfg: 0,
            coupled_mode: 0,
            reserved_6be: [0; 2],
            op_params_3_l: 0,
            op_params_3_u: 0,
            op_params_4_6: [0; 5],
            reserved_6dc: 0,
            rx_config_params_0_l: 0,
            rx_config_rest: [0; 88],
            dfs_det0_cnt: 0,
            dfs_det0_rest: [0; 15],
            dfs_det1_cnt: 0,
            dfs_det1_rest: [0; 15],
            dfs_det2_cnt: 0,
            reserved_8c8: [0; 30],
            feature_enable_mask: 0,
            reserved_944: 0,
            vreg_phy_off: 0,
            reserved_94c: [0; 24],
            rx_xray_ofdm_counts: 0,
            rx_xray_ofdm_detail: 0,
            tx_xray_txtd_detail: 0,
            tx_phy_desc_w1: 0,
            tx_phy_desc_w2: 0,
            tx_xray_txtd_err: 0,
            tx_xray_mode_diag: 0,
            tx_xray_abort_diag: 0,
            tx_xray_status: 0x4000_0000, // pa_muted = 1 at cold reset
            tx_xray_counts: 0,
            rxtd_irq_abort_xray: 0,
            reserved_9d8: [0; 2],
            demf_robe_irq_xray: 0,
            cck_last_w0_xray: 0,
            cck_robe_psdu_xray: 0,
            reserved_9ec: [0; 4],
            rx_irq_xray_packed: 0,
        }
    }
}

#[repr(transparent)]
pub struct PdmemHeaderCell(UnsafeCell<PcssPdmemHeader>);

impl PdmemHeaderCell {
    pub const fn new() -> Self {
        Self(UnsafeCell::new(PcssPdmemHeader::zeroed()))
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *mut PcssPdmemHeader {
        self.0.get()
    }
}

// SAFETY: Accessed via volatile raw pointer operations with barriers on single-core M3.
unsafe impl Sync for PdmemHeaderCell {}

/// Global Qualcomm Shared PDMEM Header placed at exact `0x0000_0480`.
#[used]
#[no_mangle]
#[link_section = ".pcss_pdmem_hdr"]
pub static PCSS_PDMEM_HDR: PdmemHeaderCell = PdmemHeaderCell::new();

// ============================================================================
// Exact Qualcomm 12-Ring IPC Directory & Ring Descriptors (`0x4EEE0` / `0x46EE0`)
// ============================================================================

/// Shared IPC Ring Directory header (`0x64` bytes).
#[repr(C)]
pub struct PcssIpcRingDir {
    pub num_rings: u32,
    pub irq_pending: [u32; PCSS_NUM_RINGS],
    pub ring_desc_offset: [u32; PCSS_NUM_RINGS],
}

const _: () = assert!(size_of::<PcssIpcRingDir>() == 0x64);

/// Per-ring descriptor header (`0x50` bytes).
#[repr(C)]
pub struct PcssIpcRingDesc {
    pub buf_offset: u32,
    pub elem_size: u32,
    pub num_entries: u32,
    pub dst_core: u8,
    pub reserved_0d: [u8; 0x1F],
    pub write_idx: u32,
    pub shadow_write_idx: u32,
    pub read_idx: u32,
    pub shadow_read_idx: u32,
    pub flags: u32,
    pub reserved_40: u32,
    pub phy_base_q6_va: u32,
    pub initialized: u32,
    pub reserved_4c: u32,
}

const _: () = assert!(size_of::<PcssIpcRingDesc>() == 0x50);
const _: () = assert!(offset_of!(PcssIpcRingDesc, write_idx) == 0x2C);
const _: () = assert!(offset_of!(PcssIpcRingDesc, read_idx) == 0x34);
const _: () = assert!(offset_of!(PcssIpcRingDesc, initialized) == 0x48);

/// 2 KiB Shared IPC Ring Arena (`0x0004_EEE0..0x0004_F6E0` on IPQ8074).
#[repr(C, align(16))]
pub struct PcssIpcArena {
    pub raw: [u8; 0x800],
}

const _: () = assert!(size_of::<PcssIpcArena>() == 0x800);

#[repr(transparent)]
pub struct IpcArenaCell(UnsafeCell<PcssIpcArena>);

impl IpcArenaCell {
    pub const fn new() -> Self {
        Self(UnsafeCell::new(PcssIpcArena { raw: [0; 0x800] }))
    }

    #[inline(always)]
    pub fn base_addr(&self) -> u32 {
        self.0.get() as u32
    }
}

// SAFETY: Accessed via volatile raw pointer operations with barriers on single-core M3.
unsafe impl Sync for IpcArenaCell {}

/// Global 2 KiB Shared IPC Ring Arena placed at exact `0x0004_EEE0` / `0x0004_6EE0`.
#[used]
#[no_mangle]
#[link_section = ".pcss_ipc_arena"]
pub static PCSS_IPC_ARENA: IpcArenaCell = IpcArenaCell::new();

// ============================================================================
// Qualcomm Build Info & Capabilities Footer (`0x0004_F6E0` / `0x0004_76E0`)
// ============================================================================

/// Static PROGBITS footer read by Q6 `Qca8074_v2_pcss.cpp` (`0x4B3CD070`).
#[repr(C)]
pub struct PcssFwFooter {
    /// `+0x00` (`0x4F6E0`): Qualcomm tag (`0xD7ED_97C7`).
    pub magic_tag: u32,
    /// `+0x04` (`0x4F6E4`): Branch `3014` (`0x0BC6`), Build `13` (`0x000D`).
    pub branch_build: u32,
    /// `+0x08` (`0x4F6E8`): Build timestamp/hash tag (`0x0072_1759`).
    pub timestamp_tag: u32,
    /// `+0x0C` (`0x4F6EC`): Reserved.
    pub reserved: u32,
    /// `+0x10` (`0x4F6F0`): M3 capabilities bitmask (`0x0003_0037`: bits 0,1,2,4,5,16,17).
    pub caps_mask: u32,
}

const _: () = assert!(size_of::<PcssFwFooter>() == 0x14);
const _: () = assert!(offset_of!(PcssFwFooter, branch_build) == 0x04);
const _: () = assert!(offset_of!(PcssFwFooter, caps_mask) == 0x10);

#[used]
#[no_mangle]
#[link_section = ".pcss_fw_footer"]
pub static PCSS_FW_FOOTER: PcssFwFooter = PcssFwFooter {
    magic_tag: 0xD7ED_97C7,
    branch_build: 0x000D_0BC6,
    timestamp_tag: 0x0072_1759,
    reserved: 0,
    caps_mask: 0x0003_0037,
};

// ============================================================================
// RF Clock Switch Ready Flag (`0x0003_F3F0` / `0x0003_73F0`)
// ============================================================================

#[repr(transparent)]
pub struct RfClkFlagCell(UnsafeCell<u32>);

impl RfClkFlagCell {
    pub const fn new() -> Self {
        Self(UnsafeCell::new(0))
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *mut u32 {
        self.0.get()
    }
}

// SAFETY: Accessed via volatile raw pointer operations on single-core M3.
unsafe impl Sync for RfClkFlagCell {}

/// Fixed-address RF clock-switch ready flag polled by `rfClkSwitch.c`.
#[used]
#[no_mangle]
#[link_section = ".pcss_rf_clk_flag"]
pub static PCSS_RF_CLK_FLAG: RfClkFlagCell = RfClkFlagCell::new();

// ============================================================================
// M3 Event Trace Ring & Crash Info Structs (published in PDMEM +0x490 / +0x504)
// ============================================================================

#[repr(C)]
#[derive(Copy, Clone)]
pub struct M3TraceEntry {
    pub systick_cvr: u32,
    pub word0: u32,
    pub word1: u32,
    pub word2: u32,
}

/// 136-byte (`0x88` B) Event Trace Channel matching `0x0001_D17C`.
#[repr(C)]
pub struct M3TraceChannel {
    pub seq: u32,
    pub reserved: u32,
    pub entries: [M3TraceEntry; PCSS_TRACE_RING_DEPTH as usize],
}

const _: () = assert!(size_of::<M3TraceChannel>() == 0x88);

/// 84-byte (`0x54` B) Crash Info Struct matching `0x0001_D28C` (read by Q6 `@0x4B3CD1B8`).
#[repr(C)]
pub struct M3CrashInfo {
    pub r0_or_lr: u32,
    pub r1: u32,
    pub r2: u32,
    pub r3: u32,
    pub reserved_10: [u32; 8],
    pub r12: u32,
    pub reserved_34: u32,
    pub exc_lr: u32,
    pub exc_pc: u32,
    pub crash_code: u32,
    pub file_str_off: u32,
    pub line_num: u32,
    pub systick_val: u32,
    pub msg_str_off: u32,
}

const _: () = assert!(size_of::<M3CrashInfo>() == 0x54);
const _: () = assert!(offset_of!(M3CrashInfo, msg_str_off) == 0x50);

#[repr(transparent)]
struct TraceCell(UnsafeCell<M3TraceChannel>);
unsafe impl Sync for TraceCell {}

#[repr(transparent)]
struct CrashCell(UnsafeCell<M3CrashInfo>);
unsafe impl Sync for CrashCell {}

#[repr(transparent)]
struct PendingFlagsCell(UnsafeCell<IpcPendingFlags>);
unsafe impl Sync for PendingFlagsCell {}

#[repr(C)]
struct IpcPendingFlags {
    ring0_doorbell: u32,
    phy_off_doorbell: u32,
    aux_doorbell_cnt: u32,
    ring0_cmds_processed: u32,
    phy_off_processed: u32,
}

static M3_TRACE_RING: TraceCell = TraceCell(UnsafeCell::new(M3TraceChannel {
    seq: 0,
    reserved: 0,
    entries: [M3TraceEntry {
        systick_cvr: 0,
        word0: 0,
        word1: 0,
        word2: 0,
    }; PCSS_TRACE_RING_DEPTH as usize],
}));

static M3_CRASH_INFO: CrashCell = CrashCell(UnsafeCell::new(M3CrashInfo {
    r0_or_lr: 0,
    r1: 0,
    r2: 0,
    r3: 0,
    reserved_10: [0; 8],
    r12: 0,
    reserved_34: 0,
    exc_lr: 0,
    exc_pc: 0,
    crash_code: 0,
    file_str_off: 0,
    line_num: 0,
    systick_val: 0,
    msg_str_off: 0,
}));

static IPC_PENDING: PendingFlagsCell = PendingFlagsCell(UnsafeCell::new(IpcPendingFlags {
    ring0_doorbell: 0,
    phy_off_doorbell: 0,
    aux_doorbell_cnt: 0,
    ring0_cmds_processed: 0,
    phy_off_processed: 0,
}));

// ============================================================================
// Boot Initialization & Handshake Routines
// ============================================================================

/// Initialize Qualcomm PDMEM shared header (`0x0480..0x0A00`) and 12-ring IPC arena
/// while preserving any Virtual Registers pre-populated by Q6's `phyM3Ini()`.
pub fn init_pcss_pdmem_and_rings() {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let arena_base = version::PCSS_IPC_ARENA_ADDR;

    // Preserve Q6-written VR values if present; populate defaults when booting standalone.
    unsafe {
        let cur_magic = read_volatile(addr_of_mut!((*hdr).ipc_magic));
        if cur_magic == 0 {
            write_volatile(addr_of_mut!((*hdr).ipc_magic), PCSS_IPC_MAGIC);
        }

        let cur_dir_off = read_volatile(addr_of_mut!((*hdr).ipc_ring_dir_off));
        if cur_dir_off == 0 {
            write_volatile(addr_of_mut!((*hdr).ipc_ring_dir_off), arena_base);
        }

        // Clear boot status bits [1:0] until initialization completes.
        let status = read_volatile(addr_of_mut!((*hdr).boot_status));
        write_volatile(addr_of_mut!((*hdr).boot_status), status & !0x3u32);

        // Publish trace ring (`+0x490`, `+0x494`), debug stats (`+0x500`), and crash info (`+0x504`).
        write_volatile(
            addr_of_mut!((*hdr).trace_ring_base),
            M3_TRACE_RING.0.get() as u32,
        );
        write_volatile(addr_of_mut!((*hdr).trace_ring_depth), PCSS_TRACE_RING_DEPTH);
        write_volatile(
            addr_of_mut!((*hdr).debug_stats_ptr),
            version::MAILBOX_BASE_ADDR,
        );
        write_volatile(
            addr_of_mut!((*hdr).crash_info_ptr),
            M3_CRASH_INFO.0.get() as u32,
        );

        // Zero `+0x498..+0x4A0` and ensure feature mask defaults to at least bit 0.
        write_volatile(addr_of_mut!((*hdr).boot_zeroed[0]), 0);
        write_volatile(addr_of_mut!((*hdr).boot_zeroed[1]), 0);
        write_volatile(addr_of_mut!((*hdr).boot_zeroed[2]), 0);

        let feat = read_volatile(addr_of_mut!((*hdr).feature_enable_mask));
        if feat == 0 {
            write_volatile(addr_of_mut!((*hdr).feature_enable_mask), 0x0000_0001);
        }

        // Clear `runtime_ctrl` bit 4 (`0x04C0`) as done in `GlobalSw::phyOn`.
        let rctrl = read_volatile(addr_of_mut!((*hdr).runtime_ctrl));
        write_volatile(addr_of_mut!((*hdr).runtime_ctrl), rctrl & !(1u32 << 4));
        write_volatile(addr_of_mut!((*hdr).tx_xray_status), 0x4000_0000);
        write_volatile(addr_of_mut!((*hdr).tx_xray_counts), 0);
        write_volatile(addr_of_mut!((*hdr).rxtd_irq_abort_xray), 0);
        write_volatile(addr_of_mut!((*hdr).rx_irq_xray_packed), 0);
    }

    // Initialize Ring Directory & Ring 0 / Ring 1 descriptors if not already set up by Q6.
    init_inline_control_rings(arena_base);

    // Defer `GlobalSw::phyOn` baseband MMIO writes (`apply_phy_on`) strictly to Ring 0 opcode `3`
    // (sent by Q6 AFTER `phyRegIni` + `rfaConfig`) so M3 always completes boot & enters the
    // Ring 0/1 `0xA6A6` IPC loop immediately without touching uninitialized baseband registers.
    let chan_num = unsafe { (read_volatile(addr_of_mut!((*hdr).op_params_3_u)) >> 24) & 0xFF };
    set_op_params_phy_state(false, false);

    record_trace(0x0001_0001, arena_base, chan_num);
}

/// Update `PDMEM + 0x06C0` (`OP_PARAMS_3_L`) status bytes:
/// - byte 1 (`+0x6C1`): M3 init complete (`1`)
/// - byte 2 (`+0x6C2`): `PHYON` active (`1` when `phy_on`, `0` otherwise)
/// - byte 3 (`+0x6C3`): `PHYOFF` active (`1` when `phy_off`, `0` otherwise)
#[inline]
pub fn set_op_params_phy_state(phy_on: bool, phy_off: bool) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let on_byte = if phy_on { 0x0001_0000u32 } else { 0u32 };
    let off_byte = if phy_off { 0x0100_0000u32 } else { 0u32 };
    unsafe {
        let op3l = read_volatile(addr_of_mut!((*hdr).op_params_3_l));
        write_volatile(
            addr_of_mut!((*hdr).op_params_3_l),
            (op3l & 0x0000_00FF) | 0x0000_0100 | on_byte | off_byte,
        );
    }
}

/// Mirror live M3 RX baseband IRQ counts (`RXTD`, `DEMFRONT`, `ROBE`) into `PDMEM + 0x09FC`
/// so Q6 `pdev_stats` X-ray can verify live M3 IRQ servicing without touching M3 SRAM rings.
#[inline]
pub fn update_rx_irq_xray_pdmem(rxtd_irqs: u32, demfront_irqs: u32, robe_irqs: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let packed = ((rxtd_irqs & 0xFFFF) << 16) | ((demfront_irqs & 0xFF) << 8) | (robe_irqs & 0xFF);
    unsafe {
        write_volatile(addr_of_mut!((*hdr).rx_irq_xray_packed), packed);
    }
}

/// Latch live `RXTD_IRQ_STATUS` (`0x0012_8018`) & `RXTD_ABORT_STATUS` (`0x0012_8028`) bits
/// captured inside M3 `RXTD` IRQ 24 into `PDMEM + 0x09D4` (zero stock refs) for Q6 X-ray:
/// `((latched_128018 & 0xFFFF) << 16) | (latest_or_latched_128028 & 0xFFFF)`.
#[cfg(not(feature = "cck_rx"))]
#[inline]
pub fn update_rxtd_abort_xray_pdmem(raw_128018: u32, abort_128028: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        let prev = read_volatile(addr_of_mut!((*hdr).rxtd_irq_abort_xray));
        let hi_prev = (prev >> 16) & 0xFFFF;
        let lo_prev = prev & 0xFFFF;
        let hi_new = hi_prev | (raw_128018 & 0xFFFF);
        let lo_new = if (abort_128028 & 0xFFFF) != 0 {
            abort_128028 & 0xFFFF
        } else {
            lo_prev
        };
        write_volatile(
            addr_of_mut!((*hdr).rxtd_irq_abort_xray),
            (hi_new << 16) | lo_new,
        );
    }
}

/// Latch live `IRQ 25` `RXTD_IRQ_EV_STAT` (`0x0012_84A0`), `RXTD_IRQ_EV_ABORT` (`0x0012_84B0`),
/// and `IRQ 56` `DEMFRONT_ERR_CODE` (`0x0013_0028`) into `PDMEM + 0x09D4` (`pdev_stats +0x30`):
/// `(latched_ev_stat_16b << 16) | (latest_ev_abort_8b << 8) | latest_demf_err_8b`.
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_ofdm_abort_err_xray_pdmem(ev_stat: u32, ev_abort: u32, demf_err: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        let prev = read_volatile(addr_of_mut!((*hdr).rxtd_irq_abort_xray));
        let hi_new = ((prev >> 16) & 0xFFFF) | (ev_stat & 0xFFFF);
        let mid_new = if (ev_abort & 0xFF) != 0 {
            ev_abort & 0xFF
        } else {
            (prev >> 8) & 0xFF
        };
        let lo_new = if (demf_err & 0xFF) != 0 {
            demf_err & 0xFF
        } else {
            prev & 0xFF
        };
        write_volatile(
            addr_of_mut!((*hdr).rxtd_irq_abort_xray),
            (hi_new << 16) | (mid_new << 8) | lo_new,
        );
    }
}

/// Latch the first `DEMFRONT` external `irq_num` (`56..=71`, `169..=176`) into `PDMEM + 0x09D4[15:8]`
/// ONLY when `bits[15:8]` is still `0` (so real `RXTD_EV_ABORT` codes are never overwritten, while
/// `mac0` with `EV_ABORT == 0` exposes which exact `DEMFRONT` IRQ line fired).
#[cfg(feature = "cck_rx")]
#[inline]
pub fn note_demf_irq_num_if_empty_pdmem(irq_num: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        let prev = read_volatile(addr_of_mut!((*hdr).rxtd_irq_abort_xray));
        if ((prev >> 8) & 0xFF) == 0 {
            let next = (prev & 0xFFFF_00FF) | ((irq_num & 0xFF) << 8);
            write_volatile(addr_of_mut!((*hdr).rxtd_irq_abort_xray), next);
        }
    }
}

/// Latch live `DEMFRONT_IRQ_STATUS` (`0x0013_0018`) & `ROBE2_IRQ_STATUS` (`0x0012_2018`) bits
/// read on M3's local PCSS bus into `PDMEM + 0x09E0` (zero stock refs) so Q6 X-ray can read
/// them safely without touching M3-only IRQ registers directly.
#[inline]
pub fn update_demf_robe_xray_pdmem(demf_130018: u32, robe2_122018: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        let prev = read_volatile(addr_of_mut!((*hdr).demf_robe_irq_xray));
        let hi = ((prev >> 16) & 0xFFFF) | (demf_130018 & 0xFFFF);
        let lo = (prev & 0xFFFF) | (robe2_122018 & 0xFFFF);
        write_volatile(addr_of_mut!((*hdr).demf_robe_irq_xray), (hi << 16) | lo);
    }
}

/// Mirror live M3 802.11b CCK RX and 5 GHz/2.4 GHz OFDM RX telemetry into `PDMEM + 0x09E0` (`pdev_stats +0x84`):
/// - `bit[31]`: RX engine armed (`IRQ 32` / OFDM IRQs live)
/// - `bits[30:28]`: reserved for Q6 (`opcode 4` IPC status, always written `0` by M3)
/// - `bit[27]`: sticky "M3 received Ring 0 `opcode 4`" (set even if arming was rejected)
/// - `bit[26]`: sticky "M3 received Ring 0 `opcode 5`" (disarm / `WMI_VDEV_STOP`)
/// - `bits[25:24]`: last not-armed reason (`0` none, `1` bad `chan_num`, `2` `apply_phy_off`,
///   `3` storm-breaker)
/// - `bits[23:16]`: `pkts_done & 0xFF` (OFDM on 5 GHz, CCK on 2.4 GHz)
/// - `bits[15:0]`: `irq_cnt & 0xFFFF` (OFDM IRQs on 5 GHz, CCK IRQ 32 on 2.4 GHz)
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_cck_rx_xray_pdmem(
    armed: bool,
    op4_seen: bool,
    op5_seen: bool,
    reason: u32,
    cck_pkts_done: u32,
    cck_irq32_cnt: u32,
) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let armed_bit = if armed { 0x8000_0000u32 } else { 0u32 };
    let op4_bit = if op4_seen { 0x0800_0000u32 } else { 0u32 };
    let op5_bit = if op5_seen { 0x0400_0000u32 } else { 0u32 };
    let packed = armed_bit
        | op4_bit
        | op5_bit
        | ((reason & 0x3) << 24)
        | ((cck_pkts_done & 0xFF) << 16)
        | (cck_irq32_cnt & 0xFFFF);
    unsafe {
        write_volatile(addr_of_mut!((*hdr).demf_robe_irq_xray), packed);
    }
}

/// Mirror separate OFDM RX telemetry (`(ofdm_pkts << 16) | (ofdm_irqs & 0xFFFF)`) into
/// `PDMEM + 0x09D8` (`reserved_9d8[0]`, zero stock refs) so CCK and OFDM activity are never
/// conflated on either band.
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_ofdm_xray_pdmem(ofdm_pkts_done: u32, ofdm_irq_cnt: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let packed = ((ofdm_pkts_done & 0xFFFF) << 16) | (ofdm_irq_cnt & 0xFFFF);
    unsafe {
        write_volatile(addr_of_mut!((*hdr).reserved_9d8[0]), packed);
    }
}

/// Mirror per-stage OFDM IRQ breakdown into `PDMEM + 0x09DC` (`reserved_9d8[1]`, zero stock refs):
/// - `bits[31:24]`: `robe_sig_irqs & 0xFF` (IRQs `178`/`182`)
/// - `bits[23:16]`: `demf_fft_irqs & 0xFF` (IRQs `170`/`60`/`61`/`64`/`173`)
/// - `bits[15:8]`: `max_sym_seen & 0xFF`
/// - `bits[7:0]`: sticky bitmask of fired IRQs (`b0=35, b1=170, b2=60, b3=178, b4=182, b5=161/27, b6=110/109, b7=25`)
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_ofdm_stage_xray_pdmem(irq_mask: u32, max_sym: u32, demf_cnt: u32, robe_sig_cnt: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let packed = ((robe_sig_cnt & 0xFF) << 24)
        | ((demf_cnt & 0xFF) << 16)
        | ((max_sym & 0xFF) << 8)
        | (irq_mask & 0xFF);
    unsafe {
        write_volatile(addr_of_mut!((*hdr).reserved_9d8[1]), packed);
    }
}

/// Latch non-destructive raw `DEMFRONT_IRQ_STATUS` (`0x0013_0018`) and `ROBE2_IRQ_STATUS`
/// (`0x0012_2018`) bits observed on M3's local bus into `PDMEM + 0x09EC` (`reserved_9ec[0]`,
/// zero stock refs) so Q6 X-ray can verify raw hardware IRQ assertion even if a line is masked.
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_ofdm_raw_status_xray_pdmem(raw_demf_130018: u32, raw_robe2_122018: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        let prev = read_volatile(addr_of_mut!((*hdr).reserved_9ec[0]));
        let hi = ((prev >> 16) & 0xFFFF) | (raw_demf_130018 & 0xFFFF);
        let lo = (prev & 0xFFFF) | (raw_robe2_122018 & 0xFFFF);
        write_volatile(addr_of_mut!((*hdr).reserved_9ec[0]), (hi << 16) | lo);
    }
}

#[cfg(feature = "cck_rx")]
pub enum OfdmIrq {
    Fft = 0,
    Detection = 1,
    RobeSig = 2,
    ActiveFft = 3,
    PpduEnd = 4,
    ValidLsig = 5,
}

/// Each ISR updates its own wrapping halfword, even when another IRQ preempts it.
#[cfg(feature = "cck_rx")]
#[inline(always)]
pub fn count_ofdm_irq(irq: OfdmIrq) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    // SAFETY: Six aligned halfwords in PDMEM 0x09f0..0x09fc on the local M3.
    unsafe {
        let counts = addr_of_mut!((*hdr).reserved_9ec)
            .cast::<u32>()
            .add(1)
            .cast::<u16>();
        let counter = counts.add(irq as usize);
        write_volatile(counter, read_volatile(counter).wrapping_add(1));
    }
}

/// Mirror latest CCK MAC header `w0` (`PDMEM + 0x09E4`, `mac1 pdev_stats +0x50`) and
/// `((robe_c0_hi16 & 0xFFFF) << 16) | (psdu_len & 0xFFFF)` (`PDMEM + 0x09E8`, `mac1 pdev_stats +0x54`)
/// so live silicon X-ray confirms both real 802.11 Frame Control bytes and `ROBE + 0x00C0[31:16]` HW PPDU count.
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_cck_detail_xray_pdmem(last_w0: u32, robe_c0_hi16: u32, psdu_len: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let robe_psdu = ((robe_c0_hi16 & 0xFFFF) << 16) | (psdu_len & 0xFFFF);
    unsafe {
        write_volatile(addr_of_mut!((*hdr).cck_last_w0_xray), last_w0);
        write_volatile(addr_of_mut!((*hdr).cck_robe_psdu_xray), robe_psdu);
    }
}

/// Mirror live M3 opt-in `ota_tx_1chain` TX telemetry (`tx_start`, `tx_done`, `tx_abort`,
/// `wdog_trips`, `pa_muted`) into dedicated `PDMEM + 0x09CC` and `PDMEM + 0x09D0` slots
/// (strictly disjoint from RX X-ray slots `0x09D8..=0x09FC`).
#[cfg(feature = "ota_tx_1chain")]
#[inline]
pub fn update_ota_tx_xray_pdmem(
    armed: bool,
    pa_muted: bool,
    wdog_trips: u32,
    tx_abort: u32,
    tx_done: u32,
    tx_start: u32,
) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let armed_bit = if armed { 0x8000_0000u32 } else { 0u32 };
    let muted_bit = if pa_muted { 0x4000_0000u32 } else { 0u32 };
    let status = armed_bit
        | muted_bit
        | ((wdog_trips & 0x3F) << 24)
        | ((tx_abort & 0xFF) << 16)
        | ((tx_done & 0xFF) << 8)
        | (tx_start & 0xFF);
    let counts = ((tx_done & 0xFFFF) << 16) | (tx_start & 0xFFFF);
    unsafe {
        write_volatile(addr_of_mut!((*hdr).tx_xray_status), status);
        write_volatile(addr_of_mut!((*hdr).tx_xray_counts), counts);
    }
}

/// Mirror compact per-mode TX, abort, and `TXTD` IRQ 40 diagnostics into `PDMEM + 0x09B4`,
/// `PDMEM + 0x09C0`, `PDMEM + 0x09C4`, and `PDMEM + 0x09C8` (zero stock references).
#[cfg(feature = "ota_tx_1chain")]
#[inline]
#[allow(clippy::too_many_arguments)]
pub fn update_ota_tx_diag_pdmem(
    last_tx_mode: u32,
    last_tx_symbols: u32,
    tx_ofdm_starts: u32,
    tx_ht_starts: u32,
    last_txfd_abort_status: u32,
    txtd_err_cnt: u32,
    tx_cck_starts: u32,
    last_txtd_irq40_stat: u32,
    last_txtd_underrun: u32,
    tx_lsig_a_seen: u32,
    tx_common_seen: u32,
    last_txtd_irq40_detail: u32,
    last_txfd_fa0: u32,
    last_txfd_1098: u32,
) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    #[cfg(not(feature = "cck_rx"))]
    let txtd_detail = ((last_txtd_irq40_detail & 0xFFFF) << 16)
        | ((last_txfd_fa0 & 0xFF) << 8)
        | (last_txfd_1098 & 0xFF);
    #[cfg(feature = "cck_rx")]
    let _ = (last_txtd_irq40_detail, last_txfd_fa0, last_txfd_1098);
    let txtd_err = ((last_txtd_irq40_stat & 0xFF) << 24)
        | ((last_txtd_underrun & 0xFF) << 16)
        | ((tx_lsig_a_seen & 0xFF) << 8)
        | (tx_common_seen & 0xFF);
    let mode_diag = ((last_tx_mode & 0xF) << 28)
        | ((last_tx_symbols & 0xFFF) << 16)
        | ((tx_ofdm_starts & 0xFF) << 8)
        | (tx_ht_starts & 0xFF);
    let abort_diag = ((last_txfd_abort_status & 0xFFFF) << 16)
        | ((txtd_err_cnt & 0xFF) << 8)
        | (tx_cck_starts & 0xFF);
    unsafe {
        // Under `cck_rx`, `PDMEM + 0x09B4` (`tx_xray_txtd_detail`) is exclusively owned by
        // `update_rx_health_xray_pdmem` (100 Hz RX health heartbeat on BOTH 2.4G and 5G) so
        // TX completions never transiently clobber `systick | cca_hi` with `0x0007_0000`!
        #[cfg(not(feature = "cck_rx"))]
        write_volatile(addr_of_mut!((*hdr).tx_xray_txtd_detail), txtd_detail);
        write_volatile(addr_of_mut!((*hdr).tx_xray_txtd_err), txtd_err);
        write_volatile(addr_of_mut!((*hdr).tx_xray_mode_diag), mode_diag);
        write_volatile(addr_of_mut!((*hdr).tx_xray_abort_diag), abort_diag);
    }
}

/// Mirror the raw `MACTX_PHY_DESC` words needed to decode its PPDU mode/rate fields.
#[cfg(all(feature = "ota_tx_1chain", not(feature = "cck_rx")))]
#[inline]
pub fn update_ota_tx_phy_desc_xray_pdmem(phy_desc_w1: u32, phy_desc_w2: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*hdr).tx_phy_desc_w1), phy_desc_w1);
        write_volatile(addr_of_mut!((*hdr).tx_phy_desc_w2), phy_desc_w2);
    }
}

/// Mirror `0.5tx170` post-TX OFDM `IRQ 178` X-ray into `PDMEM + 0x09B8` (`HW filtered`) and
/// `PDMEM + 0x09BC` (`truncated`):
/// - `+0x09B8`: `((dt_us.min(255)) << 24) | (lsig & 0x00FF_FFFF)`
/// - `+0x09BC`: `((chk_delta & 0xFF) << 24) | ((fcs_pass_delta & 0x0F) << 20) | ((robe_c0 & 0x0F) << 16) | ((end_src & 0xFF) << 8) | (end_sym & 0xFF)`
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_ofdm_post_tx_xray_pdmem(sig_word: u32, end_word: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*hdr).tx_phy_desc_w1), sig_word);
        write_volatile(addr_of_mut!((*hdr).tx_phy_desc_w2), end_word);
    }
}

/// Mirror `0.5tx196` live 2x2 `post-TX` vs `idle 14 B @ 6M` truth matrix into unused
/// `PDMEM + 0x099C..0x09A8` (`reserved_94c[20..23]`, read by Q6 into `Extra frags on rings 0..3`):
/// - `0x099C`: `(post_tx_pass << 24) | (post_tx_fail << 16) | (idle_14b6m_pass << 8) | idle_14b6m_fail`
/// - `0x09A0`: `(post_tx_non14_pass << 24) | (post_tx_non14_fail << 16) | (len14_6m_fcs_pass << 8) | fail_14b6m_c0_at_sig`
/// - `0x09A4`: `(end_sym << 24) | (last_post_tx_pass_or_idle_14b6m_fail_lsig & 0x00FF_FFFF)`
/// - `0x09A8`: `(len14_6m_pass << 24) | (len14_6m_fail << 16) | (post_tx_14b6m_pass << 8) | post_tx_14b6m_fail`
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_ofdm_truth_table_pdmem(w99c: u32, w9a0: u32, w9a4: u32, w9a8: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*hdr).reserved_94c[20]), w99c);
        write_volatile(addr_of_mut!((*hdr).reserved_94c[21]), w9a0);
        write_volatile(addr_of_mut!((*hdr).reserved_94c[22]), w9a4);
        write_volatile(addr_of_mut!((*hdr).reserved_94c[23]), w9a8);
    }
}

/// Mirror live M3 `OfdmRxEngine` diagnostic counters into `PDMEM + 0x09AC` & `PDMEM + 0x09B0`
/// (zero stock references; read by Q6 into `MSDU queued` / `MPDU queued` `pdev_stats` slots).
#[cfg(feature = "cck_rx")]
#[inline]
pub fn update_ofdm_rx_xray_pdmem(counts: u32, detail: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*hdr).rx_xray_ofdm_counts), counts);
        write_volatile(addr_of_mut!((*hdr).rx_xray_ofdm_detail), detail);
    }
}

/// Mirror live 2.4 GHz M3 main-loop RX health heartbeat into `PDMEM + 0x09B4` (`pdev_stats +0x74`):
/// `(systick_ticks[7:0] << 24) | (RXTD_LIVE_CCA[31:24] << 16) | (RXTD_IRQ_MASK[11:4] << 8) | flags`.
#[cfg(all(feature = "cck_rx", feature = "ota_tx_1chain"))]
#[inline]
pub fn update_rx_health_xray_pdmem(word: u32) {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*hdr).tx_xray_txtd_detail), word);
    }
}

/// Signal boot completion to Q6:
/// - Sets `PDMEM + 0x0488 |= 0x01` (`phyM3Boot` idle/alive handshake)
/// - Sets `PCSS_RF_CLK_FLAG` (`0x3F3F0` / `0x373F0`) = `1` (`rfClkSwitch.c`)
pub fn mark_boot_complete() {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let rf_flag = PCSS_RF_CLK_FLAG.as_ptr();

    compiler_fence(Ordering::SeqCst);
    systick::dsb();
    unsafe {
        let status = read_volatile(addr_of_mut!((*hdr).boot_status));
        write_volatile(
            addr_of_mut!((*hdr).boot_status),
            (status & !BOOT_STATUS_FAILURE) | BOOT_STATUS_IDLE_READY,
        );
        write_volatile(rf_flag, 1);
    }
    systick::dsb();
    pcss_baseband::set_state(PhyBasebandState::Idle);
    pcss_baseband::trace_event(0xB001_0015);
}

/// Initialize Ring Directory (`PcssIpcRingDir`) and inline Rings 0/1 if Q6 left them zeroed.
fn init_inline_control_rings(arena_base: u32) {
    let dir = arena_base as *mut PcssIpcRingDir;

    unsafe {
        let cur_num = read_volatile(addr_of_mut!((*dir).num_rings));
        if cur_num == 0 || cur_num > (PCSS_NUM_RINGS as u32) {
            write_volatile(addr_of_mut!((*dir).num_rings), PCSS_NUM_RINGS as u32);
            let mut idx: usize = 0;
            while idx < PCSS_NUM_RINGS {
                write_volatile(addr_of_mut!((*dir).irq_pending[idx]), 0);
                write_volatile(addr_of_mut!((*dir).ring_desc_offset[idx]), 0);
                idx += 1;
            }
        }

        // Ring 0 (Q6 -> M3 inline command ring, dst_core = 1).
        let r0_off = read_volatile(addr_of_mut!((*dir).ring_desc_offset[0]));
        if r0_off == 0 {
            let desc_addr = arena_base.wrapping_add(RING0_DESC_REL_OFF as u32);
            let buf_addr = arena_base.wrapping_add(RING0_BUF_REL_OFF as u32);
            setup_ring_desc(desc_addr, buf_addr, INLINE_RING_ENTRIES as u32, 1);
            write_volatile(addr_of_mut!((*dir).ring_desc_offset[0]), desc_addr);
        }

        // Ring 1 (M3 -> Q6 inline response ring, dst_core = 0).
        let r1_off = read_volatile(addr_of_mut!((*dir).ring_desc_offset[1]));
        if r1_off == 0 {
            let desc_addr = arena_base.wrapping_add(RING1_DESC_REL_OFF as u32);
            let buf_addr = arena_base.wrapping_add(RING1_BUF_REL_OFF as u32);
            setup_ring_desc(desc_addr, buf_addr, INLINE_RING_ENTRIES as u32, 0);
            write_volatile(addr_of_mut!((*dir).ring_desc_offset[1]), desc_addr);
        }
    }
}

unsafe fn setup_ring_desc(desc_addr: u32, buf_addr: u32, num_entries: u32, dst_core: u8) {
    let desc = desc_addr as *mut PcssIpcRingDesc;
    write_volatile(addr_of_mut!((*desc).buf_offset), buf_addr);
    write_volatile(addr_of_mut!((*desc).elem_size), 8);
    write_volatile(addr_of_mut!((*desc).num_entries), num_entries);
    write_volatile(addr_of_mut!((*desc).dst_core), dst_core);
    write_volatile(addr_of_mut!((*desc).write_idx), 0);
    write_volatile(addr_of_mut!((*desc).shadow_write_idx), 0);
    write_volatile(addr_of_mut!((*desc).read_idx), 0);
    write_volatile(addr_of_mut!((*desc).shadow_read_idx), 0);
    write_volatile(addr_of_mut!((*desc).flags), 0);
    write_volatile(addr_of_mut!((*desc).initialized), 1);
}

// ============================================================================
// NVIC Doorbell IRQ Callbacks (IRQs 201, 203, 205)
// ============================================================================

/// NVIC IRQ 201 (`PCSS + 0x24` bit 0): `PerformPhyOff` doorbell from Q6.
///
/// Mirrors `m3_fw.elf @0x2D3F0`: runs baseband quiesce immediately and clears
/// `PDMEM + 0x04C8` (`VR_Q6_TO_M3_10_L`) to `0` so Q6's poll loop unblocks immediately.
pub fn on_irq_perform_phy_off() {
    pcss_baseband::set_active_irq_dbg(201);
    let flags = IPC_PENDING.0.get();
    unsafe {
        write_volatile(addr_of_mut!((*flags).phy_off_doorbell), 1);
    }
    complete_perform_phy_off();
    pcss_baseband::trace_ipsr();
    pcss_baseband::set_active_irq_dbg(0x0000_FFFF);
}

/// NVIC IRQ 203 (`PCSS + 0x24` bit 2): Q6 -> M3 IPC Ring doorbell (schedules Task 4).
pub fn on_irq_ipc_ring() {
    pcss_baseband::set_active_irq_dbg(203);
    let flags = IPC_PENDING.0.get();
    unsafe {
        write_volatile(addr_of_mut!((*flags).ring0_doorbell), 1);
    }
    pcss_baseband::trace_ipsr();
    pcss_baseband::set_active_irq_dbg(0x0000_FFFF);
}

/// NVIC IRQ 205 (`PCSS + 0x24` bit 4): Auxiliary Q6 -> M3 trace doorbell (`0x31248`).
pub fn on_irq_ipc_aux() {
    pcss_baseband::set_active_irq_dbg(205);
    let flags = IPC_PENDING.0.get();
    unsafe {
        let cnt = read_volatile(addr_of_mut!((*flags).aux_doorbell_cnt)).wrapping_add(1);
        write_volatile(addr_of_mut!((*flags).aux_doorbell_cnt), cnt);
    }
    pcss_baseband::trace_ipsr();
    pcss_baseband::set_active_irq_dbg(0x0000_FFFF);
}

// ============================================================================
// Cooperative Main-Loop PCSS IPC Service Routines
// ============================================================================

/// Poll and service all pending Qualcomm PCSS IPC requests (`PerformPhyOff`,
/// `VREG phyOff`, and Ring 0 -> Ring 1 inline commands).
///
/// Returns the total number of PCSS events processed in this call.
pub fn poll_and_service_pcss_ipc() -> u32 {
    let mut work: u32 = 0;

    // 1. Check `PerformPhyOff` mailbox (`PDMEM + 0x04C8 != 0`).
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let phy_off_req = unsafe { read_volatile(addr_of_mut!((*hdr).perform_phy_off)) };
    if phy_off_req != 0 {
        complete_perform_phy_off();
        work = work.wrapping_add(1);
    }

    // 2. Check `VREG phyOff` (`PDMEM + 0x0948` bit 24).
    let vreg_off = unsafe { read_volatile(addr_of_mut!((*hdr).vreg_phy_off)) };
    if (vreg_off & VREG_PHYOFF_REQ_BIT) != 0 {
        pcss_baseband::apply_phy_off();
        set_op_params_phy_state(false, true);
        unsafe {
            write_volatile(
                addr_of_mut!((*hdr).vreg_phy_off),
                vreg_off & !VREG_PHYOFF_REQ_BIT,
            );
        }
        systick::dsb();
        record_trace(0x020F, vreg_off, 0);
        work = work.wrapping_add(1);
    }

    // 3. Service Ring 0 -> Ring 1 inline commands (`0x4E664` semantics).
    work = work.wrapping_add(process_ring0_commands());

    work
}

/// Complete `PerformPhyOff` handshake (`PDMEM + 0x04C8 = 0`).
fn complete_perform_phy_off() {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let flags = IPC_PENDING.0.get();

    pcss_baseband::apply_phy_off();
    set_op_params_phy_state(false, true);

    unsafe {
        write_volatile(addr_of_mut!((*hdr).perform_phy_off), 0);
        write_volatile(addr_of_mut!((*flags).phy_off_doorbell), 0);
        let cnt = read_volatile(addr_of_mut!((*flags).phy_off_processed)).wrapping_add(1);
        write_volatile(addr_of_mut!((*flags).phy_off_processed), cnt);
    }
    systick::dsb();
    record_trace(0x020E, 0, 0);
}

/// Drain Ring 0 commands (Q6 -> M3) and push responses to Ring 1 (M3 -> Q6),
/// matching `m3_fw.elf @0x4E664..0x4E6F6`.
fn process_ring0_commands() -> u32 {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let flags = IPC_PENDING.0.get();

    let dir_addr = unsafe { read_volatile(addr_of_mut!((*hdr).ipc_ring_dir_off)) };
    if !is_valid_sram_addr(dir_addr, size_of::<PcssIpcRingDir>() as u32) {
        return 0;
    }

    let dir = dir_addr as *mut PcssIpcRingDir;
    let r0_desc_addr = unsafe { read_volatile(addr_of_mut!((*dir).ring_desc_offset[0])) };
    let r1_desc_addr = unsafe { read_volatile(addr_of_mut!((*dir).ring_desc_offset[1])) };

    // Clear pending doorbell flags regardless of queue depth.
    unsafe {
        if read_volatile(addr_of_mut!((*dir).irq_pending[0])) != 0 {
            write_volatile(addr_of_mut!((*dir).irq_pending[0]), 0);
        }
        write_volatile(addr_of_mut!((*flags).ring0_doorbell), 0);
    }

    if !is_valid_sram_addr(r0_desc_addr, size_of::<PcssIpcRingDesc>() as u32)
        || !is_valid_sram_addr(r1_desc_addr, size_of::<PcssIpcRingDesc>() as u32)
    {
        return 0;
    }

    let r0 = r0_desc_addr as *mut PcssIpcRingDesc;
    let r1 = r1_desc_addr as *mut PcssIpcRingDesc;

    let r0_entries = unsafe { read_volatile(addr_of_mut!((*r0).num_entries)) };
    let r0_buf = unsafe { read_volatile(addr_of_mut!((*r0).buf_offset)) };
    let r1_entries = unsafe { read_volatile(addr_of_mut!((*r1).num_entries)) };
    let r1_buf = unsafe { read_volatile(addr_of_mut!((*r1).buf_offset)) };

    if r0_entries == 0 || r1_entries == 0 {
        return 0;
    }
    if !is_valid_sram_addr(r0_buf, r0_entries.saturating_mul(8))
        || !is_valid_sram_addr(r1_buf, r1_entries.saturating_mul(8))
    {
        return 0;
    }

    let mut processed: u32 = 0;
    let max_batch: u32 = 8;

    while processed < max_batch {
        let r0_w = unsafe { read_volatile(addr_of_mut!((*r0).write_idx)) };
        let r0_r = unsafe { read_volatile(addr_of_mut!((*r0).read_idx)) };
        if r0_r == r0_w || r0_r >= r0_entries {
            break;
        }

        compiler_fence(Ordering::SeqCst);
        let entry_addr = r0_buf.wrapping_add(r0_r.wrapping_mul(8));
        let word0 = unsafe { read_volatile(entry_addr as *const u32) };
        let word1 = unsafe { read_volatile(entry_addr.wrapping_add(4) as *const u32) };
        let opcode = ((word0 >> 24) & 0xFF) as u8;

        // Apply Ring 1 backpressure BEFORE consuming Ring 0 so a response is never dropped.
        #[allow(unused_mut)]
        let mut needs_rsp = opcode == 1 || opcode == 2 || opcode == 3;
        #[cfg(feature = "cck_rx")]
        {
            if opcode == 4 || opcode == 5 {
                needs_rsp = true;
            }
        }
        #[cfg(feature = "ota_tx_1chain")]
        {
            if opcode == 5 || opcode == 6 || opcode == 7 {
                needs_rsp = true;
            }
        }
        if needs_rsp {
            let r1_w = unsafe { read_volatile(addr_of_mut!((*r1).write_idx)) };
            let r1_r = unsafe { read_volatile(addr_of_mut!((*r1).read_idx)) };
            if r1_w >= r1_entries {
                break;
            }
            let next_r1_w = if r1_w + 1 >= r1_entries { 0 } else { r1_w + 1 };
            if next_r1_w == r1_r {
                break;
            }
        }

        let next_r0_r = if r0_r + 1 >= r0_entries { 0 } else { r0_r + 1 };
        unsafe {
            write_volatile(addr_of_mut!((*r0).read_idx), next_r0_r);
            write_volatile(addr_of_mut!((*r0).shadow_read_idx), next_r0_r);
        }
        systick::dsb();

        record_trace(0x04E6, word0, word1);

        if opcode == 1 || opcode == 2 {
            let _ = pcss_baseband::exec_txfd_ring0_cmd(opcode);
            push_ring1_response(dir, r1, r1_buf, r1_entries, opcode);
        } else if opcode == 3 {
            // Runtime `GlobalSw::phyOn` re-apply command from Q6 over Ring 0/1 IPC.
            let (rx_disable, chan_num, coupled) = unsafe {
                let op3u = read_volatile(addr_of_mut!((*hdr).op_params_3_u));
                let coupled_byte = read_volatile(addr_of_mut!((*hdr).coupled_mode));
                ((op3u & 0x1) != 0, (op3u >> 24) & 0xFF, coupled_byte == 2)
            };
            pcss_baseband::apply_phy_on(rx_disable, chan_num, coupled);
            set_op_params_phy_state(true, false);
            push_ring1_response(dir, r1, r1_buf, r1_entries, opcode);
        } else {
            #[allow(unused_mut)]
            let mut handled_ext = false;
            #[cfg(feature = "cck_rx")]
            {
                if opcode == 4 {
                    // `0.4rx9b` deferred 2.4 GHz CCK RX arming strictly after `WMI_VDEV_UP` unpauses `RXPCU`.
                    let chan_num = if (word1 & 0xFF) != 0 {
                        word1 & 0xFF
                    } else {
                        unsafe { (read_volatile(addr_of_mut!((*hdr).op_params_3_u)) >> 24) & 0xFF }
                    };
                    pcss_baseband::on_ring0_cck_arm(chan_num);
                    handled_ext = true;
                } else if opcode == 5 {
                    // `0.4rx9b` clean CCK RX disarm before pausing `RXPCU` on `WMI_VDEV_STOP`.
                    pcss_baseband::on_ring0_cck_disarm();
                    handled_ext = true;
                }
            }
            #[cfg(feature = "ota_tx_1chain")]
            {
                if opcode == 5 {
                    // Mandatory PA re-mute and TX disarm on `opcode 5` (`WMI_VDEV_STOP`).
                    pcss_baseband::on_ring0_ota_tx_disarm(is_coupled_secondary());
                    handled_ext = true;
                } else if opcode == 6 {
                    // Opt-in Stage C (`0.5tx1` / Wave 3B-1 `0.5tx244`) calibrated TX arm strictly
                    // post-`WMI_VDEV_UP`/`PHY_ON_ACK`:
                    // - `word1[7:0]` = `chan_num`
                    // - `word1[15:8]` = `tx_pwr_half_dbm` (`0` -> default `20` = `10 dBm`)
                    // - `word1[23:16]` = `tx_chain_mask` (`0`/`1` -> 1-chain `<= 10 dBm`,
                    //                    `3` on standalone 2.4 GHz -> 2-chain `<= 14 dBm`,
                    //                    `0x10` on coupled 5 GHz `PHYA1` ch 4 -> 1-chain `<= 10 dBm`).
                    let chan_num = if (word1 & 0xFF) != 0 {
                        word1 & 0xFF
                    } else {
                        unsafe { (read_volatile(addr_of_mut!((*hdr).op_params_3_u)) >> 24) & 0xFF }
                    };
                    let coupled = is_coupled_secondary();
                    let raw_mask = (word1 >> 16) & 0xFF;
                    let tx_chain_mask = if raw_mask == 0x03 && !coupled {
                        0x03
                    } else if raw_mask == 0x10 && coupled {
                        0x10
                    } else {
                        0x01
                    };
                    let max_pwr = if tx_chain_mask == 0x03 { 28 } else { 20 };
                    let raw_pwr = (word1 >> 8) & 0xFF;
                    let tx_pwr_half_dbm = if raw_pwr == 0 {
                        20
                    } else {
                        raw_pwr.min(max_pwr)
                    };
                    pcss_baseband::on_ring0_ota_tx_arm(
                        chan_num,
                        tx_pwr_half_dbm,
                        tx_chain_mask,
                        coupled,
                    );
                    handled_ext = true;
                } else if opcode == 7 {
                    // Explicit Stage C (`0.5tx1`) TX disarm + immediate PA re-mute.
                    pcss_baseband::on_ring0_ota_tx_disarm(is_coupled_secondary());
                    handled_ext = true;
                }
            }
            if handled_ext {
                push_ring1_response(dir, r1, r1_buf, r1_entries, opcode);
            }
        }

        unsafe {
            let cnt = read_volatile(addr_of_mut!((*flags).ring0_cmds_processed)).wrapping_add(1);
            write_volatile(addr_of_mut!((*flags).ring0_cmds_processed), cnt);
        }
        processed += 1;
    }

    processed
}

/// Push an 8-byte response `{ word0 = opcode << 24, word1 = 0x0000_A6A6 }` to Ring 1
/// and kick `PCSS + 0x20` bit 2 (`M3_TO_Q6_IPC` Ring IRQ).
fn push_ring1_response(
    dir: *mut PcssIpcRingDir,
    r1: *mut PcssIpcRingDesc,
    r1_buf: u32,
    r1_entries: u32,
    opcode: u8,
) {
    let r1_w = unsafe { read_volatile(addr_of_mut!((*r1).write_idx)) };
    let r1_r = unsafe { read_volatile(addr_of_mut!((*r1).read_idx)) };
    if r1_w >= r1_entries {
        return;
    }

    let next_w = if r1_w + 1 >= r1_entries { 0 } else { r1_w + 1 };
    if next_w == r1_r {
        // Ring 1 full; do not overwrite unconsumed response.
        return;
    }

    let slot_addr = r1_buf.wrapping_add(r1_w.wrapping_mul(8));
    let rsp_word0 = (opcode as u32) << 24;
    unsafe {
        write_volatile(slot_addr as *mut u32, rsp_word0);
        write_volatile(slot_addr.wrapping_add(4) as *mut u32, PCSS_RING1_RESP_MAGIC);
        compiler_fence(Ordering::SeqCst);
        systick::dsb();
        write_volatile(addr_of_mut!((*r1).write_idx), next_w);
        write_volatile(addr_of_mut!((*r1).shadow_write_idx), next_w);
        write_volatile(addr_of_mut!((*dir).irq_pending[1]), 1);
    }

    pcss_baseband::kick_q6_doorbell(IPC_M3_TO_Q6_RING_BIT);
}

// ============================================================================
// Trace Ring & Crash Reporting (`0x2F2D4` semantics)
// ============================================================================

/// Append one 16-byte record `{systick_cvr, w0, w1, w2}` into `M3_TRACE_RING`.
pub fn record_trace(w0: u32, w1: u32, w2: u32) {
    let ch = M3_TRACE_RING.0.get();
    let cvr = SysTick::read_cvr();
    unsafe {
        let seq = read_volatile(addr_of_mut!((*ch).seq));
        let slot = (seq as usize) & ((PCSS_TRACE_RING_DEPTH as usize) - 1);
        write_volatile(
            addr_of_mut!((*ch).entries[slot]),
            M3TraceEntry {
                systick_cvr: cvr,
                word0: w0,
                word1: w1,
                word2: w2,
            },
        );
        write_volatile(addr_of_mut!((*ch).seq), seq.wrapping_add(1));
    }
}

/// Populate `M3_CRASH_INFO` (pointed to by `PDMEM + 0x0504`) and assert `PCSS + 0x20` bit 0
/// so Q6's assert handler (`0x4B3CD1B4`) reads a valid null-terminated crash string.
pub fn report_fatal_crash(crash_code: u32, regs: ScbFaultRegs, is_panic: bool) {
    let info = M3_CRASH_INFO.0.get();
    let msg_ptr = if is_panic {
        addr_of!(M3_CRASH_MSG_PANIC) as u32
    } else {
        addr_of!(M3_CRASH_MSG_FAULT) as u32
    };

    unsafe {
        write_volatile(addr_of_mut!((*info).r0_or_lr), regs.cfsr);
        write_volatile(addr_of_mut!((*info).r1), regs.hfsr);
        write_volatile(addr_of_mut!((*info).r2), regs.mmfar);
        write_volatile(addr_of_mut!((*info).r3), regs.bfar);
        write_volatile(addr_of_mut!((*info).crash_code), crash_code);
        write_volatile(addr_of_mut!((*info).file_str_off), msg_ptr);
        write_volatile(addr_of_mut!((*info).line_num), 0);
        write_volatile(addr_of_mut!((*info).systick_val), SysTick::read_cvr());
        write_volatile(addr_of_mut!((*info).msg_str_off), msg_ptr);
    }

    pcss_baseband::set_state(PhyBasebandState::Fault);
    pcss_baseband::trace_event(0x1700_0000 | (crash_code & 0xFFFF));
    pcss_baseband::kick_q6_doorbell(IPC_M3_TO_Q6_ASSERT_BIT);
}

/// Check that `[addr, addr + len)` lies inside local PDMEM SRAM and is 4-byte aligned.
#[inline]
fn is_valid_sram_addr(addr: u32, len: u32) -> bool {
    if (addr & 0x3) != 0 || addr == 0 {
        return false;
    }
    match addr.checked_add(len) {
        Some(end) => end <= version::SRAM_SIZE_BYTES,
        None => false,
    }
}

/// Return current coupled-PHY mode flag (`PDMEM + 0x06BD == 1` selects NOC bank 0).
#[inline]
pub fn use_noc_bank0() -> bool {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let mode = unsafe { read_volatile(addr_of_mut!((*hdr).coupled_mode)) };
    mode == 1
}

/// Return `true` when `PDMEM + 0x06BD == 2` (coupled secondary PHY `PHYA1` stride active).
#[inline]
pub fn is_coupled_secondary() -> bool {
    let hdr = PCSS_PDMEM_HDR.as_ptr();
    let mode = unsafe { read_volatile(addr_of_mut!((*hdr).coupled_mode)) };
    mode == 2
}
