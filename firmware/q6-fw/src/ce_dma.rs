//! Qualcomm IPQ8074 hw2.0 bare-metal Q6-side hardware Copy Engine (`0x0ca0_0000`) DMA driver.
//!
//! Strictly obeys IPQ8074 pipe ownership from `q6_fw.elf` (`0x4b109700..0x4b10b600`):
//! - **H2T pipes** (`CE0`, `CE3`, `CE4`, `CE7`, `CE9`): Q6 owns `DST` + `DST_STATUS` ONLY
//!   (**NEVER** touches `CE[n]_SRC`, which APPS `ath11k_ce_init_pipes` owns!).
//! - **T2H pipes** (`CE1`, `CE2`, `CE5`): Q6 owns `SRC` ONLY
//!   (**NEVER** touches `CE[n]_DST` / `DST_STATUS`, which APPS owns!).
//! - On IPQ8074, all DMA rings and 2048-byte packet buffers reside at physical **`0x4b90_0000`**
//!   (the exact 512 KiB uncached CE DMA pool used by stock `q6_fw.elf` at `gp+0x1170`, inside
//!   DT `q6_region` `0x4b00_0000..0x4e50_0000` and OUTSIDE the TrustZone PAS XPU-protected
//!   ELF `PT_LOAD` range where WFSS/CE AXI DMA writes are blocked).

use core::mem::size_of;
use core::ptr;

use crate::boot_asm;
use crate::mailbox;
use crate::smem;

/// Base physical address of WFSS Copy Engine 0 (`CE_n_SRC = BASE + n*0x2000`, `CE_n_DST = BASE + n*0x2000 + 0x1000`).
#[allow(dead_code)]
pub const WFSS_CE_BASE: usize = 0x0ca0_0000;
#[allow(dead_code)]
pub const WFSS_CE_STRIDE: usize = 0x2000;
#[allow(dead_code)]
pub const WFSS_CE_DST_OFFSET: usize = 0x1000;

/// Global CE common error-interrupt & Q6 target IRQ-enable registers (`0x0ca1_8010`, `0x0ca1_8044..0x0ca1_804c`).
/// Never touches APPS `HOST_IE` (`0x0ca1_803c`, `0x0ca1_8040`).
#[allow(dead_code)]
pub const CE_COMMON_GXI_ERR_INTS: usize = 0x0ca1_8010;
#[allow(dead_code)]
const CE_COMMON_TARGET_IE_0: usize = 0x0ca1_8044;
#[allow(dead_code)]
const CE_COMMON_TARGET_IE_1: usize = 0x0ca1_8048;
#[allow(dead_code)]
const CE_COMMON_TARGET_IE_2: usize = 0x0ca1_804c;

/// `SRNG_MISC` values matching Linux `ath11k_hal_srng_setup`:
/// - Producer rings (`CE_SRC`, `CE_DST`): `BIT(6) | BIT(1)` = `0x42` (`SRNG_ENABLE | LOOPCNT_DISABLE`).
/// - Consumer rings (`CE_DST_STATUS`): `BIT(6)` = `0x40` (`SRNG_ENABLE`).
#[allow(dead_code)]
const SRNG_MISC_PRODUCER_EN: u32 = 0x42;
#[allow(dead_code)]
const SRNG_MISC_CONSUMER_EN: u32 = 0x40;

/// Exact physical address of the un-XPU-protected 512 KiB IPQ8074 CE DMA pool verified
/// directly from stock `q6_fw.elf` (`gp+0x1170 = 0x4b7fd170`: `vaddr=0x4b900000, paddr=0x4b900000, size=0x80000`).
/// Upper 224 KiB (`0x4b94_8000..=0x4b97_ffff`) is reserved for LMAC AST/RXDMA0/HWSCH/TX buffers,
/// so `CeDmaPools` MUST fit strictly inside `0x4b90_0000..=0x4b94_7fff` (`0x48000` bytes).
#[cfg(feature = "ipq8074")]
pub const IPQ8074_CE_DMA_POOL_PHYS: usize = 0x4b90_0000;
#[cfg(feature = "ipq8074")]
#[allow(dead_code)]
pub const IPQ8074_CE_DMA_POOL_SIZE: usize = 0x0008_0000;
#[cfg(feature = "ipq8074")]
pub const IPQ8074_CE_DMA_POOL_MAX_BYTES: usize = 0x0004_8000;

/// Power-of-two ring depth per CE pipe (`>= 8`; total `CeDmaPools` = `0x40c80` <= 512 KiB).
pub const CE_RING_LEN: usize = 16;

/// Maximum single CE packet buffer size in bytes (`DST_CTRL = 2048`).
pub const CE_BUF_SIZE: usize = 2048;

/// H2T CE pipe IDs owned by Q6 on the `DST` + `DST_STATUS` side.
#[allow(dead_code)]
pub const H2T_CE_IDS: [u8; 5] = [0, 3, 4, 7, 9];

/// T2H CE pipe IDs owned by Q6 on the `SRC` side.
#[allow(dead_code)]
pub const T2H_CE_IDS: [u8; 3] = [1, 2, 5];

/// Diagnostic bitflag recorded when Q6 CE hardware rings are armed.
pub const CE_DIAG_ARMED: u32 = 1 << 0;

/// Hardware Copy Engine `SRC` ring descriptor (16 bytes, `HalCeSrngSrcDesc`).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct HalCeSrngSrcDesc {
    buf_addr_lo: u32,
    buf_addr_hi_flags: u32,
    meta_info: u32,
    ring_id_word: u32,
}

/// Hardware Copy Engine `DST` ring descriptor (8 bytes, `HalCeSrngDestDesc`).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct HalCeSrngDestDesc {
    buf_addr_lo: u32,
    buf_addr_hi: u32,
}

/// Hardware Copy Engine `DST_STATUS` ring descriptor (16 bytes, `HalCeSrngDstStatusDesc`).
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct HalCeSrngDstStatusDesc {
    flags: u32,
    meta_info: u32,
    rsvd2: u32,
    rsvd3: u32,
}

const _: () = assert!(size_of::<HalCeSrngSrcDesc>() == 16);
const _: () = assert!(size_of::<HalCeSrngDestDesc>() == 8);
const _: () = assert!(size_of::<HalCeSrngDstStatusDesc>() == 16);

#[repr(C, align(64))]
struct H2tPipePool {
    dst_ring: [HalCeSrngDestDesc; CE_RING_LEN],
    stat_ring: [HalCeSrngDstStatusDesc; CE_RING_LEN],
    dst_tp_wb: u32,
    stat_hp_wb: u32,
    _pad: [u32; 14],
    rx_bufs: [[u8; CE_BUF_SIZE]; CE_RING_LEN],
}

#[repr(C, align(64))]
struct T2hPipePool {
    src_ring: [HalCeSrngSrcDesc; CE_RING_LEN],
    src_tp_wb: u32,
    _pad: [u32; 15],
    tx_bufs: [[u8; CE_BUF_SIZE]; CE_RING_LEN],
}

const _: () = assert!(size_of::<H2tPipePool>() % 64 == 0);
const _: () = assert!(size_of::<T2hPipePool>() % 64 == 0);

#[repr(C, align(64))]
struct CeDmaPools {
    h2t: [H2tPipePool; 5],
    t2h: [T2hPipePool; 3],
}

#[cfg(feature = "ipq8074")]
const _: () = assert!(size_of::<CeDmaPools>() <= IPQ8074_CE_DMA_POOL_MAX_BYTES);

/// Return raw pointer to the 64-byte-aligned `CeDmaPools` in the un-XPU-protected IPQ8074
/// CE DMA region (`0x4b90_0000`, 512 KiB, matching stock `q6_fw.elf` `gp+0x1170`).
#[cfg(feature = "ipq8074")]
#[inline]
fn ce_dma_pools_ptr() -> *mut CeDmaPools {
    IPQ8074_CE_DMA_POOL_PHYS as *mut CeDmaPools
}

#[cfg(feature = "ipq8074")]
#[inline]
fn ce_src_base(ce_id: u8) -> usize {
    WFSS_CE_BASE + (ce_id as usize) * WFSS_CE_STRIDE
}

#[cfg(feature = "ipq8074")]
#[inline]
fn ce_dst_base(ce_id: u8) -> usize {
    WFSS_CE_BASE + (ce_id as usize) * WFSS_CE_STRIDE + WFSS_CE_DST_OFFSET
}

#[cfg(feature = "ipq8074")]
#[inline]
fn read32(addr: usize) -> u32 {
    // SAFETY: Hardware-verified IPQ8074 WFSS_CE MMIO register (un-gated by `wcss_pwr`).
    unsafe { ptr::read_volatile(addr as *const u32) }
}

#[cfg(feature = "ipq8074")]
#[inline]
fn write32(addr: usize, val: u32) {
    // SAFETY: Hardware-verified IPQ8074 WFSS_CE MMIO register (un-gated by `wcss_pwr`).
    unsafe {
        ptr::write_volatile(addr as *mut u32, val);
    }
    smem::mem_barrier();
}

#[cfg(feature = "ipq8074")]
#[inline]
fn rmw(addr: usize, keep_mask: u32, set_bits: u32) {
    let cur = read32(addr);
    write32(addr, (cur & keep_mask) | set_bits);
}

#[cfg(feature = "ipq8074")]
fn h2t_slot_for(ce_id: u8) -> Option<usize> {
    match ce_id {
        0 => Some(0),
        3 => Some(1),
        4 => Some(2),
        7 => Some(3),
        9 => Some(4),
        _ => None,
    }
}

#[cfg(feature = "ipq8074")]
fn t2h_slot_for(ce_id: u8) -> Option<usize> {
    match ce_id {
        1 => Some(0),
        2 => Some(1),
        5 => Some(2),
        _ => None,
    }
}

/// Active Q6-side hardware Copy Engine DMA controller state.
#[allow(dead_code)]
pub struct CeDmaEngine {
    armed: bool,
    diag_flags: u32,
    h2t_dst_hp: [usize; 5],
    h2t_stat_tp: [usize; 5],
    h2t_zero_len_retries: [u16; 5],
    t2h_src_hp: [usize; 3],
}

impl CeDmaEngine {
    pub const fn new() -> Self {
        Self {
            armed: false,
            diag_flags: 0,
            h2t_dst_hp: [0; 5],
            h2t_stat_tp: [0; 5],
            h2t_zero_len_retries: [0; 5],
            t2h_src_hp: [0; 3],
        }
    }

    pub fn is_armed(&self) -> bool {
        self.armed
    }

    /// Disarm software state so a subsequent `WLAN_MODE_NORMAL` cleanly re-arms all CE HW rings.
    pub fn disarm(&mut self) {
        self.armed = false;
        self.diag_flags &= !CE_DIAG_ARMED;
    }

    pub fn diag_flags(&self) -> u32 {
        self.diag_flags
    }

    /// Return the number of currently available `SRC` slots on a T2H CE pipe (`CE1`, `CE2`, `CE5`).
    /// Used by `htc_wmi_htt` to throttle non-critical `WMI_MGMT_RX` bursts and keep head-room for
    /// critical TX completions and control responses.
    #[allow(dead_code)]
    pub fn t2h_free_slots(&self, ce_id: u8) -> usize {
        if !self.armed {
            return 0;
        }
        #[cfg(feature = "ipq8074")]
        {
            let slot = match t2h_slot_for(ce_id) {
                Some(s) => s,
                None => {
                    return 0;
                }
            };
            let src = ce_src_base(ce_id);
            let ring_mask = CE_RING_LEN - 1;
            let sw_hp = self.t2h_src_hp[slot];
            smem::mem_barrier();
            let hw_tp = (((read32(src + 0x404) & 0xffff) >> 2) as usize) & ring_mask;
            let used = sw_hp.wrapping_sub(hw_tp) & ring_mask;
            (CE_RING_LEN - 1).saturating_sub(used)
        }
        #[cfg(feature = "ipq6018")]
        {
            let _ = ce_id;
            0
        }
    }

    /// Read the hardware `SRC_HP` register (`CE_n_SRC + 0x400`) of an H2T pipe (e.g. `CE0` at
    /// `0x0ca0_0400`) to detect when APPS has submitted its first H2T frame.
    pub fn ce_src_hp(&self, ce_id: u8) -> u32 {
        if !self.armed {
            return 0;
        }
        #[cfg(feature = "ipq8074")]
        {
            smem::mem_barrier();
            read32(ce_src_base(ce_id) + 0x400)
        }
        #[cfg(feature = "ipq6018")]
        {
            let _ = ce_id;
            0
        }
    }

    /// Read the hardware `DST_HP` register (`CE_n_DST + 0x400`) of a T2H pipe (e.g. `CE1` at
    /// `0x0ca0_3400`, `CE2` at `0x0ca0_5400`) so Q6 can wait until APPS `ath11k_hif_start()`
    /// has posted RX buffers before transmitting `HTC_MSG_READY`.
    pub fn ce_dst_hp(&self, ce_id: u8) -> u32 {
        if !self.armed {
            return 0;
        }
        #[cfg(feature = "ipq8074")]
        {
            smem::mem_barrier();
            read32(ce_dst_base(ce_id) + 0x400)
        }
        #[cfg(feature = "ipq6018")]
        {
            let _ = ce_id;
            0
        }
    }

    /// Capture a compact 16-word live hardware snapshot of `CE0`/`CE1` pointers, `CE0_DST`
    /// control registers, and `CE0` `stat_ring[0]` for `Q6ShmControl` diagnostics.
    pub fn snapshot_debug_regs(&self, out: &mut [u32; 16]) {
        if !self.armed {
            return;
        }
        #[cfg(feature = "ipq8074")]
        {
            smem::mem_barrier();
            out[0] = read32(ce_src_base(0) + 0x400); // CE0_SRC_HP
            out[1] = read32(ce_src_base(0) + 0x404); // CE0_SRC_TP
            out[2] = read32(ce_dst_base(0) + 0x400); // CE0_DST_HP
            out[3] = read32(ce_dst_base(0) + 0x404); // CE0_DST_TP
            out[4] = read32(ce_dst_base(0) + 0x408); // CE0_DST_STATUS_HP
            out[5] = read32(ce_dst_base(0) + 0x40c); // CE0_DST_STATUS_TP
            out[6] = read32(ce_src_base(1) + 0x400); // CE1_SRC_HP
            out[7] = read32(ce_src_base(1) + 0x404); // CE1_SRC_TP
            out[8] = read32(ce_dst_base(1) + 0x400); // CE1_DST_HP
            out[9] = read32(ce_dst_base(1) + 0x404); // CE1_DST_TP
            out[10] = read32(ce_dst_base(1) + 0x408); // CE1_DST_STATUS_HP
            out[11] = read32(ce_dst_base(1) + 0x40c); // CE1_DST_STATUS_TP
            out[12] = read32(ce_dst_base(0) + 0x010); // CE0_DST_MISC
            out[13] = read32(ce_dst_base(0) + 0x068); // CE0_DST_STATUS_MISC
            out[14] = read32(ce_src_base(1) + 0x010); // CE1_SRC_MISC
            out[15] = read32(CE_COMMON_GXI_ERR_INTS); // CE_COMMON_GXI_ERR_INTS
        }
        #[cfg(feature = "ipq6018")]
        {
            let _ = out;
        }
    }

    /// Read live `CE0` `stat_ring[0].flags` and `CE1_DST_STATUS_MISC` for diagnostics.
    pub fn ce0_status_mem_words(&self) -> (u32, u32) {
        if !self.armed {
            return (0, 0);
        }
        #[cfg(feature = "ipq8074")]
        {
            smem::mem_barrier();
            // SAFETY: Single-threaded bare-metal Q6 owns `ce_dma_pools_ptr()->h2t[0]`.
            unsafe {
                let pool = ptr::addr_of!((*ce_dma_pools_ptr()).h2t[0]);
                let flags = ptr::read_volatile(ptr::addr_of!((*pool).stat_ring[0].flags));
                let c1_stat_misc = read32(ce_dst_base(1) + 0x068);
                (flags, c1_stat_misc)
            }
        }
        #[cfg(feature = "ipq6018")]
        {
            (0, 0)
        }
    }

    /// Arm global CE common register + all Q6-owned T2H `SRC` rings (`CE1`, `CE2`, `CE5`)
    /// and H2T `DST` + `DST_STATUS` rings (`CE0`, `CE3`, `CE4`, `CE7`, `CE9`).
    ///
    /// MUST be called AFTER `wcss_pwr::bring_up_umac_and_ce()` and BEFORE replying
    /// `WLAN_MODE_RESP(NORMAL)` to APPS.
    #[inline(never)]
    pub fn arm_all(&mut self) {
        if self.armed {
            return;
        }

        #[cfg(feature = "ipq8074")]
        {
            // Global CE init (`0x4b10a3d4`): clear GXI error interrupts and stale Q6 target
            // IRQ enables from prior stock firmware (polling mode; never touch APPS HOST_IE).
            write32(CE_COMMON_GXI_ERR_INTS, 0);
            write32(CE_COMMON_TARGET_IE_0, 0);
            write32(CE_COMMON_TARGET_IE_1, 0);
            write32(CE_COMMON_TARGET_IE_2, 0);

            // Arm Q6-owned T2H SRC rings (CE1, CE2, CE5) — never touch DST/DST_STATUS!
            let mut t_idx = 0usize;
            while t_idx < T2H_CE_IDS.len() {
                self.arm_t2h_src_pipe(t_idx, T2H_CE_IDS[t_idx]);
                t_idx += 1;
            }

            // Arm Q6-owned H2T DST + DST_STATUS rings (CE0, CE3, CE4, CE7, CE9) — never touch SRC!
            let mut h_idx = 0usize;
            while h_idx < H2T_CE_IDS.len() {
                self.arm_h2t_dst_pipe(h_idx, H2T_CE_IDS[h_idx]);
                h_idx += 1;
            }
        }

        #[cfg(feature = "ipq6018")]
        {
            // Keep types/helpers cleanly referenced on IPQ6018 stub.
            let _ = size_of::<CeDmaPools>();
            let _ = boot_asm::cpu_pause;
            let _ = smem::mem_barrier;
            let _ = mailbox::inc_ce_counters;
            let _ = ptr::null::<u8>();
        }

        self.armed = true;
        self.diag_flags |= CE_DIAG_ARMED;
    }

    #[cfg(feature = "ipq8074")]
    fn arm_t2h_src_pipe(&mut self, slot: usize, ce_id: u8) {
        let src = ce_src_base(ce_id);

        // Pause SRC ring and disable RING_EN before reprogramming base/size/pointers.
        rmw(src + 0x58, 0x1b, 0x04);
        let mut p_iter = 0u32;
        while p_iter < 100 {
            if (read32(src + 0x58) & 0x08) != 0 {
                break;
            }
            boot_asm::cpu_pause();
            p_iter += 1;
        }
        write32(src + 0x10, 0);

        // Reset SRC ring
        rmw(src + 0x58, 0x0f, 0x10);
        rmw(src + 0x58, 0x0f, 0);

        // Zero 64-byte-aligned ring descriptors & write-back word in `0x4b90_0000` DMA pool.
        // SAFETY: Single-threaded bare-metal Q6 owns `ce_dma_pools_ptr()->t2h[slot]`.
        let (ring_phys, tp_wb_phys) = unsafe {
            let pool = ptr::addr_of_mut!((*ce_dma_pools_ptr()).t2h[slot]);
            let ring_ptr = ptr::addr_of_mut!((*pool).src_ring) as *mut HalCeSrngSrcDesc;
            let mut i = 0usize;
            while i < CE_RING_LEN {
                ptr::write_volatile(
                    ring_ptr.add(i),
                    HalCeSrngSrcDesc {
                        buf_addr_lo: 0,
                        buf_addr_hi_flags: 0,
                        meta_info: 0,
                        ring_id_word: 0,
                    },
                );
                i += 1;
            }
            let tp_ptr = ptr::addr_of_mut!((*pool).src_tp_wb);
            ptr::write_volatile(tp_ptr, 0);
            (ring_ptr as u32, tp_ptr as u32)
        };
        smem::mem_barrier();

        // Program SRC registers matching `ath11k_hal_srng_setup`: clear stale warm-restart
        // consumer interrupt setup, MSI, HP, and TP before enabling `MISC = 0x42`.
        let size_dwords = (CE_RING_LEN * 4) as u32;
        write32(src + 0x00, ring_phys);
        write32(src + 0x04, (size_dwords << 8) & 0x00ff_ff00);
        write32(src + 0x08, 4u32); // ring_id = 0, entry_dwords = 4
        write32(src + 0x1c, tp_wb_phys);
        write32(src + 0x20, 0);
        write32(src + 0x30, 0); // CONSUMER_INT_SETUP_IX0 = 0
        write32(src + 0x34, 0); // CONSUMER_INT_SETUP_IX1 = 0
        write32(src + 0x48, 0); // MSI1_BASE_LSB = 0
        write32(src + 0x4c, 0); // MSI1_BASE_MSB = 0
        write32(src + 0x50, 0); // MSI1_DATA = 0
        write32(src + 0x400, 0); // SRC_HP = 0
        write32(src + 0x404, 0); // SRC_TP = 0
        write32(src + 0x10, SRNG_MISC_PRODUCER_EN); // RING_EN | LOOPCNT_DISABLE (0x42)

        // Unpause SRC ring
        rmw(src + 0x58, 0x1b, 0);
        let mut u_iter = 0u32;
        while u_iter < 100 {
            if (read32(src + 0x58) & 0x08) == 0 {
                break;
            }
            boot_asm::cpu_pause();
            u_iter += 1;
        }

        self.t2h_src_hp[slot] = 0;
    }

    #[cfg(feature = "ipq8074")]
    fn arm_h2t_dst_pipe(&mut self, slot: usize, ce_id: u8) {
        let dst = ce_dst_base(ce_id);

        // Pause DST & DST_STATUS and disable RING_EN before reprogramming.
        rmw(dst + 0xb8, 0x0e, 0x01);
        let mut p_iter = 0u32;
        while p_iter < 100 {
            if (read32(dst + 0xb8) & 0x02) != 0 {
                break;
            }
            boot_asm::cpu_pause();
            p_iter += 1;
        }
        write32(dst + 0x10, 0);
        write32(dst + 0x68, 0);

        // Reset DST & DST_STATUS
        rmw(dst + 0xb8, 0x0b, 0x04);
        rmw(dst + 0xb8, 0x0b, 0);
        rmw(dst + 0xb8, 0x07, 0x08);
        rmw(dst + 0xb8, 0x07, 0);

        // Initialize DST descriptors (`dst_ring[i] -> rx_bufs[i]`) and zero DST_STATUS descriptors
        // in `0x4b90_0000` DMA pool.
        // SAFETY: Single-threaded bare-metal Q6 owns `ce_dma_pools_ptr()->h2t[slot]`.
        let (dst_ring_phys, stat_ring_phys, dst_tp_wb_phys, stat_hp_wb_phys) = unsafe {
            let pool = ptr::addr_of_mut!((*ce_dma_pools_ptr()).h2t[slot]);
            let dst_ptr = ptr::addr_of_mut!((*pool).dst_ring) as *mut HalCeSrngDestDesc;
            let stat_ptr = ptr::addr_of_mut!((*pool).stat_ring) as *mut HalCeSrngDstStatusDesc;
            let bufs_ptr = ptr::addr_of_mut!((*pool).rx_bufs) as *mut [u8; CE_BUF_SIZE];

            let mut i = 0usize;
            while i < CE_RING_LEN {
                let buf_phys = if i < CE_RING_LEN - 1 {
                    (bufs_ptr.add(i) as *const u8) as u32
                } else {
                    0u32
                };
                ptr::write_volatile(
                    dst_ptr.add(i),
                    HalCeSrngDestDesc {
                        buf_addr_lo: buf_phys,
                        buf_addr_hi: 0,
                    },
                );
                ptr::write_volatile(
                    stat_ptr.add(i),
                    HalCeSrngDstStatusDesc {
                        flags: 0,
                        meta_info: 0,
                        rsvd2: 0,
                        rsvd3: 0,
                    },
                );
                i += 1;
            }

            let dst_tp_ptr = ptr::addr_of_mut!((*pool).dst_tp_wb);
            let stat_hp_ptr = ptr::addr_of_mut!((*pool).stat_hp_wb);
            ptr::write_volatile(dst_tp_ptr, 0);
            ptr::write_volatile(stat_hp_ptr, 0);
            (
                dst_ptr as u32,
                stat_ptr as u32,
                dst_tp_ptr as u32,
                stat_hp_ptr as u32,
            )
        };
        smem::mem_barrier();

        // Program DST ring matching `ath11k_hal_srng_setup`: clear stale INT_SETUP/MSI/HP/TP
        // before setting `DST_MISC = 0x42`.
        let dst_dwords = (CE_RING_LEN * 2) as u32;
        write32(dst + 0x00, dst_ring_phys);
        write32(dst + 0x04, (dst_dwords << 8) & 0x00ff_ff00);
        write32(dst + 0x08, 2u32); // ring_id = 0, entry_dwords = 2
        write32(dst + 0x1c, dst_tp_wb_phys);
        write32(dst + 0x20, 0);
        write32(dst + 0x30, 0); // DST_CONSUMER_INT_SETUP_IX0 = 0
        write32(dst + 0x34, 0); // DST_CONSUMER_INT_SETUP_IX1 = 0
        write32(dst + 0x48, 0); // DST_MSI1_BASE_LSB = 0
        write32(dst + 0x4c, 0); // DST_MSI1_BASE_MSB = 0
        write32(dst + 0x50, 0); // DST_MSI1_DATA = 0
        rmw(dst + 0xb0, 0x1_0000, (CE_BUF_SIZE as u32) & 0xffff); // DST_CTRL = 2048
        write32(dst + 0x400, 0); // DST_HP = 0
        write32(dst + 0x404, 0); // DST_TP = 0
        write32(dst + 0x10, SRNG_MISC_PRODUCER_EN); // DST_MISC: RING_EN | LOOPCNT_DISABLE (0x42)

        // Program DST_STATUS ring matching `ath11k_hal_srng_setup`: clear stale INT_SETUP/MSI/HP/TP
        // before setting `DST_STATUS_MISC = 0x40`.
        let stat_dwords = (CE_RING_LEN * 4) as u32;
        write32(dst + 0x58, stat_ring_phys);
        write32(dst + 0x5c, (stat_dwords << 8) & 0x00ff_ff00);
        write32(dst + 0x60, 4u32); // ring_id = 0, entry_dwords = 4
        write32(dst + 0x6c, stat_hp_wb_phys);
        write32(dst + 0x70, 0);
        write32(dst + 0x7c, 0); // DST_STATUS_PRODUCER_INT_SETUP = 0
        write32(dst + 0xa0, 0); // DST_STATUS_MSI1_BASE_LSB = 0
        write32(dst + 0xa4, 0); // DST_STATUS_MSI1_BASE_MSB = 0
        write32(dst + 0xa8, 0); // DST_STATUS_MSI1_DATA = 0
        write32(dst + 0x408, 0); // DST_STATUS_HP = 0
        write32(dst + 0x40c, 0); // DST_STATUS_TP = 0
        write32(dst + 0x68, SRNG_MISC_CONSUMER_EN); // DST_STATUS_MISC: RING_EN (0x40)

        // Unpause DST & DST_STATUS
        rmw(dst + 0xb8, 0x0e, 0);
        let mut u_iter = 0u32;
        while u_iter < 100 {
            if (read32(dst + 0xb8) & 0x02) == 0 {
                break;
            }
            boot_asm::cpu_pause();
            u_iter += 1;
        }

        // Pre-post `N - 1` RX buffers (`DST_HP = (N - 1) << 1`)
        let pre_posted = CE_RING_LEN - 1;
        smem::mem_barrier();
        write32(dst + 0x400, (pre_posted as u32) << 1);

        self.h2t_dst_hp[slot] = pre_posted;
        self.h2t_stat_tp[slot] = 0;
        self.h2t_zero_len_retries[slot] = 0;
    }

    /// Submit one Q6 -> APPS hardware DMA packet on a T2H pipe (`CE1`, `CE2`, or `CE5`).
    #[allow(dead_code)]
    pub fn send_t2h(&mut self, ce_id: u8, payload: &[u8]) -> bool {
        if !self.armed || payload.is_empty() || payload.len() > CE_BUF_SIZE {
            return false;
        }

        #[cfg(feature = "ipq8074")]
        {
            let slot = match t2h_slot_for(ce_id) {
                Some(s) => s,
                None => {
                    return false;
                }
            };
            let src = ce_src_base(ce_id);
            let ring_mask = CE_RING_LEN - 1;
            let sw_hp = self.t2h_src_hp[slot];
            let next_hp = (sw_hp + 1) & ring_mask;

            smem::mem_barrier();
            let hw_tp = (((read32(src + 0x404) & 0xffff) >> 2) as usize) & ring_mask;
            if next_hp == hw_tp {
                return false;
            }

            // Copy payload into `tx_bufs[sw_hp]` and write `HalCeSrngSrcDesc`
            // SAFETY: `sw_hp < CE_RING_LEN`, `payload.len() <= CE_BUF_SIZE`.
            unsafe {
                let pool = ptr::addr_of_mut!((*ce_dma_pools_ptr()).t2h[slot]);
                let buf_ptr =
                    (ptr::addr_of_mut!((*pool).tx_bufs) as *mut [u8; CE_BUF_SIZE]).add(sw_hp)
                        as *mut u8;
                let mut i = 0usize;
                while i < payload.len() {
                    ptr::write_volatile(buf_ptr.add(i), payload[i]);
                    i += 1;
                }

                let desc_ptr = (ptr::addr_of_mut!((*pool).src_ring) as *mut HalCeSrngSrcDesc)
                    .add(sw_hp);
                ptr::write_volatile(
                    desc_ptr,
                    HalCeSrngSrcDesc {
                        buf_addr_lo: buf_ptr as u32,
                        buf_addr_hi_flags: (payload.len() as u32) << 16,
                        meta_info: 0,
                        ring_id_word: 0,
                    },
                );
            }

            smem::mem_barrier();
            self.t2h_src_hp[slot] = next_hp;
            write32(src + 0x400, (next_hp as u32) << 2);
            mailbox::inc_ce_counters(0, 1);
            true
        }

        #[cfg(feature = "ipq6018")]
        {
            let _ = (ce_id, payload);
            false
        }
    }

    /// Poll one completed APPS -> Q6 hardware DMA packet on an H2T pipe (`CE0`, `CE3`, `CE4`, `CE7`, `CE9`).
    pub fn poll_h2t(&mut self, ce_id: u8, out_buf: &mut [u8]) -> Option<usize> {
        if !self.armed {
            return None;
        }

        #[cfg(feature = "ipq8074")]
        {
            let slot = h2t_slot_for(ce_id)?;
            let dst = ce_dst_base(ce_id);
            let ring_mask = CE_RING_LEN - 1;
            let sw_tp = self.h2t_stat_tp[slot];

            smem::mem_barrier();
            let hw_hp = (((read32(dst + 0x408) >> 2) & 0x3fff) as usize) & ring_mask;
            if sw_tp == hw_hp {
                return None;
            }
            // Architectural barrier after observing `DST_STATUS_HP` change before reading
            // DDR `stat_ring[sw_tp]` and `rx_bufs[sw_tp]`.
            smem::mem_barrier();

            let dst_hp = self.h2t_dst_hp[slot];

            // Guard against AXI posted-write race: hardware can update MMIO `DST_STATUS_HP`
            // slightly before the DDR write to `stat_ring[sw_tp].flags` becomes visible.
            // Retry up to 256 polls without advancing `sw_tp`; if a truly malformed zero-length
            // descriptor persists, consume & replenish it so the H2T pipe never livelocks.
            // SAFETY: `sw_tp < CE_RING_LEN` and `dst_hp < CE_RING_LEN`.
            let rx_len_opt = unsafe {
                let pool = ptr::addr_of_mut!((*ce_dma_pools_ptr()).h2t[slot]);
                let stat_ptr = (ptr::addr_of_mut!((*pool).stat_ring)
                    as *mut HalCeSrngDstStatusDesc)
                    .add(sw_tp);
                let flags = ptr::read_volatile(ptr::addr_of!((*stat_ptr).flags));
                let rx_len = ((flags >> 16) & 0xffff) as usize;
                if rx_len == 0 {
                    if self.h2t_zero_len_retries[slot] < 256 {
                        self.h2t_zero_len_retries[slot] =
                            self.h2t_zero_len_retries[slot].saturating_add(1);
                        return None;
                    }
                    // Exceeded retry budget: retire the corrupt/zero-length descriptor and
                    // replenish its buffer so the pipe resumes cleanly.
                    self.h2t_zero_len_retries[slot] = 0;
                    ptr::write_volatile(ptr::addr_of_mut!((*stat_ptr).flags), 0);
                    let bufs_ptr = ptr::addr_of_mut!((*pool).rx_bufs) as *mut [u8; CE_BUF_SIZE];
                    let replenish_buf_phys = (bufs_ptr.add(dst_hp) as *const u8) as u32;
                    let dst_ptr = (ptr::addr_of_mut!((*pool).dst_ring) as *mut HalCeSrngDestDesc)
                        .add(dst_hp);
                    ptr::write_volatile(
                        dst_ptr,
                        HalCeSrngDestDesc {
                            buf_addr_lo: replenish_buf_phys,
                            buf_addr_hi: 0,
                        },
                    );
                    None
                } else {
                    self.h2t_zero_len_retries[slot] = 0;
                    smem::mem_barrier();

                    let len = rx_len.min(CE_BUF_SIZE).min(out_buf.len());
                    let bufs_ptr = ptr::addr_of_mut!((*pool).rx_bufs) as *mut [u8; CE_BUF_SIZE];
                    let rx_ptr = bufs_ptr.add(sw_tp) as *const u8;
                    let mut i = 0usize;
                    while i < len {
                        out_buf[i] = ptr::read_volatile(rx_ptr.add(i));
                        i += 1;
                    }

                    // Clear status flags AFTER copying payload so the next wraparound stays clean.
                    ptr::write_volatile(ptr::addr_of_mut!((*stat_ptr).flags), 0);

                    // Replenish `dst_ring[dst_hp]` with `rx_bufs[dst_hp]` (1:1 slot invariant).
                    let replenish_buf_phys = (bufs_ptr.add(dst_hp) as *const u8) as u32;
                    let dst_ptr = (ptr::addr_of_mut!((*pool).dst_ring) as *mut HalCeSrngDestDesc)
                        .add(dst_hp);
                    ptr::write_volatile(
                        dst_ptr,
                        HalCeSrngDestDesc {
                            buf_addr_lo: replenish_buf_phys,
                            buf_addr_hi: 0,
                        },
                    );
                    Some(len)
                }
            };

            smem::mem_barrier();
            let next_tp = (sw_tp + 1) & ring_mask;
            let next_dst_hp = (dst_hp + 1) & ring_mask;
            self.h2t_stat_tp[slot] = next_tp;
            self.h2t_dst_hp[slot] = next_dst_hp;

            write32(dst + 0x40c, (next_tp as u32) << 2);
            write32(dst + 0x400, (next_dst_hp as u32) << 1);
            if let Some(copy_len) = rx_len_opt {
                mailbox::inc_ce_counters(1, 0);
                Some(copy_len)
            } else {
                None
            }
        }

        #[cfg(feature = "ipq6018")]
        {
            let _ = (ce_id, out_buf);
            None
        }
    }
}
