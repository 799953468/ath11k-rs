//! Qualcomm IPQ8074 Q6 -> Cortex-M3 PHY PCSS (`PHYA0` / `PHYB`) DMA firmware loader,
//! reset-release sequencer, boot-alive handshake, and Ring 0/1 inline IPC ping.
//!
//! Verified directly from `q6_fw.elf` (`platform_m3.c`, `m3Config.c`, `m3_init.c`) and
//! `m3_fw.elf` (`docs/ipq8074-m3-pcss-re.md`):
//! - Default M3 DDR staging image: `0x4b00_0000`, size `0x50000` (320 KiB).
//! - Target PDMEM bases: `PHYA0 = 0x0c40_0000` (5 GHz-High), `PHYB = 0x0c80_0000` (2.4 GHz).
//! - `PCSS_DMAC0` at `phyBase + 0x80400` copies in `0x7f80`-byte chunks with NOC bit 5 (`0x20`).
//! - Shared PDMEM mailbox header at `phyBase + 0x0480` (`magic = 6`, `ring_dir = 0x4eee0`,
//!   `boot_status = +0x488`, `feature_mask = +0x940`).
//! - Ring 0 (Q6 -> M3) / Ring 1 (M3 -> Q6) inline ping (opcode `1` -> `PCSS+0x24 = 1<<2` ->
//!   reply `word1 == 0xa6a6`).

/// Default physical DDR address and size of `m3_fw.b02` staged by Linux `ath11k`.
pub const DEFAULT_M3_DDR_BASE: u32 = 0x4b00_0000;
pub const DEFAULT_M3_IMAGE_SIZE: u32 = 0x0005_0000;

/// Compact live telemetry report from booting `m3_fw` on `PHYA0` (5G), optional `PHYA1` (HK09 5G),
/// and `PHYB` (2.4G).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct M3BootReport {
    pub a0_alive: bool,
    pub a0_ipc_ok: bool,
    pub a1_alive: bool,
    pub a1_ipc_ok: bool,
    pub b_alive: bool,
    pub b_ipc_ok: bool,
}

impl M3BootReport {
    pub const fn empty() -> Self {
        Self {
            a0_alive: false,
            a0_ipc_ok: false,
            a1_alive: false,
            a1_ipc_ok: false,
            b_alive: false,
            b_ipc_ok: false,
        }
    }
}

#[cfg(feature = "ipq8074")]
mod ipq8074_impl {
    use core::ptr;

    use crate::boot_asm;
    use crate::smem;

    use super::{M3BootReport, DEFAULT_M3_DDR_BASE, DEFAULT_M3_IMAGE_SIZE};

    const PHYA0_BASE: u32 = 0x0c40_0000;
    #[cfg(feature = "hk09_5g_phya1")]
    const PHYA1_BASE: u32 = 0x0c60_0000;
    const PHYB_BASE: u32 = 0x0c80_0000;

    /// Offsets relative to `phyBase`.
    const PCSS_M3_CTRL_OFF: u32 = 0x0008_0010;
    const PCSS_Q6_TO_M3_IPC_OFF: u32 = 0x0008_0024;
    const PCSS_DMAC0_OFF: u32 = 0x0008_0400;

    /// `PCSS_DMAC0` register offsets (`0x4b185a50`).
    const DMAC_GO_OFF: u32 = 0x00;
    const DMAC_EN_OFF: u32 = 0x40;
    const DMAC_CTRL_OFF: u32 = 0x80;
    const DMAC_SRC_LO_OFF: u32 = 0x84;
    const DMAC_DST_LO_OFF: u32 = 0x88;
    const DMAC_SRC_HI_OFF: u32 = 0x90;
    const DMAC_DST_HI_OFF: u32 = 0x94;

    /// Maximum bytes per `PCSS_DMAC0` transfer chunk (`0x7f80` B = `0xff0` qwords).
    const DMAC_MAX_CHUNK_BYTES: u32 = 0x7f80;
    const DMAC_POLL_LIMIT: u32 = 200_000;
    const BOOT_ALIVE_POLL_LIMIT: u32 = 50_000;
    const IPC_PING_POLL_LIMIT: u32 = 50_000;

    /// Shared PDMEM header offsets (`phyBase + offset`).
    const PDMEM_IPC_MAGIC_OFF: u32 = 0x0480;
    const PDMEM_IPC_RING_DIR_OFF: u32 = 0x0484;
    const PDMEM_BOOT_STATUS_OFF: u32 = 0x0488;
    const PDMEM_PHYOFF_MBOX_OFF: u32 = 0x04c8;
    #[cfg(feature = "hk09_5g_phya1")]
    const PDMEM_BAND_COUPLED_OFF: u32 = 0x06bc;
    const PDMEM_FEATURE_MASK_OFF: u32 = 0x0940;

    const IPC_MAGIC_VAL: u32 = 0x0000_0006;
    const IPC_RING_ARENA_OFF: u32 = 0x0004_eee0;

    /// `PcssIpcRingDir` field offsets relative to `IPC_RING_ARENA_OFF`.
    const DIR_NUM_RINGS_OFF: u32 = 0x00;
    const DIR_IRQ_PENDING_BASE: u32 = 0x04;
    const DIR_RING_DESC_OFF_BASE: u32 = 0x34;

    /// `PcssIpcRingDesc` field offsets.
    const DESC_BUF_OFFSET: u32 = 0x00;
    const DESC_NUM_ENTRIES: u32 = 0x08;
    const DESC_WRITE_IDX: u32 = 0x2c;
    const DESC_READ_IDX: u32 = 0x34;
    const DESC_INITIALIZED: u32 = 0x48;

    static mut BOOTED_ONCE: bool = false;
    static mut CACHED_REPORT: M3BootReport = M3BootReport::empty();
    static mut CACHED_M3_SRC: u32 = DEFAULT_M3_DDR_BASE;
    static mut CACHED_M3_SIZE: u32 = DEFAULT_M3_IMAGE_SIZE;

    #[inline]
    fn read32(addr: u32) -> u32 {
        // SAFETY: Hardware-verified IPQ8074 physical MMIO/PDMEM/DDR address (1:1 map).
        unsafe { ptr::read_volatile(addr as usize as *const u32) }
    }

    #[inline]
    fn write32(addr: u32, val: u32) {
        // SAFETY: Same preconditions as `read32`.
        unsafe {
            ptr::write_volatile(addr as usize as *mut u32, val);
        }
        smem::mem_barrier();
    }

    fn udelay(us: u32) {
        let mut i = 0u32;
        while i < us {
            let mut inner = 0u32;
            while inner < 64 {
                boot_asm::cpu_pause();
                inner += 1;
            }
            i += 1;
        }
    }

    /// Sanity-check that DDR `src_paddr` contains a valid ARM Cortex-M3 Thumb-2 vector table.
    fn is_valid_m3_image(src_paddr: u32, size: u32) -> bool {
        if src_paddr == 0 || size < 0x1000 || size > 0x0008_0000 {
            return false;
        }
        let initial_sp = read32(src_paddr);
        let reset_vec = read32(src_paddr.wrapping_add(4));
        // SP must point inside 512 KiB PDMEM, and reset vector must be Thumb (LSB == 1) at >= 0x401.
        initial_sp >= 0x0000_1000
            && initial_sp <= 0x0008_0000
            && (reset_vec & 1) == 1
            && reset_vec >= 0x0000_0401
            && reset_vec < 0x0008_0000
    }

    /// Copy `image_size` bytes from DDR `src_paddr` into `phy_base` PDMEM using `PCSS_DMAC0`.
    fn dma_copy_to_pdmem(phy_base: u32, src_paddr: u32, image_size: u32) -> bool {
        let dmac = phy_base + PCSS_DMAC0_OFF;
        let mut offset = 0u32;

        while offset < image_size {
            let remaining = image_size - offset;
            let chunk = if remaining > DMAC_MAX_CHUNK_BYTES {
                DMAC_MAX_CHUNK_BYTES
            } else {
                remaining
            };
            // Round up to 8-byte qwords.
            let qwords = (chunk + 7) >> 3;
            let ctrl = ((qwords & 0x0fff) << 20) | 0x0000_0a01;

            write32(dmac + DMAC_SRC_LO_OFF, src_paddr.wrapping_add(offset));
            write32(dmac + DMAC_SRC_HI_OFF, 0x0000_0020); // bit 5 = NOC DDR routing
            write32(dmac + DMAC_DST_LO_OFF, offset);
            write32(dmac + DMAC_DST_HI_OFF, 0);
            write32(dmac + DMAC_CTRL_OFF, ctrl);
            write32(dmac + DMAC_EN_OFF, 1);
            write32(dmac + DMAC_GO_OFF, 1);

            let mut polls = 0u32;
            let mut done = false;
            while polls < DMAC_POLL_LIMIT {
                if read32(dmac + DMAC_GO_OFF) == 0 {
                    done = true;
                    break;
                }
                boot_asm::cpu_pause();
                polls += 1;
            }
            write32(dmac + DMAC_EN_OFF, 0);
            if !done {
                return false;
            }

            offset = offset.saturating_add(chunk);
        }
        true
    }

    /// Execute Ring 0 (Q6->M3) -> Ring 1 (M3->Q6) synchronous inline IPC command with `opcode`
    /// (`1` = ping, `3` = runtime `GlobalSw::phyOn` re-apply; expects `word1 == 0x0000_a6a6`).
    fn send_ring0_opcode(phy_base: u32, opcode: u8) -> bool {
        let dir_base = phy_base + IPC_RING_ARENA_OFF;
        let num_rings = read32(dir_base + DIR_NUM_RINGS_OFF);
        if num_rings < 2 || num_rings > 16 {
            return false;
        }

        let r0_off = read32(dir_base + DIR_RING_DESC_OFF_BASE);
        let r1_off = read32(dir_base + DIR_RING_DESC_OFF_BASE + 4);
        if r0_off < IPC_RING_ARENA_OFF
            || r0_off >= 0x0004_f680
            || r1_off < IPC_RING_ARENA_OFF
            || r1_off >= 0x0004_f680
        {
            return false;
        }

        let r0 = phy_base + r0_off;
        let r1 = phy_base + r1_off;
        if read32(r0 + DESC_INITIALIZED) == 0 || read32(r1 + DESC_INITIALIZED) == 0 {
            return false;
        }

        let r0_cap = read32(r0 + DESC_NUM_ENTRIES);
        let r1_cap = read32(r1 + DESC_NUM_ENTRIES);
        let r0_buf_off = read32(r0 + DESC_BUF_OFFSET);
        let r1_buf_off = read32(r1 + DESC_BUF_OFFSET);
        if r0_cap < 2 || r1_cap < 2 || r0_buf_off == 0 || r1_buf_off == 0 {
            return false;
        }
        if r0_buf_off >= 0x0005_0000 || r1_buf_off >= 0x0005_0000 {
            return false;
        }

        // Snapshot Ring 1 read index and verify Ring 0 is not full before sending command.
        let r1_rd = read32(r1 + DESC_READ_IDX) % r1_cap;
        let r0_rd = read32(r0 + DESC_READ_IDX) % r0_cap;
        let r0_wr = read32(r0 + DESC_WRITE_IDX) % r0_cap;
        let r0_next = (r0_wr + 1) % r0_cap;
        if r0_next == r0_rd {
            return false;
        }
        let r0_slot = phy_base + r0_buf_off + r0_wr * 8;

        // Write `opcode` in byte[3] of word0 and word1 = 0.
        write32(r0_slot, u32::from(opcode) << 24);
        write32(r0_slot + 4, 0);

        write32(r0 + DESC_WRITE_IDX, r0_next);
        write32(dir_base + DIR_IRQ_PENDING_BASE, 1);

        // Ring Q6->M3 IPC Ring doorbell (bit 2 -> M3 NVIC IRQ 203).
        write32(phy_base + PCSS_Q6_TO_M3_IPC_OFF, 1 << 2);

        let mut polls = 0u32;
        while polls < IPC_PING_POLL_LIMIT {
            let r1_wr = read32(r1 + DESC_WRITE_IDX) % r1_cap;
            if r1_wr != r1_rd {
                let r1_slot = phy_base + r1_buf_off + r1_rd * 8;
                let _resp_w0 = read32(r1_slot);
                let resp_w1 = read32(r1_slot + 4);
                let r1_next = (r1_rd + 1) % r1_cap;
                write32(r1 + DESC_READ_IDX, r1_next);
                write32(dir_base + DIR_IRQ_PENDING_BASE + 4, 0);
                return (resp_w1 & 0xffff) == 0xa6a6;
            }
            boot_asm::cpu_pause();
            polls += 1;
        }
        false
    }

    /// Execute Ring 0 (Q6->M3) -> Ring 1 (M3->Q6) synchronous inline IPC ping (`opcode = 1`,
    /// expects `word1 == 0x0000_a6a6`).
    fn ping_m3_ring01(phy_base: u32) -> bool {
        send_ring0_opcode(phy_base, 1)
    }

    /// Load, reset-release, and ping `m3_fw` on a single PHY (`PHYA0` or `PHYB`).
    fn boot_single_phy(phy_base: u32, src_paddr: u32, image_size: u32) -> (bool, bool) {
        if !is_valid_m3_image(src_paddr, image_size) {
            return (false, false);
        }

        // 1. Hold M3 in reset and enable PDMEM (`PCSS+0x10 = 0x41`), delay ~70 us.
        write32(phy_base + PCSS_M3_CTRL_OFF, 0x0000_0041);
        udelay(70);

        // 2. DMA copy M3 image from DDR into PDMEM via `PCSS_DMAC0`.
        if !dma_copy_to_pdmem(phy_base, src_paddr, image_size) {
            return (false, false);
        }

        // 3. Initialize shared PDMEM header (`+0x480=6`, `+0x484=0x4eee0`, `+0x940=1`, clear `+0x488`).
        //    Under `hk09_5g_phya1`, also set `PHYA0 + 0x06BD` (`coupled_mode = 2`) BEFORE reset release
        //    so `PHYA0` M3 mirrors `MACTX_PHY_ON`/`GlobalSw::phyOn` onto coupled slave `PHYA1` (`+0x20_0000`).
        write32(phy_base + PDMEM_IPC_MAGIC_OFF, IPC_MAGIC_VAL);
        write32(phy_base + PDMEM_IPC_RING_DIR_OFF, IPC_RING_ARENA_OFF);
        write32(phy_base + PDMEM_BOOT_STATUS_OFF, 0);
        write32(phy_base + PDMEM_PHYOFF_MBOX_OFF, 0);
        #[cfg(feature = "hk09_5g_phya1")]
        if phy_base == PHYA0_BASE {
            let cur_6bc = read32(phy_base + PDMEM_BAND_COUPLED_OFF);
            write32(
                phy_base + PDMEM_BAND_COUPLED_OFF,
                (cur_6bc & 0xffff_00ff) | (2u32 << 8),
            );
        }
        write32(phy_base + PDMEM_FEATURE_MASK_OFF, 1);

        // 4. Release Cortex-M3 reset: enable 640 MHz clock (bit 7), M3_RESET_N (bit 1), boot en (bit 8).
        let ctrl = read32(phy_base + PCSS_M3_CTRL_OFF);
        write32(
            phy_base + PCSS_M3_CTRL_OFF,
            ctrl | (1 << 7) | (1 << 1) | (1 << 8),
        );

        // 5. Bounded poll `PDMEM + 0x0488` for bit 0 (alive/idle) or bit 1 (boot fail).
        let mut alive = false;
        let mut polls = 0u32;
        while polls < BOOT_ALIVE_POLL_LIMIT {
            let st = read32(phy_base + PDMEM_BOOT_STATUS_OFF);
            if (st & 0x02) != 0 {
                return (false, false);
            }
            if (st & 0x01) != 0 {
                alive = true;
                break;
            }
            boot_asm::cpu_pause();
            polls += 1;
        }

        if !alive {
            return (false, false);
        }

        // 6. Live Ring 0/1 inline IPC ping.
        let ipc_ok = ping_m3_ring01(phy_base);
        (true, ipc_ok)
    }

    /// Boot `m3_fw` onto `PHYA0` (`0x0c40_0000`) and `PHYB` (`0x0c80_0000`).
    /// Idempotent once at least one PHY has booted cleanly; safe to re-invoke if `m3_fw`
    /// was not yet staged in DDR during an earlier probe.
    pub fn boot_all_phys(m3_ddr_addr: u32, m3_size: u32) -> M3BootReport {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if BOOTED_ONCE {
                return CACHED_REPORT;
            }
        }

        let src = if m3_ddr_addr != 0 {
            m3_ddr_addr
        } else {
            DEFAULT_M3_DDR_BASE
        };
        let sz = if m3_size != 0 {
            m3_size
        } else {
            DEFAULT_M3_IMAGE_SIZE
        };
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            CACHED_M3_SRC = src;
            CACHED_M3_SIZE = sz;
        }

        let (a0_alive, a0_ipc_ok) = boot_single_phy(PHYA0_BASE, src, sz);
        #[cfg(feature = "hk09_5g_phya1")]
        let (a1_alive, a1_ipc_ok) = boot_single_phy(PHYA1_BASE, src, sz);
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let (a1_alive, a1_ipc_ok) = (false, false);
        let (b_alive, b_ipc_ok) = boot_single_phy(PHYB_BASE, src, sz);

        let report = M3BootReport {
            a0_alive,
            a0_ipc_ok,
            a1_alive,
            a1_ipc_ok,
            b_alive,
            b_ipc_ok,
        };

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            CACHED_REPORT = report;
            if a0_alive || a1_alive || b_alive {
                BOOTED_ONCE = true;
            }
        }
        report
    }

    pub fn cached_report() -> M3BootReport {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe { CACHED_REPORT }
    }

    /// Re-apply `GlobalSw::phyOn` (`0x2ea1c`) on an already-booted M3 via Ring 0 opcode `3`
    /// (`0xa6a6` response). If M3 is already alive (`PDMEM + 0x0488 bit[0] != 0`), NEVER assert
    /// `PCSS_M3_CTRL = 0x41` hard reset while PHY RF/RXTD is live (which can lock the PCSS AHB
    /// bridge if M3 has an in-flight local transaction!). Only cold-boot via `boot_single_phy`
    /// when `alive_bit == 0` (PDMEM was genuinely wiped by a reset).
    pub fn trigger_phy_on_or_reboot(phy_base: u32) -> bool {
        let alive_bit = read32(phy_base + PDMEM_BOOT_STATUS_OFF) & 0x01;
        if alive_bit != 0 {
            return send_ring0_opcode(phy_base, 3);
        }
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let (src, sz) = unsafe { (CACHED_M3_SRC, CACHED_M3_SIZE) };
        let (alive, ipc_ok) = boot_single_phy(phy_base, src, sz);
        if alive && ipc_ok {
            return send_ring0_opcode(phy_base, 3);
        }
        false
    }

    /// Ring 0 opcode IPC status codes (3 bits, published by Q6 in `pdev_stats +0x84 bits[30:28]`).
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub const IPC_ST_ACK_OK: u32 = 1;
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub const IPC_ST_RING1_TIMEOUT: u32 = 2;
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub const IPC_ST_BAD_ACK: u32 = 3;
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub const IPC_ST_RING0_FULL: u32 = 4;
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub const IPC_ST_RING_INVALID: u32 = 5;
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub const IPC_ST_M3_NOT_ALIVE: u32 = 6;

    /// Execute Ring 0 (Q6->M3) -> Ring 1 (M3->Q6) synchronous inline IPC command with `opcode`
    /// and `word1` payload (`4` = deferred RX arm, `5` = disarm RX, `6` = opt-in TX arm,
    /// `7` = opt-in TX disarm + PA mute), returning one of the `IPC_ST_*` status codes.
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    fn send_ring0_opcode_arg(phy_base: u32, opcode: u8, word1: u32) -> u32 {
        let dir_base = phy_base + IPC_RING_ARENA_OFF;
        let num_rings = read32(dir_base + DIR_NUM_RINGS_OFF);
        if num_rings < 2 || num_rings > 16 {
            return IPC_ST_RING_INVALID;
        }

        let r0_off = read32(dir_base + DIR_RING_DESC_OFF_BASE);
        let r1_off = read32(dir_base + DIR_RING_DESC_OFF_BASE + 4);
        if r0_off < IPC_RING_ARENA_OFF
            || r0_off >= 0x0004_f680
            || r1_off < IPC_RING_ARENA_OFF
            || r1_off >= 0x0004_f680
        {
            return IPC_ST_RING_INVALID;
        }

        let r0 = phy_base + r0_off;
        let r1 = phy_base + r1_off;
        if read32(r0 + DESC_INITIALIZED) == 0 || read32(r1 + DESC_INITIALIZED) == 0 {
            return IPC_ST_RING_INVALID;
        }

        let r0_cap = read32(r0 + DESC_NUM_ENTRIES);
        let r1_cap = read32(r1 + DESC_NUM_ENTRIES);
        let r0_buf_off = read32(r0 + DESC_BUF_OFFSET);
        let r1_buf_off = read32(r1 + DESC_BUF_OFFSET);
        if r0_cap < 2 || r1_cap < 2 || r0_buf_off == 0 || r1_buf_off == 0 {
            return IPC_ST_RING_INVALID;
        }
        if r0_buf_off >= 0x0005_0000 || r1_buf_off >= 0x0005_0000 {
            return IPC_ST_RING_INVALID;
        }

        let r1_rd = read32(r1 + DESC_READ_IDX) % r1_cap;
        let r0_rd = read32(r0 + DESC_READ_IDX) % r0_cap;
        let r0_wr = read32(r0 + DESC_WRITE_IDX) % r0_cap;
        let r0_next = (r0_wr + 1) % r0_cap;
        if r0_next == r0_rd {
            return IPC_ST_RING0_FULL;
        }
        let r0_slot = phy_base + r0_buf_off + r0_wr * 8;

        write32(r0_slot, u32::from(opcode) << 24);
        write32(r0_slot + 4, word1);

        write32(r0 + DESC_WRITE_IDX, r0_next);
        write32(dir_base + DIR_IRQ_PENDING_BASE, 1);
        write32(phy_base + PCSS_Q6_TO_M3_IPC_OFF, 1 << 2);

        let mut polls = 0u32;
        while polls < IPC_PING_POLL_LIMIT {
            let r1_wr = read32(r1 + DESC_WRITE_IDX) % r1_cap;
            if r1_wr != r1_rd {
                let r1_slot = phy_base + r1_buf_off + r1_rd * 8;
                let _resp_w0 = read32(r1_slot);
                let resp_w1 = read32(r1_slot + 4);
                let r1_next = (r1_rd + 1) % r1_cap;
                write32(r1 + DESC_READ_IDX, r1_next);
                write32(dir_base + DIR_IRQ_PENDING_BASE + 4, 0);
                if (resp_w1 & 0xffff) == 0xa6a6 {
                    return IPC_ST_ACK_OK;
                }
                return IPC_ST_BAD_ACK;
            }
            boot_asm::cpu_pause();
            polls += 1;
        }
        IPC_ST_RING1_TIMEOUT
    }

    /// Arm 2.4 GHz 802.11b CCK RX (`IRQ 32` + `PCSS_DMAC1`) on an alive `PHYB` M3 via Ring 0
    /// `opcode 4`, strictly AFTER `WMI_VDEV_UP` has initialized `SFM` + `RXDMA0` and unpaused `RXPCU`.
    /// Returns one of the `IPC_ST_*` status codes.
    #[cfg(feature = "hk09_5g_phya1")]
    pub fn arm_cck_rx_2g(phy_base: u32, chan_num: u32) -> u32 {
        if (read32(phy_base + PDMEM_BOOT_STATUS_OFF) & 0x01) == 0 {
            return IPC_ST_M3_NOT_ALIVE;
        }
        send_ring0_opcode_arg(phy_base, 4, chan_num & 0xff)
    }

    /// Disarm 2.4 GHz CCK RX (`IRQ 32` + `PCSS_DMAC1`) on an alive `PHYB` M3 via Ring 0 `opcode 5`.
    #[cfg(feature = "hk09_5g_phya1")]
    pub fn disarm_cck_rx_2g(phy_base: u32) -> bool {
        if (read32(phy_base + PDMEM_BOOT_STATUS_OFF) & 0x01) == 0 {
            return false;
        }
        send_ring0_opcode_arg(phy_base, 5, 0) == IPC_ST_ACK_OK
    }

    /// Arm opt-in Stage C (`0.5tx1`) 1-chain (`<= 10 dBm`) or Wave 3B-1 (`0.5tx244`) 2-chain
    /// (`0x03`, `<= 14 dBm`) M3 TX via Ring 0 `opcode 6`, strictly post-`WMI_VDEV_UP`.
    ///
    /// Word1 layout: `bits[7:0]=chan_num | bits[15:8]=tx_pwr_half_dbm | bits[19:16]=tx_chain_mask`.
    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub fn arm_ota_tx_with_chain_mask(
        phy_base: u32,
        chan_num: u32,
        tx_pwr_half_dbm: u8,
        tx_chain_mask: u8,
    ) -> u32 {
        if (read32(phy_base + PDMEM_BOOT_STATUS_OFF) & 0x01) == 0 {
            return IPC_ST_M3_NOT_ALIVE;
        }
        let (eff_mask, max_half_dbm) = if tx_chain_mask == 0x03 {
            (0x03u32, 28u8)
        } else if tx_chain_mask == 0x10 {
            (0x10u32, 20u8)
        } else {
            (0x01u32, 20u8)
        };
        let clamped_pwr = u32::from(tx_pwr_half_dbm.clamp(2, max_half_dbm));
        let arg = (eff_mask << 16) | (clamped_pwr << 8) | (chan_num & 0xff);
        send_ring0_opcode_arg(phy_base, 6, arg)
    }

    /// Arm opt-in Stage C (`0.5tx1`) 1-chain `<= 10 dBm` M3 TX (`PCSS_DMAC0 ch 0/7` + TXFD/TXTD
    /// IRQs + 2 ms `DUALTIMER0` PA-mute watchdog) via Ring 0 `opcode 6`, strictly post-`WMI_VDEV_UP`.
    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[allow(dead_code)]
    pub fn arm_ota_tx_1chain(phy_base: u32, chan_num: u32, tx_pwr_half_dbm: u8) -> u32 {
        arm_ota_tx_with_chain_mask(phy_base, chan_num, tx_pwr_half_dbm, 0x01)
    }

    /// Disarm opt-in Stage C (`0.5tx1`) M3 TX and force immediate `PHYRF + 0x1A1B4C` PA re-mute
    /// via Ring 0 `opcode 7`.
    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub fn disarm_ota_tx_1chain(phy_base: u32) -> bool {
        if (read32(phy_base + PDMEM_BOOT_STATUS_OFF) & 0x01) == 0 {
            return false;
        }
        send_ring0_opcode_arg(phy_base, 7, 0) == IPC_ST_ACK_OK
    }

    /// Cleanly halt all booted Cortex-M3 cores (`PCSS_M3_CTRL = 0x41`, clearing `PDMEM + 0x0488`)
    /// during `QMI_WLANFW_WLAN_MODE(OFF)` warm-unbind shutdown so the next `bind` always starts
    /// with fresh M3/PDMEM state on Attempt 1 (`#242` / `#244`).
    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub fn halt_all_phys() {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        let was_booted = unsafe { BOOTED_ONCE };
        if !was_booted {
            return;
        }

        #[cfg(feature = "hk09_5g_phya1")]
        let bases: [u32; 3] = [PHYA0_BASE, PHYA1_BASE, PHYB_BASE];
        #[cfg(not(feature = "hk09_5g_phya1"))]
        let bases: [u32; 2] = [PHYA0_BASE, PHYB_BASE];
        let mut idx = 0usize;
        while idx < bases.len() {
            let phy_base = bases[idx];
            write32(phy_base + PDMEM_BOOT_STATUS_OFF, 0);
            write32(phy_base + PCSS_M3_CTRL_OFF, 0x0000_0041);
            idx += 1;
        }
        udelay(70);

        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            BOOTED_ONCE = false;
            CACHED_REPORT = M3BootReport::empty();
        }
    }
}

#[cfg(feature = "ipq6018")]
mod ipq6018_impl {
    use super::M3BootReport;

    pub fn boot_all_phys(_m3_ddr_addr: u32, _m3_size: u32) -> M3BootReport {
        M3BootReport::empty()
    }

    pub fn cached_report() -> M3BootReport {
        M3BootReport::empty()
    }

    pub fn trigger_phy_on_or_reboot(_phy_base: u32) -> bool {
        false
    }

    #[cfg(feature = "hk09_5g_phya1")]
    pub fn arm_cck_rx_2g(_phy_base: u32, _chan_num: u32) -> u32 {
        0
    }

    #[cfg(feature = "hk09_5g_phya1")]
    pub fn disarm_cck_rx_2g(_phy_base: u32) -> bool {
        false
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[allow(dead_code)]
    pub fn arm_ota_tx_with_chain_mask(
        _phy_base: u32,
        _chan_num: u32,
        _tx_pwr_half_dbm: u8,
        _tx_chain_mask: u8,
    ) -> u32 {
        0
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    #[allow(dead_code)]
    pub fn arm_ota_tx_1chain(_phy_base: u32, _chan_num: u32, _tx_pwr_half_dbm: u8) -> u32 {
        0
    }

    #[cfg(feature = "experimental_ota_tx_1chain")]
    pub fn disarm_ota_tx_1chain(_phy_base: u32) -> bool {
        false
    }

    #[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
    pub fn halt_all_phys() {}
}

/// Boot Cortex-M3 PHY PCSS firmware onto `PHYA0` and `PHYB` (IPQ8074) or no-op stub (IPQ6018).
pub fn boot_all_phys(m3_ddr_addr: u32, m3_size: u32) -> M3BootReport {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::boot_all_phys(m3_ddr_addr, m3_size)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::boot_all_phys(m3_ddr_addr, m3_size)
    }
}

/// Return the last cached M3 boot telemetry report.
#[allow(dead_code)]
pub fn cached_report() -> M3BootReport {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::cached_report()
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::cached_report()
    }
}

/// Send Ring 0 opcode `3` (`GlobalSw::phyOn`) to M3 on `phy_base`, re-booting M3 if needed.
#[allow(dead_code)]
pub fn trigger_phy_on_or_reboot(phy_base: u32) -> bool {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::trigger_phy_on_or_reboot(phy_base)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::trigger_phy_on_or_reboot(phy_base)
    }
}

/// Arm 2.4 GHz CCK RX (`IRQ 32` + `PCSS_DMAC1`) via Ring 0 `opcode 4` after `WMI_VDEV_UP`.
/// Returns a 3-bit IPC status (`1` = ACK OK, `2` = Ring 1 timeout, `3` = bad ACK,
/// `4` = Ring 0 full, `5` = ring dir/desc invalid, `6` = M3 not alive).
#[cfg(feature = "hk09_5g_phya1")]
pub fn arm_cck_rx_2g(phy_base: u32, chan_num: u32) -> u32 {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::arm_cck_rx_2g(phy_base, chan_num)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::arm_cck_rx_2g(phy_base, chan_num)
    }
}

/// Disarm 2.4 GHz CCK RX (`IRQ 32` + `PCSS_DMAC1`) via Ring 0 `opcode 5` on `WMI_VDEV_STOP`.
#[cfg(feature = "hk09_5g_phya1")]
pub fn disarm_cck_rx_2g(phy_base: u32) -> bool {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::disarm_cck_rx_2g(phy_base)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::disarm_cck_rx_2g(phy_base)
    }
}

/// Arm opt-in Stage C (`0.5tx1`) 1-chain (`<= 10 dBm`) or Wave 3B-1 2-chain (`0x03`, `<= 14 dBm`)
/// M3 TX via Ring 0 `opcode 6` post-`WMI_VDEV_UP`.
#[cfg(feature = "experimental_ota_tx_1chain")]
pub fn arm_ota_tx_with_chain_mask(
    phy_base: u32,
    chan_num: u32,
    tx_pwr_half_dbm: u8,
    tx_chain_mask: u8,
) -> u32 {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::arm_ota_tx_with_chain_mask(phy_base, chan_num, tx_pwr_half_dbm, tx_chain_mask)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::arm_ota_tx_with_chain_mask(phy_base, chan_num, tx_pwr_half_dbm, tx_chain_mask)
    }
}

/// Arm opt-in Stage C (`0.5tx1`) 1-chain `<= 10 dBm` M3 TX via Ring 0 `opcode 6` post-`WMI_VDEV_UP`.
#[cfg(feature = "experimental_ota_tx_1chain")]
#[allow(dead_code)]
pub fn arm_ota_tx_1chain(phy_base: u32, chan_num: u32, tx_pwr_half_dbm: u8) -> u32 {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::arm_ota_tx_1chain(phy_base, chan_num, tx_pwr_half_dbm)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::arm_ota_tx_1chain(phy_base, chan_num, tx_pwr_half_dbm)
    }
}

/// Disarm opt-in Stage C (`0.5tx1`) M3 TX and force PA re-mute via Ring 0 `opcode 7`.
#[cfg(feature = "experimental_ota_tx_1chain")]
pub fn disarm_ota_tx_1chain(phy_base: u32) -> bool {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::disarm_ota_tx_1chain(phy_base)
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::disarm_ota_tx_1chain(phy_base)
    }
}

/// Cleanly halt booted M3 cores (`PCSS_M3_CTRL = 0x41`) during `WLAN_MODE_OFF` warm-unbind.
#[cfg(any(feature = "hk09_5g_phya1", feature = "experimental_ota_tx_1chain"))]
pub fn halt_all_phys() {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::halt_all_phys();
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::halt_all_phys();
    }
}
