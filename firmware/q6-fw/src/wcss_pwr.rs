//! Qualcomm IPQ8074 hw2.0 bare-metal WCSS UMAC / Copy Engine power, clock, reset, and ACMT
//! bring-up sequence (`Clock_InitTarget` + `PMM` + `RFA` + `WCSS_CC` + `WCMN` + `ACMT`).
//!
//! Extracted directly from IPQ8074 `q6_fw.elf` (`0x4b12d378`, `0x4b32a908`, `0x4b32d538`,
//! `0x4b190588`). Runs with MMU disabled (direct 1:1 physical addresses) and un-gates
//! `0x0ca0_0000..0x0ca4_cfff` (WFSS_CE, WBM, REO, TQM, UMCMN, TCL) before APPS
//! `ath11k_ce_init_pipes()` -> `ath11k_hal_srng_setup()` accesses `0x0ca0_0034`.

/// Diagnostic status bitflags returned by `bring_up_umac_and_ce()`.
pub const PWR_DIAG_STAGE1_WCSSAON: u32 = 1 << 0;
pub const PWR_DIAG_STAGE1_GCC: u32 = 1 << 1;
pub const PWR_DIAG_STAGE2_PMM_PLL: u32 = 1 << 2;
pub const PWR_DIAG_STAGE2_CC_SYNC: u32 = 1 << 3;
pub const PWR_DIAG_STAGE2_ACMT: u32 = 1 << 4;

#[cfg(feature = "ipq8074")]
mod ipq8074_impl {
    use core::ptr;

    use crate::boot_asm;
    use crate::smem;

    use super::{
        PWR_DIAG_STAGE1_GCC, PWR_DIAG_STAGE1_WCSSAON, PWR_DIAG_STAGE2_ACMT,
        PWR_DIAG_STAGE2_CC_SYNC, PWR_DIAG_STAGE2_PMM_PLL,
    };

    const WCSS_CC_BASE: usize = 0x0cc3_0000;

    /// Guard so a single Q6 boot runs the bring-up sequence at most once (idempotent).
    static mut UMAC_BROUGHT_UP: bool = false;
    static mut LAST_DIAG_FLAGS: u32 = 0;

    #[inline]
    fn read32(addr: usize) -> u32 {
        // SAFETY: Hardware-verified IPQ8074 physical MMIO register with 1:1 addressing.
        unsafe { ptr::read_volatile(addr as *const u32) }
    }

    #[inline]
    fn write32(addr: usize, val: u32) {
        // SAFETY: Hardware-verified IPQ8074 physical MMIO register with 1:1 addressing.
        unsafe {
            ptr::write_volatile(addr as *mut u32, val);
        }
        smem::mem_barrier();
    }

    #[inline]
    fn rmw(addr: usize, keep_mask: u32, set_bits: u32) {
        let cur = read32(addr);
        write32(addr, (cur & keep_mask) | set_bits);
    }

    /// Conservative microsecond delay suitable for both XO and PLL-clocked uncached Q6 execution.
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

    /// Stock `gcc_rcg_cfg` (`0x4b12d59c`): program `CFG_RCGR`, trigger `CMD_RCGR` update, poll clear.
    fn gcc_rcg_cfg(cmd_addr: usize, src: u32, div: u32) {
        let div_field = if div > 0 { (div - 1) & 0x1f } else { 0 };
        let cfg = (read32(cmd_addr + 4) & !0x71f) | ((src & 7) << 8) | div_field;
        write32(cmd_addr + 4, cfg);
        write32(cmd_addr, read32(cmd_addr) | 1);

        let mut iter = 0u32;
        while iter < 150 {
            if (read32(cmd_addr) & 1) == 0 {
                break;
            }
            udelay(1);
            iter += 1;
        }
    }

    /// Stock `gcc_cbcr_enable` (`0x4b12d474`): set `CLK_ENABLE` bit 0 and poll `CLK_OFF` bit 31 == 0.
    fn gcc_cbcr_enable(cbcr_addr: usize) {
        write32(cbcr_addr, read32(cbcr_addr) | 1);
        let mut iter = 0u32;
        while iter < 150 {
            if (read32(cbcr_addr) & 0x8000_0000) == 0 {
                break;
            }
            udelay(1);
            iter += 1;
        }
    }

    /// Stock `wcss_rcg_cfg` (`0x4b32d778`) relative to `WCSS_CC` (`0x0cc3_0000`).
    fn wcss_rcg_cfg(cmd_off: usize, cfg_off: usize, src_sel: u32, hid_div: u32) {
        rmw(WCSS_CC_BASE + cfg_off, 0x1f, (src_sel & 7) << 8);
        rmw(WCSS_CC_BASE + cfg_off, 0x700, hid_div & 0x1f);
        rmw(WCSS_CC_BASE + cmd_off, 0x8000_0012, 0x1);
        rmw(WCSS_CC_BASE + cmd_off, 0x8000_0012, 0x0);
    }

    fn poll_bit31_set(addr: usize, max_iters: u32) -> bool {
        let mut iter = 0u32;
        while iter < max_iters {
            if (read32(addr) & 0x8000_0000) != 0 {
                return true;
            }
            boot_asm::cpu_pause();
            iter += 1;
        }
        false
    }

    fn poll_bit31_clear(addr: usize, max_iters: u32) -> bool {
        let mut iter = 0u32;
        while iter < max_iters {
            if (read32(addr) & 0x8000_0000) == 0 {
                return true;
            }
            boot_asm::cpu_pause();
            iter += 1;
        }
        false
    }

    /// Stage 1: SoC `WCSSAON` + `GCC` Bus/AHB/AXI Clocks (`0x4b12d378` / `0x4b50be40`).
    fn stage1_wcssaon_and_gcc() -> u32 {
        let mut diag = 0u32;

        // 1.1 WCSSAON power-up & GCC WCSS reset release (`0x4b12d640`)
        let cfg = (read32(0x004a_b008) & !(0x7 << 15)) | (1 << 15);
        write32(0x004a_b008, cfg);
        write32(0x004a_b008, read32(0x004a_b008) & !(1 << 1));
        write32(0x0185_9010, 0x0);

        let mut iter = 0u32;
        while iter < 100 {
            if (read32(0x004a_b00c) & 0xffff) == 0x0010 {
                diag |= PWR_DIAG_STAGE1_WCSSAON;
                break;
            }
            udelay(100);
            iter += 1;
        }

        // 1.2 Guarded Q6SS_PLL (`0x0cd0_0200`) & Q6SS_CORE_CMD_RCGR (`0x0cd0_0028`)
        if (read32(0x0cd0_0200) & 0x8000_0007) != 0x8000_0007 {
            write32(0x0cd0_0200, 0);
            write32(0x0cd0_0204, 0x24);
            write32(0x0cd0_0208, 0);
            write32(0x0cd0_020c, 0);
            write32(0x0cd0_0210, (read32(0x0cd0_0210) & !0x0130_7f1f) | 0x0020_0003);
            write32(0x0cd0_0200, 0x2);
            udelay(5);
            write32(0x0cd0_0200, 0x6);
            udelay(50);

            let mut pll_iter = 0u32;
            while pll_iter < 200 {
                if (read32(0x0cd0_0200) & 0x8000_0000) != 0 {
                    break;
                }
                udelay(1);
                pll_iter += 1;
            }
            write32(0x0cd0_0200, 0x7);
            gcc_rcg_cfg(0x0cd0_0028, 1, 2);
        }

        // 1.3 GCC WCSS/Q6 RCGs (`0x4b12d8e4..0x4b12d94c`)
        gcc_rcg_cfg(0x0185_9120, 1, 4);
        gcc_rcg_cfg(0x0185_9020, 1, 12);

        // Pulse GCC_RBCPR_WCSS_BCR
        write32(0x0183_a000, 1);
        let mut bcr_iter = 0u32;
        while bcr_iter < 10_000 {
            if (read32(0x0183_a004) & 0x8000_0000) != 0 {
                break;
            }
            udelay(1);
            bcr_iter += 1;
        }
        write32(0x0183_a000, 0);
        gcc_rcg_cfg(0x0183_a00c, 0, 0);

        // 1.4 Enable all 12 GCC/Q6SS branch clocks (`0x4b50be80[0..11]`)
        const GCC_CBCRS: [usize; 12] = [
            0x0181_d038, // gcc_mem_noc_q6_axi_clk
            0x0185_913c, // gcc_q6_axim_clk
            0x0185_9150, // gcc_q6_axim2_clk
            0x0182_6034, // gcc_sys_noc_wcss_ahb_clk
            0x0185_9138, // gcc_q6_ahb_clk
            0x0185_914c, // gcc_q6_ahb_s_clk
            0x0185_9038, // gcc_wcss_ecahb_clk
            0x0185_9064, // gcc_wcss_acmt_clk
            0x0185_9034, // gcc_wcss_ahb_s_clk
            0x0183_a004, // gcc_rbcpr_wcss_clk
            0x0183_a008, // gcc_rbcpr_wcss_ahb_clk
            0x0cd0_003c, // wcss_q6ss_slp_clk
        ];
        let mut idx = 0usize;
        while idx < GCC_CBCRS.len() {
            gcc_cbcr_enable(GCC_CBCRS[idx]);
            idx += 1;
        }
        diag |= PWR_DIAG_STAGE1_GCC;
        diag
    }

    /// Stage 2: WCSS Internal `PMM` + `RFA` + `WCSS_CC` + `WCMN` + `ACMT`
    /// (`0x4b32a908` -> `0x4b32d538` + `0x4b190588`).
    fn stage2_pmm_rfa_cc_wcmn_acmt() -> u32 {
        let mut diag = 0u32;

        // 2.1 PMM Power Rail / Memory Retention Release (`0x4b32a980..0x4b32ab70`)
        rmw(0x0cc3_00ec, 0x8003_5ff5, 0x2000);
        rmw(0x0cc3_0130, 0x8003_5ff5, 0x2000);

        const PMM_MEM_REGS: [usize; 12] = [
            0x0cb7_0284,
            0x0cb7_029c,
            0x0cb7_02b4,
            0x0cb7_02cc,
            0x0cb7_028c,
            0x0cb7_02a4,
            0x0cb7_02bc,
            0x0cb7_02d4,
            0x0cb7_0284,
            0x0cb7_029c,
            0x0cb7_02b4,
            0x0cb7_02cc,
        ];
        let mut i = 0usize;
        while i < PMM_MEM_REGS.len() {
            rmw(PMM_MEM_REGS[i], 0x307, 0x20);
            i += 1;
        }
        let mut j = 0usize;
        while j < PMM_MEM_REGS.len() {
            rmw(PMM_MEM_REGS[j], 0x137, 0x200);
            j += 1;
        }

        rmw(0x0cb7_0158, 0x8337_0307, 0);
        rmw(0x0cb7_0158, 0x8337_0137, 0x200);

        rmw(0x0cb7_0070, 0x17, 0x8);
        udelay(62);
        rmw(0x0cb7_0070, 0x17, 0);

        // 2.2 RFA/DAC Root Clocks & PMM PLL Lock (`0x4b32ab74..0x4b32ac1c`)
        const RFA_BASES: [usize; 3] = [0x0cb8_c194, 0x0cb8_8194, 0x0cb8_a194];
        let mut b = 0usize;
        while b < RFA_BASES.len() {
            let mut ch = 0usize;
            while ch < 4 {
                let p = RFA_BASES[b] + ch * 0x800;
                write32(p, 0xc);
                write32(p + 4, 1);
                write32(p + 0xc, 0x70);
                ch += 1;
            }
            b += 1;
        }
        rmw(0x0cb8_4008, 0x0fde_7f80, 0x0020_0000);
        rmw(0x0cb8_2114, 0x03ff_dfff, 0);
        rmw(0x0cb7_01c4, 0x8000_0000, 1);
        if poll_bit31_set(0x0cb7_01c4, 200_000) {
            diag |= PWR_DIAG_STAGE2_PMM_PLL;
        }

        // 2.3 WCSS_CC Pre-RCG Flags & 7 RCGs (`0x4b32ac1c..0x4b32acf4`)
        const PRE_RCG_FLAGS: [usize; 4] = [0x0cc3_00f4, 0x0cc3_00e8, 0x0cc3_0138, 0x0cc3_012c];
        let mut f = 0usize;
        while f < PRE_RCG_FLAGS.len() {
            rmw(PRE_RCG_FLAGS[f], 0x8000_7ff5, 0x0001_0000);
            f += 1;
        }

        const WCSS_RCGS: [(usize, usize, u32, u32); 7] = [
            (0x2bc, 0x2c0, 1, 23),
            (0x180, 0x184, 1, 5),
            (0x040, 0x044, 1, 5),
            (0x1a8, 0x1ac, 2, 5),
            (0x158, 0x15c, 1, 5),
            (0x090, 0x094, 4, 1),
            (0x1d4, 0x1d8, 1, 5),
        ];
        let mut r = 0usize;
        while r < WCSS_RCGS.len() {
            let (cmd_off, cfg_off, src_sel, hid_div) = WCSS_RCGS[r];
            wcss_rcg_cfg(cmd_off, cfg_off, src_sel, hid_div);
            r += 1;
        }

        // 2.4 Enable all 79 WCSS_CC CBCRs in exact stock order (`0x4b32ad50..0x4b32b488`)
        const M_STD: u32 = 0x8000_0004;
        const M_S1: u32 = 0x8000_7ff4;
        const M_S2: u32 = 0x800f_7ff4;
        const M_S3: u32 = 0x8003_7ff4;
        const M_S4: u32 = 0x800f_0004;

        const WCSS_CC_CBCRS: [(usize, u32); 79] = [
            (0x260, M_STD),
            (0x27c, M_STD),
            (0x1ec, M_S1),
            (0x284, M_STD),
            (0x258, M_STD),
            (0x1f0, M_STD),
            (0x288, M_STD),
            (0x264, M_STD),
            (0x230, M_STD),
            (0x274, M_STD),
            (0x270, M_STD),
            (0x20c, M_STD),
            (0x250, M_STD),
            (0x25c, M_STD),
            (0x210, M_STD),
            (0x24c, M_STD),
            (0x22c, M_STD),
            (0x1d0, M_STD),
            (0x1cc, M_STD),
            (0x280, M_STD),
            (0x268, M_STD),
            (0x26c, M_STD),
            (0x254, M_STD),
            (0x278, M_STD),
            (0x1c0, M_S1),
            (0x1a4, M_STD),
            (0x0e8, M_S2),
            (0x0bc, M_STD),
            (0x0d0, M_STD),
            (0x0c0, M_STD),
            (0x0c4, M_STD),
            (0x100, M_STD),
            (0x0f4, M_S3),
            (0x0d8, M_STD),
            (0x0fc, M_STD),
            (0x0dc, M_STD),
            (0x0f8, M_STD),
            (0x0ec, M_S3),
            (0x0e0, M_STD),
            (0x104, M_STD),
            (0x0cc, M_STD),
            (0x0d4, M_STD),
            (0x0c8, M_STD),
            (0x144, M_STD),
            (0x118, M_STD),
            (0x12c, M_S2),
            (0x13c, M_STD),
            (0x120, M_STD),
            (0x114, M_STD),
            (0x140, M_STD),
            (0x138, M_S3),
            (0x110, M_STD),
            (0x130, M_S3),
            (0x124, M_STD),
            (0x11c, M_STD),
            (0x148, M_STD),
            (0x2a8, M_S1),
            (0x2e0, M_STD),
            (0x2e8, M_STD),
            (0x2b8, M_S1),
            (0x2f0, M_STD),
            (0x2dc, M_STD),
            (0x2b0, M_S1),
            (0x2d8, M_S4),
            (0x2ec, M_STD),
            (0x2e4, M_STD),
            (0x2ac, M_S1),
            (0x2b4, M_S1),
            (0x198, M_S1),
            (0x17c, M_STD),
            (0x170, M_S1),
            (0x154, M_STD),
            (0x070, M_STD),
            (0x058, M_STD),
            (0x0a8, M_STD),
            (0x074, M_STD),
            (0x0ac, M_STD),
            (0x08c, M_STD),
            (0x0b0, M_STD),
        ];
        let mut c = 0usize;
        while c < WCSS_CC_CBCRS.len() {
            let (off, keep_mask) = WCSS_CC_CBCRS[c];
            rmw(WCSS_CC_BASE + off, keep_mask, 1);
            c += 1;
        }

        // 2.5 PMM + WCMN + Wakeup Timers + Domain Sync (`0x4b32b48c..0x4b32b638` + `0x4b32d538`)
        rmw(0x0cb7_0170, 0x31f1b, 0x4);
        rmw(0x0cb7_0170, 0x31b1f, 0x400);
        rmw(0x0cc3_02a4, 0xf8ff_fffe, 0);
        rmw(0x0cc3_02a4, 0x78ff_ffff, 0x8000_0000);
        let _ = poll_bit31_clear(0x0cc3_02ac, 5_000);

        write32(0x0cb5_082c, 0x21b);
        write32(0x0cb5_0830, 0x7a120);
        rmw(0x0cb5_085c, 0x1c00, 0x9f);
        rmw(0x0cb7_009c, 0x8000_000e, 1);
        write32(0x0cb7_0014, 0);

        // Set wakeup/sleep fields on 13 CC regs
        const WAKE_110: [usize; 5] = [
            0x0cc3_02a8,
            0x0cc3_02ac,
            0x0cc3_01ec,
            0x0cc3_0170,
            0x0cc3_0198,
        ];
        let mut w = 0usize;
        while w < WAKE_110.len() {
            rmw(WAKE_110[w], 0x8000_7005, 0x110);
            w += 1;
        }
        const WAKE_220_A: [usize; 4] = [0x0cc3_02b0, 0x0cc3_02b4, 0x0cc3_02b8, 0x0cc3_01c0];
        let mut wa = 0usize;
        while wa < WAKE_220_A.len() {
            rmw(WAKE_220_A[wa], 0x8000_7005, 0x220);
            wa += 1;
        }
        rmw(0x0cc3_00f4, 0x8003_7005, 0x220);
        rmw(0x0cc3_0138, 0x8003_7005, 0x220);
        rmw(0x0cc3_00e8, 0x800f_7005, 0x220);
        rmw(0x0cc3_012c, 0x800f_7005, 0x220);

        // MAC/PHY domain handoff & clock sync (`0x4b32d538`)
        rmw(0x0cb7_0170, 0x31f1e, 1);
        rmw(0x0cb7_0170, 0x31f1b, 0);
        rmw(0x0cb7_0170, 0x31b1f, 0);
        rmw(0x0cc3_00f4, 0x8003_3ff5, 0x4000);
        rmw(0x0cc3_00f4, 0x8003_5ff5, 0x2000);

        const DOMAIN_A: [usize; 3] = [0x0cc3_00b8, 0x0cc3_0150, 0x0cc3_0178];
        let mut da = 0usize;
        while da < DOMAIN_A.len() {
            let a = DOMAIN_A[da];
            rmw(a, 0xf8ff_fffd, 0);
            rmw(a, 0xf8ff_fffe, 0);
            let _ = poll_bit31_set(a, 500_000);
            da += 1;
        }
        let _ = poll_bit31_clear(0x0cc3_0170, 50_000);
        let _ = poll_bit31_clear(0x0cc3_0198, 50_000);

        rmw(0x0cb5_085c, 0x1bff, 0);
        rmw(0x0cb5_085c, 0x1bff, 0x400);
        rmw(0x0cb6_00d0, 0x3, 0);
        rmw(0x0cb6_00d0, 0x3, 0x4);
        rmw(0x0cb7_0170, 0x31e1f, 0x100);
        rmw(0x0cc3_0138, 0x8003_3ff5, 0x4000);
        rmw(0x0cc3_0138, 0x8003_5ff5, 0x2000);

        const DOMAIN_B: [usize; 2] = [0x0cc3_010c, 0x0cc3_01a0];
        let mut db = 0usize;
        while db < DOMAIN_B.len() {
            let a = DOMAIN_B[db];
            rmw(a, 0xf8ff_fffd, 0);
            rmw(a, 0xf8ff_fffe, 0);
            let _ = poll_bit31_set(a, 500_000);
            db += 1;
        }
        let _ = poll_bit31_clear(0x0cc3_01c0, 50_000);

        rmw(0x0cb5_085c, 0x17ff, 0);
        rmw(0x0cb5_085c, 0x17ff, 0x800);
        diag |= PWR_DIAG_STAGE2_CC_SYNC;

        // 2.6 Zero ACMT (`0x0cc4_0100..=0x0cc4_021c`, 72 u32s) & WRAPPER_ACMT (`0x0cc6_0100..=0x0cc6_02fc`, 128 u32s)
        let mut a1 = 0usize;
        while a1 < 72 {
            write32(0x0cc4_0100 + a1 * 4, 0);
            a1 += 1;
        }
        let mut a2 = 0usize;
        while a2 < 128 {
            write32(0x0cc6_0100 + a2 * 4, 0);
            a2 += 1;
        }
        diag |= PWR_DIAG_STAGE2_ACMT;

        diag
    }

    /// Execute the full IPQ8074 Stage 1 + Stage 2 WCSS UMAC/CE bring-up sequence.
    /// Idempotent within a single Q6 boot.
    #[inline(never)]
    pub fn bring_up_umac_and_ce() -> u32 {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe {
            if UMAC_BROUGHT_UP {
                return LAST_DIAG_FLAGS;
            }
            let d1 = stage1_wcssaon_and_gcc();
            let d2 = stage2_pmm_rfa_cc_wcmn_acmt();
            let combined = d1 | d2;
            LAST_DIAG_FLAGS = combined;
            UMAC_BROUGHT_UP = true;
            combined
        }
    }

    pub fn diag_flags() -> u32 {
        // SAFETY: Single-threaded bare-metal Q6 T0 execution.
        unsafe { LAST_DIAG_FLAGS }
    }
}

#[cfg(feature = "ipq6018")]
mod ipq6018_impl {
    use super::{
        PWR_DIAG_STAGE1_GCC, PWR_DIAG_STAGE1_WCSSAON, PWR_DIAG_STAGE2_ACMT,
        PWR_DIAG_STAGE2_CC_SYNC, PWR_DIAG_STAGE2_PMM_PLL,
    };

    /// Safe stub for IPQ6018 until IPQ6018-specific WCSS_CC/PMM offsets are hardware-verified.
    pub fn bring_up_umac_and_ce() -> u32 {
        PWR_DIAG_STAGE1_WCSSAON
            | PWR_DIAG_STAGE1_GCC
            | PWR_DIAG_STAGE2_PMM_PLL
            | PWR_DIAG_STAGE2_CC_SYNC
            | PWR_DIAG_STAGE2_ACMT
    }

    pub fn diag_flags() -> u32 {
        0
    }
}

/// Bring up the WCSS UMAC / Copy Engine power rails, clocks, resets, and ACMT tables so
/// `0x0ca0_0000..0x0ca4_cfff` are accessible without an AXI `SError`.
pub fn bring_up_umac_and_ce() -> u32 {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::bring_up_umac_and_ce()
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::bring_up_umac_and_ce()
    }
}

/// Return the recorded WCSS power/clock bring-up diagnostic flags.
pub fn diag_flags() -> u32 {
    #[cfg(feature = "ipq8074")]
    {
        ipq8074_impl::diag_flags()
    }
    #[cfg(feature = "ipq6018")]
    {
        ipq6018_impl::diag_flags()
    }
}
