//! Bare-metal Qualcomm Hexagon QDSP6v55 Event Vector Base (EVB) and CRT0 boot assembly.
//!
//! Layout matches real Qualcomm `q6_fw` images on IPQ8074 (`0x4b10_0000`) and IPQ6018 (`0x4ac0_0000`):
//! - `_evb_start`: 16-entry Hexagon EVB jump table starting with the Reset vector at offset `+0x00`.
//! - `_q6_reset`: Initializes stack pointer `r29` (`sp`) to `_stack_top`, clears frame pointer
//!   `r30` (`fp`), zeroes `.bss` (`__bss_start`..`__bss_end`) in 32-bit words, and invokes
//!   `rust_q6_main`.
//! - `_q6_trap_loop`: Safe spin loop for unexpected exceptions or traps.

use core::arch::global_asm;

global_asm!(
    r#"
    .section .text.evb,"ax",@progbits
    .p2align 12
    .globl _evb_start
    .type _evb_start, @function
_evb_start:
    /* Vector 0 (+0x00): Reset */
    {{
        jump _q6_reset
    }}
    /* Vector 1 (+0x04): NMI */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 2 (+0x08): Error */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 3 (+0x0C): Reserved */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 4 (+0x10): TLB Miss X (Instruction Fetch) */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 5 (+0x14): Reserved */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 6 (+0x18): TLB Miss RW (Data Load/Store) */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 7 (+0x1C): Reserved */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 8 (+0x20): Trap0 */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 9 (+0x24): Trap1 */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 10 (+0x28): Reserved */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 11 (+0x2C): Floating-Point Exception */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 12 (+0x30): Reserved */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 13 (+0x34): Reserved */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 14 (+0x38): Reserved */
    {{
        jump _q6_trap_loop
    }}
    /* Vector 15 (+0x3C): Interrupt */
    {{
        jump _q6_trap_loop
    }}
    .size _evb_start, . - _evb_start

    .p2align 4
    .globl _q6_reset
    .type _q6_reset, @function
_q6_reset:
    /* Match stock QDSP6v55 reset hygiene: supervisor mode, interrupts/MMU/caches off,
     * and invalidate stale L1D/L1I tags before touching DDR or SMEM. */
    {{
        r0 = #0
    }}
    {{
        ssr = r0
        r0 = #0x28
    }}
    {{
        syscfg = r0
    }}
    {{
        dckill
    }}
    {{
        ickill
    }}
    {{
        isync
    }}
    /* Load Hexagon stack pointer (r29 / sp) and clear frame pointer (r30 / fp) */
    {{
        r29 = ##_stack_top
        r30 = #0
    }}
    /* Load __bss_start and __bss_end into r0 / r1 (one constant extender per packet) */
    {{
        r0 = ##__bss_start
    }}
    {{
        r1 = ##__bss_end
    }}
    {{
        r2 = #0
    }}
.Lbss_zero_loop:
    {{
        p0 = cmp.gtu(r1, r0)
    }}
    {{
        if (!p0) jump .Lbss_zero_done
    }}
    {{
        memw(r0++#4) = r2
        jump .Lbss_zero_loop
    }}
.Lbss_zero_done:
    /* Hand off control to bare-metal Rust firmware entry point */
    {{
        call rust_q6_main
    }}
    .size _q6_reset, . - _q6_reset

    .p2align 4
    .globl _q6_trap_loop
    .type _q6_trap_loop, @function
_q6_trap_loop:
    {{
        nop
    }}
    {{
        jump _q6_trap_loop
    }}
    .size _q6_trap_loop, . - _q6_trap_loop
    "#
);

/// Execute a lightweight Hexagon idle/nop step inside polling and fault loops.
#[inline(always)]
pub fn cpu_pause() {
    #[cfg(target_arch = "hexagon")]
    {
        // SAFETY: `nop` has no architectural side effects on Hexagon QDSP6v55.
        unsafe {
            core::arch::asm!("nop", options(nomem, nostack, preserves_flags));
        }
    }
    #[cfg(not(target_arch = "hexagon"))]
    {
        core::hint::spin_loop();
    }
}
