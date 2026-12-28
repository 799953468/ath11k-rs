//! Volatile MMIO drivers for ARM Cortex-M3 SysTick, NVIC, and System Control Block (SCB).
//!
//! Register addresses follow the ARMv7-M Architecture Reference Manual:
//! - SysTick base: `0xE000_E010`
//! - NVIC base:    `0xE000_E100` (240 external IRQs, 8 x 32-bit register banks)
//! - SCB base:     `0xE000_ED00`

use core::arch::asm;
use core::ptr::{read_volatile, write_volatile};

/// Cortex-M3 Private Peripheral Bus (PPB) start address.
pub const PPB_BASE: u32 = 0xE000_E000;
/// Cortex-M3 PPB end address (exclusive) allowed for diagnostic reads.
pub const PPB_END: u32 = 0xE000_F000;

/// SysTick Control and Status Register (`SYST_CSR`).
pub const SYST_CSR_ADDR: u32 = 0xE000_E010;
/// SysTick Reload Value Register (`SYST_RVR`).
pub const SYST_RVR_ADDR: u32 = 0xE000_E014;
/// SysTick Current Value Register (`SYST_CVR`).
pub const SYST_CVR_ADDR: u32 = 0xE000_E018;
/// SysTick Calibration Value Register (`SYST_CALIB`).
#[allow(dead_code)]
pub const SYST_CALIB_ADDR: u32 = 0xE000_E01C;

/// `SYST_CSR` bit 0: Counter enable.
pub const SYST_CSR_ENABLE: u32 = 1 << 0;
/// `SYST_CSR` bit 1: Exception request enable (`SysTick_Handler`).
pub const SYST_CSR_TICKINT: u32 = 1 << 1;
/// `SYST_CSR` bit 2: Clock source (`1` = processor clock).
pub const SYST_CSR_CLKSOURCE: u32 = 1 << 2;
/// `SYST_CSR` bit 16: Counter wrapped to zero since last read.
#[allow(dead_code)]
pub const SYST_CSR_COUNTFLAG: u32 = 1 << 16;

/// Valid 24-bit reload mask for `SYST_RVR`.
pub const SYST_RVR_MASK: u32 = 0x00FF_FFFF;
/// Default 24-bit SysTick reload value matching real Qualcomm `m3_fw.b02`.
pub const DEFAULT_RELOAD_VALUE: u32 = 0x00FF_FFFF;
/// Minimum allowed reload value via IPC to prevent interrupt storms.
pub const MIN_RELOAD_VALUE: u32 = 0x0000_0064;

/// NVIC Interrupt Set-Enable Registers (`ISER0..ISER7`).
pub const NVIC_ISER_BASE: u32 = 0xE000_E100;
/// NVIC Interrupt Clear-Enable Registers (`ICER0..ICER7`).
pub const NVIC_ICER_BASE: u32 = 0xE000_E180;
/// NVIC Interrupt Set-Pending Registers (`ISPR0..ISPR7`).
#[allow(dead_code)]
pub const NVIC_ISPR_BASE: u32 = 0xE000_E200;
/// NVIC Interrupt Clear-Pending Registers (`ICPR0..ICPR7`).
pub const NVIC_ICPR_BASE: u32 = 0xE000_E280;
/// Maximum number of Cortex-M3 external NVIC interrupts supported by IPQ8074 PCSS.
pub const MAX_EXTERNAL_IRQS: u32 = 240;

/// SCB CPUID Base Register.
pub const SCB_CPUID_ADDR: u32 = 0xE000_ED00;
/// SCB Interrupt Control and State Register.
pub const SCB_ICSR_ADDR: u32 = 0xE000_ED04;
/// SCB Vector Table Offset Register.
pub const SCB_VTOR_ADDR: u32 = 0xE000_ED08;
/// SCB Application Interrupt and Reset Control Register.
#[allow(dead_code)]
pub const SCB_AIRCR_ADDR: u32 = 0xE000_ED0C;
/// SCB System Control Register.
#[allow(dead_code)]
pub const SCB_SCR_ADDR: u32 = 0xE000_ED10;
/// SCB Configuration and Control Register.
#[allow(dead_code)]
pub const SCB_CCR_ADDR: u32 = 0xE000_ED14;
/// SCB System Handler Priority Register 3 (PendSV / SysTick).
#[allow(dead_code)]
pub const SCB_SHPR3_ADDR: u32 = 0xE000_ED20;
/// SCB System Handler Control and State Register.
#[allow(dead_code)]
pub const SCB_SHCSR_ADDR: u32 = 0xE000_ED24;
/// SCB Configurable Fault Status Register (MMFSR/BFSR/UFSR).
pub const SCB_CFSR_ADDR: u32 = 0xE000_ED28;
/// SCB HardFault Status Register.
pub const SCB_HFSR_ADDR: u32 = 0xE000_ED2C;
/// SCB Debug Fault Status Register.
#[allow(dead_code)]
pub const SCB_DFSR_ADDR: u32 = 0xE000_ED30;
/// SCB MemManage Fault Address Register.
pub const SCB_MMFAR_ADDR: u32 = 0xE000_ED34;
/// SCB BusFault Address Register.
pub const SCB_BFAR_ADDR: u32 = 0xE000_ED38;

/// Mask for `SCB_ICSR.VECTACTIVE` (bits `[8:0]`).
const SCB_ICSR_VECTACTIVE_MASK: u32 = 0x0000_01FF;
/// Bit 28 of `SCB_ICSR`: Set PendSV pending.
#[allow(dead_code)]
const SCB_ICSR_PENDSVSET: u32 = 1 << 28;

/// Captured Cortex-M3 fault status registers from SCB.
#[derive(Copy, Clone)]
#[repr(C)]
pub struct ScbFaultRegs {
    pub cfsr: u32,
    pub hfsr: u32,
    pub mmfar: u32,
    pub bfar: u32,
}

/// Snapshot of core SCB and SysTick registers for diagnostics (`CMD_DUMP_REGS`).
#[derive(Copy, Clone)]
#[repr(C)]
pub struct CoreRegSnapshot {
    pub cpuid: u32,
    pub icsr: u32,
    pub vtor: u32,
    pub cfsr: u32,
    pub hfsr: u32,
    pub syst_csr: u32,
    pub syst_rvr: u32,
    pub syst_cvr: u32,
}

/// Volatile MMIO accessor for ARM Cortex-M3 SysTick (`0xE000_E010`).
pub struct SysTick;

impl SysTick {
    /// Perform the exact initial SysTick hardware setup observed at `0x0400` in real
    /// Qualcomm `m3_fw.b02`:
    /// 1. Disable SysTick (`CSR = 0`)
    /// 2. Load 24-bit max reload value (`RVR = 0x00FF_FFFF`)
    /// 3. Clear current counter (`CVR = 0`)
    /// 4. Enable with processor clock (`CSR = ENABLE | CLKSOURCE = 0x5`)
    #[inline(always)]
    pub fn init_hw_default() {
        unsafe {
            write_mmio(SYST_CSR_ADDR, 0);
            write_mmio(SYST_RVR_ADDR, DEFAULT_RELOAD_VALUE);
            write_mmio(SYST_CVR_ADDR, 0);
            write_mmio(SYST_CSR_ADDR, SYST_CSR_ENABLE | SYST_CSR_CLKSOURCE);
        }
    }

    /// Reconfigure SysTick reload value and interrupt enable state.
    ///
    /// Returns the actual 24-bit reload value written to `SYST_RVR`.
    pub fn configure(reload_value: u32, enable_interrupt: bool) -> u32 {
        let clamped = clamp_reload(reload_value);
        let mut csr = SYST_CSR_ENABLE | SYST_CSR_CLKSOURCE;
        if enable_interrupt {
            csr |= SYST_CSR_TICKINT;
        }

        unsafe {
            write_mmio(SYST_CSR_ADDR, 0);
            write_mmio(SYST_RVR_ADDR, clamped);
            write_mmio(SYST_CVR_ADDR, 0);
            write_mmio(SYST_CSR_ADDR, csr);
        }

        clamped
    }

    /// Read `SYST_CSR`.
    #[inline]
    pub fn read_csr() -> u32 {
        unsafe { read_mmio(SYST_CSR_ADDR) }
    }

    /// Read `SYST_RVR`.
    #[inline]
    pub fn read_rvr() -> u32 {
        unsafe { read_mmio(SYST_RVR_ADDR) & SYST_RVR_MASK }
    }

    /// Read `SYST_CVR`.
    #[inline]
    pub fn read_cvr() -> u32 {
        unsafe { read_mmio(SYST_CVR_ADDR) & SYST_RVR_MASK }
    }

    /// Read `SYST_CALIB`.
    #[allow(dead_code)]
    #[inline]
    pub fn read_calib() -> u32 {
        unsafe { read_mmio(SYST_CALIB_ADDR) }
    }

    /// Check whether `SYST_CSR.COUNTFLAG` is set.
    #[allow(dead_code)]
    #[inline]
    pub fn has_wrapped() -> bool {
        (Self::read_csr() & SYST_CSR_COUNTFLAG) != 0
    }
}

/// Volatile MMIO accessor for ARM Cortex-M3 NVIC (`0xE000_E100..0xE000_E29C`).
pub struct Nvic;

impl Nvic {
    /// Set the encoded NVIC priority. Smaller values preempt larger values.
    #[cfg(feature = "ota_tx_1chain")]
    pub fn set_priority(irq: u32, priority: u8) {
        const NVIC_IPR_BASE: u32 = 0xE000_E400;
        if irq < MAX_EXTERNAL_IRQS {
            // SAFETY: each external interrupt has one byte in IPR.
            unsafe {
                write_volatile((NVIC_IPR_BASE + irq) as *mut u8, priority);
            }
        }
    }
    /// Enable an external NVIC interrupt (`irq` in `0..240`).
    #[inline]
    pub fn enable_irq(irq: u32) {
        if irq >= MAX_EXTERNAL_IRQS {
            return;
        }
        let bank = (irq >> 5).wrapping_mul(4);
        let bit = 1u32 << (irq & 0x1F);
        unsafe {
            write_mmio(NVIC_ISER_BASE.wrapping_add(bank), bit);
        }
    }

    /// Disable an external NVIC interrupt (`irq` in `0..240`).
    #[allow(dead_code)]
    #[inline]
    pub fn disable_irq(irq: u32) {
        if irq >= MAX_EXTERNAL_IRQS {
            return;
        }
        let bank = (irq >> 5).wrapping_mul(4);
        let bit = 1u32 << (irq & 0x1F);
        unsafe {
            write_mmio(NVIC_ICER_BASE.wrapping_add(bank), bit);
        }
    }

    /// Clear a pending external NVIC interrupt (`irq` in `0..240`).
    #[inline]
    pub fn clear_pending_irq(irq: u32) {
        if irq >= MAX_EXTERNAL_IRQS {
            return;
        }
        let bank = (irq >> 5).wrapping_mul(4);
        let bit = 1u32 << (irq & 0x1F);
        unsafe {
            write_mmio(NVIC_ICPR_BASE.wrapping_add(bank), bit);
        }
    }

    /// Set a pending external NVIC interrupt (`irq` in `0..240`).
    #[allow(dead_code)]
    #[inline]
    pub fn set_pending_irq(irq: u32) {
        if irq >= MAX_EXTERNAL_IRQS {
            return;
        }
        let bank = (irq >> 5).wrapping_mul(4);
        let bit = 1u32 << (irq & 0x1F);
        unsafe {
            write_mmio(NVIC_ISPR_BASE.wrapping_add(bank), bit);
        }
    }

    /// Clear all pending external NVIC interrupts across banks `0..7`.
    #[allow(dead_code)]
    pub fn clear_all_pending() {
        let mut bank: u32 = 0;
        while bank < 8 {
            unsafe {
                write_mmio(
                    NVIC_ICPR_BASE.wrapping_add(bank.wrapping_mul(4)),
                    0xFFFF_FFFF,
                );
            }
            bank += 1;
        }
    }
}

/// Volatile MMIO accessor for ARM Cortex-M3 System Control Block (`0xE000_ED00`).
pub struct Scb;

impl Scb {
    /// Read `SCB_CPUID`.
    #[inline]
    pub fn read_cpuid() -> u32 {
        unsafe { read_mmio(SCB_CPUID_ADDR) }
    }

    /// Read `SCB_ICSR`.
    #[inline]
    pub fn read_icsr() -> u32 {
        unsafe { read_mmio(SCB_ICSR_ADDR) }
    }

    /// Trigger a `PendSV` exception via `SCB_ICSR.PENDSVSET`.
    #[allow(dead_code)]
    #[inline]
    pub fn pend_pendsv() {
        unsafe {
            write_mmio(SCB_ICSR_ADDR, SCB_ICSR_PENDSVSET);
        }
    }

    /// Return currently active exception number (`SCB_ICSR.VECTACTIVE`).
    #[inline]
    pub fn active_exception_number() -> u32 {
        Self::read_icsr() & SCB_ICSR_VECTACTIVE_MASK
    }

    /// Read `SCB_VTOR`.
    #[inline]
    pub fn read_vtor() -> u32 {
        unsafe { read_mmio(SCB_VTOR_ADDR) }
    }

    /// Set `SCB_VTOR` (vector table base address) with memory barriers.
    #[inline]
    pub fn set_vtor(vector_table_addr: u32) {
        dsb();
        unsafe {
            write_mmio(SCB_VTOR_ADDR, vector_table_addr);
        }
        dsb();
        isb();
    }

    /// Read `SCB_CFSR`.
    #[inline]
    pub fn read_cfsr() -> u32 {
        unsafe { read_mmio(SCB_CFSR_ADDR) }
    }

    /// Read `SCB_HFSR`.
    #[inline]
    pub fn read_hfsr() -> u32 {
        unsafe { read_mmio(SCB_HFSR_ADDR) }
    }

    /// Read `SCB_MMFAR`.
    #[inline]
    pub fn read_mmfar() -> u32 {
        unsafe { read_mmio(SCB_MMFAR_ADDR) }
    }

    /// Read `SCB_BFAR`.
    #[inline]
    pub fn read_bfar() -> u32 {
        unsafe { read_mmio(SCB_BFAR_ADDR) }
    }

    /// Capture all Cortex-M3 fault status and address registers.
    pub fn capture_fault_regs() -> ScbFaultRegs {
        ScbFaultRegs {
            cfsr: Self::read_cfsr(),
            hfsr: Self::read_hfsr(),
            mmfar: Self::read_mmfar(),
            bfar: Self::read_bfar(),
        }
    }

    /// Capture a combined SCB + SysTick diagnostic register snapshot.
    pub fn snapshot_core_regs() -> CoreRegSnapshot {
        CoreRegSnapshot {
            cpuid: Self::read_cpuid(),
            icsr: Self::read_icsr(),
            vtor: Self::read_vtor(),
            cfsr: Self::read_cfsr(),
            hfsr: Self::read_hfsr(),
            syst_csr: SysTick::read_csr(),
            syst_rvr: SysTick::read_rvr(),
            syst_cvr: SysTick::read_cvr(),
        }
    }
}

/// Clamp a requested reload value into `[MIN_RELOAD_VALUE, SYST_RVR_MASK]`.
#[inline]
pub fn clamp_reload(reload_value: u32) -> u32 {
    let masked = reload_value & SYST_RVR_MASK;
    if masked < MIN_RELOAD_VALUE {
        MIN_RELOAD_VALUE
    } else {
        masked
    }
}

/// Read the Cortex-M3 `IPSR` (Interrupt Program Status Register).
#[inline(always)]
pub fn read_ipsr() -> u32 {
    let val: u32;
    unsafe {
        asm!("mrs {}, ipsr", out(reg) val, options(nomem, nostack, preserves_flags));
    }
    val
}

/// Read a 32-bit hardware MMIO register.
#[inline(always)]
pub unsafe fn read_mmio(addr: u32) -> u32 {
    read_volatile(addr as *const u32)
}

/// Write a 32-bit hardware MMIO register.
#[inline(always)]
pub unsafe fn write_mmio(addr: u32, value: u32) {
    write_volatile(addr as *mut u32, value);
}

/// Data Synchronization Barrier (`dsb sy`).
#[inline(always)]
pub fn dsb() {
    unsafe {
        asm!("dsb sy", options(nostack, preserves_flags));
    }
}

/// Instruction Synchronization Barrier (`isb sy`).
#[inline(always)]
pub fn isb() {
    unsafe {
        asm!("isb sy", options(nostack, preserves_flags));
    }
}

/// Wait For Interrupt (`wfi`) low-power sleep instruction.
#[inline(always)]
pub fn wfi() {
    unsafe {
        asm!("wfi", options(nomem, nostack, preserves_flags));
    }
}

/// Enable configurable interrupts (`cpsie i`).
#[inline(always)]
pub fn enable_irqs() {
    unsafe {
        asm!("cpsie i", options(nomem, nostack, preserves_flags));
    }
}

/// Disable configurable interrupts (`cpsid i`).
#[inline(always)]
pub fn disable_irqs() {
    unsafe {
        asm!("cpsid i", options(nomem, nostack, preserves_flags));
    }
}

/// Set Cortex-M3 `BASEPRI` mask (`0` = unmask all; `0x80` = mask priority `>= 0x80` RX IRQs
/// while keeping priority `0x00` TX IRQs unblocked for real-time 4 us symbol deadlines).
#[inline(always)]
#[allow(dead_code)]
pub fn set_basepri(prio: u8) {
    unsafe {
        asm!(
            "msr basepri, {0}",
            "isb sy",
            in(reg) u32::from(prio),
            options(nomem, nostack, preserves_flags),
        );
    }
}
