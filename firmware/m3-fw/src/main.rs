//! Bare-metal ARM Cortex-M3 (`thumbv7m-none-eabi`) Qualcomm-PCSS-compatible PHY Baseband
//! Firmware for Qualcomm IPQ8074 (hw2.0) and IPQ6018 (hw1.0) ath11k Wi-Fi subsystems.
//!
//! Binary layout mirrors real Qualcomm `m3_fw.elf` (`docs/ipq8074-m3-pcss-re.md`):
//! - `0x0000_0000..0x0000_0400`: Full 256-entry Cortex-M3 vector table (16 sys + 240 NVIC IRQs)
//! - `0x0000_0400..0x0000_0480`: Compact `.text.reset` trampoline (`e_entry = 0x0000_0401`)
//! - `0x0000_0480..0x0000_0A00`: `.pcss_pdmem_hdr` Qualcomm Shared Virtual Registers (`NOLOAD`)
//! - `0x0000_0A00..`:            `.text`, `.rodata` (`QC_IMAGE_VERSION_STRING`), `.data`, `.bss`
//! - `0x0003_F3F0` / `0x0003_73F0`: `.pcss_rf_clk_flag` (`rfClkSwitch.c` ready word)
//! - `0x0004_1000` / `0x0003_8000`: `.m3_mailbox` Rust `"M3RS"` telemetry & IPC block
//! - `0x0004_EEE0` / `0x0004_6EE0`: `.pcss_ipc_arena` 2 KiB Qualcomm 12-Ring IPC Directory
//! - `0x0004_F6E0` / `0x0004_76E0`: `.pcss_fw_footer` Qualcomm Build Info & Capabilities Footer

#![no_std]
#![no_main]

#[cfg(all(feature = "ipq8074", feature = "ipq6018"))]
compile_error!("Enable only one target feature: `ipq8074` or `ipq6018`.");

#[cfg(not(any(feature = "ipq8074", feature = "ipq6018")))]
compile_error!("Enable one target feature: `ipq8074` or `ipq6018`.");

mod ipc;
mod pcss_baseband;
mod pcss_ipc;
mod systick;
mod version;

use core::arch::naked_asm;
use core::panic::PanicInfo;
use core::ptr::{addr_of, addr_of_mut, read_volatile, write_volatile};

use crate::ipc::{BootStage, FaultCode};
use crate::systick::{Nvic, Scb, SysTick, DEFAULT_RELOAD_VALUE};

extern "C" {
    static mut __sdata: u32;
    static mut __edata: u32;
    static __sidata: u32;
    static mut __sbss: u32;
    static mut __ebss: u32;
}

/// Entry in the ARMv7-M hardware vector table.
#[repr(C)]
#[derive(Copy, Clone)]
pub union VectorEntry {
    pub stack_ptr: u32,
    pub reset: unsafe extern "C" fn() -> !,
    pub handler: unsafe extern "C" fn(),
    pub reserved: u32,
}

// SAFETY: Vector table entries are immutable link-time constants placed in SRAM.
unsafe impl Sync for VectorEntry {}

/// Construct the full 256-entry (1024-byte) Cortex-M3 hardware vector table wiring
/// exact Qualcomm IPQ8074 PCSS NVIC IRQ ranges (`docs/ipq8074-m3-pcss-re.md` Section 4.4).
const fn build_vector_table() -> [VectorEntry; 256] {
    let mut table = [VectorEntry {
        handler: DefaultIrqHandler,
    }; 256];

    // System Exceptions (vectors 0..15)
    table[0] = VectorEntry {
        stack_ptr: version::INITIAL_SP,
    };
    table[1] = VectorEntry {
        reset: Reset_Handler,
    };
    table[2] = VectorEntry {
        handler: NMI_Handler,
    };
    table[3] = VectorEntry {
        handler: HardFault_Handler,
    };
    table[4] = VectorEntry {
        handler: MemManage_Handler,
    };
    table[5] = VectorEntry {
        handler: BusFault_Handler,
    };
    table[6] = VectorEntry {
        handler: UsageFault_Handler,
    };
    table[7] = VectorEntry { reserved: 0 };
    table[8] = VectorEntry { reserved: 0 };
    table[9] = VectorEntry { reserved: 0 };
    table[10] = VectorEntry { reserved: 0 };
    table[11] = VectorEntry {
        handler: SVCall_Handler,
    };
    table[12] = VectorEntry {
        handler: DebugMon_Handler,
    };
    table[13] = VectorEntry { reserved: 0 };
    table[14] = VectorEntry {
        handler: PendSV_Handler,
    };
    table[15] = VectorEntry {
        handler: SysTick_Handler,
    };

    // External NVIC IRQs 0..239 -> Vector Table slots 16..255 (`slot = 16 + irq`)
    let mut irq: usize = 0;
    while irq < 240 {
        let handler: unsafe extern "C" fn() = match irq {
            0..=15 | 153..=160 => PhyRf_IrqHandler,
            24..=39 | 161..=168 | 228..=230 => RxTdDfs_IrqHandler,
            40..=55 => TxTd_IrqHandler,
            56..=71 | 169..=176 => DemFront_IrqHandler,
            88..=119 | 177..=184 => Robe_IrqHandler,
            120..=151 | 185..=199 | 227 => TxFd_IrqHandler,
            152 => TxFdMacTlv_IrqHandler,
            201 => Q6PerformPhyOff_IrqHandler,
            203 => Q6IpcRing_IrqHandler,
            205 => Q6IpcAux_IrqHandler,
            211 | 212 => NocErr_IrqHandler,
            214 | 215 => DualTimer_IrqHandler,
            _ => DefaultIrqHandler,
        };

        table[16 + irq] = VectorEntry { handler };
        irq += 1;
    }

    table
}

/// ARM Cortex-M3 hardware vector table at `0x0000_0000` (256 entries = `0x400` bytes).
#[used]
#[no_mangle]
#[link_section = ".vector_table"]
pub static VECTOR_TABLE: [VectorEntry; 256] = build_vector_table();

/// Compact Cortex-M3 Reset trampoline placed at exact `0x0000_0400` (`e_entry = 0x0000_0401`).
///
/// Branches immediately into `_m3_reset_body` located after `0x0000_0A00` so the
/// Qualcomm Shared PDMEM Header occupies `0x0000_0480..0x0000_0A00` undisturbed.
///
/// # Safety
/// Must only be invoked by the ARM Cortex-M3 hardware reset vector with a valid
/// Main Stack Pointer initialized from `VECTOR_TABLE[0]`.
#[unsafe(naked)]
#[no_mangle]
#[link_section = ".text.reset"]
pub unsafe extern "C" fn Reset_Handler() -> ! {
    naked_asm!("b _m3_reset_body");
}

/// Full Cortex-M3 reset body placed in `.text` (`>= 0x0000_0A00`).
///
/// # Safety
/// Invoked exclusively by `Reset_Handler` immediately after hardware reset.
#[no_mangle]
#[inline(never)]
pub unsafe extern "C" fn _m3_reset_body() -> ! {
    // Keep interrupts masked during early SRAM and peripheral bring-up.
    systick::disable_irqs();

    // Perform initial Cortex-M3 SysTick hardware init matching real `m3_fw.b02`.
    SysTick::init_hw_default();

    // Point VTOR at SRAM base `0x0000_0000`.
    Scb::set_vtor(0x0000_0000);

    // Copy `.data` if LMA differs from VMA (no-op when loaded directly in SRAM).
    init_data_section();

    // Zero `.bss` section.
    zero_bss_section();

    // Initialize fixed-address `.m3_mailbox` Rust telemetry & IPC control block.
    ipc::init_mailbox(BootStage::BssCleared);

    // Probe local PHY PCSS/Baseband hardware safely (`0x0008_3038`, `0x0008_0070`).
    pcss_baseband::init_baseband_hw();

    // Initialize Qualcomm PDMEM header (`0x0480..0x0A00`) & 12-ring IPC arena (`0x4EEE0`/`0x46EE0`),
    // preserving Q6 `phyM3Ini()` VRs and applying initial `PHYON`.
    pcss_ipc::init_pcss_pdmem_and_rings();

    // Enable SysTick periodic interrupt for heartbeat and telemetry ticks.
    let _ = SysTick::configure(DEFAULT_RELOAD_VALUE, true);
    ipc::set_boot_stage(BootStage::SysTickReady);

    // Ensure embedded version & Qualcomm footer symbols stay referenced.
    let _ = version::MAILBOX_BASE_ADDR;
    let _ = version::PCSS_RF_CLK_FLAG_ADDR;
    let _ = addr_of!(pcss_ipc::PCSS_FW_FOOTER);
    let _ = pcss_ipc::PCSS_IPC_ARENA.base_addr();
    ipc::set_boot_stage(BootStage::MailboxReady);

    // Clear pending flags and enable Qualcomm Q6<->M3 doorbell & core PCSS NVIC IRQs.
    enable_pcss_nvic_irqs();

    // Assert Qualcomm boot-alive (`PDMEM + 0x0488 |= 0x01`) & RF clock-switch (`0x3F3F0 = 1`) handshakes!
    pcss_ipc::mark_boot_complete();

    // Transition to live running state and unmask interrupts.
    ipc::set_boot_stage(BootStage::Running);
    systick::enable_irqs();

    // Cooperative interrupt-driven main loop:
    // Drain Qualcomm PCSS IPC (Ring 0/1, PerformPhyOff, VREG phyOff), armed MAC-to-PHY TXFD
    // TLV FIFO (`0x0011_92C0`), and Rust M3_MAILBOX; sleep cleanly on `wfi` whenever idle.
    loop {
        pcss_baseband::note_main_loop_progress();
        let pcss_work = pcss_ipc::poll_and_service_pcss_ipc();
        let tlv_res = pcss_baseband::drain_mactx_tlv_fifo(pcss_ipc::is_coupled_secondary(), false);
        if let Some(is_on) = tlv_res.last_phy_state {
            pcss_ipc::set_op_params_phy_state(is_on, !is_on);
        }
        let mb_work = ipc::poll_and_process_commands();
        if pcss_work == 0 && tlv_res.processed == 0 && mb_work == 0 {
            systick::wfi();
        }
    }
}

/// Enable Q6 -> M3 IPC doorbell IRQs (`201`, `203`, `205`), NOC error IRQs (`211`, `212`),
/// PCSS DualTimer IRQs (`214`, `215`), and the proven `#204`/`0.4rx8` primary PHY baseband lines.
fn enable_pcss_nvic_irqs() {
    let irqs: [u32; 13] = [
        201, // Q6 -> M3 PerformPhyOff doorbell (PCSS+0x24 bit 0)
        203, // Q6 -> M3 IPC Ring doorbell (PCSS+0x24 bit 2)
        205, // Q6 -> M3 Aux doorbell (PCSS+0x24 bit 4)
        211, // WCSS PHY NOC error 0
        212, // WCSS PHY NOC error 1
        214, // PCSS DualTimer0
        215, // PCSS DualTimer1
        24,  // RXTD primary
        40,  // TXTD primary
        50,  // TXTD completion / underrun
        56,  // DEMFRONT primary
        104, // ROBE primary
        120, // TXFD primary
    ];

    let mut idx: usize = 0;
    while idx < irqs.len() {
        Nvic::clear_pending_irq(irqs[idx]);
        Nvic::enable_irq(irqs[idx]);
        idx += 1;
    }
}

/// Copy `.data` from `__sidata` into `__sdata..__edata` if relocated.
#[inline(never)]
unsafe fn init_data_section() {
    let mut src = addr_of!(__sidata);
    let mut dst = addr_of_mut!(__sdata);
    let end = addr_of_mut!(__edata);

    if core::ptr::eq(src, dst) {
        return;
    }

    while (dst as usize) < (end as usize) {
        let word = read_volatile(src);
        write_volatile(dst, word);
        src = src.add(1);
        dst = dst.add(1);
    }
}

/// Zero all 32-bit words in `__sbss..__ebss`.
#[inline(never)]
unsafe fn zero_bss_section() {
    let mut ptr = addr_of_mut!(__sbss);
    let end = addr_of_mut!(__ebss);

    while (ptr as usize) < (end as usize) {
        write_volatile(ptr, 0);
        ptr = ptr.add(1);
    }
}

// ============================================================================
// System Exception Handlers (Vectors 2..15)
// ============================================================================

/// Non-Maskable Interrupt handler.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn NMI_Handler() {
    let active = Scb::active_exception_number();
    ipc::record_nmi(active);
}

/// HardFault exception handler: captures SCB fault registers, notifies Q6, and halts safely.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn HardFault_Handler() {
    halt_with_fault(FaultCode::HardFault);
}

/// MemManage exception handler.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn MemManage_Handler() {
    halt_with_fault(FaultCode::MemManage);
}

/// BusFault exception handler.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn BusFault_Handler() {
    halt_with_fault(FaultCode::BusFault);
}

/// UsageFault exception handler.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn UsageFault_Handler() {
    halt_with_fault(FaultCode::UsageFault);
}

/// Supervisor Call handler.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn SVCall_Handler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
}

/// Debug Monitor handler.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn DebugMon_Handler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
}

/// PendSV handler.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn PendSV_Handler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
}

/// SysTick interrupt handler: advances tick and heartbeat counters in `.m3_mailbox`.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn SysTick_Handler() {
    ipc::record_systick_tick();
}

// ============================================================================
// Qualcomm PCSS & PHY Baseband External NVIC IRQ Handlers (Vectors 16..255)
// ============================================================================

/// Helper converting `SCB_ICSR.VECTACTIVE` into external NVIC IRQ number (`0..239`).
#[inline]
fn active_external_irq() -> u32 {
    let active = Scb::active_exception_number();
    active.saturating_sub(16)
}

/// NVIC IRQ 201 (`PCSS + 0x24` bit 0): `PerformPhyOff` doorbell from Q6.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn Q6PerformPhyOff_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_ipc::on_irq_perform_phy_off();
}

/// NVIC IRQ 203 (`PCSS + 0x24` bit 2): Q6 -> M3 IPC Ring doorbell.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn Q6IpcRing_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_ipc::on_irq_ipc_ring();
}

/// NVIC IRQ 205 (`PCSS + 0x24` bit 4): Auxiliary Q6 -> M3 IPC doorbell.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn Q6IpcAux_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_ipc::on_irq_ipc_aux();
}

/// NVIC IRQs `24..=39`, `161..=168`, `228..=230`: `RXTD` & `DFS` radar interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn RxTdDfs_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_baseband::handle_rxtd_dfs_irq(active_external_irq());
}

/// NVIC IRQs `40..=55`: `TXTD` baseband interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn TxTd_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_baseband::handle_txtd_irq(active_external_irq());
}

/// NVIC IRQs `56..=71`, `169..=176`: `DEMFRONT` demodulator interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn DemFront_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_baseband::handle_demfront_irq(active_external_irq());
}

/// NVIC IRQs `88..=119`, `177..=184`: `ROBE` / `MU-RX` baseband interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn Robe_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_baseband::handle_robe_irq(active_external_irq());
}

/// NVIC IRQs `120..=151`, `185..=199`, `227`: `TXFD` (HE-SIG-B / OFDMA / TXBF) interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn TxFd_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_baseband::handle_txfd_irq(active_external_irq());
}

/// NVIC IRQ `152`: `TXFD_MAC_TLV_FIFO` (`0x0011_92C0`) — receives WMAC `MACTX_PHY_ON` (`0x2C`),
/// `MACTX_PHY_OFF` (`0x2B`), `MACTX_PHY_RESET` (`0x2D`), and `MACTX_PHY_OFF_REQUEST` (`0x19B`)
/// TLVs over `AMPI` and sends `PHY_STATE_ACK` back via `TXFD + 0x10B8` (`0x0011_90B8`).
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn TxFdMacTlv_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    let res = pcss_baseband::handle_txfd_mac_tlv_irq(
        active_external_irq(),
        pcss_ipc::is_coupled_secondary(),
    );
    if let Some(is_on) = res.last_phy_state {
        pcss_ipc::set_op_params_phy_state(is_on, !is_on);
    }
}

/// NVIC IRQs `0..=15`, `153..=160`: `PHYRF` interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn PhyRf_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_baseband::handle_phyrf_irq(active_external_irq());
}

/// NVIC IRQs `214..=215`: `PCSS_DUALTIMER` Timer0/Timer1 interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn DualTimer_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    pcss_baseband::handle_dualtimer_irq(active_external_irq());
}

/// NVIC IRQs `211..=212`: `WCSS_PHY_NOC` bus error interrupts.
///
/// # Safety
/// Hardware exception vector entry point.
#[no_mangle]
pub unsafe extern "C" fn NocErr_IrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
    let use_bank0 = pcss_ipc::use_noc_bank0();
    pcss_baseband::handle_noc_err_irq(active_external_irq(), use_bank0);
}

/// Default handler for remaining external IRQs: records IRQ telemetry without halting.
///
/// # Safety
/// Hardware exception vector entry point; not intended for direct software calls.
#[no_mangle]
pub unsafe extern "C" fn DefaultIrqHandler() {
    let active = Scb::active_exception_number();
    ipc::record_irq(active);
}

/// Record fatal fault state into `.m3_mailbox` & Qualcomm `M3_CRASH_INFO`, notify Q6,
/// and spin in low-power `wfi`.
fn halt_with_fault(fault: FaultCode) -> ! {
    systick::disable_irqs();
    let regs = Scb::capture_fault_regs();
    ipc::record_fault(BootStage::Fault, fault, regs);
    pcss_ipc::report_fatal_crash(5, regs, false);
    loop {
        systick::wfi();
    }
}

/// Bare-metal panic handler: records panic state into `.m3_mailbox` & `M3_CRASH_INFO`
/// and sleeps on `wfi`.
#[panic_handler]
fn panic_handler(_info: &PanicInfo) -> ! {
    systick::disable_irqs();
    let regs = Scb::capture_fault_regs();
    ipc::record_fault(BootStage::Panic, FaultCode::Panic, regs);
    pcss_ipc::report_fatal_crash(2, regs, true);
    loop {
        systick::wfi();
    }
}
