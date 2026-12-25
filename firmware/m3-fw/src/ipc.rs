//! Fixed-address M3 <-> Q6/Host shared-memory IPC and telemetry control block.
//!
//! Placed in `.m3_mailbox` at:
//! - IPQ8074: `0x0004_1000` (conflict-free from `0x3F3F0` and `0x4EEE0..0x4F6FF`)
//! - IPQ6018: `0x0003_8000`
//!
//! All reads and writes go through volatile pointer operations to avoid Rust
//! aliasing UB across ISR/main-loop boundaries and external Q6/Host memory access.

use core::cell::UnsafeCell;
use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use core::sync::atomic::{compiler_fence, Ordering};

use crate::pcss_baseband::{self, LOCAL_PHY_MMIO_END, LOCAL_PHY_MMIO_START};
use crate::systick::{self, Scb, ScbFaultRegs, SysTick, DEFAULT_RELOAD_VALUE, PPB_BASE, PPB_END};
use crate::version;

/// ASCII magic signature `"M3RS"` identifying the Rust M3 mailbox header.
pub const MAILBOX_MAGIC: [u8; 4] = *b"M3RS";
/// Little-endian `u32` representation of `MAILBOX_MAGIC` (`0x5352_334D`).
pub const MAILBOX_MAGIC_U32: u32 = u32::from_le_bytes(MAILBOX_MAGIC);
/// Shared-memory IPC protocol version.
pub const IPC_PROTOCOL_VERSION: u32 = 1;
/// Number of command and response slots per ring buffer (must be a power of 2).
pub const RING_CAPACITY: usize = 8;
/// Default number of SysTick ticks per heartbeat increment.
pub const DEFAULT_HEARTBEAT_PERIOD_TICKS: u32 = 16;

/// M3 firmware boot and runtime lifecycle stage.
#[allow(dead_code)]
#[repr(u32)]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum BootStage {
    Reset = 0,
    BssCleared = 1,
    SysTickReady = 2,
    MailboxReady = 3,
    Running = 4,
    Fault = 0xDEAD_0001,
    Panic = 0xDEAD_0002,
}

/// Recorded exception or panic fault category.
#[allow(dead_code)]
#[repr(u32)]
#[derive(Copy, Clone, PartialEq, Eq)]
pub enum FaultCode {
    None = 0,
    HardFault = 1,
    MemManage = 2,
    BusFault = 3,
    UsageFault = 4,
    Panic = 5,
}

/// Q6/Host -> M3 IPC command opcodes.
pub const CMD_PING: u32 = 0x0001;
pub const CMD_GET_STATUS: u32 = 0x0002;
pub const CMD_DUMP_REGS: u32 = 0x0003;
pub const CMD_SET_HEARTBEAT: u32 = 0x0004;
pub const CMD_READ_MEM: u32 = 0x0005;
pub const CMD_GET_PCSS_STATUS: u32 = 0x0006;

/// M3 -> Q6/Host IPC response status codes.
pub const STATUS_OK: u32 = 0;
pub const STATUS_UNKNOWN_OPCODE: u32 = 1;
pub const STATUS_INVALID_ARG: u32 = 2;
pub const STATUS_ACCESS_DENIED: u32 = 3;

/// Maximum 32-bit words returned in a single IPC response payload.
pub const RESPONSE_PAYLOAD_WORDS: usize = 8;

/// Single Q6/Host -> M3 IPC command descriptor (32 bytes).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct IpcCommand {
    pub seq: u32,
    pub opcode: u32,
    pub arg0: u32,
    pub arg1: u32,
    pub arg2: u32,
    pub arg3: u32,
    pub reserved: [u32; 2],
}

impl IpcCommand {
    pub const fn zeroed() -> Self {
        Self {
            seq: 0,
            opcode: 0,
            arg0: 0,
            arg1: 0,
            arg2: 0,
            arg3: 0,
            reserved: [0; 2],
        }
    }
}

/// Single M3 -> Q6/Host IPC response descriptor (48 bytes).
#[repr(C)]
#[derive(Copy, Clone)]
pub struct IpcResponse {
    pub seq: u32,
    pub opcode: u32,
    pub status: u32,
    pub word_count: u32,
    pub payload: [u32; RESPONSE_PAYLOAD_WORDS],
}

impl IpcResponse {
    pub const fn zeroed() -> Self {
        Self {
            seq: 0,
            opcode: 0,
            status: 0,
            word_count: 0,
            payload: [0; RESPONSE_PAYLOAD_WORDS],
        }
    }
}

/// Producer-consumer ring buffer for Q6/Host -> M3 commands.
///
/// Producer (Q6/Host) advances `head`; consumer (M3) advances `tail`.
#[repr(C)]
pub struct CommandRing {
    pub head: u32,
    pub tail: u32,
    pub capacity: u32,
    pub reserved: u32,
    pub entries: [IpcCommand; RING_CAPACITY],
}

impl CommandRing {
    pub const fn zeroed() -> Self {
        Self {
            head: 0,
            tail: 0,
            capacity: RING_CAPACITY as u32,
            reserved: 0,
            entries: [IpcCommand::zeroed(); RING_CAPACITY],
        }
    }
}

/// Producer-consumer ring buffer for M3 -> Q6/Host responses.
///
/// Producer (M3) advances `head`; consumer (Q6/Host) advances `tail`.
#[repr(C)]
pub struct ResponseRing {
    pub head: u32,
    pub tail: u32,
    pub capacity: u32,
    pub reserved: u32,
    pub entries: [IpcResponse; RING_CAPACITY],
}

impl ResponseRing {
    pub const fn zeroed() -> Self {
        Self {
            head: 0,
            tail: 0,
            capacity: RING_CAPACITY as u32,
            reserved: 0,
            entries: [IpcResponse::zeroed(); RING_CAPACITY],
        }
    }
}

/// Shared-memory M3 telemetry and IPC control block.
#[repr(C, align(16))]
pub struct M3Mailbox {
    /// Magic bytes `"M3RS"`.
    pub magic: [u8; 4],
    /// IPC layout version (`IPC_PROTOCOL_VERSION`).
    pub protocol_version: u32,
    /// Hardware target ID (`0x8074` or `0x6018`).
    pub target_id: u32,
    /// Firmware semantic version (`0x0002_0000`).
    pub fw_version: u32,
    /// Total SRAM size in bytes.
    pub sram_size: u32,
    /// Configured initial Main Stack Pointer.
    pub initial_sp: u32,
    /// Current lifecycle stage (`BootStage`).
    pub boot_stage: u32,
    /// Captured Cortex-M3 `SCB_CPUID`.
    pub cpuid: u32,
    /// Active 24-bit SysTick reload value.
    pub systick_reload: u32,
    /// Total SysTick interrupts serviced.
    pub systick_ticks: u32,
    /// Number of SysTick ticks per heartbeat increment.
    pub heartbeat_period_ticks: u32,
    /// Heartbeat counter incremented every `heartbeat_period_ticks`.
    pub heartbeat_count: u32,
    /// Total non-SysTick exceptions / external IRQs serviced.
    pub irq_count: u32,
    /// Most recent active exception number (`SCB_ICSR.VECTACTIVE`).
    pub last_irq_num: u32,
    /// Total NMI interrupts serviced.
    pub nmi_count: u32,
    /// Recorded fault code (`FaultCode`).
    pub fault_code: u32,
    /// Captured `SCB_CFSR` on fault or panic.
    pub fault_cfsr: u32,
    /// Captured `SCB_HFSR` on fault or panic.
    pub fault_hfsr: u32,
    /// Captured `SCB_MMFAR` on fault or panic.
    pub fault_mmfar: u32,
    /// Captured `SCB_BFAR` on fault or panic.
    pub fault_bfar: u32,
    /// Total IPC commands successfully processed.
    pub cmd_processed_count: u32,
    /// Total IPC commands returning non-OK status.
    pub cmd_error_count: u32,
    /// Reserved alignment padding (keeps header at 96 bytes).
    pub reserved: [u32; 2],
    /// Q6/Host -> M3 command ring buffer.
    pub cmd_ring: CommandRing,
    /// M3 -> Q6/Host response ring buffer.
    pub rsp_ring: ResponseRing,
}

impl M3Mailbox {
    pub const fn zeroed() -> Self {
        Self {
            magic: [0; 4],
            protocol_version: 0,
            target_id: 0,
            fw_version: 0,
            sram_size: 0,
            initial_sp: 0,
            boot_stage: 0,
            cpuid: 0,
            systick_reload: 0,
            systick_ticks: 0,
            heartbeat_period_ticks: 0,
            heartbeat_count: 0,
            irq_count: 0,
            last_irq_num: 0,
            nmi_count: 0,
            fault_code: 0,
            fault_cfsr: 0,
            fault_hfsr: 0,
            fault_mmfar: 0,
            fault_bfar: 0,
            cmd_processed_count: 0,
            cmd_error_count: 0,
            reserved: [0; 2],
            cmd_ring: CommandRing::zeroed(),
            rsp_ring: ResponseRing::zeroed(),
        }
    }
}

/// `Sync` wrapper around `UnsafeCell<M3Mailbox>` for static placement in `.m3_mailbox`.
#[repr(transparent)]
pub struct MailboxCell(UnsafeCell<M3Mailbox>);

impl MailboxCell {
    pub const fn new() -> Self {
        Self(UnsafeCell::new(M3Mailbox::zeroed()))
    }

    #[inline(always)]
    pub fn as_ptr(&self) -> *mut M3Mailbox {
        self.0.get()
    }
}

// SAFETY: All accesses to `M3_MAILBOX` are performed via volatile raw pointer
// operations with explicit synchronization barriers and single-core Cortex-M3
// execution semantics.
unsafe impl Sync for MailboxCell {}

/// Global shared-memory mailbox placed at the fixed `.m3_mailbox` SRAM address.
#[used]
#[no_mangle]
#[link_section = ".m3_mailbox"]
pub static M3_MAILBOX: MailboxCell = MailboxCell::new();

/// Zero and initialize the shared-memory `.m3_mailbox` control block at boot.
pub fn init_mailbox(initial_stage: BootStage) {
    let mb = M3_MAILBOX.as_ptr();

    // Zero entire mailbox region in SRAM because `.m3_mailbox` is `NOLOAD`.
    let word_count = core::mem::size_of::<M3Mailbox>() / core::mem::size_of::<u32>();
    let base_u32 = mb as *mut u32;
    let mut idx = 0usize;
    while idx < word_count {
        unsafe {
            write_volatile(base_u32.add(idx), 0);
        }
        idx += 1;
    }

    unsafe {
        write_volatile(addr_of_mut!((*mb).protocol_version), IPC_PROTOCOL_VERSION);
        write_volatile(addr_of_mut!((*mb).target_id), version::TARGET_ID);
        write_volatile(addr_of_mut!((*mb).fw_version), version::FW_VERSION_U32);
        write_volatile(addr_of_mut!((*mb).sram_size), version::SRAM_SIZE_BYTES);
        write_volatile(addr_of_mut!((*mb).initial_sp), version::INITIAL_SP);
        write_volatile(addr_of_mut!((*mb).boot_stage), initial_stage as u32);
        write_volatile(addr_of_mut!((*mb).cpuid), Scb::read_cpuid());
        write_volatile(addr_of_mut!((*mb).systick_reload), DEFAULT_RELOAD_VALUE);
        write_volatile(
            addr_of_mut!((*mb).heartbeat_period_ticks),
            DEFAULT_HEARTBEAT_PERIOD_TICKS,
        );
        write_volatile(
            addr_of_mut!((*mb).cmd_ring.capacity),
            RING_CAPACITY as u32,
        );
        write_volatile(
            addr_of_mut!((*mb).rsp_ring.capacity),
            RING_CAPACITY as u32,
        );
    }

    // Publish magic bytes last so external observers see a fully initialized header.
    compiler_fence(Ordering::SeqCst);
    systick::dsb();
    unsafe {
        write_volatile(addr_of_mut!((*mb).magic), MAILBOX_MAGIC);
    }
    systick::dsb();
}

/// Update the reported `boot_stage` field.
#[inline]
pub fn set_boot_stage(stage: BootStage) {
    let mb = M3_MAILBOX.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*mb).boot_stage), stage as u32);
    }
    systick::dsb();
}

/// Record a SysTick interrupt tick and advance heartbeat counter when period elapses.
pub fn record_systick_tick() {
    let mb = M3_MAILBOX.as_ptr();
    unsafe {
        let ticks = read_volatile(addr_of_mut!((*mb).systick_ticks)).wrapping_add(1);
        write_volatile(addr_of_mut!((*mb).systick_ticks), ticks);

        let period = read_volatile(addr_of_mut!((*mb).heartbeat_period_ticks));
        if period > 0 && ticks.is_multiple_of(period) {
            let hb = read_volatile(addr_of_mut!((*mb).heartbeat_count)).wrapping_add(1);
            write_volatile(addr_of_mut!((*mb).heartbeat_count), hb);
        }
    }
}

/// Record an NMI occurrence in telemetry.
pub fn record_nmi(active_irq: u32) {
    let mb = M3_MAILBOX.as_ptr();
    unsafe {
        let nmis = read_volatile(addr_of_mut!((*mb).nmi_count)).wrapping_add(1);
        let irqs = read_volatile(addr_of_mut!((*mb).irq_count)).wrapping_add(1);
        write_volatile(addr_of_mut!((*mb).nmi_count), nmis);
        write_volatile(addr_of_mut!((*mb).irq_count), irqs);
        write_volatile(addr_of_mut!((*mb).last_irq_num), active_irq);
    }
}

/// Record a general exception or external IRQ in telemetry.
pub fn record_irq(active_irq: u32) {
    let mb = M3_MAILBOX.as_ptr();
    unsafe {
        let irqs = read_volatile(addr_of_mut!((*mb).irq_count)).wrapping_add(1);
        write_volatile(addr_of_mut!((*mb).irq_count), irqs);
        write_volatile(addr_of_mut!((*mb).last_irq_num), active_irq);
    }
}

/// Record a fatal fault or panic state along with SCB fault registers.
pub fn record_fault(stage: BootStage, fault: FaultCode, regs: ScbFaultRegs) {
    let mb = M3_MAILBOX.as_ptr();
    unsafe {
        write_volatile(addr_of_mut!((*mb).boot_stage), stage as u32);
        write_volatile(addr_of_mut!((*mb).fault_code), fault as u32);
        write_volatile(addr_of_mut!((*mb).fault_cfsr), regs.cfsr);
        write_volatile(addr_of_mut!((*mb).fault_hfsr), regs.hfsr);
        write_volatile(addr_of_mut!((*mb).fault_mmfar), regs.mmfar);
        write_volatile(addr_of_mut!((*mb).fault_bfar), regs.bfar);
    }
    systick::dsb();
}

/// Poll the Q6/Host -> M3 command ring and process up to `RING_CAPACITY` commands.
///
/// Returns the number of commands processed in this call.
pub fn poll_and_process_commands() -> u32 {
    let mb = M3_MAILBOX.as_ptr();
    let mut processed: u32 = 0;

    while (processed as usize) < RING_CAPACITY {
        let cmd_head = unsafe { read_volatile(addr_of_mut!((*mb).cmd_ring.head)) };
        let cmd_tail = unsafe { read_volatile(addr_of_mut!((*mb).cmd_ring.tail)) };

        if cmd_head == cmd_tail {
            break;
        }

        // Check response ring has space before consuming the command.
        let rsp_head = unsafe { read_volatile(addr_of_mut!((*mb).rsp_ring.head)) };
        let rsp_tail = unsafe { read_volatile(addr_of_mut!((*mb).rsp_ring.tail)) };
        let rsp_used = rsp_head.wrapping_sub(rsp_tail);
        if rsp_used >= (RING_CAPACITY as u32) {
            break;
        }

        compiler_fence(Ordering::SeqCst);
        let cmd_slot = (cmd_tail as usize) & (RING_CAPACITY - 1);
        let cmd = unsafe { read_volatile(addr_of_mut!((*mb).cmd_ring.entries[cmd_slot])) };

        // Advance command consumer tail.
        compiler_fence(Ordering::SeqCst);
        unsafe {
            write_volatile(addr_of_mut!((*mb).cmd_ring.tail), cmd_tail.wrapping_add(1));
        }
        systick::dsb();

        // Dispatch command and build response.
        let response = dispatch_command(mb, &cmd);

        // Write response into response ring and advance producer head.
        let rsp_slot = (rsp_head as usize) & (RING_CAPACITY - 1);
        unsafe {
            write_volatile(addr_of_mut!((*mb).rsp_ring.entries[rsp_slot]), response);
        }
        compiler_fence(Ordering::SeqCst);
        systick::dsb();
        unsafe {
            write_volatile(addr_of_mut!((*mb).rsp_ring.head), rsp_head.wrapping_add(1));
        }
        systick::dsb();

        // Update command statistics.
        unsafe {
            let count = read_volatile(addr_of_mut!((*mb).cmd_processed_count)).wrapping_add(1);
            write_volatile(addr_of_mut!((*mb).cmd_processed_count), count);
            if response.status != STATUS_OK {
                let errs = read_volatile(addr_of_mut!((*mb).cmd_error_count)).wrapping_add(1);
                write_volatile(addr_of_mut!((*mb).cmd_error_count), errs);
            }
        }

        processed += 1;
    }

    processed
}

fn dispatch_command(mb: *mut M3Mailbox, cmd: &IpcCommand) -> IpcResponse {
    let mut rsp = IpcResponse {
        seq: cmd.seq,
        opcode: cmd.opcode,
        status: STATUS_OK,
        word_count: 0,
        payload: [0; RESPONSE_PAYLOAD_WORDS],
    };

    match cmd.opcode {
        CMD_PING => {
            rsp.payload[0] = MAILBOX_MAGIC_U32;
            rsp.payload[1] = unsafe { read_volatile(addr_of_mut!((*mb).systick_ticks)) };
            rsp.payload[2] = cmd.arg0;
            rsp.payload[3] = cmd.arg1;
            rsp.payload[4] = cmd.arg2;
            rsp.payload[5] = cmd.arg3;
            rsp.word_count = 6;
        }
        CMD_GET_STATUS => {
            unsafe {
                rsp.payload[0] = read_volatile(addr_of_mut!((*mb).target_id));
                rsp.payload[1] = read_volatile(addr_of_mut!((*mb).fw_version));
                rsp.payload[2] = read_volatile(addr_of_mut!((*mb).boot_stage));
                rsp.payload[3] = read_volatile(addr_of_mut!((*mb).systick_ticks));
                rsp.payload[4] = read_volatile(addr_of_mut!((*mb).heartbeat_count));
                rsp.payload[5] = read_volatile(addr_of_mut!((*mb).irq_count));
                rsp.payload[6] = read_volatile(addr_of_mut!((*mb).fault_code));
                rsp.payload[7] = read_volatile(addr_of_mut!((*mb).cmd_processed_count));
            }
            rsp.word_count = 8;
        }
        CMD_DUMP_REGS => {
            let snap = Scb::snapshot_core_regs();
            rsp.payload[0] = snap.cpuid;
            rsp.payload[1] = snap.icsr;
            rsp.payload[2] = snap.vtor;
            rsp.payload[3] = snap.cfsr;
            rsp.payload[4] = snap.hfsr;
            rsp.payload[5] = snap.syst_csr;
            rsp.payload[6] = snap.syst_rvr;
            rsp.payload[7] = snap.syst_cvr;
            rsp.word_count = 8;
        }
        CMD_SET_HEARTBEAT => {
            let mut applied_reload = unsafe { read_volatile(addr_of_mut!((*mb).systick_reload)) };
            let mut applied_period =
                unsafe { read_volatile(addr_of_mut!((*mb).heartbeat_period_ticks)) };

            if cmd.arg0 != 0 {
                applied_reload = SysTick::configure(cmd.arg0, true);
                unsafe {
                    write_volatile(addr_of_mut!((*mb).systick_reload), applied_reload);
                }
            }

            if cmd.arg1 != 0 {
                applied_period = cmd.arg1;
                unsafe {
                    write_volatile(addr_of_mut!((*mb).heartbeat_period_ticks), applied_period);
                }
            }

            rsp.payload[0] = applied_reload;
            rsp.payload[1] = applied_period;
            rsp.word_count = 2;
        }
        CMD_READ_MEM => {
            let addr = cmd.arg0;
            let count = cmd.arg1;

            if count == 0 || (count as usize) > RESPONSE_PAYLOAD_WORDS {
                rsp.status = STATUS_INVALID_ARG;
            } else if !is_readable_address_range(addr, count) {
                rsp.status = STATUS_ACCESS_DENIED;
            } else {
                let mut i: u32 = 0;
                while i < count {
                    let word_addr = addr.wrapping_add(i.wrapping_mul(4));
                    rsp.payload[i as usize] = unsafe { systick::read_mmio(word_addr) };
                    i += 1;
                }
                rsp.word_count = count;
            }
        }
        CMD_GET_PCSS_STATUS => {
            let summary = pcss_baseband::snapshot_summary();
            rsp.payload[0] = summary.state;
            rsp.payload[1] = summary.phy_hw_ver;
            rsp.payload[2] = summary.txtd_irqs;
            rsp.payload[3] = summary.txfd_irqs;
            rsp.payload[4] = summary.rxtd_irqs;
            rsp.payload[5] = summary.demfront_irqs;
            rsp.payload[6] = summary.robe_irqs;
            rsp.payload[7] = summary.dfs_irqs;
            rsp.word_count = 8;
        }
        _ => {
            rsp.status = STATUS_UNKNOWN_OPCODE;
        }
    }

    rsp
}

/// Validate that a 32-bit aligned diagnostic memory read stays strictly within
/// M3 internal SRAM, local PHY PCSS/Baseband MMIO (`0x0008_0000..0x0020_0000`),
/// or the Cortex-M3 Private Peripheral Bus (PPB).
fn is_readable_address_range(base_addr: u32, word_count: u32) -> bool {
    if (base_addr & 0x3) != 0 {
        return false;
    }

    let byte_len = match word_count.checked_mul(4) {
        Some(len) => len,
        None => {
            return false;
        }
    };

    let end_addr = match base_addr.checked_add(byte_len) {
        Some(end) => end,
        None => {
            return false;
        }
    };

    let in_sram = end_addr <= version::SRAM_SIZE_BYTES;
    let in_local_phy = base_addr >= LOCAL_PHY_MMIO_START && end_addr <= LOCAL_PHY_MMIO_END;
    let in_ppb = base_addr >= PPB_BASE && end_addr <= PPB_END;
    in_sram || in_local_phy || in_ppb
}
