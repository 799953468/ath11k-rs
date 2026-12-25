//! Qualcomm IPQ8074 / IPQ6018 bare-metal SMP2P (Shared Memory Point-to-Point) driver.
//!
//! Implements the exact hardware-verified `smp2p-wcss` protocol with Linux
//! `drivers/soc/qcom/smp2p.c` and `drivers/remoteproc/qcom_q6v5.c`:
//! - APPS -> Q6 outbound item: SMEM item `428` (`0x1ac`), `"master-kernel"` (`shutdown` = bit 0, `stop` = bit 1)
//! - Q6 -> APPS inbound item:  SMEM item `435` (`0x1b3`), `"slave-kernel"` (`fatal` = bit 0, `ready` = bit 1, `handover` = bit 2, `stop-ack` = bit 3)
//! - Q6 -> APPS IPC doorbell:  MMIO `0x0cd8_5000`, write `1 << 10` (`0x400`, GIC SPI 322)
//! - Supports both cold boot and warm restart (SSR handshake toggling `RESTART_DONE` bit 0
//!   and waiting for APPS `RESTART_ACK` bit 1 before asserting `ready` bit 1).

use core::mem::size_of;
use core::ptr;

use crate::smem;

/// SMP2P SMEM item magic (`"$SMP"` little-endian).
pub const SMP2P_MAGIC: u32 = 0x504d_5324;

/// SMEM item ID for APPS -> Q6 (`qcom,smem` index 1 = `428` / `0x1ac`).
pub const SMP2P_SMEM_ITEM_APPS_TO_Q6: u16 = 428;

/// SMEM item ID for Q6 -> APPS (`qcom,smem` index 0 = `435` / `0x1b3`).
pub const SMP2P_SMEM_ITEM_Q6_TO_APPS: u16 = 435;

/// Exact packed wire size of `Smp2pItem` (340 bytes = `0x154`).
pub const SMP2P_ITEM_SIZE: usize = 0x154;

/// Fixed entry table capacity per SMP2P item.
pub const SMP2P_MAX_ENTRIES: usize = 16;

/// Local PID for WCSS Q6 (`qcom,remote-pid = <1>` from APPS DT).
pub const SMP2P_LOCAL_PID_Q6: u16 = 1;

/// Remote PID for APPS (`qcom,local-pid = <0>` from APPS DT).
pub const SMP2P_REMOTE_PID_APPS: u16 = 0;

/// SMP2P feature bit 0: `SMP2P_FEATURE_SSR_ACK`.
pub const SMP2P_FEATURE_SSR_ACK: u32 = 1;

/// `flags` bit 0: `SMP2P_FLAG_RESTART_DONE` (toggled by restarting subsystem).
pub const SMP2P_FLAG_RESTART_DONE: u32 = 1 << 0;

/// `flags` bit 1: `SMP2P_FLAG_RESTART_ACK` (echoed by peer after resetting cached entry values).
pub const SMP2P_FLAG_RESTART_ACK: u32 = 1 << 1;

/// `"slave-kernel"` bit 0: fatal error.
pub const SMP2P_SLAVE_BIT_FATAL: u32 = 1 << 0;

/// `"slave-kernel"` bit 1: Q6 firmware ready (`q6v5 ready` IRQ).
/// (Note: bit 2 `handover` is unused by `qcom-wcss-secure-pil`.)
pub const SMP2P_SLAVE_BIT_READY: u32 = 1 << 1;

/// `"slave-kernel"` bit 3: stop acknowledgement (`q6v5 stop` IRQ).
pub const SMP2P_SLAVE_BIT_STOP_ACK: u32 = 1 << 3;

/// `"master-kernel"` bit 0: APPS shutdown request.
pub const SMP2P_MASTER_BIT_SHUTDOWN: u32 = 1 << 0;

/// `"master-kernel"` bit 1: APPS stop request (`qcom_q6v5_request_stop`).
pub const SMP2P_MASTER_BIT_STOP: u32 = 1 << 1;

/// Exact IPQ8074/IPQ6018 WCSS Q6 -> APPS IPC doorbell physical address (`0x0c00_0000 + 0x00d8_5000`).
pub const Q6_TO_APPS_IPC_DOORBELL_ADDR: usize = 0x0cd8_5000;

/// Exact Q6 -> APPS IPC bit for SMP2P (`int_id = 2` -> `BIT(10)` = `0x400` -> GIC SPI 322).
pub const Q6_TO_APPS_IPC_SMP2P_BIT: u32 = 1 << 10;

/// Bounded poll iterations waiting for APPS `RESTART_ACK` (~50-200 ms on Hexagon).
const SSR_ACK_POLL_MAX_ITERS: u32 = 2_000_000;

/// NUL-padded 16-byte SMP2P entry name for Q6 -> APPS status bits.
const SLAVE_KERNEL_NAME: [u8; 16] = *b"slave-kernel\0\0\0\0";

/// NUL-padded 16-byte SMP2P entry name for APPS -> Q6 control bits.
const MASTER_KERNEL_NAME: [u8; 16] = *b"master-kernel\0\0\0";

/// Status bitflags reported into `Q6ShmControl` for live diagnostics.
pub const SMP2P_DIAG_APPS_FOUND: u32 = 1 << 0;
pub const SMP2P_DIAG_Q6_READY_PTR: u32 = 1 << 1;
pub const SMP2P_DIAG_WARM_RESTART: u32 = 1 << 2;
pub const SMP2P_DIAG_SSR_ACKED: u32 = 1 << 3;
pub const SMP2P_DIAG_READY_SENT: u32 = 1 << 4;
pub const SMP2P_DIAG_STOP_ACKED: u32 = 1 << 5;

/// Single 20-byte SMP2P entry (`name[16]` + `value: u32`).
#[repr(C)]
pub struct Smp2pEntry {
    pub name: [u8; 16],
    pub value: u32,
}

/// Exact 340-byte (`0x154`) Qualcomm `smp2p_smem_item` wire layout.
#[repr(C)]
pub struct Smp2pItem {
    pub magic: u32,
    pub version_features: u32,
    pub local_pid: u16,
    pub remote_pid: u16,
    pub total_entries: u16,
    pub valid_entries: u16,
    pub flags: u32,
    pub entries: [Smp2pEntry; SMP2P_MAX_ENTRIES],
}

const _: () = assert!(size_of::<Smp2pEntry>() == 20);
const _: () = assert!(size_of::<Smp2pItem>() == SMP2P_ITEM_SIZE);

/// Raw volatile accessor around an `Smp2pItem` residing in shared SMEM.
///
/// Never constructs Rust `&Smp2pItem` or `&mut Smp2pItem` references to shared memory.
#[derive(Clone, Copy)]
struct Smp2pItemPtr {
    raw: *mut Smp2pItem,
}

impl Smp2pItemPtr {
    #[inline]
    fn new(ptr_raw: *mut u8) -> Self {
        Self {
            raw: ptr_raw as *mut Smp2pItem,
        }
    }

    #[inline]
    fn zero_all(self) {
        let bytes = self.raw as *mut u8;
        let mut idx = 0usize;
        // SAFETY: `self.raw` points to a validated >= 0x154 byte SMEM item.
        unsafe {
            while idx < SMP2P_ITEM_SIZE {
                ptr::write_volatile(bytes.add(idx), 0u8);
                idx += 1;
            }
        }
    }

    #[inline]
    fn read_magic(self) -> u32 {
        // SAFETY: Volatile read of `Smp2pItem::magic`.
        unsafe { ptr::read_volatile(ptr::addr_of!((*self.raw).magic)) }
    }

    #[inline]
    fn write_magic(self, val: u32) {
        // SAFETY: Volatile write of `Smp2pItem::magic`.
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*self.raw).magic), val) }
    }

    #[inline]
    fn read_version_features(self) -> u32 {
        // SAFETY: Volatile read of `Smp2pItem::version_features`.
        unsafe { ptr::read_volatile(ptr::addr_of!((*self.raw).version_features)) }
    }

    #[inline]
    fn write_version_features(self, val: u32) {
        // SAFETY: Volatile write of `Smp2pItem::version_features`.
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*self.raw).version_features), val) }
    }

    #[inline]
    fn write_pids_and_total(self, local_pid: u16, remote_pid: u16, total_entries: u16) {
        // SAFETY: Volatile writes to header fields of Q6-owned `Smp2pItem`.
        unsafe {
            ptr::write_volatile(ptr::addr_of_mut!((*self.raw).local_pid), local_pid);
            ptr::write_volatile(ptr::addr_of_mut!((*self.raw).remote_pid), remote_pid);
            ptr::write_volatile(ptr::addr_of_mut!((*self.raw).total_entries), total_entries);
        }
    }

    #[inline]
    fn read_valid_entries(self) -> u16 {
        // SAFETY: Volatile read of `Smp2pItem::valid_entries`.
        unsafe { ptr::read_volatile(ptr::addr_of!((*self.raw).valid_entries)) }
    }

    #[inline]
    fn write_valid_entries(self, val: u16) {
        // SAFETY: Volatile write of `Smp2pItem::valid_entries`.
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*self.raw).valid_entries), val) }
    }

    #[inline]
    fn read_flags(self) -> u32 {
        // SAFETY: Volatile read of `Smp2pItem::flags`.
        unsafe { ptr::read_volatile(ptr::addr_of!((*self.raw).flags)) }
    }

    #[inline]
    fn write_flags(self, val: u32) {
        // SAFETY: Volatile write of `Smp2pItem::flags`.
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*self.raw).flags), val) }
    }

    #[inline]
    fn entry_ptr(self, idx: usize) -> *mut Smp2pEntry {
        // SAFETY: Caller bounds `idx < SMP2P_MAX_ENTRIES`.
        unsafe { (ptr::addr_of_mut!((*self.raw).entries) as *mut Smp2pEntry).add(idx) }
    }

    fn read_entry_name(self, idx: usize) -> [u8; 16] {
        let mut out = [0u8; 16];
        if idx >= SMP2P_MAX_ENTRIES {
            return out;
        }
        let e = self.entry_ptr(idx);
        // SAFETY: `idx < SMP2P_MAX_ENTRIES`; reading 16 name bytes via volatile loads.
        unsafe {
            let src = ptr::addr_of!((*e).name) as *const u8;
            let mut i = 0usize;
            while i < 16 {
                out[i] = ptr::read_volatile(src.add(i));
                i += 1;
            }
        }
        out
    }

    fn write_entry_name(self, idx: usize, name: &[u8; 16]) {
        if idx >= SMP2P_MAX_ENTRIES {
            return;
        }
        let e = self.entry_ptr(idx);
        // SAFETY: `idx < SMP2P_MAX_ENTRIES`; writing 16 name bytes via volatile stores.
        unsafe {
            let dst = ptr::addr_of_mut!((*e).name) as *mut u8;
            let mut i = 0usize;
            while i < 16 {
                ptr::write_volatile(dst.add(i), name[i]);
                i += 1;
            }
        }
    }

    #[inline]
    fn read_entry_value(self, idx: usize) -> u32 {
        if idx >= SMP2P_MAX_ENTRIES {
            return 0;
        }
        let e = self.entry_ptr(idx);
        // SAFETY: `idx < SMP2P_MAX_ENTRIES`.
        unsafe { ptr::read_volatile(ptr::addr_of!((*e).value)) }
    }

    #[inline]
    fn write_entry_value(self, idx: usize, val: u32) {
        if idx >= SMP2P_MAX_ENTRIES {
            return;
        }
        let e = self.entry_ptr(idx);
        // SAFETY: `idx < SMP2P_MAX_ENTRIES`.
        unsafe { ptr::write_volatile(ptr::addr_of_mut!((*e).value), val) }
    }

    /// Find an entry index whose NUL-terminated name matches `target`.
    fn find_entry_by_name(self, target: &[u8; 16]) -> Option<usize> {
        let valid = (self.read_valid_entries() as usize).min(SMP2P_MAX_ENTRIES);
        let mut idx = 0usize;
        while idx < valid {
            let cur_name = self.read_entry_name(idx);
            if names_match(&cur_name, target) {
                return Some(idx);
            }
            idx += 1;
        }
        None
    }
}

/// Compare two 16-byte NUL-padded SMP2P entry names up to the first NUL byte.
fn names_match(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut i = 0usize;
    while i < 16 {
        if a[i] != b[i] {
            return false;
        }
        if a[i] == 0 {
            return true;
        }
        i += 1;
    }
    true
}

/// Trigger the Q6 -> APPS SMP2P IPC doorbell (`0x0cd8_5000 = 1 << 10`, GIC SPI 322).
#[inline(never)]
pub fn kick_apps_ipc() {
    smem::mem_barrier();
    // SAFETY: Hardware-verified IPQ8074/IPQ6018 WCSS->APPS IPC doorbell MMIO register
    // (`IPCINT_PHYSICAL_ADDRESS = 0x0c00_0000`, `IPCINT_OFFSET = 0x00d8_5000`, `BIT(10)`).
    unsafe {
        ptr::write_volatile(
            Q6_TO_APPS_IPC_DOORBELL_ADDR as *mut u32,
            Q6_TO_APPS_IPC_SMP2P_BIT,
        );
    }
    smem::mem_barrier();
}

/// Active SMP2P session handle maintained across the Q6 firmware lifetime.
pub struct Smp2pSession {
    apps_item: Option<Smp2pItemPtr>,
    q6_item: Option<Smp2pItemPtr>,
    slave_idx: usize,
    master_idx: Option<usize>,
    last_master_val: u32,
    stop_acked: bool,
    diag_flags: u32,
}

impl Smp2pSession {
    /// Execute the full SMP2P cold-boot / warm-restart SSR handshake and assert `ready`.
    ///
    /// Sequence:
    /// 1. Locate APPS outbound item `428` (`0x1ac`) and read `version`, `features`, and `RESTART_ACK`.
    /// 2. Locate or allocate Q6 outbound item `435` (`0x1b3`, size `0x154`).
    /// 3. Initialize fresh item OR perform warm-restart update preserving existing `entries[i].name`
    ///    slots, zeroing all `entries[i].value`, and toggling `RESTART_DONE = (!apps_ack) & 1`.
    /// 4. Kick IPC doorbell (`0x0cd8_5000 = 0x400`).
    /// 5. Poll `apps_out.flags` bit 1 (`RESTART_ACK`) in a bounded loop until it matches
    ///    `q6_out.flags` bit 0 (when `apps_feat == 1` and `apps_out` exists).
    /// 6. Assert `"slave-kernel"` `ready` (`bit 1`, `0x2`), `mem_barrier()`, and kick IPC doorbell.
    #[inline(never)]
    pub fn bring_up() -> Self {
        let mut diag_flags = 0u32;

        // Step 1: Look up APPS outbound item 428 (`0x1ac`).
        let apps_item = match smem::smem_get(SMP2P_SMEM_ITEM_APPS_TO_Q6) {
            Some((ptr_raw, len)) if len >= SMP2P_ITEM_SIZE => {
                let candidate = Smp2pItemPtr::new(ptr_raw);
                if candidate.read_magic() == SMP2P_MAGIC {
                    diag_flags |= SMP2P_DIAG_APPS_FOUND;
                    Some(candidate)
                } else {
                    None
                }
            }
            _ => None,
        };

        let (apps_ver, apps_feat, apps_ack) = match apps_item {
            Some(apps) => {
                let vf = apps.read_version_features();
                let raw_ver = vf & 0xff;
                let ver = if raw_ver == 0 { 1 } else { raw_ver.min(2) };
                let feat = (vf >> 8) & SMP2P_FEATURE_SSR_ACK;
                let ack = (apps.read_flags() >> 1) & 1;
                (ver, feat, ack)
            }
            None => (1u32, SMP2P_FEATURE_SSR_ACK, 0u32),
        };

        // Step 2: Locate or allocate Q6 outbound item 435 (`0x1b3`).
        let q6_item = match smem::smem_get_or_alloc(SMP2P_SMEM_ITEM_Q6_TO_APPS, SMP2P_ITEM_SIZE) {
            Some(ptr_raw) => {
                diag_flags |= SMP2P_DIAG_Q6_READY_PTR;
                Smp2pItemPtr::new(ptr_raw)
            }
            None => {
                return Self {
                    apps_item,
                    q6_item: None,
                    slave_idx: 0,
                    master_idx: None,
                    last_master_val: 0,
                    stop_acked: false,
                    diag_flags,
                };
            }
        };

        // Step 3: Fresh initialization vs warm restart (preserving entry name slots!).
        let cur_magic = q6_item.read_magic();
        let cur_ver = q6_item.read_version_features() & 0xff;
        let is_fresh = cur_magic != SMP2P_MAGIC || cur_ver == 0;
        let target_vf = (apps_feat << 8) | apps_ver.clamp(1, 2);
        let target_restart_done = (!apps_ack) & SMP2P_FLAG_RESTART_DONE;

        let slave_idx = if is_fresh {
            q6_item.zero_all();
            q6_item.write_magic(SMP2P_MAGIC);
            q6_item.write_pids_and_total(
                SMP2P_LOCAL_PID_Q6,
                SMP2P_REMOTE_PID_APPS,
                SMP2P_MAX_ENTRIES as u16,
            );
            q6_item.write_entry_name(0, &SLAVE_KERNEL_NAME);
            q6_item.write_entry_value(0, 0);
            q6_item.write_valid_entries(1);
            smem::mem_barrier();
            q6_item.write_version_features(target_vf);
            q6_item.write_flags(target_restart_done);
            0usize
        } else {
            diag_flags |= SMP2P_DIAG_WARM_RESTART;
            let mut valid = (q6_item.read_valid_entries() as usize).min(SMP2P_MAX_ENTRIES);

            // Preserve existing `entries[i].name` slots (Linux caches `&in->entries[i].value`),
            // and zero ALL `entries[i].value = 0` for `0..valid`.
            let mut i = 0usize;
            while i < valid {
                q6_item.write_entry_value(i, 0);
                i += 1;
            }

            let found_slot = match q6_item.find_entry_by_name(&SLAVE_KERNEL_NAME) {
                Some(idx) => idx,
                None => {
                    if valid < SMP2P_MAX_ENTRIES {
                        let new_idx = valid;
                        q6_item.write_entry_name(new_idx, &SLAVE_KERNEL_NAME);
                        q6_item.write_entry_value(new_idx, 0);
                        valid += 1;
                        smem::mem_barrier();
                        q6_item.write_valid_entries(valid as u16);
                        new_idx
                    } else {
                        q6_item.write_entry_name(0, &SLAVE_KERNEL_NAME);
                        q6_item.write_entry_value(0, 0);
                        0usize
                    }
                }
            };

            q6_item.write_pids_and_total(
                SMP2P_LOCAL_PID_Q6,
                SMP2P_REMOTE_PID_APPS,
                SMP2P_MAX_ENTRIES as u16,
            );
            smem::mem_barrier();
            q6_item.write_version_features(target_vf);

            let old_flags = q6_item.read_flags();
            let new_flags = (old_flags & !SMP2P_FLAG_RESTART_DONE) | target_restart_done;
            q6_item.write_flags(new_flags);

            found_slot
        };

        // Step 4: Kick IPC doorbell to trigger Linux `qcom_smp2p_check_ssr` + `do_ssr_ack`.
        kick_apps_ipc();

        // Step 5: Poll `apps_out.flags` bit 1 (`RESTART_ACK`) until it matches `RESTART_DONE`.
        if apps_feat == SMP2P_FEATURE_SSR_ACK {
            if let Some(apps) = apps_item {
                let expected = q6_item.read_flags() & SMP2P_FLAG_RESTART_DONE;
                let mut iter = 0u32;
                while iter < SSR_ACK_POLL_MAX_ITERS {
                    smem::mem_barrier();
                    let cur_ack = (apps.read_flags() & SMP2P_FLAG_RESTART_ACK) >> 1;
                    if cur_ack == expected {
                        diag_flags |= SMP2P_DIAG_SSR_ACKED;
                        break;
                    }
                    crate::boot_asm::cpu_pause();
                    iter += 1;
                }
            }
        }

        // Step 6: Assert `"slave-kernel"` `ready` bit (`0x02`) and kick IPC doorbell!
        let cur_val = q6_item.read_entry_value(slave_idx);
        q6_item.write_entry_value(slave_idx, cur_val | SMP2P_SLAVE_BIT_READY);
        kick_apps_ipc();
        diag_flags |= SMP2P_DIAG_READY_SENT;

        // Capture initial `"master-kernel"` slot & value for clean stop-request edge detection.
        let (master_idx, last_master_val) = match apps_item {
            Some(apps) => match apps.find_entry_by_name(&MASTER_KERNEL_NAME) {
                Some(idx) => {
                    let val = apps.read_entry_value(idx);
                    (Some(idx), val)
                }
                None => (None, 0u32),
            },
            None => (None, 0u32),
        };

        Self {
            apps_item,
            q6_item: Some(q6_item),
            slave_idx,
            master_idx,
            last_master_val,
            stop_acked: false,
            diag_flags,
        }
    }

    /// Diagnostic status bitflags describing SMP2P handshake progress.
    pub fn diag_flags(&self) -> u32 {
        self.diag_flags
    }

    /// Poll `"master-kernel"` in APPS outbound item `428` for a `stop` (`bit 1`) or
    /// `shutdown` (`bit 0`) request.
    ///
    /// When a rising edge (or newly observed stop/shutdown bit while not yet acked) occurs,
    /// asserts `"slave-kernel"` `stop-ack` (`bit 3`, `0x08`), executes `mem_barrier()`,
    /// kicks `0x0cd8_5000 = 0x400`, and returns `true`.
    pub fn poll_stop_request(&mut self) -> bool {
        if self.stop_acked {
            return false;
        }
        let q6 = match self.q6_item {
            Some(item) => item,
            None => {
                return false;
            }
        };
        let apps = match self.apps_item {
            Some(item) => item,
            None => {
                // Retry lookup in case APPS populated item 428 after boot.
                match smem::smem_get(SMP2P_SMEM_ITEM_APPS_TO_Q6) {
                    Some((ptr_raw, len)) if len >= SMP2P_ITEM_SIZE => {
                        let candidate = Smp2pItemPtr::new(ptr_raw);
                        if candidate.read_magic() == SMP2P_MAGIC {
                            self.apps_item = Some(candidate);
                            self.diag_flags |= SMP2P_DIAG_APPS_FOUND;
                            candidate
                        } else {
                            return false;
                        }
                    }
                    _ => {
                        return false;
                    }
                }
            }
        };

        let m_idx = match self.master_idx {
            Some(idx) => idx,
            None => match apps.find_entry_by_name(&MASTER_KERNEL_NAME) {
                Some(idx) => {
                    self.master_idx = Some(idx);
                    idx
                }
                None => {
                    return false;
                }
            },
        };

        smem::mem_barrier();
        let cur_val = apps.read_entry_value(m_idx);
        let stop_mask = SMP2P_MASTER_BIT_SHUTDOWN | SMP2P_MASTER_BIT_STOP;
        let rising = (cur_val & !self.last_master_val) & stop_mask;
        self.last_master_val = cur_val;

        if rising != 0 {
            let prev = q6.read_entry_value(self.slave_idx);
            q6.write_entry_value(self.slave_idx, prev | SMP2P_SLAVE_BIT_STOP_ACK);
            kick_apps_ipc();
            self.stop_acked = true;
            self.diag_flags |= SMP2P_DIAG_STOP_ACKED;
            return true;
        }

        false
    }

    /// Assert `"slave-kernel"` `fatal` (`bit 0`, `0x01`) on panic/fault paths and kick APPS.
    pub fn signal_fatal_best_effort() {
        if let Some((ptr_raw, len)) = smem::smem_get(SMP2P_SMEM_ITEM_Q6_TO_APPS) {
            if len >= SMP2P_ITEM_SIZE {
                let q6 = Smp2pItemPtr::new(ptr_raw);
                if q6.read_magic() == SMP2P_MAGIC {
                    if let Some(idx) = q6.find_entry_by_name(&SLAVE_KERNEL_NAME) {
                        let prev = q6.read_entry_value(idx);
                        q6.write_entry_value(idx, prev | SMP2P_SLAVE_BIT_FATAL);
                        kick_apps_ipc();
                    }
                }
            }
        }
    }
}
