//! Qualcomm IPQ8074 / IPQ6018 bare-metal SMEM & TCSR hardware spinlock driver.
//!
//! Matches Linux `drivers/soc/qcom/smem.c` and `drivers/hwspinlock/qcom_hwspinlock.c`
//! byte-for-byte for the 1 MiB SMEM region at `0x4ab0_0000` and TCSR mutex 3 at
//! `0x0190_8000` (WCSS/Q6 host ID = `1`, TCSR spinlock owner ID = `2`).
//!
//! Lookup and allocation follow the 3-way dispatch:
//! 1. `$TOC` (`0x4abf_f000`) private partition `(host0=0, host1=1)` or `(1, 0)`
//!    (supporting both uncached forward walk and cached reverse walk).
//! 2. If `(smem_header.version[7] >> 16) == 12`, `$TOC` global partition `(0xfffe, 0xfffe)`
//!    (uncached + cached walk).
//! 3. Legacy `smem_header.toc[item]` global heap (`allocated`, `offset`, `size`, `aux_base`).

use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{fence, Ordering};

/// Physical base address of the Qualcomm SMEM region on IPQ8074 / IPQ6018.
pub const SMEM_BASE: usize = 0x4ab0_0000;

/// Total size of the SMEM region (1 MiB).
pub const SMEM_SIZE: usize = 0x0010_0000;

/// Offset of the SMEM partition table (`$TOC`) at the final 4 KiB page of SMEM (`0x4abf_f000`).
pub const SMEM_PTABLE_OFFSET: usize = SMEM_SIZE - 0x1000;

/// Physical address of TCSR hardware spinlock 3 (`hwlock@1905000`, stride `0x1000`).
pub const TCSR_MUTEX_SMEM_ADDR: usize = 0x0190_8000;

/// Q6/WCSS owner ID written to TCSR hardware spinlock 3 (`SMEM_HOST_ID_TO_HWSPINLOCK_ID(1) = 2`).
pub const TCSR_Q6_OWNER_ID: u32 = 2;

/// Maximum bounded spin iterations when acquiring TCSR mutex 3.
const TCSR_LOCK_MAX_ITERS: u32 = 1_000_000;

/// SMEM host identifier for APPS (Linux ARM64).
pub const SMEM_HOST_APPS: u16 = 0;

/// SMEM host identifier for WCSS (Hexagon Q6).
pub const SMEM_HOST_WCSS: u16 = 1;

/// SMEM host identifier for the v12 global partition.
pub const SMEM_GLOBAL_HOST: u16 = 0xfffe;

/// Partition table magic (`b"$TOC"` little-endian).
const SMEM_PTABLE_MAGIC: u32 = 0x434f_5424;

/// Partition header magic (`b"$PRT"` little-endian).
const SMEM_PART_MAGIC: u32 = 0x5452_5024;

/// Private entry canary (`0xa5a5`).
const SMEM_PRIVATE_CANARY: u16 = 0xa5a5;

/// SMEM global partition major version (`version[7] >> 16 == 12`).
const SMEM_VERSION_GLOBAL_PARTITION: u32 = 12;

/// Number of entries in the legacy `smem_header.toc[]` table.
const SMEM_ITEM_COUNT: u16 = 512;

/// Offset of `smem_header.version[7]` (`0x40 + 7 * 4 = 0x5c`).
const SMEM_HDR_VERSION_7_OFF: usize = 0x5c;
const SMEM_HDR_INITIALIZED_OFF: usize = 0xc0;
const SMEM_HDR_FREE_OFFSET_OFF: usize = 0xc4;
const SMEM_HDR_AVAILABLE_OFF: usize = 0xc8;
const SMEM_HDR_TOC_OFF: usize = 0xd0;

/// Size of a legacy `smem_global_entry` in `smem_header.toc[]`.
const SMEM_GLOBAL_ENTRY_SIZE: usize = 16;

/// Maximum number of 48-byte `smem_ptable_entry` records fitting inside the 4 KiB `$TOC` page.
const SMEM_PTABLE_MAX_ENTRIES: usize = (0x1000 - 0x20) / 0x30;

/// Size of `smem_partition_header` (32 bytes).
const SMEM_PART_HDR_SIZE: usize = 0x20;

/// Size of `smem_private_entry` (16 bytes).
const SMEM_PRIV_ENTRY_SIZE: usize = 16;

/// Full Hexagon memory ordering barrier (`fence(SeqCst)` + `barrier` + `syncht`).
///
/// Ensures all preceding uncached DDR/MMIO writes are globally visible to APPS before
/// subsequent doorbell writes or lock releases, and orders subsequent reads after lock
/// acquisition or status flag observation.
#[inline(always)]
pub fn mem_barrier() {
    fence(Ordering::SeqCst);
    #[cfg(target_arch = "hexagon")]
    {
        // SAFETY: `barrier` and `syncht` are architectural Hexagon ordering instructions
        // that synchronize memory transactions across hardware threads and bus fabric.
        unsafe {
            core::arch::asm!("barrier", "syncht", options(nostack, preserves_flags));
        }
    }
}

/// RAII guard for Qualcomm TCSR hardware spinlock 3 (`0x0190_8000`, Q6 owner ID = `2`).
///
/// Automatically releases the hardware spinlock (`write 0`) on drop so an early return can
/// never leave SMEM deadlocked against APPS.
pub struct TcsrLockGuard {
    acquired: bool,
}

impl TcsrLockGuard {
    /// Attempt to acquire TCSR hardware spinlock 3 within a bounded spin budget.
    pub fn try_acquire() -> Option<Self> {
        let reg = TCSR_MUTEX_SMEM_ADDR as *mut u32;
        let mut iter = 0u32;
        while iter < TCSR_LOCK_MAX_ITERS {
            // SAFETY: Direct MMIO write/read to IPQ8074/IPQ6018 TCSR mutex 3 at 0x0190_8000.
            unsafe {
                ptr::write_volatile(reg, TCSR_Q6_OWNER_ID);
            }
            mem_barrier();
            let owner = unsafe { ptr::read_volatile(reg) };
            if owner == TCSR_Q6_OWNER_ID {
                return Some(Self { acquired: true });
            }
            crate::boot_asm::cpu_pause();
            iter += 1;
        }
        None
    }
}

impl Drop for TcsrLockGuard {
    fn drop(&mut self) {
        if self.acquired {
            mem_barrier();
            let reg = TCSR_MUTEX_SMEM_ADDR as *mut u32;
            // SAFETY: Release TCSR mutex 3 owned by Q6.
            unsafe {
                ptr::write_volatile(reg, 0u32);
            }
            mem_barrier();
            self.acquired = false;
        }
    }
}

/// Descriptor for a validated SMEM partition located via `$TOC`.
#[derive(Clone, Copy)]
struct SmemPartition {
    phdr_addr: usize,
    size: usize,
    cacheline: usize,
}

#[repr(C)]
struct SmemPtableEntry {
    offset: u32,
    size: u32,
    flags: u32,
    host0: u16,
    host1: u16,
    cacheline: u32,
    reserved: [u32; 7],
}

#[repr(C)]
struct SmemPartitionHeader {
    magic: u32,
    host0: u16,
    host1: u16,
    size: u32,
    offset_free_uncached: u32,
    offset_free_cached: u32,
    reserved: [u32; 3],
}

#[repr(C)]
struct SmemPrivateEntry {
    canary: u16,
    item: u16,
    size: u32,
    padding_data: u16,
    padding_hdr: u16,
    reserved: u32,
}

#[repr(C)]
struct SmemGlobalEntry {
    allocated: u32,
    offset: u32,
    size: u32,
    aux_base: u32,
}

const _: () = assert!(size_of::<SmemPtableEntry>() == 0x30);
const _: () = assert!(size_of::<SmemPartitionHeader>() == SMEM_PART_HDR_SIZE);
const _: () = assert!(size_of::<SmemPrivateEntry>() == SMEM_PRIV_ENTRY_SIZE);
const _: () = assert!(size_of::<SmemGlobalEntry>() == SMEM_GLOBAL_ENTRY_SIZE);

#[inline]
fn align_up(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    let sum = value.checked_add(mask)?;
    Some(sum & !mask)
}

#[inline]
unsafe fn read_u32_at(addr: usize) -> u32 {
    ptr::read_volatile(addr as *const u32)
}

#[inline]
unsafe fn write_u32_at(addr: usize, value: u32) {
    ptr::write_volatile(addr as *mut u32, value);
}

#[inline]
unsafe fn zero_volatile_bytes(base: *mut u8, len: usize) {
    let mut idx = 0usize;
    while idx < len {
        ptr::write_volatile(base.add(idx), 0u8);
        idx += 1;
    }
}

/// Check whether `smem_header.version[7] >> 16 == 12` (SMEM v12 global partition mode).
fn has_v12_global_partition() -> bool {
    // SAFETY: Reading `smem_header.version[7]` at `SMEM_BASE + 0x5c`.
    let ver7 = unsafe { read_u32_at(SMEM_BASE + SMEM_HDR_VERSION_7_OFF) };
    (ver7 >> 16) == SMEM_VERSION_GLOBAL_PARTITION
}

/// Search the `$TOC` partition table at `0x4abf_f000` for a partition matching `(target_a, target_b)`
/// in either host order, and validate its `$PRT` partition header.
fn find_ptable_partition(target_a: u16, target_b: u16) -> Option<SmemPartition> {
    let ptable_addr = SMEM_BASE + SMEM_PTABLE_OFFSET;
    // SAFETY: Reading `$TOC` header fields at the final 4 KiB of the 1 MiB SMEM region.
    unsafe {
        let magic = read_u32_at(ptable_addr);
        if magic != SMEM_PTABLE_MAGIC {
            return None;
        }
        let version = read_u32_at(ptable_addr + 4);
        if version != 1 {
            return None;
        }
        let raw_count = read_u32_at(ptable_addr + 8) as usize;
        let count = raw_count.min(SMEM_PTABLE_MAX_ENTRIES);

        let mut idx = 0usize;
        while idx < count {
            let entry_ptr =
                (ptable_addr + 0x20 + idx * size_of::<SmemPtableEntry>()) as *const SmemPtableEntry;
            let host0 = ptr::read_volatile(ptr::addr_of!((*entry_ptr).host0));
            let host1 = ptr::read_volatile(ptr::addr_of!((*entry_ptr).host1));
            let matches = (host0 == target_a && host1 == target_b)
                || (host0 == target_b && host1 == target_a);

            if matches {
                let offset = ptr::read_volatile(ptr::addr_of!((*entry_ptr).offset)) as usize;
                let size = ptr::read_volatile(ptr::addr_of!((*entry_ptr).size)) as usize;
                let cacheline = ptr::read_volatile(ptr::addr_of!((*entry_ptr).cacheline)) as usize;

                if offset == 0 || size < SMEM_PART_HDR_SIZE {
                    idx += 1;
                    continue;
                }
                let end = match offset.checked_add(size) {
                    Some(v) => v,
                    None => {
                        idx += 1;
                        continue;
                    }
                };
                if end > SMEM_SIZE {
                    idx += 1;
                    continue;
                }

                let phdr_addr = SMEM_BASE + offset;
                let phdr = phdr_addr as *const SmemPartitionHeader;
                let p_magic = ptr::read_volatile(ptr::addr_of!((*phdr).magic));
                if p_magic != SMEM_PART_MAGIC {
                    idx += 1;
                    continue;
                }
                let p_host0 = ptr::read_volatile(ptr::addr_of!((*phdr).host0));
                let p_host1 = ptr::read_volatile(ptr::addr_of!((*phdr).host1));
                let p_matches = (p_host0 == target_a && p_host1 == target_b)
                    || (p_host0 == target_b && p_host1 == target_a);
                if !p_matches {
                    idx += 1;
                    continue;
                }
                let p_size = ptr::read_volatile(ptr::addr_of!((*phdr).size)) as usize;
                if p_size < SMEM_PART_HDR_SIZE || p_size > size {
                    idx += 1;
                    continue;
                }

                return Some(SmemPartition {
                    phdr_addr,
                    size: p_size,
                    cacheline,
                });
            }

            idx += 1;
        }
    }
    None
}

/// Walk both the uncached (forward) and cached (reverse) item lists of an SMEM partition.
fn partition_lookup(part: SmemPartition, item: u16) -> Option<(*mut u8, usize)> {
    let phdr = part.phdr_addr as *const SmemPartitionHeader;
    // SAFETY: `part` has been bounds-checked within `SMEM_BASE..SMEM_BASE+SMEM_SIZE`.
    unsafe {
        let off_uncached = ptr::read_volatile(ptr::addr_of!((*phdr).offset_free_uncached)) as usize;
        let off_cached = ptr::read_volatile(ptr::addr_of!((*phdr).offset_free_cached)) as usize;

        // 1. Uncached forward walk: `phdr + 0x20` .. `phdr + offset_free_uncached`
        if off_uncached >= SMEM_PART_HDR_SIZE && off_uncached <= part.size {
            let mut cur = part.phdr_addr + SMEM_PART_HDR_SIZE;
            let end = part.phdr_addr + off_uncached;

            while cur.saturating_add(SMEM_PRIV_ENTRY_SIZE) <= end {
                let entry = cur as *const SmemPrivateEntry;
                let canary = ptr::read_volatile(ptr::addr_of!((*entry).canary));
                if canary != SMEM_PRIVATE_CANARY {
                    break;
                }
                let entry_item = ptr::read_volatile(ptr::addr_of!((*entry).item));
                let entry_size = ptr::read_volatile(ptr::addr_of!((*entry).size)) as usize;
                let padding_data =
                    ptr::read_volatile(ptr::addr_of!((*entry).padding_data)) as usize;
                let padding_hdr = ptr::read_volatile(ptr::addr_of!((*entry).padding_hdr)) as usize;

                let payload = match cur
                    .checked_add(SMEM_PRIV_ENTRY_SIZE)
                    .and_then(|v| v.checked_add(padding_hdr))
                {
                    Some(v) => v,
                    None => {
                        break;
                    }
                };
                let next = match payload.checked_add(entry_size) {
                    Some(v) => v,
                    None => {
                        break;
                    }
                };
                if next > end || next <= cur {
                    break;
                }

                if entry_item == item {
                    let data_len = entry_size.saturating_sub(padding_data);
                    return Some((payload as *mut u8, data_len));
                }

                cur = next;
            }
        }

        // 2. Cached reverse walk: starts at `phdr + part.size - align_up(16, cacheline)`
        //    down to `phdr + offset_free_cached` (for reading APPS cached items such as 428).
        if off_cached >= SMEM_PART_HDR_SIZE && off_cached <= part.size {
            let aligned_hdr =
                if part.cacheline >= SMEM_PRIV_ENTRY_SIZE && part.cacheline.is_power_of_two() {
                    part.cacheline
                } else {
                    SMEM_PRIV_ENTRY_SIZE
                };

            let limit = part.phdr_addr + off_cached;
            let min_addr = part.phdr_addr + SMEM_PART_HDR_SIZE;
            let mut cur = match part
                .phdr_addr
                .checked_add(part.size)?
                .checked_sub(aligned_hdr)
            {
                Some(v) => v,
                None => {
                    return None;
                }
            };

            while cur > limit && cur >= min_addr {
                let entry = cur as *const SmemPrivateEntry;
                let canary = ptr::read_volatile(ptr::addr_of!((*entry).canary));
                if canary != SMEM_PRIVATE_CANARY {
                    break;
                }
                let entry_item = ptr::read_volatile(ptr::addr_of!((*entry).item));
                let entry_size = ptr::read_volatile(ptr::addr_of!((*entry).size)) as usize;
                let padding_data =
                    ptr::read_volatile(ptr::addr_of!((*entry).padding_data)) as usize;

                let payload = match cur.checked_sub(entry_size) {
                    Some(v) => v,
                    None => {
                        break;
                    }
                };
                if payload < limit || payload < min_addr {
                    break;
                }

                if entry_item == item {
                    let data_len = entry_size.saturating_sub(padding_data);
                    return Some((payload as *mut u8, data_len));
                }

                let next = match payload.checked_sub(aligned_hdr) {
                    Some(v) => v,
                    None => {
                        break;
                    }
                };
                if next >= cur {
                    break;
                }
                cur = next;
            }
        }
    }

    None
}

/// Allocate a new uncached item inside `part` while holding `TcsrLockGuard`.
///
/// Re-checks whether `item` already exists after acquiring the lock, zeroes the payload,
/// issues `mem_barrier()`, and finally advances `offset_free_uncached`.
fn partition_alloc_uncached(part: SmemPartition, item: u16, size: usize) -> Option<*mut u8> {
    let _guard = TcsrLockGuard::try_acquire()?;
    mem_barrier();

    if let Some((existing_ptr, existing_len)) = partition_lookup(part, item) {
        if existing_len >= size {
            return Some(existing_ptr);
        }
        return None;
    }

    let alloc_size = align_up(size.max(8), 8)?;
    let padding_data = (alloc_size - size) as u16;
    let total_needed = SMEM_PRIV_ENTRY_SIZE.checked_add(alloc_size)?;

    let phdr = part.phdr_addr as *mut SmemPartitionHeader;
    // SAFETY: Protected by TCSR hardware spinlock 3 and validated against partition bounds.
    unsafe {
        let off_uncached = ptr::read_volatile(ptr::addr_of!((*phdr).offset_free_uncached)) as usize;
        let off_cached = ptr::read_volatile(ptr::addr_of!((*phdr).offset_free_cached)) as usize;
        if off_uncached < SMEM_PART_HDR_SIZE || off_uncached > part.size {
            return None;
        }
        let new_off_uncached = off_uncached.checked_add(total_needed)?;
        if new_off_uncached > part.size {
            return None;
        }
        if off_cached >= SMEM_PART_HDR_SIZE && new_off_uncached > off_cached {
            return None;
        }

        let entry_addr = part.phdr_addr + off_uncached;
        let entry = entry_addr as *mut SmemPrivateEntry;
        ptr::write_volatile(ptr::addr_of_mut!((*entry).canary), SMEM_PRIVATE_CANARY);
        ptr::write_volatile(ptr::addr_of_mut!((*entry).item), item);
        ptr::write_volatile(ptr::addr_of_mut!((*entry).size), alloc_size as u32);
        ptr::write_volatile(ptr::addr_of_mut!((*entry).padding_data), padding_data);
        ptr::write_volatile(ptr::addr_of_mut!((*entry).padding_hdr), 0u16);
        ptr::write_volatile(ptr::addr_of_mut!((*entry).reserved), 0u32);

        let payload_ptr = (entry_addr + SMEM_PRIV_ENTRY_SIZE) as *mut u8;
        zero_volatile_bytes(payload_ptr, alloc_size);

        // Publish entry header and zeroed payload before advancing `offset_free_uncached`.
        mem_barrier();
        ptr::write_volatile(
            ptr::addr_of_mut!((*phdr).offset_free_uncached),
            new_off_uncached as u32,
        );
        mem_barrier();

        Some(payload_ptr)
    }
}

/// Look up an SMEM item in the legacy `smem_header.toc[item]` table.
fn legacy_toc_lookup(item: u16) -> Option<(*mut u8, usize)> {
    if item >= SMEM_ITEM_COUNT {
        return None;
    }
    let entry_addr = SMEM_BASE + SMEM_HDR_TOC_OFF + (item as usize) * SMEM_GLOBAL_ENTRY_SIZE;
    let entry = entry_addr as *const SmemGlobalEntry;
    // SAFETY: `item < 512`, so `entry_addr` lies inside `smem_header.toc[512]`.
    unsafe {
        let initialized = read_u32_at(SMEM_BASE + SMEM_HDR_INITIALIZED_OFF);
        if initialized == 0 {
            return None;
        }
        let allocated = ptr::read_volatile(ptr::addr_of!((*entry).allocated));
        if allocated == 0 {
            return None;
        }
        let offset = ptr::read_volatile(ptr::addr_of!((*entry).offset)) as usize;
        let size = ptr::read_volatile(ptr::addr_of!((*entry).size)) as usize;
        let aux_base = (ptr::read_volatile(ptr::addr_of!((*entry).aux_base)) & !3u32) as usize;

        if size == 0 {
            return None;
        }
        let base = if aux_base == 0 { SMEM_BASE } else { aux_base };
        if base == SMEM_BASE {
            let end = offset.checked_add(size)?;
            if end > SMEM_SIZE {
                return None;
            }
        }
        let ptr_addr = base.checked_add(offset)?;
        Some((ptr_addr as *mut u8, size))
    }
}

/// Allocate an SMEM item in the legacy `smem_header.toc[item]` heap under `TcsrLockGuard`.
fn legacy_toc_alloc(item: u16, size: usize) -> Option<*mut u8> {
    if item >= SMEM_ITEM_COUNT {
        return None;
    }
    let _guard = TcsrLockGuard::try_acquire()?;
    mem_barrier();

    if let Some((existing_ptr, existing_len)) = legacy_toc_lookup(item) {
        if existing_len >= size {
            return Some(existing_ptr);
        }
        return None;
    }

    let alloc_size = align_up(size.max(8), 8)?;
    let entry_addr = SMEM_BASE + SMEM_HDR_TOC_OFF + (item as usize) * SMEM_GLOBAL_ENTRY_SIZE;
    let entry = entry_addr as *mut SmemGlobalEntry;

    // SAFETY: Protected by TCSR hardware spinlock 3 and validated against `SMEM_SIZE`.
    unsafe {
        let initialized = read_u32_at(SMEM_BASE + SMEM_HDR_INITIALIZED_OFF);
        if initialized == 0 {
            return None;
        }
        let free_offset = read_u32_at(SMEM_BASE + SMEM_HDR_FREE_OFFSET_OFF) as usize;
        let available = read_u32_at(SMEM_BASE + SMEM_HDR_AVAILABLE_OFF) as usize;
        if available < alloc_size {
            return None;
        }
        let new_free_offset = free_offset.checked_add(alloc_size)?;
        if new_free_offset > SMEM_SIZE {
            return None;
        }

        let payload_ptr = (SMEM_BASE + free_offset) as *mut u8;
        zero_volatile_bytes(payload_ptr, alloc_size);

        ptr::write_volatile(ptr::addr_of_mut!((*entry).offset), free_offset as u32);
        ptr::write_volatile(ptr::addr_of_mut!((*entry).size), alloc_size as u32);
        ptr::write_volatile(ptr::addr_of_mut!((*entry).aux_base), 0u32);

        write_u32_at(SMEM_BASE + SMEM_HDR_FREE_OFFSET_OFF, new_free_offset as u32);
        write_u32_at(
            SMEM_BASE + SMEM_HDR_AVAILABLE_OFF,
            (available - alloc_size) as u32,
        );

        // Publish zeroed payload and TOC metadata before setting `allocated = 1`.
        mem_barrier();
        ptr::write_volatile(ptr::addr_of_mut!((*entry).allocated), 1u32);
        mem_barrier();

        Some(payload_ptr)
    }
}

/// Look up an existing SMEM item using the 3-way Linux `smem.c` dispatch:
/// 1. Private partition `(0, 1)` / `(1, 0)` (uncached + cached walk)
/// 2. Global partition `(0xfffe, 0xfffe)` when `(version[7] >> 16) == 12`
/// 3. Legacy `smem_header.toc[item]`
pub fn smem_get(item: u16) -> Option<(*mut u8, usize)> {
    mem_barrier();

    if let Some(priv_part) = find_ptable_partition(SMEM_HOST_APPS, SMEM_HOST_WCSS) {
        if let Some(found) = partition_lookup(priv_part, item) {
            return Some(found);
        }
    }

    if has_v12_global_partition() {
        if let Some(global_part) = find_ptable_partition(SMEM_GLOBAL_HOST, SMEM_GLOBAL_HOST) {
            if let Some(found) = partition_lookup(global_part, item) {
                return Some(found);
            }
        }
    }

    legacy_toc_lookup(item)
}

/// Look up an existing SMEM item or allocate it under TCSR hardware spinlock 3 using the
/// 3-way dispatch (`private (0,1)` -> `v12 global (0xfffe,0xfffe)` -> `legacy toc`).
pub fn smem_get_or_alloc(item: u16, size: usize) -> Option<*mut u8> {
    if let Some((ptr_out, len)) = smem_get(item) {
        if len >= size {
            return Some(ptr_out);
        }
        return None;
    }

    if let Some(priv_part) = find_ptable_partition(SMEM_HOST_APPS, SMEM_HOST_WCSS) {
        return partition_alloc_uncached(priv_part, item, size);
    }

    if has_v12_global_partition() {
        if let Some(global_part) = find_ptable_partition(SMEM_GLOBAL_HOST, SMEM_GLOBAL_HOST) {
            return partition_alloc_uncached(global_part, item, size);
        }
    }

    legacy_toc_alloc(item, size)
}

/// Write a NUL-terminated ASCII crash reason into Qualcomm SMEM item `421`
/// (`WCSS_CRASH_REASON`), targeting the global/legacy partition that Linux
/// `qcom_smem_get(QCOM_SMEM_HOST_ANY, 421, &len)` reads in `q6v5_fatal_interrupt()`,
/// and mirroring to private partition `(0, 1)` if an entry already exists there.
pub fn write_crash_reason_smem(msg: &[u8]) -> bool {
    const WCSS_CRASH_REASON_ITEM: u16 = 421;
    const DEFAULT_CRASH_REASON_SIZE: usize = 128;

    let mut wrote = false;

    // Helper closure to copy NUL-terminated ASCII bytes into a validated SMEM slot.
    let write_slot = |ptr_raw: *mut u8, slot_len: usize| -> bool {
        if slot_len == 0 {
            return false;
        }
        let copy_len = msg.len().min(slot_len - 1);
        // SAFETY: `ptr_raw` points to a validated `slot_len`-byte SMEM item.
        unsafe {
            let mut i = 0usize;
            while i < copy_len {
                ptr::write_volatile(ptr_raw.add(i), msg[i]);
                i += 1;
            }
            ptr::write_volatile(ptr_raw.add(copy_len), 0u8);
        }
        true
    };

    // 1. Global v12 partition or legacy TOC (read by `qcom_smem_get(QCOM_SMEM_HOST_ANY, 421)`).
    if has_v12_global_partition() {
        if let Some(global_part) = find_ptable_partition(SMEM_GLOBAL_HOST, SMEM_GLOBAL_HOST) {
            if let Some((ptr_raw, len)) = partition_lookup(global_part, WCSS_CRASH_REASON_ITEM) {
                wrote |= write_slot(ptr_raw, len);
            } else if let Some(ptr_raw) = partition_alloc_uncached(
                global_part,
                WCSS_CRASH_REASON_ITEM,
                DEFAULT_CRASH_REASON_SIZE,
            ) {
                wrote |= write_slot(ptr_raw, DEFAULT_CRASH_REASON_SIZE);
            }
        }
    }

    if !wrote {
        if let Some((ptr_raw, len)) = legacy_toc_lookup(WCSS_CRASH_REASON_ITEM) {
            wrote |= write_slot(ptr_raw, len);
        } else if let Some(ptr_raw) =
            legacy_toc_alloc(WCSS_CRASH_REASON_ITEM, DEFAULT_CRASH_REASON_SIZE)
        {
            wrote |= write_slot(ptr_raw, DEFAULT_CRASH_REASON_SIZE);
        }
    }

    // 2. Also mirror into private partition `(0, 1)` if item 421 already exists there.
    if let Some(priv_part) = find_ptable_partition(SMEM_HOST_APPS, SMEM_HOST_WCSS) {
        if let Some((ptr_raw, len)) = partition_lookup(priv_part, WCSS_CRASH_REASON_ITEM) {
            wrote |= write_slot(ptr_raw, len);
        }
    }

    mem_barrier();
    wrote
}
