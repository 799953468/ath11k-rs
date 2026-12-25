//! Bare-metal `#![no_std]` DDR heap allocator for Qualcomm Hexagon Q6 firmware.
//!
//! Backed by a fixed 1 MiB static pool placed in `.bss.q6_heap` (zero-filesz DDR segment).
//! Implements an intrusive address-sorted free-list allocator with bidirectional block
//! coalescing.
//!
//! IMPORTANT: Bare-metal Q6 executes single-threaded on hardware thread T0 with MMU/caches
//! disabled (`syscfg = 0x28`, GIE = 0). On Hexagon QDSP6v55, `memw_locked` (LL/SC) on
//! uncached memory is architecturally undefined and can fault or livelock, so this
//! allocator intentionally avoids `AtomicU32::compare_exchange` (`memw_locked`) and uses
//! a compiler-fenced single-core reentrancy guard instead.

use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;
use core::mem::size_of;
use core::ptr;
use core::sync::atomic::{compiler_fence, Ordering};

/// Total heap arena size in Q6 DDR (1 MiB).
pub const Q6_HEAP_SIZE: usize = 1024 * 1024;

/// Minimum alignment and block granularity (16 bytes).
const MIN_ALIGN: usize = 16;

/// Minimum splittable free-block size (must hold `FreeBlock`).
const MIN_BLOCK_SIZE: usize = 16;

/// Size of the header stored immediately before every allocated user pointer.
const ALLOC_HEADER_SIZE: usize = size_of::<AllocHeader>();

#[repr(C, align(16))]
struct HeapArena {
    bytes: [u8; Q6_HEAP_SIZE],
}

#[link_section = ".bss.q6_heap"]
static mut HEAP_ARENA: HeapArena = HeapArena {
    bytes: [0u8; Q6_HEAP_SIZE],
};

#[repr(C)]
struct FreeBlock {
    size: usize,
    next: *mut FreeBlock,
}

#[repr(C)]
struct AllocHeader {
    block_start: usize,
    block_size: usize,
}

/// Live diagnostic snapshot of the bare-metal Q6 DDR heap allocator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Q6HeapStats {
    pub total_bytes: u32,
    pub used_bytes: u32,
    pub free_bytes: u32,
    pub peak_used_bytes: u32,
    pub alloc_count: u32,
    pub dealloc_count: u32,
    pub oom_count: u32,
    pub free_block_count: u32,
}

struct HeapInner {
    initialized: bool,
    arena_start: usize,
    arena_end: usize,
    head: *mut FreeBlock,
    used_bytes: usize,
    peak_used_bytes: usize,
    alloc_count: u32,
    dealloc_count: u32,
    oom_count: u32,
}

impl HeapInner {
    const fn new() -> Self {
        Self {
            initialized: false,
            arena_start: 0,
            arena_end: 0,
            head: ptr::null_mut(),
            used_bytes: 0,
            peak_used_bytes: 0,
            alloc_count: 0,
            dealloc_count: 0,
            oom_count: 0,
        }
    }

    /// Initialize the free list to span the entire static DDR heap arena.
    unsafe fn ensure_init(&mut self) {
        if self.initialized {
            return;
        }
        let arena_ptr = ptr::addr_of_mut!(HEAP_ARENA.bytes) as *mut u8;
        let base = arena_ptr as usize;
        let aligned_base = align_up(base, MIN_ALIGN);
        let pad = aligned_base.saturating_sub(base);
        if pad < Q6_HEAP_SIZE {
            let usable = (Q6_HEAP_SIZE - pad) & !(MIN_ALIGN - 1);
            if usable >= MIN_BLOCK_SIZE {
                let first = aligned_base as *mut FreeBlock;
                (*first).size = usable;
                (*first).next = ptr::null_mut();
                self.head = first;
                self.arena_start = aligned_base;
                self.arena_end = aligned_base.saturating_add(usable);
            }
        }
        self.used_bytes = 0;
        self.peak_used_bytes = 0;
        self.alloc_count = 0;
        self.dealloc_count = 0;
        self.oom_count = 0;
        self.initialized = true;
    }

    unsafe fn alloc_inner(&mut self, layout: Layout) -> *mut u8 {
        self.ensure_init();

        let align = layout.align().max(MIN_ALIGN);
        let payload_size = match align_up_checked(layout.size().max(1), MIN_ALIGN) {
            Some(sz) => sz,
            None => {
                self.oom_count = self.oom_count.saturating_add(1);
                return ptr::null_mut();
            }
        };

        let mut prev: *mut FreeBlock = ptr::null_mut();
        let mut curr = self.head;

        while !curr.is_null() {
            let block_start = curr as usize;
            let block_size = (*curr).size;

            let min_user_addr = match block_start.checked_add(ALLOC_HEADER_SIZE) {
                Some(addr) => addr,
                None => {
                    self.oom_count = self.oom_count.saturating_add(1);
                    return ptr::null_mut();
                }
            };
            let user_addr = match align_up_checked(min_user_addr, align) {
                Some(addr) => addr,
                None => {
                    self.oom_count = self.oom_count.saturating_add(1);
                    return ptr::null_mut();
                }
            };
            let end_unaligned = match user_addr.checked_add(payload_size) {
                Some(addr) => addr,
                None => {
                    self.oom_count = self.oom_count.saturating_add(1);
                    return ptr::null_mut();
                }
            };
            let alloc_end = match align_up_checked(end_unaligned, MIN_ALIGN) {
                Some(addr) => addr,
                None => {
                    self.oom_count = self.oom_count.saturating_add(1);
                    return ptr::null_mut();
                }
            };

            let needed = alloc_end - block_start;
            if block_size >= needed {
                let next_block = (*curr).next;
                let remainder = block_size - needed;
                let taken_size: usize;
                let replacement: *mut FreeBlock;

                if remainder >= MIN_BLOCK_SIZE {
                    let tail = alloc_end as *mut FreeBlock;
                    (*tail).size = remainder;
                    (*tail).next = next_block;
                    taken_size = needed;
                    replacement = tail;
                } else {
                    taken_size = block_size;
                    replacement = next_block;
                }

                if prev.is_null() {
                    self.head = replacement;
                } else {
                    (*prev).next = replacement;
                }

                let header_ptr = (user_addr - ALLOC_HEADER_SIZE) as *mut AllocHeader;
                (*header_ptr).block_start = block_start;
                (*header_ptr).block_size = taken_size;

                self.used_bytes = self.used_bytes.saturating_add(taken_size);
                if self.used_bytes > self.peak_used_bytes {
                    self.peak_used_bytes = self.used_bytes;
                }
                self.alloc_count = self.alloc_count.wrapping_add(1);
                return user_addr as *mut u8;
            }

            prev = curr;
            curr = (*curr).next;
        }

        self.oom_count = self.oom_count.saturating_add(1);
        ptr::null_mut()
    }

    unsafe fn dealloc_inner(&mut self, ptr_raw: *mut u8) {
        if ptr_raw.is_null() {
            return;
        }
        self.ensure_init();

        let user_addr = ptr_raw as usize;
        if user_addr < self.arena_start.saturating_add(ALLOC_HEADER_SIZE)
            || user_addr >= self.arena_end
        {
            return;
        }
        let header_ptr = (user_addr - ALLOC_HEADER_SIZE) as *mut AllocHeader;
        let block_start = (*header_ptr).block_start;
        let block_size = (*header_ptr).block_size;

        if block_size < MIN_BLOCK_SIZE
            || block_start < self.arena_start
            || (block_start & (MIN_ALIGN - 1)) != 0
            || (block_size & (MIN_ALIGN - 1)) != 0
        {
            return;
        }
        let block_end = match block_start.checked_add(block_size) {
            Some(end) if end <= self.arena_end => end,
            _ => {
                return;
            }
        };
        if user_addr < block_start.saturating_add(ALLOC_HEADER_SIZE) || user_addr >= block_end {
            return;
        }

        let mut prev: *mut FreeBlock = ptr::null_mut();
        let mut curr = self.head;

        while !curr.is_null() && (curr as usize) < block_start {
            prev = curr;
            curr = (*curr).next;
        }

        // Guard against double-free or overlapping corrupt header creating a free-list cycle.
        if !curr.is_null() && block_end > (curr as usize) {
            return;
        }
        if !prev.is_null() {
            let prev_end = (prev as usize).saturating_add((*prev).size);
            if prev_end > block_start {
                return;
            }
        }

        // Invalidate allocation header before returning block to free list.
        (*header_ptr).block_start = 0;
        (*header_ptr).block_size = 0;

        self.used_bytes = self.used_bytes.saturating_sub(block_size);
        self.dealloc_count = self.dealloc_count.wrapping_add(1);

        let freed = block_start as *mut FreeBlock;
        (*freed).size = block_size;
        (*freed).next = curr;
        if prev.is_null() {
            self.head = freed;
        } else {
            (*prev).next = freed;
        }

        // Coalesce with next adjacent free block if contiguous.
        if !curr.is_null() && block_end == (curr as usize) {
            (*freed).size = (*freed).size.saturating_add((*curr).size);
            (*freed).next = (*curr).next;
        }

        // Coalesce with previous adjacent free block if contiguous.
        if !prev.is_null() {
            let prev_end = (prev as usize).saturating_add((*prev).size);
            if prev_end == block_start {
                (*prev).size = (*prev).size.saturating_add((*freed).size);
                (*prev).next = (*freed).next;
            }
        }
    }

    unsafe fn detailed_stats_inner(&mut self) -> Q6HeapStats {
        self.ensure_init();

        let mut free_bytes = 0usize;
        let mut free_blocks = 0u32;
        let mut curr = self.head;
        let max_steps = Q6_HEAP_SIZE / MIN_BLOCK_SIZE;
        let mut steps = 0usize;
        while !curr.is_null() && steps < max_steps {
            free_bytes = free_bytes.saturating_add((*curr).size);
            free_blocks = free_blocks.saturating_add(1);
            curr = (*curr).next;
            steps += 1;
        }

        Q6HeapStats {
            total_bytes: Q6_HEAP_SIZE as u32,
            used_bytes: self.used_bytes as u32,
            free_bytes: free_bytes as u32,
            peak_used_bytes: self.peak_used_bytes as u32,
            alloc_count: self.alloc_count,
            dealloc_count: self.dealloc_count,
            oom_count: self.oom_count,
            free_block_count: free_blocks,
        }
    }
}

/// Single-core bare-metal global heap allocator for Q6 firmware (no `memw_locked`).
pub struct Q6HeapAllocator {
    in_use: UnsafeCell<u32>,
    inner: UnsafeCell<HeapInner>,
}

// SAFETY: Bare-metal Q6 executes strictly single-threaded on T0 with interrupts disabled
// (`ssr = 0`, `syscfg = 0x28`), and `in_use` guards against accidental reentrancy.
unsafe impl Sync for Q6HeapAllocator {}

impl Q6HeapAllocator {
    pub const fn new() -> Self {
        Self {
            in_use: UnsafeCell::new(0),
            inner: UnsafeCell::new(HeapInner::new()),
        }
    }

    fn acquire(&self) {
        let flag = self.in_use.get();
        // SAFETY: Single-core T0 non-preemptive execution; volatile check prevents reentrancy
        // without issuing `memw_locked` on uncached DDR.
        unsafe {
            while ptr::read_volatile(flag) != 0 {
                crate::boot_asm::cpu_pause();
            }
            ptr::write_volatile(flag, 1);
        }
        compiler_fence(Ordering::SeqCst);
    }

    fn release(&self) {
        compiler_fence(Ordering::SeqCst);
        let flag = self.in_use.get();
        // SAFETY: Releases the single-core reentrancy guard.
        unsafe {
            ptr::write_volatile(flag, 0);
        }
    }

    /// Return `(used_bytes, total_bytes)` for live shared-memory telemetry.
    pub fn stats(&self) -> (usize, usize) {
        self.acquire();
        // SAFETY: Protected by reentrancy guard.
        let used = unsafe { (*self.inner.get()).used_bytes };
        self.release();
        (used, Q6_HEAP_SIZE)
    }

    /// Return detailed Q6 DDR heap telemetry without allocating.
    #[allow(dead_code)]
    pub fn detailed_stats(&self) -> Q6HeapStats {
        self.acquire();
        // SAFETY: Protected by reentrancy guard.
        let stats = unsafe { (*self.inner.get()).detailed_stats_inner() };
        self.release();
        stats
    }
}

unsafe impl GlobalAlloc for Q6HeapAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.acquire();
        let ptr_out = (*self.inner.get()).alloc_inner(layout);
        self.release();
        ptr_out
    }

    unsafe fn dealloc(&self, ptr_raw: *mut u8, _layout: Layout) {
        self.acquire();
        (*self.inner.get()).dealloc_inner(ptr_raw);
        self.release();
    }
}

#[inline]
fn align_up(value: usize, align: usize) -> usize {
    let mask = align.saturating_sub(1);
    (value.saturating_add(mask)) & !mask
}

#[inline]
fn align_up_checked(value: usize, align: usize) -> Option<usize> {
    let mask = align.checked_sub(1)?;
    let sum = value.checked_add(mask)?;
    Some(sum & !mask)
}
