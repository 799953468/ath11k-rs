//! Bare-metal Qualcomm Hexagon QDSP6v55 Event Vector Base (EVB), CRT0 boot assembly,
//! hardware-verified static 1:1 locked JTLB + L1I/L1D cache enable, and `pcycle` microsecond delay.
//!
//! Layout matches real Qualcomm `q6_fw` images on IPQ8074 (`0x4b10_0000`) and IPQ6018 (`0x4ac0_0000`):
//! - `_evb_start`: 16-entry Hexagon EVB jump table starting with the Reset vector at offset `+0x00`.
//! - `_q6_reset`: Resets `ssr`/`syscfg`, kills L1D/L1I/L2 tags, clears all 128 JTLB slots, loads the
//!   compile-time verified non-overlapping 1:1 identity JTLB (`C=7` WB cacheable ONLY on Q6's own
//!   `.text`/`.rodata`/`.data`/`.bss`/stack/heap window; `C=4` strongly-ordered uncached on ALL MMIO,
//!   SMEM, M3 DDR, CE/WCSS/HWSCH/RXDMA/TCL/WBM/DATA DMA pools, and Linux skb RAM), enables
//!   `MMUEN | ICEN | DCEN | PCYCLEEN` (`syscfg = 0x6f`, `GIE = 0`, matching stock `q6_fw.elf`
//!   `0x4b100020..0x4b100d6c`), zeroes `.bss`, and invokes `rust_q6_main`.
//! - `_q6_trap_loop`: Safe spin loop for unexpected exceptions or traps.

use core::arch::global_asm;

const TLB_SIZE_1M: u32 = 0x10;
const TLB_SIZE_4M: u32 = 0x20;
const TLB_SIZE_16M: u32 = 0x40;
const TLB_PERM_RW: u32 = 0x6; // X=0, W=1, R=1, U=0
const TLB_PERM_RWX: u32 = 0xe; // X=1, W=1, R=1, U=0
const TLB_CACHE_UNCACHED_SO: u32 = 0x4; // Strongly-ordered uncached (stock C=4)
const TLB_CACHE_WB_L1_L2: u32 = 0x7; // Write-back cacheable (stock C=7)

const MAX_JTLB_ENTRIES: usize = 128;

const fn jtlb_size_bytes(size_code: u32) -> u32 {
    match size_code {
        TLB_SIZE_1M => 0x0010_0000,
        TLB_SIZE_4M => 0x0040_0000,
        TLB_SIZE_16M => 0x0100_0000,
        _ => panic!("unsupported Hexagon JTLB page size"),
    }
}

/// Encode a valid, global, supervisor 1:1 identity Hexagon QDSP6v55 64-bit JTLB entry.
/// Verified bit-for-bit against stock IPQ8074 `q6_fw.elf` (`0x4b538a20`, `0x4b545d28`):
/// - `hi = (V=1 << 31) | (G=1 << 30) | (VA >> 12)`
/// - `lo = (XWRU << 28) | (C << 24) | (PA >> 11) | S`
const fn jtlb_id_entry(addr: u32, size_code: u32, perm: u32, cache: u32) -> u64 {
    let size_bytes = jtlb_size_bytes(size_code);
    assert!(
        (addr & (size_bytes - 1)) == 0,
        "JTLB address must be aligned to page size"
    );
    assert!(perm <= 0xf && cache <= 0xf);
    let hi = 0xc000_0000u32 | ((addr >> 12) & 0x000f_ffff);
    let lo = (perm << 28) | (cache << 24) | ((addr >> 11) & 0x00ff_fffe) | size_code;
    ((hi as u64) << 32) | (lo as u64)
}

const fn jtlb_decode(entry: u64) -> (u64, u64, u32, u32) {
    let hi = (entry >> 32) as u32;
    let lo = entry as u32;
    assert!((hi & 0xc000_0000) == 0xc000_0000, "entry must be V=1, G=1");
    let va = ((hi & 0x000f_ffff) as u64) << 12;
    let s_bit = lo & lo.wrapping_neg();
    let size = jtlb_size_bytes(s_bit) as u64;
    let pa = (((lo & 0x00ff_ffff) & !s_bit) as u64) << 11;
    assert!(va == pa, "JTLB entry must be 1:1 identity");
    let perm = (lo >> 28) & 0xf;
    let cache = (lo >> 24) & 0xf;
    (va, va + size, perm, cache)
}

#[repr(C, align(8))]
struct StaticJtlbTable<const N: usize>([u64; N]);

#[cfg(not(feature = "ipq6018"))]
const Q6_CACHED_START: u64 = 0x4b10_0000;
#[cfg(not(feature = "ipq6018"))]
const Q6_CACHED_END: u64 = 0x4b90_0000;

#[cfg(feature = "ipq6018")]
const Q6_CACHED_START: u64 = 0x4ac0_0000;
#[cfg(feature = "ipq6018")]
const Q6_CACHED_END: u64 = 0x4b30_0000;

#[cfg(not(feature = "ipq6018"))]
const fn build_static_jtlb() -> StaticJtlbTable<122> {
    let mut table = [0u64; 122];
    let mut idx = 0usize;

    // 1. WCSSAON (`0x004a_b008`) + CRYPTO0 (`0x0070_0000`), leaving `0x0000_0000..0x003f_ffff`
    //    unmapped as a NULL-dereference guard.
    table[idx] = jtlb_id_entry(0x0040_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;

    // 2. SoC + WCSS MMIO (`0x0100_0000..0x0fff_ffff`, 15 × 16 MiB, C=4 Strongly-Ordered Uncached):
    //    TLMM, GCC, TCSR, BLSP, APCS/IPC, WCSS/UMAC/WMAC/CE/PHY/M3/Q6SS.
    let mut i = 1u32;
    while i < 16 {
        table[idx] = jtlb_id_entry(i << 24, TLB_SIZE_16M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
        idx += 1;
        i += 1;
    }

    // 3. Low DDR + SMEM (`0x4000_0000..0x4aff_ffff`, 11 × 16 MiB, C=4 Uncached):
    //    Linux low DDR + SMEM `0x4ab0_0000..0x4abf_ffff`.
    let mut d = 0x40u32;
    while d < 0x4b {
        table[idx] = jtlb_id_entry(d << 24, TLB_SIZE_16M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
        idx += 1;
        d += 1;
    }

    // 4. Split `0x4b00_0000..0x4bff_ffff` cleanly into non-overlapping pages:
    //    - `0x4b00_0000` (1 MiB, C=4): M3 DDR staging image (`0x4b00_0000..0x4b04_ffff`).
    table[idx] = jtlb_id_entry(0x4b00_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    //    - `0x4b10_0000` (1 MiB, RWX, C=7 WB): Q6 `.text`, `.rodata`, `.data`, start of `.bss`.
    table[idx] = jtlb_id_entry(0x4b10_0000, TLB_SIZE_1M, TLB_PERM_RWX, TLB_CACHE_WB_L1_L2);
    idx += 1;
    //    - `0x4b20_0000..0x4b3f_ffff` (2 × 1 MiB, RW, C=7 WB): Q6 `.bss`, `TX_STAGE_CACHE`, stack, heap.
    table[idx] = jtlb_id_entry(0x4b20_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4b30_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    //    - `0x4b40_0000..0x4b7f_ffff` (1 × 4 MiB, RW, C=7 WB): Q6 DDR image window.
    table[idx] = jtlb_id_entry(0x4b40_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    //    - `0x4b80_0000..0x4b8f_ffff` (1 × 1 MiB, RW, C=7 WB): Q6 DDR window end (`0x4b89_0000`).
    table[idx] = jtlb_id_entry(0x4b80_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    //    - `0x4b90_0000..0x4bbf_ffff` (3 × 1 MiB, RW, C=4 Uncached): ALL CE (`0x4b90_0000..0x4b94_1fff`)
    //      & WCSS/AST/RX_PEER/HWSCH/RXDMA/TCL/WBM/DATA_FRAME/TLV/AMPDU (`0x4b94_2000..0x4b97_ffff`) DMA pools!
    table[idx] = jtlb_id_entry(0x4b90_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4ba0_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4bb0_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    //    - `0x4bc0_0000..0x4bff_ffff` (1 × 4 MiB, RW, C=4 Uncached): host/BDF/caldb DDR.
    table[idx] = jtlb_id_entry(0x4bc0_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;

    // 5. High Linux DDR (`0x4c00_0000..0x9fff_ffff`, 84 × 16 MiB, C=4 Uncached):
    //    All Linux `ath11k` skb DMA buffers, host SRNGs, BDF, and caldb (up to 1.5 GiB DDR).
    let mut h = 0x4cu32;
    while h < 0xa0 {
        table[idx] = jtlb_id_entry(h << 24, TLB_SIZE_16M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
        idx += 1;
        h += 1;
    }

    assert!(idx == 121);
    table[idx] = 0; // terminating sentinel
    StaticJtlbTable(table)
}

#[cfg(feature = "ipq6018")]
const fn build_static_jtlb() -> StaticJtlbTable<125> {
    let mut table = [0u64; 125];
    let mut idx = 0usize;

    // 1. WCSSAON + CRYPTO0 (`0x0040_0000..0x007f_ffff`, C=4 Uncached).
    table[idx] = jtlb_id_entry(0x0040_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;

    // 2. SoC + WCSS MMIO (`0x0100_0000..0x0fff_ffff`, 15 × 16 MiB, C=4 Uncached).
    let mut i = 1u32;
    while i < 16 {
        table[idx] = jtlb_id_entry(i << 24, TLB_SIZE_16M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
        idx += 1;
        i += 1;
    }

    // 3. Low DDR (`0x4000_0000..0x49ff_ffff`, 10 × 16 MiB, C=4 Uncached).
    let mut d = 0x40u32;
    while d < 0x4a {
        table[idx] = jtlb_id_entry(d << 24, TLB_SIZE_16M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
        idx += 1;
        d += 1;
    }

    // 4. Split `0x4a00_0000..0x4aff_ffff`:
    //    - `0x4a00_0000..0x4abf_ffff` (3 × 4 MiB, C=4 Uncached — includes SMEM `0x4ab0_0000`).
    table[idx] = jtlb_id_entry(0x4a00_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4a40_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4a80_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    //    - `0x4ac0_0000..0x4aff_ffff` (4 × 1 MiB, C=7 WB): IPQ6018 Q6 `.text`/`.rodata`/`.data`/`.bss`.
    table[idx] = jtlb_id_entry(0x4ac0_0000, TLB_SIZE_1M, TLB_PERM_RWX, TLB_CACHE_WB_L1_L2);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4ad0_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4ae0_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4af0_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;

    // 5. Split `0x4b00_0000..0x4bff_ffff`:
    //    - `0x4b00_0000..0x4b2f_ffff` (3 × 1 MiB, C=7 WB): IPQ6018 Q6 DDR window end (`0x4b27_0000`).
    table[idx] = jtlb_id_entry(0x4b00_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4b10_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4b20_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_WB_L1_L2);
    idx += 1;
    //    - `0x4b30_0000..0x4bff_ffff` (C=4 Uncached): DMA pools & host DDR.
    table[idx] = jtlb_id_entry(0x4b30_0000, TLB_SIZE_1M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4b40_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4b80_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;
    table[idx] = jtlb_id_entry(0x4bc0_0000, TLB_SIZE_4M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
    idx += 1;

    // 6. High Linux DDR (`0x4c00_0000..0x9fff_ffff`, 84 × 16 MiB, C=4 Uncached).
    let mut h = 0x4cu32;
    while h < 0xa0 {
        table[idx] = jtlb_id_entry(h << 24, TLB_SIZE_16M, TLB_PERM_RW, TLB_CACHE_UNCACHED_SO);
        idx += 1;
        h += 1;
    }

    assert!(idx == 124);
    table[idx] = 0; // terminating sentinel
    StaticJtlbTable(table)
}

#[used]
#[no_mangle]
#[link_section = ".rodata"]
static Q6_STATIC_JTLB_TABLE: StaticJtlbTable<
    {
        #[cfg(not(feature = "ipq6018"))]
        {
            122
        }
        #[cfg(feature = "ipq6018")]
        {
            125
        }
    },
> = build_static_jtlb();

const fn jtlb_lookup(entries: &[u64], count: usize, addr: u64) -> Option<(u32, u32)> {
    let mut k = 0usize;
    while k < count {
        let (s, e, p, c) = jtlb_decode(entries[k]);
        if addr >= s && addr < e {
            return Some((p, c));
        }
        k += 1;
    }
    None
}

const fn verify_static_jtlb(entries: &[u64]) {
    let mut count = 0usize;
    while count < entries.len() && entries[count] != 0 {
        count += 1;
    }
    assert!(
        count > 0 && count <= MAX_JTLB_ENTRIES,
        "JTLB count out of range"
    );
    assert!(
        count + 1 == entries.len() && entries[count] == 0,
        "missing JTLB sentinel"
    );

    // 1. Prove ZERO overlapping ranges and strict C=7 isolation to Q6 DDR image window.
    let mut i = 0usize;
    while i < count {
        let (s_i, e_i, _p_i, c_i) = jtlb_decode(entries[i]);
        assert!(s_i < e_i);
        if c_i == TLB_CACHE_WB_L1_L2 {
            assert!(
                s_i >= Q6_CACHED_START && e_i <= Q6_CACHED_END,
                "C=7 cacheable mapping escaped Q6 ELF DDR window"
            );
        } else {
            assert!(c_i == TLB_CACHE_UNCACHED_SO, "unexpected cache attribute");
        }
        let mut j = i + 1;
        while j < count {
            let (s_j, e_j, _, _) = jtlb_decode(entries[j]);
            assert!(e_i <= s_j || e_j <= s_i, "overlapping JTLB entries");
            j += 1;
        }
        i += 1;
    }

    // 2. Spot-check critical addresses: NULL unmapped, MMIO/SMEM/DMA uncached, Q6 ELF cached.
    assert!(
        jtlb_lookup(entries, count, 0x0000_0000).is_none(),
        "NULL must remain unmapped"
    );
    assert!(matches!(
        jtlb_lookup(entries, count, 0x004a_b008),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x0180_0000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x0190_8000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x0c00_0000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x0ca0_0000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x0cd8_5000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x4ab0_0000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x4b90_0000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x4b94_2000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x4b97_ffff),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x4000_0000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x7fff_ffff),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, 0x9fff_ffff),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, Q6_CACHED_START),
        Some((TLB_PERM_RWX, TLB_CACHE_WB_L1_L2))
    ));
    assert!(matches!(
        jtlb_lookup(entries, count, Q6_CACHED_END - 4),
        Some((TLB_PERM_RW, TLB_CACHE_WB_L1_L2))
    ));
    #[cfg(not(feature = "ipq6018"))]
    assert!(matches!(
        jtlb_lookup(entries, count, 0x4b00_0000),
        Some((TLB_PERM_RW, TLB_CACHE_UNCACHED_SO))
    ));
}

const _: () = verify_static_jtlb(&Q6_STATIC_JTLB_TABLE.0);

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
    /* 1. Match stock QDSP6v55 cold/SSR reset hygiene: supervisor mode, GIE/MMU/caches off,
     *    and kill stale L1D/L1I/L2 tags before programming JTLB or touching DDR/SMEM. */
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
    /* l2kill (stock q6_fw.elf 0x4b100560: 0xa820c000) */
    .word 0xa820c000
    {{
        syncht
    }}
    /* 2. Clear all 128 hardware JTLB entries (0..127) so no stale SSR mapping can multi-hit. */
    {{
        r2 = #0
    }}
    {{
        r3 = #128
    }}
    {{
        r1:0 = combine(#0, #0)
    }}
.Ljtlb_clear_loop:
    {{
        p0 = cmp.eq(r2, r3)
        if (p0.new) jump:nt .Ljtlb_clear_done
    }}
    /* tlbw(r1:0, r2) (stock q6_fw.elf 0x4b1007e0: 0x6c00c200) */
    .word 0x6c00c200
    {{
        r2 = add(r2, #1)
        jump .Ljtlb_clear_loop
    }}
.Ljtlb_clear_done:
    {{
        isync
    }}
    /* 3. Load static non-overlapping 1:1 identity JTLB (`Q6_STATIC_JTLB_TABLE` in `.rodata`). */
    {{
        r4 = ##Q6_STATIC_JTLB_TABLE
    }}
    {{
        r2 = #0
    }}
.Ljtlb_load_loop:
    {{
        r1:0 = memd(r4++#8)
    }}
    {{
        p0 = cmp.eq(r1, #0)
        if (p0.new) jump:nt .Ljtlb_load_done
    }}
    /* tlbw(r1:0, r2) (stock q6_fw.elf 0x4b1007e0: 0x6c00c200) */
    .word 0x6c00c200
    {{
        r2 = add(r2, #1)
        jump .Ljtlb_load_loop
    }}
.Ljtlb_load_done:
    {{
        isync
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
    /* 4. Enable MMU (`bit 0`), L1I (`bit 1`), L1D (`bit 2`), and PCYCLE (`bit 6`) with
     *    `GIE = 0` and `L2CFG = 0` (`syscfg = 0x6f`, matching stock `q6_fw.elf`). */
    {{
        r3:2 = combine(#0, #0)
    }}
    {{
        r0 = #0x6f
    }}
    {{
        ccr = r2
    }}
    {{
        usr = r2
    }}
    {{
        syscfg = r0
    }}
    {{
        s31:30 = r3:2
    }}
    {{
        isync
    }}
    /* 5. Load Hexagon stack pointer (r29 / sp) and clear frame pointer (r30 / fp) */
    {{
        r29 = ##_stack_top
        r30 = #0
    }}
    /* 6. Zero `.bss` at full cached L1I+L1D speed. */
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

/// Read the 64-bit Hexagon QDSP6v55 hardware `PCYCLE` counter (`s31:30`, enabled by `syscfg bit[6]`).
#[inline(always)]
pub fn read_pcycle() -> u64 {
    #[cfg(target_arch = "hexagon")]
    {
        let lo: u32;
        let hi: u32;
        // SAFETY: `syscfg bit[6]` (`PCYCLEEN`) is enabled in `_q6_reset` in supervisor mode.
        unsafe {
            core::arch::asm!(
                "r1:0 = s31:30",
                out("r0") lo,
                out("r1") hi,
                options(nomem, nostack, preserves_flags),
            );
        }
        (u64::from(hi) << 32) | u64::from(lo)
    }
    #[cfg(not(target_arch = "hexagon"))]
    {
        0
    }
}

/// Hardware `PCYCLE`-calibrated microsecond delay (guaranteed `>= 1.024 us/unit` at 1.0 GHz Q6
/// with L1I+L1D enabled, plus bounded spin-cap fallback so a frozen cycle counter can never hang).
#[inline(never)]
pub fn delay_us(us: u32) {
    if us == 0 {
        return;
    }
    #[cfg(target_arch = "hexagon")]
    {
        let start = read_pcycle();
        let target_cycles = u64::from(us).saturating_mul(1024);
        let max_iters = us.saturating_mul(1024);
        let mut i = 0u32;
        while i < max_iters {
            if read_pcycle().wrapping_sub(start) >= target_cycles {
                break;
            }
            cpu_pause();
            i += 1;
        }
    }
    #[cfg(not(target_arch = "hexagon"))]
    {
        let mut i = 0u32;
        while i < us {
            cpu_pause();
            i += 1;
        }
    }
}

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
