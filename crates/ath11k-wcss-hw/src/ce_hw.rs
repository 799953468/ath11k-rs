//! Real IPQ8074 (Hawkeye hw2.0) Copy Engine (`CE0..CE11`) hardware MMIO registers
//! and `#[repr(C)]` SRNG DMA descriptors matching Linux `drivers/net/wireless/ath/ath11k/hal_desc.h`.
//!
//! Verified against both `q6_fw.elf` (`0x4b109700..0x4b10b574`) and live QNAP 301w silicon.

use crate::hwio::{mmio_barrier, mmio_read32, mmio_write32, mmio_write32_barrier, wcss};
use crate::{HwError, Result};

/// Total number of Copy Engine hardware channels on IPQ8074 (`CE0..CE11`).
pub const CE_COUNT: u8 = 12;

/// Physical stride between consecutive Copy Engine channels (`0x2000` = 8 KiB).
///
/// Matches Q6 `r2 = asl(ce_id, #0xd)`.
pub const CE_CHANNEL_STRIDE: u32 = 0x0000_2000;

/// Offset of a channel's DST register block from its SRC register block (`0x1000` = 4 KiB).
pub const CE_DST_BLOCK_OFFSET: u32 = 0x0000_1000;

/// `CE_n_SRC` register offsets relative to `0x0ca0_0000 + n * 0x2000`.
pub mod src_regs {
    pub const BASE_LSB: u32 = 0x0000;
    pub const BASE_MSB: u32 = 0x0004;
    pub const ID: u32 = 0x0008;
    pub const MISC: u32 = 0x0010;
    pub const TP_ADDR_LSB: u32 = 0x001c;
    pub const TP_ADDR_MSB: u32 = 0x0020;
    pub const CONSUMER_INT_SETUP_IX0: u32 = 0x0030;
    pub const CONSUMER_INT_SETUP_IX1: u32 = 0x0034;
    pub const CONSUMER_INT_STATUS: u32 = 0x0038;
    pub const PRODUCER_INT_SETUP: u32 = 0x0040;
    pub const HOST_IE: u32 = 0x0058;
    pub const HOST_IS: u32 = 0x005c;
    /// R2 Head Pointer (`16`-bit dword offset).
    pub const HP: u32 = 0x0400;
    /// R2 Tail Pointer (`16`-bit dword offset).
    pub const TP: u32 = 0x0404;
}

/// `CE_n_DST` and `CE_n_DST_STATUS` register offsets relative to `0x0ca0_1000 + n * 0x2000`.
pub mod dst_regs {
    pub const BASE_LSB: u32 = 0x0000;
    pub const BASE_MSB: u32 = 0x0004;
    pub const ID: u32 = 0x0008;
    pub const MISC: u32 = 0x0010;
    pub const TP_ADDR_LSB: u32 = 0x001c;
    pub const TP_ADDR_MSB: u32 = 0x0020;
    pub const CONSUMER_INT_SETUP_IX0: u32 = 0x0030;
    pub const CONSUMER_INT_SETUP_IX1: u32 = 0x0034;
    pub const CONSUMER_INT_STATUS: u32 = 0x0038;
    pub const PRODUCER_INT_SETUP: u32 = 0x0040;

    /// Destination Status Ring R0 configuration registers.
    pub const STATUS_BASE_LSB: u32 = 0x0058;
    pub const STATUS_BASE_MSB: u32 = 0x005c;
    pub const STATUS_ID: u32 = 0x0060;
    pub const STATUS_MISC: u32 = 0x0068;
    pub const STATUS_HP_ADDR_LSB: u32 = 0x006c;
    pub const STATUS_HP_ADDR_MSB: u32 = 0x0070;
    pub const STATUS_PRODUCER_INT_SETUP: u32 = 0x007c;
    pub const STATUS_INT_STATUS: u32 = 0x0080;

    /// Destination ring control (`max_buf_len` in `[15:0]`).
    pub const CTRL: u32 = 0x00b0;
    pub const HOST_IE: u32 = 0x00b4;
    pub const HOST_IS: u32 = 0x00b8;

    /// R2 Destination Ring Head / Tail Pointers.
    pub const HP: u32 = 0x0400;
    pub const TP: u32 = 0x0404;
    /// R2 Destination Status Ring Head / Tail Pointers.
    pub const STATUS_HP: u32 = 0x0408;
    pub const STATUS_TP: u32 = 0x040c;
}

/// `UMAC_CE_COMMON_WFSS_CE_COMMON_REG` offsets relative to `0x0ca1_8000`.
pub mod common_regs {
    pub const GXI_ERR_INTS: u32 = 0x0010;
    pub const MISC_INT_STAT: u32 = 0x0028;
    pub const R2_CTRL: u32 = 0x0400;
    pub const R2_STAT_0: u32 = 0x0404;
    pub const R2_STAT_1: u32 = 0x0408;
    pub const R2_HOST_IE: u32 = 0x0410;
    pub const R2_HOST_IS: u32 = 0x0438;
    pub const R2_TARGET_IS: u32 = 0x0448;
}

/// Common bitfield definitions for `HAL_CE_*_RING_BASE_MSB` and `HAL_CE_*_RING_MISC`.
pub mod ring_bits {
    /// Upper 8 bits of 40-bit ring physical base address (`bits[7:0]`).
    pub const BASE_MSB_ADDR_HI_MASK: u32 = 0x0000_00ff;
    /// Ring size in 32-bit dwords (`bits[23:8]` for CE rings).
    pub const BASE_MSB_RING_SIZE_SHIFT: u32 = 8;
    pub const BASE_MSB_RING_SIZE_MASK: u32 = 0x00ff_ff00;

    /// `HAL_CE_*_RING_MISC` ring enable bit (`BIT(6)`).
    pub const MISC_RING_ENABLE: u32 = 1 << 6;
    /// `HAL_CE_*_RING_MISC` loop count enable (`BIT(5)`).
    pub const MISC_LOOPCNT_DISABLE: u32 = 1 << 5;
    /// `HAL_CE_*_RING_MISC` byte swap bit (`BIT(0)`).
    pub const MISC_BYTE_SWAP: u32 = 1 << 0;
}

/// Typed MMIO handle for one Copy Engine channel (`CE0..CE11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CeChannelMmio {
    ce_id: u8,
    src_base: u32,
    dst_base: u32,
}

impl CeChannelMmio {
    /// Create a handle for Copy Engine `ce_id` (`0..12`) anchored at physical `0x0ca0_0000`.
    pub const fn new(ce_id: u8) -> Result<Self> {
        if ce_id >= CE_COUNT {
            return Err(HwError::InvalidCeIndex(ce_id));
        }
        let src_base = wcss::UMAC_CE_BASE + (ce_id as u32) * CE_CHANNEL_STRIDE;
        let dst_base = src_base + CE_DST_BLOCK_OFFSET;
        Ok(Self {
            ce_id,
            src_base,
            dst_base,
        })
    }

    /// Create a handle with a custom base address (e.g. Q6 QURT VA `0xe5a0_0000` or remapped BAR).
    pub const fn with_umac_ce_base(ce_id: u8, umac_ce_base: u32) -> Result<Self> {
        if ce_id >= CE_COUNT {
            return Err(HwError::InvalidCeIndex(ce_id));
        }
        let src_base = umac_ce_base + (ce_id as u32) * CE_CHANNEL_STRIDE;
        let dst_base = src_base + CE_DST_BLOCK_OFFSET;
        Ok(Self {
            ce_id,
            src_base,
            dst_base,
        })
    }

    /// Channel index (`0..11`).
    pub const fn ce_id(&self) -> u8 {
        self.ce_id
    }

    /// Base address of `CE_n_SRC`.
    pub const fn src_base(&self) -> u32 {
        self.src_base
    }

    /// Base address of `CE_n_DST` / `CE_n_DST_STATUS`.
    pub const fn dst_base(&self) -> u32 {
        self.dst_base
    }

    /// Compute address of a `CE_n_SRC` register at `offset`.
    pub const fn src_reg(&self, offset: u32) -> u32 {
        self.src_base + offset
    }

    /// Compute address of a `CE_n_DST` / `CE_n_DST_STATUS` register at `offset`.
    pub const fn dst_reg(&self, offset: u32) -> u32 {
        self.dst_base + offset
    }

    /// Read `CE_n_SRC_RING_HP` (16-bit dword offset).
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped.
    pub unsafe fn read_src_hp(&self) -> u16 {
        (mmio_read32(self.src_reg(src_regs::HP) as usize) & 0xffff) as u16
    }

    /// Write `CE_n_SRC_RING_HP` with an architectural device barrier.
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped.
    pub unsafe fn write_src_hp(&self, dword_offset: u16) {
        mmio_barrier();
        mmio_write32_barrier(self.src_reg(src_regs::HP) as usize, u32::from(dword_offset));
    }

    /// Read `CE_n_SRC_RING_TP` (16-bit dword offset).
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped.
    pub unsafe fn read_src_tp(&self) -> u16 {
        (mmio_read32(self.src_reg(src_regs::TP) as usize) & 0xffff) as u16
    }

    /// Read `CE_n_DST_RING_HP` (16-bit dword offset).
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped.
    pub unsafe fn read_dst_hp(&self) -> u16 {
        (mmio_read32(self.dst_reg(dst_regs::HP) as usize) & 0xffff) as u16
    }

    /// Write `CE_n_DST_RING_HP` with an architectural device barrier.
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped.
    pub unsafe fn write_dst_hp(&self, dword_offset: u16) {
        mmio_barrier();
        mmio_write32_barrier(self.dst_reg(dst_regs::HP) as usize, u32::from(dword_offset));
    }

    /// Read `CE_n_DST_STATUS_RING_HP` (16-bit dword offset).
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped.
    pub unsafe fn read_dst_status_hp(&self) -> u16 {
        (mmio_read32(self.dst_reg(dst_regs::STATUS_HP) as usize) & 0xffff) as u16
    }

    /// Write `CE_n_DST_STATUS_RING_TP` with an architectural device barrier.
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped.
    pub unsafe fn write_dst_status_tp(&self, dword_offset: u16) {
        mmio_write32_barrier(
            self.dst_reg(dst_regs::STATUS_TP) as usize,
            u32::from(dword_offset),
        );
    }

    /// Program `CE_n_SRC` R0 ring base address (40-bit physical) and ring size (in 32-bit dwords).
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped; ring must be idle.
    pub unsafe fn configure_src_ring(&self, phys_base: u64, ring_size_dwords: u16, enable: bool) {
        let lsb = phys_base as u32;
        let msb = (((phys_base >> 32) as u32) & ring_bits::BASE_MSB_ADDR_HI_MASK)
            | ((u32::from(ring_size_dwords) << ring_bits::BASE_MSB_RING_SIZE_SHIFT)
                & ring_bits::BASE_MSB_RING_SIZE_MASK);
        mmio_write32(self.src_reg(src_regs::BASE_LSB) as usize, lsb);
        mmio_write32(self.src_reg(src_regs::BASE_MSB) as usize, msb);
        mmio_write32(self.src_reg(src_regs::HP) as usize, 0);
        mmio_write32(self.src_reg(src_regs::TP) as usize, 0);
        if enable {
            let misc =
                mmio_read32(self.src_reg(src_regs::MISC) as usize) | ring_bits::MISC_RING_ENABLE;
            mmio_write32_barrier(self.src_reg(src_regs::MISC) as usize, misc);
        }
    }

    /// Program `CE_n_DST` and `CE_n_DST_STATUS` R0 ring base addresses, sizes (in dwords), and `max_buf_len`.
    ///
    /// # Safety
    /// WCSS UMAC/CE clock and power domain must be ungated and mapped; rings must be idle.
    pub unsafe fn configure_dst_rings(
        &self,
        dst_phys_base: u64,
        dst_size_dwords: u16,
        status_phys_base: u64,
        status_size_dwords: u16,
        max_buf_len: u16,
        enable: bool,
    ) {
        let dst_lsb = dst_phys_base as u32;
        let dst_msb = (((dst_phys_base >> 32) as u32) & ring_bits::BASE_MSB_ADDR_HI_MASK)
            | ((u32::from(dst_size_dwords) << ring_bits::BASE_MSB_RING_SIZE_SHIFT)
                & ring_bits::BASE_MSB_RING_SIZE_MASK);
        mmio_write32(self.dst_reg(dst_regs::BASE_LSB) as usize, dst_lsb);
        mmio_write32(self.dst_reg(dst_regs::BASE_MSB) as usize, dst_msb);
        mmio_write32(
            self.dst_reg(dst_regs::CTRL) as usize,
            u32::from(max_buf_len),
        );
        mmio_write32(self.dst_reg(dst_regs::HP) as usize, 0);
        mmio_write32(self.dst_reg(dst_regs::TP) as usize, 0);

        let st_lsb = status_phys_base as u32;
        let st_msb = (((status_phys_base >> 32) as u32) & ring_bits::BASE_MSB_ADDR_HI_MASK)
            | ((u32::from(status_size_dwords) << ring_bits::BASE_MSB_RING_SIZE_SHIFT)
                & ring_bits::BASE_MSB_RING_SIZE_MASK);
        mmio_write32(self.dst_reg(dst_regs::STATUS_BASE_LSB) as usize, st_lsb);
        mmio_write32(self.dst_reg(dst_regs::STATUS_BASE_MSB) as usize, st_msb);
        mmio_write32(self.dst_reg(dst_regs::STATUS_HP) as usize, 0);
        mmio_write32(self.dst_reg(dst_regs::STATUS_TP) as usize, 0);

        if enable {
            let dst_misc =
                mmio_read32(self.dst_reg(dst_regs::MISC) as usize) | ring_bits::MISC_RING_ENABLE;
            let st_misc = mmio_read32(self.dst_reg(dst_regs::STATUS_MISC) as usize)
                | ring_bits::MISC_RING_ENABLE;
            mmio_write32(self.dst_reg(dst_regs::MISC) as usize, dst_misc);
            mmio_write32_barrier(self.dst_reg(dst_regs::STATUS_MISC) as usize, st_misc);
        }
    }
}

/// Hardware Copy Engine Source Ring Descriptor (`struct hal_ce_srng_src_desc` in Linux `ath11k/hal_desc.h`).
///
/// Exact hardware size: **16 bytes** (`4` dwords).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct HalCeSrngSrcDesc {
    /// Physical address `[31:0]` of the source payload buffer.
    pub buffer_addr_low: u32,
    /// `ADDR_HI[7:0] | HASH_EN[8] | BYTE_SWAP[9] | DEST_SWAP[10] | GATHER[11] | LEN[31:16]`.
    pub buffer_addr_info: u32,
    /// `META_INFO_DATA[15:0]` (passed straight through to destination status descriptor).
    pub meta_info: u32,
    /// `RING_ID[27:20] | LOOP_CNT[31:28]` (hardware ring metadata).
    pub flags: u32,
}

impl HalCeSrngSrcDesc {
    /// Descriptor size in 32-bit dwords (`4`).
    pub const DWORDS: u16 = 4;

    pub const ADDR_INFO_ADDR_HI_MASK: u32 = 0x0000_00ff;
    pub const ADDR_INFO_HASH_EN: u32 = 1 << 8;
    pub const ADDR_INFO_BYTE_SWAP: u32 = 1 << 9;
    pub const ADDR_INFO_DEST_SWAP: u32 = 1 << 10;
    pub const ADDR_INFO_GATHER: u32 = 1 << 11;
    pub const ADDR_INFO_LEN_SHIFT: u32 = 16;
    pub const ADDR_INFO_LEN_MASK: u32 = 0xffff_0000;

    pub const META_INFO_DATA_MASK: u32 = 0x0000_ffff;
    pub const FLAGS_RING_ID_SHIFT: u32 = 20;
    pub const FLAGS_RING_ID_MASK: u32 = 0x0ff0_0000;
    pub const FLAGS_LOOP_CNT_SHIFT: u32 = 28;
    pub const FLAGS_LOOP_CNT_MASK: u32 = 0xf000_0000;

    /// Construct a Copy Engine source descriptor for a 40-bit physical buffer address.
    pub const fn new(
        phys_addr: u64,
        len: u16,
        meta_data: u16,
        gather: bool,
        byte_swap: bool,
        dest_swap: bool,
    ) -> Self {
        let mut info = ((phys_addr >> 32) as u32) & Self::ADDR_INFO_ADDR_HI_MASK;
        if byte_swap {
            info |= Self::ADDR_INFO_BYTE_SWAP;
        }
        if dest_swap {
            info |= Self::ADDR_INFO_DEST_SWAP;
        }
        if gather {
            info |= Self::ADDR_INFO_GATHER;
        }
        info |= (len as u32) << Self::ADDR_INFO_LEN_SHIFT;

        Self {
            buffer_addr_low: phys_addr as u32,
            buffer_addr_info: info,
            meta_info: meta_data as u32,
            flags: 0,
        }
    }

    /// Reconstruct the 40-bit physical source buffer address.
    pub const fn phys_addr(&self) -> u64 {
        let hi = (self.buffer_addr_info & Self::ADDR_INFO_ADDR_HI_MASK) as u64;
        (hi << 32) | (self.buffer_addr_low as u64)
    }

    /// Payload length in bytes (`bits[31:16]`).
    pub const fn len(&self) -> u16 {
        ((self.buffer_addr_info & Self::ADDR_INFO_LEN_MASK) >> Self::ADDR_INFO_LEN_SHIFT) as u16
    }

    /// Whether the descriptor payload length is zero.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Whether the gather flag (`BIT(11)`) is set.
    pub const fn gather(&self) -> bool {
        (self.buffer_addr_info & Self::ADDR_INFO_GATHER) != 0
    }

    /// 16-bit metadata value (`meta_info[15:0]`).
    pub const fn meta_data(&self) -> u16 {
        (self.meta_info & Self::META_INFO_DATA_MASK) as u16
    }
}

/// Hardware Copy Engine Destination Ring Descriptor (`struct hal_ce_srng_dest_desc` in Linux `ath11k/hal_desc.h`).
///
/// Exact hardware size: **8 bytes** (`2` dwords).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct HalCeSrngDestDesc {
    /// Physical address `[31:0]` of the destination receive buffer.
    pub buffer_addr_low: u32,
    /// `ADDR_HI[7:0] | RING_ID[27:20] | LOOP_CNT[31:28]`.
    pub buffer_addr_info: u32,
}

impl HalCeSrngDestDesc {
    /// Descriptor size in 32-bit dwords (`2`).
    pub const DWORDS: u16 = 2;

    pub const ADDR_INFO_ADDR_HI_MASK: u32 = 0x0000_00ff;
    pub const ADDR_INFO_RING_ID_SHIFT: u32 = 20;
    pub const ADDR_INFO_RING_ID_MASK: u32 = 0x0ff0_0000;
    pub const ADDR_INFO_LOOP_CNT_SHIFT: u32 = 28;
    pub const ADDR_INFO_LOOP_CNT_MASK: u32 = 0xf000_0000;

    /// Construct a Copy Engine destination descriptor for a 40-bit physical receive buffer.
    pub const fn new(phys_addr: u64) -> Self {
        Self {
            buffer_addr_low: phys_addr as u32,
            buffer_addr_info: ((phys_addr >> 32) as u32) & Self::ADDR_INFO_ADDR_HI_MASK,
        }
    }

    /// Reconstruct the 40-bit physical destination buffer address.
    pub const fn phys_addr(&self) -> u64 {
        let hi = (self.buffer_addr_info & Self::ADDR_INFO_ADDR_HI_MASK) as u64;
        (hi << 32) | (self.buffer_addr_low as u64)
    }
}

/// Hardware Copy Engine Destination Status Descriptor (`struct hal_ce_srng_dst_status_desc` in Linux `ath11k/hal_desc.h`).
///
/// Exact hardware size: **16 bytes** (`4` dwords).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(C)]
pub struct HalCeSrngDstStatusDesc {
    /// `HASH_EN[8] | BYTE_SWAP[9] | DEST_SWAP[10] | GATHER[11] | LEN[31:16]`.
    pub flags: u32,
    /// Hardware Toeplitz hash word 0.
    pub toeplitz_hash0: u32,
    /// Hardware Toeplitz hash word 1.
    pub toeplitz_hash1: u32,
    /// `DATA[15:0] | RING_ID[27:20] | LOOP_CNT[31:28]`.
    pub meta_info: u32,
}

impl HalCeSrngDstStatusDesc {
    /// Descriptor size in 32-bit dwords (`4`).
    pub const DWORDS: u16 = 4;

    pub const FLAGS_HASH_EN: u32 = 1 << 8;
    pub const FLAGS_BYTE_SWAP: u32 = 1 << 9;
    pub const FLAGS_DEST_SWAP: u32 = 1 << 10;
    pub const FLAGS_GATHER: u32 = 1 << 11;
    pub const FLAGS_LEN_SHIFT: u32 = 16;
    pub const FLAGS_LEN_MASK: u32 = 0xffff_0000;

    pub const META_INFO_DATA_MASK: u32 = 0x0000_ffff;
    pub const META_INFO_RING_ID_SHIFT: u32 = 20;
    pub const META_INFO_RING_ID_MASK: u32 = 0x0ff0_0000;
    pub const META_INFO_LOOP_CNT_SHIFT: u32 = 28;
    pub const META_INFO_LOOP_CNT_MASK: u32 = 0xf000_0000;

    /// Construct a destination status descriptor (used in tests or software emulation).
    pub const fn new(nbytes: u16, meta_data: u16, ring_id: u8, loop_cnt: u8, gather: bool) -> Self {
        let mut flags = (nbytes as u32) << Self::FLAGS_LEN_SHIFT;
        if gather {
            flags |= Self::FLAGS_GATHER;
        }
        let meta_info = (meta_data as u32)
            | (((ring_id as u32) << Self::META_INFO_RING_ID_SHIFT) & Self::META_INFO_RING_ID_MASK)
            | (((loop_cnt as u32) << Self::META_INFO_LOOP_CNT_SHIFT)
                & Self::META_INFO_LOOP_CNT_MASK);
        Self {
            flags,
            toeplitz_hash0: 0,
            toeplitz_hash1: 0,
            meta_info,
        }
    }

    /// Total transferred payload length in bytes (`flags[31:16]`).
    pub const fn nbytes(&self) -> u16 {
        ((self.flags & Self::FLAGS_LEN_MASK) >> Self::FLAGS_LEN_SHIFT) as u16
    }

    /// Whether the gather flag (`BIT(11)`) is set.
    pub const fn gather(&self) -> bool {
        (self.flags & Self::FLAGS_GATHER) != 0
    }

    /// 16-bit metadata echoed from the source descriptor (`meta_info[15:0]`).
    pub const fn meta_data(&self) -> u16 {
        (self.meta_info & Self::META_INFO_DATA_MASK) as u16
    }

    /// Hardware ring ID (`meta_info[27:20]`).
    pub const fn ring_id(&self) -> u8 {
        ((self.meta_info & Self::META_INFO_RING_ID_MASK) >> Self::META_INFO_RING_ID_SHIFT) as u8
    }

    /// 4-bit ring loop counter (`meta_info[31:28]`).
    pub const fn loop_cnt(&self) -> u8 {
        ((self.meta_info & Self::META_INFO_LOOP_CNT_MASK) >> Self::META_INFO_LOOP_CNT_SHIFT) as u8
    }
}

/// Direction of an IPQ8074 Copy Engine channel from the host driver's perspective.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CePipeDir {
    /// Host writes `CE_SRC`, Q6 firmware owns `CE_DST` + `CE_DST_STATUS`.
    HostToTarget,
    /// Q6 firmware writes `CE_SRC`, Host owns `CE_DST` + `CE_DST_STATUS`.
    TargetToHost,
    /// Reserved for target-internal DMA / memcpy.
    TargetInternal,
}

/// Static hardware assignment of an IPQ8074 Copy Engine channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CePipeHwSpec {
    pub ce_id: u8,
    pub direction: CePipeDir,
    pub nentries: u16,
    pub max_buf_size: u16,
    pub disable_intr: bool,
    pub role: &'static str,
}

/// Verified IPQ8074 hw2.0 AHB Copy Engine channel table (`CE0..CE11`).
pub const IPQ8074_CE_PIPES: [CePipeHwSpec; CE_COUNT as usize] = [
    CePipeHwSpec {
        ce_id: 0,
        direction: CePipeDir::HostToTarget,
        nentries: 16,
        max_buf_size: 2048,
        disable_intr: false,
        role: "HTC_CTRL_HOST2SVC",
    },
    CePipeHwSpec {
        ce_id: 1,
        direction: CePipeDir::TargetToHost,
        nentries: 512,
        max_buf_size: 2048,
        disable_intr: false,
        role: "HTC_CTRL_AND_HTT_SVC2HOST",
    },
    CePipeHwSpec {
        ce_id: 2,
        direction: CePipeDir::TargetToHost,
        nentries: 32,
        max_buf_size: 2048,
        disable_intr: false,
        role: "WMI_SVC2HOST",
    },
    CePipeHwSpec {
        ce_id: 3,
        direction: CePipeDir::HostToTarget,
        nentries: 32,
        max_buf_size: 2048,
        disable_intr: false,
        role: "WMI_HOST2SVC_MAC0",
    },
    CePipeHwSpec {
        ce_id: 4,
        direction: CePipeDir::HostToTarget,
        nentries: 256,
        max_buf_size: 2048,
        disable_intr: true,
        role: "HTT_HOST2SVC",
    },
    CePipeHwSpec {
        ce_id: 5,
        direction: CePipeDir::TargetToHost,
        nentries: 512,
        max_buf_size: 2048,
        disable_intr: false,
        role: "PKTLOG_SVC2HOST",
    },
    CePipeHwSpec {
        ce_id: 6,
        direction: CePipeDir::TargetInternal,
        nentries: 0,
        max_buf_size: 0,
        disable_intr: false,
        role: "RESERVED_TARGET_MEMCPY",
    },
    CePipeHwSpec {
        ce_id: 7,
        direction: CePipeDir::HostToTarget,
        nentries: 32,
        max_buf_size: 2048,
        disable_intr: false,
        role: "WMI_HOST2SVC_MAC1",
    },
    CePipeHwSpec {
        ce_id: 8,
        direction: CePipeDir::TargetInternal,
        nentries: 0,
        max_buf_size: 0,
        disable_intr: false,
        role: "RESERVED_TARGET_USE",
    },
    CePipeHwSpec {
        ce_id: 9,
        direction: CePipeDir::HostToTarget,
        nentries: 32,
        max_buf_size: 2048,
        disable_intr: false,
        role: "WMI_HOST2SVC_MAC2",
    },
    CePipeHwSpec {
        ce_id: 10,
        direction: CePipeDir::TargetInternal,
        nentries: 0,
        max_buf_size: 0,
        disable_intr: false,
        role: "RESERVED_TARGET_USE",
    },
    CePipeHwSpec {
        ce_id: 11,
        direction: CePipeDir::TargetInternal,
        nentries: 0,
        max_buf_size: 0,
        disable_intr: false,
        role: "RESERVED_TARGET_USE",
    },
];
