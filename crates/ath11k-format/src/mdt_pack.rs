use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;

use crate::elf::{ElfClass, ElfEndian, ElfImage, ELF_MAGIC, PF_R, PF_W, PT_LOAD, PT_NULL};
use crate::error::FormatError;
use crate::mbn::{HashAlgorithm, MBN_HEADER_V3_V5_LEN, MBN_HEADER_V6_LEN};
use crate::mdt::SplitFirmware;
use crate::util::read_slice;

/// ELF32 header size in bytes (`sizeof(Elf32_Ehdr)`).
pub const ELF32_EHDR_SIZE: usize = 52;
/// ELF32 program header entry size in bytes (`sizeof(Elf32_Phdr)`).
pub const ELF32_PHDR_SIZE: usize = 32;
/// ELF32 section header entry size in bytes (`sizeof(Elf32_Shdr)`).
pub const ELF32_SHDR_SIZE: u16 = 40;
/// Standard 4 KiB page alignment used by Qualcomm PIL/MDT loaders.
pub const QCOM_PAGE_ALIGN: u32 = 0x1000;

/// Qualcomm ELF header + PHDR segment (`phdr[0]`) `p_flags`.
pub const QCOM_PHDR0_FLAGS: u32 = 0x0700_0000;
/// Qualcomm MBN hash segment (`phdr[1]`) `p_flags` (`QCOM_MDT_TYPE_HASH | access=1`).
pub const QCOM_HASH_SEG_FLAGS: u32 = 0x0220_0000;

/// Default OEM metadata length (120 bytes) used by IPQ6018 MBN v6 images.
pub const DEFAULT_MBN_V6_OEM_METADATA_LEN: usize = 120;

/// Default `.flist` prefix for IPQ8074 hw2.0 WLAN firmware images.
pub const IPQ8074_FLIST_PREFIX: &str = "build/ms/bin/8074.wlanfw.eval_v2/PIL_IMAGES";
/// Default `.flist` prefix for IPQ6018 hw1.0 WLAN firmware images.
pub const IPQ6018_FLIST_PREFIX: &str = "build/ms/bin/6018.wlanfw.eval/PIL_IMAGES";

/// MBN hash segment format specification for [`MdtPackConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MbnVersionSpec {
    /// MBN v3 unsigned header (40 bytes) + SHA-256 (32 bytes per segment), as used on IPQ8074 hw2.0.
    V3Unsigned,
    /// MBN v6 header (48 bytes) + optional OEM metadata + SHA-384 (48 bytes per segment)
    /// + optional OEM signature and certificate chain, as used on IPQ6018 hw1.0.
    V6 {
        oem_metadata: Vec<u8>,
        oem_sig: Vec<u8>,
        oem_cert_chain: Vec<u8>,
    },
}

impl MbnVersionSpec {
    /// Construct an unsigned/dev-mode MBN v6 specification with 120 zero-byte default OEM metadata
    /// and empty signature/certificate chain.
    pub fn v6_unsigned() -> Self {
        Self::V6 {
            oem_metadata: vec![0u8; DEFAULT_MBN_V6_OEM_METADATA_LEN],
            oem_sig: Vec::new(),
            oem_cert_chain: Vec::new(),
        }
    }

    /// Return the MBN header format version number (`3` or `6`).
    pub fn version(&self) -> u32 {
        match self {
            Self::V3Unsigned => 3,
            Self::V6 { .. } => 6,
        }
    }

    /// Return the cryptographic hash algorithm associated with this MBN version.
    pub fn algorithm(&self) -> HashAlgorithm {
        match self {
            Self::V3Unsigned => HashAlgorithm::Sha256,
            Self::V6 { .. } => HashAlgorithm::Sha384,
        }
    }

    /// Compute the exact serialized length of the MBN hash segment (`.b01`) for `phnum` segments.
    pub fn serialized_len(&self, phnum: usize) -> Result<usize, FormatError> {
        let digest_len = self.algorithm().digest_len();
        let hash_table_len = phnum
            .checked_mul(digest_len)
            .ok_or(FormatError::LengthOverflow {
                context: "MBN hash table length",
            })?;

        match self {
            Self::V3Unsigned => MBN_HEADER_V3_V5_LEN.checked_add(hash_table_len).ok_or(
                FormatError::LengthOverflow {
                    context: "MBN v3 segment length",
                },
            ),
            Self::V6 {
                oem_metadata,
                oem_sig,
                oem_cert_chain,
            } => MBN_HEADER_V6_LEN
                .checked_add(oem_metadata.len())
                .and_then(|v| v.checked_add(hash_table_len))
                .and_then(|v| v.checked_add(oem_sig.len()))
                .and_then(|v| v.checked_add(oem_cert_chain.len()))
                .ok_or(FormatError::LengthOverflow {
                    context: "MBN v6 segment length",
                }),
        }
    }
}

/// Configuration for packing an ELF or flat M3 SRAM image into Qualcomm Split ELF/MDT format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdtPackConfig {
    /// MBN hash segment version and optional signature/cert/metadata payloads.
    pub mbn: MbnVersionSpec,
    /// MBN `image_id` field (typically `0` for IPQ8074/IPQ6018 WLAN images).
    pub image_id: u32,
    /// Optional explicit virtual/physical address for the hash segment (`phdr[1]`).
    /// When `None`, automatically placed page-aligned immediately after the highest loaded segment.
    pub hash_seg_vaddr: Option<u32>,
    /// Build-relative directory prefix written to `.flist` lines.
    pub flist_prefix: String,
    /// Base firmware image stem (e.g. `"q6_fw"` or `"m3_fw"`).
    pub image_stem: String,
}

impl MdtPackConfig {
    /// Create a default IPQ8074 hw2.0 packing configuration (MBN v3 unsigned, SHA-256).
    pub fn ipq8074(image_stem: impl Into<String>) -> Self {
        Self {
            mbn: MbnVersionSpec::V3Unsigned,
            image_id: 0,
            hash_seg_vaddr: None,
            flist_prefix: IPQ8074_FLIST_PREFIX.to_string(),
            image_stem: image_stem.into(),
        }
    }

    /// Create a default IPQ6018 hw1.0 packing configuration (MBN v6 unsigned/dev, SHA-384).
    pub fn ipq6018(image_stem: impl Into<String>) -> Self {
        Self {
            mbn: MbnVersionSpec::v6_unsigned(),
            image_id: 0,
            hash_seg_vaddr: None,
            flist_prefix: IPQ6018_FLIST_PREFIX.to_string(),
            image_stem: image_stem.into(),
        }
    }
}

/// Result of packing a Qualcomm Split ELF/MBN firmware image.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PackedSplitFirmware {
    /// Combined `.mdt` metadata file (`b00 || b01`).
    pub mdt: Vec<u8>,
    /// Per-segment `.bNN` blobs indexed `0..phnum`.
    /// `None` entries correspond to zero-filesz BSS segments (omitted on disk and in `.flist`).
    pub segments: Vec<Option<Vec<u8>>>,
    /// CRLF-terminated `.flist` file listing all present `.bNN` segments.
    pub flist: String,
    /// Virtual/physical address assigned to the MBN hash segment (`phdr[1]`).
    pub hash_seg_vaddr: u32,
    /// Total ELF program header count (`e_phnum`).
    pub phnum: usize,
    /// MBN format version (`3` or `6`).
    pub mbn_version: u32,
    /// Digest algorithm used for segment hashes.
    pub algorithm: HashAlgorithm,
}

impl PackedSplitFirmware {
    /// Construct a [`SplitFirmware`] from the packed output for in-memory hash verification
    /// or ELF reassembly.
    pub fn to_split_firmware(&self) -> Result<SplitFirmware, FormatError> {
        let seg_refs: Vec<Option<&[u8]>> = self.segments.iter().map(|opt| opt.as_deref()).collect();
        SplitFirmware::from_parts(&self.mdt, &seg_refs)
    }
}

#[derive(Debug, Clone)]
struct Elf32PhdrSpec {
    p_type: u32,
    p_offset: u32,
    p_vaddr: u32,
    p_paddr: u32,
    p_filesz: u32,
    p_memsz: u32,
    p_flags: u32,
    p_align: u32,
}

/// Pack a standard ELF32 little-endian firmware image (e.g. `q6_fw.elf`) into Qualcomm Split
/// ELF/MBN format (`.mdt`, `.b00..bNN`, and CRLF `.flist`).
pub fn pack_elf_to_mdt(
    input_elf: &[u8],
    config: &MdtPackConfig,
) -> Result<PackedSplitFirmware, FormatError> {
    let parsed = ElfImage::parse(input_elf)?;
    if parsed.header.class != ElfClass::Elf32 {
        return Err(FormatError::InvalidField {
            context: "pack_elf_to_mdt input ELF",
            detail: format!("expected ELF32 input image, got {}", parsed.header.class),
        });
    }
    if parsed.header.endian != ElfEndian::Little {
        return Err(FormatError::InvalidField {
            context: "pack_elf_to_mdt input ELF",
            detail: "expected little-endian ELF32 input image".to_string(),
        });
    }

    let entry = u32::try_from(parsed.header.entry).map_err(|_| FormatError::LengthOverflow {
        context: "ELF32 e_entry",
    })?;
    let machine = parsed.header.machine.to_raw();
    let elf_flags = parsed.header.flags;

    struct LoadSegment {
        vaddr: u32,
        paddr: u32,
        filesz: u32,
        memsz: u32,
        flags: u32,
        payload: Option<Vec<u8>>,
    }

    let mut load_segments: Vec<LoadSegment> = Vec::new();
    let mut max_vaddr_end: u32 = 0;

    for phdr in &parsed.program_headers {
        if phdr.p_type != PT_LOAD || phdr.is_hash_segment() {
            continue;
        }
        if phdr.p_memsz == 0 && phdr.p_filesz == 0 {
            continue;
        }

        let vaddr = u32::try_from(phdr.p_vaddr).map_err(|_| FormatError::LengthOverflow {
            context: "PT_LOAD p_vaddr",
        })?;
        let paddr = u32::try_from(phdr.p_paddr).map_err(|_| FormatError::LengthOverflow {
            context: "PT_LOAD p_paddr",
        })?;
        let filesz = u32::try_from(phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
            context: "PT_LOAD p_filesz",
        })?;
        let memsz = u32::try_from(phdr.p_memsz).map_err(|_| FormatError::LengthOverflow {
            context: "PT_LOAD p_memsz",
        })?;

        if filesz > memsz {
            return Err(FormatError::InvalidField {
                context: "PT_LOAD segment",
                detail: format!(
                    "segment {} has p_filesz ({}) > p_memsz ({})",
                    phdr.index, filesz, memsz
                ),
            });
        }

        let seg_end = vaddr
            .checked_add(memsz)
            .ok_or(FormatError::LengthOverflow {
                context: "PT_LOAD vaddr + memsz",
            })?;
        if seg_end > max_vaddr_end {
            max_vaddr_end = seg_end;
        }

        let payload = if filesz > 0 {
            let offset =
                usize::try_from(phdr.p_offset).map_err(|_| FormatError::LengthOverflow {
                    context: "PT_LOAD p_offset",
                })?;
            let len = usize::try_from(filesz).map_err(|_| FormatError::LengthOverflow {
                context: "PT_LOAD p_filesz",
            })?;
            let slice = read_slice(input_elf, offset, len, "PT_LOAD segment payload")?;
            Some(slice.to_vec())
        } else {
            None
        };

        load_segments.push(LoadSegment {
            vaddr,
            paddr,
            filesz,
            memsz,
            flags: phdr.p_flags,
            payload,
        });
    }

    if load_segments.is_empty() {
        return Err(FormatError::InvalidField {
            context: "pack_elf_to_mdt",
            detail: "input ELF contains no PT_LOAD segments".to_string(),
        });
    }

    let phnum = 2usize
        .checked_add(load_segments.len())
        .ok_or(FormatError::LengthOverflow {
            context: "output ELF e_phnum",
        })?;
    let phnum_u16 = u16::try_from(phnum).map_err(|_| FormatError::LengthOverflow {
        context: "output ELF e_phnum u16",
    })?;

    let hash_seg_vaddr = match config.hash_seg_vaddr {
        Some(explicit) => explicit,
        None => align_up_u32(max_vaddr_end, QCOM_PAGE_ALIGN)?,
    };

    let b00_len = ELF32_EHDR_SIZE
        .checked_add(
            phnum
                .checked_mul(ELF32_PHDR_SIZE)
                .ok_or(FormatError::LengthOverflow {
                    context: "b00 phdr table size",
                })?,
        )
        .ok_or(FormatError::LengthOverflow {
            context: "b00 total size",
        })?;
    let b00_len_u32 = u32::try_from(b00_len).map_err(|_| FormatError::LengthOverflow {
        context: "b00 length u32",
    })?;

    let b01_len = config.mbn.serialized_len(phnum)?;
    let b01_len_u32 = u32::try_from(b01_len).map_err(|_| FormatError::LengthOverflow {
        context: "b01 length u32",
    })?;
    let hash_memsz = align_up_u32(b01_len_u32, QCOM_PAGE_ALIGN)?;

    let mut out_phdrs: Vec<Elf32PhdrSpec> = Vec::with_capacity(phnum);
    out_phdrs.push(Elf32PhdrSpec {
        p_type: PT_NULL,
        p_offset: 0,
        p_vaddr: 0,
        p_paddr: 0,
        p_filesz: b00_len_u32,
        p_memsz: 0,
        p_flags: QCOM_PHDR0_FLAGS,
        p_align: 0,
    });
    out_phdrs.push(Elf32PhdrSpec {
        p_type: PT_NULL,
        p_offset: QCOM_PAGE_ALIGN,
        p_vaddr: hash_seg_vaddr,
        p_paddr: hash_seg_vaddr,
        p_filesz: b01_len_u32,
        p_memsz: hash_memsz,
        p_flags: QCOM_HASH_SEG_FLAGS,
        p_align: QCOM_PAGE_ALIGN,
    });

    let mut file_cursor =
        QCOM_PAGE_ALIGN
            .checked_add(hash_memsz)
            .ok_or(FormatError::LengthOverflow {
                context: "first PT_LOAD p_offset",
            })?;

    let mut seg_payloads: Vec<Option<Vec<u8>>> = Vec::with_capacity(phnum);
    seg_payloads.push(None); // placeholder for b00
    seg_payloads.push(None); // placeholder for b01

    for seg in load_segments {
        let seg_offset = align_offset_congruent_u32(file_cursor, seg.vaddr, QCOM_PAGE_ALIGN)?;
        file_cursor = seg_offset
            .checked_add(seg.filesz)
            .ok_or(FormatError::LengthOverflow {
                context: "PT_LOAD output file cursor",
            })?;

        out_phdrs.push(Elf32PhdrSpec {
            p_type: PT_LOAD,
            p_offset: seg_offset,
            p_vaddr: seg.vaddr,
            p_paddr: seg.paddr,
            p_filesz: seg.filesz,
            p_memsz: seg.memsz,
            p_flags: seg.flags,
            p_align: QCOM_PAGE_ALIGN,
        });
        seg_payloads.push(seg.payload);
    }

    let b00 = build_elf32_header_and_phdrs(machine, entry, elf_flags, phnum_u16, &out_phdrs);
    seg_payloads[0] = Some(b00.clone());

    let b01 = build_mbn_hash_segment(&config.mbn, config.image_id, hash_seg_vaddr, &seg_payloads)?;
    seg_payloads[1] = Some(b01.clone());

    let mut mdt = Vec::with_capacity(b00.len() + b01.len());
    mdt.extend_from_slice(&b00);
    mdt.extend_from_slice(&b01);

    let flist = build_flist(&config.flist_prefix, &config.image_stem, &seg_payloads);

    Ok(PackedSplitFirmware {
        mdt,
        segments: seg_payloads,
        flist,
        hash_seg_vaddr,
        phnum,
        mbn_version: config.mbn.version(),
        algorithm: config.mbn.algorithm(),
    })
}

/// Pack a flat Cortex-M3 SRAM image (e.g. 320 KiB on IPQ8074 or 288 KiB on IPQ6018) into
/// Qualcomm's exact `m3_fw` Split ELF/MBN layout (`e_machine = EM_386 (3)`, `e_entry = entry_addr`,
/// 3 PHDRs with `b02` mapped at `ddr_load_addr` and `p_flags = PF_R | PF_W (0x6)`).
pub fn pack_m3_flat_to_mdt(
    flat_sram_bin: &[u8],
    entry_addr: u32,
    ddr_load_addr: u32,
    config: &MdtPackConfig,
) -> Result<PackedSplitFirmware, FormatError> {
    if flat_sram_bin.is_empty() {
        return Err(FormatError::InvalidField {
            context: "pack_m3_flat_to_mdt",
            detail: "flat SRAM binary must not be empty".to_string(),
        });
    }

    let payload_len =
        u32::try_from(flat_sram_bin.len()).map_err(|_| FormatError::LengthOverflow {
            context: "m3 flat SRAM binary length",
        })?;
    let aligned_payload = align_up_u32(payload_len, QCOM_PAGE_ALIGN)?;

    let hash_seg_vaddr = match config.hash_seg_vaddr {
        Some(explicit) => explicit,
        None => ddr_load_addr
            .checked_add(aligned_payload)
            .ok_or(FormatError::LengthOverflow {
                context: "m3 hash segment vaddr",
            })?,
    };

    let phnum: usize = 3;
    let phnum_u16: u16 = 3;
    let b00_len = (ELF32_EHDR_SIZE + phnum * ELF32_PHDR_SIZE) as u32;
    let b01_len = config.mbn.serialized_len(phnum)?;
    let b01_len_u32 = u32::try_from(b01_len).map_err(|_| FormatError::LengthOverflow {
        context: "m3 b01 length u32",
    })?;
    let hash_memsz = align_up_u32(b01_len_u32, QCOM_PAGE_ALIGN)?;
    let b02_offset =
        QCOM_PAGE_ALIGN
            .checked_add(hash_memsz)
            .ok_or(FormatError::LengthOverflow {
                context: "m3 b02 p_offset",
            })?;

    let phdrs = [
        Elf32PhdrSpec {
            p_type: PT_NULL,
            p_offset: 0,
            p_vaddr: 0,
            p_paddr: 0,
            p_filesz: b00_len,
            p_memsz: 0,
            p_flags: QCOM_PHDR0_FLAGS,
            p_align: 0,
        },
        Elf32PhdrSpec {
            p_type: PT_NULL,
            p_offset: QCOM_PAGE_ALIGN,
            p_vaddr: hash_seg_vaddr,
            p_paddr: hash_seg_vaddr,
            p_filesz: b01_len_u32,
            p_memsz: hash_memsz,
            p_flags: QCOM_HASH_SEG_FLAGS,
            p_align: QCOM_PAGE_ALIGN,
        },
        Elf32PhdrSpec {
            p_type: PT_LOAD,
            p_offset: b02_offset,
            p_vaddr: ddr_load_addr,
            p_paddr: ddr_load_addr,
            p_filesz: payload_len,
            p_memsz: payload_len,
            p_flags: PF_R | PF_W,
            p_align: QCOM_PAGE_ALIGN,
        },
    ];

    // Qualcomm M3 PIL wrapper quirk: e_machine = EM_386 (3), e_flags = 0, e_entry = 0x401 (Thumb).
    let b00 = build_elf32_header_and_phdrs(3, entry_addr, 0, phnum_u16, &phdrs);

    let mut seg_payloads: Vec<Option<Vec<u8>>> = Vec::with_capacity(phnum);
    seg_payloads.push(Some(b00.clone()));
    seg_payloads.push(None);
    seg_payloads.push(Some(flat_sram_bin.to_vec()));

    let b01 = build_mbn_hash_segment(&config.mbn, config.image_id, hash_seg_vaddr, &seg_payloads)?;
    seg_payloads[1] = Some(b01.clone());

    let mut mdt = Vec::with_capacity(b00.len() + b01.len());
    mdt.extend_from_slice(&b00);
    mdt.extend_from_slice(&b01);

    let flist = build_flist(&config.flist_prefix, &config.image_stem, &seg_payloads);

    Ok(PackedSplitFirmware {
        mdt,
        segments: seg_payloads,
        flist,
        hash_seg_vaddr,
        phnum,
        mbn_version: config.mbn.version(),
        algorithm: config.mbn.algorithm(),
    })
}

/// Extract a flat raw binary image starting at `base_vaddr` from an ELF32 file (equivalent to
/// `llvm-objcopy -O binary`), optionally zero-padding to `pad_to_size`.
pub fn extract_flat_binary_from_elf(
    elf_bytes: &[u8],
    base_vaddr: u32,
    pad_to_size: Option<usize>,
) -> Result<Vec<u8>, FormatError> {
    let parsed = ElfImage::parse(elf_bytes)?;
    if parsed.header.class != ElfClass::Elf32 {
        return Err(FormatError::InvalidField {
            context: "extract_flat_binary_from_elf",
            detail: format!("expected ELF32 input image, got {}", parsed.header.class),
        });
    }

    struct Placement {
        file_offset: usize,
        dest_offset: usize,
        len: usize,
    }

    let mut placements: Vec<Placement> = Vec::new();
    let mut max_end: usize = 0;

    for phdr in &parsed.program_headers {
        if phdr.p_type != PT_LOAD || phdr.is_hash_segment() || phdr.p_filesz == 0 {
            continue;
        }

        // Use physical load address (LMA) when populated, matching objcopy -O binary semantics.
        let load_addr_u64 = if phdr.p_paddr != 0 || phdr.p_vaddr == 0 {
            phdr.p_paddr
        } else {
            phdr.p_vaddr
        };
        let load_addr = u32::try_from(load_addr_u64).map_err(|_| FormatError::LengthOverflow {
            context: "flat ELF segment load address",
        })?;
        if load_addr < base_vaddr {
            return Err(FormatError::InvalidField {
                context: "extract_flat_binary_from_elf",
                detail: format!(
                    "segment {} load address 0x{:08x} is below base_vaddr 0x{:08x}",
                    phdr.index, load_addr, base_vaddr
                ),
            });
        }

        let dest_offset = (load_addr - base_vaddr) as usize;
        let file_offset =
            usize::try_from(phdr.p_offset).map_err(|_| FormatError::LengthOverflow {
                context: "flat ELF segment p_offset",
            })?;
        let len = usize::try_from(phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
            context: "flat ELF segment p_filesz",
        })?;

        // Validate slice bounds before allocating output buffer.
        let _ = read_slice(elf_bytes, file_offset, len, "flat ELF segment bytes")?;

        let end = dest_offset
            .checked_add(len)
            .ok_or(FormatError::LengthOverflow {
                context: "flat binary output end",
            })?;
        if end > max_end {
            max_end = end;
        }

        placements.push(Placement {
            file_offset,
            dest_offset,
            len,
        });
    }

    if placements.is_empty() {
        return Err(FormatError::InvalidField {
            context: "extract_flat_binary_from_elf",
            detail: "input ELF contains no non-empty PT_LOAD segments".to_string(),
        });
    }

    let out_len = match pad_to_size {
        Some(padded) => {
            if max_end > padded {
                return Err(FormatError::InvalidField {
                    context: "extract_flat_binary_from_elf",
                    detail: format!(
                        "extracted flat image size ({} bytes) exceeds pad_to_size ({} bytes)",
                        max_end, padded
                    ),
                });
            }
            padded
        }
        None => max_end,
    };

    let mut output = vec![0u8; out_len];
    for placement in placements {
        let src = &elf_bytes[placement.file_offset..placement.file_offset + placement.len];
        output[placement.dest_offset..placement.dest_offset + placement.len].copy_from_slice(src);
    }

    Ok(output)
}

fn build_elf32_header_and_phdrs(
    machine: u16,
    entry: u32,
    flags: u32,
    phnum: u16,
    phdrs: &[Elf32PhdrSpec],
) -> Vec<u8> {
    let total_len = ELF32_EHDR_SIZE + phdrs.len() * ELF32_PHDR_SIZE;
    let mut out = Vec::with_capacity(total_len);

    // e_ident (16 bytes): ELF32, little-endian, EV_CURRENT, ELFOSABI_NONE
    out.extend_from_slice(&ELF_MAGIC);
    out.push(1); // EI_CLASS = ELFCLASS32
    out.push(1); // EI_DATA = ELFDATA2LSB
    out.push(1); // EI_VERSION = EV_CURRENT
    out.extend_from_slice(&[0u8; 9]); // EI_OSABI, EI_ABIVERSION, EI_PAD

    out.extend_from_slice(&2u16.to_le_bytes()); // e_type = ET_EXEC
    out.extend_from_slice(&machine.to_le_bytes()); // e_machine
    out.extend_from_slice(&1u32.to_le_bytes()); // e_version = EV_CURRENT
    out.extend_from_slice(&entry.to_le_bytes()); // e_entry
    out.extend_from_slice(&(ELF32_EHDR_SIZE as u32).to_le_bytes()); // e_phoff = 0x34
    out.extend_from_slice(&0u32.to_le_bytes()); // e_shoff = 0
    out.extend_from_slice(&flags.to_le_bytes()); // e_flags
    out.extend_from_slice(&(ELF32_EHDR_SIZE as u16).to_le_bytes()); // e_ehsize = 52
    out.extend_from_slice(&(ELF32_PHDR_SIZE as u16).to_le_bytes()); // e_phentsize = 32
    out.extend_from_slice(&phnum.to_le_bytes()); // e_phnum
    out.extend_from_slice(&ELF32_SHDR_SIZE.to_le_bytes()); // e_shentsize = 40
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shnum = 0
    out.extend_from_slice(&0u16.to_le_bytes()); // e_shstrndx = 0

    for phdr in phdrs {
        out.extend_from_slice(&phdr.p_type.to_le_bytes());
        out.extend_from_slice(&phdr.p_offset.to_le_bytes());
        out.extend_from_slice(&phdr.p_vaddr.to_le_bytes());
        out.extend_from_slice(&phdr.p_paddr.to_le_bytes());
        out.extend_from_slice(&phdr.p_filesz.to_le_bytes());
        out.extend_from_slice(&phdr.p_memsz.to_le_bytes());
        out.extend_from_slice(&phdr.p_flags.to_le_bytes());
        out.extend_from_slice(&phdr.p_align.to_le_bytes());
    }

    out
}

fn build_mbn_hash_segment(
    spec: &MbnVersionSpec,
    image_id: u32,
    hash_seg_vaddr: u32,
    segments: &[Option<Vec<u8>>],
) -> Result<Vec<u8>, FormatError> {
    let algorithm = spec.algorithm();
    let digest_len = algorithm.digest_len();
    let phnum = segments.len();

    let code_size_usize = phnum
        .checked_mul(digest_len)
        .ok_or(FormatError::LengthOverflow {
            context: "MBN code_size",
        })?;
    let code_size = u32::try_from(code_size_usize).map_err(|_| FormatError::LengthOverflow {
        context: "MBN code_size u32",
    })?;

    let mut hash_table = Vec::with_capacity(code_size_usize);
    for (idx, seg_opt) in segments.iter().enumerate() {
        // Segment 1 (the hash segment itself) and zero-filesz BSS segments get all-zero digests.
        if idx == 1 {
            hash_table.resize(hash_table.len() + digest_len, 0u8);
        } else if let Some(bytes) = seg_opt {
            if bytes.is_empty() {
                hash_table.resize(hash_table.len() + digest_len, 0u8);
            } else {
                let digest = algorithm.digest(bytes);
                hash_table.extend_from_slice(&digest);
            }
        } else {
            hash_table.resize(hash_table.len() + digest_len, 0u8);
        }
    }

    let total_len = spec.serialized_len(phnum)?;
    let mut b01 = Vec::with_capacity(total_len);

    match spec {
        MbnVersionSpec::V3Unsigned => {
            let image_dest_ptr = hash_seg_vaddr
                .checked_add(MBN_HEADER_V3_V5_LEN as u32)
                .ok_or(FormatError::LengthOverflow {
                    context: "MBN v3 image_dest_ptr",
                })?;
            let sig_ptr =
                image_dest_ptr
                    .checked_add(code_size)
                    .ok_or(FormatError::LengthOverflow {
                        context: "MBN v3 sig_ptr",
                    })?;

            b01.extend_from_slice(&image_id.to_le_bytes()); // 0x00 image_id
            b01.extend_from_slice(&3u32.to_le_bytes()); // 0x04 header_vsn = 3
            b01.extend_from_slice(&0u32.to_le_bytes()); // 0x08 image_src = 0
            b01.extend_from_slice(&image_dest_ptr.to_le_bytes()); // 0x0c image_dest_ptr
            b01.extend_from_slice(&code_size.to_le_bytes()); // 0x10 image_size = code_size
            b01.extend_from_slice(&code_size.to_le_bytes()); // 0x14 code_size
            b01.extend_from_slice(&sig_ptr.to_le_bytes()); // 0x18 sig_ptr
            b01.extend_from_slice(&0u32.to_le_bytes()); // 0x1c sig_size = 0
            b01.extend_from_slice(&sig_ptr.to_le_bytes()); // 0x20 cert_chain_ptr
            b01.extend_from_slice(&0u32.to_le_bytes()); // 0x24 cert_chain_size = 0
            b01.extend_from_slice(&hash_table);
        }
        MbnVersionSpec::V6 {
            oem_metadata,
            oem_sig,
            oem_cert_chain,
        } => {
            let oem_meta_size =
                u32::try_from(oem_metadata.len()).map_err(|_| FormatError::LengthOverflow {
                    context: "MBN v6 oem_metadata_size",
                })?;
            let sig_size =
                u32::try_from(oem_sig.len()).map_err(|_| FormatError::LengthOverflow {
                    context: "MBN v6 sig_size",
                })?;
            let cert_chain_size =
                u32::try_from(oem_cert_chain.len()).map_err(|_| FormatError::LengthOverflow {
                    context: "MBN v6 cert_chain_size",
                })?;
            let image_size = code_size
                .checked_add(sig_size)
                .and_then(|v| v.checked_add(cert_chain_size))
                .ok_or(FormatError::LengthOverflow {
                    context: "MBN v6 image_size",
                })?;

            b01.extend_from_slice(&image_id.to_le_bytes()); // 0x00 image_id
            b01.extend_from_slice(&6u32.to_le_bytes()); // 0x04 header_vsn = 6
            b01.extend_from_slice(&0u32.to_le_bytes()); // 0x08 qti_sig_size = 0
            b01.extend_from_slice(&0u32.to_le_bytes()); // 0x0c qti_cert_chain_size = 0
            b01.extend_from_slice(&image_size.to_le_bytes()); // 0x10 image_size
            b01.extend_from_slice(&code_size.to_le_bytes()); // 0x14 code_size
            b01.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // 0x18 sig_ptr
            b01.extend_from_slice(&sig_size.to_le_bytes()); // 0x1c sig_size
            b01.extend_from_slice(&0xffff_ffffu32.to_le_bytes()); // 0x20 cert_chain_ptr
            b01.extend_from_slice(&cert_chain_size.to_le_bytes()); // 0x24 cert_chain_size
            b01.extend_from_slice(&0u32.to_le_bytes()); // 0x28 qti_metadata_size = 0
            b01.extend_from_slice(&oem_meta_size.to_le_bytes()); // 0x2c oem_metadata_size
            b01.extend_from_slice(oem_metadata);
            b01.extend_from_slice(&hash_table);
            b01.extend_from_slice(oem_sig);
            b01.extend_from_slice(oem_cert_chain);
        }
    }

    Ok(b01)
}

fn build_flist(prefix: &str, stem: &str, segments: &[Option<Vec<u8>>]) -> String {
    let trimmed_prefix = prefix.trim_end_matches('/');
    let mut out = String::new();
    for (idx, seg_opt) in segments.iter().enumerate() {
        if seg_opt.is_some() {
            if trimmed_prefix.is_empty() {
                out.push_str(&format!("{}.b{:02}\r\n", stem, idx));
            } else {
                out.push_str(&format!("{}/{}.b{:02}\r\n", trimmed_prefix, stem, idx));
            }
        }
    }
    out
}

fn align_up_u32(value: u32, align: u32) -> Result<u32, FormatError> {
    if align == 0 {
        return Ok(value);
    }
    let rem = value % align;
    if rem == 0 {
        Ok(value)
    } else {
        value
            .checked_add(align - rem)
            .ok_or(FormatError::LengthOverflow {
                context: "align_up_u32",
            })
    }
}

fn align_offset_congruent_u32(cursor: u32, vaddr: u32, align: u32) -> Result<u32, FormatError> {
    if align == 0 {
        return Ok(cursor);
    }
    let rem_cur = cursor % align;
    let rem_va = vaddr % align;
    let delta = if rem_va >= rem_cur {
        rem_va - rem_cur
    } else {
        align - (rem_cur - rem_va)
    };
    cursor
        .checked_add(delta)
        .ok_or(FormatError::LengthOverflow {
            context: "align_offset_congruent_u32",
        })
}
