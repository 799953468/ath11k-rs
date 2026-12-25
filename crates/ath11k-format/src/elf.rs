use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::error::FormatError;
use crate::util::{
    read_slice, read_u16_be, read_u16_le, read_u32_be, read_u32_le, read_u64_be, read_u64_le,
};

/// Standard ELF magic bytes (`\x7fELF`).
pub const ELF_MAGIC: [u8; 4] = [0x7f, b'E', b'L', b'F'];

/// ELF program header type `PT_NULL`.
pub const PT_NULL: u32 = 0;
/// ELF program header type `PT_LOAD`.
pub const PT_LOAD: u32 = 1;

/// Standard ELF `p_flags` executable permission bit (`PF_X`).
pub const PF_X: u32 = 0x1;
/// Standard ELF `p_flags` writable permission bit (`PF_W`).
pub const PF_W: u32 = 0x2;
/// Standard ELF `p_flags` readable permission bit (`PF_R`).
pub const PF_R: u32 = 0x4;

/// Qualcomm OS-specific segment type bitmask in `p_flags` (`7 << 24`).
pub const QCOM_MDT_TYPE_MASK: u32 = 0x7 << 24;
/// Qualcomm hash segment type value in `p_flags` (`2 << 24`).
pub const QCOM_MDT_TYPE_HASH: u32 = 0x2 << 24;
/// Qualcomm paged segment type value in `p_flags` (`7 << 24`).
pub const QCOM_MDT_TYPE_PAGED: u32 = 0x7 << 24;
/// Qualcomm relocatable segment flag bit in `p_flags` (`1 << 27`).
pub const QCOM_MDT_RELOCATABLE: u32 = 0x1 << 27;

/// ELF word size class (32-bit vs 64-bit).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfClass {
    Elf32,
    Elf64,
}

impl fmt::Display for ElfClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Elf32 => write!(f, "ELF32"),
            Self::Elf64 => write!(f, "ELF64"),
        }
    }
}

/// ELF byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfEndian {
    Little,
    Big,
}

/// Target processor architecture from `e_machine`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ElfMachine {
    /// Intel 80386 (`EM_386 = 3`, used by Qualcomm M3 PIL wrapper ELFs).
    I386,
    /// ARM 32-bit (`EM_ARM = 40`, e.g., Cortex-M3/ARM firmware).
    Arm,
    /// Qualcomm Hexagon QDSP6 (`EM_HEXAGON = 164`, e.g., Q6 WLAN firmware).
    Hexagon,
    /// ARM 64-bit (`EM_AARCH64 = 183`).
    Aarch64,
    /// Other ELF `e_machine` code.
    Unknown(u16),
}

impl ElfMachine {
    /// Decode `e_machine` value.
    pub fn from_raw(machine: u16) -> Self {
        match machine {
            3 => Self::I386,
            40 => Self::Arm,
            164 => Self::Hexagon,
            183 => Self::Aarch64,
            other => Self::Unknown(other),
        }
    }

    /// Encode back to raw `e_machine` value.
    pub fn to_raw(self) -> u16 {
        match self {
            Self::I386 => 3,
            Self::Arm => 40,
            Self::Hexagon => 164,
            Self::Aarch64 => 183,
            Self::Unknown(other) => other,
        }
    }
}

impl fmt::Display for ElfMachine {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::I386 => write!(f, "I386(3)"),
            Self::Arm => write!(f, "ARM(40)"),
            Self::Hexagon => write!(f, "Hexagon(164)"),
            Self::Aarch64 => write!(f, "AArch64(183)"),
            Self::Unknown(code) => write!(f, "Unknown({})", code),
        }
    }
}

/// Qualcomm OS-specific segment type encoded in `p_flags` bits `24..=26`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcomSegmentType {
    /// Standard code/data segment (`0x0`).
    Normal,
    /// Qualcomm MBN hash table + signature + certificate chain segment (`0x2`).
    Hash,
    /// Demand-paged segment (`0x7`).
    Paged,
    /// Other Qualcomm-specific segment type value (`0..=7`).
    Other(u8),
}

impl QcomSegmentType {
    /// Decode bits `24..=26` from an ELF program header's `p_flags`.
    pub fn from_p_flags(p_flags: u32) -> Self {
        let code = ((p_flags & QCOM_MDT_TYPE_MASK) >> 24) as u8;
        match code {
            0x0 => Self::Normal,
            0x2 => Self::Hash,
            0x7 => Self::Paged,
            other => Self::Other(other),
        }
    }
}

impl fmt::Display for QcomSegmentType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Normal => write!(f, "NORMAL(0x0)"),
            Self::Hash => write!(f, "HASH(0x2)"),
            Self::Paged => write!(f, "PAGED(0x7)"),
            Self::Other(code) => write!(f, "OTHER(0x{:x})", code),
        }
    }
}

/// Parsed ELF32 or ELF64 file header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfHeader {
    pub class: ElfClass,
    pub endian: ElfEndian,
    pub elf_type: u16,
    pub machine: ElfMachine,
    pub version: u32,
    pub entry: u64,
    pub phoff: u64,
    pub shoff: u64,
    pub flags: u32,
    pub ehsize: u16,
    pub phentsize: u16,
    pub phnum: u16,
    pub shentsize: u16,
    pub shnum: u16,
    pub shstrndx: u16,
}

impl ElfHeader {
    /// Total byte span covering the ELF header and program header table.
    pub fn header_and_phdrs_end(&self) -> Result<usize, FormatError> {
        let phoff = usize::try_from(self.phoff).map_err(|_| FormatError::LengthOverflow {
            context: "ELF e_phoff",
        })?;
        let ph_table_len = (self.phnum as usize)
            .checked_mul(self.phentsize as usize)
            .ok_or(FormatError::LengthOverflow {
                context: "ELF program header table size",
            })?;
        let ph_end = phoff
            .checked_add(ph_table_len)
            .ok_or(FormatError::LengthOverflow {
                context: "ELF program header table end",
            })?;
        let eh_end = self.ehsize as usize;
        if ph_end > eh_end {
            Ok(ph_end)
        } else {
            Ok(eh_end)
        }
    }
}

/// Parsed ELF32 or ELF64 program header entry (`Elf32_Phdr` / `Elf64_Phdr`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProgramHeader {
    /// Zero-based program header index (corresponds to `.bXX` segment number).
    pub index: usize,
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
}

impl ProgramHeader {
    /// Decode Qualcomm segment type from `p_flags` bits `24..=26`.
    pub fn qcom_segment_type(&self) -> QcomSegmentType {
        QcomSegmentType::from_p_flags(self.p_flags)
    }

    /// Return `true` if this segment is a Qualcomm MBN hash segment (`QCOM_MDT_TYPE_HASH`).
    pub fn is_hash_segment(&self) -> bool {
        self.qcom_segment_type() == QcomSegmentType::Hash
    }

    /// Return `true` if this segment has the Qualcomm relocatable flag (`1 << 27`) set.
    pub fn is_relocatable(&self) -> bool {
        (self.p_flags & QCOM_MDT_RELOCATABLE) != 0
    }

    /// Decode Qualcomm access type from `p_flags` bits `21..=23`.
    pub fn qcom_access_type(&self) -> u8 {
        ((self.p_flags >> 21) & 0x7) as u8
    }

    /// Return `true` if this segment is a standard loadable segment under Linux `qcom_mdt_loader`
    /// semantics (`PT_LOAD`, not a hash segment, and `p_memsz > 0`).
    pub fn is_loadable_qcom(&self) -> bool {
        self.p_type == PT_LOAD && !self.is_hash_segment() && self.p_memsz > 0
    }

    /// Return standard RWX permission string (e.g. `"R-X"`, `"RW-"`).
    pub fn rwx_string(&self) -> String {
        let r = if (self.p_flags & PF_R) != 0 { 'R' } else { '-' };
        let w = if (self.p_flags & PF_W) != 0 { 'W' } else { '-' };
        let x = if (self.p_flags & PF_X) != 0 { 'X' } else { '-' };
        format!("{}{}{}", r, w, x)
    }
}

/// Parsed ELF header and program header table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfImage {
    pub header: ElfHeader,
    pub program_headers: Vec<ProgramHeader>,
}

impl ElfImage {
    /// Parse an ELF32 or ELF64 header and program header table from `bytes`.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let ident = read_slice(bytes, 0, 16, "ELF e_ident")?;
        if ident[0..4] != ELF_MAGIC {
            return Err(FormatError::InvalidMagic {
                context: "ELF header",
                expected: "\\x7fELF",
            });
        }

        let class = match ident[4] {
            1 => ElfClass::Elf32,
            2 => ElfClass::Elf64,
            other => {
                return Err(FormatError::InvalidField {
                    context: "ELF e_ident[EI_CLASS]",
                    detail: format!("unsupported ELF class {}", other),
                });
            }
        };

        let endian = match ident[5] {
            1 => ElfEndian::Little,
            2 => ElfEndian::Big,
            other => {
                return Err(FormatError::InvalidField {
                    context: "ELF e_ident[EI_DATA]",
                    detail: format!("unsupported ELF endianness {}", other),
                });
            }
        };

        let header = match class {
            ElfClass::Elf32 => parse_elf32_header(bytes, endian)?,
            ElfClass::Elf64 => parse_elf64_header(bytes, endian)?,
        };

        let min_phentsize = match class {
            ElfClass::Elf32 => 32usize,
            ElfClass::Elf64 => 56usize,
        };
        if header.phnum > 0 && (header.phentsize as usize) < min_phentsize {
            return Err(FormatError::InvalidField {
                context: "ELF e_phentsize",
                detail: format!(
                    "program header entry size {} is smaller than minimum {}",
                    header.phentsize, min_phentsize
                ),
            });
        }

        let phoff = usize::try_from(header.phoff).map_err(|_| FormatError::LengthOverflow {
            context: "ELF e_phoff",
        })?;
        let phentsize = header.phentsize as usize;
        let phnum = header.phnum as usize;

        let mut program_headers = Vec::with_capacity(phnum);
        for index in 0..phnum {
            let entry_offset = index
                .checked_mul(phentsize)
                .and_then(|rel| phoff.checked_add(rel))
                .ok_or(FormatError::LengthOverflow {
                    context: "ELF program header offset",
                })?;

            let phdr = match class {
                ElfClass::Elf32 => parse_elf32_phdr(bytes, entry_offset, index, endian)?,
                ElfClass::Elf64 => parse_elf64_phdr(bytes, entry_offset, index, endian)?,
            };
            program_headers.push(phdr);
        }

        Ok(Self {
            header,
            program_headers,
        })
    }

    /// Return the index of the first Qualcomm hash segment (`QCOM_MDT_TYPE_HASH`), if any.
    pub fn hash_segment_index(&self) -> Option<usize> {
        for phdr in &self.program_headers {
            if phdr.is_hash_segment() {
                return Some(phdr.index);
            }
        }
        None
    }

    /// Return the byte slice of `raw` covering the ELF header and program header table.
    pub fn header_and_phdrs_bytes<'a>(&self, raw: &'a [u8]) -> Result<&'a [u8], FormatError> {
        let end = self.header.header_and_phdrs_end()?;
        read_slice(raw, 0, end, "ELF header + program headers")
    }
}

/// Extracted Qualcomm firmware build and version metadata strings.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FirmwareVersionInfo {
    /// First `QC_IMAGE_VERSION_STRING=...` value found (with prefix stripped).
    pub qc_image_version: Option<String>,
    /// First `OEM_IMAGE_VERSION_STRING=...` value found (with prefix stripped).
    pub oem_image_version: Option<String>,
    /// First `IMAGE_VARIANT_STRING=...` value found (with prefix stripped).
    pub image_variant: Option<String>,
    /// All distinct `WLAN.HK.*` / `WLAN.BL.*` / `WLAN.HSP.*` / `WLAN.WBE.*` build tags found.
    pub wlan_versions: Vec<String>,
    /// All distinct matched raw version strings in discovery order.
    pub all_matched_strings: Vec<String>,
}

impl FirmwareVersionInfo {
    /// Merge strings extracted from `data` into this [`FirmwareVersionInfo`].
    pub fn scan_bytes(&mut self, data: &[u8]) {
        let mut idx = 0usize;
        while idx < data.len() {
            if is_printable_ascii(data[idx]) {
                let start = idx;
                while idx < data.len() && is_printable_ascii(data[idx]) {
                    idx += 1;
                }
                if idx - start >= 6 {
                    if let Ok(text) = core::str::from_utf8(&data[start..idx]) {
                        self.inspect_string(text);
                    }
                }
            } else {
                idx += 1;
            }
        }
    }

    fn inspect_string(&mut self, text: &str) {
        if let Some(pos) = text.find("QC_IMAGE_VERSION_STRING=") {
            let full = text[pos..].trim();
            let value = full
                .strip_prefix("QC_IMAGE_VERSION_STRING=")
                .unwrap_or(full)
                .trim();
            if self.qc_image_version.is_none() && !value.is_empty() {
                self.qc_image_version = Some(value.to_string());
            }
            push_unique(&mut self.all_matched_strings, full);
        }

        if let Some(pos) = text.find("OEM_IMAGE_VERSION_STRING=") {
            let full = text[pos..].trim();
            let value = full
                .strip_prefix("OEM_IMAGE_VERSION_STRING=")
                .unwrap_or(full)
                .trim();
            if self.oem_image_version.is_none() && !value.is_empty() {
                self.oem_image_version = Some(value.to_string());
            }
            push_unique(&mut self.all_matched_strings, full);
        }

        if let Some(pos) = text.find("IMAGE_VARIANT_STRING=") {
            let full = text[pos..].trim();
            let value = full
                .strip_prefix("IMAGE_VARIANT_STRING=")
                .unwrap_or(full)
                .trim();
            if self.image_variant.is_none() && !value.is_empty() {
                self.image_variant = Some(value.to_string());
            }
            push_unique(&mut self.all_matched_strings, full);
        }

        let prefixes = ["WLAN.HK.", "WLAN.BL.", "WLAN.HSP.", "WLAN.WBE.", "WLAN.RM."];
        for prefix in prefixes {
            let mut search_start = 0usize;
            while let Some(rel) = text[search_start..].find(prefix) {
                let abs = search_start + rel;
                let candidate = extract_wlan_token(&text[abs..]);
                if candidate.len() > prefix.len() {
                    push_unique(&mut self.wlan_versions, candidate);
                    push_unique(&mut self.all_matched_strings, candidate);
                }
                search_start = abs + prefix.len();
            }
        }
    }
}

/// Extract readable Qualcomm firmware build and version strings from a raw byte buffer.
pub fn extract_version_strings(data: &[u8]) -> FirmwareVersionInfo {
    let mut info = FirmwareVersionInfo::default();
    info.scan_bytes(data);
    info
}

fn is_printable_ascii(byte: u8) -> bool {
    (0x20..=0x7e).contains(&byte)
}

fn extract_wlan_token(slice: &str) -> &str {
    let mut end = slice.len();
    for (idx, ch) in slice.char_indices() {
        let valid = ch.is_ascii_alphanumeric() || ch == '.' || ch == '-' || ch == '_' || ch == '+';
        if !valid {
            end = idx;
            break;
        }
    }
    &slice[..end]
}

fn push_unique(vec: &mut Vec<String>, item: &str) {
    for existing in vec.iter() {
        if existing == item {
            return;
        }
    }
    vec.push(item.to_string());
}

fn read_u16(
    data: &[u8],
    offset: usize,
    endian: ElfEndian,
    ctx: &'static str,
) -> Result<u16, FormatError> {
    match endian {
        ElfEndian::Little => read_u16_le(data, offset, ctx),
        ElfEndian::Big => read_u16_be(data, offset, ctx),
    }
}

fn read_u32(
    data: &[u8],
    offset: usize,
    endian: ElfEndian,
    ctx: &'static str,
) -> Result<u32, FormatError> {
    match endian {
        ElfEndian::Little => read_u32_le(data, offset, ctx),
        ElfEndian::Big => read_u32_be(data, offset, ctx),
    }
}

fn read_u64(
    data: &[u8],
    offset: usize,
    endian: ElfEndian,
    ctx: &'static str,
) -> Result<u64, FormatError> {
    match endian {
        ElfEndian::Little => read_u64_le(data, offset, ctx),
        ElfEndian::Big => read_u64_be(data, offset, ctx),
    }
}

fn parse_elf32_header(bytes: &[u8], endian: ElfEndian) -> Result<ElfHeader, FormatError> {
    let _ = read_slice(bytes, 0, 52, "ELF32 header")?;
    let elf_type = read_u16(bytes, 16, endian, "ELF32 e_type")?;
    let machine_raw = read_u16(bytes, 18, endian, "ELF32 e_machine")?;
    let version = read_u32(bytes, 20, endian, "ELF32 e_version")?;
    let entry = read_u32(bytes, 24, endian, "ELF32 e_entry")? as u64;
    let phoff = read_u32(bytes, 28, endian, "ELF32 e_phoff")? as u64;
    let shoff = read_u32(bytes, 32, endian, "ELF32 e_shoff")? as u64;
    let flags = read_u32(bytes, 36, endian, "ELF32 e_flags")?;
    let ehsize = read_u16(bytes, 40, endian, "ELF32 e_ehsize")?;
    let phentsize = read_u16(bytes, 42, endian, "ELF32 e_phentsize")?;
    let phnum = read_u16(bytes, 44, endian, "ELF32 e_phnum")?;
    let shentsize = read_u16(bytes, 46, endian, "ELF32 e_shentsize")?;
    let shnum = read_u16(bytes, 48, endian, "ELF32 e_shnum")?;
    let shstrndx = read_u16(bytes, 50, endian, "ELF32 e_shstrndx")?;

    Ok(ElfHeader {
        class: ElfClass::Elf32,
        endian,
        elf_type,
        machine: ElfMachine::from_raw(machine_raw),
        version,
        entry,
        phoff,
        shoff,
        flags,
        ehsize,
        phentsize,
        phnum,
        shentsize,
        shnum,
        shstrndx,
    })
}

fn parse_elf64_header(bytes: &[u8], endian: ElfEndian) -> Result<ElfHeader, FormatError> {
    let _ = read_slice(bytes, 0, 64, "ELF64 header")?;
    let elf_type = read_u16(bytes, 16, endian, "ELF64 e_type")?;
    let machine_raw = read_u16(bytes, 18, endian, "ELF64 e_machine")?;
    let version = read_u32(bytes, 20, endian, "ELF64 e_version")?;
    let entry = read_u64(bytes, 24, endian, "ELF64 e_entry")?;
    let phoff = read_u64(bytes, 32, endian, "ELF64 e_phoff")?;
    let shoff = read_u64(bytes, 40, endian, "ELF64 e_shoff")?;
    let flags = read_u32(bytes, 48, endian, "ELF64 e_flags")?;
    let ehsize = read_u16(bytes, 52, endian, "ELF64 e_ehsize")?;
    let phentsize = read_u16(bytes, 54, endian, "ELF64 e_phentsize")?;
    let phnum = read_u16(bytes, 56, endian, "ELF64 e_phnum")?;
    let shentsize = read_u16(bytes, 58, endian, "ELF64 e_shentsize")?;
    let shnum = read_u16(bytes, 60, endian, "ELF64 e_shnum")?;
    let shstrndx = read_u16(bytes, 62, endian, "ELF64 e_shstrndx")?;

    Ok(ElfHeader {
        class: ElfClass::Elf64,
        endian,
        elf_type,
        machine: ElfMachine::from_raw(machine_raw),
        version,
        entry,
        phoff,
        shoff,
        flags,
        ehsize,
        phentsize,
        phnum,
        shentsize,
        shnum,
        shstrndx,
    })
}

fn parse_elf32_phdr(
    bytes: &[u8],
    offset: usize,
    index: usize,
    endian: ElfEndian,
) -> Result<ProgramHeader, FormatError> {
    let _ = read_slice(bytes, offset, 32, "ELF32 program header")?;
    Ok(ProgramHeader {
        index,
        p_type: read_u32(bytes, offset, endian, "ELF32 p_type")?,
        p_offset: read_u32(bytes, offset + 4, endian, "ELF32 p_offset")? as u64,
        p_vaddr: read_u32(bytes, offset + 8, endian, "ELF32 p_vaddr")? as u64,
        p_paddr: read_u32(bytes, offset + 12, endian, "ELF32 p_paddr")? as u64,
        p_filesz: read_u32(bytes, offset + 16, endian, "ELF32 p_filesz")? as u64,
        p_memsz: read_u32(bytes, offset + 20, endian, "ELF32 p_memsz")? as u64,
        p_flags: read_u32(bytes, offset + 24, endian, "ELF32 p_flags")?,
        p_align: read_u32(bytes, offset + 28, endian, "ELF32 p_align")? as u64,
    })
}

fn parse_elf64_phdr(
    bytes: &[u8],
    offset: usize,
    index: usize,
    endian: ElfEndian,
) -> Result<ProgramHeader, FormatError> {
    let _ = read_slice(bytes, offset, 56, "ELF64 program header")?;
    Ok(ProgramHeader {
        index,
        p_type: read_u32(bytes, offset, endian, "ELF64 p_type")?,
        p_flags: read_u32(bytes, offset + 4, endian, "ELF64 p_flags")?,
        p_offset: read_u64(bytes, offset + 8, endian, "ELF64 p_offset")?,
        p_vaddr: read_u64(bytes, offset + 16, endian, "ELF64 p_vaddr")?,
        p_paddr: read_u64(bytes, offset + 24, endian, "ELF64 p_paddr")?,
        p_filesz: read_u64(bytes, offset + 32, endian, "ELF64 p_filesz")?,
        p_memsz: read_u64(bytes, offset + 40, endian, "ELF64 p_memsz")?,
        p_align: read_u64(bytes, offset + 48, endian, "ELF64 p_align")?,
    })
}
