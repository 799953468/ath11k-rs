#![no_std]

extern crate alloc;

#[cfg(feature = "std")]
extern crate std;

pub mod board;
pub mod elf;
pub mod error;
pub mod fw_ie;
pub mod mbn;
pub mod mdt;
pub mod mdt_pack;
mod util;

pub use board::{
    BoardContainer, BoardEntry, BoardIeType, BoardLookupQuery, BoardName, BoardSubIeType,
    OuterBoardIe, RawSubIe, ATH11K_BOARD_HEADER_LEN, ATH11K_BOARD_MAGIC,
    DEFAULT_BOARD_PADDING_BYTE,
};
pub use elf::{
    extract_version_strings, ElfClass, ElfEndian, ElfHeader, ElfImage, ElfMachine,
    FirmwareVersionInfo, ProgramHeader, QcomSegmentType, ELF_MAGIC, PF_R, PF_W, PF_X, PT_LOAD,
    PT_NULL, QCOM_MDT_RELOCATABLE, QCOM_MDT_TYPE_HASH, QCOM_MDT_TYPE_MASK, QCOM_MDT_TYPE_PAGED,
};
pub use error::FormatError;
pub use fw_ie::{
    FwContainer, FwContainerMagic, FwIeEntry, FwIeType, ATH11K_FIRMWARE_HEADER_LEN,
    ATH11K_FIRMWARE_MAGIC_QCA, ATH11K_FIRMWARE_MAGIC_QCOM,
};
pub use mbn::{HashAlgorithm, MbnHashSegment, MbnHeader, MBN_HEADER_V3_V5_LEN, MBN_HEADER_V6_LEN};
pub use mdt::{
    HashVerificationReport, MdtImage, SegmentHashOutcome, SegmentHashStatus, SplitFirmware,
};
pub use mdt_pack::{
    extract_flat_binary_from_elf, pack_elf_to_mdt, pack_m3_flat_to_mdt, MbnVersionSpec,
    MdtPackConfig, PackedSplitFirmware, DEFAULT_MBN_V6_OEM_METADATA_LEN, IPQ6018_FLIST_PREFIX,
    IPQ8074_FLIST_PREFIX, QCOM_HASH_SEG_FLAGS, QCOM_PAGE_ALIGN, QCOM_PHDR0_FLAGS,
};

/// Filesystem helpers for loading, unpacking, verifying, and reassembling ath11k firmware files.
#[cfg(feature = "std")]
pub mod fs {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec::Vec;
    use std::path::{Path, PathBuf};

    use crate::board::{BoardContainer, BoardIeType};
    use crate::error::FormatError;
    use crate::fw_ie::FwContainer;
    use crate::mdt::{HashVerificationReport, MdtImage, SplitFirmware};
    pub use crate::mdt_pack::extract_flat_binary_from_elf;
    use crate::mdt_pack::PackedSplitFirmware;

    /// Load and parse a `board-2.bin` container from disk.
    pub fn load_board_container(path: impl AsRef<Path>) -> Result<BoardContainer, FormatError> {
        let bytes = std::fs::read(path)?;
        BoardContainer::parse(&bytes)
    }

    /// Pack and write a `board-2.bin` container to disk.
    pub fn save_board_container(
        path: impl AsRef<Path>,
        container: &BoardContainer,
    ) -> Result<(), FormatError> {
        let bytes = container.pack();
        std::fs::write(path, bytes)?;
        Ok(())
    }

    /// Unpack all board and regdb entries from a [`BoardContainer`] into `out_dir`.
    /// Returns the list of written file paths.
    pub fn unpack_board_container(
        container: &BoardContainer,
        out_dir: impl AsRef<Path>,
    ) -> Result<Vec<PathBuf>, FormatError> {
        let out_dir = out_dir.as_ref();
        std::fs::create_dir_all(out_dir)?;

        let mut written = Vec::new();
        for (idx, entry) in container.all_entries().into_iter().enumerate() {
            let prefix = match entry.ie_type {
                BoardIeType::Board => "bdf",
                BoardIeType::RegDb => "regdb",
                BoardIeType::BoardExt => "bdf_ext",
                BoardIeType::Unknown(_) => "unknown",
            };
            let safe_name = sanitize_filename(&entry.name.raw);
            let filename = format!("{:03}_{}_{}.bin", idx, prefix, safe_name);
            let dest = out_dir.join(filename);
            std::fs::write(&dest, &entry.data)?;
            written.push(dest);
        }

        Ok(written)
    }

    /// Load a Qualcomm split-ELF firmware (`foo.mdt` plus sibling `foo.b00..foo.bNN` files).
    pub fn load_split_firmware(mdt_path: impl AsRef<Path>) -> Result<SplitFirmware, FormatError> {
        let mdt_path = mdt_path.as_ref();
        let mdt_bytes = std::fs::read(mdt_path)?;
        let mdt = MdtImage::parse(&mdt_bytes)?;

        let parent = mdt_path.parent().unwrap_or_else(|| Path::new("."));
        let stem = mdt_path
            .file_stem()
            .and_then(|s| s.to_str())
            .ok_or_else(|| FormatError::InvalidField {
                context: "mdt file path",
                detail: "unable to extract UTF-8 file stem from .mdt path".into(),
            })?;

        let phnum = mdt.elf.program_headers.len();
        let mut owned_blobs: Vec<Option<Vec<u8>>> = Vec::with_capacity(phnum);

        for index in 0..phnum {
            let seg_filename = format!("{}.b{:02}", stem, index);
            let seg_path = parent.join(seg_filename);
            if seg_path.exists() {
                let bytes = std::fs::read(&seg_path)?;
                owned_blobs.push(Some(bytes));
            } else {
                owned_blobs.push(None);
            }
        }

        let segment_refs: Vec<Option<&[u8]>> =
            owned_blobs.iter().map(|opt| opt.as_deref()).collect();

        SplitFirmware::from_parts(&mdt_bytes, &segment_refs)
    }

    /// Load a split-ELF firmware, verify its MBN segment hashes, and write the reassembled
    /// contiguous ELF image to `out_elf_path`.
    pub fn reassemble_and_verify_mdt(
        mdt_path: impl AsRef<Path>,
        out_elf_path: impl AsRef<Path>,
    ) -> Result<HashVerificationReport, FormatError> {
        let fw = load_split_firmware(mdt_path)?;
        let report = fw.verify_hashes()?;
        let elf_bytes = fw.reassemble_elf()?;
        if let Some(parent) = out_elf_path.as_ref().parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        std::fs::write(out_elf_path, elf_bytes)?;
        Ok(report)
    }

    /// Load and parse a `firmware-2.bin` container from disk.
    pub fn load_fw_container(path: impl AsRef<Path>) -> Result<FwContainer, FormatError> {
        let bytes = std::fs::read(path)?;
        FwContainer::parse(&bytes)
    }

    /// Write a [`PackedSplitFirmware`] to `out_dir` as `{stem}.mdt`, `{stem}.b00..bNN`
    /// (skipping `None` BSS segments), and `{stem}.flist`.
    /// Returns the list of written file paths.
    pub fn write_split_firmware(
        out_dir: impl AsRef<Path>,
        stem: &str,
        packed: &PackedSplitFirmware,
    ) -> Result<Vec<PathBuf>, FormatError> {
        let out_dir = out_dir.as_ref();
        std::fs::create_dir_all(out_dir)?;

        let mut written = Vec::new();

        let mdt_path = out_dir.join(format!("{}.mdt", stem));
        std::fs::write(&mdt_path, &packed.mdt)?;
        written.push(mdt_path);

        for (index, seg_opt) in packed.segments.iter().enumerate() {
            if let Some(bytes) = seg_opt {
                let seg_path = out_dir.join(format!("{}.b{:02}", stem, index));
                std::fs::write(&seg_path, bytes)?;
                written.push(seg_path);
            }
        }

        let flist_path = out_dir.join(format!("{}.flist", stem));
        std::fs::write(&flist_path, packed.flist.as_bytes())?;
        written.push(flist_path);

        Ok(written)
    }

    fn sanitize_filename(name: &str) -> String {
        let mut out = String::with_capacity(name.len());
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric()
                || ch == '-'
                || ch == '_'
                || ch == '.'
                || ch == '='
                || ch == ','
            {
                out.push(ch);
            } else {
                out.push('_');
            }
        }
        if out.is_empty() {
            out.push_str("unnamed");
        }
        out
    }
}
