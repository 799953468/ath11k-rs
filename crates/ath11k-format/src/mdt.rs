use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::elf::{ElfImage, FirmwareVersionInfo};
use crate::error::FormatError;
use crate::mbn::{HashAlgorithm, MbnHashSegment};
use crate::util::read_slice;

/// Parsed Qualcomm `.mdt` metadata file (ELF header, program headers, and embedded MBN hash segment).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MdtImage {
    /// Parsed ELF32 or ELF64 header and program header table.
    pub elf: ElfImage,
    /// Raw `.mdt` file bytes.
    pub raw_mdt: Vec<u8>,
    /// Index of the Qualcomm hash segment (`QCOM_MDT_TYPE_HASH`), if present.
    pub hash_segment_index: Option<usize>,
    /// Raw hash segment bytes extracted from the `.mdt` file (if embedded).
    pub embedded_hash_segment: Option<Vec<u8>>,
    /// Parsed MBN hash segment header and hash table (if embedded and parseable).
    pub mbn: Option<MbnHashSegment>,
}

impl MdtImage {
    /// Parse a Qualcomm `.mdt` file from raw bytes.
    pub fn parse(mdt_bytes: &[u8]) -> Result<Self, FormatError> {
        let elf = ElfImage::parse(mdt_bytes)?;
        let hash_segment_index = elf.hash_segment_index();

        let header_end = elf.header.header_and_phdrs_end()?;
        let mut embedded_hash_segment = None;
        let mut mbn = None;

        if let Some(hash_idx) = hash_segment_index {
            let hash_phdr = &elf.program_headers[hash_idx];
            let hash_filesz =
                usize::try_from(hash_phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
                    context: "MDT hash segment p_filesz",
                })?;
            let hash_offset =
                usize::try_from(hash_phdr.p_offset).map_err(|_| FormatError::LengthOverflow {
                    context: "MDT hash segment p_offset",
                })?;

            if hash_filesz > 0 {
                // Case 1: Standard Qualcomm split `.mdt` where hash segment immediately follows
                // the ELF header + program headers.
                if let Some(compact_end) = header_end.checked_add(hash_filesz) {
                    if mdt_bytes.len() == compact_end {
                        let slice = &mdt_bytes[header_end..compact_end];
                        embedded_hash_segment = Some(slice.to_vec());
                        mbn = Some(MbnHashSegment::parse(slice)?);
                    }
                }

                // Case 2: Monolithic or offset-aligned `.mdt` where hash segment sits at `p_offset`.
                if embedded_hash_segment.is_none() {
                    if let Some(aligned_end) = hash_offset.checked_add(hash_filesz) {
                        if hash_offset >= header_end && aligned_end <= mdt_bytes.len() {
                            let slice = &mdt_bytes[hash_offset..aligned_end];
                            if let Ok(parsed) = MbnHashSegment::parse(slice) {
                                embedded_hash_segment = Some(slice.to_vec());
                                mbn = Some(parsed);
                            }
                        }
                    }
                }

                // Case 3: Compact `.mdt` with trailing alignment padding after the hash segment.
                if embedded_hash_segment.is_none() {
                    if let Some(compact_end) = header_end.checked_add(hash_filesz) {
                        if compact_end <= mdt_bytes.len() {
                            let slice = &mdt_bytes[header_end..compact_end];
                            if let Ok(parsed) = MbnHashSegment::parse(slice) {
                                embedded_hash_segment = Some(slice.to_vec());
                                mbn = Some(parsed);
                            }
                        }
                    }
                }
            }
        }

        Ok(Self {
            elf,
            raw_mdt: mdt_bytes.to_vec(),
            hash_segment_index,
            embedded_hash_segment,
            mbn,
        })
    }

    /// Return the ELF header + program header table byte slice (corresponding to segment 0).
    pub fn header_and_phdrs_bytes(&self) -> Result<&[u8], FormatError> {
        self.elf.header_and_phdrs_bytes(&self.raw_mdt)
    }

    /// Return `true` if `raw_mdt` appears to be a monolithic ELF containing all segments inline.
    pub fn is_monolithic_elf(&self) -> bool {
        let mut max_end = match self.elf.header.header_and_phdrs_end() {
            Ok(end) => end,
            Err(_) => return false,
        };
        for phdr in &self.elf.program_headers {
            if phdr.p_filesz > 0 {
                let end = match phdr.p_offset.checked_add(phdr.p_filesz) {
                    Some(val) => match usize::try_from(val) {
                        Ok(u) => u,
                        Err(_) => return false,
                    },
                    None => return false,
                };
                if end > max_end {
                    max_end = end;
                }
            }
        }
        self.raw_mdt.len() >= max_end && max_end > 0
    }
}

/// Outcome of verifying a single ELF segment against its MBN hash table slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SegmentHashOutcome {
    /// Segment digest matched the expected MBN hash table entry.
    Verified,
    /// MBN hash table entry was all zeros (expected for the hash segment itself or zero-sized segments).
    SkippedZeroHash,
}

/// Per-segment verification details returned inside [`HashVerificationReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SegmentHashStatus {
    pub segment_index: usize,
    pub p_filesz: u64,
    pub outcome: SegmentHashOutcome,
}

/// Summary report produced by [`SplitFirmware::verify_hashes`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HashVerificationReport {
    pub mbn_version: u32,
    pub image_id: u32,
    pub algorithm: HashAlgorithm,
    pub total_segments: usize,
    pub verified_segments: usize,
    pub skipped_segments: usize,
    pub per_segment: Vec<SegmentHashStatus>,
}

/// Complete Qualcomm Split ELF firmware (`foo.mdt` + `foo.b00..foo.bNN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SplitFirmware {
    pub mdt: MdtImage,
    /// Segment payloads indexed by ELF program header index (`0..e_phnum`).
    pub segments: Vec<Option<Vec<u8>>>,
}

impl SplitFirmware {
    /// Construct a [`SplitFirmware`] from `.mdt` bytes and a slice of optional `.bXX` segment payloads.
    pub fn from_parts(mdt_bytes: &[u8], segments: &[Option<&[u8]>]) -> Result<Self, FormatError> {
        let mut mdt = MdtImage::parse(mdt_bytes)?;
        let phnum = mdt.elf.program_headers.len();

        let mut owned_segments: Vec<Option<Vec<u8>>> = vec![None; phnum];
        let copy_count = if segments.len() < phnum {
            segments.len()
        } else {
            phnum
        };
        for idx in 0..copy_count {
            if let Some(seg) = segments[idx] {
                owned_segments[idx] = Some(seg.to_vec());
            }
        }

        // If the `.mdt` didn't have a parsed MBN hash segment yet, try parsing from `.b{hash_idx:02}`.
        if mdt.mbn.is_none() {
            if let Some(hash_idx) = mdt.hash_segment_index {
                if let Some(Some(hash_bytes)) = owned_segments.get(hash_idx) {
                    let parsed = MbnHashSegment::parse(hash_bytes)?;
                    mdt.embedded_hash_segment = Some(hash_bytes.clone());
                    mdt.mbn = Some(parsed);
                }
            }
        }

        Ok(Self {
            mdt,
            segments: owned_segments,
        })
    }

    /// Resolve the raw bytes for segment `index` (falling back to `.mdt` header/hash/monolithic data
    /// when a separate `.bXX` slice was not explicitly passed).
    pub fn segment_bytes(&self, index: usize) -> Result<Option<&[u8]>, FormatError> {
        if index >= self.mdt.elf.program_headers.len() {
            return Err(FormatError::InvalidField {
                context: "split firmware segment index",
                detail: format!(
                    "segment index {} out of range (phnum = {})",
                    index,
                    self.mdt.elf.program_headers.len()
                ),
            });
        }

        if let Some(Some(seg)) = self.segments.get(index) {
            return Ok(Some(seg.as_slice()));
        }

        let phdr = &self.mdt.elf.program_headers[index];
        if phdr.p_filesz == 0 {
            return Ok(Some(&[]));
        }

        if index == 0 && phdr.p_offset == 0 {
            let hdr_bytes = self.mdt.header_and_phdrs_bytes()?;
            let expected =
                usize::try_from(phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
                    context: "segment 0 p_filesz",
                })?;
            if hdr_bytes.len() == expected {
                return Ok(Some(hdr_bytes));
            }
        }

        if phdr.is_hash_segment() {
            if let Some(ref embedded) = self.mdt.embedded_hash_segment {
                return Ok(Some(embedded.as_slice()));
            }
        }

        if self.mdt.is_monolithic_elf() {
            let offset =
                usize::try_from(phdr.p_offset).map_err(|_| FormatError::LengthOverflow {
                    context: "monolithic ELF segment p_offset",
                })?;
            let filesz =
                usize::try_from(phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
                    context: "monolithic ELF segment p_filesz",
                })?;
            let slice = read_slice(
                &self.mdt.raw_mdt,
                offset,
                filesz,
                "monolithic ELF segment slice",
            )?;
            return Ok(Some(slice));
        }

        Ok(None)
    }

    /// Verify every non-zero hash entry in the MBN hash table against its corresponding ELF segment.
    pub fn verify_hashes(&self) -> Result<HashVerificationReport, FormatError> {
        let mbn = self
            .mdt
            .mbn
            .as_ref()
            .ok_or(FormatError::MissingHashSegment)?;

        let phnum = self.mdt.elf.program_headers.len();
        let (algorithm, expected_hashes) = mbn.segment_hashes(phnum)?;

        let mut verified_segments = 0usize;
        let mut skipped_segments = 0usize;
        let mut per_segment = Vec::with_capacity(phnum);

        for (index, phdr) in self.mdt.elf.program_headers.iter().enumerate() {
            let expected = &expected_hashes[index];
            let is_all_zero = expected.iter().all(|b| *b == 0);

            if is_all_zero {
                skipped_segments += 1;
                per_segment.push(SegmentHashStatus {
                    segment_index: index,
                    p_filesz: phdr.p_filesz,
                    outcome: SegmentHashOutcome::SkippedZeroHash,
                });
                continue;
            }

            let seg_bytes = match self.segment_bytes(index)? {
                Some(bytes) => bytes,
                None => {
                    return Err(FormatError::MissingSegment { index });
                }
            };

            let expected_size =
                usize::try_from(phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
                    context: "segment p_filesz",
                })?;

            // Segment 0 sometimes has p_filesz == 0 in ELF header while `.b00` holds ehdr+phdrs.
            let bytes_to_hash = if index == 0 && expected_size == 0 {
                if !seg_bytes.is_empty() {
                    seg_bytes
                } else {
                    self.mdt.header_and_phdrs_bytes()?
                }
            } else {
                if seg_bytes.len() != expected_size {
                    return Err(FormatError::SegmentSizeMismatch {
                        index,
                        expected: expected_size,
                        actual: seg_bytes.len(),
                    });
                }
                seg_bytes
            };

            let actual = algorithm.digest(bytes_to_hash);
            if actual != *expected {
                return Err(FormatError::HashMismatch {
                    segment_index: index,
                    expected: expected.clone(),
                    actual,
                });
            }

            verified_segments += 1;
            per_segment.push(SegmentHashStatus {
                segment_index: index,
                p_filesz: phdr.p_filesz,
                outcome: SegmentHashOutcome::Verified,
            });
        }

        Ok(HashVerificationReport {
            mbn_version: mbn.header.header_vsn,
            image_id: mbn.header.image_id,
            algorithm,
            total_segments: phnum,
            verified_segments,
            skipped_segments,
            per_segment,
        })
    }

    /// Reassemble `foo.mdt` + `foo.b00..foo.bNN` into a single contiguous standard ELF image.
    pub fn reassemble_elf(&self) -> Result<Vec<u8>, FormatError> {
        let header_end = self.mdt.elf.header.header_and_phdrs_end()?;
        let mut total_size = header_end;

        for phdr in &self.mdt.elf.program_headers {
            if phdr.p_filesz == 0 {
                continue;
            }
            let offset =
                usize::try_from(phdr.p_offset).map_err(|_| FormatError::LengthOverflow {
                    context: "ELF reassembly p_offset",
                })?;
            let filesz =
                usize::try_from(phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
                    context: "ELF reassembly p_filesz",
                })?;
            let end = offset
                .checked_add(filesz)
                .ok_or(FormatError::LengthOverflow {
                    context: "ELF reassembly segment end",
                })?;
            if end > total_size {
                total_size = end;
            }
        }

        let mut output = vec![0u8; total_size];

        // Place ELF header + program header table at offset 0.
        let hdr_bytes = self.mdt.header_and_phdrs_bytes()?;
        output[..hdr_bytes.len()].copy_from_slice(hdr_bytes);

        // Place every segment with p_filesz > 0 at its exact p_offset.
        for (index, phdr) in self.mdt.elf.program_headers.iter().enumerate() {
            if phdr.p_filesz == 0 {
                continue;
            }
            let offset =
                usize::try_from(phdr.p_offset).map_err(|_| FormatError::LengthOverflow {
                    context: "ELF reassembly p_offset",
                })?;
            let filesz =
                usize::try_from(phdr.p_filesz).map_err(|_| FormatError::LengthOverflow {
                    context: "ELF reassembly p_filesz",
                })?;

            let seg_bytes = match self.segment_bytes(index)? {
                Some(bytes) => bytes,
                None => {
                    return Err(FormatError::MissingSegment { index });
                }
            };

            if seg_bytes.len() != filesz {
                return Err(FormatError::SegmentSizeMismatch {
                    index,
                    expected: filesz,
                    actual: seg_bytes.len(),
                });
            }

            output[offset..offset + filesz].copy_from_slice(seg_bytes);
        }

        Ok(output)
    }

    /// Scan all available firmware segments for Qualcomm build/version metadata strings.
    pub fn extract_versions(&self) -> FirmwareVersionInfo {
        let mut info = FirmwareVersionInfo::default();
        info.scan_bytes(&self.mdt.raw_mdt);
        for bytes in self.segments.iter().flatten() {
            info.scan_bytes(bytes);
        }
        info
    }
}
