use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use crate::error::FormatError;
use crate::util::{padding_len_4, read_slice, read_u32_le};

/// Literal magic prefix at the beginning of a `board-2.bin` container.
pub const ATH11K_BOARD_MAGIC: &[u8] = b"QCA-ATH11K-BOARD";

/// Total header length in bytes (`"QCA-ATH11K-BOARD"` (16 bytes) + 4 bytes NUL/padding = 20 bytes).
pub const ATH11K_BOARD_HEADER_LEN: usize = 20;

/// Default 4-byte alignment padding byte used by Qualcomm's `ath11k-bdencoder` (`PADDING_MAGIC = 0x6d`).
pub const DEFAULT_BOARD_PADDING_BYTE: u8 = 0x6d;

/// Outer Information Element (IE) type IDs in `board-2.bin`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoardIeType {
    /// `ATH11K_BD_IE_BOARD` (0): Board calibration data (BDF) entries.
    Board,
    /// `ATH11K_BD_IE_REGDB` (1): Regulatory database entries.
    RegDb,
    /// `ATH11K_BD_IE_BOARD_EXT` (2): Extended board data entries.
    BoardExt,
    /// Unrecognized outer IE ID, preserved losslessly for round-trip serialization.
    Unknown(u32),
}

impl BoardIeType {
    /// Decode an outer IE ID from its wire `u32` value.
    pub fn from_raw(id: u32) -> Self {
        match id {
            0 => Self::Board,
            1 => Self::RegDb,
            2 => Self::BoardExt,
            other => Self::Unknown(other),
        }
    }

    /// Encode this outer IE ID back to its wire `u32` value.
    pub fn to_raw(self) -> u32 {
        match self {
            Self::Board => 0,
            Self::RegDb => 1,
            Self::BoardExt => 2,
            Self::Unknown(other) => other,
        }
    }
}

impl fmt::Display for BoardIeType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Board => write!(f, "BOARD(0)"),
            Self::RegDb => write!(f, "REGDB(1)"),
            Self::BoardExt => write!(f, "BOARD_EXT(2)"),
            Self::Unknown(id) => write!(f, "UNKNOWN({})", id),
        }
    }
}

/// Nested sub-IE type IDs inside an outer `BOARD`, `REGDB`, or `BOARD_EXT` IE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BoardSubIeType {
    /// `ATH11K_BD_IE_BOARD_NAME` / `ATH11K_BD_IE_REGDB_NAME` (0).
    Name,
    /// `ATH11K_BD_IE_BOARD_DATA` / `ATH11K_BD_IE_REGDB_DATA` (1).
    Data,
    /// Unrecognized nested sub-IE ID, preserved losslessly.
    Unknown(u32),
}

impl BoardSubIeType {
    /// Decode a nested sub-IE ID from its wire `u32` value.
    pub fn from_raw(id: u32) -> Self {
        match id {
            0 => Self::Name,
            1 => Self::Data,
            other => Self::Unknown(other),
        }
    }

    /// Encode a nested sub-IE ID to its wire `u32` value.
    pub fn to_raw(self) -> u32 {
        match self {
            Self::Name => 0,
            Self::Data => 1,
            Self::Unknown(other) => other,
        }
    }
}

/// Structured representation of an ath11k board name string such as
/// `bus=ahb,qmi-chip-id=0,qmi-board-id=41,variant=HK01`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardName {
    /// Exact UTF-8 board name string with any trailing NUL bytes stripped.
    pub raw: String,
    /// Number of trailing NUL (`0x00`) bytes present inside the NAME sub-IE payload.
    pub trailing_nuls: usize,
    /// Value of `bus=...` (e.g. `"ahb"`, `"pci"`, `"snoc"`).
    pub bus: Option<String>,
    /// Value of `qmi-chip-id=...` parsed as `u32`.
    pub qmi_chip_id: Option<u32>,
    /// Value of `qmi-board-id=...` parsed as `u32`.
    pub qmi_board_id: Option<u32>,
    /// Value of `variant=...` if present.
    pub variant: Option<String>,
    /// Value of `vendor=...` if present.
    pub vendor: Option<String>,
    /// Value of `device=...` if present.
    pub device: Option<String>,
    /// Value of `subsystem-vendor=...` if present.
    pub subsystem_vendor: Option<String>,
    /// Value of `subsystem-device=...` if present.
    pub subsystem_device: Option<String>,
    /// All parsed `(key, value)` tags in original order.
    pub tags: Vec<(String, String)>,
}

impl BoardName {
    /// Parse a board name from a UTF-8 string (without trailing NULs).
    pub fn parse(name: &str) -> Self {
        Self::parse_with_trailing_nuls(name, 0)
    }

    /// Parse a board name from raw NAME sub-IE bytes (preserving trailing NUL count).
    pub fn from_ie_bytes(bytes: &[u8]) -> Result<Self, FormatError> {
        let mut trimmed_len = bytes.len();
        while trimmed_len > 0 && bytes[trimmed_len - 1] == 0 {
            trimmed_len -= 1;
        }
        let trailing_nuls = bytes.len() - trimmed_len;
        let text =
            core::str::from_utf8(&bytes[..trimmed_len]).map_err(|_| FormatError::InvalidUtf8 {
                context: "board-2.bin NAME sub-IE",
            })?;
        Ok(Self::parse_with_trailing_nuls(text, trailing_nuls))
    }

    /// Encode this board name back to its exact NAME sub-IE payload bytes.
    pub fn to_ie_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.raw.len() + self.trailing_nuls);
        out.extend_from_slice(self.raw.as_bytes());
        out.resize(out.len() + self.trailing_nuls, 0);
        out
    }

    /// Retrieve the value for an arbitrary tag key.
    pub fn tag(&self, key: &str) -> Option<&str> {
        for (k, v) in &self.tags {
            if k == key {
                return Some(v.as_str());
            }
        }
        None
    }

    fn parse_with_trailing_nuls(text: &str, trailing_nuls: usize) -> Self {
        let mut bus = None;
        let mut qmi_chip_id = None;
        let mut qmi_board_id = None;
        let mut variant = None;
        let mut vendor = None;
        let mut device = None;
        let mut subsystem_vendor = None;
        let mut subsystem_device = None;
        let mut tags = Vec::new();

        for part in text.split(',') {
            if part.is_empty() {
                continue;
            }
            if let Some((key, value)) = part.split_once('=') {
                let key_trimmed = key.trim();
                let value_trimmed = value.trim();
                tags.push((key_trimmed.to_string(), value_trimmed.to_string()));

                match key_trimmed {
                    "bus" => {
                        bus = Some(value_trimmed.to_string());
                    }
                    "qmi-chip-id" => {
                        qmi_chip_id = parse_u32_flexible(value_trimmed);
                    }
                    "qmi-board-id" => {
                        qmi_board_id = parse_u32_flexible(value_trimmed);
                    }
                    "variant" => {
                        variant = Some(value_trimmed.to_string());
                    }
                    "vendor" => {
                        vendor = Some(value_trimmed.to_string());
                    }
                    "device" => {
                        device = Some(value_trimmed.to_string());
                    }
                    "subsystem-vendor" => {
                        subsystem_vendor = Some(value_trimmed.to_string());
                    }
                    "subsystem-device" => {
                        subsystem_device = Some(value_trimmed.to_string());
                    }
                    _ => {}
                }
            }
        }

        Self {
            raw: text.to_string(),
            trailing_nuls,
            bus,
            qmi_chip_id,
            qmi_board_id,
            variant,
            vendor,
            device,
            subsystem_vendor,
            subsystem_device,
            tags,
        }
    }
}

impl fmt::Display for BoardName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.raw)
    }
}

/// Lookup parameters for finding a BDF or RegDB entry in a [`BoardContainer`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct BoardLookupQuery {
    pub bus: Option<String>,
    pub qmi_chip_id: Option<u32>,
    pub qmi_board_id: Option<u32>,
    pub variant: Option<String>,
}

impl BoardLookupQuery {
    /// Create a standard query specifying `bus`, `qmi_chip_id`, and `qmi_board_id`.
    pub fn new(bus: &str, qmi_chip_id: u32, qmi_board_id: u32) -> Self {
        Self {
            bus: Some(bus.to_string()),
            qmi_chip_id: Some(qmi_chip_id),
            qmi_board_id: Some(qmi_board_id),
            variant: None,
        }
    }

    /// Attach an optional hardware `variant` tag to the lookup query.
    pub fn with_variant(mut self, variant: &str) -> Self {
        self.variant = Some(variant.to_string());
        self
    }

    /// Return a copy of this query with `variant` cleared for Linux-style fallback lookup.
    pub fn without_variant(&self) -> Self {
        Self {
            bus: self.bus.clone(),
            qmi_chip_id: self.qmi_chip_id,
            qmi_board_id: self.qmi_board_id,
            variant: None,
        }
    }

    fn matches_exact(&self, name: &BoardName) -> bool {
        if let Some(ref bus) = self.bus {
            if name.bus.as_deref() != Some(bus.as_str()) {
                return false;
            }
        }
        if let Some(chip_id) = self.qmi_chip_id {
            if name.qmi_chip_id != Some(chip_id) {
                return false;
            }
        }
        if let Some(board_id) = self.qmi_board_id {
            if name.qmi_board_id != Some(board_id) {
                return false;
            }
        }
        match (&self.variant, &name.variant) {
            (Some(req_var), Some(entry_var)) => req_var == entry_var,
            (Some(_), None) => false,
            (None, Some(_)) => false,
            (None, None) => true,
        }
    }
}

/// A single paired `(name, data)` entry inside a `BOARD`, `REGDB`, or `BOARD_EXT` IE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardEntry {
    /// Category of the enclosing outer IE (`Board`, `RegDb`, `BoardExt`).
    pub ie_type: BoardIeType,
    /// Parsed structured board or regdb name.
    pub name: BoardName,
    /// Raw BDF or RegDB binary payload.
    pub data: Vec<u8>,
    /// Observed 4-byte alignment padding bytes after the NAME sub-IE (for lossless round-trip).
    pub name_padding: Vec<u8>,
    /// Observed 4-byte alignment padding bytes after the DATA sub-IE (for lossless round-trip).
    pub data_padding: Vec<u8>,
}

impl BoardEntry {
    /// Create a new board entry using default Qualcomm `0x6d` padding bytes.
    pub fn new(ie_type: BoardIeType, name: &str, data: Vec<u8>) -> Self {
        let parsed_name = BoardName::parse(name);
        let name_pad_len = padding_len_4(parsed_name.raw.len());
        let data_pad_len = padding_len_4(data.len());
        Self {
            ie_type,
            name: parsed_name,
            data,
            name_padding: alloc::vec![DEFAULT_BOARD_PADDING_BYTE; name_pad_len],
            data_padding: alloc::vec![DEFAULT_BOARD_PADDING_BYTE; data_pad_len],
        }
    }
}

/// A raw sub-IE inside an outer IE (used when an outer IE contains non-standard sub-IEs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawSubIe {
    pub id: u32,
    pub data: Vec<u8>,
    pub padding: Vec<u8>,
}

/// An outer TLV IE inside a `board-2.bin` container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OuterBoardIe {
    /// Parsed `BOARD`, `REGDB`, or `BOARD_EXT` outer IE containing one or more `(NAME, DATA)` pairs
    /// (plus any trailing/extra raw sub-IEs if present).
    Structured {
        ie_type: BoardIeType,
        entries: Vec<BoardEntry>,
        extra_sub_ies: Vec<RawSubIe>,
        padding: Vec<u8>,
    },
    /// Opaque unknown outer IE, preserved verbatim for lossless round-trip serialization.
    Raw {
        ie_type: BoardIeType,
        data: Vec<u8>,
        padding: Vec<u8>,
    },
}

/// Parsed Qualcomm `board-2.bin` (`QCA-ATH11K-BOARD`) container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoardContainer {
    /// Exact 4-byte trailer following the 16-byte `"QCA-ATH11K-BOARD"` magic.
    /// Typically `[0, 0, 0, 0]`, preserved verbatim for byte-exact round-trip packing.
    pub header_tail: [u8; 4],
    /// Sequence of outer IE blocks in file order.
    pub outer_ies: Vec<OuterBoardIe>,
}

impl Default for BoardContainer {
    fn default() -> Self {
        Self::new()
    }
}

impl BoardContainer {
    /// Create an empty `board-2.bin` container with the standard Qualcomm header trailer
    /// (`\0mmm`, i.e. `[0x00, 0x6d, 0x6d, 0x6d]`).
    pub fn new() -> Self {
        Self {
            header_tail: [
                0x00,
                DEFAULT_BOARD_PADDING_BYTE,
                DEFAULT_BOARD_PADDING_BYTE,
                DEFAULT_BOARD_PADDING_BYTE,
            ],
            outer_ies: Vec::new(),
        }
    }

    /// Parse a `board-2.bin` container from bytes.
    pub fn parse(bytes: &[u8]) -> Result<Self, FormatError> {
        let header = read_slice(bytes, 0, ATH11K_BOARD_HEADER_LEN, "board-2.bin header")?;
        if &header[..ATH11K_BOARD_MAGIC.len()] != ATH11K_BOARD_MAGIC || header[16] != 0 {
            return Err(FormatError::InvalidMagic {
                context: "board-2.bin header",
                expected: "QCA-ATH11K-BOARD\\0",
            });
        }
        let header_tail = [header[16], header[17], header[18], header[19]];

        let mut outer_ies = Vec::new();
        let mut offset = ATH11K_BOARD_HEADER_LEN;

        while offset < bytes.len() {
            let ie_id = read_u32_le(bytes, offset, "board-2.bin outer IE id")?;
            let ie_len = read_u32_le(bytes, offset + 4, "board-2.bin outer IE len")? as usize;
            let payload_offset = offset + 8;
            let payload = read_slice(
                bytes,
                payload_offset,
                ie_len,
                "board-2.bin outer IE payload",
            )?;

            let pad_len = padding_len_4(ie_len);
            let pad_offset =
                payload_offset
                    .checked_add(ie_len)
                    .ok_or(FormatError::LengthOverflow {
                        context: "board-2.bin outer IE padding",
                    })?;

            let padding = if pad_len == 0 {
                Vec::new()
            } else if pad_offset + pad_len <= bytes.len() {
                bytes[pad_offset..pad_offset + pad_len].to_vec()
            } else {
                // Some encoders omit trailing alignment padding on the very last IE.
                bytes[pad_offset..].to_vec()
            };

            let next_offset =
                pad_offset
                    .checked_add(padding.len())
                    .ok_or(FormatError::LengthOverflow {
                        context: "board-2.bin outer IE next offset",
                    })?;

            let ie_type = BoardIeType::from_raw(ie_id);
            match ie_type {
                BoardIeType::Board | BoardIeType::RegDb | BoardIeType::BoardExt => {
                    let (entries, extra_sub_ies) = parse_structured_sub_ies(ie_type, payload)?;
                    outer_ies.push(OuterBoardIe::Structured {
                        ie_type,
                        entries,
                        extra_sub_ies,
                        padding,
                    });
                }
                BoardIeType::Unknown(_) => {
                    outer_ies.push(OuterBoardIe::Raw {
                        ie_type,
                        data: payload.to_vec(),
                        padding,
                    });
                }
            }

            offset = next_offset;
        }

        Ok(Self {
            header_tail,
            outer_ies,
        })
    }

    /// Serialize this container back into `board-2.bin` wire format.
    pub fn pack(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(ATH11K_BOARD_MAGIC);
        out.extend_from_slice(&self.header_tail);

        for outer in &self.outer_ies {
            match outer {
                OuterBoardIe::Structured {
                    ie_type,
                    entries,
                    extra_sub_ies,
                    padding,
                } => {
                    let mut inner_buf = Vec::new();
                    for entry in entries {
                        let name_bytes = entry.name.to_ie_bytes();
                        write_tlv(
                            &mut inner_buf,
                            BoardSubIeType::Name.to_raw(),
                            &name_bytes,
                            &entry.name_padding,
                        );
                        write_tlv(
                            &mut inner_buf,
                            BoardSubIeType::Data.to_raw(),
                            &entry.data,
                            &entry.data_padding,
                        );
                    }
                    for raw_sub in extra_sub_ies {
                        write_tlv(&mut inner_buf, raw_sub.id, &raw_sub.data, &raw_sub.padding);
                    }
                    write_tlv(&mut out, ie_type.to_raw(), &inner_buf, padding);
                }
                OuterBoardIe::Raw {
                    ie_type,
                    data,
                    padding,
                } => {
                    write_tlv(&mut out, ie_type.to_raw(), data, padding);
                }
            }
        }

        out
    }

    /// Add a single board BDF entry in its own `ATH11K_BD_IE_BOARD` outer IE.
    pub fn add_board(&mut self, name: &str, data: Vec<u8>) {
        let entry = BoardEntry::new(BoardIeType::Board, name, data);
        self.outer_ies.push(OuterBoardIe::Structured {
            ie_type: BoardIeType::Board,
            entries: alloc::vec![entry],
            extra_sub_ies: Vec::new(),
            padding: Vec::new(),
        });
    }

    /// Add a single regulatory database entry in its own `ATH11K_BD_IE_REGDB` outer IE.
    pub fn add_regdb(&mut self, name: &str, data: Vec<u8>) {
        let entry = BoardEntry::new(BoardIeType::RegDb, name, data);
        self.outer_ies.push(OuterBoardIe::Structured {
            ie_type: BoardIeType::RegDb,
            entries: alloc::vec![entry],
            extra_sub_ies: Vec::new(),
            padding: Vec::new(),
        });
    }

    /// Add a single extended board entry in its own `ATH11K_BD_IE_BOARD_EXT` outer IE.
    pub fn add_board_ext(&mut self, name: &str, data: Vec<u8>) {
        let entry = BoardEntry::new(BoardIeType::BoardExt, name, data);
        self.outer_ies.push(OuterBoardIe::Structured {
            ie_type: BoardIeType::BoardExt,
            entries: alloc::vec![entry],
            extra_sub_ies: Vec::new(),
            padding: Vec::new(),
        });
    }

    /// Iterate over all structured entries across all outer IEs.
    pub fn all_entries(&self) -> Vec<&BoardEntry> {
        let mut result = Vec::new();
        for outer in &self.outer_ies {
            if let OuterBoardIe::Structured { entries, .. } = outer {
                for entry in entries {
                    result.push(entry);
                }
            }
        }
        result
    }

    /// Return all `ATH11K_BD_IE_BOARD` entries.
    pub fn boards(&self) -> Vec<&BoardEntry> {
        self.entries_of_type(BoardIeType::Board)
    }

    /// Return all `ATH11K_BD_IE_REGDB` entries.
    pub fn regdbs(&self) -> Vec<&BoardEntry> {
        self.entries_of_type(BoardIeType::RegDb)
    }

    /// Return all `ATH11K_BD_IE_BOARD_EXT` entries.
    pub fn board_exts(&self) -> Vec<&BoardEntry> {
        self.entries_of_type(BoardIeType::BoardExt)
    }

    /// Remove the first board entry with an exact matching name. Returns `true` if removed.
    pub fn remove_board_by_name(&mut self, exact_name: &str) -> bool {
        let mut removed = false;
        let mut empty_outer_indices = Vec::new();

        for (outer_idx, outer) in self.outer_ies.iter_mut().enumerate() {
            if let OuterBoardIe::Structured {
                ie_type: BoardIeType::Board,
                entries,
                extra_sub_ies,
                ..
            } = outer
            {
                if let Some(pos) = entries.iter().position(|e| e.name.raw == exact_name) {
                    entries.remove(pos);
                    removed = true;
                    if entries.is_empty() && extra_sub_ies.is_empty() {
                        empty_outer_indices.push(outer_idx);
                    }
                    break;
                }
            }
        }

        for outer_idx in empty_outer_indices.into_iter().rev() {
            self.outer_ies.remove(outer_idx);
        }

        removed
    }

    /// Return all entries matching a specific [`BoardIeType`].
    pub fn entries_of_type(&self, target: BoardIeType) -> Vec<&BoardEntry> {
        let mut result = Vec::new();
        for outer in &self.outer_ies {
            if let OuterBoardIe::Structured {
                ie_type, entries, ..
            } = outer
            {
                if *ie_type == target {
                    for entry in entries {
                        result.push(entry);
                    }
                }
            }
        }
        result
    }

    /// Find a board BDF entry matching `query`, falling back to a variant-less entry if a
    /// variant was requested and no exact variant match exists.
    pub fn find_board(&self, query: &BoardLookupQuery) -> Option<&BoardEntry> {
        self.find_entry_with_fallback(BoardIeType::Board, query)
    }

    /// Find a regulatory database entry matching `query` (with variant fallback).
    pub fn find_regdb(&self, query: &BoardLookupQuery) -> Option<&BoardEntry> {
        self.find_entry_with_fallback(BoardIeType::RegDb, query)
    }

    /// Find a board entry by its exact raw name string (e.g. `"bus=ahb,qmi-chip-id=0,qmi-board-id=41"`).
    pub fn find_board_by_name(&self, exact_name: &str) -> Option<&BoardEntry> {
        self.boards()
            .into_iter()
            .find(|entry| entry.name.raw == exact_name)
    }

    /// Find a regdb entry by its exact raw name string.
    pub fn find_regdb_by_name(&self, exact_name: &str) -> Option<&BoardEntry> {
        self.regdbs()
            .into_iter()
            .find(|entry| entry.name.raw == exact_name)
    }

    fn find_entry_with_fallback(
        &self,
        target: BoardIeType,
        query: &BoardLookupQuery,
    ) -> Option<&BoardEntry> {
        let candidates = self.entries_of_type(target);

        for entry in &candidates {
            if query.matches_exact(&entry.name) {
                return Some(*entry);
            }
        }

        if query.variant.is_some() {
            let fallback_query = query.without_variant();
            for entry in &candidates {
                if fallback_query.matches_exact(&entry.name) {
                    return Some(*entry);
                }
            }
        }

        None
    }
}

fn parse_structured_sub_ies(
    ie_type: BoardIeType,
    payload: &[u8],
) -> Result<(Vec<BoardEntry>, Vec<RawSubIe>), FormatError> {
    let mut entries = Vec::new();
    let mut extra_sub_ies = Vec::new();
    let mut pending_name: Option<(BoardName, Vec<u8>)> = None;
    let mut offset = 0usize;

    while offset < payload.len() {
        let sub_id = read_u32_le(payload, offset, "board-2.bin sub-IE id")?;
        let sub_len = read_u32_le(payload, offset + 4, "board-2.bin sub-IE len")? as usize;
        let data_offset = offset + 8;
        let sub_data = read_slice(payload, data_offset, sub_len, "board-2.bin sub-IE payload")?;

        let pad_len = padding_len_4(sub_len);
        let pad_offset = data_offset
            .checked_add(sub_len)
            .ok_or(FormatError::LengthOverflow {
                context: "board-2.bin sub-IE padding",
            })?;

        let padding = if pad_len == 0 {
            Vec::new()
        } else if pad_offset + pad_len <= payload.len() {
            payload[pad_offset..pad_offset + pad_len].to_vec()
        } else {
            payload[pad_offset..].to_vec()
        };

        let next_offset =
            pad_offset
                .checked_add(padding.len())
                .ok_or(FormatError::LengthOverflow {
                    context: "board-2.bin sub-IE next offset",
                })?;

        match BoardSubIeType::from_raw(sub_id) {
            BoardSubIeType::Name => {
                if let Some((orphan_name, orphan_pad)) = pending_name.take() {
                    extra_sub_ies.push(RawSubIe {
                        id: BoardSubIeType::Name.to_raw(),
                        data: orphan_name.to_ie_bytes(),
                        padding: orphan_pad,
                    });
                }
                let parsed_name = BoardName::from_ie_bytes(sub_data)?;
                pending_name = Some((parsed_name, padding));
            }
            BoardSubIeType::Data => {
                if let Some((name, name_padding)) = pending_name.take() {
                    entries.push(BoardEntry {
                        ie_type,
                        name,
                        data: sub_data.to_vec(),
                        name_padding,
                        data_padding: padding,
                    });
                } else {
                    return Err(FormatError::InvalidField {
                        context: "board-2.bin sub-IE sequence",
                        detail: format!(
                            "encountered DATA sub-IE without preceding NAME sub-IE in {}",
                            ie_type
                        ),
                    });
                }
            }
            BoardSubIeType::Unknown(other_id) => {
                extra_sub_ies.push(RawSubIe {
                    id: other_id,
                    data: sub_data.to_vec(),
                    padding,
                });
            }
        }

        offset = next_offset;
    }

    if let Some((orphan_name, orphan_pad)) = pending_name.take() {
        extra_sub_ies.push(RawSubIe {
            id: BoardSubIeType::Name.to_raw(),
            data: orphan_name.to_ie_bytes(),
            padding: orphan_pad,
        });
    }

    Ok((entries, extra_sub_ies))
}

fn write_tlv(out: &mut Vec<u8>, id: u32, payload: &[u8], observed_padding: &[u8]) {
    out.extend_from_slice(&id.to_le_bytes());
    out.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    out.extend_from_slice(payload);

    let needed_pad = padding_len_4(payload.len());
    if needed_pad > 0 {
        if observed_padding.len() == needed_pad {
            out.extend_from_slice(observed_padding);
        } else if !observed_padding.is_empty() && observed_padding.len() < needed_pad {
            // Preserve exact short trailing padding if input omitted trailing bytes.
            out.extend_from_slice(observed_padding);
        } else {
            out.resize(out.len() + needed_pad, DEFAULT_BOARD_PADDING_BYTE);
        }
    }
}

fn parse_u32_flexible(value: &str) -> Option<u32> {
    if let Some(hex) = value
        .strip_prefix("0x")
        .or_else(|| value.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        value.parse::<u32>().ok()
    }
}
