use std::path::Path;

use ath11k_format::{
    ATH11K_BOARD_MAGIC, ATH11K_FIRMWARE_MAGIC_QCA, ATH11K_FIRMWARE_MAGIC_QCOM, ELF_MAGIC,
};

use crate::error::{CliError, CliResult};

/// Detected firmware file format based on magic header bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetectedFileKind {
    BoardContainer,
    FwContainer,
    ElfOrMdt,
    Unknown,
}

/// Detect the format of a firmware file by inspecting its leading magic bytes.
pub fn detect_file_kind(path: &Path) -> CliResult<DetectedFileKind> {
    let bytes = std::fs::read(path)
        .map_err(|err| CliError::io(format!("reading '{}'", path.display()), err))?;
    Ok(detect_bytes_kind(&bytes))
}

/// Detect the format of an in-memory firmware buffer from its magic bytes.
pub fn detect_bytes_kind(bytes: &[u8]) -> DetectedFileKind {
    if bytes.len() > ATH11K_BOARD_MAGIC.len()
        && &bytes[..ATH11K_BOARD_MAGIC.len()] == ATH11K_BOARD_MAGIC
        && bytes[ATH11K_BOARD_MAGIC.len()] == 0
    {
        return DetectedFileKind::BoardContainer;
    }

    if bytes.len() > ATH11K_FIRMWARE_MAGIC_QCOM.len()
        && &bytes[..ATH11K_FIRMWARE_MAGIC_QCOM.len()] == ATH11K_FIRMWARE_MAGIC_QCOM
        && bytes[ATH11K_FIRMWARE_MAGIC_QCOM.len()] == 0
    {
        return DetectedFileKind::FwContainer;
    }

    if bytes.len() > ATH11K_FIRMWARE_MAGIC_QCA.len()
        && &bytes[..ATH11K_FIRMWARE_MAGIC_QCA.len()] == ATH11K_FIRMWARE_MAGIC_QCA
        && bytes[ATH11K_FIRMWARE_MAGIC_QCA.len()] == 0
    {
        return DetectedFileKind::FwContainer;
    }

    if bytes.len() >= ELF_MAGIC.len() && bytes[..ELF_MAGIC.len()] == ELF_MAGIC {
        return DetectedFileKind::ElfOrMdt;
    }

    DetectedFileKind::Unknown
}

/// Encode bytes as lowercase hexadecimal string.
pub fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(hex_nibble(byte >> 4));
        out.push(hex_nibble(byte & 0x0f));
    }
    out
}

/// Decode a hexadecimal string (even length, optional whitespace) into raw bytes.
pub fn hex_decode(input: &str) -> CliResult<Vec<u8>> {
    let cleaned: String = input.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !cleaned.len().is_multiple_of(2) {
        return Err(CliError::Manifest(format!(
            "hex string has odd length ({}): '{}'",
            cleaned.len(),
            input
        )));
    }

    let mut out = Vec::with_capacity(cleaned.len() / 2);
    let raw = cleaned.as_bytes();
    let mut idx = 0usize;
    while idx < raw.len() {
        let hi = decode_hex_char(raw[idx])?;
        let lo = decode_hex_char(raw[idx + 1])?;
        out.push((hi << 4) | lo);
        idx += 2;
    }
    Ok(out)
}

/// Sanitize a board or IE name into a safe cross-platform filename component.
pub fn sanitize_filename(name: &str) -> String {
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

/// Parse a `u32` accepting decimal or `0x`-prefixed hexadecimal notation.
pub fn parse_u32_arg(value: &str, flag_name: &str) -> CliResult<u32> {
    let trimmed = value.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).map_err(|_| {
            CliError::Usage(format!(
                "invalid hexadecimal u32 for {}: '{}'",
                flag_name, value
            ))
        })
    } else {
        trimmed.parse::<u32>().map_err(|_| {
            CliError::Usage(format!(
                "invalid decimal u32 for {}: '{}'",
                flag_name, value
            ))
        })
    }
}

/// Collect sorted direct child paths in a directory matching a predicate.
pub fn list_dir_sorted(dir: &Path) -> CliResult<Vec<std::path::PathBuf>> {
    let mut paths = Vec::new();
    let read_dir = std::fs::read_dir(dir)
        .map_err(|err| CliError::io(format!("reading directory '{}'", dir.display()), err))?;
    for entry_res in read_dir {
        let entry =
            entry_res.map_err(|err| CliError::io(format!("iterating '{}'", dir.display()), err))?;
        paths.push(entry.path());
    }
    paths.sort();
    Ok(paths)
}

fn hex_nibble(val: u8) -> char {
    match val {
        0..=9 => (b'0' + val) as char,
        10..=15 => (b'a' + (val - 10)) as char,
        _ => '0',
    }
}

fn decode_hex_char(byte: u8) -> CliResult<u8> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        _ => Err(CliError::Manifest(format!(
            "invalid hex character '{}'",
            byte as char
        ))),
    }
}
