use crate::error::FormatError;

/// Safely read a byte slice of length `len` starting at `offset`.
pub(crate) fn read_slice<'a>(
    data: &'a [u8],
    offset: usize,
    len: usize,
    context: &'static str,
) -> Result<&'a [u8], FormatError> {
    let end = offset
        .checked_add(len)
        .ok_or(FormatError::LengthOverflow { context })?;
    if end > data.len() {
        let available = data.len().saturating_sub(offset);
        return Err(FormatError::UnexpectedEof {
            context,
            needed: len,
            available,
        });
    }
    Ok(&data[offset..end])
}

/// Safely read a little-endian `u16` at `offset`.
pub(crate) fn read_u16_le(
    data: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<u16, FormatError> {
    let slice = read_slice(data, offset, 2, context)?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

/// Safely read a big-endian `u16` at `offset`.
pub(crate) fn read_u16_be(
    data: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<u16, FormatError> {
    let slice = read_slice(data, offset, 2, context)?;
    Ok(u16::from_be_bytes([slice[0], slice[1]]))
}

/// Safely read a little-endian `u32` at `offset`.
pub(crate) fn read_u32_le(
    data: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<u32, FormatError> {
    let slice = read_slice(data, offset, 4, context)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Safely read a big-endian `u32` at `offset`.
pub(crate) fn read_u32_be(
    data: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<u32, FormatError> {
    let slice = read_slice(data, offset, 4, context)?;
    Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

/// Safely read a little-endian `u64` at `offset`.
pub(crate) fn read_u64_le(
    data: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<u64, FormatError> {
    let slice = read_slice(data, offset, 8, context)?;
    Ok(u64::from_le_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Safely read a big-endian `u64` at `offset`.
pub(crate) fn read_u64_be(
    data: &[u8],
    offset: usize,
    context: &'static str,
) -> Result<u64, FormatError> {
    let slice = read_slice(data, offset, 8, context)?;
    Ok(u64::from_be_bytes([
        slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
    ]))
}

/// Compute the number of padding bytes needed to reach a 4-byte boundary.
pub(crate) fn padding_len_4(len: usize) -> usize {
    let rem = len % 4;
    if rem == 0 {
        0
    } else {
        4 - rem
    }
}
