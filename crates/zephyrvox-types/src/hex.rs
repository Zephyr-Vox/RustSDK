//! Shared zero-allocation lowercase hexadecimal helpers used across the workspace.

const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Encodes `bytes` as lowercase hex into a newly allocated `String`.
pub fn encode_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX_DIGITS[(b >> 4) as usize] as char);
        out.push(HEX_DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

/// Encodes `bytes` as lowercase ASCII hex directly into `out`, returning it as `&str`.
///
/// # Panics
/// Panics if `out.len() != bytes.len() * 2`.
pub fn encode_lower_into<'a>(bytes: &[u8], out: &'a mut [u8]) -> &'a str {
    assert_eq!(out.len(), bytes.len() * 2);
    for (i, &b) in bytes.iter().enumerate() {
        out[i * 2] = HEX_DIGITS[(b >> 4) as usize];
        out[i * 2 + 1] = HEX_DIGITS[(b & 0x0f) as usize];
    }
    std::str::from_utf8(out).expect("hex digits are always valid ASCII UTF-8")
}

/// Decodes one strictly lowercase ASCII hex digit (`0-9`, `a-f`).
pub const fn decode_lower_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        _ => None,
    }
}

/// Decodes one case-insensitive ASCII hex digit (`0-9`, `a-f`, `A-F`).
pub const fn decode_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Decodes `2 * N` strictly lowercase hex characters into `[u8; N]`.
///
/// Returns `Err(offset)` on the first invalid character (caller validates length first).
pub fn decode_lower_exact<const N: usize>(value: &str) -> Result<[u8; N], usize> {
    let mut output = [0_u8; N];
    for (index, &[hi, lo]) in value.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let high = decode_lower_nibble(hi).ok_or(index * 2)?;
        let low = decode_lower_nibble(lo).ok_or(index * 2 + 1)?;
        output[index] = (high << 4) | low;
    }
    Ok(output)
}
