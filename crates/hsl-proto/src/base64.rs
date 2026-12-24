use crate::error::ProtoError;

/// Strict RFC 4648 standard Base64 decoder (no whitespace skipping, strict padding and zero trailing bits).
///
/// Empty input decodes cleanly to an empty `Vec<u8>`.
pub fn decode_base64_strict(input: &[u8]) -> Result<Vec<u8>, ProtoError> {
    if input.is_empty() {
        return Ok(Vec::new());
    }
    if !input.len().is_multiple_of(4) {
        return Err(ProtoError::InvalidBase64);
    }

    let mut out = Vec::with_capacity((input.len() / 4) * 3);
    let last_group_start = input.len() - 4;

    let (chunks, _) = input.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = idx * 4 == last_group_start;
        let a = b64_val(chunk[0]).ok_or(ProtoError::InvalidBase64)?;
        let b = b64_val(chunk[1]).ok_or(ProtoError::InvalidBase64)?;

        match (chunk[2], chunk[3]) {
            (b'=', b'=') => {
                if !is_last || (b & 0x0f) != 0 {
                    return Err(ProtoError::InvalidBase64);
                }
                out.push((a << 2) | (b >> 4));
            }
            (c2, b'=') => {
                if !is_last {
                    return Err(ProtoError::InvalidBase64);
                }
                let c = b64_val(c2).ok_or(ProtoError::InvalidBase64)?;
                if (c & 0x03) != 0 {
                    return Err(ProtoError::InvalidBase64);
                }
                out.push((a << 2) | (b >> 4));
                out.push(((b & 0x0f) << 4) | (c >> 2));
            }
            (b'=', _) => return Err(ProtoError::InvalidBase64),
            (c2, c3) => {
                let c = b64_val(c2).ok_or(ProtoError::InvalidBase64)?;
                let d = b64_val(c3).ok_or(ProtoError::InvalidBase64)?;
                out.push((a << 2) | (b >> 4));
                out.push(((b & 0x0f) << 4) | (c >> 2));
                out.push(((c & 0x03) << 6) | d);
            }
        }
    }

    Ok(out)
}

/// Standard RFC 4648 Base64 encoder (used for tests and roundtrip checks).
pub fn encode_base64(input: &[u8]) -> Vec<u8> {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0];
        let b1 = chunk.get(1).copied().unwrap_or(0);
        let b2 = chunk.get(2).copied().unwrap_or(0);
        out.push(TABLE[(b0 >> 2) as usize]);
        out.push(TABLE[(((b0 & 0x03) << 4) | (b1 >> 4)) as usize]);
        if chunk.len() > 1 {
            out.push(TABLE[(((b1 & 0x0f) << 2) | (b2 >> 6)) as usize]);
        } else {
            out.push(b'=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(b2 & 0x3f) as usize]);
        } else {
            out.push(b'=');
        }
    }
    out
}

/// Convert UTF-8 bytes into UTF-16LE code units terminated by a single NUL (`0x0000`)
/// suitable for Win32 `CF_UNICODETEXT`.
///
/// Rejects embedded NUL (`\0`) bytes so Win32 `CF_UNICODETEXT` never silently truncates text.
pub fn utf8_to_utf16_nul(bytes: &[u8]) -> Result<Vec<u16>, ProtoError> {
    let text = std::str::from_utf8(bytes).map_err(|_| ProtoError::InvalidUtf8)?;
    if text.contains('\0') {
        return Err(ProtoError::EmbeddedNul);
    }
    let mut units: Vec<u16> = text.encode_utf16().collect();
    units.push(0);
    Ok(units)
}

fn b64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
