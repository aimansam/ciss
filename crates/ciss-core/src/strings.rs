//! ASCII and wide string extraction from a byte buffer.

/// Extract printable ASCII and UTF-16LE strings of at least `min_len` characters.
pub fn extract_strings(bytes: &[u8], min_len: usize) -> Vec<String> {
    let mut out = Vec::new();
    out.extend(ascii_strings(bytes, min_len));
    out.extend(wide_strings(bytes, min_len));
    // Deduplicate while preserving rough order.
    out.sort();
    out.dedup();
    out
}

fn ascii_strings(bytes: &[u8], min_len: usize) -> Vec<String> {
    let mut results = Vec::new();
    let mut current: Vec<u8> = Vec::new();

    let flush = |current: &mut Vec<u8>, results: &mut Vec<String>, min_len: usize| {
        if current.len() >= min_len {
            if let Ok(s) = String::from_utf8(current.clone()) {
                results.push(s);
            }
        }
        current.clear();
    };

    for &b in bytes {
        // Printable ASCII (space through tilde) plus tab.
        if (0x20..=0x7e).contains(&b) || b == b'\t' {
            current.push(b);
        } else {
            flush(&mut current, &mut results, min_len);
        }
    }
    flush(&mut current, &mut results, min_len);

    results
}

fn wide_strings(bytes: &[u8], min_len: usize) -> Vec<String> {
    let mut results = Vec::new();
    let mut current: Vec<u16> = Vec::new();

    let flush = |current: &mut Vec<u16>, results: &mut Vec<String>, min_len: usize| {
        if current.len() >= min_len {
            if let Ok(s) = String::from_utf16(current) {
                results.push(s);
            }
        }
        current.clear();
    };

    let mut i = 0;
    while i + 1 < bytes.len() {
        let c = u16::from_le_bytes([bytes[i], bytes[i + 1]]);
        // Printable BMP chars.
        if (0x20..=0x7e).contains(&c) || c == 0x09 {
            current.push(c);
            i += 2;
        } else {
            flush(&mut current, &mut results, min_len);
            i += 1;
        }
    }
    flush(&mut current, &mut results, min_len);

    results
}
