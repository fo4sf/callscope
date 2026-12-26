//! Read-only ASCII and UTF-16LE string literal scanner for PE32+ data sections.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::Pe64;

/// A null-terminated printable ASCII or UTF-16LE string discovered in `.rdata`/`.data`.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct StringLiteral {
    pub rva: u32,
    pub value: String,
    pub wide: bool,
}

const MIN_STRING_CHARS: usize = 4;
const MAX_STRING_CHARS: usize = 4096;

#[inline]
fn is_printable_ascii(b: u8) -> bool {
    (0x20..=0x7E).contains(&b) || matches!(b, b'\t' | b'\n' | b'\r')
}

#[inline]
fn is_visible_ascii(b: u8) -> bool {
    (0x21..=0x7E).contains(&b)
}

fn should_scan_section(name: &str) -> bool {
    // Skip non-string metadata/exception/resource/reloc tables.
    !matches!(
        name,
        ".pdata" | ".xdata" | ".reloc" | ".rsrc" | ".debug" | ".didat"
    )
}

/// Scan readable, non-executable, non-discardable data sections (`.rdata`, `.data`, etc.)
/// for null-terminated printable ASCII (>= 4 chars) and UTF-16LE (>= 4 chars) strings.
pub(crate) fn scan_strings(pe: &Pe64) -> (Vec<StringLiteral>, HashMap<u32, usize>) {
    let mut results = Vec::new();

    for sec in pe.data_sections() {
        if !should_scan_section(&sec.name) {
            continue;
        }
        let raw = pe.section_bytes(sec);
        if raw.len() < MIN_STRING_CHARS + 1 {
            continue;
        }

        let mut ascii_occupied = vec![false; raw.len()];

        // Pass 1: NUL-terminated printable ASCII strings (>= 4 chars).
        let mut i = 0usize;
        while i < raw.len() {
            if !is_printable_ascii(raw[i]) {
                i += 1;
                continue;
            }
            let start = i;
            let mut has_visible = false;
            while i < raw.len() && is_printable_ascii(raw[i]) && (i - start) < MAX_STRING_CHARS {
                if is_visible_ascii(raw[i]) {
                    has_visible = true;
                }
                i += 1;
            }
            let len = i - start;
            if len >= MIN_STRING_CHARS && has_visible && i < raw.len() && raw[i] == 0 {
                if let Ok(s) = std::str::from_utf8(&raw[start..i]) {
                    results.push(StringLiteral {
                        rva: sec.virtual_address.saturating_add(start as u32),
                        value: s.to_string(),
                        wide: false,
                    });
                    for flag in &mut ascii_occupied[start..=i] {
                        *flag = true;
                    }
                }
                i += 1;
            } else {
                // Skip past the remainder of an overlong non-terminated run.
                while i < raw.len() && is_printable_ascii(raw[i]) {
                    i += 1;
                }
            }
        }

        // Pass 2: NUL-terminated printable UTF-16LE strings (>= 4 chars).
        let mut j = 0usize;
        while j + 1 < raw.len() {
            if ascii_occupied[j] {
                j += 1;
                continue;
            }
            if !(is_printable_ascii(raw[j]) && raw[j + 1] == 0) {
                j += 1;
                continue;
            }
            // Guard against absorbing the trailing character + NUL of a short (2-3 char)
            // ASCII string immediately preceding a UTF-16LE string.
            if j >= 1 && is_printable_ascii(raw[j - 1]) {
                j += 2;
                continue;
            }
            let start = j;
            let mut has_visible = false;
            let mut chars = 0usize;
            while j + 1 < raw.len()
                && !ascii_occupied[j]
                && is_printable_ascii(raw[j])
                && raw[j + 1] == 0
                && chars < MAX_STRING_CHARS
            {
                if is_visible_ascii(raw[j]) {
                    has_visible = true;
                }
                chars += 1;
                j += 2;
            }
            if chars >= MIN_STRING_CHARS
                && has_visible
                && j + 1 < raw.len()
                && raw[j] == 0
                && raw[j + 1] == 0
            {
                let mut s = String::with_capacity(chars);
                let mut k = start;
                while k < j {
                    s.push(raw[k] as char);
                    k += 2;
                }
                results.push(StringLiteral {
                    rva: sec.virtual_address.saturating_add(start as u32),
                    value: s,
                    wide: true,
                });
                j += 2;
            } else if j == start {
                j += 1;
            }
        }
    }

    results.sort_by_key(|s| (s.rva, s.wide));
    results.dedup_by_key(|s| s.rva);

    let mut by_rva = HashMap::with_capacity(results.len());
    for (idx, lit) in results.iter().enumerate() {
        by_rva.insert(lit.rva, idx);
    }

    (results, by_rva)
}
