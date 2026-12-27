//! Address Library (`versionlib-*.bin`) v2 (`HEADER_V2`) and v5 (`HEADER_V5`) binary parser,
//! serializer, and PE32+ symbol overlay builder.
//!
//! Supported binary formats (auto-detected from the leading 4-byte little-endian header word):
//! - **v5 (`file_version == 5`):** 96-byte little-endian header (`i32 file_version`,
//!   `[u32; 4] game_version`, `[u8; 64]` NUL-padded ASCII/UTF-8 module name, `i32 pointer_size`,
//!   `i32 data_format`, `i32 offset_count`) followed by a dense `[u32; offset_count]` RVA table
//!   indexed by `id` (`0` = absent).
//! - **v2 (`format == 2`):** variable-length header (`u32 format`, `[u32; 4] game_version`,
//!   `u32 name_len`, `[u8; name_len]`, `u32 pointer_size`, `u32 address_count`) followed by
//!   `address_count` delta-compressed `(id, rva)` records with optional `pointer_size` scaling.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::path::Path;

use pe64::{Pe64, SymbolTable};
use serde::{Deserialize, Serialize};

/// Byte size of the fixed v5 (`HEADER_V5`) binary header.
pub const HEADER_V5_SIZE: usize = 96;

/// Fixed byte width of the NUL-padded module name field inside `HEADER_V5`.
pub const HEADER_V5_NAME_LEN: usize = 64;

/// Format version tag for Address Library v1 (`HEADER_V1`, same wire decoder as v2).
pub const FORMAT_V1: u32 = 1;

/// Format version tag for Address Library v2 (`HEADER_V2`).
pub const FORMAT_V2: u32 = 2;

/// Format version tag for Address Library v5 (`HEADER_V5`).
pub const FORMAT_V5: u32 = 5;

/// Errors returned while loading, parsing, encoding, or verifying Address Library files and
/// declarative contract manifests.
#[derive(Debug)]
pub enum AddrLibError {
    /// Underlying filesystem I/O error.
    Io(std::io::Error),
    /// Leading format/version header word is not v1 (`1`), v2 (`2`), or v5 (`5`).
    UnsupportedVersion(u32),
    /// Input buffer ended before the expected header or payload completed.
    Truncated,
    /// Module name field contained invalid UTF-8 bytes.
    InvalidUtf8,
    /// Structural or arithmetic constraint violated while parsing/encoding the binary format.
    InvalidFormat(String),
    /// Error parsing a declarative JSON [`crate::ContractManifest`].
    ContractParse(String),
}

impl fmt::Display for AddrLibError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddrLibError::Io(e) => write!(f, "I/O error: {e}"),
            AddrLibError::UnsupportedVersion(v) => {
                write!(
                    f,
                    "unsupported Address Library format version {v} (expected 1, 2, or 5)"
                )
            }
            AddrLibError::Truncated => write!(f, "truncated Address Library binary buffer"),
            AddrLibError::InvalidUtf8 => {
                write!(f, "invalid UTF-8 sequence in Address Library module name")
            }
            AddrLibError::InvalidFormat(msg) => {
                write!(f, "invalid Address Library format: {msg}")
            }
            AddrLibError::ContractParse(msg) => {
                write!(f, "contract manifest parse error: {msg}")
            }
        }
    }
}

impl std::error::Error for AddrLibError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            AddrLibError::Io(e) => Some(e),
            _ => None,
        }
    }
}

impl From<std::io::Error> for AddrLibError {
    fn from(err: std::io::Error) -> Self {
        AddrLibError::Io(err)
    }
}

/// Address Library binary wire format version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum AddrLibFormat {
    /// Delta-compressed `HEADER_V1` (`format == 1`).
    V1,
    /// Delta-compressed `HEADER_V2` (`format == 2`).
    V2,
    /// Dense `u32` RVA table `HEADER_V5` (`file_version == 5`).
    V5,
}

impl AddrLibFormat {
    /// Numeric format/version identifier stored in the first 4 bytes of the binary header.
    pub const fn as_u32(self) -> u32 {
        match self {
            AddrLibFormat::V1 => FORMAT_V1,
            AddrLibFormat::V2 => FORMAT_V2,
            AddrLibFormat::V5 => FORMAT_V5,
        }
    }
}

impl fmt::Display for AddrLibFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AddrLibFormat::V1 => write!(f, "v1"),
            AddrLibFormat::V2 => write!(f, "v2"),
            AddrLibFormat::V5 => write!(f, "v5"),
        }
    }
}

/// Parsed Address Library mapping between stable symbolic numeric IDs and PE32+ RVAs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrLib {
    /// Detected wire format (`V1`, `V2`, or `V5`).
    pub format: AddrLibFormat,
    /// Four-part target executable version (`[major, minor, patch, build]`).
    pub game_version: [u32; 4],
    /// Target PE module filename stored in the header (e.g. `"fixture_v1.dll"`).
    pub module_name: String,
    /// Pointer width in bytes (`8` for Win64 PE32+).
    pub pointer_size: u32,
    /// Forward mapping from numeric Address Library ID to PE RVA.
    pub id_to_rva: BTreeMap<u64, u32>,
    /// Reverse mapping from PE RVA to sorted, deduplicated list of IDs targeting that RVA.
    pub rva_to_ids: BTreeMap<u32, Vec<u64>>,
}

impl AddrLib {
    /// Construct an [`AddrLib`] directly from metadata and an `id -> rva` map, building the
    /// synchronized reverse index `rva_to_ids` deterministically.
    pub fn from_entries(
        format: AddrLibFormat,
        game_version: [u32; 4],
        module_name: impl Into<String>,
        pointer_size: u32,
        id_to_rva: BTreeMap<u64, u32>,
    ) -> Self {
        let rva_to_ids = build_reverse_index(&id_to_rva);
        Self {
            format,
            game_version,
            module_name: module_name.into(),
            pointer_size,
            id_to_rva,
            rva_to_ids,
        }
    }

    /// Read and parse an Address Library v1, v2, or v5 binary file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AddrLibError> {
        let bytes = fs::read(path)?;
        Self::parse(&bytes)
    }

    /// Parse an Address Library v1, v2, or v5 binary buffer, auto-detecting the format from the
    /// leading 4-byte little-endian version word.
    pub fn parse(bytes: &[u8]) -> Result<Self, AddrLibError> {
        if bytes.len() < 4 {
            return Err(AddrLibError::Truncated);
        }
        let version = read_u32_le(bytes, 0)?;
        match version {
            FORMAT_V1 | FORMAT_V2 => parse_v2(bytes),
            FORMAT_V5 => parse_v5(bytes),
            other => Err(AddrLibError::UnsupportedVersion(other)),
        }
    }

    /// Look up the PE RVA for `id`, if present.
    pub fn rva_for_id(&self, id: u64) -> Option<u32> {
        self.id_to_rva.get(&id).copied()
    }

    /// Return all Address Library IDs (sorted ascending) that map to `rva`, or `&[]` if none.
    pub fn ids_for_rva(&self, rva: u32) -> &[u64] {
        self.rva_to_ids.get(&rva).map(Vec::as_slice).unwrap_or(&[])
    }

    /// Number of ID entries in this Address Library.
    pub fn len(&self) -> usize {
        self.id_to_rva.len()
    }

    /// True if this Address Library contains zero ID entries.
    pub fn is_empty(&self) -> bool {
        self.id_to_rva.is_empty()
    }

    /// Format `game_version` as `"major.minor.patch.build"`.
    pub fn version_string(&self) -> String {
        format!(
            "{}.{}.{}.{}",
            self.game_version[0],
            self.game_version[1],
            self.game_version[2],
            self.game_version[3]
        )
    }

    /// Build a [`pe64::SymbolTable`] seeded with PE32+ exports, inserting `REL_ID_<id>` overlays
    /// for in-image RVAs that have no PE export name.
    ///
    /// When multiple IDs map to the same non-exported RVA, the lowest ID becomes the primary
    /// display name (`REL_ID_<min_id>`) and additional IDs are registered as aliases.
    pub fn to_symbol_table(&self, pe: &Pe64) -> SymbolTable {
        let mut tbl = SymbolTable::from_pe(pe);
        for (&rva, ids) in &self.rva_to_ids {
            if rva == 0 || !pe.contains_rva(rva) || ids.is_empty() {
                continue;
            }
            if tbl.name_at(rva).is_some() {
                // Preserve existing PE export name without inserting a shadowing overlay.
                continue;
            }
            tbl.insert(rva, format!("REL_ID_{}", ids[0]));
            for &extra_id in &ids[1..] {
                tbl.insert_alias(rva, format!("REL_ID_{extra_id}"));
            }
        }
        tbl
    }

    /// Encode this Address Library in binary v5 (`HEADER_V5`) format with a dense table sized
    /// to `max_id + 1` (or `0` when empty).
    pub fn encode_v5(&self) -> Result<Vec<u8>, AddrLibError> {
        let count = match self.id_to_rva.keys().next_back() {
            Some(&max_id) => usize::try_from(max_id)
                .ok()
                .and_then(|v| v.checked_add(1))
                .ok_or_else(|| {
                    AddrLibError::InvalidFormat(format!(
                        "maximum ID {max_id} cannot fit in dense v5 offset table"
                    ))
                })?,
            None => 0,
        };
        self.encode_v5_with_count(count)
    }

    /// Encode this Address Library in binary v5 (`HEADER_V5`) format with an explicit dense
    /// `offset_count`.
    pub fn encode_v5_with_count(&self, offset_count: usize) -> Result<Vec<u8>, AddrLibError> {
        if self.pointer_size == 0 || self.pointer_size > i32::MAX as u32 {
            return Err(AddrLibError::InvalidFormat(format!(
                "invalid pointer_size {} for v5 header",
                self.pointer_size
            )));
        }
        let name_bytes = self.module_name.as_bytes();
        if name_bytes.len() > HEADER_V5_NAME_LEN {
            return Err(AddrLibError::InvalidFormat(format!(
                "module_name length {} exceeds v5 64-byte limit",
                name_bytes.len()
            )));
        }
        let offset_count_i32 = i32::try_from(offset_count).map_err(|_| {
            AddrLibError::InvalidFormat(format!(
                "offset_count {offset_count} exceeds i32::MAX in v5 header"
            ))
        })?;
        let payload_len = offset_count.checked_mul(4).ok_or_else(|| {
            AddrLibError::InvalidFormat("v5 payload byte size overflow".into())
        })?;
        let total_len = HEADER_V5_SIZE.checked_add(payload_len).ok_or_else(|| {
            AddrLibError::InvalidFormat("v5 total buffer size overflow".into())
        })?;

        let mut out = vec![0u8; total_len];
        out[0..4].copy_from_slice(&(FORMAT_V5 as i32).to_le_bytes());
        for (i, &part) in self.game_version.iter().enumerate() {
            let off = 4 + i * 4;
            out[off..off + 4].copy_from_slice(&part.to_le_bytes());
        }
        out[20..20 + name_bytes.len()].copy_from_slice(name_bytes);
        out[84..88].copy_from_slice(&(self.pointer_size as i32).to_le_bytes());
        out[88..92].copy_from_slice(&0i32.to_le_bytes()); // data_format = 0
        out[92..96].copy_from_slice(&offset_count_i32.to_le_bytes());

        for (&id, &rva) in &self.id_to_rva {
            let idx = usize::try_from(id).map_err(|_| {
                AddrLibError::InvalidFormat(format!("ID {id} exceeds usize in v5 table"))
            })?;
            if idx >= offset_count {
                return Err(AddrLibError::InvalidFormat(format!(
                    "ID {id} out of bounds for v5 offset_count {offset_count}"
                )));
            }
            let pos = HEADER_V5_SIZE + idx * 4;
            out[pos..pos + 4].copy_from_slice(&rva.to_le_bytes());
        }
        Ok(out)
    }

    /// Encode this Address Library in delta-compressed binary v2 (`HEADER_V2`) format.
    pub fn encode_v2(&self) -> Result<Vec<u8>, AddrLibError> {
        if self.pointer_size == 0 {
            return Err(AddrLibError::InvalidFormat(
                "pointer_size must be non-zero for v2 encoding".into(),
            ));
        }
        let name_bytes = self.module_name.as_bytes();
        let name_len = u32::try_from(name_bytes.len()).map_err(|_| {
            AddrLibError::InvalidFormat("module_name length exceeds u32::MAX".into())
        })?;
        let addr_count = u32::try_from(self.id_to_rva.len()).map_err(|_| {
            AddrLibError::InvalidFormat("entry count exceeds u32::MAX".into())
        })?;

        let mut out = Vec::with_capacity(32 + name_bytes.len() + self.id_to_rva.len() * 5);
        out.extend_from_slice(&FORMAT_V2.to_le_bytes());
        for &part in &self.game_version {
            out.extend_from_slice(&part.to_le_bytes());
        }
        out.extend_from_slice(&name_len.to_le_bytes());
        out.extend_from_slice(name_bytes);
        out.extend_from_slice(&self.pointer_size.to_le_bytes());
        out.extend_from_slice(&addr_count.to_le_bytes());

        let ptr_sz = u64::from(self.pointer_size);
        let mut prev_id: u64 = 0;
        let mut prev_off: u64 = 0;

        for (idx, (&id, &rva)) in self.id_to_rva.iter().enumerate() {
            let off = u64::from(rva);
            let mut id_extra = [0u8; 8];
            let mut id_extra_len = 0usize;

            let lo: u8 = if idx > 0 && id == prev_id.wrapping_add(1) {
                1
            } else if idx > 0 && id > prev_id && (id - prev_id) <= u64::from(u8::MAX) {
                id_extra[0] = (id - prev_id) as u8;
                id_extra_len = 1;
                2
            } else if idx > 0 && id < prev_id && (prev_id - id) <= u64::from(u8::MAX) {
                id_extra[0] = (prev_id - id) as u8;
                id_extra_len = 1;
                3
            } else if idx > 0 && id > prev_id && (id - prev_id) <= u64::from(u16::MAX) {
                id_extra[..2].copy_from_slice(&((id - prev_id) as u16).to_le_bytes());
                id_extra_len = 2;
                4
            } else if idx > 0 && id < prev_id && (prev_id - id) <= u64::from(u16::MAX) {
                id_extra[..2].copy_from_slice(&((prev_id - id) as u16).to_le_bytes());
                id_extra_len = 2;
                5
            } else if id <= u64::from(u16::MAX) {
                id_extra[..2].copy_from_slice(&(id as u16).to_le_bytes());
                id_extra_len = 2;
                6
            } else if id <= u64::from(u32::MAX) {
                id_extra[..4].copy_from_slice(&(id as u32).to_le_bytes());
                id_extra_len = 4;
                7
            } else {
                id_extra.copy_from_slice(&id.to_le_bytes());
                id_extra_len = 8;
                0
            };

            let (hi, off_extra, off_extra_len) = encode_v2_offset(idx > 0, prev_off, off, ptr_sz);

            out.push(((hi & 0x0F) << 4) | (lo & 0x0F));
            out.extend_from_slice(&id_extra[..id_extra_len]);
            out.extend_from_slice(&off_extra[..off_extra_len]);

            prev_id = id;
            prev_off = off;
        }

        Ok(out)
    }

    /// Serialize this [`AddrLib`] to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this [`AddrLib`] to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize an [`AddrLib`] from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

fn encode_v2_offset(has_prev: bool, prev_off: u64, off: u64, ptr_sz: u64) -> (u8, [u8; 8], usize) {
    let mut extra = [0u8; 8];

    if has_prev {
        if off.is_multiple_of(ptr_sz) && prev_off.is_multiple_of(ptr_sz) {
            let cur_s = off / ptr_sz;
            let prev_s = prev_off / ptr_sz;
            if let Some((op, buf, len)) = encode_delta_ops(prev_s, cur_s) {
                return (0x08 | op, buf, len);
            }
        }
        if let Some((op, buf, len)) = encode_delta_ops(prev_off, off) {
            return (op, buf, len);
        }
    }

    if off <= u64::from(u16::MAX) {
        extra[..2].copy_from_slice(&(off as u16).to_le_bytes());
        (6, extra, 2)
    } else if off <= u64::from(u32::MAX) {
        extra[..4].copy_from_slice(&(off as u32).to_le_bytes());
        (7, extra, 4)
    } else {
        extra.copy_from_slice(&off.to_le_bytes());
        (0, extra, 8)
    }
}

fn encode_delta_ops(prev: u64, cur: u64) -> Option<(u8, [u8; 8], usize)> {
    let mut extra = [0u8; 8];
    if cur == prev.wrapping_add(1) && cur > prev {
        return Some((1, extra, 0));
    }
    if cur > prev {
        let diff = cur - prev;
        if diff <= u64::from(u8::MAX) {
            extra[0] = diff as u8;
            return Some((2, extra, 1));
        }
        if diff <= u64::from(u16::MAX) {
            extra[..2].copy_from_slice(&(diff as u16).to_le_bytes());
            return Some((4, extra, 2));
        }
    } else if cur < prev {
        let diff = prev - cur;
        if diff <= u64::from(u8::MAX) {
            extra[0] = diff as u8;
            return Some((3, extra, 1));
        }
        if diff <= u64::from(u16::MAX) {
            extra[..2].copy_from_slice(&(diff as u16).to_le_bytes());
            return Some((5, extra, 2));
        }
    }
    None
}

fn parse_v5(bytes: &[u8]) -> Result<AddrLib, AddrLibError> {
    if bytes.len() < HEADER_V5_SIZE {
        return Err(AddrLibError::Truncated);
    }

    let file_version = read_i32_le(bytes, 0)?;
    if file_version != FORMAT_V5 as i32 {
        return Err(AddrLibError::UnsupportedVersion(file_version as u32));
    }

    let game_version = [
        read_u32_le(bytes, 4)?,
        read_u32_le(bytes, 8)?,
        read_u32_le(bytes, 12)?,
        read_u32_le(bytes, 16)?,
    ];

    let raw_name = &bytes[20..20 + HEADER_V5_NAME_LEN];
    let nul_pos = raw_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(HEADER_V5_NAME_LEN);
    let module_name = std::str::from_utf8(&raw_name[..nul_pos])
        .map_err(|_| AddrLibError::InvalidUtf8)?
        .to_string();

    let pointer_size_i32 = read_i32_le(bytes, 84)?;
    if pointer_size_i32 <= 0 {
        return Err(AddrLibError::InvalidFormat(format!(
            "v5 pointer_size must be positive, got {pointer_size_i32}"
        )));
    }
    let pointer_size = pointer_size_i32 as u32;

    let data_format = read_i32_le(bytes, 88)?;
    if data_format != 0 {
        return Err(AddrLibError::InvalidFormat(format!(
            "unsupported v5 data_format {data_format} (expected 0)"
        )));
    }

    let offset_count_i32 = read_i32_le(bytes, 92)?;
    if offset_count_i32 < 0 {
        return Err(AddrLibError::InvalidFormat(format!(
            "v5 offset_count must be non-negative, got {offset_count_i32}"
        )));
    }
    let offset_count = offset_count_i32 as usize;

    let payload_bytes = offset_count.checked_mul(4).ok_or_else(|| {
        AddrLibError::InvalidFormat("v5 offset_count byte length overflow".into())
    })?;
    let required_len = HEADER_V5_SIZE.checked_add(payload_bytes).ok_or_else(|| {
        AddrLibError::InvalidFormat("v5 file length overflow".into())
    })?;
    if bytes.len() < required_len {
        return Err(AddrLibError::Truncated);
    }

    let mut id_to_rva = BTreeMap::new();
    let payload = &bytes[HEADER_V5_SIZE..required_len];
    let (chunks, _) = payload.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let rva = u32::from_le_bytes(*chunk);
        if rva != 0 {
            id_to_rva.insert(idx as u64, rva);
        }
    }

    Ok(AddrLib::from_entries(
        AddrLibFormat::V5,
        game_version,
        module_name,
        pointer_size,
        id_to_rva,
    ))
}

fn parse_v2(bytes: &[u8]) -> Result<AddrLib, AddrLibError> {
    let mut cursor = ByteCursor::new(bytes);

    let format = cursor.read_u32()?;
    let detected_format = match format {
        FORMAT_V1 => AddrLibFormat::V1,
        FORMAT_V2 => AddrLibFormat::V2,
        _ => return Err(AddrLibError::UnsupportedVersion(format)),
    };

    let game_version = [
        cursor.read_u32()?,
        cursor.read_u32()?,
        cursor.read_u32()?,
        cursor.read_u32()?,
    ];

    let name_len = cursor.read_u32()? as usize;
    let name_slice = cursor.read_bytes(name_len)?;
    let trimmed_name = match name_slice.iter().position(|&b| b == 0) {
        Some(pos) => &name_slice[..pos],
        None => name_slice,
    };
    let module_name = std::str::from_utf8(trimmed_name)
        .map_err(|_| AddrLibError::InvalidUtf8)?
        .to_string();

    let pointer_size = cursor.read_u32()?;
    if pointer_size == 0 {
        return Err(AddrLibError::InvalidFormat(
            "v2 pointer_size must be non-zero".into(),
        ));
    }
    let address_count = cursor.read_u32()? as usize;

    let mut id_to_rva = BTreeMap::new();
    let ptr_sz = u64::from(pointer_size);
    let mut prev_id: u64 = 0;
    let mut prev_off: u64 = 0;

    for rec_idx in 0..address_count {
        let ty = cursor.read_u8()?;
        let lo = ty & 0x0F;
        let hi = (ty >> 4) & 0x0F;

        let id = decode_v2_value(&mut cursor, lo, prev_id, "ID", rec_idx)?;

        let scaled = (hi & 0x08) != 0;
        let base_off = if scaled { prev_off / ptr_sz } else { prev_off };
        let raw_off = decode_v2_value(&mut cursor, hi & 0x07, base_off, "offset", rec_idx)?;
        let off = if scaled {
            raw_off.checked_mul(ptr_sz).ok_or_else(|| {
                AddrLibError::InvalidFormat(format!(
                    "v2 record {rec_idx}: scaled offset multiplication overflow"
                ))
            })?
        } else {
            raw_off
        };

        let rva = u32::try_from(off).map_err(|_| {
            AddrLibError::InvalidFormat(format!(
                "v2 record {rec_idx}: RVA 0x{off:x} for ID {id} exceeds u32 range"
            ))
        })?;

        id_to_rva.insert(id, rva);
        prev_id = id;
        prev_off = off;
    }

    Ok(AddrLib::from_entries(
        detected_format,
        game_version,
        module_name,
        pointer_size,
        id_to_rva,
    ))
}

fn decode_v2_value(
    cursor: &mut ByteCursor<'_>,
    op: u8,
    prev: u64,
    field: &str,
    rec_idx: usize,
) -> Result<u64, AddrLibError> {
    match op {
        0 => cursor.read_u64(),
        1 => prev.checked_add(1).ok_or_else(|| {
            AddrLibError::InvalidFormat(format!("v2 record {rec_idx}: {field} prev+1 overflow"))
        }),
        2 => {
            let d = u64::from(cursor.read_u8()?);
            prev.checked_add(d).ok_or_else(|| {
                AddrLibError::InvalidFormat(format!(
                    "v2 record {rec_idx}: {field} prev+u8 overflow"
                ))
            })
        }
        3 => {
            let d = u64::from(cursor.read_u8()?);
            prev.checked_sub(d).ok_or_else(|| {
                AddrLibError::InvalidFormat(format!(
                    "v2 record {rec_idx}: {field} prev-u8 underflow"
                ))
            })
        }
        4 => {
            let d = u64::from(cursor.read_u16()?);
            prev.checked_add(d).ok_or_else(|| {
                AddrLibError::InvalidFormat(format!(
                    "v2 record {rec_idx}: {field} prev+u16 overflow"
                ))
            })
        }
        5 => {
            let d = u64::from(cursor.read_u16()?);
            prev.checked_sub(d).ok_or_else(|| {
                AddrLibError::InvalidFormat(format!(
                    "v2 record {rec_idx}: {field} prev-u16 underflow"
                ))
            })
        }
        6 => Ok(u64::from(cursor.read_u16()?)),
        7 => Ok(u64::from(cursor.read_u32()?)),
        other => Err(AddrLibError::InvalidFormat(format!(
            "v2 record {rec_idx}: unsupported {field} nibble 0x{other:x}"
        ))),
    }
}

fn build_reverse_index(id_to_rva: &BTreeMap<u64, u32>) -> BTreeMap<u32, Vec<u64>> {
    let mut rev: BTreeMap<u32, Vec<u64>> = BTreeMap::new();
    for (&id, &rva) in id_to_rva {
        rev.entry(rva).or_default().push(id);
    }
    rev
}

fn read_u32_le(bytes: &[u8], offset: usize) -> Result<u32, AddrLibError> {
    let end = offset.checked_add(4).ok_or(AddrLibError::Truncated)?;
    let slice = bytes.get(offset..end).ok_or(AddrLibError::Truncated)?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn read_i32_le(bytes: &[u8], offset: usize) -> Result<i32, AddrLibError> {
    Ok(read_u32_le(bytes, offset)? as i32)
}

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_bytes(&mut self, len: usize) -> Result<&'a [u8], AddrLibError> {
        let end = self.pos.checked_add(len).ok_or(AddrLibError::Truncated)?;
        let slice = self
            .bytes
            .get(self.pos..end)
            .ok_or(AddrLibError::Truncated)?;
        self.pos = end;
        Ok(slice)
    }

    fn read_u8(&mut self) -> Result<u8, AddrLibError> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, AddrLibError> {
        let b = self.read_bytes(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn read_u32(&mut self) -> Result<u32, AddrLibError> {
        let b = self.read_bytes(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn read_u64(&mut self) -> Result<u64, AddrLibError> {
        let b = self.read_bytes(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }
}
