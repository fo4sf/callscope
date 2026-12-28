//! Symbol name overlay supporting simple JSON maps, `c2scope` `tools/c2builds/*.json`,
//! CSV, JSONL, and automatic fallback to PE32+ exports.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::{Pe64, PeError};

/// Bidirectional RVA <-> symbol name overlay with fallback to PE32+ exports.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SymbolTable {
    image_base: u64,
    rva_to_name: HashMap<u32, String>,
    name_to_rva: HashMap<String, u32>,
    export_rva_to_name: HashMap<u32, String>,
    export_name_to_rva: HashMap<String, u32>,
}

impl SymbolTable {
    /// Create an empty symbol table with the given PE `image_base` for VA-to-RVA normalization.
    pub fn new(image_base: u64) -> Self {
        Self {
            image_base,
            ..Self::default()
        }
    }

    /// Create a symbol table seeded with PE32+ export names as fallback symbols.
    pub fn from_pe(pe: &Pe64) -> Self {
        let mut tbl = Self::new(pe.image_base);
        for exp in &pe.exports {
            if exp.forwarder.is_some() || exp.rva == 0 {
                continue;
            }
            if let Some(name) = &exp.name {
                tbl.export_rva_to_name
                    .entry(exp.rva)
                    .or_insert_with(|| name.clone());
                tbl.export_name_to_rva.entry(name.clone()).or_insert(exp.rva);
            }
        }
        tbl
    }

    /// Image base used when normalizing virtual addresses (VAs) to RVAs.
    pub const fn image_base(&self) -> u64 {
        self.image_base
    }

    /// Insert or override a symbol mapping for `rva`.
    pub fn insert(&mut self, rva: u32, name: impl Into<String>) {
        let name = name.into();
        if name.is_empty() {
            return;
        }
        self.name_to_rva.insert(name.clone(), rva);
        self.rva_to_name.insert(rva, name);
    }

    /// Insert an alias name that resolves to `rva` without replacing the primary display name
    /// at `rva` if one already exists.
    pub fn insert_alias(&mut self, rva: u32, alias: impl Into<String>) {
        let alias = alias.into();
        if alias.is_empty() {
            return;
        }
        self.name_to_rva.entry(alias.clone()).or_insert(rva);
        self.rva_to_name.entry(rva).or_insert(alias);
    }

    /// Look up the symbol name for `rva` (overlay takes precedence over PE export fallback).
    pub fn name_at(&self, rva: u32) -> Option<&str> {
        self.rva_to_name
            .get(&rva)
            .or_else(|| self.export_rva_to_name.get(&rva))
            .map(String::as_str)
    }

    /// Look up only the explicitly loaded overlay name for `rva` (ignoring PE exports).
    pub fn overlay_name_at(&self, rva: u32) -> Option<&str> {
        self.rva_to_name.get(&rva).map(String::as_str)
    }

    /// Look up the RVA for `name` (overlay takes precedence over PE export fallback).
    pub fn rva_by_name(&self, name: &str) -> Option<u32> {
        self.name_to_rva
            .get(name)
            .or_else(|| self.export_name_to_rva.get(name))
            .copied()
    }

    /// Number of explicitly loaded overlay symbols (by distinct RVA).
    pub fn overlay_len(&self) -> usize {
        self.rva_to_name.len()
    }

    /// Total number of distinct RVAs with a name (overlay merged with PE exports).
    pub fn len(&self) -> usize {
        let extra_exports = self
            .export_rva_to_name
            .keys()
            .filter(|rva| !self.rva_to_name.contains_key(rva))
            .count();
        self.rva_to_name.len() + extra_exports
    }

    /// True if neither overlay nor PE exports contain any named symbols.
    pub fn is_empty(&self) -> bool {
        self.rva_to_name.is_empty() && self.export_rva_to_name.is_empty()
    }

    /// Return all `(rva, name)` pairs (merged overlay + export fallback), sorted by RVA.
    pub fn all_symbols(&self) -> Vec<(u32, &str)> {
        let mut out: Vec<(u32, &str)> = self
            .rva_to_name
            .iter()
            .map(|(&rva, name)| (rva, name.as_str()))
            .collect();
        for (&rva, name) in &self.export_rva_to_name {
            if !self.rva_to_name.contains_key(&rva) {
                out.push((rva, name.as_str()));
            }
        }
        out.sort_by_key(|&(rva, _)| rva);
        out
    }

    /// Return only explicitly loaded overlay `(rva, name)` pairs (excluding PE export fallback),
    /// sorted by RVA ascending.
    pub fn overlay_symbols(&self) -> Vec<(u32, &str)> {
        let mut out: Vec<(u32, &str)> = self
            .rva_to_name
            .iter()
            .map(|(&rva, name)| (rva, name.as_str()))
            .collect();
        out.sort_by_key(|&(rva, _)| rva);
        out
    }

    /// Load symbols from a file on disk, auto-detecting JSON (map / `c2builds` / array),
    /// JSONL, or CSV format by extension and content. Strips any leading UTF-8 BOM and
    /// rejects UTF-16 BOMs with a clear error. Returns count of symbols loaded.
    pub fn load_file(&mut self, path: impl AsRef<Path>) -> Result<usize, PeError> {
        let path = path.as_ref();
        let bytes = fs::read(path)?;
        let content = decode_symbol_file_bytes(&bytes)?;
        let ext = path
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase());

        match ext.as_deref() {
            Some("jsonl" | "ndjson") => self.load_jsonl_str(content),
            Some("csv" | "tsv") => self.load_csv_str(content),
            Some("json") => self.load_json_str(content),
            _ => {
                let trimmed = content.trim_start();
                if trimmed.starts_with('{') || trimmed.starts_with('[') {
                    self.load_json_str(content)
                        .or_else(|_| self.load_jsonl_str(content))
                } else {
                    self.load_csv_str(content)
                }
            }
        }
    }

    /// Load symbols from a JSON string. Supports:
    /// - Simple address-to-name maps: `{"0x140001000": "foo", "0x1000": "bar"}`
    /// - `c2scope` `tools/c2builds/*.json` (`functions` object mapping name -> `[rva_hex, size, src, decorated]` or hex string/object)
    /// - JSON arrays of objects: `[{"rva": "0x1000", "name": "foo"}, ...]`
    pub fn load_json_str(&mut self, json: &str) -> Result<usize, PeError> {
        let json = strip_utf8_bom_str(json);
        let val: Value =
            serde_json::from_str(json).map_err(|e| PeError::SymbolParse(e.to_string()))?;

        match val {
            Value::Object(map) => {
                // Check for c2scope c2builds schema: contains `"functions": { ... }`.
                if let Some(Value::Object(funcs)) = map.get("functions") {
                    let base_override = map
                        .get("image_base")
                        .and_then(|v| parse_value_u64(v, true));
                    let mut count = 0usize;
                    for (sym_name, entry) in funcs {
                        let parsed = match entry {
                            Value::Array(arr) if !arr.is_empty() => {
                                let addr = parse_value_u64(&arr[0], true);
                                let alias = arr
                                    .get(3)
                                    .and_then(Value::as_str)
                                    .map(str::to_string);
                                addr.map(|a| (a, alias))
                            }
                            Value::String(_) | Value::Number(_) => {
                                parse_value_u64(entry, true).map(|a| (a, None))
                            }
                            Value::Object(obj) => extract_addr_from_obj(obj, true).map(|a| {
                                let alias = obj
                                    .get("decorated")
                                    .and_then(Value::as_str)
                                    .map(str::to_string);
                                (a, alias)
                            }),
                            _ => None,
                        };
                        if let Some((raw_addr, alias)) = parsed {
                            if let Ok(rva) = self.normalize_addr(raw_addr, base_override) {
                                self.insert(rva, sym_name.as_str());
                                if let Some(dec) = alias {
                                    if dec != *sym_name {
                                        self.insert_alias(rva, dec);
                                    }
                                }
                                count += 1;
                            }
                        }
                    }
                    return Ok(count);
                }

                // Simple JSON map: {"0x140001000": "foo"} or {"0x1000": "foo"} (also tolerates {"foo": "0x1000"}).
                let mut count = 0usize;
                for (k, v) in &map {
                    if let (Some(raw_addr), Some(name)) = (parse_addr_str(k, false), v.as_str()) {
                        let rva = self.normalize_addr(raw_addr, None)?;
                        self.insert(rva, name);
                        count += 1;
                    } else if let Some(raw_addr) = parse_value_u64(v, false) {
                        let rva = self.normalize_addr(raw_addr, None)?;
                        self.insert(rva, k.as_str());
                        count += 1;
                    }
                }
                Ok(count)
            }
            Value::Array(items) => {
                let mut count = 0usize;
                for item in &items {
                    if let Value::Object(obj) = item {
                        if let (Some(raw_addr), Some(name)) =
                            (extract_addr_from_obj(obj, false), extract_name_from_obj(obj))
                        {
                            let rva = self.normalize_addr(raw_addr, None)?;
                            self.insert(rva, name);
                            count += 1;
                        }
                    }
                }
                Ok(count)
            }
            _ => Err(PeError::SymbolParse(
                "expected JSON object or array for symbol overlay".into(),
            )),
        }
    }

    /// Load symbols from JSONL (one JSON object per line, e.g. `{"rva":"0x1000","name":"foo"}`
    /// or `{"0x1000":"foo"}`).
    pub fn load_jsonl_str(&mut self, text: &str) -> Result<usize, PeError> {
        let text = strip_utf8_bom_str(text);
        let mut count = 0usize;
        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let val: Value = serde_json::from_str(line).map_err(|e| {
                PeError::SymbolParse(format!("JSONL line {}: {}", line_no + 1, e))
            })?;
            let Value::Object(obj) = val else {
                return Err(PeError::SymbolParse(format!(
                    "JSONL line {}: expected JSON object",
                    line_no + 1
                )));
            };
            if let (Some(raw_addr), Some(name)) =
                (extract_addr_from_obj(&obj, false), extract_name_from_obj(&obj))
            {
                let rva = self.normalize_addr(raw_addr, None)?;
                self.insert(rva, name);
                count += 1;
            } else if obj.len() == 1 {
                if let Some((k, v)) = obj.iter().next() {
                    if let (Some(raw_addr), Some(name)) = (parse_addr_str(k, false), v.as_str()) {
                        let rva = self.normalize_addr(raw_addr, None)?;
                        self.insert(rva, name);
                        count += 1;
                    }
                }
            }
        }
        Ok(count)
    }

    /// Load symbols from CSV/TSV lines (`rva,name`, `va,name`, or `name,rva` with optional header).
    pub fn load_csv_str(&mut self, text: &str) -> Result<usize, PeError> {
        let text = strip_utf8_bom_str(text);
        let mut count = 0usize;
        let mut saw_first = false;
        let mut name_first = false;
        let mut file_delim: Option<char> = None;

        for (line_no, raw_line) in text.lines().enumerate() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let delim = *file_delim.get_or_insert_with(|| {
                if line.contains('\t') {
                    '\t'
                } else {
                    ','
                }
            });
            let parts = split_csv_line(line, delim);
            if parts.len() < 2 {
                continue;
            }
            let c0 = parts[0].trim();
            let c1 = parts[1].trim();

            if !saw_first {
                saw_first = true;
                let h0 = c0.to_ascii_lowercase();
                let h1 = c1.to_ascii_lowercase();
                let is_addr_hdr = |h: &str| matches!(h, "rva" | "va" | "addr" | "address" | "offset");
                let is_name_hdr = |h: &str| matches!(h, "name" | "symbol" | "func" | "function");
                if is_addr_hdr(&h0) && is_name_hdr(&h1) {
                    name_first = false;
                    continue;
                }
                if is_name_hdr(&h0) && is_addr_hdr(&h1) {
                    name_first = true;
                    continue;
                }
            }

            let (addr_str, name_str) = if name_first {
                (c1, c0)
            } else if parse_addr_str(c0, false).is_some() {
                (c0, c1)
            } else if parse_addr_str(c1, false).is_some() {
                (c1, c0)
            } else {
                return Err(PeError::SymbolParse(format!(
                    "CSV line {}: cannot parse address in {:?}",
                    line_no + 1,
                    line
                )));
            };

            let raw_addr = parse_addr_str(addr_str, false).ok_or_else(|| {
                PeError::SymbolParse(format!(
                    "CSV line {}: invalid address {:?}",
                    line_no + 1,
                    addr_str
                ))
            })?;
            let rva = self.normalize_addr(raw_addr, None)?;
            self.insert(rva, name_str);
            count += 1;
        }
        Ok(count)
    }

    fn normalize_addr(&self, raw: u64, base_override: Option<u64>) -> Result<u32, PeError> {
        let base = base_override.unwrap_or(self.image_base);
        let rva_u64 = if base > 0 && raw >= base {
            raw - base
        } else {
            raw
        };
        u32::try_from(rva_u64).map_err(|_| {
            PeError::SymbolParse(format!(
                "address 0x{raw:x} exceeds u32 RVA range (image_base=0x{base:x})"
            ))
        })
    }
}

fn strip_utf8_bom_str(text: &str) -> &str {
    text.strip_prefix('\u{FEFF}').unwrap_or(text)
}

fn decode_symbol_file_bytes(bytes: &[u8]) -> Result<&str, PeError> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Err(PeError::SymbolParse(
            "symbol file starts with a UTF-16LE BOM (FF FE); please convert it to UTF-8".into(),
        ));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(PeError::SymbolParse(
            "symbol file starts with a UTF-16BE BOM (FE FF); please convert it to UTF-8".into(),
        ));
    }
    let rest = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    std::str::from_utf8(rest)
        .map_err(|e| PeError::SymbolParse(format!("symbol file is not valid UTF-8: {e}")))
}

fn parse_addr_str(s: &str, hex_default: bool) -> Option<u64> {
    let s = s.trim();
    if s.is_empty() {
        return None;
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        return u64::from_str_radix(hex, 16).ok();
    }
    if hex_default {
        return u64::from_str_radix(s, 16).ok();
    }
    // If string has hex letters (a-f / A-F) and only hex digits, parse as base 16.
    if s.bytes().all(|b| b.is_ascii_hexdigit()) && s.bytes().any(|b| b.is_ascii_alphabetic()) {
        return u64::from_str_radix(s, 16).ok();
    }
    if s.bytes().all(|b| b.is_ascii_digit()) {
        return s.parse::<u64>().ok();
    }
    None
}

fn parse_value_u64(v: &Value, hex_default: bool) -> Option<u64> {
    match v {
        Value::Number(n) => n.as_u64(),
        Value::String(s) => parse_addr_str(s, hex_default),
        _ => None,
    }
}

fn extract_addr_from_obj(obj: &serde_json::Map<String, Value>, hex_default: bool) -> Option<u64> {
    for key in ["rva", "va", "addr", "address", "offset"] {
        if let Some(v) = obj.get(key) {
            if let Some(addr) = parse_value_u64(v, hex_default) {
                return Some(addr);
            }
        }
    }
    None
}

fn extract_name_from_obj(obj: &serde_json::Map<String, Value>) -> Option<&str> {
    for key in ["name", "symbol", "func", "function"] {
        if let Some(s) = obj.get(key).and_then(Value::as_str) {
            return Some(s);
        }
    }
    None
}

fn split_csv_line(line: &str, delim: char) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut in_quotes = false;
    let mut chars = line.chars().peekable();

    while let Some(ch) = chars.next() {
        if in_quotes {
            if ch == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(ch);
            }
        } else if ch == '"' && cur.trim().is_empty() {
            cur.clear();
            in_quotes = true;
        } else if ch == delim {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(ch);
        }
    }
    fields.push(cur);
    fields
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::SymbolTable;
    use crate::PeError;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn temp_symbol_file(label: &str, ext: &str) -> std::path::PathBuf {
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let suffix = if ext.is_empty() {
            String::new()
        } else {
            format!(".{ext}")
        };
        std::env::temp_dir().join(format!(
            "callscope_pe64_sym_test_{}_{}_{}{}",
            std::process::id(),
            n,
            label,
            suffix
        ))
    }

    #[test]
    fn tsv_symbols_preserve_commas_and_templates() {
        let mut syms = SymbolTable::new(0x1_4000_0000);
        let tsv = "\
rva\tname
4656\tExample(int)
4672\tExample(int, double)
4688\tExample<T, U>
";
        let loaded = syms.load_csv_str(tsv).expect("headered TSV should parse");
        assert_eq!(loaded, 3);
        assert_eq!(syms.name_at(4656), Some("Example(int)"));
        assert_eq!(syms.name_at(4672), Some("Example(int, double)"));
        assert_eq!(syms.name_at(4688), Some("Example<T, U>"));

        let mut headerless = SymbolTable::new(0x1_4000_0000);
        let loaded_hl = headerless
            .load_csv_str("0x1230\tFoo::Bar<int, char>(int, double)\n")
            .expect("headerless TSV with commas should parse");
        assert_eq!(loaded_hl, 1);
        assert_eq!(
            headerless.name_at(0x1230),
            Some("Foo::Bar<int, char>(int, double)")
        );

        let mut csv = SymbolTable::new(0x1_4000_0000);
        let loaded_csv = csv
            .load_csv_str("rva,name\n0x1240,\"Example(int, double)\"\n")
            .expect("quoted CSV should still parse");
        assert_eq!(loaded_csv, 1);
        assert_eq!(csv.name_at(0x1240), Some("Example(int, double)"));
    }

    #[test]
    fn overlay_symbols_excludes_pe_exports_and_sorts_by_rva() {
        let mut syms = SymbolTable::new(0x1_4000_0000);
        syms.export_rva_to_name
            .insert(0x1000, "ExportOnly".to_string());
        syms.export_name_to_rva
            .insert("ExportOnly".to_string(), 0x1000);
        syms.export_rva_to_name
            .insert(0x2000, "ExportOverridden".to_string());
        syms.export_name_to_rva
            .insert("ExportOverridden".to_string(), 0x2000);

        syms.insert(0x3000, "OverlayLater");
        syms.insert(0x2000, "OverlayOverride");
        syms.insert(0x1500, "OverlayEarlier");

        assert_eq!(
            syms.overlay_symbols(),
            vec![
                (0x1500, "OverlayEarlier"),
                (0x2000, "OverlayOverride"),
                (0x3000, "OverlayLater"),
            ]
        );
        assert_eq!(
            syms.all_symbols(),
            vec![
                (0x1000, "ExportOnly"),
                (0x1500, "OverlayEarlier"),
                (0x2000, "OverlayOverride"),
                (0x3000, "OverlayLater"),
            ]
        );
    }

    #[test]
    fn bom_handling_strips_utf8_and_rejects_utf16() {
        // Direct string loaders strip leading UTF-8 BOM.
        let mut j = SymbolTable::new(0x1_4000_0000);
        assert_eq!(
            j.load_json_str("\u{FEFF}{\"0x140001000\": \"JsonBomFunc\"}")
                .expect("UTF-8 BOM JSON should parse"),
            1
        );
        assert_eq!(j.overlay_name_at(0x1000), Some("JsonBomFunc"));

        let mut jl = SymbolTable::new(0x1_4000_0000);
        assert_eq!(
            jl.load_jsonl_str("\u{FEFF}{\"rva\": \"0x1100\", \"name\": \"JsonlBomFunc\"}\n")
                .expect("UTF-8 BOM JSONL should parse"),
            1
        );
        assert_eq!(jl.overlay_name_at(0x1100), Some("JsonlBomFunc"));

        let mut csv_hdr = SymbolTable::new(0x1_4000_0000);
        assert_eq!(
            csv_hdr
                .load_csv_str("\u{FEFF}rva,name\n0x1200,CsvHeaderBomFunc\n")
                .expect("UTF-8 BOM headered CSV should parse"),
            1
        );
        assert_eq!(csv_hdr.overlay_name_at(0x1200), Some("CsvHeaderBomFunc"));

        let mut csv_no_hdr = SymbolTable::new(0x1_4000_0000);
        assert_eq!(
            csv_no_hdr
                .load_csv_str("\u{FEFF}0x1300,CsvNoHeaderBomFunc\n")
                .expect("UTF-8 BOM headerless CSV should parse"),
            1
        );
        assert_eq!(
            csv_no_hdr.overlay_name_at(0x1300),
            Some("CsvNoHeaderBomFunc")
        );

        // File loader strips UTF-8 BOM across JSON (including extensionless auto-detect), JSONL, and CSV.
        let bom_json_path = temp_symbol_file("utf8_bom_json", "json");
        let bom_auto_path = temp_symbol_file("utf8_bom_auto", "");
        let bom_jsonl_path = temp_symbol_file("utf8_bom_jsonl", "jsonl");
        let bom_csv_path = temp_symbol_file("utf8_bom_csv", "csv");
        let utf16le_path = temp_symbol_file("utf16le", "json");
        let utf16be_path = temp_symbol_file("utf16be", "json");

        let mut json_bytes = vec![0xEF, 0xBB, 0xBF];
        json_bytes.extend_from_slice(br#"{"0x140001400": "FileJsonBom"}"#);
        fs::write(&bom_json_path, &json_bytes).expect("write bom json");
        fs::write(&bom_auto_path, &json_bytes).expect("write bom auto json");

        let mut jsonl_bytes = vec![0xEF, 0xBB, 0xBF];
        jsonl_bytes.extend_from_slice(b"{\"rva\":\"0x1500\",\"name\":\"FileJsonlBom\"}\n");
        fs::write(&bom_jsonl_path, &jsonl_bytes).expect("write bom jsonl");

        let mut csv_bytes = vec![0xEF, 0xBB, 0xBF];
        csv_bytes.extend_from_slice(b"rva,name\n0x1600,FileCsvBom\n");
        fs::write(&bom_csv_path, &csv_bytes).expect("write bom csv");

        fs::write(&utf16le_path, [0xFF, 0xFE, b'{', 0x00, b'}', 0x00]).expect("write utf16le");
        fs::write(&utf16be_path, [0xFE, 0xFF, 0x00, b'{', 0x00, b'}']).expect("write utf16be");

        let mut from_files = SymbolTable::new(0x1_4000_0000);
        assert_eq!(from_files.load_file(&bom_json_path).expect("load bom json"), 1);
        assert_eq!(from_files.overlay_name_at(0x1400), Some("FileJsonBom"));

        let mut from_auto = SymbolTable::new(0x1_4000_0000);
        assert_eq!(
            from_auto.load_file(&bom_auto_path).expect("load extensionless bom json"),
            1
        );
        assert_eq!(from_auto.overlay_name_at(0x1400), Some("FileJsonBom"));

        assert_eq!(from_files.load_file(&bom_jsonl_path).expect("load bom jsonl"), 1);
        assert_eq!(from_files.overlay_name_at(0x1500), Some("FileJsonlBom"));

        assert_eq!(from_files.load_file(&bom_csv_path).expect("load bom csv"), 1);
        assert_eq!(from_files.overlay_name_at(0x1600), Some("FileCsvBom"));

        let err_le = from_files
            .load_file(&utf16le_path)
            .expect_err("UTF-16LE BOM must fail");
        match err_le {
            PeError::SymbolParse(msg) => assert!(msg.contains("UTF-16LE"), "unexpected msg: {msg}"),
            other => panic!("expected PeError::SymbolParse for UTF-16LE, got {other:?}"),
        }

        let err_be = from_files
            .load_file(&utf16be_path)
            .expect_err("UTF-16BE BOM must fail");
        match err_be {
            PeError::SymbolParse(msg) => assert!(msg.contains("UTF-16BE"), "unexpected msg: {msg}"),
            other => panic!("expected PeError::SymbolParse for UTF-16BE, got {other:?}"),
        }

        let _ = fs::remove_file(&bom_json_path);
        let _ = fs::remove_file(&bom_auto_path);
        let _ = fs::remove_file(&bom_jsonl_path);
        let _ = fs::remove_file(&bom_csv_path);
        let _ = fs::remove_file(&utf16le_path);
        let _ = fs::remove_file(&utf16be_path);
    }
}

