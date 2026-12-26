//! Terminal table renderer, key-value sections, and formatting helpers for `callscope`.

use std::fmt::Write as _;

use addrlib::AddrLib;
use pe64::{EhKind, Pe64, SectionInfo, SymbolTable};
use rtti::RttiIndex;

/// Column text alignment inside a [`Table`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Align {
    Left,
    Right,
}

/// Zero-dependency aligned ASCII table builder for terminal output.
#[derive(Debug, Clone)]
pub struct Table {
    headers: Vec<String>,
    aligns: Vec<Align>,
    rows: Vec<Vec<String>>,
}

impl Table {
    /// Create a new table with column headers and per-column alignment.
    pub fn new(cols: &[(&str, Align)]) -> Self {
        Self {
            headers: cols.iter().map(|(h, _)| (*h).to_string()).collect(),
            aligns: cols.iter().map(|(_, a)| *a).collect(),
            rows: Vec::new(),
        }
    }

    /// Append a row of cells. Missing cells are padded as empty; extra cells are ignored.
    pub fn push_row<I, S>(&mut self, cells: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut row: Vec<String> = cells.into_iter().map(Into::into).collect();
        row.resize(self.headers.len(), String::new());
        self.rows.push(row);
    }

    /// True if no data rows were added.
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Render the table with dynamic column widths into a multi-line string.
    pub fn render(&self) -> String {
        let ncols = self.headers.len();
        if ncols == 0 {
            return String::new();
        }
        let mut widths: Vec<usize> = self
            .headers
            .iter()
            .map(|h| h.chars().count())
            .collect();
        for row in &self.rows {
            for (i, cell) in row.iter().enumerate() {
                let w = cell.chars().count();
                if w > widths[i] {
                    widths[i] = w;
                }
            }
        }

        let mut out = String::new();
        write_table_row(&mut out, &self.headers, &widths, &self.aligns);
        // Header separator line.
        for (i, &w) in widths.iter().enumerate() {
            if i > 0 {
                out.push_str("  ");
            }
            for _ in 0..w {
                out.push('-');
            }
        }
        out.push('\n');

        for row in &self.rows {
            write_table_row(&mut out, row, &widths, &self.aligns);
        }
        out
    }
}

fn write_table_row(out: &mut String, cells: &[String], widths: &[usize], aligns: &[Align]) {
    let last = cells.len().saturating_sub(1);
    for (i, cell) in cells.iter().enumerate() {
        if i > 0 {
            out.push_str("  ");
        }
        let len = cell.chars().count();
        let pad = widths[i].saturating_sub(len);
        match aligns[i] {
            Align::Left => {
                out.push_str(cell);
                if i < last {
                    for _ in 0..pad {
                        out.push(' ');
                    }
                }
            }
            Align::Right => {
                for _ in 0..pad {
                    out.push(' ');
                }
                out.push_str(cell);
            }
        }
    }
    out.push('\n');
}

/// Write a prominent section header line (`=== Title ===`).
pub fn write_section(out: &mut String, title: &str) {
    if !out.is_empty() && !out.ends_with("\n\n") {
        if !out.ends_with('\n') {
            out.push('\n');
        }
        out.push('\n');
    }
    let _ = writeln!(out, "=== {title} ===");
}

/// Write a `Key: Value` aligned pair.
pub fn write_kv(out: &mut String, key: &str, value: impl std::fmt::Display) {
    let _ = writeln!(out, "  {key:<22} {value}");
}

/// Format an RVA in hex (`0x1250`).
pub fn fmt_rva(rva: u32) -> String {
    format!("0x{rva:x}")
}

/// Format an optional RVA in hex or `"-"` when `None`.
pub fn fmt_opt_rva(rva: Option<u32>) -> String {
    match rva {
        Some(v) => fmt_rva(v),
        None => "-".to_string(),
    }
}

/// Format a 64-bit VA in hex (`0x140001250`).
pub fn fmt_va(va: u64) -> String {
    format!("0x{va:x}")
}

/// Format a signed displacement (`+0x10`, `-0x10`, `+0`).
pub fn fmt_signed_hex(delta: i64) -> String {
    if delta < 0 {
        format!("-0x{:x}", delta.unsigned_abs())
    } else {
        format!("+0x{delta:x}")
    }
}

/// Format a slice of bytes as space-separated uppercase hex (`"53 56 57"`).
pub fn fmt_hex_bytes(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 3);
    for (i, &b) in bytes.iter().enumerate() {
        if i > 0 {
            s.push(' ');
        }
        let _ = write!(s, "{b:02X}");
    }
    s
}

/// Format section memory permission string (`R-X`, `RW-`, `R--`, etc.).
pub fn fmt_section_perms(sec: &SectionInfo) -> String {
    let r = if sec.is_read() { 'R' } else { '-' };
    let w = if sec.is_write() { 'W' } else { '-' };
    let x = if sec.is_exec() { 'X' } else { '-' };
    let d = if sec.is_discardable() { " DISC" } else { "" };
    format!("{r}{w}{x}{d}")
}

/// Concise label for a Win64 `.xdata` [`EhKind`].
pub fn fmt_eh_kind(eh: EhKind) -> &'static str {
    match eh {
        EhKind::None => "-",
        EhKind::CxxFrameHandler3 => "CxxFH3",
        EhKind::CxxFrameHandler4 => "CxxFH4",
        EhKind::CScopeTable => "CScope",
        EhKind::Unknown => "UnknownEH",
    }
}

/// Truncate a string with `...` if it exceeds `max_chars` characters.
pub fn truncate_str(s: &str, max_chars: usize) -> String {
    if s.chars().count() <= max_chars {
        return s.to_string();
    }
    let keep = max_chars.saturating_sub(3);
    let mut out: String = s.chars().take(keep).collect();
    out.push_str("...");
    out
}

/// Escape control characters in a string literal for clean single-line display.
pub fn escape_display_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{{{:x}}}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Resolve the most informative display name for `rva` across `SymbolTable`, PE imports,
/// recovered RTTI vtables/slots, optional `AddrLib` IDs, or `sub_<rva>`.
pub fn display_name(
    rva: u32,
    pe: &Pe64,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    addrlib: Option<&AddrLib>,
) -> String {
    if let Some(name) = symbols.name_at(rva) {
        return name.to_string();
    }
    if let Some(imp) = pe.import_at_iat(rva) {
        return imp.display_name();
    }
    if let Some(vt) = rtti.vtable_at(rva) {
        return match &vt.base_subobject {
            Some(base) => format!("{}::vftable[{base}]", vt.class_name),
            None => format!("{}::vftable", vt.class_name),
        };
    }
    if let Some(vt) = rtti.vtable_for_col(rva) {
        return match &vt.base_subobject {
            Some(base) => format!("{}::COL[{base}]", vt.class_name),
            None => format!("{}::COL", vt.class_name),
        };
    }
    let slots = rtti.vtables_containing_func(rva);
    if let Some(first) = slots.first() {
        let mut label = if first.subobject_offset == 0 {
            format!("{}::slot_{}", first.class_name, first.slot_index)
        } else {
            format!(
                "{}[+0x{:x}]::slot_{}",
                first.class_name, first.subobject_offset, first.slot_index
            )
        };
        if first.func_rva == rva && first.via_adjustor {
            if let Some(delta) = first.adjustor_delta {
                let _ = write!(label, " (thunk {delta:+})");
            }
        }
        return label;
    }
    if let Some(lib) = addrlib {
        let ids = lib.ids_for_rva(rva);
        if let Some(&id) = ids.first() {
            return format!("id:{id}");
        }
    }
    if pe.is_exec_rva(rva) {
        format!("sub_{rva:x}")
    } else {
        format!("dat_{rva:x}")
    }
}

/// Optional symbol name (returns `None` if only a synthesized `sub_`/`dat_` fallback exists).
pub fn opt_symbol_name(
    rva: u32,
    pe: &Pe64,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    addrlib: Option<&AddrLib>,
) -> Option<String> {
    if let Some(name) = symbols.name_at(rva) {
        return Some(name.to_string());
    }
    if let Some(imp) = pe.import_at_iat(rva) {
        return Some(imp.display_name());
    }
    if let Some(vt) = rtti.vtable_at(rva) {
        return Some(match &vt.base_subobject {
            Some(base) => format!("{}::vftable[{base}]", vt.class_name),
            None => format!("{}::vftable", vt.class_name),
        });
    }
    let slots = rtti.vtables_containing_func(rva);
    if let Some(first) = slots.first() {
        return Some(format!("{}::slot_{}", first.class_name, first.slot_index));
    }
    if let Some(lib) = addrlib {
        if let Some(&id) = lib.ids_for_rva(rva).first() {
            return Some(format!("id:{id}"));
        }
    }
    None
}
