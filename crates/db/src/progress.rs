//! Clean-room live mapping & decompilation progress ledger (`callscope.progress.v1`).
//!
//! Stores append-only JSONL progress events recording how each function finished
//! (byte-for-byte exact, near miss, semantically equivalent non-matching, disassembly, draft,
//! build error, failed, or in progress), plus an incremental Windows-safe file tailer and
//! importer for `c2scope` JSON result files (`x64check.py`, `lbench64.py`, `liftprogress.py`).
//! Never stores game bytes, disassembly, or decompiled C source.
//!
//! # Which result wins
//!
//! [`FunctionProgress`] and [`current_result`] hold the one rule shared by `progress summary`,
//! the live page and the offline snapshot:
//! - A *check* result (byte-exact, near miss, equivalent, build error) is never replaced by a
//!   *draft* event (disassembled, decompiled, in progress, tool failed). The draft stays in the history.
//! - Within one source, the last check wins, then the last draft. `unstarted` takes back
//!   everything logged before it.
//! - Between the progress log and a watched `c2scope` file, a check beats a draft, and a draft
//!   beats `unstarted`. Otherwise the `c2scope` file wins, because it holds the checker's current
//!   state and its rows have no time of their own. The answer is therefore the same live, after a
//!   log reset and after a restart.

use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Seek as _, SeekFrom, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::cache::DbError;

/// Canonical schema identifier for append-only progress ledger JSONL rows.
pub const PROGRESS_SCHEMA_V1: &str = "callscope.progress.v1";

/// Outcome status for a function across mapping, decompilation, and byte-match verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FinishStatus {
    /// Compiled back to the original bytes (byte-for-byte exact, excluding relocations).
    ByteExact,
    /// Matched original bytes, but used inline assembly or goto (matching `c2scope` `MATCH-ASM`).
    ByteExactAsm,
    /// Compiled cleanly, but output bytes/instructions still differ from the original.
    NearMiss,
    /// Verified semantically equivalent, but not byte-for-byte identical.
    EquivNonmatching,
    /// A draft exists. Its language and output format may be unknown.
    Decompiled,
    /// Assembly was produced without a source or byte-match claim.
    Disassembled,
    /// Currently being analyzed, lifted, or compiled.
    InProgress,
    /// Draft failed to compile or hit warnings-as-errors.
    BuildError,
    /// Lift, decompile, or verification failed (timeout, crash, unsupported op, error).
    Failed,
    /// Not started yet.
    Unstarted,
}

impl FinishStatus {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ByteExact => "byte_exact",
            Self::ByteExactAsm => "byte_exact_asm",
            Self::NearMiss => "near_miss",
            Self::EquivNonmatching => "equiv_nonmatching",
            Self::Decompiled => "decompiled",
            Self::Disassembled => "disassembled",
            Self::InProgress => "in_progress",
            Self::BuildError => "build_error",
            Self::Failed => "failed",
            Self::Unstarted => "unstarted",
        }
    }

    pub const fn label(self) -> &'static str {
        match self {
            Self::ByteExact => "Byte-Exact",
            Self::ByteExactAsm => "Byte-Exact (asm)",
            Self::NearMiss => "Near Miss",
            Self::EquivNonmatching => "Equiv (diff bytes)",
            Self::Decompiled => "Decompiled",
            Self::Disassembled => "Disassembled",
            Self::InProgress => "In Progress",
            Self::BuildError => "Build Error",
            Self::Failed => "Failed",
            Self::Unstarted => "Unstarted",
        }
    }

    /// Whether this status proves a byte-for-byte match (`Some(true)`), proves non-match
    /// (`Some(false)`), or has not been byte-match checked yet (`None`).
    pub const fn byte_match(self) -> Option<bool> {
        match self {
            Self::ByteExact | Self::ByteExactAsm => Some(true),
            Self::NearMiss | Self::EquivNonmatching | Self::BuildError => Some(false),
            Self::Decompiled
            | Self::Disassembled
            | Self::InProgress
            | Self::Failed
            | Self::Unstarted => None,
        }
    }

    /// Whether source exists for the function: a draft, or anything a check was run on.
    pub const fn has_source(self) -> bool {
        self.is_match_checked() || matches!(self, Self::Decompiled)
    }

    pub const fn is_byte_exact(self) -> bool {
        matches!(self, Self::ByteExact | Self::ByteExactAsm)
    }

    pub const fn is_match_checked(self) -> bool {
        self.byte_match().is_some()
    }

    pub const fn is_finished(self) -> bool {
        !matches!(self, Self::InProgress | Self::Unstarted)
    }

    /// Parse canonical status strings plus common `c2scope` and `callscope` aliases.
    pub fn parse(raw: &str) -> Result<Self, DbError> {
        let norm = raw.trim().to_ascii_lowercase().replace('-', "_");
        let compact = norm.replace(' ', "_");
        match compact.as_str() {
            "byte_exact" | "exact" | "byte_to_byte" | "byte_for_byte" | "match" | "matched"
            | "exact_match" => Ok(Self::ByteExact),
            "byte_exact_asm" | "match_asm" | "exact_asm" => Ok(Self::ByteExactAsm),
            "near_miss" | "near" | "no_match" | "nomatch" | "diff" | "differs" | "mismatch" => {
                Ok(Self::NearMiss)
            }
            "equiv_nonmatching" | "equiv" | "equivalent" | "non_matching" | "nonmatching"
            | "semantic_match" => Ok(Self::EquivNonmatching),
            "decompiled" | "ok" | "draft" | "deduped_icf" | "lifted" => Ok(Self::Decompiled),
            "disassembled" | "disassembly" | "disasm" | "asm" | "assembly" | "asm_only" => {
                Ok(Self::Disassembled)
            }
            "in_progress" | "working" | "running" | "pending" | "active" => Ok(Self::InProgress),
            "build_error" | "does_not_build" | "nocompile" | "compile_error" | "build_fail" => {
                Ok(Self::BuildError)
            }
            "failed" | "fail" | "error" | "lift" | "nolift" | "refused" | "timed_out"
            | "timeout" | "crashed" | "crash" => Ok(Self::Failed),
            "unstarted" | "todo" | "untested" | "none" => Ok(Self::Unstarted),
            other => Err(DbError::Message(format!(
                "invalid finish status `{other}` (expected: byte_exact, byte_exact_asm, near_miss, equiv_nonmatching, decompiled, disassembled, in_progress, build_error, failed, unstarted)"
            ))),
        }
    }
}

impl fmt::Display for FinishStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

fn default_schema() -> String {
    PROGRESS_SCHEMA_V1.to_string()
}

/// Format current UTC wall-clock time as RFC-3339 seconds (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn now_utc_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Parse a hex or decimal integer `u64` (accepts `"0x..."` and bare hex if `default_hex`).
pub fn parse_u64_addr(raw: &str, default_hex: bool) -> Result<u64, DbError> {
    let s = raw.trim();
    if s.is_empty() {
        return Err(DbError::Message("empty address value".to_string()));
    }
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16)
            .map_err(|e| DbError::Message(format!("invalid hex address `{s}`: {e}")))
    } else if default_hex || s.chars().any(|c| c.is_ascii_hexdigit() && !c.is_ascii_digit()) {
        u64::from_str_radix(s, 16)
            .map_err(|e| DbError::Message(format!("invalid hex address `{s}`: {e}")))
    } else {
        s.parse::<u64>()
            .map_err(|e| DbError::Message(format!("invalid address `{s}`: {e}")))
    }
}

fn deserialize_rva<'de, D>(de: D) -> Result<u32, D::Error>
where
    D: Deserializer<'de>,
{
    let val = Value::deserialize(de)?;
    match val {
        Value::Number(n) => {
            let v = n
                .as_u64()
                .ok_or_else(|| serde::de::Error::custom("`rva` must be a non-negative integer"))?;
            u32::try_from(v)
                .map_err(|_| serde::de::Error::custom(format!("`rva` 0x{v:x} exceeds u32")))
        }
        Value::String(s) => {
            let v = parse_u64_addr(&s, true).map_err(serde::de::Error::custom)?;
            u32::try_from(v)
                .map_err(|_| serde::de::Error::custom(format!("`rva` 0x{v:x} exceeds u32")))
        }
        other => Err(serde::de::Error::custom(format!(
            "`rva` must be integer or hex string, got {other}"
        ))),
    }
}

fn deserialize_status<'de, D>(de: D) -> Result<FinishStatus, D::Error>
where
    D: Deserializer<'de>,
{
    let raw = String::deserialize(de)?;
    FinishStatus::parse(&raw).map_err(serde::de::Error::custom)
}

/// One append-only metadata event describing a function's mapping/decompilation/match progress.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProgressEvent {
    #[serde(default = "default_schema")]
    pub schema: String,
    #[serde(deserialize_with = "deserialize_rva")]
    pub rva: u32,
    #[serde(default)]
    pub rva_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    #[serde(deserialize_with = "deserialize_status")]
    pub status: FinishStatus,
    #[serde(default)]
    pub byte_match: Option<bool>,
    /// Assembly was emitted, possibly alongside a failed C decompilation.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asm_output: bool,
    /// A successful decompilation explicitly reported emitting C.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub c_output: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_bytes: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_insns: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub edits: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shape_edits: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub similarity_pct: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub diff_cause: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_flags: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(default = "now_utc_iso")]
    pub timestamp_utc: String,
}

impl ProgressEvent {
    /// Construct a normalized event with schema, `rva_hex`, `byte_match`, and UTC timestamp filled.
    pub fn new(rva: u32, status: FinishStatus) -> Self {
        Self {
            schema: PROGRESS_SCHEMA_V1.to_string(),
            rva,
            rva_hex: format!("0x{rva:x}"),
            name: None,
            class_name: None,
            status,
            byte_match: status.byte_match(),
            asm_output: status == FinishStatus::Disassembled,
            c_output: false,
            size_bytes: None,
            matched_bytes: None,
            diff_bytes: None,
            diff_insns: None,
            edits: None,
            shape_edits: None,
            similarity_pct: None,
            diff_cause: None,
            tool: None,
            agent: None,
            compiler: None,
            elapsed_ms: None,
            pe_sha256: None,
            compiler_flags: None,
            source_fingerprint: None,
            note: None,
            timestamp_utc: now_utc_iso(),
        }
    }

    /// Normalize derived fields after deserializing a possibly sparse JSONL line.
    pub fn normalize(mut self) -> Self {
        if self.schema.trim().is_empty() {
            self.schema = PROGRESS_SCHEMA_V1.to_string();
        }
        self.rva_hex = format!("0x{:x}", self.rva);
        self.name = self.name.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        self.class_name = self.class_name.and_then(|s| {
            let trimmed = s.trim();
            if trimmed.is_empty() {
                None
            } else {
                Some(trimmed.to_string())
            }
        });
        // Earlier assembly-only dumps used the generic draft status.
        if self.status == FinishStatus::Decompiled
            && self.tool.as_deref() == Some("callscope-disasm")
        {
            self.status = FinishStatus::Disassembled;
        }
        self.asm_output |= self.status == FinishStatus::Disassembled;
        self.asm_output &= self.status != FinishStatus::Unstarted;
        // A checker may explicitly report a C artifact in the same row.
        // A verdict (including an asm/goto match) never supplies that flag by itself.
        self.c_output &= self.status == FinishStatus::Decompiled || self.status.is_match_checked();
        self.byte_match = self.status.byte_match();
        if self.timestamp_utc.trim().is_empty() {
            self.timestamp_utc = now_utc_iso();
        }
        if self.matched_bytes.is_none() {
            if let Some(sz) = self.size_bytes.filter(|&sz| sz > 0) {
                if self.status.is_byte_exact() {
                    self.matched_bytes = Some(sz);
                } else if let Some(db) = self.diff_bytes {
                    self.matched_bytes = Some(sz.saturating_sub(db));
                }
            }
        }
        self
    }
}

/// Reject UTF-16 BOMs with a clear error, strip any leading UTF-8 BOM, and validate UTF-8.
pub fn decode_utf8_no_bom(bytes: &[u8]) -> Result<&str, DbError> {
    check_utf16_bom(bytes)?;
    let rest = strip_utf8_bom_bytes(bytes);
    std::str::from_utf8(rest).map_err(|e| DbError::Message(format!("file is not valid UTF-8: {e}")))
}

fn check_utf16_bom(bytes: &[u8]) -> Result<(), DbError> {
    if bytes.starts_with(&[0xFF, 0xFE]) {
        return Err(DbError::Message(
            "file starts with a UTF-16LE BOM (FF FE); please convert it to UTF-8".to_string(),
        ));
    }
    if bytes.starts_with(&[0xFE, 0xFF]) {
        return Err(DbError::Message(
            "file starts with a UTF-16BE BOM (FE FF); please convert it to UTF-8".to_string(),
        ));
    }
    Ok(())
}

fn strip_utf8_bom_bytes(bytes: &[u8]) -> &[u8] {
    bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes)
}

fn strip_utf8_bom_str(text: &str) -> &str {
    text.strip_prefix('\u{FEFF}').unwrap_or(text)
}

/// A progress log that is open for appending.
///
/// Opening it first shows right away whether the log can be written. Keeping it open matters when
/// many rows are added: opening a file for every row is slow on Windows.
#[derive(Debug)]
pub struct ProgressLogWriter {
    path: PathBuf,
    file: File,
}

impl ProgressLogWriter {
    /// Open the log, creating it and its folder when missing.
    pub fn open(path: &Path) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| DbError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .map_err(|source| DbError::Io {
                path: path.to_path_buf(),
                source,
            })?;
        Ok(Self::from_file(path, file))
    }

    /// Use a file that was already opened for reading and appending.
    pub fn from_file(path: &Path, file: File) -> Self {
        Self {
            path: path.to_path_buf(),
            file,
        }
    }

    /// Append one normalized row and flush it.
    ///
    /// If the last line was left without a newline, the new row starts on its own line.
    pub fn append(&mut self, event: &ProgressEvent) -> Result<(), DbError> {
        let row = serde_json::to_string(&event.clone().normalize())?;
        self.write_row(&row).map_err(|source| DbError::Io {
            path: self.path.clone(),
            source,
        })
    }

    /// Append a batch of normalized rows with one mid-line check, chunked writes, and one flush.
    pub fn write_batch(&mut self, events: &[ProgressEvent]) -> Result<usize, DbError> {
        if events.is_empty() {
            return Ok(0);
        }
        const FLUSH_CHUNK_BYTES: usize = 64 * 1024;
        let needs_leading_nl = self.ends_mid_line().map_err(|source| DbError::Io {
            path: self.path.clone(),
            source,
        })?;
        let mut buf = String::with_capacity(events.len().min(512) * 160);
        if needs_leading_nl {
            buf.push('\n');
        }
        for ev in events {
            let row = serde_json::to_string(&ev.clone().normalize())?;
            buf.push_str(&row);
            buf.push('\n');
            if buf.len() >= FLUSH_CHUNK_BYTES {
                self.file
                    .write_all(buf.as_bytes())
                    .map_err(|source| DbError::Io {
                        path: self.path.clone(),
                        source,
                    })?;
                buf.clear();
            }
        }
        if !buf.is_empty() {
            self.file
                .write_all(buf.as_bytes())
                .map_err(|source| DbError::Io {
                    path: self.path.clone(),
                    source,
                })?;
        }
        self.file.flush().map_err(|source| DbError::Io {
            path: self.path.clone(),
            source,
        })?;
        Ok(events.len())
    }

    fn write_row(&mut self, row: &str) -> io::Result<()> {
        let lead = if self.ends_mid_line()? { "\n" } else { "" };
        self.file.write_all(format!("{lead}{row}\n").as_bytes())?;
        self.file.flush()
    }

    /// Whether the log has content that does not end in a newline.
    fn ends_mid_line(&mut self) -> io::Result<bool> {
        if self.file.metadata()?.len() == 0 {
            return Ok(false);
        }
        let mut last = [0u8; 1];
        self.file.seek(SeekFrom::End(-1))?;
        self.file.read_exact(&mut last)?;
        Ok(last[0] != b'\n')
    }
}

/// Append a single row to `path`. Use [`ProgressLogWriter`] for more than a few.
pub fn append_progress_event(path: &Path, event: &ProgressEvent) -> Result<(), DbError> {
    ProgressLogWriter::open(path)?.append(event)
}

/// Parse JSONL events, ignoring blank lines, comment lines (`#`), and leading UTF-8 BOMs.
///
/// Returns the events and the number of unreadable lines that were skipped.
pub fn parse_progress_jsonl(text: &str) -> (Vec<ProgressEvent>, usize) {
    let mut events = Vec::new();
    let mut skipped = 0usize;
    let text = strip_utf8_bom_str(text);
    for raw in text.lines() {
        let trimmed = strip_utf8_bom_str(raw).trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        match serde_json::from_str::<ProgressEvent>(trimmed) {
            Ok(ev) => events.push(ev.normalize()),
            Err(_) => skipped += 1,
        }
    }
    (events, skipped)
}

/// Read all events present in a progress JSONL file, plus the number of unreadable lines.
pub fn read_all_progress_events(path: &Path) -> Result<(Vec<ProgressEvent>, usize), DbError> {
    if !path.exists() {
        return Ok((Vec::new(), 0));
    }
    let bytes = fs::read(path).map_err(|source| DbError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    check_utf16_bom(&bytes)?;
    let bytes = strip_utf8_bom_bytes(&bytes);
    Ok(parse_progress_jsonl(&String::from_utf8_lossy(bytes)))
}

const TAILER_ANCHOR_BYTES: usize = 256;
const TAILER_MAX_POLL_BYTES: usize = 64 * 1024 * 1024;

fn read_bounded_chunk(file: &mut File, max_bytes: usize) -> io::Result<(Vec<u8>, bool)> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 64 * 1024];
    loop {
        let remaining = max_bytes.saturating_sub(buf.len());
        if remaining == 0 {
            let mut probe = [0u8; 1];
            let n = file.read(&mut probe)?;
            return Ok((buf, n == 0));
        }
        let to_read = remaining.min(chunk.len());
        let n = file.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Ok((buf, true));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

/// Incremental JSONL tailer that re-opens and closes the file on each poll for Windows safety.
///
/// Leaves any trailing partial line (without `\n` and not yet valid JSON) buffered in the file
/// until the writer completes it, accepts a complete valid trailing JSON line at EOF without `\n`,
/// strips UTF-8 BOMs (and errors clearly on UTF-16 BOMs), and detects truncation as well as
/// equal-size or larger file replacements via prefix and tail anchor bytes.
#[derive(Debug, Clone)]
pub struct ProgressTailer {
    path: PathBuf,
    offset: u64,
    prefix: Vec<u8>,
    tail_anchor: Vec<u8>,
}

impl ProgressTailer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            offset: 0,
            prefix: Vec::new(),
            tail_anchor: Vec::new(),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    fn reset_state(&mut self) {
        self.offset = 0;
        self.prefix.clear();
        self.tail_anchor.clear();
    }

    fn anchors_match(&self, file: &mut File) -> Result<bool, DbError> {
        if !self.prefix.is_empty() {
            let mut cur_prefix = vec![0u8; self.prefix.len()];
            file.seek(SeekFrom::Start(0)).map_err(|source| DbError::Io {
                path: self.path.clone(),
                source,
            })?;
            match file.read_exact(&mut cur_prefix) {
                Ok(()) => {
                    if cur_prefix != self.prefix {
                        return Ok(false);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(source) => {
                    return Err(DbError::Io {
                        path: self.path.clone(),
                        source,
                    });
                }
            }
        }
        if !self.tail_anchor.is_empty() {
            let anchor_start = self.offset.saturating_sub(self.tail_anchor.len() as u64);
            let mut cur_tail = vec![0u8; self.tail_anchor.len()];
            file.seek(SeekFrom::Start(anchor_start))
                .map_err(|source| DbError::Io {
                    path: self.path.clone(),
                    source,
                })?;
            match file.read_exact(&mut cur_tail) {
                Ok(()) => {
                    if cur_tail != self.tail_anchor {
                        return Ok(false);
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
                Err(source) => {
                    return Err(DbError::Io {
                        path: self.path.clone(),
                        source,
                    });
                }
            }
        }
        Ok(true)
    }

    fn record_consumed(&mut self, data: &[u8], start: u64, was_reset: bool) {
        if was_reset {
            self.prefix.clear();
            self.tail_anchor.clear();
        }
        let need_prefix = TAILER_ANCHOR_BYTES.saturating_sub(self.prefix.len());
        if need_prefix > 0 {
            let take = need_prefix.min(data.len());
            self.prefix.extend_from_slice(&data[..take]);
        }
        if data.len() >= TAILER_ANCHOR_BYTES {
            self.tail_anchor.clear();
            self.tail_anchor
                .extend_from_slice(&data[data.len() - TAILER_ANCHOR_BYTES..]);
        } else {
            self.tail_anchor.extend_from_slice(data);
            if self.tail_anchor.len() > TAILER_ANCHOR_BYTES {
                let excess = self.tail_anchor.len() - TAILER_ANCHOR_BYTES;
                self.tail_anchor.drain(..excess);
            }
        }
        self.offset = start.saturating_add(data.len() as u64);
    }

    /// Poll for newly appended complete JSONL lines. Returns `(events, was_reset)`.
    pub fn poll(&mut self) -> Result<(Vec<ProgressEvent>, bool), DbError> {
        let mut file = match File::open(&self.path) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let was_reset = self.offset > 0;
                self.reset_state();
                return Ok((Vec::new(), was_reset));
            }
            Err(source) => {
                return Err(DbError::Io {
                    path: self.path.clone(),
                    source,
                });
            }
        };

        // `self.offset` changes only after a successful read: a reset that is reported as an error
        // (the file is locked by its writer) must be seen again on the next poll.
        let len = file
            .metadata()
            .map_err(|source| DbError::Io {
                path: self.path.clone(),
                source,
            })?
            .len();

        let mut was_reset = len < self.offset;
        if !was_reset && self.offset > 0 && !self.anchors_match(&mut file)? {
            was_reset = true;
        }
        let start = if was_reset { 0 } else { self.offset };
        if len == start {
            if was_reset {
                self.reset_state();
            }
            return Ok((Vec::new(), was_reset));
        }

        file.seek(SeekFrom::Start(start))
            .map_err(|source| DbError::Io {
                path: self.path.clone(),
                source,
            })?;
        let (buf, hit_eof) =
            read_bounded_chunk(&mut file, TAILER_MAX_POLL_BYTES).map_err(|source| DbError::Io {
                path: self.path.clone(),
                source,
            })?;
        drop(file);

        if start == 0 {
            check_utf16_bom(&buf)?;
        }

        let last_nl = buf.iter().rposition(|&b| b == b'\n');
        let mut events = Vec::new();
        let mut consumed = 0usize;

        if let Some(nl_idx) = last_nl {
            let complete = &buf[..=nl_idx];
            let text = String::from_utf8_lossy(complete);
            // Malformed lines are skipped during live tailing instead of killing the viewer.
            let (parsed, _skipped) = parse_progress_jsonl(&text);
            events.extend(parsed);
            consumed = nl_idx + 1;
        } else if !hit_eof {
            return Err(DbError::Message(format!(
                "progress JSONL line exceeds maximum single-poll size ({TAILER_MAX_POLL_BYTES} bytes)"
            )));
        }

        if hit_eof && consumed < buf.len() {
            let trailing = &buf[consumed..];
            let trailing_text = String::from_utf8_lossy(trailing);
            let trimmed = strip_utf8_bom_str(&trailing_text).trim();
            if !trimmed.is_empty() && !trimmed.starts_with('#') {
                if let Ok(ev) = serde_json::from_str::<ProgressEvent>(trimmed) {
                    events.push(ev.normalize());
                    consumed = buf.len();
                }
            }
        }

        if consumed == 0 {
            if was_reset {
                self.reset_state();
            }
            return Ok((Vec::new(), was_reset));
        }

        self.record_consumed(&buf[..consumed], start, was_reset);
        Ok((events, was_reset))
    }
}

/// Normalize a VA or RVA from `c2scope` JSON output using `image_base`.
fn va_to_rva(va_or_rva: u64, image_base: u64) -> Result<u32, DbError> {
    if image_base == 0 && va_or_rva > u64::from(u32::MAX) {
        return Err(DbError::Message(format!(
            "address 0x{va_or_rva:x} is a 64-bit VA but image_base is unknown (0); pass --image-base or provide --db/--pe"
        )));
    }
    let rva_u64 = if image_base > 0 && va_or_rva >= image_base {
        va_or_rva - image_base
    } else {
        va_or_rva
    };
    u32::try_from(rva_u64).map_err(|_| {
        DbError::Message(format!(
            "address 0x{va_or_rva:x} (image_base=0x{image_base:x}) does not fit in a 32-bit RVA"
        ))
    })
}

fn json_u32(val: Option<&Value>) -> Option<u32> {
    val.and_then(|v| v.as_u64()).and_then(|n| u32::try_from(n).ok())
}

fn json_str(val: Option<&Value>) -> Option<String> {
    val.and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

fn json_addr(val: &Value, default_hex: bool) -> Result<u64, DbError> {
    match val {
        Value::Number(n) => n
            .as_u64()
            .ok_or_else(|| DbError::Message(format!("invalid non-u64 address `{n}`"))),
        Value::String(s) => parse_u64_addr(s, default_hex),
        other => Err(DbError::Message(format!("invalid address value `{other}`"))),
    }
}

fn has_word(haystack: &str, word: &str) -> bool {
    let h = haystack.as_bytes();
    let w = word.as_bytes();
    if w.is_empty() || h.len() < w.len() {
        return false;
    }
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(word) {
        let start = pos + rel;
        let end = start + w.len();
        let left_ok = start == 0 || !h[start - 1].is_ascii_alphanumeric();
        let right_ok = end == h.len() || !h[end].is_ascii_alphanumeric();
        if left_ok && right_ok {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn has_prefixed_digits(haystack: &str, prefix: &str) -> bool {
    let h = haystack.as_bytes();
    let p = prefix.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = haystack[pos..].find(prefix) {
        let start = pos + rel;
        let end = start + p.len();
        let left_ok = start == 0 || !h[start - 1].is_ascii_alphanumeric();
        let right_digit = end < h.len() && h[end].is_ascii_digit();
        if left_ok && right_digit {
            return true;
        }
        pos = start + 1;
    }
    false
}

fn has_compiler_error_pattern(low: &str) -> bool {
    has_prefixed_digits(low, "error c")
        || has_prefixed_digits(low, "lnk")
        || low.contains("fatal error")
        || low.contains("unresolved external")
        || low.contains("syntax error")
        || low.contains("compile error")
        || low.contains("build error")
        || low.contains("does not build")
        || has_word(low, "nocompile")
}

/// Classify diagnostic text into a closed, clean-room-safe canonical cause word.
///
/// Never reflects arbitrary raw input text (file paths, drive letters, symbol names, or VAs).
pub fn infer_cause_for_status(status: FinishStatus, text: &str) -> Option<&'static str> {
    if matches!(
        status,
        FinishStatus::ByteExact
            | FinishStatus::ByteExactAsm
            | FinishStatus::Decompiled
            | FinishStatus::Disassembled
            | FinishStatus::InProgress
            | FinishStatus::Unstarted
    ) {
        return None;
    }

    let low = text.to_ascii_lowercase();
    if has_word(&low, "timeout") || low.contains("timed out") || has_word(&low, "timed_out") {
        return Some("timeout");
    }
    if has_word(&low, "crash")
        || has_word(&low, "crashed")
        || has_word(&low, "segfault")
        || low.contains("access violation")
    {
        return Some("crashed");
    }
    if status == FinishStatus::BuildError || has_compiler_error_pattern(&low) {
        return Some("build_error");
    }
    if has_word(&low, "sched")
        || has_word(&low, "schedule")
        || has_word(&low, "scheduled")
        || has_word(&low, "scheduling")
        || has_word(&low, "order")
        || has_word(&low, "ordering")
        || has_word(&low, "reorder")
        || has_word(&low, "reordered")
        || has_word(&low, "reordering")
    {
        return Some("scheduling");
    }
    if has_word(&low, "reg")
        || has_word(&low, "regs")
        || has_word(&low, "register")
        || has_word(&low, "registers")
        || has_word(&low, "regalloc")
        || has_word(&low, "reg_alloc")
        || has_word(&low, "xmm")
        || has_word(&low, "spill")
        || has_word(&low, "spills")
        || has_word(&low, "spilled")
        || has_word(&low, "spilling")
    {
        return Some("reg_alloc");
    }
    if has_word(&low, "stack")
        || low.contains("stack frame")
        || low.contains("stack_frame")
        || low.contains("stack slot")
        || low.contains("frame pointer")
        || has_word(&low, "prolog")
        || has_word(&low, "prologue")
        || has_word(&low, "epilog")
        || has_word(&low, "epilogue")
    {
        return Some("stack_frame");
    }
    if has_word(&low, "inline") || has_word(&low, "inlined") || has_word(&low, "inlining") {
        return Some("inlining");
    }
    if has_word(&low, "switch")
        || low.contains("jump table")
        || low.contains("jump_table")
        || has_word(&low, "jmptable")
    {
        return Some("switch_table");
    }
    if has_word(&low, "unsupported") || has_word(&low, "refused") {
        return Some("unsupported_op");
    }
    if low.contains("bytes differ")
        || has_word(&low, "differing")
        || has_word(&low, "codegen")
    {
        return Some("codegen_diff");
    }

    match status {
        FinishStatus::Failed => Some("failed"),
        FinishStatus::NearMiss => Some("codegen_diff"),
        _ => None,
    }
}

fn infer_cause(why: Option<&str>, status: FinishStatus) -> Option<String> {
    infer_cause_for_status(status, why.unwrap_or("")).map(ToOwned::to_owned)
}

/// An explicit RVA takes precedence and is already relative, even above a low image base.
fn c2_row_rva(obj: &serde_json::Map<String, Value>, image_base: u64) -> Result<u32, DbError> {
    if let Some(value) = obj.get("rva").filter(|v| !v.is_null()) {
        let rva = json_addr(value, true)?;
        return u32::try_from(rva)
            .map_err(|_| DbError::Message(format!("c2scope RVA 0x{rva:x} exceeds u32")));
    }
    let va = obj
        .get("va")
        .ok_or_else(|| DbError::Message("c2scope row missing `va` or `rva`".to_string()))?;
    va_to_rva(json_addr(va, true)?, image_base)
}

fn build_c2_row_event(
    rva: u32,
    obj: &serde_json::Map<String, Value>,
    default_compiler: Option<&str>,
    default_tool: Option<&str>,
) -> Option<ProgressEvent> {
    let verdict_raw = json_str(obj.get("verdict"));
    let verdict_agrees = verdict_raw
        .as_deref()
        .is_some_and(|v| v.eq_ignore_ascii_case("agrees"));
    let outcome = json_str(obj.get("cpp"))
        .or_else(|| json_str(obj.get("status")))
        .or_else(|| json_str(obj.get("stage")));
    let status = if let Some(raw) = outcome {
        match FinishStatus::parse(&raw).ok()? {
            FinishStatus::NearMiss if verdict_agrees => FinishStatus::EquivNonmatching,
            status => status,
        }
    } else if verdict_agrees {
        // Agreement alone provides no evidence that bytes were compared.
        FinishStatus::Decompiled
    } else {
        FinishStatus::parse(verdict_raw.as_deref()?).ok()?
    };

    let mut ev = ProgressEvent::new(rva, status);
    ev.name = json_str(obj.get("name"));
    ev.class_name = json_str(obj.get("class_name")).or_else(|| json_str(obj.get("class")));
    ev.size_bytes = json_u32(obj.get("size")).or_else(|| json_u32(obj.get("size_bytes")));
    ev.diff_insns = json_u32(obj.get("differing_instructions"))
        .or_else(|| json_u32(obj.get("diff_insns")));
    ev.edits = json_u32(obj.get("edits"));
    ev.shape_edits = json_u32(obj.get("shape")).or_else(|| json_u32(obj.get("shape_edits")));
    let why = json_str(obj.get("why")).or_else(|| {
        obj.get("errors")
            .and_then(|v| v.as_array())
            .and_then(|arr| {
                arr.iter()
                    .find_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()))
            })
            .map(ToOwned::to_owned)
    });
    if let Some(w) = &why {
        ev.note = Some(w.chars().take(240).collect());
    }
    ev.diff_cause = json_str(obj.get("diff_cause")).or_else(|| infer_cause(why.as_deref(), status));
    if let Some(sz) = ev.size_bytes.filter(|&s| s > 0) {
        if status.is_byte_exact() {
            ev.matched_bytes = Some(sz);
            ev.diff_bytes = Some(0);
            ev.similarity_pct = Some(100.0);
        }
    }
    ev.tool = default_tool
        .map(ToOwned::to_owned)
        .or_else(|| Some("c2scope".to_string()));
    ev.compiler = default_compiler
        .map(ToOwned::to_owned)
        .or_else(|| json_str(obj.get("compiler")))
        .or_else(|| json_str(obj.get("c2")));
    Some(ev.normalize())
}

/// Import `c2scope` verification JSON into normalized [`ProgressEvent`] rows.
///
/// Supports:
/// 1. `x64check.py` single-function JSON (`{"va": ..., "status": ..., "differing_instructions": ...}`).
/// 2. `lbench64.py` VA-keyed object (`{"140001000": {"size": ..., "status": ...}}` or `{"rows": {...}}`).
/// 3. `liftprogress.py` `now.json` (`{"rows": [{"va": ..., "cpp": ..., "size": ...}]}` or top-level array).
pub fn import_c2scope_json(
    json_text: &str,
    image_base: u64,
    default_compiler: Option<&str>,
    default_tool: Option<&str>,
) -> Result<Vec<ProgressEvent>, DbError> {
    let (events, _skipped) =
        import_c2scope_json_detailed(json_text, image_base, default_compiler, default_tool)?;
    Ok(events)
}

/// Import `c2scope` verification JSON into normalized [`ProgressEvent`] rows, returning
/// `(events, skipped_rows)` so callers can surface skipped unknown-status rows.
///
/// Strips any leading UTF-8 BOM, respects a top-level `"image_base"` when `image_base == 0`,
/// skips rows with unrecognized status tokens instead of coercing them to `Failed`, and returns an
/// error if candidate rows were present but none could be parsed into a usable event.
pub fn import_c2scope_json_detailed(
    json_text: &str,
    image_base: u64,
    default_compiler: Option<&str>,
    default_tool: Option<&str>,
) -> Result<(Vec<ProgressEvent>, usize), DbError> {
    let clean = strip_utf8_bom_str(json_text);
    if clean.trim().is_empty() {
        return Ok((Vec::new(), 0));
    }
    let root: Value = serde_json::from_str(clean)?;
    let mut events = Vec::new();
    let mut skipped_rows = 0usize;
    let effective_base = if image_base > 0 {
        image_base
    } else {
        root.get("image_base")
            .and_then(|v| json_addr(v, true).ok())
            .unwrap_or(0)
    };
    let mut add_row = |rva, obj: &serde_json::Map<String, Value>, tool| {
        match build_c2_row_event(rva, obj, default_compiler, default_tool.or(Some(tool))) {
            Some(ev) => events.push(ev),
            None => skipped_rows += 1,
        }
    };

    // Array and address-keyed reports may be wrapped in a top-level `rows` field.
    // A single x64check result can also carry null wrapper metadata.
    let single_row = root.get("va").is_some() || root.get("rva").is_some();
    let wrapped = root.get("rows").filter(|v| !v.is_null() || !single_row);
    match wrapped.unwrap_or(&root) {
        Value::Array(items) => {
            for item in items {
                let obj = item.as_object().ok_or_else(|| {
                    DbError::Message("expected JSON objects in c2scope array".to_string())
                })?;
                add_row(c2_row_rva(obj, effective_base)?, obj, "c2scope-liftprogress");
            }
        }
        Value::Object(obj) if wrapped.is_none() && single_row => {
            add_row(c2_row_rva(obj, effective_base)?, obj, "c2scope-x64check");
        }
        Value::Object(map) => {
            for (key, value) in map {
                // The compiler tag "c2" is also a valid hex address when it carries a row.
                if wrapped.is_none() && key == "c2" && (value.is_string() || value.is_null()) {
                    continue;
                }
                // Identify rows by address so missing results cannot look like an empty report.
                let addr = match parse_u64_addr(key, true) {
                    Ok(addr) => addr,
                    Err(_) if wrapped.is_none() => continue,
                    Err(e) => return Err(e),
                };
                let obj = value.as_object().ok_or_else(|| {
                    DbError::Message(format!("expected object for c2scope row `{key}`"))
                })?;
                add_row(va_to_rva(addr, effective_base)?, obj, "c2scope-lbench64");
            }
        }
        _ => {
            return Err(DbError::Message(
                "c2scope JSON or its `rows` field must be an object or array".to_string(),
            ));
        }
    }

    let candidate_rows = events.len() + skipped_rows;
    if candidate_rows > 0 && events.is_empty() {
        return Err(DbError::Message(format!(
            "c2scope JSON had {candidate_rows} candidate row(s) but 0 usable events ({skipped_rows} skipped)"
        )));
    }

    events.sort_by_key(|e| e.rva);
    Ok((events, skipped_rows))
}

/// The program's own cause words: the only ones allowed in shareable output.
pub const KNOWN_DIFF_CAUSES: [&str; 14] = [
    "reg_alloc",
    "scheduling",
    "stack_frame",
    "inlining",
    "switch_table",
    "codegen_diff",
    "unsupported_op",
    "build_error",
    "failed",
    "timeout",
    "crashed",
    "decomp_error",
    "icf_dedup",
    "icf_source_failed",
];

/// Map a cause to a word that is safe to share. Anything that is not one of the program's own
/// words may hold a function, file or game name, so it becomes `other`.
pub fn shareable_cause(cause: &str) -> &'static str {
    KNOWN_DIFF_CAUSES
        .into_iter()
        .find(|known| *known == cause)
        .unwrap_or("other")
}

/// What one source (a progress log or a `c2scope` file) says about one function.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FunctionProgress {
    check: Option<ProgressEvent>,
    draft: Option<ProgressEvent>,
    /// Last known size, name and class. A later row that leaves them out does not erase them.
    pub size_bytes: Option<u32>,
    pub name: Option<String>,
    pub class_name: Option<String>,
    /// Source was produced at some point. A later failed or running attempt does not remove it.
    pub has_source: bool,
    /// Output evidence is cumulative since the last retraction, independent of the winning check.
    pub has_disassembly: bool,
    pub has_c_output: bool,
}

impl FunctionProgress {
    fn record(&mut self, mut ev: ProgressEvent) {
        if let Some(sz) = ev.size_bytes.filter(|&sz| sz > 0) {
            self.size_bytes = Some(sz);
        } else if ev.size_bytes == Some(0) {
            ev.size_bytes = None;
        }
        if let Some(name) = ev.name.take() {
            let trimmed = name.trim();
            if !trimmed.is_empty() {
                let owned = trimmed.to_string();
                self.name = Some(owned.clone());
                ev.name = Some(owned);
            }
        }
        if let Some(cls) = ev.class_name.take() {
            let trimmed = cls.trim();
            if !trimmed.is_empty() {
                let owned = trimmed.to_string();
                self.class_name = Some(owned.clone());
                ev.class_name = Some(owned);
            }
        }
        if ev.size_bytes.is_none() && ev.matched_bytes.is_none() {
            if let Some(sz) = self.size_bytes {
                if ev.status.is_byte_exact() {
                    ev.matched_bytes = Some(sz);
                } else if let Some(d) = ev.diff_bytes {
                    ev.matched_bytes = Some(sz.saturating_sub(d));
                }
            }
        }
        self.has_source |= ev.status.has_source();
        self.has_disassembly |= ev.asm_output;
        self.has_c_output |= ev.c_output;
        if ev.status.is_match_checked() {
            self.check = Some(ev);
        } else {
            if ev.status == FinishStatus::Unstarted {
                self.check = None;
                self.has_source = false;
                self.has_disassembly = false;
                self.has_c_output = false;
            }
            self.draft = Some(ev);
        }
    }

    /// Whether both hold the same results. The time a row was read does not matter.
    pub fn same_results(&self, other: &Self) -> bool {
        let same = |a: &Option<ProgressEvent>, b: &Option<ProgressEvent>| match (a, b) {
            (Some(a), Some(b)) => {
                let mut a = a.clone();
                a.timestamp_utc.clone_from(&b.timestamp_utc);
                a == *b
            }
            (None, None) => true,
            _ => false,
        };
        self.has_source == other.has_source
            && self.has_disassembly == other.has_disassembly
            && self.has_c_output == other.has_c_output
            && self.size_bytes == other.size_bytes
            && self.name == other.name
            && self.class_name == other.class_name
            && same(&self.check, &other.check)
            && same(&self.draft, &other.draft)
    }

    /// The result that counts: the last check, or the last draft when nothing was checked.
    pub fn current(&self) -> Option<&ProgressEvent> {
        self.check.as_ref().or(self.draft.as_ref())
    }
}

/// Per-function results folded from one source, in the order its rows were written.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProgressLedger {
    by_rva: BTreeMap<u32, FunctionProgress>,
}

impl ProgressLedger {
    pub fn record(&mut self, ev: ProgressEvent) {
        let ev = ev.normalize();
        self.by_rva.entry(ev.rva).or_default().record(ev);
    }

    pub fn get(&self, rva: u32) -> Option<&FunctionProgress> {
        self.by_rva.get(&rva)
    }

    /// Replace what is known about one function.
    pub fn set(&mut self, rva: u32, progress: FunctionProgress) {
        self.by_rva.insert(rva, progress);
    }

    pub fn iter(&self) -> impl Iterator<Item = (u32, &FunctionProgress)> {
        self.by_rva.iter().map(|(rva, fp)| (*rva, fp))
    }

    pub fn len(&self) -> usize {
        self.by_rva.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_rva.is_empty()
    }

    pub fn clear(&mut self) {
        self.by_rva.clear();
    }
}

/// Pick the result that counts between the progress log and a watched `c2scope` file.
///
/// See the module documentation for the rule and the reason behind it.
pub fn current_result<'a>(
    log: Option<&'a FunctionProgress>,
    c2: Option<&'a FunctionProgress>,
) -> Option<&'a ProgressEvent> {
    let rank = |ev: &ProgressEvent| match ev.status {
        FinishStatus::Unstarted => 0,
        s if s.is_match_checked() => 2,
        _ => 1,
    };
    let log = log.and_then(FunctionProgress::current);
    let c2 = c2.and_then(FunctionProgress::current);
    match (log, c2) {
        (Some(l), Some(c)) if rank(l) > rank(c) => Some(l),
        (_, Some(c)) => Some(c),
        (l, None) => l,
    }
}

/// `part` of `whole` as a percentage with two decimals (0 when there is nothing to divide by).
pub fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        return 0.0;
    }
    (part as f64 * 10_000.0 / whole as f64).round() / 100.0
}

/// Aggregate summary computed from the current result per function RVA.
///
/// `drafted_pct` (functions with source) and `compared_pct` (functions actually compared) are
/// shares of the functions in the log. `byte_exact_rate_pct` is the exact share of those compared.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct ProgressSummary {
    pub total_events: usize,
    pub tracked_functions: usize,
    pub finished_functions: usize,
    pub byte_exact: usize,
    pub byte_exact_asm: usize,
    pub near_miss: usize,
    pub equiv_nonmatching: usize,
    pub decompiled: usize,
    #[serde(default)]
    pub disassembled: usize,
    pub in_progress: usize,
    pub build_error: usize,
    pub failed: usize,
    pub unstarted: usize,
    pub not_byte_exact: usize,
    #[serde(default)]
    pub with_source: usize,
    /// Unique functions with output evidence, including those later checked or retried.
    #[serde(default)]
    pub with_disassembly: usize,
    #[serde(default)]
    pub with_c_output: usize,
    pub match_checked: usize,
    #[serde(default)]
    pub drafted_pct: f64,
    #[serde(default)]
    pub compared_pct: f64,
    pub byte_exact_rate_pct: f64,
    /// Unreadable log lines that were left out of every number above.
    #[serde(default)]
    pub skipped_lines: usize,
    pub tracked_bytes: u64,
    pub byte_exact_bytes: u64,
    /// Function sizes covered by each output kind. A combined output contributes to both.
    #[serde(default)]
    pub with_disassembly_bytes: u64,
    #[serde(default)]
    pub with_c_output_bytes: u64,
    pub by_cause: BTreeMap<String, usize>,
}

/// Fold an event stream into the current result per RVA and aggregate byte-match counts.
pub fn summarize_progress(events: &[ProgressEvent]) -> ProgressSummary {
    let mut ledger = ProgressLedger::default();
    for ev in events {
        ledger.record(ev.clone());
    }

    let mut s = ProgressSummary {
        total_events: events.len(),
        tracked_functions: ledger.len(),
        ..Default::default()
    };

    for (_, fp) in ledger.iter() {
        let Some(ev) = fp.current() else {
            continue;
        };
        let sz = u64::from(ev.size_bytes.or(fp.size_bytes).unwrap_or(0));
        s.tracked_bytes += sz;
        match ev.status {
            FinishStatus::ByteExact => {
                s.byte_exact += 1;
                s.byte_exact_bytes += sz;
            }
            FinishStatus::ByteExactAsm => {
                s.byte_exact_asm += 1;
                s.byte_exact_bytes += sz;
            }
            FinishStatus::NearMiss => s.near_miss += 1,
            FinishStatus::EquivNonmatching => s.equiv_nonmatching += 1,
            FinishStatus::Decompiled => s.decompiled += 1,
            FinishStatus::Disassembled => s.disassembled += 1,
            FinishStatus::InProgress => s.in_progress += 1,
            FinishStatus::BuildError => s.build_error += 1,
            FinishStatus::Failed => s.failed += 1,
            FinishStatus::Unstarted => s.unstarted += 1,
        }
        if ev.status.is_finished() {
            s.finished_functions += 1;
        }
        if fp.has_source {
            s.with_source += 1;
        }
        if fp.has_disassembly {
            s.with_disassembly += 1;
            s.with_disassembly_bytes += sz;
        }
        if fp.has_c_output {
            s.with_c_output += 1;
            s.with_c_output_bytes += sz;
        }
        match ev.status.byte_match() {
            Some(true) => s.match_checked += 1,
            Some(false) => {
                s.match_checked += 1;
                s.not_byte_exact += 1;
            }
            None => {}
        }
        if matches!(
            ev.status,
            FinishStatus::NearMiss
                | FinishStatus::EquivNonmatching
                | FinishStatus::BuildError
                | FinishStatus::Failed
        ) {
            if let Some(cause) = &ev.diff_cause {
                *s.by_cause.entry(cause.clone()).or_insert(0) += 1;
            }
        }
    }

    let exact_total = (s.byte_exact + s.byte_exact_asm) as u64;
    s.drafted_pct = percent(s.with_source as u64, s.tracked_functions as u64);
    s.compared_pct = percent(s.match_checked as u64, s.tracked_functions as u64);
    s.byte_exact_rate_pct = percent(exact_total, s.match_checked as u64);
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEST_SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_path(name: &str) -> PathBuf {
        let id = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "callscope_progress_{}_{}_{}_{}",
            std::process::id(),
            id,
            now_utc_iso().replace([':', '-'], ""),
            name
        ))
    }

    #[test]
    fn finish_status_aliases_and_byte_match_semantics() {
        assert_eq!(FinishStatus::parse("match").unwrap(), FinishStatus::ByteExact);
        assert_eq!(
            FinishStatus::parse("MATCH-ASM").unwrap(),
            FinishStatus::ByteExactAsm
        );
        assert_eq!(
            FinishStatus::parse("no match").unwrap(),
            FinishStatus::NearMiss
        );
        assert_eq!(
            FinishStatus::parse("does not build").unwrap(),
            FinishStatus::BuildError
        );
        assert_eq!(
            FinishStatus::parse("equiv").unwrap(),
            FinishStatus::EquivNonmatching
        );
        assert_eq!(FinishStatus::parse("ok").unwrap(), FinishStatus::Decompiled);
        assert_eq!(
            FinishStatus::parse("timed_out").unwrap(),
            FinishStatus::Failed
        );
        assert_eq!(FinishStatus::ByteExact.byte_match(), Some(true));
        assert_eq!(FinishStatus::ByteExactAsm.byte_match(), Some(true));
        assert_eq!(FinishStatus::NearMiss.byte_match(), Some(false));
        assert_eq!(FinishStatus::EquivNonmatching.byte_match(), Some(false));
        assert_eq!(FinishStatus::BuildError.byte_match(), Some(false));
        assert_eq!(FinishStatus::Failed.byte_match(), None);
        assert_eq!(FinishStatus::Decompiled.byte_match(), None);
        assert_eq!(FinishStatus::InProgress.byte_match(), None);
        assert_eq!(FinishStatus::Unstarted.byte_match(), None);
        assert!(FinishStatus::parse("bogus_status").is_err());
    }

    #[test]
    fn tailer_buffers_partial_lines_and_handles_truncation() {
        let path = temp_path("tail.jsonl");
        let mut tailer = ProgressTailer::new(&path);

        // Missing file returns empty without error.
        let (evs, reset) = tailer.poll().unwrap();
        assert!(evs.is_empty());
        assert!(!reset);

        let mut e1 = ProgressEvent::new(0x1000, FinishStatus::Decompiled);
        e1.size_bytes = Some(64);
        append_progress_event(&path, &e1).unwrap();

        let (evs, reset) = tailer.poll().unwrap();
        assert_eq!(evs.len(), 1);
        assert!(!reset);
        assert_eq!(evs[0].rva, 0x1000);
        assert_eq!(evs[0].byte_match, None);

        // Append half a JSON line (no newline yet) — must not consume until complete.
        let e2_full = format!(
            "{}\n",
            serde_json::to_string(&ProgressEvent::new(0x1100, FinishStatus::ByteExact)).unwrap()
        );
        let split = e2_full.len() / 2;
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&e2_full.as_bytes()[..split]).unwrap();
        }
        let (evs, reset) = tailer.poll().unwrap();
        assert!(evs.is_empty());
        assert!(!reset);

        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&e2_full.as_bytes()[split..]).unwrap();
        }
        let (evs, reset) = tailer.poll().unwrap();
        assert_eq!(evs.len(), 1);
        assert!(!reset);
        assert_eq!(evs[0].rva, 0x1100);
        assert_eq!(evs[0].byte_match, Some(true));

        // Truncate and write a smaller single event — tailer resets cleanly.
        let e3 = ProgressEvent::new(0x1200, FinishStatus::NearMiss);
        fs::write(&path, format!("{}\n", serde_json::to_string(&e3).unwrap())).unwrap();
        let (evs, reset) = tailer.poll().unwrap();
        assert!(reset);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].rva, 0x1200);
        assert_eq!(evs[0].byte_match, Some(false));

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn imports_all_three_c2scope_json_formats() {
        let base = 0x1_4000_0000u64;

        // 1. x64check.py single result object
        let x64 = r#"{
            "va": "0x140001050",
            "status": "no match",
            "differing_instructions": 3,
            "errors": ["12 bytes differ (first at +0x8)"]
        }"#;
        let evs = import_c2scope_json(x64, base, Some("19.29"), None).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].rva, 0x1050);
        assert_eq!(evs[0].status, FinishStatus::NearMiss);
        assert_eq!(evs[0].byte_match, Some(false));
        assert_eq!(evs[0].diff_insns, Some(3));
        assert_eq!(evs[0].diff_cause.as_deref(), Some("codegen_diff"));
        assert_eq!(evs[0].compiler.as_deref(), Some("19.29"));

        // 2. lbench64.py VA-keyed object
        let lb = r#"{
            "140001100": {"size": 48, "status": "match", "edits": 0, "shape": 0, "why": ""},
            "140001200": {"size": 120, "status": "does not build", "why": "error C2065: missing"}
        }"#;
        let evs = import_c2scope_json(lb, base, None, None).unwrap();
        assert_eq!(evs.len(), 2);
        assert_eq!(evs[0].rva, 0x1100);
        assert_eq!(evs[0].status, FinishStatus::ByteExact);
        assert_eq!(evs[0].matched_bytes, Some(48));
        assert_eq!(evs[1].rva, 0x1200);
        assert_eq!(evs[1].status, FinishStatus::BuildError);
        assert_eq!(evs[1].diff_cause.as_deref(), Some("build_error"));

        // 3. liftprogress.py now.json rows array
        let lp = r#"{"rows": [
            {"va": "0x140001300", "size": 96, "cpp": "MATCH-ASM", "verdict": "agrees"},
            {"va": "0x140001400", "size": 200, "cpp": "DIFF", "why": "register spill mismatch"},
            {"va": "0x140001500", "size": 112, "cpp": "DIFF", "verdict": "agrees", "why": "scheduling order"}
        ]}"#;
        let evs = import_c2scope_json(lp, base, None, None).unwrap();
        assert_eq!(evs.len(), 3);
        assert_eq!(evs[0].status, FinishStatus::ByteExactAsm);
        assert_eq!(evs[0].byte_match, Some(true));
        assert_eq!(evs[1].status, FinishStatus::NearMiss);
        assert_eq!(evs[1].diff_cause.as_deref(), Some("reg_alloc"));
        assert_eq!(evs[2].status, FinishStatus::EquivNonmatching);
        assert_eq!(evs[2].byte_match, Some(false));
        assert_eq!(evs[2].diff_cause.as_deref(), Some("scheduling"));
    }

    #[test]
    fn summarize_progress_uses_latest_event_per_rva() {
        let mut a1 = ProgressEvent::new(0x1000, FinishStatus::NearMiss);
        a1.size_bytes = Some(100);
        a1.diff_cause = Some("scheduling".to_string());
        let mut a2 = ProgressEvent::new(0x1000, FinishStatus::ByteExact);
        a2.size_bytes = Some(100);
        let mut b = ProgressEvent::new(0x1100, FinishStatus::NearMiss);
        b.size_bytes = Some(50);
        b.diff_cause = Some("reg_alloc".to_string());
        let mut c = ProgressEvent::new(0x1200, FinishStatus::Decompiled);
        c.size_bytes = Some(40);

        let s = summarize_progress(&[a1, a2, b, c]);
        assert_eq!(s.total_events, 4);
        assert_eq!(s.tracked_functions, 3);
        assert_eq!(s.finished_functions, 3);
        assert_eq!(s.byte_exact, 1);
        assert_eq!(s.near_miss, 1);
        assert_eq!(s.decompiled, 1);
        assert_eq!(s.match_checked, 2);
        assert_eq!(s.not_byte_exact, 1);
        assert!((s.byte_exact_rate_pct - 50.0).abs() < 1e-6);
        assert_eq!(s.tracked_bytes, 190);
        assert_eq!(s.byte_exact_bytes, 100);
        assert_eq!(s.by_cause.get("reg_alloc"), Some(&1));
        assert!(!s.by_cause.contains_key("scheduling"));
    }

    fn ev(rva: u32, status: FinishStatus) -> ProgressEvent {
        ProgressEvent::new(rva, status)
    }

    #[test]
    fn legacy_disassembly_is_distinct_from_untyped_drafts_and_asm_matches() {
        use FinishStatus::*;
        for token in ["disassembled", "disasm", "ASM", "assembly", "asm-only"] {
            assert_eq!(FinishStatus::parse(token).unwrap(), Disassembled);
        }
        assert_eq!(FinishStatus::parse("MATCH-ASM").unwrap(), ByteExactAsm);
        let (events, skipped) = parse_progress_jsonl(
            r#"{"rva":1,"status":"decompiled","tool":"callscope-disasm","byte_match":true}
{"rva":2,"status":"decompiled"}
{"rva":3,"status":"match-asm"}"#,
        );
        assert_eq!(skipped, 0);
        assert_eq!(events[0].status, Disassembled);
        assert_eq!(events[0].byte_match, None);
        assert!(events[0].asm_output);
        assert!(!events[0].status.has_source());
        assert_eq!(events[1].status, Decompiled);
        let generic = serde_json::to_value(&events[1]).unwrap();
        assert!(generic.get("asm_output").is_none() && generic.get("c_output").is_none());
        let s = summarize_progress(&events);
        assert_eq!((s.disassembled, s.decompiled, s.with_source), (1, 1, 2));
        assert_eq!((s.with_disassembly, s.with_c_output), (1, 0));
        assert_eq!((s.match_checked, s.byte_exact_asm), (1, 1));
    }

    #[test]
    fn output_coverage_counts_each_function_once_through_retries_and_checks() {
        let (events, skipped) = parse_progress_jsonl(
            r#"{"rva":1,"status":"asm","size_bytes":8}
{"rva":1,"status":"decompiled","asm_output":true,"c_output":true}
{"rva":1,"status":"byte_exact","size_bytes":12}
{"rva":1,"status":"failed"}
{"rva":2,"status":"failed","asm_output":true,"c_output":true,"size_bytes":5}
{"rva":3,"status":"decompiled","c_output":true,"size_bytes":7}
{"rva":3,"status":"in_progress"}
{"rva":4,"status":"near_miss","c_output":true,"size_bytes":9}"#,
        );
        assert_eq!(skipped, 0);
        assert!(events[1].asm_output && events[1].c_output);
        assert!(!events[4].c_output && events[7].c_output);
        let s = summarize_progress(&events);
        assert_eq!((s.tracked_functions, s.tracked_bytes), (4, 33));
        assert_eq!((s.with_disassembly, s.with_disassembly_bytes), (2, 17));
        assert_eq!((s.with_c_output, s.with_c_output_bytes), (3, 28));
        assert_eq!(
            (s.disassembled, s.decompiled, s.failed, s.in_progress),
            (0, 0, 1, 1)
        );
        assert_eq!(
            (s.with_source, s.match_checked, s.byte_exact_bytes),
            (3, 2, 12)
        );
    }

    #[test]
    fn retraction_clears_output_evidence_and_retries_keep_it_visible_to_comparison() {
        use FinishStatus::*;
        let mut ledger = ProgressLedger::default();
        let mut c = ev(1, Decompiled);
        c.c_output = true;
        ledger.record(c);
        ledger.record(ev(1, Failed));
        let mut generic = ProgressLedger::default();
        generic.record(ev(1, Decompiled));
        generic.record(ev(1, Failed));
        assert!(!ledger.get(1).unwrap().same_results(generic.get(1).unwrap()));
        let prior = generic.get(1).unwrap().clone();
        generic.record(ev(1, Disassembled));
        generic.record(ev(1, Failed));
        let before = generic.get(1).unwrap();
        assert!(!prior.same_results(before));
        assert!(before.has_disassembly && !before.has_c_output);

        ledger.record(ev(1, Disassembled));
        ledger.record(ev(1, ByteExact));
        let mut reset = ev(1, Unstarted);
        reset.asm_output = true;
        reset.c_output = true;
        ledger.record(reset);
        let fp = ledger.get(1).unwrap();
        assert!(!fp.has_source && !fp.has_disassembly && !fp.has_c_output);
        let current = fp.current().unwrap();
        assert_eq!(current.status, Unstarted);
        assert!(!current.asm_output && !current.c_output);
    }

    #[test]
    fn legacy_summary_defaults_to_no_explicit_output_coverage() {
        let mut old = serde_json::to_value(ProgressSummary::default()).unwrap();
        for key in [
            "disassembled",
            "with_disassembly",
            "with_disassembly_bytes",
            "with_c_output",
            "with_c_output_bytes",
        ] {
            old.as_object_mut().unwrap().remove(key);
        }
        let summary: ProgressSummary = serde_json::from_value(old).unwrap();
        assert_eq!(summary, ProgressSummary::default());
    }

    #[test]
    fn c2_verdicts_do_not_infer_c_output() {
        let rows = r#"[{"rva":1,"verdict":"agrees"},{"rva":2,"cpp":"DIFF","verdict":"agrees"}]"#;
        let events = import_c2scope_json(rows, 0, None, None).unwrap();
        let s = summarize_progress(&events);
        assert_eq!((s.decompiled, s.equiv_nonmatching), (1, 1));
        assert_eq!((s.with_c_output, s.with_disassembly), (0, 0));
    }

    #[test]
    fn a_draft_never_replaces_a_check_result() {
        use FinishStatus::*;
        for draft in [Decompiled, Disassembled, InProgress, Failed] {
            let s = summarize_progress(&[ev(0x1000, ByteExact), ev(0x1000, draft)]);
            assert_eq!((s.byte_exact, s.match_checked), (1, 1), "{draft} erased a match");
            assert_eq!((s.decompiled, s.in_progress, s.failed), (0, 0, 0));
            assert_eq!((s.total_events, s.tracked_functions), (2, 1));
        }
        // A newer check still counts, also after a draft.
        let s = summarize_progress(&[ev(1, ByteExact), ev(1, Decompiled), ev(1, NearMiss)]);
        assert_eq!((s.byte_exact, s.near_miss), (0, 1));
        // `unstarted` takes a wrongly logged result back.
        let s = summarize_progress(&[ev(1, ByteExact), ev(1, Unstarted)]);
        assert_eq!((s.byte_exact, s.unstarted), (0, 1));
    }

    #[test]
    fn a_failed_tool_does_not_lower_the_exact_rate() {
        let mut events = Vec::new();
        for i in 0..10 {
            events.push(ev(i, FinishStatus::ByteExact));
            events.push(ev(100 + i, FinishStatus::Failed));
        }
        let s = summarize_progress(&events);
        assert_eq!((s.match_checked, s.not_byte_exact, s.failed), (10, 0, 10));
        assert!((s.byte_exact_rate_pct - 100.0).abs() < 1e-9);
        // A draft that does not build was checked, and does count.
        events.push(ev(200, FinishStatus::BuildError));
        let s = summarize_progress(&events);
        assert_eq!((s.match_checked, s.not_byte_exact), (11, 1));
    }

    #[test]
    fn a_row_cannot_contradict_its_own_status() {
        for (status, claimed, expected) in [
            ("near_miss", "true", Some(false)),
            ("byte_exact", "false", Some(true)),
            ("decompiled", "true", None),
            ("failed", "false", None),
        ] {
            let row = format!(r#"{{"rva":"0x10","status":"{status}","byte_match":{claimed}}}"#);
            let e: ProgressEvent = serde_json::from_str(&row).unwrap();
            assert_eq!(e.normalize().byte_match, expected, "{status}");
        }
    }

    #[test]
    fn append_after_an_unfinished_line_keeps_both_rows() {
        let path = temp_path("noeol.jsonl");
        let first = serde_json::to_string(&ev(0x1000, FinishStatus::ByteExact)).unwrap();
        fs::write(&path, &first).unwrap();
        append_progress_event(&path, &ev(0x1100, FinishStatus::NearMiss)).unwrap();
        append_progress_event(&path, &ev(0x1200, FinishStatus::NearMiss)).unwrap();

        let (events, _) = ProgressTailer::new(&path).poll().unwrap();
        let rvas: Vec<u32> = events.iter().map(|e| e.rva).collect();
        assert_eq!(rvas, [0x1000, 0x1100, 0x1200]);
        // No blank lines were added where none were needed.
        assert_eq!(fs::read_to_string(&path).unwrap().lines().count(), 3);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn a_later_row_without_a_size_keeps_the_known_one() {
        let mut first = ev(0x1000, FinishStatus::NearMiss);
        first.size_bytes = Some(100);
        let s = summarize_progress(&[first, ev(0x1000, FinishStatus::ByteExact)]);
        assert_eq!((s.tracked_bytes, s.byte_exact_bytes), (100, 100));
    }

    #[test]
    fn summary_reports_three_separate_shares() {
        use FinishStatus::*;
        let s = summarize_progress(&[
            ev(1, ByteExact),
            ev(2, NearMiss),
            ev(3, Decompiled),
            ev(4, Failed),
        ]);
        assert_eq!((s.with_source, s.match_checked), (3, 2));
        let retried = summarize_progress(&[ev(1, Decompiled), ev(1, Failed)]);
        assert_eq!((retried.with_source, retried.failed), (1, 1), "the source is still there");
        assert_eq!((s.drafted_pct, s.compared_pct, s.byte_exact_rate_pct), (75.0, 50.0, 50.0));
    }

    #[test]
    fn the_winner_between_log_and_c2_file_is_fixed() {
        use FinishStatus::*;
        let winner = |log: &[FinishStatus], c2: &[FinishStatus]| {
            let fold = |list: &[FinishStatus]| {
                let mut ledger = ProgressLedger::default();
                list.iter().for_each(|s| ledger.record(ev(7, *s)));
                ledger
            };
            let (log, c2) = (fold(log), fold(c2));
            current_result(log.get(7), c2.get(7)).map(|e| e.status)
        };
        assert_eq!(winner(&[NearMiss], &[ByteExact]), Some(ByteExact));
        assert_eq!(winner(&[ByteExact], &[NearMiss]), Some(NearMiss));
        assert_eq!(winner(&[ByteExact], &[Failed]), Some(ByteExact));
        assert_eq!(winner(&[Decompiled], &[NearMiss]), Some(NearMiss));
        assert_eq!(winner(&[InProgress], &[Failed]), Some(Failed));
        assert_eq!(winner(&[Decompiled], &[]), Some(Decompiled));
        assert_eq!(winner(&[Decompiled], &[Unstarted]), Some(Decompiled));
        assert_eq!(winner(&[Unstarted], &[Decompiled]), Some(Decompiled));
        assert_eq!(winner(&[], &[]), None);
    }

    #[cfg(windows)]
    #[test]
    fn a_reset_is_not_forgotten_while_the_log_is_locked() {
        use std::os::windows::fs::OpenOptionsExt as _;
        let path = temp_path("locked.jsonl");
        for rva in 0..5 {
            append_progress_event(&path, &ev(rva, FinishStatus::ByteExact)).unwrap();
        }
        let mut tailer = ProgressTailer::new(&path);
        assert_eq!(tailer.poll().unwrap().0.len(), 5);

        let row = serde_json::to_string(&ev(9, FinishStatus::NearMiss)).unwrap();
        let mut writer = OpenOptions::new()
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(&path)
            .unwrap();
        writer.write_all(format!("{row}\n").as_bytes()).unwrap();
        writer.sync_all().unwrap();
        assert!(tailer.poll().is_err(), "the writer still holds the file");
        drop(writer);

        let (events, was_reset) = tailer.poll().unwrap();
        assert!(was_reset, "old results would stay on the page");
        assert_eq!(events.len(), 1);
        let _ = fs::remove_file(&path);
    }

    #[test]
    fn only_known_cause_words_are_shareable() {
        assert_eq!(shareable_cause("reg_alloc"), "reg_alloc");
        assert_eq!(shareable_cause("icf_source_failed"), "icf_source_failed");
        assert_eq!(shareable_cause("MyClass::Update in Some.exe"), "other");
        assert_eq!(shareable_cause("some_name"), "other");
    }

    #[test]
    fn bom_handling_utf8_and_utf16_across_jsonl_tailer_and_c2() {
        // 1. parse_progress_jsonl with UTF-8 BOM.
        let jsonl = "\u{FEFF}{\"rva\":\"0x1000\",\"status\":\"byte_exact\"}\n";
        let (evs, skipped) = parse_progress_jsonl(jsonl);
        assert_eq!((evs.len(), skipped), (1, 0));
        assert_eq!(evs[0].rva, 0x1000);
        assert_eq!(evs[0].status, FinishStatus::ByteExact);

        // 2. read_all_progress_events & ProgressTailer::poll with UTF-8 BOM (both with & without \n).
        let bom_path = temp_path("utf8_bom.jsonl");
        let mut raw = vec![0xEF, 0xBB, 0xBF];
        raw.extend_from_slice(br#"{"rva":"0x1100","status":"near_miss"}"#);
        fs::write(&bom_path, &raw).unwrap();

        let (all_evs, all_skipped) = read_all_progress_events(&bom_path).unwrap();
        assert_eq!((all_evs.len(), all_skipped), (1, 0));
        assert_eq!(all_evs[0].rva, 0x1100);

        let mut tailer = ProgressTailer::new(&bom_path);
        let (polled, reset) = tailer.poll().unwrap();
        assert!(!reset);
        assert_eq!(polled.len(), 1);
        assert_eq!(polled[0].rva, 0x1100);

        // Same with trailing newline.
        raw.push(b'\n');
        fs::write(&bom_path, &raw).unwrap();
        let mut tailer2 = ProgressTailer::new(&bom_path);
        let (polled2, _) = tailer2.poll().unwrap();
        assert_eq!(polled2.len(), 1);
        assert_eq!(polled2[0].rva, 0x1100);
        let _ = fs::remove_file(&bom_path);

        // 3. import_c2scope_json & import_c2scope_json_detailed with UTF-8 BOM.
        let c2_bom = "\u{FEFF}{\"va\":\"0x140001200\",\"status\":\"match\"}";
        let (c2_evs, c2_skipped) =
            import_c2scope_json_detailed(c2_bom, 0x1_4000_0000, None, None).unwrap();
        assert_eq!((c2_evs.len(), c2_skipped), (1, 0));
        assert_eq!(c2_evs[0].rva, 0x1200);
        assert_eq!(
            import_c2scope_json(c2_bom, 0x1_4000_0000, None, None)
                .unwrap()
                .len(),
            1
        );

        // 4. UTF-16LE and UTF-16BE BOMs fail cleanly with an actionable error.
        let utf16le_path = temp_path("utf16le.jsonl");
        fs::write(&utf16le_path, [0xFF, 0xFE, b'{', 0x00, b'}', 0x00]).unwrap();
        let err_read = read_all_progress_events(&utf16le_path).unwrap_err().to_string();
        assert!(err_read.contains("UTF-16LE"), "{err_read}");
        let err_tail = ProgressTailer::new(&utf16le_path).poll().unwrap_err().to_string();
        assert!(err_tail.contains("UTF-16LE"), "{err_tail}");
        let _ = fs::remove_file(&utf16le_path);

        let err_be = decode_utf8_no_bom(&[0xFE, 0xFF, 0x00, b'{']).unwrap_err().to_string();
        assert!(err_be.contains("UTF-16BE"), "{err_be}");
        assert_eq!(decode_utf8_no_bom(&[0xEF, 0xBB, 0xBF, b'o', b'k']).unwrap(), "ok");
    }

    #[test]
    fn tailer_detects_equal_size_and_larger_replacements() {
        let path = temp_path("replace.jsonl");
        let mut tailer = ProgressTailer::new(&path);

        let line_a = "{\"rva\":\"0x1000\",\"status\":\"near_miss\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}\n";
        let line_b = "{\"rva\":\"0x2000\",\"status\":\"near_miss\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}\n";
        assert_eq!(line_a.len(), line_b.len());

        fs::write(&path, line_a).unwrap();
        let (evs, reset) = tailer.poll().unwrap();
        assert!(!reset);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].rva, 0x1000);

        // Equal-size replacement must trigger reset and emit new content.
        fs::write(&path, line_b).unwrap();
        let (evs, reset) = tailer.poll().unwrap();
        assert!(reset, "equal-size replacement must reset tailer");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].rva, 0x2000);

        // Larger replacement with different prefix must trigger reset and read from offset 0.
        let larger = format!(
            "{}{}",
            "{\"rva\":\"0x3000\",\"status\":\"byte_exact\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}\n",
            "{\"rva\":\"0x3100\",\"status\":\"decompiled\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}\n",
        );
        assert!(larger.len() > line_b.len());
        fs::write(&path, &larger).unwrap();
        let (evs, reset) = tailer.poll().unwrap();
        assert!(reset, "larger replacement must reset tailer");
        let rvas: Vec<u32> = evs.iter().map(|e| e.rva).collect();
        assert_eq!(rvas, [0x3000, 0x3100]);

        // Larger replacement where the first >256 bytes match, but bytes near the old offset differ
        // (exercises tail_anchor detection).
        let mut shared_prefix = String::new();
        for i in 0..5u32 {
            shared_prefix.push_str(&format!(
                "{{\"rva\":\"0x{:04x}\",\"status\":\"byte_exact\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}}\n",
                0x4000 + i
            ));
        }
        assert!(shared_prefix.len() > TAILER_ANCHOR_BYTES);
        let tail_v1 = "{\"rva\":\"0x5000\",\"status\":\"near_miss\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}\n";
        let tail_v2 = "{\"rva\":\"0x6000\",\"status\":\"byte_exact\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}\n{\"rva\":\"0x6100\",\"status\":\"byte_exact\",\"timestamp_utc\":\"2026-01-01T00:00:00Z\"}\n";
        fs::write(&path, format!("{shared_prefix}{tail_v1}")).unwrap();
        let (evs, reset) = tailer.poll().unwrap();
        assert!(reset);
        assert_eq!(evs.len(), 6);

        fs::write(&path, format!("{shared_prefix}{tail_v2}")).unwrap();
        let (evs, reset) = tailer.poll().unwrap();
        assert!(reset, "same-prefix changed-tail replacement must reset tailer");
        assert_eq!(evs.len(), 7);
        assert_eq!(evs[5].rva, 0x6000);
        assert_eq!(evs[6].rva, 0x6100);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn tailer_accepts_complete_trailing_line_without_newline_and_buffers_partial() {
        let path = temp_path("trailing_no_nl.jsonl");
        let mut tailer = ProgressTailer::new(&path);

        // Complete JSON event with no trailing '\n' is emitted immediately.
        let r1 = serde_json::to_string(&ev(0x1000, FinishStatus::Decompiled)).unwrap();
        fs::write(&path, &r1).unwrap();
        let (evs, reset) = tailer.poll().unwrap();
        assert!(!reset);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].rva, 0x1000);

        // Second poll with no changes emits nothing and does not duplicate.
        let (evs, reset) = tailer.poll().unwrap();
        assert!(!reset);
        assert!(evs.is_empty());

        // Appending '\n' + second complete event without '\n' emits only the new event.
        let r2 = serde_json::to_string(&ev(0x1100, FinishStatus::ByteExact)).unwrap();
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(format!("\n{r2}").as_bytes()).unwrap();
        }
        let (evs, reset) = tailer.poll().unwrap();
        assert!(!reset);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].rva, 0x1100);

        // Appending '\n' + partial third line leaves the partial line buffered until finished.
        let r3 = serde_json::to_string(&ev(0x1200, FinishStatus::NearMiss)).unwrap();
        let mid = r3.len() / 2;
        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(b"\n").unwrap();
            f.write_all(&r3.as_bytes()[..mid]).unwrap();
        }
        let (evs, reset) = tailer.poll().unwrap();
        assert!(!reset);
        assert!(evs.is_empty());

        {
            let mut f = OpenOptions::new().append(true).open(&path).unwrap();
            f.write_all(&r3.as_bytes()[mid..]).unwrap();
        }
        let (evs, reset) = tailer.poll().unwrap();
        assert!(!reset);
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].rva, 0x1200);

        let _ = fs::remove_file(&path);
    }

    #[test]
    fn c2_explicit_rva_is_never_rebased_or_truncated() {
        let base = 0x40_0000;
        for payload in [
            r#"{"rva":"401000","status":"MATCH"}"#,
            r#"[{"rva":4198400,"status":"MATCH"}]"#,
            r#"{"rows":[{"rva":"0x401000","status":"MATCH"}]}"#,
        ] {
            let events = import_c2scope_json(payload, base, None, None).unwrap();
            assert_eq!(events[0].rva, 0x40_1000, "{payload}");
        }
        let mixed = r#"{"image_base":"400000","rows":[
            {"rva":"401000","status":"MATCH"},
            {"va":"401000","status":"DIFF"}
        ]}"#;
        let events = import_c2scope_json(mixed, 0, None, None).unwrap();
        assert_eq!(summarize_progress(&events).tracked_functions, 2);
        assert_eq!(events[0].rva, 0x1000);
        assert_eq!(events[1].rva, 0x40_1000);
        let oversized = r#"{"rva":"100001000","status":"MATCH"}"#;
        assert!(import_c2scope_json(oversized, base, None, None).is_err());
    }

    #[test]
    fn c2_null_metadata_does_not_hide_a_valid_result() {
        let base = 0x40_0000;
        for (payload, expected) in [
            (r#"{"rva":null,"va":"401000","cpp":"MATCH-ASM"}"#, FinishStatus::ByteExactAsm),
            (r#"{"rows":null,"va":"401000","cpp":"NOCOMPILE"}"#, FinishStatus::BuildError),
            (r#"{"c2":null,"401000":{"status":"MATCH"}}"#, FinishStatus::ByteExact),
        ] {
            let events = import_c2scope_json(payload, base, None, None).unwrap();
            assert_eq!((events[0].rva, events[0].status), (0x1000, expected), "{payload}");
        }
        assert!(import_c2scope_json(r#"{"rows":null}"#, base, None, None).is_err());
    }

    #[test]
    fn c2_address_rows_without_results_are_not_empty_reports() {
        for payload in [
            r#"{"1000":{"size":4}}"#,
            r#"{"rows":{"1000":{"size":4}}}"#,
            r#"{"1000":null}"#,
            r#"{"rows":{"1000":null}}"#,
            r#"{"rva":"1000","size":4}"#,
        ] {
            assert!(import_c2scope_json(payload, 0, None, None).is_err(), "{payload}");
        }
        let mixed = r#"{"meta":{"size":4},"1000":{"size":4},"2000":{"status":"MATCH"}}"#;
        let (events, skipped) = import_c2scope_json_detailed(mixed, 0, None, None).unwrap();
        assert_eq!((events.len(), events[0].rva, skipped), (1, 0x2000, 1));
        let metadata = r#"{"image_base":"400000","c2":"19.29","meta":{"size":4}}"#;
        assert_eq!(
            import_c2scope_json_detailed(metadata, 0, None, None).unwrap(),
            (Vec::new(), 0)
        );
        let address = r#"{"c2":{"status":"MATCH"}}"#;
        let events = import_c2scope_json(address, 0, None, None).unwrap();
        assert_eq!(events[0].rva, 0xc2);
    }

    #[test]
    fn c2_agreement_applies_to_all_near_miss_aliases() {
        for field in ["cpp", "status", "stage"] {
            for token in ["DIFF", "DIFFERS", "near_miss", "no match"] {
                let payload = format!(
                    r#"{{"rva":"1000","{field}":"{token}","verdict":"agrees"}}"#
                );
                let events = import_c2scope_json(&payload, 0, None, None).unwrap();
                assert_eq!(events[0].status, FinishStatus::EquivNonmatching, "{payload}");
                assert_eq!(events[0].byte_match, Some(false));
            }
        }
    }

    #[test]
    fn import_c2scope_json_detailed_handles_verdicts_unknowns_empty_and_image_base() {
        let base = 0x1_4000_0000u64;

        // 1. Verdict-only "agrees" across all 3 shapes -> Decompiled (no bytes compared).
        for payload in [
            r#"{"va":"0x140001000","verdict":"agrees"}"#,
            r#"{"rows":[{"va":"0x140001000","verdict":"agrees"}]}"#,
            r#"{"140001000":{"verdict":"agrees"}}"#,
        ] {
            let (evs, skipped) = import_c2scope_json_detailed(payload, base, None, None).unwrap();
            assert_eq!((evs.len(), skipped), (1, 0), "{payload}");
            assert_eq!(evs[0].rva, 0x1000);
            assert_eq!(evs[0].status, FinishStatus::Decompiled);
            assert_eq!(evs[0].byte_match, None);
        }

        // 2. status="diff" + verdict="agrees" -> EquivNonmatching.
        let diff_agrees = r#"{"va":"0x140001050","status":"diff","verdict":"agrees"}"#;
        let (evs, skipped) = import_c2scope_json_detailed(diff_agrees, base, None, None).unwrap();
        assert_eq!((evs.len(), skipped), (1, 0));
        assert_eq!(evs[0].status, FinishStatus::EquivNonmatching);

        // 3. Unknown cpp/status row is skipped and counted (not coerced to Failed).
        let mixed = r#"{"rows":[
            {"va":"0x140001100","cpp":"MATCH"},
            {"va":"0x140001200","cpp":"UNKNOWN_FUTURE_TOKEN"}
        ]}"#;
        let (evs, skipped) = import_c2scope_json_detailed(mixed, base, None, None).unwrap();
        assert_eq!((evs.len(), skipped), (1, 1));
        assert_eq!(evs[0].rva, 0x1100);
        assert_eq!(evs[0].status, FinishStatus::ByteExact);

        // 4. All-unknown candidate rows fail with an error.
        let all_bad = r#"{"rows":[{"va":"0x140001200","cpp":"UNKNOWN_FUTURE_TOKEN"}]}"#;
        assert!(import_c2scope_json_detailed(all_bad, base, None, None).is_err());

        // 5. Empty inputs succeed with 0 events and 0 skipped.
        for empty in ["", "[]", "{}", r#"{"rows":[]}"#, r#"{"rows":{}}"#] {
            let (evs, skipped) = import_c2scope_json_detailed(empty, base, None, None).unwrap();
            assert_eq!((evs.len(), skipped), (0, 0), "{empty}");
        }

        // 6. Top-level "image_base" used when caller passes 0; 64-bit VA without image_base errors.
        let with_base = r#"{"image_base":"0x140000000","rows":[{"va":"0x140001300","cpp":"MATCH"}]}"#;
        let (evs, skipped) = import_c2scope_json_detailed(with_base, 0, None, None).unwrap();
        assert_eq!((evs.len(), skipped), (1, 0));
        assert_eq!(evs[0].rva, 0x1300);

        let no_base = r#"{"rows":[{"va":"0x140001300","cpp":"MATCH"}]}"#;
        let err = import_c2scope_json_detailed(no_base, 0, None, None)
            .unwrap_err()
            .to_string();
        assert!(err.contains("image_base"), "{err}");
    }

    #[test]
    fn infer_cause_for_status_word_boundaries_priority_and_clean_room() {
        use FinishStatus::*;

        assert_eq!(
            infer_cause_for_status(NearMiss, "compiler picked another register"),
            Some("reg_alloc")
        );
        assert_ne!(
            infer_cause_for_status(NearMiss, "border case"),
            Some("scheduling")
        );
        assert_eq!(infer_cause_for_status(EquivNonmatching, "border case"), None);
        assert_eq!(
            infer_cause_for_status(NearMiss, "instruction reorder"),
            Some("scheduling")
        );
        assert_eq!(
            infer_cause_for_status(NearMiss, "reordered loads"),
            Some("scheduling")
        );
        assert_eq!(
            infer_cause_for_status(NearMiss, "reordering pass"),
            Some("scheduling")
        );
        assert_ne!(
            infer_cause_for_status(NearMiss, "regression in loop"),
            Some("reg_alloc")
        );
        assert_ne!(
            infer_cause_for_status(NearMiss, "vtable slot mismatch"),
            Some("stack_frame")
        );
        assert_ne!(
            infer_cause_for_status(NearMiss, r"C:\src\foo.cpp(12): misc"),
            Some("c")
        );
        assert_eq!(
            infer_cause_for_status(EquivNonmatching, r"C:\src\foo.cpp(12): misc"),
            None
        );

        // No raw prefix reflection or leakage of symbol/binary names.
        for status in [NearMiss, EquivNonmatching, BuildError, Failed] {
            if let Some(cause) =
                infer_cause_for_status(status, "MyClass::Update in SomeGame.exe: mismatch")
            {
                assert!(
                    KNOWN_DIFF_CAUSES.contains(&cause),
                    "cause `{cause}` must be in KNOWN_DIFF_CAUSES"
                );
                assert!(!cause.contains("myclass") && !cause.contains("somegame"));
            }
        }

        // ByteExact / ByteExactAsm never get a failure/diff cause.
        assert_eq!(
            infer_cause_for_status(ByteExact, "compiled cleanly, 0 warnings"),
            None
        );
        assert_eq!(
            infer_cause_for_status(ByteExactAsm, "error C2065: ignore"),
            None
        );

        // Timeout takes priority over build_error / generic keywords.
        assert_eq!(
            infer_cause_for_status(BuildError, "timed out while compiling"),
            Some("timeout")
        );
        assert_eq!(
            infer_cause_for_status(Failed, "timeout during syntax error"),
            Some("timeout")
        );

        // Real MSVC compiler/linker errors still classify as build_error.
        assert_eq!(
            infer_cause_for_status(NearMiss, "error C2065: undeclared identifier"),
            Some("build_error")
        );
        assert_eq!(
            infer_cause_for_status(NearMiss, "LNK2019: unresolved external symbol"),
            Some("build_error")
        );
    }

    #[test]
    fn write_batch_and_metadata_carry_forward_ignore_zero_and_blank() {
        let path = temp_path("batch.jsonl");
        let first = serde_json::to_string(&ev(0x1000, FinishStatus::Decompiled)).unwrap();
        fs::write(&path, &first).unwrap();

        let sha64 = "a".repeat(64);
        let batch: Vec<ProgressEvent> = (1..=50u32)
            .map(|i| {
                let mut e = ev(0x1000 + i * 0x10, FinishStatus::ByteExact);
                e.pe_sha256 = Some(sha64.clone());
                e.compiler_flags = Some("/O2 /Ob2".to_string());
                e.source_fingerprint = Some("src-v1".to_string());
                e
            })
            .collect();
        let mut writer = ProgressLogWriter::open(&path).unwrap();
        let written = writer.write_batch(&batch).unwrap();
        assert_eq!(written, 50);

        let (all, skipped) = read_all_progress_events(&path).unwrap();
        assert_eq!((all.len(), skipped), (51, 0));
        assert_eq!(all[1].pe_sha256.as_deref(), Some(sha64.as_str()));
        assert_eq!(all[1].compiler_flags.as_deref(), Some("/O2 /Ob2"));
        assert_eq!(all[1].source_fingerprint.as_deref(), Some("src-v1"));
        let _ = fs::remove_file(&path);

        // ProgressLedger::record normalizes contradictory byte_match and preserves metadata
        // against Some(0) size and blank name/class, recomputing matched_bytes.
        let mut ledger = ProgressLedger::default();
        let mut first_ev = ev(0x2000, FinishStatus::NearMiss);
        first_ev.byte_match = Some(true); // contradictory — must be normalized to Some(false)
        first_ev.size_bytes = Some(128);
        first_ev.name = Some("Actor::Tick".to_string());
        first_ev.class_name = Some("Actor".to_string());
        ledger.record(first_ev);
        assert_eq!(ledger.get(0x2000).unwrap().current().unwrap().byte_match, Some(false));

        let mut sparse_near = ev(0x2000, FinishStatus::NearMiss);
        sparse_near.size_bytes = Some(0);
        sparse_near.diff_bytes = Some(12);
        sparse_near.name = Some("   ".to_string());
        sparse_near.class_name = Some(String::new());
        ledger.record(sparse_near);
        let fp = ledger.get(0x2000).unwrap();
        assert_eq!(fp.size_bytes, Some(128));
        assert_eq!(fp.name.as_deref(), Some("Actor::Tick"));
        assert_eq!(fp.class_name.as_deref(), Some("Actor"));
        assert_eq!(fp.current().unwrap().matched_bytes, Some(116));

        let mut sparse_exact = ev(0x2000, FinishStatus::ByteExact);
        sparse_exact.size_bytes = Some(0);
        ledger.record(sparse_exact);
        let fp = ledger.get(0x2000).unwrap();
        assert_eq!(fp.size_bytes, Some(128));
        assert_eq!(fp.current().unwrap().matched_bytes, Some(128));
    }
}
