//! Clean-room live mapping & decompilation progress ledger (`callscope.progress.v1`).
//!
//! Stores append-only JSONL progress events recording how each function finished
//! (byte-for-byte exact, near miss, semantically equivalent non-matching, decompiled draft,
//! build error, failed, or in progress), plus an incremental Windows-safe file tailer and
//! importer for `c2scope` JSON result files (`x64check.py`, `lbench64.py`, `liftprogress.py`).
//! Never stores game bytes, disassembly, or decompiled C source.
//!
//! # Which result wins
//!
//! [`FunctionProgress`] and [`current_result`] hold the one rule shared by `progress summary`,
//! the live page and the offline snapshot:
//! - A *check* result (byte-exact, near miss, equivalent, build error) is never replaced by a
//!   *draft* event (decompiled, in progress, tool failed). The draft stays in the history.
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
    /// Decompiled/disassembled draft produced; byte-for-byte check not run yet.
    Decompiled,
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
            // A tool that failed never compared any bytes.
            Self::Decompiled | Self::InProgress | Self::Failed | Self::Unstarted => None,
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
            "decompiled" | "ok" | "draft" | "deduped_icf" | "disassembled" | "lifted" => {
                Ok(Self::Decompiled)
            }
            "in_progress" | "working" | "running" | "pending" | "active" => Ok(Self::InProgress),
            "build_error" | "does_not_build" | "nocompile" | "compile_error" | "build_fail" => {
                Ok(Self::BuildError)
            }
            "failed" | "fail" | "error" | "lift" | "nolift" | "refused" | "timed_out"
            | "timeout" | "crashed" | "crash" => Ok(Self::Failed),
            "unstarted" | "todo" | "untested" | "none" => Ok(Self::Unstarted),
            other => Err(DbError::Message(format!(
                "invalid finish status `{other}` (expected: byte_exact, byte_exact_asm, near_miss, equiv_nonmatching, decompiled, in_progress, build_error, failed, unstarted)"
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
        // The status is the only source of truth, so a row can never contradict itself.
        self.byte_match = self.status.byte_match();
        if self.timestamp_utc.trim().is_empty() {
            self.timestamp_utc = now_utc_iso();
        }
        if self.matched_bytes.is_none() {
            if let Some(sz) = self.size_bytes {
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
    /// Everything goes out in one write, so that parallel writers cannot split each other's rows.
    pub fn append(&mut self, event: &ProgressEvent) -> Result<(), DbError> {
        let row = serde_json::to_string(&event.clone().normalize())?;
        self.write_row(&row).map_err(|source| DbError::Io {
            path: self.path.clone(),
            source,
        })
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

/// Parse JSONL events, ignoring blank lines and comment lines (`#`).
///
/// Returns the events and the number of unreadable lines that were skipped.
pub fn parse_progress_jsonl(text: &str) -> (Vec<ProgressEvent>, usize) {
    let mut events = Vec::new();
    let mut skipped = 0usize;
    for raw in text.lines() {
        let trimmed = raw.trim();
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
    Ok(parse_progress_jsonl(&String::from_utf8_lossy(&bytes)))
}

/// Incremental JSONL tailer that re-opens and closes the file on each poll for Windows safety.
///
/// Leaves any trailing incomplete line (without `\n`) buffered in the file until the writer
/// completes it, and resets automatically if the file is truncated or replaced with a smaller file.
#[derive(Debug, Clone)]
pub struct ProgressTailer {
    path: PathBuf,
    offset: u64,
}

impl ProgressTailer {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self {
            path: path.into(),
            offset: 0,
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn offset(&self) -> u64 {
        self.offset
    }

    /// Poll for newly appended complete JSONL lines. Returns `(events, was_reset)`.
    pub fn poll(&mut self) -> Result<(Vec<ProgressEvent>, bool), DbError> {
        let meta = match fs::metadata(&self.path) {
            Ok(m) => m,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let was_reset = self.offset > 0;
                self.offset = 0;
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
        let len = meta.len();
        let was_reset = len < self.offset;
        let start = if was_reset { 0 } else { self.offset };
        if len == start {
            self.offset = start;
            return Ok((Vec::new(), was_reset));
        }

        let mut file = File::open(&self.path).map_err(|source| DbError::Io {
            path: self.path.clone(),
            source,
        })?;
        file.seek(SeekFrom::Start(start))
            .map_err(|source| DbError::Io {
                path: self.path.clone(),
                source,
            })?;
        let mut buf = Vec::new();
        file.read_to_end(&mut buf).map_err(|source| DbError::Io {
            path: self.path.clone(),
            source,
        })?;
        drop(file);

        let Some(last_nl) = buf.iter().rposition(|&b| b == b'\n') else {
            // Trailing line is not yet terminated by '\n'; wait for next poll.
            self.offset = start;
            return Ok((Vec::new(), was_reset));
        };
        let complete = &buf[..=last_nl];
        let text = String::from_utf8_lossy(complete);
        // Malformed lines are skipped during live tailing instead of killing the viewer.
        let (events, _skipped) = parse_progress_jsonl(&text);
        self.offset = start.saturating_add(complete.len() as u64);
        Ok((events, was_reset))
    }
}

/// Normalize a VA or RVA from `c2scope` JSON output using `image_base`.
fn va_to_rva(va_or_rva: u64, image_base: u64) -> Result<u32, DbError> {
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

fn infer_cause(why: Option<&str>, status: FinishStatus) -> Option<String> {
    if let Some(w) = why {
        let low = w.to_ascii_lowercase();
        if low.contains("warning") || low.contains("compile") || low.contains("syntax") || low.contains("error c") {
            return Some("build_error".to_string());
        }
        if low.contains("sched") || low.contains("order") {
            return Some("scheduling".to_string());
        }
        if low.contains("reg") || low.contains("xmm") || low.contains("spill") {
            return Some("reg_alloc".to_string());
        }
        if low.contains("stack") || low.contains("frame") || low.contains("slot") {
            return Some("stack_frame".to_string());
        }
        if low.contains("inline") {
            return Some("inlining".to_string());
        }
        if low.contains("switch") || low.contains("jump table") {
            return Some("switch_table".to_string());
        }
        if low.contains("bytes differ") || low.contains("differing") {
            return Some("codegen_diff".to_string());
        }
        if low.contains("unsupported") || low.contains("refused") {
            return Some("unsupported_op".to_string());
        }
        if low.contains("timeout") || low.contains("timed out") {
            return Some("timeout".to_string());
        }
        if let Some((prefix, _)) = w.split_once(':') {
            let p = prefix.trim();
            if !p.is_empty() && p.len() <= 32 {
                return Some(p.to_ascii_lowercase().replace(' ', "_"));
            }
        }
    }
    match status {
        FinishStatus::BuildError => Some("build_error".to_string()),
        FinishStatus::Failed => Some("failed".to_string()),
        FinishStatus::NearMiss => Some("codegen_diff".to_string()),
        _ => None,
    }
}

fn build_c2_row_event(
    addr: u64,
    obj: &serde_json::Map<String, Value>,
    image_base: u64,
    default_compiler: Option<&str>,
    default_tool: Option<&str>,
) -> Result<ProgressEvent, DbError> {
    let rva = va_to_rva(addr, image_base)?;
    let verdict_raw = json_str(obj.get("verdict"));
    let status = if let Some(cpp) = json_str(obj.get("cpp")) {
        match cpp.to_ascii_uppercase().as_str() {
            "MATCH" => FinishStatus::ByteExact,
            "MATCH-ASM" => FinishStatus::ByteExactAsm,
            "DIFF" => {
                if verdict_raw
                    .as_deref()
                    .is_some_and(|v| v.eq_ignore_ascii_case("agrees"))
                {
                    FinishStatus::EquivNonmatching
                } else {
                    FinishStatus::NearMiss
                }
            }
            "NOCOMPILE" => FinishStatus::BuildError,
            _ => FinishStatus::parse(&cpp).unwrap_or(FinishStatus::Failed),
        }
    } else if let Some(st) = json_str(obj.get("status")) {
        FinishStatus::parse(&st)?
    } else if let Some(stage) = json_str(obj.get("stage")) {
        FinishStatus::parse(&stage)?
    } else if let Some(verdict) = verdict_raw {
        FinishStatus::parse(&verdict)?
    } else {
        return Err(DbError::Message(format!(
            "c2scope entry at 0x{addr:x} missing `status`, `cpp`, `stage`, or `verdict`"
        )));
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
            .and_then(|arr| arr.first())
            .and_then(|v| v.as_str())
            .map(ToOwned::to_owned)
    });
    if let Some(w) = &why {
        ev.note = Some(w.chars().take(240).collect());
    }
    ev.diff_cause = json_str(obj.get("diff_cause")).or_else(|| infer_cause(why.as_deref(), status));
    if let Some(sz) = ev.size_bytes {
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
        .or_else(|| json_str(obj.get("c2")));
    Ok(ev.normalize())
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
    let root: Value = serde_json::from_str(json_text)?;
    let mut events = Vec::new();

    match &root {
        Value::Array(items) => {
            for item in items {
                let obj = item.as_object().ok_or_else(|| {
                    DbError::Message("expected JSON objects in c2scope array".to_string())
                })?;
                let va_val = obj.get("va").or_else(|| obj.get("rva")).ok_or_else(|| {
                    DbError::Message("c2scope array row missing `va` or `rva`".to_string())
                })?;
                let addr = json_addr(va_val, true)?;
                events.push(build_c2_row_event(
                    addr,
                    obj,
                    image_base,
                    default_compiler,
                    default_tool.or(Some("c2scope-liftprogress")),
                )?);
            }
        }
        Value::Object(map) => {
            // Case 1: `x64check.py` single result object.
            if let Some(va_val) = map.get("va").or_else(|| map.get("rva")) {
                if map.contains_key("status")
                    || map.contains_key("cpp")
                    || map.contains_key("stage")
                {
                    let addr = json_addr(va_val, true)?;
                    events.push(build_c2_row_event(
                        addr,
                        map,
                        image_base,
                        default_compiler,
                        default_tool.or(Some("c2scope-x64check")),
                    )?);
                    return Ok(events);
                }
            }

            // Case 2 / 3: wrapped in `"rows"` (array for liftprogress, object for lbench64).
            if let Some(rows_val) = map.get("rows") {
                match rows_val {
                    Value::Array(items) => {
                        for item in items {
                            let obj = item.as_object().ok_or_else(|| {
                                DbError::Message("expected objects in `rows` array".to_string())
                            })?;
                            let va_val = obj.get("va").or_else(|| obj.get("rva")).ok_or_else(|| {
                                DbError::Message("`rows` entry missing `va` or `rva`".to_string())
                            })?;
                            let addr = json_addr(va_val, true)?;
                            events.push(build_c2_row_event(
                                addr,
                                obj,
                                image_base,
                                default_compiler,
                                default_tool.or(Some("c2scope-liftprogress")),
                            )?);
                        }
                        return Ok(events);
                    }
                    Value::Object(rows_map) => {
                        for (k, v) in rows_map {
                            let obj = v.as_object().ok_or_else(|| {
                                DbError::Message(format!(
                                    "expected object for c2scope row `{k}`"
                                ))
                            })?;
                            let addr = parse_u64_addr(k, true)?;
                            events.push(build_c2_row_event(
                                addr,
                                obj,
                                image_base,
                                default_compiler,
                                default_tool.or(Some("c2scope-lbench64")),
                            )?);
                        }
                        events.sort_by_key(|e| e.rva);
                        return Ok(events);
                    }
                    _ => {
                        return Err(DbError::Message(
                            "c2scope `rows` field must be an object or array".to_string(),
                        ));
                    }
                }
            }

            // Raw `lbench64.py` VA-keyed object (`{"140001000": {...}, ...}`).
            for (k, v) in map {
                let Some(obj) = v.as_object() else {
                    continue;
                };
                if !obj.contains_key("status")
                    && !obj.contains_key("cpp")
                    && !obj.contains_key("stage")
                {
                    continue;
                }
                let addr = parse_u64_addr(k, true)?;
                events.push(build_c2_row_event(
                    addr,
                    obj,
                    image_base,
                    default_compiler,
                    default_tool.or(Some("c2scope-lbench64")),
                )?);
            }
            events.sort_by_key(|e| e.rva);
        }
        _ => {
            return Err(DbError::Message(
                "c2scope JSON must be an object or array".to_string(),
            ));
        }
    }

    events.sort_by_key(|e| e.rva);
    Ok(events)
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
}

impl FunctionProgress {
    fn record(&mut self, ev: ProgressEvent) {
        if ev.size_bytes.is_some() {
            self.size_bytes = ev.size_bytes;
        }
        if ev.name.is_some() {
            self.name.clone_from(&ev.name);
        }
        if ev.class_name.is_some() {
            self.class_name.clone_from(&ev.class_name);
        }
        self.has_source |= ev.status.has_source();
        if ev.status.is_match_checked() {
            self.check = Some(ev);
        } else {
            if ev.status == FinishStatus::Unstarted {
                self.check = None;
                self.has_source = false;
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
    pub in_progress: usize,
    pub build_error: usize,
    pub failed: usize,
    pub unstarted: usize,
    pub not_byte_exact: usize,
    #[serde(default)]
    pub with_source: usize,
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
    fn a_draft_never_replaces_a_check_result() {
        use FinishStatus::*;
        for draft in [Decompiled, InProgress, Failed] {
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
        assert_eq!(shareable_cause("MyClass::Update in Some.exe"), "other");
        assert_eq!(shareable_cause("some_name"), "other");
    }
}
