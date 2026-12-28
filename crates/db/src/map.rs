//! Version-portable clean-room annotation map database (`callscope.map.v1`).
//!
//! Stores strictly clean-room metadata (build identities, entities, names, optional
//! signatures, confidence tiers, evidence references, agent/batch attribution, audit
//! history, and human/agent notes) in WAL-mode SQLite for safe multi-agent updates.
//! Never stores game bytes, disassembly, decompiled C, jump-table ranges, or binary strings.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use reloc::rosetta::{RosettaAgreement, RosettaConfidence};
use reloc::{RelocReport, RelocStatus, RosettaReport};
use rusqlite::{params, Connection, OpenFlags, OptionalExtension as _, TransactionBehavior};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::cache::{check_safe_db_target, DbError};

/// Canonical schema tag for clean-room portable map databases.
pub const MAP_SCHEMA_V1: &str = "callscope.map.v1";

/// Confidence tier ordering (`Confirmed > CarriedOver > AiGuess`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapConfidence {
    AiGuess = 10,
    CarriedOver = 20,
    Confirmed = 30,
}

impl MapConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::AiGuess => "ai_guess",
            Self::CarriedOver => "carried_over",
            Self::Confirmed => "confirmed",
        }
    }

    pub const fn as_i64(self) -> i64 {
        self as i64
    }

    pub fn parse(raw: &str) -> Result<Self, DbError> {
        match raw.trim().to_ascii_lowercase().replace('-', "_").as_str() {
            "ai_guess" | "guess" | "ai" | "10" => Ok(Self::AiGuess),
            "carried_over" | "carried" | "reloc" | "20" => Ok(Self::CarriedOver),
            "confirmed" | "verified" | "30" => Ok(Self::Confirmed),
            other => Err(DbError::Message(format!(
                "invalid confidence `{other}` (expected: ai_guess, carried_over, confirmed)"
            ))),
        }
    }

    pub fn from_i64(val: i64) -> Result<Self, DbError> {
        match val {
            10 => Ok(Self::AiGuess),
            20 => Ok(Self::CarriedOver),
            30 => Ok(Self::Confirmed),
            other => Err(DbError::Message(format!(
                "invalid stored confidence integer `{other}` (expected 10, 20, or 30)"
            ))),
        }
    }
}

impl fmt::Display for MapConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Entity category stored in `entities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapEntityKind {
    #[default]
    Function,
    Class,
    Vtable,
    Global,
}

impl MapEntityKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Function => "function",
            Self::Class => "class",
            Self::Vtable => "vtable",
            Self::Global => "global",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, DbError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "function" | "func" | "fn" => Ok(Self::Function),
            "class" | "struct" | "type" => Ok(Self::Class),
            "vtable" | "vftable" => Ok(Self::Vtable),
            "global" | "data" | "var" => Ok(Self::Global),
            other => Err(DbError::Message(format!(
                "invalid entity kind `{other}` (expected: function, class, vtable, global)"
            ))),
        }
    }
}

impl fmt::Display for MapEntityKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

const MAP_SCHEMA_DDL: &str = "
CREATE TABLE IF NOT EXISTS map_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS builds (
    build_id TEXT PRIMARY KEY,
    label TEXT NOT NULL,
    pe_sha256 TEXT NOT NULL UNIQUE,
    image_base INTEGER NOT NULL,
    timestamp INTEGER NOT NULL,
    size_of_image INTEGER NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entities (
    entity_id INTEGER PRIMARY KEY AUTOINCREMENT,
    kind TEXT NOT NULL CHECK(kind IN ('function','class','vtable','global')),
    canonical_key TEXT UNIQUE,
    created_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS build_anchors (
    build_id TEXT NOT NULL REFERENCES builds(build_id),
    rva INTEGER NOT NULL,
    entity_id INTEGER NOT NULL REFERENCES entities(entity_id),
    confidence INTEGER NOT NULL CHECK(confidence IN (10,20,30)),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','retracted')),
    agent_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL,
    PRIMARY KEY (build_id, rva)
);

CREATE TABLE IF NOT EXISTS anchor_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    build_id TEXT NOT NULL,
    rva INTEGER NOT NULL,
    entity_id INTEGER NOT NULL,
    prev_entity_id INTEGER,
    prev_confidence INTEGER,
    new_confidence INTEGER NOT NULL,
    prev_status TEXT,
    new_status TEXT NOT NULL,
    action TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    recorded_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS entity_claims (
    entity_id INTEGER PRIMARY KEY REFERENCES entities(entity_id),
    name TEXT NOT NULL,
    signature TEXT,
    confidence INTEGER NOT NULL CHECK(confidence IN (10,20,30)),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','retracted')),
    agent_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    updated_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS claim_history (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL REFERENCES entities(entity_id),
    prev_name TEXT,
    new_name TEXT NOT NULL,
    prev_signature TEXT,
    new_signature TEXT,
    prev_confidence INTEGER,
    new_confidence INTEGER NOT NULL,
    prev_status TEXT,
    new_status TEXT NOT NULL,
    action TEXT NOT NULL,
    agent_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    recorded_at_utc TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS notes (
    note_id INTEGER PRIMARY KEY AUTOINCREMENT,
    entity_id INTEGER NOT NULL REFERENCES entities(entity_id),
    body TEXT NOT NULL,
    confidence INTEGER NOT NULL CHECK(confidence IN (10,20,30)),
    status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','retracted')),
    agent_id TEXT NOT NULL,
    batch_id TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    created_at_utc TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_build_anchors_entity ON build_anchors(entity_id);
CREATE INDEX IF NOT EXISTS idx_build_anchors_batch ON build_anchors(batch_id);
CREATE INDEX IF NOT EXISTS idx_entity_claims_name ON entity_claims(name COLLATE NOCASE);
CREATE INDEX IF NOT EXISTS idx_entity_claims_batch ON entity_claims(batch_id);
CREATE INDEX IF NOT EXISTS idx_claim_history_entity ON claim_history(entity_id);
CREATE INDEX IF NOT EXISTS idx_claim_history_batch ON claim_history(batch_id);
CREATE INDEX IF NOT EXISTS idx_anchor_history_batch ON anchor_history(batch_id);
CREATE INDEX IF NOT EXISTS idx_notes_entity ON notes(entity_id);
CREATE INDEX IF NOT EXISTS idx_notes_batch ON notes(batch_id);
";

fn now_utc_iso() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let days = (secs / 86_400) as i64;
    let sod = secs % 86_400;
    let hour = sod / 3_600;
    let min = (sod % 3_600) / 60;
    let sec = sod % 60;
    // Howard Hinnant civil_from_days algorithm.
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

fn build_id_for_sha(pe_sha256: &str) -> String {
    let norm = pe_sha256.trim().to_ascii_lowercase();
    let prefix: String = norm.chars().take(12).collect();
    format!("b_{prefix}")
}

fn normalize_sha(pe_sha256: &str) -> Result<String, DbError> {
    let norm = pe_sha256.trim().to_ascii_lowercase();
    if norm.is_empty() || !norm.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(DbError::Message(format!(
            "invalid PE SHA-256 digest `{pe_sha256}`"
        )));
    }
    Ok(norm)
}

/// Returns `true` for empty/whitespace-only names and unmistakable disassembler/decompiler
/// auto-generated placeholder names (such as `FUN_140001000`, `sub_1000`, `nullsub_42`,
/// `thunk_FUN_140001000`, `j_sub_1200`, `fcn.140001000`, `DAT_140002000`, `loc_1004`, etc.).
///
/// Preserves real symbol names such as `sub_menu`, `sub_total`, `byte_count`, `word_wrap`,
/// `fun_fact`, `data_ptr`, `label_text`, and `Player::Update`.
pub fn is_placeholder_symbol_name(name: &str) -> bool {
    let trimmed = name.trim();
    if trimmed.is_empty() {
        return true;
    }
    const PLACEHOLDER_PREFIXES: &[&str] = &[
        "thunk_fun_",
        "j_nullsub_",
        "nullsub_",
        "xmmword_",
        "ymmword_",
        "locret_",
        "j_sub_",
        "j_fun_",
        "dword_",
        "qword_",
        "byte_",
        "word_",
        "fun_",
        "sub_",
        "fcn_",
        "fcn.",
        "loc_",
        "dat_",
        "lab_",
        "unk_",
        "off_",
    ];
    let is_hex = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit());
    for prefix in PLACEHOLDER_PREFIXES {
        if trimmed
            .as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
        {
            let rest = &trimmed[prefix.len()..];
            if is_hex(rest) {
                return true;
            }
            if let Some((addr, suffix)) = rest.split_once('_') {
                if is_hex(addr) && (is_hex(suffix) || suffix.eq_ignore_ascii_case("cold")) {
                    return true;
                }
            }
            return false;
        }
    }
    false
}

/// Registered build identity in `callscope.map.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildRecord {
    pub build_id: String,
    pub label: String,
    pub pe_sha256: String,
    pub image_base: u64,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub created_at_utc: String,
}

/// Request to record or upgrade a named entity claim + build anchor.
#[derive(Debug, Clone)]
pub struct SetNameRequest {
    pub pe_sha256: String,
    pub build_label: Option<String>,
    pub image_base: u64,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub rva: u32,
    pub kind: MapEntityKind,
    pub name: String,
    pub signature: Option<String>,
    pub confidence: MapConfidence,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
    pub force: bool,
}

/// Result of `MapDb::set_name`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SetNameOutcome {
    pub entity_id: i64,
    pub build_id: String,
    pub rva: u32,
    pub rva_hex: String,
    pub name: String,
    pub confidence: MapConfidence,
    pub action: String,
}

/// Request to attach a note to an entity (identified by `entity_id` or `(pe_sha256, rva)`).
#[derive(Debug, Clone)]
pub struct AddNoteRequest {
    pub entity_id: Option<i64>,
    pub pe_sha256: Option<String>,
    pub build_label: Option<String>,
    pub image_base: u64,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub rva: Option<u32>,
    pub kind: MapEntityKind,
    pub body: String,
    pub confidence: MapConfidence,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
}

/// Stored annotation note record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NoteRecord {
    pub note_id: i64,
    pub entity_id: i64,
    pub body: String,
    pub confidence: MapConfidence,
    pub status: String,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
    pub created_at_utc: String,
}

/// Anchor linking a version-independent entity to a specific PE build RVA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorRecord {
    pub build_id: String,
    pub build_label: String,
    pub pe_sha256: String,
    pub rva: u32,
    pub rva_hex: String,
    pub entity_id: i64,
    pub confidence: MapConfidence,
    pub status: String,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
    pub updated_at_utc: String,
}

/// Listed map entry returned by `MapDb::list_entries`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapListEntry {
    pub entity_id: i64,
    pub kind: MapEntityKind,
    pub name: String,
    pub signature: Option<String>,
    pub claim_confidence: MapConfidence,
    pub effective_confidence: MapConfidence,
    pub build_id: Option<String>,
    pub rva: Option<u32>,
    pub rva_hex: Option<String>,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
}

/// Audit history row returned by `MapDb::history`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimHistoryRow {
    pub id: i64,
    pub entity_id: i64,
    pub prev_name: Option<String>,
    pub new_name: String,
    pub prev_signature: Option<String>,
    pub new_signature: Option<String>,
    pub prev_confidence: Option<MapConfidence>,
    pub new_confidence: MapConfidence,
    pub prev_status: Option<String>,
    pub new_status: String,
    pub action: String,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
    pub recorded_at_utc: String,
}

/// Detailed view of a single entity including anchors, notes, and claim history.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityDetail {
    pub entity_id: i64,
    pub kind: MapEntityKind,
    pub name: Option<String>,
    pub signature: Option<String>,
    pub claim_confidence: Option<MapConfidence>,
    pub status: Option<String>,
    pub agent_id: Option<String>,
    pub batch_id: Option<String>,
    pub evidence_ref: Option<String>,
    pub anchors: Vec<AnchorRecord>,
    pub notes: Vec<NoteRecord>,
    pub history: Vec<ClaimHistoryRow>,
}

/// Counts of rows reverted by `MapDb::rollback_batch`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackSummary {
    pub batch_id: String,
    pub claims_reverted: usize,
    pub anchors_reverted: usize,
    pub notes_retracted: usize,
}

/// Parameters for `MapDb::apply_reloc_carry_over`.
#[derive(Debug, Clone)]
pub struct CarryOverRequest {
    pub old_pe_sha256: String,
    pub new_pe_sha256: String,
    pub new_label: String,
    pub new_image_base: u64,
    pub new_timestamp: u32,
    pub new_size_of_image: u32,
    pub min_score: f64,
    pub include_ai_guess: bool,
    pub agent_id: String,
    pub batch_id: String,
}

/// Summary returned by `MapDb::apply_reloc_carry_over`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CarryOverSummary {
    pub old_build_id: String,
    pub new_build_id: String,
    pub batch_id: String,
    pub carried_over: usize,
    pub carried_ai_guess: usize,
    pub unchanged: usize,
    pub skipped_confirmed: usize,
    pub skipped_ai_guess: usize,
    pub skipped_low_score: usize,
    pub skipped_non_matched: usize,
    pub skipped_unmapped_old: usize,
}

/// Parameters for [`MapDb::seed_rosetta_guesses`].
#[derive(Debug, Clone)]
pub struct RosettaSeedRequest {
    pub target_pe_sha256: String,
    pub target_label: String,
    pub target_image_base: u64,
    pub target_timestamp: u32,
    pub target_size_of_image: u32,
    pub min_score: f64,
    pub min_margin: f64,
    pub agent_id: String,
    pub batch_id: String,
}

/// Summary returned by [`MapDb::seed_rosetta_guesses`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RosettaSeedSummary {
    pub target_build_id: String,
    pub batch_id: String,
    pub seeded: usize,
    pub skipped_existing: usize,
    #[serde(default)]
    pub skipped_not_high: usize,
    #[serde(default)]
    pub skipped_target_conflict: usize,
    pub skipped_low_score: usize,
    pub skipped_ambiguous: usize,
    pub skipped_unnamed: usize,
}

/// Parameters for [`MapDb::import_symbols`].
#[derive(Debug, Clone)]
pub struct ImportSymbolsRequest {
    pub pe_sha256: String,
    pub build_label: Option<String>,
    pub image_base: u64,
    pub timestamp: u32,
    pub size_of_image: u32,
    pub kind: MapEntityKind,
    pub confidence: MapConfidence,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
    pub force: bool,
    pub dry_run: bool,
}

/// Summary returned by [`MapDb::import_symbols`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportSymbolsSummary {
    pub build_id: String,
    pub batch_id: String,
    pub dry_run: bool,
    pub total_input: usize,
    pub inserted: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub skipped_placeholders: usize,
    pub skipped_higher_confidence: usize,
    pub skipped_out_of_range: usize,
    pub skipped_duplicates: usize,
}

/// Handle to a clean-room portable `callscope.map.v1` SQLite database.
pub struct MapDb {
    conn: Connection,
}

impl MapDb {
    /// Initialize or open a writable WAL-mode `callscope.map.v1` database.
    pub fn open_or_create(path: &Path) -> Result<Self, DbError> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| DbError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        check_safe_db_target(path)?;
        let conn = Connection::open(path)?;
        Self::initialize(conn)
    }

    /// Preview imports on a private SQLite snapshot. Opening the source for writing
    /// would change its schema and journal mode before the import transaction begins.
    pub fn open_import_preview(path: &Path) -> Result<Self, DbError> {
        use rusqlite::backup::{Backup, StepResult};

        let mut snapshot = Connection::open_in_memory()?;
        if path.try_exists().map_err(|source| DbError::Io {
            path: path.to_path_buf(),
            source,
        })? {
            // Include committed WAL rows without checkpointing the source or
            // taking a writer lock. Refuse partial snapshots under contention.
            let source = Self::open_readonly(path)?;
            let backup = Backup::new(&source.conn, &mut snapshot)?;
            if !matches!(backup.step(-1)?, StepResult::Done) {
                return Err(DbError::Message(
                    "map busy, retry the symbol import preview".to_string(),
                ));
            }
        }
        Self::initialize(snapshot)
    }

    fn initialize(conn: Connection) -> Result<Self, DbError> {
        // Always set busy_timeout before journal_mode=WAL for multi-agent open safety.
        conn.execute_batch(
            "PRAGMA busy_timeout = 10000;
             PRAGMA journal_mode = WAL;
             PRAGMA synchronous = NORMAL;
             PRAGMA foreign_keys = ON;",
        )?;
        conn.execute_batch(MAP_SCHEMA_DDL)?;
        conn.execute(
            "INSERT OR IGNORE INTO map_meta(key, value) VALUES ('map_schema', ?)",
            [MAP_SCHEMA_V1],
        )?;
        Ok(Self { conn })
    }

    /// Initialize a map database and optionally store a `game_id` metadata label.
    pub fn init(path: &Path, game_id: Option<&str>) -> Result<Self, DbError> {
        let db = Self::open_or_create(path)?;
        if let Some(game) = game_id {
            db.conn.execute(
                "INSERT INTO map_meta(key, value) VALUES ('game_id', ?) \
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [game],
            )?;
        }
        db.conn.execute(
            "INSERT OR IGNORE INTO map_meta(key, value) VALUES ('created_at_utc', ?)",
            [now_utc_iso()],
        )?;
        Ok(db)
    }

    /// Open an existing `callscope.map.v1` database strictly read-only.
    pub fn open_readonly(path: &Path) -> Result<Self, DbError> {
        if !path.exists() {
            return Err(DbError::NotFound(path.to_path_buf()));
        }
        let conn = Connection::open_with_flags(
            path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch(
            "PRAGMA busy_timeout = 10000;
             PRAGMA query_only = ON;
             PRAGMA foreign_keys = ON;",
        )?;
        Ok(Self { conn })
    }

    /// Query `PRAGMA journal_mode` (used by tests to confirm WAL mode).
    pub fn journal_mode(&self) -> Result<String, DbError> {
        let mode: String = self.conn.query_row("PRAGMA journal_mode", [], |r| r.get(0))?;
        Ok(mode)
    }

    /// Read `map_meta` key/value pairs.
    pub fn meta(&self) -> Result<BTreeMap<String, String>, DbError> {
        let mut stmt = self
            .conn
            .prepare("SELECT key, value FROM map_meta ORDER BY key")?;
        let mut rows = stmt.query([])?;
        let mut out = BTreeMap::new();
        while let Some(r) = rows.next()? {
            out.insert(r.get(0)?, r.get(1)?);
        }
        Ok(out)
    }

    fn upsert_build_in_tx(
        tx: &rusqlite::Transaction<'_>,
        label: &str,
        pe_sha256: &str,
        image_base: u64,
        timestamp: u32,
        size_of_image: u32,
    ) -> Result<BuildRecord, DbError> {
        let sha = normalize_sha(pe_sha256)?;
        if let Ok(rec) = tx.query_row(
            "SELECT build_id, label, pe_sha256, image_base, timestamp, size_of_image, created_at_utc \
             FROM builds WHERE pe_sha256 = ?",
            [&sha],
            |r| {
                Ok(BuildRecord {
                    build_id: r.get(0)?,
                    label: r.get(1)?,
                    pe_sha256: r.get(2)?,
                    image_base: r.get::<_, i64>(3)? as u64,
                    timestamp: r.get::<_, i64>(4)? as u32,
                    size_of_image: r.get::<_, i64>(5)? as u32,
                    created_at_utc: r.get(6)?,
                })
            },
        ) {
            return Ok(rec);
        }
        let build_id = build_id_for_sha(&sha);
        let now = now_utc_iso();
        tx.execute(
            "INSERT INTO builds(build_id, label, pe_sha256, image_base, timestamp, size_of_image, created_at_utc) \
             VALUES (?, ?, ?, ?, ?, ?, ?)",
            params![
                build_id,
                label,
                sha,
                image_base as i64,
                timestamp as i64,
                size_of_image as i64,
                now
            ],
        )?;
        Ok(BuildRecord {
            build_id,
            label: label.to_string(),
            pe_sha256: sha,
            image_base,
            timestamp,
            size_of_image,
            created_at_utc: now,
        })
    }

    /// Idempotently register a PE build by SHA-256 digest.
    pub fn register_build(
        &mut self,
        label: &str,
        pe_sha256: &str,
        image_base: u64,
        timestamp: u32,
        size_of_image: u32,
    ) -> Result<BuildRecord, DbError> {
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let rec = Self::upsert_build_in_tx(&tx, label, pe_sha256, image_base, timestamp, size_of_image)?;
        tx.commit()?;
        Ok(rec)
    }

    /// Record or upgrade a name claim and build anchor under `BEGIN IMMEDIATE`.
    pub fn set_name(&mut self, req: &SetNameRequest) -> Result<SetNameOutcome, DbError> {
        let name = req.name.trim();
        if name.is_empty() {
            return Err(DbError::Message("entity name cannot be empty".to_string()));
        }
        let sha = normalize_sha(&req.pe_sha256)?;
        let fallback_label = req
            .build_label
            .clone()
            .unwrap_or_else(|| build_id_for_sha(&sha));
        let now = now_utc_iso();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let build = Self::upsert_build_in_tx(
            &tx,
            &fallback_label,
            &sha,
            req.image_base,
            req.timestamp,
            req.size_of_image,
        )?;

        let existing_anchor: Option<(i64, i64, String)> = tx
            .query_row(
                "SELECT entity_id, confidence, status FROM build_anchors WHERE build_id = ? AND rva = ?",
                params![build.build_id, req.rva as i64],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .ok();

        let entity_id = match &existing_anchor {
            Some((eid, _, _)) => *eid,
            None => {
                tx.execute(
                    "INSERT INTO entities(kind, canonical_key, created_at_utc) VALUES (?, NULL, ?)",
                    params![req.kind.as_str(), now],
                )?;
                tx.last_insert_rowid()
            }
        };

        let existing_claim: Option<(String, Option<String>, i64, String)> = tx
            .query_row(
                "SELECT name, signature, confidence, status FROM entity_claims WHERE entity_id = ?",
                [entity_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .ok();

        let mut claim_action = "create";
        let mut should_write_claim = true;

        if let Some((prev_name, prev_sig, prev_conf_i, prev_status)) = &existing_claim {
            if prev_status == "active" {
                let prev_conf = MapConfidence::from_i64(*prev_conf_i)?;
                if req.confidence < prev_conf {
                    return Err(DbError::Message(format!(
                        "confidence conflict for entity {entity_id} (`{prev_name}` at 0x{:x}): existing claim is `{prev_conf}` ({}) and cannot be downgraded to `{}` ({})",
                        req.rva,
                        prev_conf.as_i64(),
                        req.confidence,
                        req.confidence.as_i64(),
                    )));
                }
                if req.confidence == prev_conf {
                    if prev_name == name && prev_sig.as_deref() == req.signature.as_deref() {
                        should_write_claim = false;
                        claim_action = "unchanged";
                    } else if !req.force {
                        return Err(DbError::Message(format!(
                            "same-tier conflict for entity {entity_id} at 0x{:x}: existing `{prev_conf}` name is `{prev_name}` (new: `{name}`); pass --force to replace",
                            req.rva,
                        )));
                    } else {
                        claim_action = "replace_forced";
                    }
                } else {
                    claim_action = "upgrade";
                }
            } else {
                claim_action = "reactivate";
            }
        }

        if should_write_claim {
            let (prev_name, prev_sig, prev_conf, prev_status) = match &existing_claim {
                Some((n, s, c, st)) => (Some(n.clone()), s.clone(), Some(*c), Some(st.clone())),
                None => (None, None, None, None),
            };
            tx.execute(
                "INSERT INTO entity_claims(
                    entity_id, name, signature, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
                 ON CONFLICT(entity_id) DO UPDATE SET
                    name = excluded.name,
                    signature = excluded.signature,
                    confidence = excluded.confidence,
                    status = 'active',
                    agent_id = excluded.agent_id,
                    batch_id = excluded.batch_id,
                    evidence_ref = excluded.evidence_ref,
                    updated_at_utc = excluded.updated_at_utc",
                params![
                    entity_id,
                    name,
                    req.signature.as_deref(),
                    req.confidence.as_i64(),
                    req.agent_id,
                    req.batch_id,
                    req.evidence_ref,
                    now,
                ],
            )?;
            tx.execute(
                "INSERT INTO claim_history(
                    entity_id, prev_name, new_name, prev_signature, new_signature,
                    prev_confidence, new_confidence, prev_status, new_status,
                    action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)",
                params![
                    entity_id,
                    prev_name,
                    name,
                    prev_sig,
                    req.signature.as_deref(),
                    prev_conf,
                    req.confidence.as_i64(),
                    prev_status,
                    claim_action,
                    req.agent_id,
                    req.batch_id,
                    req.evidence_ref,
                    now,
                ],
            )?;
        }

        // Insert or upgrade the build anchor when absent, retracted, or lower confidence.
        let need_anchor_update = match &existing_anchor {
            None => true,
            Some((_, prev_conf_i, prev_status)) => {
                prev_status != "active"
                    || req.confidence.as_i64() > *prev_conf_i
                    || (req.force && should_write_claim)
            }
        };
        if need_anchor_update {
            let (prev_eid, prev_conf, prev_status) = match &existing_anchor {
                Some((e, c, st)) => (Some(*e), Some(*c), Some(st.clone())),
                None => (None, None, None),
            };
            let anchor_action = if existing_anchor.is_none() {
                "create"
            } else {
                claim_action
            };
            tx.execute(
                "INSERT INTO build_anchors(
                    build_id, rva, entity_id, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
                 ON CONFLICT(build_id, rva) DO UPDATE SET
                    entity_id = excluded.entity_id,
                    confidence = excluded.confidence,
                    status = 'active',
                    agent_id = excluded.agent_id,
                    batch_id = excluded.batch_id,
                    evidence_ref = excluded.evidence_ref,
                    updated_at_utc = excluded.updated_at_utc",
                params![
                    build.build_id,
                    req.rva as i64,
                    entity_id,
                    req.confidence.as_i64(),
                    req.agent_id,
                    req.batch_id,
                    req.evidence_ref,
                    now,
                ],
            )?;
            tx.execute(
                "INSERT INTO anchor_history(
                    build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                    prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)",
                params![
                    build.build_id,
                    req.rva as i64,
                    entity_id,
                    prev_eid,
                    prev_conf,
                    req.confidence.as_i64(),
                    prev_status,
                    anchor_action,
                    req.agent_id,
                    req.batch_id,
                    req.evidence_ref,
                    now,
                ],
            )?;
        }

        tx.commit()?;
        Ok(SetNameOutcome {
            entity_id,
            build_id: build.build_id,
            rva: req.rva,
            rva_hex: format!("0x{:x}", req.rva),
            name: name.to_string(),
            confidence: req.confidence,
            action: claim_action.to_string(),
        })
    }

    /// Attach a clean-room annotation note to an entity (creating entity+anchor if needed).
    pub fn add_note(&mut self, req: &AddNoteRequest) -> Result<NoteRecord, DbError> {
        let body = req.body.trim();
        if body.is_empty() {
            return Err(DbError::Message("note body cannot be empty".to_string()));
        }
        let now = now_utc_iso();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let entity_id = if let Some(eid) = req.entity_id {
            let exists: bool = tx
                .query_row("SELECT 1 FROM entities WHERE entity_id = ?", [eid], |_| Ok(()))
                .is_ok();
            if !exists {
                return Err(DbError::Message(format!("entity {eid} not found in map")));
            }
            eid
        } else if let (Some(raw_sha), Some(rva)) = (&req.pe_sha256, req.rva) {
            let sha = normalize_sha(raw_sha)?;
            let label = req
                .build_label
                .clone()
                .unwrap_or_else(|| build_id_for_sha(&sha));
            let build = Self::upsert_build_in_tx(
                &tx,
                &label,
                &sha,
                req.image_base,
                req.timestamp,
                req.size_of_image,
            )?;
            if let Ok(eid) = tx.query_row(
                "SELECT entity_id FROM build_anchors WHERE build_id = ? AND rva = ?",
                params![build.build_id, rva as i64],
                |r| r.get::<_, i64>(0),
            ) {
                eid
            } else {
                tx.execute(
                    "INSERT INTO entities(kind, canonical_key, created_at_utc) VALUES (?, NULL, ?)",
                    params![req.kind.as_str(), now],
                )?;
                let eid = tx.last_insert_rowid();
                tx.execute(
                    "INSERT INTO build_anchors(
                        build_id, rva, entity_id, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                    ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)",
                    params![
                        build.build_id,
                        rva as i64,
                        eid,
                        req.confidence.as_i64(),
                        req.agent_id,
                        req.batch_id,
                        req.evidence_ref,
                        now,
                    ],
                )?;
                tx.execute(
                    "INSERT INTO anchor_history(
                        build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                        prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
                    ) VALUES (?, ?, ?, NULL, NULL, ?, NULL, 'active', 'create_for_note', ?, ?, ?, ?)",
                    params![
                        build.build_id,
                        rva as i64,
                        eid,
                        req.confidence.as_i64(),
                        req.agent_id,
                        req.batch_id,
                        req.evidence_ref,
                        now,
                    ],
                )?;
                eid
            }
        } else {
            return Err(DbError::Message(
                "note requires either `entity_id` or both `pe_sha256` and `rva`".to_string(),
            ));
        };

        tx.execute(
            "INSERT INTO notes(entity_id, body, confidence, status, agent_id, batch_id, evidence_ref, created_at_utc) \
             VALUES (?, ?, ?, 'active', ?, ?, ?, ?)",
            params![
                entity_id,
                body,
                req.confidence.as_i64(),
                req.agent_id,
                req.batch_id,
                req.evidence_ref,
                now,
            ],
        )?;
        let note_id = tx.last_insert_rowid();
        tx.commit()?;

        Ok(NoteRecord {
            note_id,
            entity_id,
            body: body.to_string(),
            confidence: req.confidence,
            status: "active".to_string(),
            agent_id: req.agent_id.clone(),
            batch_id: req.batch_id.clone(),
            evidence_ref: req.evidence_ref.clone(),
            created_at_utc: now,
        })
    }

    /// List active named entities, optionally scoped to one build SHA-256 and minimum confidence.
    pub fn list_entries(
        &self,
        pe_sha256: Option<&str>,
        min_confidence: Option<MapConfidence>,
        limit: usize,
    ) -> Result<Vec<MapListEntry>, DbError> {
        let min_i = min_confidence.map_or(0i64, MapConfidence::as_i64);
        let lim_i = limit as i64;
        let mut out = Vec::new();

        if let Some(raw_sha) = pe_sha256 {
            let sha = normalize_sha(raw_sha)?;
            let mut stmt = self.conn.prepare(
                "SELECT e.entity_id, e.kind, c.name, c.signature, c.confidence,
                        a.confidence, a.build_id, a.rva, c.agent_id, c.batch_id, c.evidence_ref
                 FROM build_anchors a
                 JOIN builds b ON b.build_id = a.build_id
                 JOIN entities e ON e.entity_id = a.entity_id
                 JOIN entity_claims c ON c.entity_id = e.entity_id
                 WHERE b.pe_sha256 = ?
                   AND a.status = 'active'
                   AND c.status = 'active'
                   AND MIN(a.confidence, c.confidence) >= ?
                 ORDER BY a.rva
                 LIMIT ?",
            )?;
            let mut rows = stmt.query(params![sha, min_i, lim_i])?;
            while let Some(r) = rows.next()? {
                let claim_c = MapConfidence::from_i64(r.get(4)?)?;
                let anchor_c = MapConfidence::from_i64(r.get(5)?)?;
                let rva = r.get::<_, i64>(7)? as u32;
                out.push(MapListEntry {
                    entity_id: r.get(0)?,
                    kind: MapEntityKind::parse(&r.get::<_, String>(1)?)?,
                    name: r.get(2)?,
                    signature: r.get(3)?,
                    claim_confidence: claim_c,
                    effective_confidence: claim_c.min(anchor_c),
                    build_id: Some(r.get(6)?),
                    rva: Some(rva),
                    rva_hex: Some(format!("0x{rva:x}")),
                    agent_id: r.get(8)?,
                    batch_id: r.get(9)?,
                    evidence_ref: r.get(10)?,
                });
            }
        } else {
            let mut stmt = self.conn.prepare(
                "SELECT e.entity_id, e.kind, c.name, c.signature, c.confidence,
                        c.agent_id, c.batch_id, c.evidence_ref
                 FROM entity_claims c
                 JOIN entities e ON e.entity_id = c.entity_id
                 WHERE c.status = 'active'
                   AND c.confidence >= ?
                 ORDER BY e.entity_id
                 LIMIT ?",
            )?;
            let mut rows = stmt.query(params![min_i, lim_i])?;
            while let Some(r) = rows.next()? {
                let claim_c = MapConfidence::from_i64(r.get(4)?)?;
                out.push(MapListEntry {
                    entity_id: r.get(0)?,
                    kind: MapEntityKind::parse(&r.get::<_, String>(1)?)?,
                    name: r.get(2)?,
                    signature: r.get(3)?,
                    claim_confidence: claim_c,
                    effective_confidence: claim_c,
                    build_id: None,
                    rva: None,
                    rva_hex: None,
                    agent_id: r.get(5)?,
                    batch_id: r.get(6)?,
                    evidence_ref: r.get(7)?,
                });
            }
        }

        Ok(out)
    }

    /// Show full details (claim, anchors, active notes, claim history) for `entity_id`.
    pub fn show_entity(&self, entity_id: i64) -> Result<EntityDetail, DbError> {
        let kind_str: String = self
            .conn
            .query_row(
                "SELECT kind FROM entities WHERE entity_id = ?",
                [entity_id],
                |r| r.get(0),
            )
            .map_err(|_| DbError::Message(format!("entity {entity_id} not found")))?;

        type EntityClaimRow = (String, Option<String>, i64, String, String, String, String);
        let claim_opt: Option<EntityClaimRow> = self
            .conn
            .query_row(
                "SELECT name, signature, confidence, status, agent_id, batch_id, evidence_ref \
                 FROM entity_claims WHERE entity_id = ?",
                [entity_id],
                |r| {
                    Ok((
                        r.get(0)?,
                        r.get(1)?,
                        r.get(2)?,
                        r.get(3)?,
                        r.get(4)?,
                        r.get(5)?,
                        r.get(6)?,
                    ))
                },
            )
            .ok();

        let mut anchors = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT a.build_id, b.label, b.pe_sha256, a.rva, a.entity_id, a.confidence,
                        a.status, a.agent_id, a.batch_id, a.evidence_ref, a.updated_at_utc
                 FROM build_anchors a
                 JOIN builds b ON b.build_id = a.build_id
                 WHERE a.entity_id = ?
                 ORDER BY b.created_at_utc, a.rva",
            )?;
            let mut rows = stmt.query([entity_id])?;
            while let Some(r) = rows.next()? {
                let rva = r.get::<_, i64>(3)? as u32;
                anchors.push(AnchorRecord {
                    build_id: r.get(0)?,
                    build_label: r.get(1)?,
                    pe_sha256: r.get(2)?,
                    rva,
                    rva_hex: format!("0x{rva:x}"),
                    entity_id: r.get(4)?,
                    confidence: MapConfidence::from_i64(r.get(5)?)?,
                    status: r.get(6)?,
                    agent_id: r.get(7)?,
                    batch_id: r.get(8)?,
                    evidence_ref: r.get(9)?,
                    updated_at_utc: r.get(10)?,
                });
            }
        }

        let mut notes = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT note_id, entity_id, body, confidence, status, agent_id, batch_id, evidence_ref, created_at_utc \
                 FROM notes WHERE entity_id = ? AND status = 'active' ORDER BY note_id",
            )?;
            let mut rows = stmt.query([entity_id])?;
            while let Some(r) = rows.next()? {
                notes.push(NoteRecord {
                    note_id: r.get(0)?,
                    entity_id: r.get(1)?,
                    body: r.get(2)?,
                    confidence: MapConfidence::from_i64(r.get(3)?)?,
                    status: r.get(4)?,
                    agent_id: r.get(5)?,
                    batch_id: r.get(6)?,
                    evidence_ref: r.get(7)?,
                    created_at_utc: r.get(8)?,
                });
            }
        }

        let history = self.history(Some(entity_id), None, 200)?;
        let (name, signature, claim_confidence, status, agent_id, batch_id, evidence_ref) =
            match claim_opt {
                Some((n, s, c, st, a, b, ev)) => (
                    Some(n),
                    s,
                    Some(MapConfidence::from_i64(c)?),
                    Some(st),
                    Some(a),
                    Some(b),
                    Some(ev),
                ),
                None => (None, None, None, None, None, None, None),
            };

        Ok(EntityDetail {
            entity_id,
            kind: MapEntityKind::parse(&kind_str)?,
            name,
            signature,
            claim_confidence,
            status,
            agent_id,
            batch_id,
            evidence_ref,
            anchors,
            notes,
            history,
        })
    }

    /// Look up an entity detail by `(pe_sha256, rva)` anchor.
    pub fn show_by_anchor(&self, pe_sha256: &str, rva: u32) -> Result<EntityDetail, DbError> {
        let sha = normalize_sha(pe_sha256)?;
        let entity_id: i64 = self
            .conn
            .query_row(
                "SELECT a.entity_id FROM build_anchors a \
                 JOIN builds b ON b.build_id = a.build_id \
                 WHERE b.pe_sha256 = ? AND a.rva = ?",
                params![sha, rva as i64],
                |r| r.get(0),
            )
            .map_err(|_| {
                DbError::Message(format!(
                    "no map anchor found for build {sha} at 0x{rva:x}"
                ))
            })?;
        self.show_entity(entity_id)
    }

    /// Query `claim_history`, optionally filtered by `entity_id` and/or `batch_id`.
    pub fn history(
        &self,
        entity_id: Option<i64>,
        batch_id: Option<&str>,
        limit: usize,
    ) -> Result<Vec<ClaimHistoryRow>, DbError> {
        let mut sql = String::from(
            "SELECT id, entity_id, prev_name, new_name, prev_signature, new_signature, \
             prev_confidence, new_confidence, prev_status, new_status, \
             action, agent_id, batch_id, evidence_ref, recorded_at_utc \
             FROM claim_history WHERE 1=1",
        );
        let mut binds: Vec<rusqlite::types::Value> = Vec::new();
        if let Some(eid) = entity_id {
            sql.push_str(" AND entity_id = ?");
            binds.push(rusqlite::types::Value::Integer(eid));
        }
        if let Some(bid) = batch_id {
            sql.push_str(" AND batch_id = ?");
            binds.push(rusqlite::types::Value::Text(bid.to_string()));
        }
        sql.push_str(" ORDER BY id DESC LIMIT ?");
        binds.push(rusqlite::types::Value::Integer(limit as i64));

        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(binds))?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let prev_c: Option<i64> = r.get(6)?;
            out.push(ClaimHistoryRow {
                id: r.get(0)?,
                entity_id: r.get(1)?,
                prev_name: r.get(2)?,
                new_name: r.get(3)?,
                prev_signature: r.get(4)?,
                new_signature: r.get(5)?,
                prev_confidence: match prev_c {
                    Some(v) => Some(MapConfidence::from_i64(v)?),
                    None => None,
                },
                new_confidence: MapConfidence::from_i64(r.get(7)?)?,
                prev_status: r.get(8)?,
                new_status: r.get(9)?,
                action: r.get(10)?,
                agent_id: r.get(11)?,
                batch_id: r.get(12)?,
                evidence_ref: r.get(13)?,
                recorded_at_utc: r.get(14)?,
            });
        }
        Ok(out)
    }

    /// Atomically roll back all claims, anchors, and notes recorded under `batch_id`.
    pub fn rollback_batch(
        &mut self,
        batch_id: &str,
        agent_id: &str,
    ) -> Result<RollbackSummary, DbError> {
        let now = now_utc_iso();
        let rb_batch = format!("rollback:{batch_id}");
        let mut summary = RollbackSummary {
            batch_id: batch_id.to_string(),
            ..RollbackSummary::default()
        };

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        // 1. Revert claim_history rows in reverse order.
        type ClaimHistRow = (
            i64,
            i64,
            Option<String>,
            String,
            Option<String>,
            Option<i64>,
            i64,
            Option<String>,
        );
        let claim_hist: Vec<ClaimHistRow> = {
            let mut stmt = tx.prepare_cached(
                "SELECT id, entity_id, prev_name, new_name, prev_signature, prev_confidence, new_confidence, prev_status \
                 FROM claim_history WHERE batch_id = ? AND action != 'rollback' ORDER BY id DESC",
            )?;
            let mapped = stmt.query_map([batch_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        {
            let mut stmt_retract_claim = tx.prepare_cached(
                "UPDATE entity_claims SET status = 'retracted', agent_id = ?, batch_id = ?, evidence_ref = ?, updated_at_utc = ? \
                 WHERE entity_id = ?",
            )?;
            let mut stmt_hist_retract_claim = tx.prepare_cached(
                "INSERT INTO claim_history(
                    entity_id, prev_name, new_name, prev_signature, new_signature,
                    prev_confidence, new_confidence, prev_status, new_status,
                    action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, NULL, NULL, ?, ?, 'active', 'retracted', 'rollback', ?, ?, ?, ?)",
            )?;
            let mut stmt_restore_claim = tx.prepare_cached(
                "UPDATE entity_claims SET name = ?, signature = ?, confidence = ?, status = ?, \
                 agent_id = ?, batch_id = ?, evidence_ref = ?, updated_at_utc = ? \
                 WHERE entity_id = ?",
            )?;
            let mut stmt_hist_restore_claim = tx.prepare_cached(
                "INSERT INTO claim_history(
                    entity_id, prev_name, new_name, prev_signature, new_signature,
                    prev_confidence, new_confidence, prev_status, new_status,
                    action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, NULL, ?, ?, ?, 'active', ?, 'rollback', ?, ?, ?, ?)",
            )?;

            for (hist_id, eid, prev_name, cur_name, prev_sig, prev_conf, cur_conf, prev_status) in
                claim_hist
            {
                let ev = format!("rollback_of_claim_history:{hist_id}");
                match prev_status.as_deref() {
                    None => {
                        stmt_retract_claim.execute(params![
                            agent_id, rb_batch, ev, now, eid
                        ])?;
                        stmt_hist_retract_claim.execute(params![
                            eid, cur_name, cur_name, cur_conf, cur_conf, agent_id, rb_batch, ev,
                            now
                        ])?;
                    }
                    Some(pst) => {
                        let restored_name = prev_name.unwrap_or_else(|| cur_name.clone());
                        let restored_conf = prev_conf.unwrap_or(cur_conf);
                        stmt_restore_claim.execute(params![
                            restored_name,
                            prev_sig,
                            restored_conf,
                            pst,
                            agent_id,
                            rb_batch,
                            ev,
                            now,
                            eid
                        ])?;
                        stmt_hist_restore_claim.execute(params![
                            eid,
                            cur_name,
                            restored_name,
                            prev_sig,
                            cur_conf,
                            restored_conf,
                            pst,
                            agent_id,
                            rb_batch,
                            ev,
                            now
                        ])?;
                    }
                }
                summary.claims_reverted += 1;
            }
        }

        // 2. Revert anchor_history rows in reverse order.
        type AnchorHistRow = (
            i64,
            String,
            i64,
            i64,
            Option<i64>,
            Option<i64>,
            i64,
            Option<String>,
        );
        let anchor_hist: Vec<AnchorHistRow> = {
            let mut stmt = tx.prepare_cached(
                "SELECT id, build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence, prev_status \
                 FROM anchor_history WHERE batch_id = ? AND action != 'rollback' ORDER BY id DESC",
            )?;
            let mapped = stmt.query_map([batch_id], |r| {
                Ok((
                    r.get(0)?,
                    r.get(1)?,
                    r.get(2)?,
                    r.get(3)?,
                    r.get(4)?,
                    r.get(5)?,
                    r.get(6)?,
                    r.get(7)?,
                ))
            })?;
            mapped.collect::<Result<Vec<_>, _>>()?
        };

        {
            let mut stmt_delete_anchor = tx.prepare_cached(
                "DELETE FROM build_anchors WHERE build_id = ? AND rva = ?",
            )?;
            let mut stmt_hist_delete_anchor = tx.prepare_cached(
                "INSERT INTO anchor_history(
                    build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                    prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', 'retracted', 'rollback', ?, ?, ?, ?)",
            )?;
            let mut stmt_restore_anchor = tx.prepare_cached(
                "UPDATE build_anchors SET entity_id = ?, confidence = ?, status = ?, \
                 agent_id = ?, batch_id = ?, evidence_ref = ?, updated_at_utc = ? \
                 WHERE build_id = ? AND rva = ?",
            )?;
            let mut stmt_hist_restore_anchor = tx.prepare_cached(
                "INSERT INTO anchor_history(
                    build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                    prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, 'active', ?, 'rollback', ?, ?, ?, ?)",
            )?;

            for (hist_id, build_id, rva, eid, prev_eid, prev_conf, cur_conf, prev_status) in
                anchor_hist
            {
                let ev = format!("rollback_of_anchor_history:{hist_id}");
                match prev_status.as_deref() {
                    None => {
                        stmt_delete_anchor.execute(params![build_id, rva])?;
                        stmt_hist_delete_anchor.execute(params![
                            build_id, rva, eid, eid, cur_conf, cur_conf, agent_id, rb_batch, ev,
                            now
                        ])?;
                    }
                    Some(pst) => {
                        let restored_eid = prev_eid.unwrap_or(eid);
                        let restored_conf = prev_conf.unwrap_or(cur_conf);
                        stmt_restore_anchor.execute(params![
                            restored_eid,
                            restored_conf,
                            pst,
                            agent_id,
                            rb_batch,
                            ev,
                            now,
                            build_id,
                            rva
                        ])?;
                        stmt_hist_restore_anchor.execute(params![
                            build_id,
                            rva,
                            restored_eid,
                            eid,
                            cur_conf,
                            restored_conf,
                            pst,
                            agent_id,
                            rb_batch,
                            ev,
                            now
                        ])?;
                    }
                }
                summary.anchors_reverted += 1;
            }
        }

        // 3. Retract notes created by batch_id.
        let notes_retracted = tx.execute(
            "UPDATE notes SET status = 'retracted' WHERE batch_id = ? AND status = 'active'",
            [batch_id],
        )?;
        summary.notes_retracted = notes_retracted;

        tx.commit()?;
        Ok(summary)
    }

    /// Carry active entity anchors from `old_pe_sha256` to `new_pe_sha256` using a `RelocReport`.
    ///
    /// Preserves `old_build`'s `Confirmed` claim/anchor confidence while marking carried-over
    /// anchors on `new_build` as `CarriedOver (20)` (or `AiGuess (10)` if `include_ai_guess`).
    /// Never overwrites `Confirmed (30)` anchors on `new_build`, and skips `Ambiguous`,
    /// `InlinedIntoCallers`, `Unmatched`, and matches below `req.min_score`.
    pub fn apply_reloc_carry_over(
        &mut self,
        req: &CarryOverRequest,
        report: &RelocReport,
    ) -> Result<CarryOverSummary, DbError> {
        let old_sha = normalize_sha(&req.old_pe_sha256)?;
        let new_sha = normalize_sha(&req.new_pe_sha256)?;
        let now = now_utc_iso();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;

        let old_build_id: String = tx
            .query_row(
                "SELECT build_id FROM builds WHERE pe_sha256 = ?",
                [&old_sha],
                |r| r.get(0),
            )
            .map_err(|_| {
                DbError::Message(format!(
                    "old build SHA-256 `{old_sha}` is not registered in this map database"
                ))
            })?;

        let new_build = Self::upsert_build_in_tx(
            &tx,
            &req.new_label,
            &new_sha,
            req.new_image_base,
            req.new_timestamp,
            req.new_size_of_image,
        )?;

        let mut old_anchors: HashMap<u32, (i64, MapConfidence, MapConfidence)> = HashMap::new();
        {
            let mut stmt = tx.prepare(
                "SELECT a.rva, a.entity_id, a.confidence, c.confidence
                 FROM build_anchors a
                 JOIN entity_claims c ON c.entity_id = a.entity_id
                 WHERE a.build_id = ? AND a.status = 'active' AND c.status = 'active'",
            )?;
            let mut rows = stmt.query([&old_build_id])?;
            while let Some(r) = rows.next()? {
                let rva = r.get::<_, i64>(0)? as u32;
                let eid: i64 = r.get(1)?;
                let anchor_c = MapConfidence::from_i64(r.get(2)?)?;
                let claim_c = MapConfidence::from_i64(r.get(3)?)?;
                old_anchors.insert(rva, (eid, anchor_c, claim_c));
            }
        }

        let mut summary = CarryOverSummary {
            old_build_id: old_build_id.clone(),
            new_build_id: new_build.build_id.clone(),
            batch_id: req.batch_id.clone(),
            ..CarryOverSummary::default()
        };

        let old_prefix: String = old_sha.chars().take(12).collect();

        for m in &report.matches {
            let RelocStatus::Matched { new_rva, wave, .. } = m.status else {
                summary.skipped_non_matched += 1;
                continue;
            };
            if m.confidence < req.min_score {
                summary.skipped_low_score += 1;
                continue;
            }
            let Some(&(entity_id, old_anchor_c, claim_c)) = old_anchors.get(&m.old_rva) else {
                summary.skipped_unmapped_old += 1;
                continue;
            };

            let effective_old = old_anchor_c.min(claim_c);
            if effective_old == MapConfidence::AiGuess && !req.include_ai_guess {
                summary.skipped_ai_guess += 1;
                continue;
            }
            let carry_conf = effective_old.min(MapConfidence::CarriedOver);

            let existing_new: Option<(i64, i64, String)> = tx
                .query_row(
                    "SELECT entity_id, confidence, status FROM build_anchors WHERE build_id = ? AND rva = ?",
                    params![new_build.build_id, new_rva as i64],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .ok();

            if let Some((ex_eid, ex_conf_i, ex_status)) = &existing_new {
                if ex_status == "active" {
                    let ex_conf = MapConfidence::from_i64(*ex_conf_i)?;
                    if ex_conf == MapConfidence::Confirmed {
                        summary.skipped_confirmed += 1;
                        continue;
                    }
                    if *ex_eid == entity_id && ex_conf >= carry_conf {
                        summary.unchanged += 1;
                        continue;
                    }
                }
            }

            let ev = format!(
                "reloc:{wave:?}:score={:.4}:changed={}:from={old_prefix}",
                m.confidence, m.code_changed
            );
            let (prev_eid, prev_conf, prev_status) = match &existing_new {
                Some((e, c, st)) => (Some(*e), Some(*c), Some(st.clone())),
                None => (None, None, None),
            };
            tx.execute(
                "INSERT INTO build_anchors(
                    build_id, rva, entity_id, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
                 ON CONFLICT(build_id, rva) DO UPDATE SET
                    entity_id = excluded.entity_id,
                    confidence = excluded.confidence,
                    status = 'active',
                    agent_id = excluded.agent_id,
                    batch_id = excluded.batch_id,
                    evidence_ref = excluded.evidence_ref,
                    updated_at_utc = excluded.updated_at_utc",
                params![
                    new_build.build_id,
                    new_rva as i64,
                    entity_id,
                    carry_conf.as_i64(),
                    req.agent_id,
                    req.batch_id,
                    ev,
                    now,
                ],
            )?;
            tx.execute(
                "INSERT INTO anchor_history(
                    build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                    prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', 'carry_over', ?, ?, ?, ?)",
                params![
                    new_build.build_id,
                    new_rva as i64,
                    entity_id,
                    prev_eid,
                    prev_conf,
                    carry_conf.as_i64(),
                    prev_status,
                    req.agent_id,
                    req.batch_id,
                    ev,
                    now,
                ],
            )?;
            if carry_conf == MapConfidence::AiGuess {
                summary.carried_ai_guess += 1;
            } else {
                summary.carried_over += 1;
            }
        }

        tx.commit()?;
        Ok(summary)
    }

    /// Seed unique 1:1 high-confidence (`High` / `BothAgree`) cross-game Rosetta Stone guesses
    /// into `target_pe_sha256` as `AiGuess (10)` entities/anchors inside a single `BEGIN IMMEDIATE`
    /// transaction.
    ///
    /// Never saves `RosettaOnly`, `RelocOnly`, `Disagree`, or `Unmatched` matches, never picks a
    /// winner when multiple `High` / `BothAgree` matches claim the same `target_rva` (all
    /// colliding sources are skipped, including when a colliding source is unnamed or below a
    /// requested score/margin floor), never overwrites any existing active anchor on the target
    /// build (regardless of confidence), and stores a strictly clean-room `evidence_ref`
    /// containing only agreement/scores and signal categories.
    pub fn seed_rosetta_guesses(
        &mut self,
        req: &RosettaSeedRequest,
        report: &RosettaReport,
    ) -> Result<RosettaSeedSummary, DbError> {
        let target_sha = normalize_sha(&req.target_pe_sha256)?;
        let now = now_utc_iso();
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let target_build = Self::upsert_build_in_tx(
            &tx,
            &req.target_label,
            &target_sha,
            req.target_image_base,
            req.target_timestamp,
            req.target_size_of_image,
        )?;

        let mut summary = RosettaSeedSummary {
            target_build_id: target_build.build_id.clone(),
            batch_id: req.batch_id.clone(),
            ..RosettaSeedSummary::default()
        };

        // Count every High/BothAgree claim per target_rva before per-row name/score/margin
        // filters so an unnamed or filtered colliding source cannot let another source silently
        // claim the same target.
        let mut target_claims: HashMap<u32, usize> = HashMap::new();
        for m in &report.matches {
            if m.confidence == RosettaConfidence::High && m.agreement == RosettaAgreement::BothAgree
            {
                if let Some(t) = m.target_rva {
                    *target_claims.entry(t).or_insert(0) += 1;
                }
            }
        }

        for m in &report.matches {
            if m.confidence != RosettaConfidence::High || m.agreement != RosettaAgreement::BothAgree
            {
                summary.skipped_not_high += 1;
                continue;
            }
            let Some(target_rva) = m.target_rva else {
                summary.skipped_not_high += 1;
                continue;
            };
            let Some(raw_name) = m.source_name.as_deref() else {
                summary.skipped_unnamed += 1;
                continue;
            };
            let name = raw_name.trim();
            if name.is_empty() {
                summary.skipped_unnamed += 1;
                continue;
            }
            let score = m.candidates.first().map_or(m.top_score, |c| c.score);
            if req.min_score > 0.0 && score < req.min_score {
                summary.skipped_low_score += 1;
                continue;
            }
            if req.min_margin > 0.0 && m.margin < req.min_margin {
                summary.skipped_ambiguous += 1;
                continue;
            }
            if target_claims.get(&target_rva).copied().unwrap_or(0) > 1 {
                summary.skipped_target_conflict += 1;
                continue;
            }

            let exists_active: bool = tx
                .query_row(
                    "SELECT 1 FROM build_anchors WHERE build_id = ? AND rva = ? AND status = 'active'",
                    params![target_build.build_id, target_rva as i64],
                    |_| Ok(()),
                )
                .is_ok();
            if exists_active {
                summary.skipped_existing += 1;
                continue;
            }

            let mut signal_kinds: Vec<&str> = m
                .candidates
                .first()
                .map(|c0| {
                    c0.signals
                        .iter()
                        .map(|s| s.split(':').next().unwrap_or("anchor"))
                        .collect()
                })
                .unwrap_or_default();
            signal_kinds.sort_unstable();
            signal_kinds.dedup();
            let kind_summary = if signal_kinds.is_empty() {
                "none".to_string()
            } else {
                signal_kinds.join(",")
            };
            let ev = if let Some(rp) = m.reloc_pick.as_ref() {
                format!(
                    "rosetta:both_agree:score={:.4}:reloc={:.4}:signals={kind_summary}",
                    score, rp.score
                )
            } else {
                format!("rosetta:both_agree:score={:.4}:signals={kind_summary}", score)
            };

            tx.execute(
                "INSERT INTO entities(kind, canonical_key, created_at_utc) VALUES ('function', NULL, ?)",
                [&now],
            )?;
            let entity_id = tx.last_insert_rowid();

            let conf_i = MapConfidence::AiGuess.as_i64();
            tx.execute(
                "INSERT INTO entity_claims(
                    entity_id, name, signature, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                ) VALUES (?, ?, NULL, ?, 'active', ?, ?, ?, ?)",
                params![
                    entity_id,
                    name,
                    conf_i,
                    req.agent_id,
                    req.batch_id,
                    ev,
                    now
                ],
            )?;
            tx.execute(
                "INSERT INTO claim_history(
                    entity_id, prev_name, new_name, prev_signature, new_signature,
                    prev_confidence, new_confidence, prev_status, new_status,
                    action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, NULL, ?, NULL, NULL, NULL, ?, NULL, 'active', 'rosetta_seed', ?, ?, ?, ?)",
                params![
                    entity_id,
                    name,
                    conf_i,
                    req.agent_id,
                    req.batch_id,
                    ev,
                    now
                ],
            )?;

            tx.execute(
                "INSERT INTO build_anchors(
                    build_id, rva, entity_id, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
                 ON CONFLICT(build_id, rva) DO UPDATE SET
                    entity_id = excluded.entity_id,
                    confidence = excluded.confidence,
                    status = 'active',
                    agent_id = excluded.agent_id,
                    batch_id = excluded.batch_id,
                    evidence_ref = excluded.evidence_ref,
                    updated_at_utc = excluded.updated_at_utc",
                params![
                    target_build.build_id,
                    target_rva as i64,
                    entity_id,
                    conf_i,
                    req.agent_id,
                    req.batch_id,
                    ev,
                    now
                ],
            )?;
            tx.execute(
                "INSERT INTO anchor_history(
                    build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                    prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, NULL, NULL, ?, NULL, 'active', 'rosetta_seed', ?, ?, ?, ?)",
                params![
                    target_build.build_id,
                    target_rva as i64,
                    entity_id,
                    conf_i,
                    req.agent_id,
                    req.batch_id,
                    ev,
                    now
                ],
            )?;

            summary.seeded += 1;
        }

        tx.commit()?;
        Ok(summary)
    }

    /// Bulk-import `(rva, name)` symbols into a build inside a single `BEGIN IMMEDIATE`
    /// transaction with placeholder filtering, out-of-range/duplicate accounting,
    /// confidence-tier protection, dry-run rollback, and full [`MapDb::rollback_batch`] support.
    pub fn import_symbols(
        &mut self,
        req: &ImportSymbolsRequest,
        symbols: &[(u32, String)],
    ) -> Result<ImportSymbolsSummary, DbError> {
        let sha = normalize_sha(&req.pe_sha256)?;
        let batch_id = req.batch_id.trim();
        if batch_id.is_empty() {
            return Err(DbError::Message("batch_id cannot be empty".to_string()));
        }
        let agent_id = req.agent_id.trim();
        if agent_id.is_empty() {
            return Err(DbError::Message("agent_id cannot be empty".to_string()));
        }
        let fallback_label = req
            .build_label
            .clone()
            .unwrap_or_else(|| build_id_for_sha(&sha));
        let now = now_utc_iso();
        let conf_i = req.confidence.as_i64();
        let kind_str = req.kind.as_str();
        let evidence_ref = req.evidence_ref.as_str();

        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Immediate)?;
        let build = Self::upsert_build_in_tx(
            &tx,
            &fallback_label,
            &sha,
            req.image_base,
            req.timestamp,
            req.size_of_image,
        )?;

        let mut summary = ImportSymbolsSummary {
            build_id: build.build_id.clone(),
            batch_id: batch_id.to_string(),
            dry_run: req.dry_run,
            ..ImportSymbolsSummary::default()
        };

        {
            let mut stmt_find_anchor = tx.prepare_cached(
                "SELECT entity_id, confidence, status FROM build_anchors WHERE build_id = ? AND rva = ?",
            )?;
            let mut stmt_find_claim = tx.prepare_cached(
                "SELECT name, signature, confidence, status FROM entity_claims WHERE entity_id = ?",
            )?;
            let mut stmt_insert_entity = tx.prepare_cached(
                "INSERT INTO entities(kind, canonical_key, created_at_utc) VALUES (?, NULL, ?)",
            )?;
            let mut stmt_upsert_claim = tx.prepare_cached(
                "INSERT INTO entity_claims(
                    entity_id, name, signature, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
                 ON CONFLICT(entity_id) DO UPDATE SET
                    name = excluded.name,
                    signature = excluded.signature,
                    confidence = excluded.confidence,
                    status = 'active',
                    agent_id = excluded.agent_id,
                    batch_id = excluded.batch_id,
                    evidence_ref = excluded.evidence_ref,
                    updated_at_utc = excluded.updated_at_utc",
            )?;
            let mut stmt_insert_claim_hist = tx.prepare_cached(
                "INSERT INTO claim_history(
                    entity_id, prev_name, new_name, prev_signature, new_signature,
                    prev_confidence, new_confidence, prev_status, new_status,
                    action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)",
            )?;
            let mut stmt_upsert_anchor = tx.prepare_cached(
                "INSERT INTO build_anchors(
                    build_id, rva, entity_id, confidence, status, agent_id, batch_id, evidence_ref, updated_at_utc
                ) VALUES (?, ?, ?, ?, 'active', ?, ?, ?, ?)
                 ON CONFLICT(build_id, rva) DO UPDATE SET
                    entity_id = excluded.entity_id,
                    confidence = excluded.confidence,
                    status = 'active',
                    agent_id = excluded.agent_id,
                    batch_id = excluded.batch_id,
                    evidence_ref = excluded.evidence_ref,
                    updated_at_utc = excluded.updated_at_utc",
            )?;
            let mut stmt_insert_anchor_hist = tx.prepare_cached(
                "INSERT INTO anchor_history(
                    build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                    prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
                ) VALUES (?, ?, ?, ?, ?, ?, ?, 'active', ?, ?, ?, ?, ?)",
            )?;

            let mut seen_rvas: HashSet<u32> = HashSet::with_capacity(symbols.len());

            for (rva, raw_name) in symbols {
                summary.total_input += 1;
                let name = raw_name.trim();
                if is_placeholder_symbol_name(name) {
                    summary.skipped_placeholders += 1;
                    continue;
                }
                if *rva == 0 || (req.size_of_image > 0 && *rva >= req.size_of_image) {
                    summary.skipped_out_of_range += 1;
                    continue;
                }
                if !seen_rvas.insert(*rva) {
                    summary.skipped_duplicates += 1;
                    continue;
                }

                let rva_i = *rva as i64;
                let existing_anchor: Option<(i64, i64, String)> = stmt_find_anchor
                    .query_row(params![build.build_id.as_str(), rva_i], |r| {
                        Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                    })
                    .optional()?;

                match existing_anchor {
                    None => {
                        stmt_insert_entity.execute(params![kind_str, now.as_str()])?;
                        let entity_id = tx.last_insert_rowid();
                        stmt_upsert_claim.execute(params![
                            entity_id,
                            name,
                            None::<&str>,
                            conf_i,
                            agent_id,
                            batch_id,
                            evidence_ref,
                            now.as_str(),
                        ])?;
                        stmt_insert_claim_hist.execute(params![
                            entity_id,
                            None::<&str>,
                            name,
                            None::<&str>,
                            None::<&str>,
                            None::<i64>,
                            conf_i,
                            None::<&str>,
                            "import_symbols",
                            agent_id,
                            batch_id,
                            evidence_ref,
                            now.as_str(),
                        ])?;
                        stmt_upsert_anchor.execute(params![
                            build.build_id.as_str(),
                            rva_i,
                            entity_id,
                            conf_i,
                            agent_id,
                            batch_id,
                            evidence_ref,
                            now.as_str(),
                        ])?;
                        stmt_insert_anchor_hist.execute(params![
                            build.build_id.as_str(),
                            rva_i,
                            entity_id,
                            None::<i64>,
                            None::<i64>,
                            conf_i,
                            None::<&str>,
                            "import_symbols",
                            agent_id,
                            batch_id,
                            evidence_ref,
                            now.as_str(),
                        ])?;
                        summary.inserted += 1;
                    }
                    Some((entity_id, prev_anchor_conf_i, prev_anchor_status))
                        if prev_anchor_status != "active" =>
                    {
                        let existing_claim: Option<(String, Option<String>, i64, String)> =
                            stmt_find_claim
                                .query_row([entity_id], |r| {
                                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                                })
                                .optional()?;

                        let mut write_claim = true;
                        let mut claim_action = "import_reactivate";
                        let mut new_sig: Option<&str> = None;

                        if let Some((
                            ref prev_name,
                            ref prev_sig,
                            prev_claim_conf_i,
                            ref prev_claim_status,
                        )) = existing_claim
                        {
                            if prev_claim_status == "active" {
                                let prev_claim_conf = MapConfidence::from_i64(prev_claim_conf_i)?;
                                if prev_name == name
                                    && prev_claim_conf >= req.confidence
                                    && (!req.force || prev_claim_conf == req.confidence)
                                {
                                    write_claim = false;
                                } else if prev_claim_conf > req.confidence && !req.force {
                                    summary.skipped_higher_confidence += 1;
                                    continue;
                                } else {
                                    if prev_name == name {
                                        new_sig = prev_sig.as_deref();
                                    }
                                    if req.force && prev_claim_conf > req.confidence {
                                        claim_action = "import_force";
                                    }
                                }
                            }
                        }

                        if write_claim {
                            let (prev_name, prev_sig, prev_conf, prev_status) =
                                match &existing_claim {
                                    Some((n, s, c, st)) => (
                                        Some(n.as_str()),
                                        s.as_deref(),
                                        Some(*c),
                                        Some(st.as_str()),
                                    ),
                                    None => (None, None, None, None),
                                };
                            stmt_upsert_claim.execute(params![
                                entity_id,
                                name,
                                new_sig,
                                conf_i,
                                agent_id,
                                batch_id,
                                evidence_ref,
                                now.as_str(),
                            ])?;
                            stmt_insert_claim_hist.execute(params![
                                entity_id,
                                prev_name,
                                name,
                                prev_sig,
                                new_sig,
                                prev_conf,
                                conf_i,
                                prev_status,
                                claim_action,
                                agent_id,
                                batch_id,
                                evidence_ref,
                                now.as_str(),
                            ])?;
                        }

                        stmt_upsert_anchor.execute(params![
                            build.build_id.as_str(),
                            rva_i,
                            entity_id,
                            conf_i,
                            agent_id,
                            batch_id,
                            evidence_ref,
                            now.as_str(),
                        ])?;
                        stmt_insert_anchor_hist.execute(params![
                            build.build_id.as_str(),
                            rva_i,
                            entity_id,
                            Some(entity_id),
                            Some(prev_anchor_conf_i),
                            conf_i,
                            Some(prev_anchor_status.as_str()),
                            "import_reactivate",
                            agent_id,
                            batch_id,
                            evidence_ref,
                            now.as_str(),
                        ])?;
                        summary.inserted += 1;
                    }
                    Some((entity_id, prev_anchor_conf_i, prev_anchor_status)) => {
                        let prev_anchor_conf = MapConfidence::from_i64(prev_anchor_conf_i)?;
                        let existing_claim: Option<(String, Option<String>, i64, String)> =
                            stmt_find_claim
                                .query_row([entity_id], |r| {
                                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                                })
                                .optional()?;

                        match existing_claim {
                            Some((prev_name, prev_sig, prev_claim_conf_i, prev_claim_status))
                                if prev_claim_status == "active" =>
                            {
                                let prev_claim_conf = MapConfidence::from_i64(prev_claim_conf_i)?;
                                let eff_conf = prev_anchor_conf.min(prev_claim_conf);
                                let max_conf = prev_anchor_conf.max(prev_claim_conf);

                                if prev_name == name
                                    && eff_conf >= req.confidence
                                    && (!req.force
                                        || (prev_anchor_conf == req.confidence
                                            && prev_claim_conf == req.confidence))
                                {
                                    summary.unchanged += 1;
                                    continue;
                                }
                                if max_conf > req.confidence && !req.force {
                                    summary.skipped_higher_confidence += 1;
                                    continue;
                                }

                                let action = if req.force && max_conf > req.confidence {
                                    "import_force"
                                } else if req.confidence > eff_conf {
                                    "import_upgrade"
                                } else {
                                    "import_replace"
                                };

                                if prev_name != name || prev_claim_conf != req.confidence {
                                    let new_sig = if prev_name == name {
                                        prev_sig.as_deref()
                                    } else {
                                        None
                                    };
                                    stmt_upsert_claim.execute(params![
                                        entity_id,
                                        name,
                                        new_sig,
                                        conf_i,
                                        agent_id,
                                        batch_id,
                                        evidence_ref,
                                        now.as_str(),
                                    ])?;
                                    stmt_insert_claim_hist.execute(params![
                                        entity_id,
                                        Some(prev_name.as_str()),
                                        name,
                                        prev_sig.as_deref(),
                                        new_sig,
                                        Some(prev_claim_conf_i),
                                        conf_i,
                                        Some(prev_claim_status.as_str()),
                                        action,
                                        agent_id,
                                        batch_id,
                                        evidence_ref,
                                        now.as_str(),
                                    ])?;
                                }

                                if prev_anchor_conf != req.confidence {
                                    stmt_upsert_anchor.execute(params![
                                        build.build_id.as_str(),
                                        rva_i,
                                        entity_id,
                                        conf_i,
                                        agent_id,
                                        batch_id,
                                        evidence_ref,
                                        now.as_str(),
                                    ])?;
                                    stmt_insert_anchor_hist.execute(params![
                                        build.build_id.as_str(),
                                        rva_i,
                                        entity_id,
                                        Some(entity_id),
                                        Some(prev_anchor_conf_i),
                                        conf_i,
                                        Some(prev_anchor_status.as_str()),
                                        action,
                                        agent_id,
                                        batch_id,
                                        evidence_ref,
                                        now.as_str(),
                                    ])?;
                                }

                                summary.updated += 1;
                            }
                            other_claim => {
                                let (prev_name, prev_sig, prev_conf, prev_status, claim_action) =
                                    match &other_claim {
                                        Some((n, s, c, st)) => (
                                            Some(n.as_str()),
                                            s.as_deref(),
                                            Some(*c),
                                            Some(st.as_str()),
                                            "import_reactivate",
                                        ),
                                        None => (None, None, None, None, "import_symbols"),
                                    };
                                stmt_upsert_claim.execute(params![
                                    entity_id,
                                    name,
                                    None::<&str>,
                                    conf_i,
                                    agent_id,
                                    batch_id,
                                    evidence_ref,
                                    now.as_str(),
                                ])?;
                                stmt_insert_claim_hist.execute(params![
                                    entity_id,
                                    prev_name,
                                    name,
                                    prev_sig,
                                    None::<&str>,
                                    prev_conf,
                                    conf_i,
                                    prev_status,
                                    claim_action,
                                    agent_id,
                                    batch_id,
                                    evidence_ref,
                                    now.as_str(),
                                ])?;

                                if req.confidence > prev_anchor_conf {
                                    stmt_upsert_anchor.execute(params![
                                        build.build_id.as_str(),
                                        rva_i,
                                        entity_id,
                                        conf_i,
                                        agent_id,
                                        batch_id,
                                        evidence_ref,
                                        now.as_str(),
                                    ])?;
                                    stmt_insert_anchor_hist.execute(params![
                                        build.build_id.as_str(),
                                        rva_i,
                                        entity_id,
                                        Some(entity_id),
                                        Some(prev_anchor_conf_i),
                                        conf_i,
                                        Some(prev_anchor_status.as_str()),
                                        "import_upgrade",
                                        agent_id,
                                        batch_id,
                                        evidence_ref,
                                        now.as_str(),
                                    ])?;
                                }

                                summary.inserted += 1;
                            }
                        }
                    }
                }
            }
        }

        if req.dry_run {
            tx.rollback()?;
        } else {
            tx.commit()?;
        }
        Ok(summary)
    }

    /// Return active `(rva, name, effective_confidence)` overlays for `pe_sha256`.
    pub fn symbols_for_build(
        &self,
        pe_sha256: &str,
        min_confidence: MapConfidence,
    ) -> Result<Vec<(u32, String, MapConfidence)>, DbError> {
        let sha = normalize_sha(pe_sha256)?;
        let mut stmt = self.conn.prepare(
            "SELECT a.rva, c.name, a.confidence, c.confidence
             FROM build_anchors a
             JOIN builds b ON b.build_id = a.build_id
             JOIN entity_claims c ON c.entity_id = a.entity_id
             WHERE b.pe_sha256 = ?
               AND a.status = 'active'
               AND c.status = 'active'
               AND MIN(a.confidence, c.confidence) >= ?
             ORDER BY a.rva",
        )?;
        let mut rows = stmt.query(params![sha, min_confidence.as_i64()])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            let rva = r.get::<_, i64>(0)? as u32;
            let name: String = r.get(1)?;
            let eff = MapConfidence::from_i64(r.get(2)?)?.min(MapConfidence::from_i64(r.get(3)?)?);
            out.push((rva, name, eff));
        }
        Ok(out)
    }

    /// Return active note bodies attached to `(pe_sha256, rva)` if any.
    pub fn notes_for_anchor(&self, pe_sha256: &str, rva: u32) -> Result<Vec<NoteRecord>, DbError> {
        let sha = normalize_sha(pe_sha256)?;
        let mut stmt = self.conn.prepare(
            "SELECT n.note_id, n.entity_id, n.body, n.confidence, n.status, n.agent_id, n.batch_id, n.evidence_ref, n.created_at_utc
             FROM notes n
             JOIN build_anchors a ON a.entity_id = n.entity_id
             JOIN builds b ON b.build_id = a.build_id
             WHERE b.pe_sha256 = ? AND a.rva = ? AND a.status = 'active' AND n.status = 'active'
             ORDER BY n.note_id",
        )?;
        let mut rows = stmt.query(params![sha, rva as i64])?;
        let mut out = Vec::new();
        while let Some(r) = rows.next()? {
            out.push(NoteRecord {
                note_id: r.get(0)?,
                entity_id: r.get(1)?,
                body: r.get(2)?,
                confidence: MapConfidence::from_i64(r.get(3)?)?,
                status: r.get(4)?,
                agent_id: r.get(5)?,
                batch_id: r.get(6)?,
                evidence_ref: r.get(7)?,
                created_at_utc: r.get(8)?,
            });
        }
        Ok(out)
    }

    /// Export active map claims as deterministic JSONL.
    ///
    /// When `clean_room` is `true`, strips all per-build RVAs, anchors, build IDs,
    /// SHA-256 hashes, and image bases so the output stays free of address leaks.
    pub fn export_jsonl(&self, clean_room: bool) -> Result<String, DbError> {
        let mut stmt = self.conn.prepare(
            "SELECT e.entity_id, e.kind, c.name, c.signature, c.confidence,
                    c.agent_id, c.batch_id, c.evidence_ref
             FROM entity_claims c
             JOIN entities e ON e.entity_id = c.entity_id
             WHERE c.status = 'active'
             ORDER BY e.entity_id",
        )?;
        let mut note_stmt = self.conn.prepare(
            "SELECT body, confidence, agent_id, batch_id, evidence_ref \
             FROM notes WHERE entity_id = ? AND status = 'active' ORDER BY note_id",
        )?;
        let mut anchor_stmt = self.conn.prepare(
            "SELECT a.build_id, b.label, a.rva, a.confidence, c.confidence \
             FROM build_anchors a \
             JOIN builds b ON b.build_id = a.build_id \
             JOIN entity_claims c ON c.entity_id = a.entity_id \
             WHERE a.entity_id = ? AND a.status = 'active' \
             ORDER BY a.build_id, a.rva",
        )?;

        let mut out = String::new();
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let entity_id: i64 = r.get(0)?;
            let kind: String = r.get(1)?;
            let name: String = r.get(2)?;
            let signature: Option<String> = r.get(3)?;
            let conf = MapConfidence::from_i64(r.get(4)?)?;
            let agent_id: String = r.get(5)?;
            let batch_id: String = r.get(6)?;
            let evidence_ref: String = r.get(7)?;

            let mut notes = Vec::new();
            let mut nrows = note_stmt.query([entity_id])?;
            while let Some(nr) = nrows.next()? {
                notes.push(json!({
                    "body": nr.get::<_, String>(0)?,
                    "confidence": MapConfidence::from_i64(nr.get(1)?)?.as_str(),
                    "agent_id": nr.get::<_, String>(2)?,
                    "batch_id": nr.get::<_, String>(3)?,
                    "evidence_ref": nr.get::<_, String>(4)?,
                }));
            }

            let mut obj = json!({
                "schema": MAP_SCHEMA_V1,
                "entity_id": entity_id,
                "kind": kind,
                "name": name,
                "signature": signature,
                "confidence": conf.as_str(),
                "agent_id": agent_id,
                "batch_id": batch_id,
                "evidence_ref": evidence_ref,
                "notes": notes,
            });

            if !clean_room {
                let mut anchors = Vec::new();
                let mut arows = anchor_stmt.query([entity_id])?;
                while let Some(ar) = arows.next()? {
                    let rva = ar.get::<_, i64>(2)? as u32;
                    let anchor_c = MapConfidence::from_i64(ar.get(3)?)?;
                    let claim_c = MapConfidence::from_i64(ar.get(4)?)?;
                    anchors.push(json!({
                        "build_id": ar.get::<_, String>(0)?,
                        "build_label": ar.get::<_, String>(1)?,
                        "rva": rva,
                        "rva_hex": format!("0x{rva:x}"),
                        "anchor_confidence": anchor_c.as_str(),
                        "effective_confidence": anchor_c.min(claim_c).as_str(),
                    }));
                }
                obj["anchors"] = json!(anchors);
            }

            out.push_str(&serde_json::to_string(&obj)?);
            out.push('\n');
        }
        Ok(out)
    }

    /// Query `PRAGMA data_version` to cheaply detect external WAL/commit updates on the same connection.
    pub fn data_version(&self) -> Result<i64, DbError> {
        let ver: i64 = self.conn.query_row("PRAGMA data_version", [], |r| r.get(0))?;
        Ok(ver)
    }

    /// Query a cross-connection watermark
    /// `(max_claim_hist_id, max_anchor_hist_id, max_note_id, build_count, active_note_count)`
    /// so freshly opened read-only polling handles reliably detect WAL updates, including note rollbacks.
    pub fn change_watermark(&self) -> Result<(i64, i64, i64, i64, i64), DbError> {
        let wm = self.conn.query_row(
            "SELECT \
               (SELECT COALESCE(MAX(id), 0) FROM claim_history), \
               (SELECT COALESCE(MAX(id), 0) FROM anchor_history), \
               (SELECT COALESCE(MAX(note_id), 0) FROM notes), \
               (SELECT COUNT(*) FROM builds), \
               (SELECT COUNT(*) FROM notes WHERE status = 'active')",
            [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )?;
        Ok(wm)
    }

    /// Hashes and registration times of all builds. Tells two map files apart that happen to have
    /// the same watermark.
    pub fn builds_identity(&self) -> Result<Vec<(String, String)>, DbError> {
        let mut stmt = self
            .conn
            .prepare("SELECT pe_sha256, created_at_utc FROM builds ORDER BY build_id")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Look up an active entity detail by `(build_id, rva)` anchor, returning `None` if absent.
    pub fn show_by_build_anchor(
        &self,
        build_id: &str,
        rva: u32,
    ) -> Result<Option<EntityDetail>, DbError> {
        let entity_id: Option<i64> = self
            .conn
            .query_row(
                "SELECT entity_id FROM build_anchors WHERE build_id = ? AND rva = ? AND status = 'active'",
                params![build_id, rva as i64],
                |r| r.get(0),
            )
            .optional()?;
        match entity_id {
            Some(eid) => Ok(Some(self.show_entity(eid)?)),
            None => Ok(None),
        }
    }

    /// Read active function anchors, claims, note counts, and recent claim history for live-view
    /// polling. Named globals, vtables and classes are left out: they are not functions.
    ///
    /// Matches `pe_sha256` when provided; otherwise selects the most recently registered build.
    pub fn live_snapshot(
        &self,
        pe_sha256: Option<&str>,
        recent_limit: usize,
    ) -> Result<Option<MapLiveSnapshot>, DbError> {
        // Hold a single deferred read transaction across all queries for WAL snapshot isolation.
        let _read_tx = ReadTxGuard::begin(&self.conn)?;

        let build_opt = if let Some(sha_raw) = pe_sha256 {
            let sha = normalize_sha(sha_raw)?;
            self.conn
                .query_row(
                    "SELECT build_id, label, pe_sha256, image_base FROM builds WHERE pe_sha256 = ?",
                    [sha],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)? as u64,
                        ))
                    },
                )
                .optional()?
        } else {
            self.conn
                .query_row(
                    "SELECT build_id, label, pe_sha256, image_base FROM builds ORDER BY created_at_utc DESC, rowid DESC LIMIT 1",
                    [],
                    |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)? as u64,
                        ))
                    },
                )
                .optional()?
        };

        let Some((build_id, build_label, build_sha, image_base)) = build_opt else {
            return Ok(None);
        };
        let data_version = self.data_version()?;

        let mut stmt = self.conn.prepare(
            "SELECT a.rva, a.entity_id, c.name, c.signature,
                    MIN(a.confidence, c.confidence) AS eff_conf,
                    c.agent_id, c.batch_id, c.evidence_ref,
                    CASE WHEN a.updated_at_utc >= c.updated_at_utc THEN a.updated_at_utc ELSE c.updated_at_utc END AS updated_at,
                    (SELECT COUNT(*) FROM notes n WHERE n.entity_id = a.entity_id AND n.status = 'active') AS note_count
             FROM build_anchors a
             JOIN entity_claims c ON c.entity_id = a.entity_id
             JOIN entities e ON e.entity_id = a.entity_id AND e.kind = 'function'
             WHERE a.build_id = ? AND a.status = 'active' AND c.status = 'active'
             ORDER BY a.rva",
        )?;
        let mut anchors = Vec::new();
        let mut rows = stmt.query([&build_id])?;
        while let Some(r) = rows.next()? {
            anchors.push(MapLiveAnchor {
                rva: r.get::<_, i64>(0)? as u32,
                entity_id: r.get(1)?,
                name: r.get(2)?,
                signature: r.get(3)?,
                confidence: MapConfidence::from_i64(r.get(4)?)?,
                agent_id: r.get(5)?,
                batch_id: r.get(6)?,
                evidence_ref: r.get(7)?,
                updated_at_utc: r.get(8)?,
                note_count: r.get::<_, i64>(9)?.max(0) as usize,
            });
        }

        let recent_claims = self.history(None, None, recent_limit)?;

        Ok(Some(MapLiveSnapshot {
            build_id,
            build_label,
            pe_sha256: build_sha,
            image_base,
            data_version,
            anchors,
            recent_claims,
        }))
    }
}

/// RAII guard for a SQLite `BEGIN DEFERRED` read snapshot on a shared `&Connection`.
struct ReadTxGuard<'a>(&'a Connection);

impl<'a> ReadTxGuard<'a> {
    fn begin(conn: &'a Connection) -> Result<Self, DbError> {
        conn.execute_batch("BEGIN DEFERRED")?;
        Ok(Self(conn))
    }
}

impl Drop for ReadTxGuard<'_> {
    fn drop(&mut self) {
        let _ = self.0.execute_batch("ROLLBACK");
    }
}

/// Active anchor + claim metadata row for the live progress view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapLiveAnchor {
    pub rva: u32,
    pub entity_id: i64,
    pub name: String,
    pub signature: Option<String>,
    pub confidence: MapConfidence,
    pub agent_id: String,
    pub batch_id: String,
    pub evidence_ref: String,
    pub updated_at_utc: String,
    pub note_count: usize,
}

/// Snapshot of active map state for one build returned by [`MapDb::live_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MapLiveSnapshot {
    pub build_id: String,
    pub build_label: String,
    pub pe_sha256: String,
    pub image_base: u64,
    pub data_version: i64,
    pub anchors: Vec<MapLiveAnchor>,
    pub recent_claims: Vec<ClaimHistoryRow>,
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::{
        is_placeholder_symbol_name, ImportSymbolsRequest, MapConfidence, MapDb, MapEntityKind,
    };

    static UNIT_TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    fn unit_temp_dir(label: &str) -> std::path::PathBuf {
        let n = UNIT_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "callscope_map_unit_{}_{}_{}",
            std::process::id(),
            n,
            label
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create unit temp dir");
        dir
    }

    #[test]
    fn placeholder_symbol_name_detection() {
        for placeholder in [
            "",
            "   ",
            "\t\n",
            "FUN_140001000",
            "fun_140001000",
            "FUN_140001000_1",
            "sub_1000",
            "SUB_14000ABCD",
            "sub_1000_0",
            "sub_1000_cold",
            "fcn_140001000",
            "fcn.140001000",
            "nullsub_42",
            "thunk_FUN_140001000",
            "j_sub_1200",
            "j_FUN_140001000",
            "j_nullsub_7",
            "loc_1004",
            "locret_1050",
            "DAT_140002000",
            "LAB_140001020",
            "unk_140002000",
            "off_140002000",
            "byte_140002000",
            "word_140002002",
            "dword_140002004",
            "qword_140002008",
            "xmmword_140002010",
            "ymmword_140002020",
            "  FUN_140001000  ",
        ] {
            assert!(
                is_placeholder_symbol_name(placeholder),
                "expected `{placeholder}` to be detected as placeholder"
            );
        }

        for real in [
            "sub_menu",
            "sub_total",
            "byte_count",
            "word_wrap",
            "fun_fact",
            "data_ptr",
            "label_text",
            "Player::Update",
            "sub_1000_init",
            "FUN_140001000_helper",
            "sub_",
            "FUN_140001000_",
            "offset_table",
            "loc_manager",
        ] {
            assert!(
                !is_placeholder_symbol_name(real),
                "expected real symbol `{real}` NOT to be treated as placeholder"
            );
        }
    }

    #[test]
    fn import_symbols_validates_inputs_and_reactivates_retracted_anchors() {
        let dir = unit_temp_dir("reactivate");
        let map_path = dir.join("unit.map.sqlite3");
        let sha = "1111111111111111111111111111111111111111111111111111111111111111";
        let mut db = MapDb::init(&map_path, Some("unit")).expect("init map");

        let bad_batch = db.import_symbols(
            &ImportSymbolsRequest {
                pe_sha256: sha.to_string(),
                build_label: Some("v1".to_string()),
                image_base: 0x1_4000_0000,
                timestamp: 1,
                size_of_image: 0x10_000,
                kind: MapEntityKind::Function,
                confidence: MapConfidence::AiGuess,
                agent_id: "tester".to_string(),
                batch_id: "   ".to_string(),
                evidence_ref: "symbol-import".to_string(),
                force: false,
                dry_run: false,
            },
            &[(0x1000, "Actor::Tick".to_string())],
        );
        assert!(bad_batch.is_err());

        let bad_agent = db.import_symbols(
            &ImportSymbolsRequest {
                pe_sha256: sha.to_string(),
                build_label: Some("v1".to_string()),
                image_base: 0x1_4000_0000,
                timestamp: 1,
                size_of_image: 0x10_000,
                kind: MapEntityKind::Function,
                confidence: MapConfidence::AiGuess,
                agent_id: "".to_string(),
                batch_id: "b1".to_string(),
                evidence_ref: "symbol-import".to_string(),
                force: false,
                dry_run: false,
            },
            &[(0x1000, "Actor::Tick".to_string())],
        );
        assert!(bad_agent.is_err());

        // Seed an anchor + claim, then mark both retracted to test inactive-anchor reactivation.
        let seed_req = ImportSymbolsRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("v1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            kind: MapEntityKind::Function,
            confidence: MapConfidence::AiGuess,
            agent_id: "tester".to_string(),
            batch_id: "seed".to_string(),
            evidence_ref: "symbol-import".to_string(),
            force: false,
            dry_run: false,
        };
        let s1 = db
            .import_symbols(&seed_req, &[(0x1000, "OldName".to_string())])
            .expect("seed import");
        assert_eq!(s1.inserted, 1);

        db.conn
            .execute("UPDATE build_anchors SET status = 'retracted' WHERE rva = 4096", [])
            .expect("retract anchor");
        db.conn
            .execute("UPDATE entity_claims SET status = 'retracted'", [])
            .expect("retract claim");
        assert!(db
            .symbols_for_build(sha, MapConfidence::AiGuess)
            .unwrap()
            .is_empty());

        let react_req = ImportSymbolsRequest {
            batch_id: "reactivate-1".to_string(),
            confidence: MapConfidence::CarriedOver,
            ..seed_req
        };
        let s2 = db
            .import_symbols(&react_req, &[(0x1000, "ReactivatedName".to_string())])
            .expect("reactivate import");
        assert_eq!(s2.inserted, 1);
        assert_eq!(s2.updated, 0);
        assert_eq!(
            db.symbols_for_build(sha, MapConfidence::AiGuess).unwrap(),
            vec![(
                0x1000,
                "ReactivatedName".to_string(),
                MapConfidence::CarriedOver
            )]
        );

        // Rolling back reactivation restores retracted status cleanly.
        let rb = db
            .rollback_batch("reactivate-1", "undo")
            .expect("rollback reactivation");
        assert_eq!(rb.claims_reverted, 1);
        assert_eq!(rb.anchors_reverted, 1);
        assert!(db
            .symbols_for_build(sha, MapConfidence::AiGuess)
            .unwrap()
            .is_empty());

        let _ = fs::remove_dir_all(&dir);
    }
}

