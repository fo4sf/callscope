//! Indexed `callmap.sqlite.v1` cache writer (direct from analysis state or from `callmap.v1` JSON)
//! and authorizer-guarded read-only query interface mirroring `scripts/callmap_sqlite.py`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{self, BufReader, Read as _, Seek as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use graph::{CallGraph, ResolvedImport};
use hookaudit::HookAuditReport;
use indexmap::IndexSet;
use pe64::{AddrRange, EhKind, MemoryGuard, MemoryLimitExceeded, Pe64, SymbolTable, UnwindInfo};
use rtti::{
    corresponding_vtables, BaseClassInfo, ClassInfo, RttiIndex, VcallCandidate, VtableInfo,
    CHD_MULTINH, CHD_VIRTINH,
};
use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
use rusqlite::types::ValueRef;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension as _, Transaction};
use serde::de::{self, DeserializeSeed, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

/// Canonical input bundle schema tag.
pub const CALLMAP_SCHEMA_V1: &str = "callmap.v1";
/// Canonical local SQLite cache schema tag.
pub const SQLITE_CACHE_SCHEMA_V1: &str = "callmap.sqlite.v1";

const GUARD_ROW_INTERVAL: usize = 16_384;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Error returned by SQLite cache ingestion and query operations.
#[derive(Debug)]
pub enum DbError {
    /// Cooperative `--max-ram` or `--max-disk` ceiling reached (CLI exit code 3).
    MemoryLimit(MemoryLimitExceeded),
    /// Missing database or bundle file.
    NotFound(PathBuf),
    /// Validation, target resolution, or query error.
    Message(String),
    /// Filesystem I/O failure.
    Io { path: PathBuf, source: io::Error },
    /// Underlying SQLite error.
    Sqlite(rusqlite::Error),
    /// JSON parse or serialization error.
    Json(serde_json::Error),
}

impl fmt::Display for DbError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MemoryLimit(e) => write!(f, "{e}"),
            Self::NotFound(p) => write!(f, "SQLite database not found: {}", p.display()),
            Self::Message(msg) => write!(f, "{msg}"),
            Self::Io { path, source } => write!(f, "I/O error on `{}`: {source}", path.display()),
            Self::Sqlite(e) => write!(f, "SQLite error: {e}"),
            Self::Json(e) => write!(f, "JSON error: {e}"),
        }
    }
}

impl std::error::Error for DbError {}

impl From<MemoryLimitExceeded> for DbError {
    fn from(e: MemoryLimitExceeded) -> Self {
        Self::MemoryLimit(e)
    }
}

impl From<rusqlite::Error> for DbError {
    fn from(e: rusqlite::Error) -> Self {
        Self::Sqlite(e)
    }
}

impl From<serde_json::Error> for DbError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

impl From<String> for DbError {
    fn from(s: String) -> Self {
        Self::Message(s)
    }
}

const SCHEMA_DDL: &str = "
DROP TABLE IF EXISTS strings;
DROP TABLE IF EXISTS hook_audits;
DROP TABLE IF EXISTS vcall_resolutions;
DROP TABLE IF EXISTS vtable_slots;
DROP TABLE IF EXISTS vtables;
DROP TABLE IF EXISTS classes;
DROP TABLE IF EXISTS indirect_calls;
DROP TABLE IF EXISTS call_edges;
DROP TABLE IF EXISTS functions;
DROP TABLE IF EXISTS symbols;
DROP TABLE IF EXISTS meta;

CREATE TABLE meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE symbols (
    rva INTEGER PRIMARY KEY,
    name TEXT NOT NULL
);

CREATE TABLE functions (
    primary_rva INTEGER PRIMARY KEY,
    name TEXT,
    display_name TEXT NOT NULL,
    primary_end INTEGER NOT NULL,
    chunk_count INTEGER NOT NULL,
    chunks_json TEXT NOT NULL,
    size_bytes INTEGER NOT NULL,
    insn_count INTEGER NOT NULL,
    is_leaf_inferred INTEGER NOT NULL,
    is_thunk INTEGER NOT NULL,
    has_cold_chunks INTEGER NOT NULL,
    icf_group_id INTEGER,
    prolog_size INTEGER NOT NULL,
    stack_alloc_bytes INTEGER NOT NULL,
    has_ehandler INTEGER NOT NULL,
    eh_kind TEXT NOT NULL,
    callers_count INTEGER NOT NULL,
    callees_count INTEGER NOT NULL,
    provenance TEXT NOT NULL DEFAULT 'pdata'
);

CREATE TABLE call_edges (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_rva INTEGER NOT NULL,
    site_rva INTEGER NOT NULL,
    raw_target_rva INTEGER NOT NULL,
    callee_rva INTEGER NOT NULL,
    kind TEXT NOT NULL,
    via_thunk INTEGER NOT NULL,
    import_iat_rva INTEGER,
    import_dll TEXT,
    import_name TEXT,
    import_ordinal INTEGER,
    import_display TEXT
);

CREATE TABLE indirect_calls (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    caller_rva INTEGER NOT NULL,
    site_rva INTEGER NOT NULL,
    kind TEXT NOT NULL,
    base_reg TEXT,
    slot_offset INTEGER,
    rip_target INTEGER,
    is_tail INTEGER NOT NULL
);

CREATE TABLE classes (
    demangled_name TEXT NOT NULL,
    mangled_name TEXT PRIMARY KEY,
    type_descriptor_rva INTEGER NOT NULL,
    hierarchy_rva INTEGER NOT NULL,
    attributes INTEGER NOT NULL,
    has_multiple_inheritance INTEGER NOT NULL,
    has_virtual_inheritance INTEGER NOT NULL,
    direct_bases_json TEXT NOT NULL,
    derived_classes_json TEXT NOT NULL,
    bases_json TEXT NOT NULL,
    ctors_json TEXT NOT NULL,
    dtors_json TEXT NOT NULL,
    vtable_count INTEGER NOT NULL
);

CREATE TABLE vtables (
    vtable_rva INTEGER PRIMARY KEY,
    class_name TEXT NOT NULL,
    mangled_class_name TEXT NOT NULL,
    col_rva INTEGER NOT NULL,
    subobject_offset INTEGER NOT NULL,
    cd_offset INTEGER NOT NULL,
    is_primary INTEGER NOT NULL,
    base_subobject TEXT,
    slot_count INTEGER NOT NULL
);

CREATE TABLE vtable_slots (
    vtable_rva INTEGER NOT NULL,
    slot_index INTEGER NOT NULL,
    byte_offset INTEGER NOT NULL,
    func_rva INTEGER NOT NULL,
    is_pure_stub INTEGER NOT NULL,
    adjustor_delta INTEGER,
    resolved_target_rva INTEGER NOT NULL,
    class_name TEXT NOT NULL,
    subobject_offset INTEGER NOT NULL,
    is_primary INTEGER NOT NULL,
    base_subobject TEXT,
    PRIMARY KEY (vtable_rva, slot_index)
);

CREATE TABLE vcall_resolutions (
    site_rva INTEGER PRIMARY KEY,
    caller_rva INTEGER NOT NULL,
    slot_offset INTEGER NOT NULL,
    slot_index INTEGER NOT NULL,
    base_reg TEXT,
    is_tail INTEGER NOT NULL,
    confidence TEXT NOT NULL,
    narrowed_class TEXT,
    narrowed_classes_json TEXT NOT NULL DEFAULT '[]',
    narrowed_roots_json TEXT NOT NULL DEFAULT '[]',
    candidate_count INTEGER NOT NULL,
    candidates_truncated INTEGER NOT NULL DEFAULT 0,
    candidates_json TEXT NOT NULL
);

CREATE TABLE hook_audits (
    target_rva INTEGER PRIMARY KEY,
    target_va INTEGER NOT NULL,
    func_primary_rva INTEGER,
    is_mid_function INTEGER NOT NULL,
    overall_verdict TEXT NOT NULL,
    recommended_strategy TEXT,
    export_names_json TEXT NOT NULL,
    signature_pattern TEXT,
    signature_is_unique INTEGER,
    signature_match_count INTEGER,
    detour_5b_verdict TEXT,
    detour_14b_verdict TEXT,
    reloc_5b_count INTEGER NOT NULL,
    reloc_14b_count INTEGER NOT NULL,
    branch_hazard_5b_count INTEGER NOT NULL,
    branch_hazard_14b_count INTEGER NOT NULL,
    splits_prolog INTEGER NOT NULL,
    has_non_standard_abi INTEGER NOT NULL,
    report_json TEXT NOT NULL
);

CREATE TABLE strings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    func_rva INTEGER NOT NULL,
    value TEXT NOT NULL,
    value_lower TEXT NOT NULL
);
";

const INDEX_DDL: &str = "
CREATE INDEX idx_symbols_name ON symbols(name COLLATE NOCASE);
CREATE INDEX idx_functions_name ON functions(name COLLATE NOCASE);
CREATE INDEX idx_functions_display_name ON functions(display_name COLLATE NOCASE);
CREATE INDEX idx_functions_icf ON functions(icf_group_id);
CREATE INDEX idx_functions_eh ON functions(eh_kind);
CREATE INDEX idx_call_edges_caller ON call_edges(caller_rva);
CREATE INDEX idx_call_edges_callee ON call_edges(callee_rva);
CREATE INDEX idx_call_edges_raw_target ON call_edges(raw_target_rva);
CREATE INDEX idx_call_edges_site ON call_edges(site_rva);
CREATE INDEX idx_call_edges_import ON call_edges(import_display COLLATE NOCASE);
CREATE INDEX idx_indirect_calls_caller ON indirect_calls(caller_rva);
CREATE INDEX idx_indirect_calls_slot ON indirect_calls(slot_offset);
CREATE INDEX idx_classes_demangled ON classes(demangled_name COLLATE NOCASE);
CREATE INDEX idx_vtables_class ON vtables(class_name COLLATE NOCASE);
CREATE INDEX idx_vtable_slots_func ON vtable_slots(func_rva);
CREATE INDEX idx_vtable_slots_target ON vtable_slots(resolved_target_rva);
CREATE INDEX idx_vtable_slots_class_idx ON vtable_slots(class_name COLLATE NOCASE, slot_index);
CREATE INDEX idx_vcall_caller ON vcall_resolutions(caller_rva);
CREATE INDEX idx_vcall_slot ON vcall_resolutions(slot_offset);
CREATE INDEX idx_vcall_narrowed ON vcall_resolutions(narrowed_class COLLATE NOCASE);
CREATE INDEX idx_hook_audits_verdict ON hook_audits(overall_verdict);
CREATE INDEX idx_hook_audits_func ON hook_audits(func_primary_rva);
CREATE INDEX idx_strings_func ON strings(func_rva);
CREATE INDEX idx_strings_value_lower ON strings(value_lower);
";

/// Row counts across the 10 data tables in `callmap.sqlite.v1`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheTableCounts {
    pub symbols: usize,
    pub functions: usize,
    pub call_edges: usize,
    pub indirect_calls: usize,
    pub classes: usize,
    pub vtables: usize,
    pub vtable_slots: usize,
    pub vcall_resolutions: usize,
    pub hook_audits: usize,
    pub strings: usize,
}

/// Summary returned after `write_cache_db_direct` or `ingest_bundle_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheIngestStats {
    pub schema: String,
    pub binary_name: String,
    pub image_base: u64,
    pub image_base_hex: String,
    pub db_path: String,
    pub counts: CacheTableCounts,
}

/// Output of `CacheDb::stats`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheStats {
    pub schema: String,
    pub cache_schema: String,
    pub binary_name: String,
    pub image_base: u64,
    pub image_base_hex: String,
    pub source_bundle: String,
    pub counts: CacheTableCounts,
    pub eh_kinds: BTreeMap<String, usize>,
    pub hook_verdicts: BTreeMap<String, usize>,
    pub optional_sections: Vec<String>,
    pub pe_summary: Value,
    pub graph_summary: Value,
    pub rtti_summary: Value,
}

/// Function entry returned by `CacheDb::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchFunctionRow {
    pub primary_rva: u32,
    pub rva_hex: String,
    pub name: Option<String>,
    pub display_name: String,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub callers_count: usize,
    pub callees_count: usize,
    pub has_cold_chunks: bool,
    pub is_leaf_inferred: bool,
    pub eh_kind: String,
}

/// Class entry returned by `CacheDb::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchClassRow {
    pub demangled_name: String,
    pub mangled_name: String,
    pub has_multiple_inheritance: bool,
    pub has_virtual_inheritance: bool,
    pub direct_bases: Vec<String>,
    pub derived_classes: Vec<String>,
    pub vtable_count: usize,
}

/// String xref entry returned by `CacheDb::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchStringRow {
    pub func_rva: u32,
    pub func_rva_hex: String,
    pub func_name: String,
    pub value: String,
}

/// Output of `CacheDb::search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheSearchResult {
    pub query: String,
    pub limit: usize,
    pub functions: Vec<SearchFunctionRow>,
    pub classes: Vec<SearchClassRow>,
    pub strings: Vec<SearchStringRow>,
}

/// Direct/tail/import caller edge returned by `CacheDb::callers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCallerRow {
    pub caller_rva: u32,
    pub caller_rva_hex: String,
    pub caller_name: String,
    pub site_rva: u32,
    pub site_rva_hex: String,
    pub kind: String,
    pub via_thunk: bool,
    pub import_display: Option<String>,
}

/// Vtable slot reference returned by `CacheDb::callers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VtableSlotCallerRow {
    pub class_name: String,
    pub vtable_rva: u32,
    pub vtable_rva_hex: String,
    pub subobject_offset: u32,
    pub is_primary: bool,
    pub base_subobject: Option<String>,
    pub slot_index: usize,
    pub byte_offset: u32,
    pub func_rva: u32,
    pub func_rva_hex: String,
    pub resolved_target_rva: u32,
    pub resolved_target_rva_hex: String,
    pub adjustor_delta: Option<i64>,
    pub is_pure_stub: bool,
}

/// Narrowed root class + optional subobject offset stored in `vcall_resolutions.narrowed_roots_json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NarrowedRootScope {
    pub class_name: String,
    pub subobject_offset: Option<u32>,
}

/// Resolved virtual call caller site returned by `CacheDb::callers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcallCallerRow {
    pub caller_rva: u32,
    pub caller_rva_hex: String,
    pub caller_name: String,
    pub site_rva: u32,
    pub site_rva_hex: String,
    pub slot_offset: u32,
    pub slot_index: usize,
    pub confidence: String,
    pub narrowed_class: Option<String>,
    pub narrowed_classes: Vec<String>,
    pub narrowed_roots: Vec<NarrowedRootScope>,
    pub candidate_count: usize,
    pub candidates_truncated: bool,
    pub matched_classes: Vec<String>,
}

/// Output of `CacheDb::callers`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheCallersResult {
    pub target_rva: u32,
    pub target_rva_hex: String,
    pub target_name: String,
    pub direct_callers: Vec<DirectCallerRow>,
    pub vtable_slots: Vec<VtableSlotCallerRow>,
    pub vcall_callers: Vec<VcallCallerRow>,
}

/// Direct/tail/import callee row returned by `CacheDb::callees`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectCalleeRow {
    pub depth: usize,
    pub caller_rva: u32,
    pub caller_rva_hex: String,
    pub site_rva: u32,
    pub site_rva_hex: String,
    pub callee_rva: u32,
    pub callee_rva_hex: String,
    pub callee_name: String,
    pub kind: String,
    pub via_thunk: bool,
    pub import_display: Option<String>,
}

/// Indirect call site returned by `CacheDb::callees`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndirectCalleeRow {
    pub site_rva: u32,
    pub site_rva_hex: String,
    pub kind: String,
    pub base_reg: Option<String>,
    pub slot_offset: Option<u32>,
    pub rip_target: Option<u32>,
    pub rip_target_hex: Option<String>,
    pub is_tail: bool,
}

/// Virtual call candidate entry returned by `CacheDb::callees`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcallCandidateRow {
    pub class_name: String,
    pub subobject_offset: u32,
    pub resolved_target_rva: u32,
    pub resolved_target_rva_hex: String,
    pub target_name: String,
    pub adjustor_delta: Option<i64>,
}

/// Resolved virtual call site inside a queried function returned by `CacheDb::callees`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VcallCalleeRow {
    pub site_rva: u32,
    pub site_rva_hex: String,
    pub slot_offset: u32,
    pub slot_index: usize,
    pub base_reg: Option<String>,
    pub is_tail: bool,
    pub confidence: String,
    pub narrowed_class: Option<String>,
    pub narrowed_classes: Vec<String>,
    pub narrowed_roots: Vec<NarrowedRootScope>,
    pub candidate_count: usize,
    pub candidates_truncated: bool,
    pub candidates: Vec<VcallCandidateRow>,
}

/// Output of `CacheDb::callees`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheCalleesResult {
    pub target_rva: u32,
    pub target_rva_hex: String,
    pub target_name: String,
    pub depth: usize,
    pub direct_callees: Vec<DirectCalleeRow>,
    pub indirect_calls: Vec<IndirectCalleeRow>,
    pub vcall_resolutions: Vec<VcallCalleeRow>,
}

/// Constructor or destructor entry returned by `CacheDb::query_class`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassFuncRefRow {
    pub rva: u32,
    pub rva_hex: String,
    pub name: String,
}

/// Vtable slot row returned by `CacheDb::query_class`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassVtableSlotRow {
    pub slot_index: usize,
    pub byte_offset: u32,
    pub func_rva: u32,
    pub func_rva_hex: String,
    pub resolved_target_rva: u32,
    pub resolved_target_rva_hex: String,
    pub target_name: String,
    pub is_pure_stub: bool,
    pub adjustor_delta: Option<i64>,
}

/// Vtable entry returned by `CacheDb::query_class`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassVtableRow {
    pub vtable_rva: u32,
    pub vtable_rva_hex: String,
    pub col_rva: u32,
    pub col_rva_hex: String,
    pub subobject_offset: u32,
    pub cd_offset: u32,
    pub is_primary: bool,
    pub base_subobject: Option<String>,
    pub slot_count: usize,
    pub slots: Vec<ClassVtableSlotRow>,
}

/// Class record returned by `CacheDb::query_class`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassQueryRow {
    pub demangled_name: String,
    pub mangled_name: String,
    pub type_descriptor_rva: u32,
    pub type_descriptor_rva_hex: String,
    pub hierarchy_rva: u32,
    pub hierarchy_rva_hex: String,
    pub attributes: u32,
    pub has_multiple_inheritance: bool,
    pub has_virtual_inheritance: bool,
    pub direct_bases: Vec<String>,
    pub derived_classes: Vec<String>,
    pub ctors: Vec<ClassFuncRefRow>,
    pub dtors: Vec<ClassFuncRefRow>,
    pub vtables: Vec<ClassVtableRow>,
}

/// Output of `CacheDb::query_class`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheClassResult {
    pub pattern: String,
    pub match_count: usize,
    pub classes: Vec<ClassQueryRow>,
}

/// Hook audit entry returned by `CacheDb::hooks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HookAuditRow {
    pub target_rva: u32,
    pub target_rva_hex: String,
    pub target_va: u64,
    pub target_va_hex: String,
    pub target_name: String,
    pub func_primary_rva: Option<u32>,
    pub is_mid_function: bool,
    pub overall_verdict: String,
    pub recommended_strategy: Option<String>,
    pub export_names: Vec<String>,
    pub detour_5b_verdict: Option<String>,
    pub detour_14b_verdict: Option<String>,
    pub reloc_5b_count: usize,
    pub reloc_14b_count: usize,
    pub branch_hazard_5b_count: usize,
    pub branch_hazard_14b_count: usize,
    pub splits_prolog: bool,
    pub has_non_standard_abi: bool,
    pub signature_is_unique: Option<bool>,
    pub signature_match_count: Option<u64>,
    pub signature_pattern: Option<String>,
}

/// Output of `CacheDb::hooks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheHooksResult {
    pub verdict_filter: Option<String>,
    pub count: usize,
    pub hook_audits: Vec<HookAuditRow>,
}

/// Output of `CacheDb::query_sql`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CacheSqlResult {
    pub query: String,
    pub columns: Vec<String>,
    pub row_count: usize,
    pub rows: Vec<Map<String, Value>>,
}

struct TempDbGuard {
    path: Option<PathBuf>,
}

impl TempDbGuard {
    fn new(db_path: &Path) -> Result<Self, DbError> {
        let parent = db_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        fs::create_dir_all(parent).map_err(|source| DbError::Io {
            path: parent.to_path_buf(),
            source,
        })?;
        check_safe_db_target(db_path)?;

        let file_name = db_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("callmap.sqlite3");
        let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let pid = std::process::id();
        let tmp = parent.join(format!(".{file_name}.tmp.{pid}.{n}.sqlite3"));
        Ok(Self { path: Some(tmp) })
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("temp db path active")
    }

    fn disarm(&mut self) -> PathBuf {
        self.path.take().expect("temp db path active")
    }
}

impl Drop for TempDbGuard {
    fn drop(&mut self) {
        if let Some(p) = self.path.take() {
            remove_sqlite_siblings(&p);
        }
    }
}

fn remove_sqlite_siblings(path: &Path) {
    let _ = fs::remove_file(path);
    for suffix in ["-journal", "-wal", "-shm"] {
        let mut os = path.as_os_str().to_os_string();
        os.push(suffix);
        let _ = fs::remove_file(PathBuf::from(os));
    }
}

fn has_db_extension(path: &Path) -> bool {
    path.extension().and_then(|e| e.to_str()).is_some_and(|ext| {
        ["sqlite", "sqlite3", "db"]
            .iter()
            .any(|known| ext.eq_ignore_ascii_case(known))
    })
}

fn starts_with_mz(path: &Path) -> io::Result<bool> {
    let mut magic = Vec::with_capacity(2);
    File::open(path)?.take(2).read_to_end(&mut magic)?;
    Ok(magic == b"MZ")
}

pub(crate) fn check_safe_db_target(db_path: &Path) -> Result<(), DbError> {
    let meta = match fs::metadata(db_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(source) => {
            return Err(DbError::Io {
                path: db_path.to_path_buf(),
                source,
            });
        }
    };
    if !meta.is_file() {
        return Ok(());
    }
    if meta.len() >= 72 {
        let mut header = [0; 72];
        File::open(db_path)
            .and_then(|mut f| f.read_exact(&mut header))
            .map_err(|source| DbError::Io { path: db_path.to_owned(), source })?;
        if crate::work::queue_header(&header) {
            return Err(DbError::Message(
                "refusing to overwrite a CallScope work queue with a cache or map".into(),
            ));
        }
    }
    if !has_db_extension(db_path) && starts_with_mz(db_path).unwrap_or(false) {
        return Err(DbError::Message(
            "refusing to overwrite an existing Windows executable or DLL; choose another output path"
                .to_string(),
        ));
    }
    if meta.permissions().readonly() {
        return Err(DbError::Io {
            path: db_path.to_path_buf(),
            source: io::Error::from(io::ErrorKind::PermissionDenied),
        });
    }
    Ok(())
}

fn configure_bulk_writer(conn: &Connection, low_ram: bool) -> Result<(), DbError> {
    let cache_kb = if low_ram { -16_000 } else { -32_000 };
    let temp_store = if low_ram { "FILE" } else { "DEFAULT" };
    let pragmas = format!(
        "PRAGMA page_size = 4096;
         PRAGMA journal_mode = OFF;
         PRAGMA synchronous = OFF;
         PRAGMA locking_mode = EXCLUSIVE;
         PRAGMA cache_size = {cache_kb};
         PRAGMA mmap_size = 0;
         PRAGMA temp_store = {temp_store};
         PRAGMA threads = 2;"
    );
    conn.execute_batch(&pragmas)?;
    Ok(())
}

fn restore_portable_pragmas(conn: &Connection) -> Result<(), DbError> {
    conn.execute_batch(
        "PRAGMA journal_mode = DELETE;
         PRAGMA synchronous = NORMAL;
         PRAGMA locking_mode = NORMAL;",
    )?;
    Ok(())
}

fn check_bulk_guard(
    guard: Option<&MemoryGuard>,
    tmp_path: &Path,
    db_path: &Path,
    stage: &str,
) -> Result<(), DbError> {
    let Some(g) = guard else {
        return Ok(());
    };
    g.check(stage)?;
    let tmp_bytes = fs::metadata(tmp_path).map(|m| m.len()).unwrap_or(0);
    g.check_storage_write(db_path, tmp_bytes)?;
    Ok(())
}

fn finalize_temp_db(
    conn: Connection,
    mut tmp_guard: TempDbGuard,
    db_path: &Path,
    guard: Option<&MemoryGuard>,
) -> Result<(), DbError> {
    restore_portable_pragmas(&conn)?;
    drop(conn);
    check_bulk_guard(guard, tmp_guard.path(), db_path, "before committing SQLite cache")?;
    let tmp_path = tmp_guard.disarm();
    if let Err(source) = fs::rename(&tmp_path, db_path) {
        remove_sqlite_siblings(&tmp_path);
        return Err(DbError::Io {
            path: db_path.to_path_buf(),
            source,
        });
    }
    for suffix in ["-wal", "-shm"] {
        let mut os = db_path.as_os_str().to_os_string();
        os.push(suffix);
        let _ = fs::remove_file(PathBuf::from(os));
    }
    Ok(())
}

fn fmt_rva(rva: u32) -> String {
    format!("0x{rva:x}")
}

fn serde_enum_string<T: Serialize>(value: &T, fallback: &str) -> String {
    match serde_json::to_value(value) {
        Ok(Value::String(s)) => s,
        Ok(other) => other.to_string(),
        Err(_) => fallback.to_string(),
    }
}

fn format_import_display(imp: Option<&ResolvedImport>) -> Option<String> {
    imp.map(ResolvedImport::display_name)
}

#[derive(Deserialize)]
struct RawImport {
    iat_rva: Option<i64>,
    dll: Option<String>,
    name: Option<String>,
    ordinal: Option<i64>,
}

fn format_import_display_raw(imp: Option<&RawImport>) -> Option<String> {
    let imp = imp?;
    let dll = imp.dll.as_deref().unwrap_or("");
    if let Some(name) = imp.name.as_deref() {
        if !name.is_empty() {
            return Some(format!("{dll}!{name}"));
        }
    }
    if let Some(ord) = imp.ordinal {
        return Some(format!("{dll}!#{ord}"));
    }
    Some(format!("{dll}!?"))
}

fn parse_int_key(raw: &str) -> Result<u32, DbError> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16)
            .map_err(|_| DbError::Message(format!("invalid hex symbol key `{raw}`")))
    } else {
        s.parse::<u32>()
            .map_err(|_| DbError::Message(format!("invalid integer symbol key `{raw}`")))
    }
}

fn canonical_json_string(val: &Value) -> String {
    // Match `json.dumps(..., sort_keys=True)` for metadata objects when convenient.
    serde_json::to_string(&sort_json_value(val)).unwrap_or_else(|_| "{}".to_string())
}

fn sort_json_value(val: &Value) -> Value {
    match val {
        Value::Object(map) => {
            let mut sorted = Map::new();
            let mut keys: Vec<&String> = map.keys().collect();
            keys.sort();
            for k in keys {
                sorted.insert(k.clone(), sort_json_value(&map[k]));
            }
            Value::Object(sorted)
        }
        Value::Array(arr) => Value::Array(arr.iter().map(sort_json_value).collect()),
        other => other.clone(),
    }
}

/// Inserts a `hook_audits` row and returns `(target_rva, needs_va_fixup)`.
/// When `image_base` is `None` and `target_va` is absent/null, `target_rva` is written as a
/// placeholder and `needs_va_fixup` is `true` so the caller updates it once `image_base` is read.
fn insert_hook_audit_row(
    stmt: &mut rusqlite::CachedStatement<'_>,
    image_base: Option<u64>,
    ha: &Value,
) -> Result<(u64, bool), DbError> {
    let obj = ha
        .as_object()
        .ok_or_else(|| DbError::Message("hook_audit entry must be an object".to_string()))?;
    let target_rva = obj
        .get("target_rva")
        .and_then(Value::as_u64)
        .ok_or_else(|| DbError::Message("hook_audit missing integer `target_rva`".to_string()))?;
    let explicit_target_va = obj.get("target_va").and_then(Value::as_u64);
    let (target_va, needs_va_fixup) = match (explicit_target_va, image_base) {
        (Some(va), _) => (va, false),
        (None, Some(base)) => (base.saturating_add(target_rva), false),
        (None, None) => (target_rva, true),
    };
    let func_primary_rva = obj.get("func_primary_rva").and_then(Value::as_i64);
    let is_mid_function = obj
        .get("is_mid_function")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let overall_verdict = obj
        .get("overall_verdict")
        .and_then(Value::as_str)
        .unwrap_or("NotApplicable");
    let recommended_strategy = obj.get("recommended_strategy").and_then(Value::as_str);
    let export_names_json = obj
        .get("export_names")
        .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()))
        .unwrap_or_else(|| "[]".to_string());

    let d5 = obj.get("detour_5b").and_then(Value::as_object);
    let d14 = obj.get("detour_14b").and_then(Value::as_object);
    let sig = obj.get("signature").and_then(Value::as_object);

    let splits_prolog = d5
        .and_then(|d| d.get("unwind"))
        .and_then(Value::as_object)
        .and_then(|u| u.get("splits_prolog"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || d14
            .and_then(|d| d.get("unwind"))
            .and_then(Value::as_object)
            .and_then(|u| u.get("splits_prolog"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let non_std_abi = d5
        .and_then(|d| d.get("liveness"))
        .and_then(Value::as_object)
        .and_then(|l| l.get("has_non_standard_abi"))
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || d14
            .and_then(|d| d.get("liveness"))
            .and_then(Value::as_object)
            .and_then(|l| l.get("has_non_standard_abi"))
            .and_then(Value::as_bool)
            .unwrap_or(false);

    let sig_pattern = sig.and_then(|s| s.get("pattern")).and_then(Value::as_str);
    let sig_is_unique = sig
        .map(|s| s.get("is_unique").and_then(Value::as_bool).unwrap_or(false) as i64);
    let sig_match_count = sig.and_then(|s| s.get("match_count")).and_then(Value::as_i64);

    let detour_5b_verdict = d5.and_then(|d| d.get("verdict")).and_then(Value::as_str);
    let detour_14b_verdict = d14.and_then(|d| d.get("verdict")).and_then(Value::as_str);
    let reloc_5b_count = d5
        .and_then(|d| d.get("reloc_patches"))
        .and_then(Value::as_array)
        .map_or(0usize, Vec::len) as i64;
    let reloc_14b_count = d14
        .and_then(|d| d.get("reloc_patches"))
        .and_then(Value::as_array)
        .map_or(0usize, Vec::len) as i64;
    let branch_hazard_5b_count = d5
        .and_then(|d| d.get("branch_hazards"))
        .and_then(Value::as_array)
        .map_or(0usize, Vec::len) as i64;
    let branch_hazard_14b_count = d14
        .and_then(|d| d.get("branch_hazards"))
        .and_then(Value::as_array)
        .map_or(0usize, Vec::len) as i64;
    let report_json = serde_json::to_string(ha)?;

    stmt.execute(params![
        target_rva as i64,
        target_va as i64,
        func_primary_rva,
        is_mid_function as i64,
        overall_verdict,
        recommended_strategy,
        export_names_json,
        sig_pattern,
        sig_is_unique,
        sig_match_count,
        detour_5b_verdict,
        detour_14b_verdict,
        reloc_5b_count,
        reloc_14b_count,
        branch_hazard_5b_count,
        branch_hazard_14b_count,
        splits_prolog as i64,
        non_std_abi as i64,
        report_json,
    ])?;
    Ok((target_rva, needs_va_fixup))
}

/// Write a `callmap.sqlite.v1` SQLite cache directly from live analysis structures,
/// skipping `CallMapBundle::build` and intermediate JSON serialization entirely.
#[allow(clippy::too_many_arguments)]
pub fn write_cache_db_direct(
    db_path: &Path,
    binary_name: &str,
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    hook_audits: &[HookAuditReport],
    low_ram: bool,
    guard: Option<&MemoryGuard>,
) -> Result<CacheIngestStats, DbError> {
    let tmp_guard = TempDbGuard::new(db_path)?;
    check_bulk_guard(guard, tmp_guard.path(), db_path, "before opening SQLite cache")?;

    let mut conn = Connection::open(tmp_guard.path())?;
    configure_bulk_writer(&conn, low_ram)?;
    conn.execute_batch(SCHEMA_DDL)?;

    let mut sym_map: BTreeMap<u32, String> = BTreeMap::new();
    for (rva, name) in symbols.all_symbols() {
        sym_map.insert(rva, name.to_string());
    }
    for exp in &pe.exports {
        if exp.forwarder.is_some() || exp.rva == 0 {
            continue;
        }
        if let Some(name) = &exp.name {
            sym_map.entry(exp.rva).or_insert_with(|| name.clone());
        }
    }

    let pe_summary = pe.summary();
    let graph_summary = graph.summary();
    let rtti_summary = rtti.summary();
    let pe_summary_json = canonical_json_string(&serde_json::to_value(&pe_summary)?);
    let graph_summary_json = canonical_json_string(&serde_json::to_value(&graph_summary)?);
    let rtti_summary_json = canonical_json_string(&serde_json::to_value(&rtti_summary)?);
    let image_base = pe.image_base;
    let image_base_hex = format!("0x{image_base:x}");
    // Lets `view --map` pick the names that belong to this exact program.
    let pe_sha256 = pe.sha256_hex();

    let mut counts = CacheTableCounts::default();
    let mut rows_since_check = 0usize;

    {
        let tx = conn.transaction()?;

        // 1. meta
        {
            let mut stmt = tx.prepare_cached("INSERT INTO meta(key, value) VALUES (?, ?)")?;
            let meta_rows = [
                ("cache_schema", SQLITE_CACHE_SCHEMA_V1),
                ("schema", CALLMAP_SCHEMA_V1),
                ("binary_name", binary_name),
                ("image_base", &image_base.to_string()),
                ("image_base_hex", &image_base_hex),
                ("source_bundle", "direct"),
                ("pe_sha256", &pe_sha256),
                ("pe_summary_json", &pe_summary_json),
                ("graph_summary_json", &graph_summary_json),
                ("rtti_summary_json", &rtti_summary_json),
            ];
            for (k, v) in meta_rows {
                stmt.execute(params![k, v])?;
            }
        }

        // 2. symbols
        {
            let mut stmt =
                tx.prepare_cached("INSERT OR REPLACE INTO symbols(rva, name) VALUES (?, ?)")?;
            for (&rva, name) in &sym_map {
                stmt.execute(params![rva as i64, name])?;
                counts.symbols += 1;
                rows_since_check += 1;
                if rows_since_check >= GUARD_ROW_INTERVAL {
                    rows_since_check = 0;
                    check_bulk_guard(guard, tmp_guard.path(), db_path, "while writing symbols")?;
                }
            }
        }

        // 3. functions + strings (sorted by primary_rva)
        {
            let mut func_indices: Vec<usize> = (0..graph.functions.len()).collect();
            func_indices.sort_by_key(|&i| graph.functions[i].primary_rva);

            let mut fn_stmt = tx.prepare_cached(
                "INSERT INTO functions(
                    primary_rva, name, display_name, primary_end, chunk_count, chunks_json,
                    size_bytes, insn_count, is_leaf_inferred, is_thunk, has_cold_chunks,
                    icf_group_id, prolog_size, stack_alloc_bytes, has_ehandler, eh_kind,
                    callers_count, callees_count, provenance
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            let mut str_stmt = tx.prepare_cached(
                "INSERT INTO strings(func_rva, value, value_lower) VALUES (?, ?, ?)",
            )?;

            let mut seen_strings: IndexSet<String> = IndexSet::new();
            for idx in func_indices {
                let gf = &graph.functions[idx];
                let name = sym_map.get(&gf.primary_rva).map(String::as_str);
                let display_name = name
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("sub_{:x}", gf.primary_rva));
                let primary_end = gf.primary_end();
                let chunks_json = serde_json::to_string(&gf.chunks)?;
                let unwind: Option<&UnwindInfo> = pe
                    .func_by_primary(gf.primary_rva)
                    .and_then(|rec| rec.unwind.as_ref());
                let prolog_size = unwind.map_or(0, |u| u.prolog_size as i64);
                let stack_alloc_bytes = unwind.map_or(0u64, UnwindInfo::stack_alloc_bytes);
                let has_ehandler = unwind.is_some_and(UnwindInfo::has_ehandler);
                let eh_kind = serde_enum_string(&unwind.map_or(EhKind::None, |u| u.eh_kind), "None");
                let callers_count = graph.callers(gf.primary_rva).len();
                let callees_count = graph.calls_from(gf.primary_rva).len();

                fn_stmt.execute(params![
                    gf.primary_rva as i64,
                    name,
                    display_name,
                    primary_end as i64,
                    gf.chunks.len() as i64,
                    chunks_json,
                    gf.size_bytes as i64,
                    gf.insn_count as i64,
                    gf.is_leaf_inferred as i64,
                    gf.is_thunk as i64,
                    gf.has_cold_chunks as i64,
                    gf.icf_group_id.map(|id| id as i64),
                    prolog_size,
                    stack_alloc_bytes as i64,
                    has_ehandler as i64,
                    eh_kind,
                    callers_count as i64,
                    callees_count as i64,
                    gf.provenance.as_str(),
                ])?;
                counts.functions += 1;
                rows_since_check += 1;

                seen_strings.clear();
                for lit in graph.strings_referenced_by(pe, gf.primary_rva) {
                    if seen_strings.insert(lit.value.clone()) {
                        let lower = lit.value.to_lowercase();
                        str_stmt.execute(params![gf.primary_rva as i64, &lit.value, lower])?;
                        counts.strings += 1;
                        rows_since_check += 1;
                    }
                }

                if rows_since_check >= GUARD_ROW_INTERVAL {
                    rows_since_check = 0;
                    check_bulk_guard(guard, tmp_guard.path(), db_path, "while writing functions")?;
                }
            }
        }

        // 4. call_edges
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO call_edges(
                    caller_rva, site_rva, raw_target_rva, callee_rva, kind, via_thunk,
                    import_iat_rva, import_dll, import_name, import_ordinal, import_display
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            for edge in &graph.call_edges {
                let kind = serde_enum_string(&edge.kind, "DirectCall");
                let imp = edge.import.as_deref();
                let imp_display = format_import_display(imp);
                stmt.execute(params![
                    edge.caller_rva as i64,
                    edge.site_rva as i64,
                    edge.raw_target_rva as i64,
                    edge.callee_rva as i64,
                    kind,
                    edge.via_thunk as i64,
                    imp.map(|i| i.iat_rva as i64),
                    imp.map(|i| i.dll.as_str()),
                    imp.and_then(|i| i.name.as_deref()),
                    imp.and_then(|i| i.ordinal.map(|o| o as i64)),
                    imp_display,
                ])?;
                counts.call_edges += 1;
                rows_since_check += 1;
                if rows_since_check >= GUARD_ROW_INTERVAL {
                    rows_since_check = 0;
                    check_bulk_guard(guard, tmp_guard.path(), db_path, "while writing call_edges")?;
                }
            }
        }

        // 5. indirect_calls
        {
            let mut stmt = tx.prepare_cached(
                "INSERT INTO indirect_calls(
                    caller_rva, site_rva, kind, base_reg, slot_offset, rip_target, is_tail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )?;
            for ic in &graph.indirect_calls {
                let kind = serde_enum_string(&ic.kind, "OtherMem");
                stmt.execute(params![
                    ic.caller_rva as i64,
                    ic.site_rva as i64,
                    kind,
                    ic.base_reg.as_deref(),
                    ic.slot_offset,
                    ic.rip_target.map(|v| v as i64),
                    ic.is_tail as i64,
                ])?;
                counts.indirect_calls += 1;
                rows_since_check += 1;
                if rows_since_check >= GUARD_ROW_INTERVAL {
                    rows_since_check = 0;
                    check_bulk_guard(
                        guard,
                        tmp_guard.path(),
                        db_path,
                        "while writing indirect_calls",
                    )?;
                }
            }
        }

        // 6. classes
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO classes(
                    demangled_name, mangled_name, type_descriptor_rva, hierarchy_rva,
                    attributes, has_multiple_inheritance, has_virtual_inheritance,
                    direct_bases_json, derived_classes_json, bases_json,
                    ctors_json, dtors_json, vtable_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            for cls in &rtti.classes {
                let attrs = cls.attributes;
                stmt.execute(params![
                    &cls.demangled_name,
                    &cls.mangled_name,
                    cls.type_descriptor_rva as i64,
                    cls.hierarchy_rva as i64,
                    attrs as i64,
                    ((attrs & CHD_MULTINH) != 0) as i64,
                    ((attrs & CHD_VIRTINH) != 0) as i64,
                    serde_json::to_string(&cls.direct_bases)?,
                    serde_json::to_string(&cls.derived_classes)?,
                    serde_json::to_string(&cls.bases)?,
                    serde_json::to_string(&cls.ctors)?,
                    serde_json::to_string(&cls.dtors)?,
                    cls.vtables.len() as i64,
                ])?;
                counts.classes += 1;
                rows_since_check += 1;
                if rows_since_check >= GUARD_ROW_INTERVAL {
                    rows_since_check = 0;
                    check_bulk_guard(guard, tmp_guard.path(), db_path, "while writing classes")?;
                }
            }
        }

        // 7. vtables & vtable_slots
        {
            let mut vt_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO vtables(
                    vtable_rva, class_name, mangled_class_name, col_rva,
                    subobject_offset, cd_offset, is_primary, base_subobject, slot_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            let mut sl_stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO vtable_slots(
                    vtable_rva, slot_index, byte_offset, func_rva, is_pure_stub,
                    adjustor_delta, resolved_target_rva, class_name,
                    subobject_offset, is_primary, base_subobject
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            for vt in &rtti.vtables {
                vt_stmt.execute(params![
                    vt.vtable_rva as i64,
                    &vt.class_name,
                    &vt.mangled_class_name,
                    vt.col_rva as i64,
                    vt.subobject_offset as i64,
                    vt.cd_offset as i64,
                    vt.is_primary as i64,
                    vt.base_subobject.as_deref(),
                    vt.slots.len() as i64,
                ])?;
                counts.vtables += 1;
                rows_since_check += 1;
                for sl in &vt.slots {
                    sl_stmt.execute(params![
                        vt.vtable_rva as i64,
                        sl.index as i64,
                        sl.byte_offset as i64,
                        sl.func_rva as i64,
                        sl.is_pure_stub as i64,
                        sl.adjustor_delta,
                        sl.resolved_target_rva as i64,
                        &vt.class_name,
                        vt.subobject_offset as i64,
                        vt.is_primary as i64,
                        vt.base_subobject.as_deref(),
                    ])?;
                    counts.vtable_slots += 1;
                    rows_since_check += 1;
                }
                if rows_since_check >= GUARD_ROW_INTERVAL {
                    rows_since_check = 0;
                    check_bulk_guard(guard, tmp_guard.path(), db_path, "while writing vtables")?;
                }
            }
        }

        // 8. vcall_resolutions
        {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO vcall_resolutions(
                    site_rva, caller_rva, slot_offset, slot_index, base_reg,
                    is_tail, confidence, narrowed_class, narrowed_classes_json,
                    narrowed_roots_json, candidate_count, candidates_truncated, candidates_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            for vc in &rtti.vcall_resolutions {
                let total_cands = vc.total_candidate_count.max(vc.candidates.len());
                let raw_roots: Vec<String> = if !vc.narrowed_classes.is_empty() {
                    vc.narrowed_classes.clone()
                } else {
                    vc.narrowed_class.iter().cloned().collect()
                };
                let raw_scopes: Vec<NarrowedRootScope> = if !vc.narrowed_roots.is_empty() {
                    vc.narrowed_roots
                        .iter()
                        .map(|s| NarrowedRootScope {
                            class_name: s.class_name.clone(),
                            subobject_offset: s.subobject_offset,
                        })
                        .collect()
                } else {
                    raw_roots
                        .iter()
                        .map(|name| NarrowedRootScope {
                            class_name: name.clone(),
                            subobject_offset: None,
                        })
                        .collect()
                };
                let confidence = serde_enum_string(&vc.confidence, "SlotWide");
                stmt.execute(params![
                    vc.site_rva as i64,
                    vc.caller_rva as i64,
                    vc.slot_offset as i64,
                    vc.slot_index as i64,
                    vc.base_reg.as_deref(),
                    vc.is_tail as i64,
                    confidence,
                    vc.narrowed_class.as_deref(),
                    serde_json::to_string(&raw_roots)?,
                    serde_json::to_string(&raw_scopes)?,
                    total_cands as i64,
                    vc.candidates_truncated as i64,
                    serde_json::to_string(&vc.candidates)?,
                ])?;
                counts.vcall_resolutions += 1;
                rows_since_check += 1;
                if rows_since_check >= GUARD_ROW_INTERVAL {
                    rows_since_check = 0;
                    check_bulk_guard(
                        guard,
                        tmp_guard.path(),
                        db_path,
                        "while writing vcall_resolutions",
                    )?;
                }
            }
        }

        // 9. hook_audits
        if !hook_audits.is_empty() {
            let mut stmt = tx.prepare_cached(
                "INSERT OR REPLACE INTO hook_audits(
                    target_rva, target_va, func_primary_rva, is_mid_function,
                    overall_verdict, recommended_strategy, export_names_json,
                    signature_pattern, signature_is_unique, signature_match_count,
                    detour_5b_verdict, detour_14b_verdict,
                    reloc_5b_count, reloc_14b_count,
                    branch_hazard_5b_count, branch_hazard_14b_count,
                    splits_prolog, has_non_standard_abi, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            for ha in hook_audits {
                let val = serde_json::to_value(ha)?;
                let _ = insert_hook_audit_row(&mut stmt, Some(image_base), &val)?;
                counts.hook_audits += 1;
            }
        }

        tx.commit()?;
    }

    check_bulk_guard(guard, tmp_guard.path(), db_path, "before building SQLite indexes")?;
    conn.execute_batch(INDEX_DDL)?;
    conn.execute_batch("ANALYZE;")?;
    finalize_temp_db(conn, tmp_guard, db_path, guard)?;

    Ok(CacheIngestStats {
        schema: CALLMAP_SCHEMA_V1.to_string(),
        binary_name: binary_name.to_string(),
        image_base,
        image_base_hex,
        db_path: db_path.display().to_string(),
        counts,
    })
}

#[derive(Deserialize)]
struct RawFunction {
    primary_rva: Option<u64>,
    name: Option<String>,
    chunks: Option<Vec<Value>>,
    size_bytes: Option<i64>,
    insn_count: Option<i64>,
    is_leaf_inferred: Option<bool>,
    is_thunk: Option<bool>,
    has_cold_chunks: Option<bool>,
    icf_group_id: Option<i64>,
    prolog_size: Option<i64>,
    stack_alloc_bytes: Option<i64>,
    has_ehandler: Option<bool>,
    eh_kind: Option<String>,
    callers_count: Option<i64>,
    callees_count: Option<i64>,
    provenance: Option<String>,
    strings: Option<Vec<Option<String>>>,
}

#[derive(Deserialize)]
struct RawCallEdge {
    caller_rva: Option<i64>,
    site_rva: Option<i64>,
    raw_target_rva: Option<i64>,
    callee_rva: Option<i64>,
    kind: Option<String>,
    via_thunk: Option<bool>,
    import: Option<RawImport>,
}

#[derive(Deserialize)]
struct RawIndirectCall {
    caller_rva: Option<i64>,
    site_rva: Option<i64>,
    kind: Option<String>,
    base_reg: Option<String>,
    slot_offset: Option<i64>,
    rip_target: Option<i64>,
    is_tail: Option<bool>,
}

#[derive(Deserialize)]
struct RawVtableSlot {
    index: Option<i64>,
    byte_offset: Option<i64>,
    func_rva: Option<i64>,
    is_pure_stub: Option<bool>,
    adjustor_delta: Option<i64>,
    resolved_target_rva: Option<i64>,
}

#[derive(Deserialize)]
struct RawVtable {
    vtable_rva: Option<i64>,
    class_name: Option<String>,
    mangled_class_name: Option<String>,
    col_rva: Option<i64>,
    subobject_offset: Option<i64>,
    cd_offset: Option<i64>,
    is_primary: Option<bool>,
    base_subobject: Option<String>,
    slots: Option<Vec<RawVtableSlot>>,
}

#[derive(Deserialize)]
struct RawNarrowedRoot {
    class_name: Option<String>,
    subobject_offset: Option<u64>,
}

#[derive(Deserialize)]
struct RawVcallResolution {
    site_rva: Option<i64>,
    caller_rva: Option<i64>,
    slot_offset: Option<i64>,
    slot_index: Option<i64>,
    base_reg: Option<String>,
    is_tail: Option<bool>,
    confidence: Option<String>,
    narrowed_class: Option<String>,
    narrowed_classes: Option<Vec<Option<String>>>,
    narrowed_roots: Option<Vec<Option<RawNarrowedRoot>>>,
    total_candidate_count: Option<u64>,
    candidates_truncated: Option<bool>,
    candidates: Option<Vec<Value>>,
}

struct IngestState<'tx, 'conn, 'g> {
    tx: &'tx Transaction<'conn>,
    guard: Option<&'g MemoryGuard>,
    tmp_path: &'g Path,
    db_path: &'g Path,
    abort_err: Option<DbError>,
    seen_keys: HashSet<String>,
    schema: Option<String>,
    binary_name: Option<String>,
    image_base: Option<u64>,
    pe_sha256: Option<String>,
    declared_functions: Option<u64>,
    declared_call_edges: Option<u64>,
    declared_indirect_calls: Option<u64>,
    declared_classes: Option<u64>,
    declared_vtables: Option<u64>,
    declared_vcalls: Option<u64>,
    top_vtables_seen: bool,
    top_vtable_count: u64,
    classes_had_embedded_vtables: bool,
    pending_hook_va: HashSet<u64>,
    counts: CacheTableCounts,
    rows_since_check: usize,
}

impl<'tx, 'conn, 'g> IngestState<'tx, 'conn, 'g> {
    fn new(
        tx: &'tx Transaction<'conn>,
        guard: Option<&'g MemoryGuard>,
        tmp_path: &'g Path,
        db_path: &'g Path,
    ) -> Self {
        Self {
            tx,
            guard,
            tmp_path,
            db_path,
            abort_err: None,
            seen_keys: HashSet::new(),
            schema: None,
            binary_name: None,
            image_base: None,
            pe_sha256: None,
            declared_functions: None,
            declared_call_edges: None,
            declared_indirect_calls: None,
            declared_classes: None,
            declared_vtables: None,
            declared_vcalls: None,
            top_vtables_seen: false,
            top_vtable_count: 0,
            classes_had_embedded_vtables: false,
            pending_hook_va: HashSet::new(),
            counts: CacheTableCounts::default(),
            rows_since_check: 0,
        }
    }

    fn fail<E: de::Error>(&mut self, err: DbError) -> E {
        let msg = err.to_string();
        if self.abort_err.is_none() {
            self.abort_err = Some(err);
        }
        E::custom(msg)
    }

    fn maybe_check_guard(&mut self, stage: &str) -> Result<(), DbError> {
        self.rows_since_check += 1;
        if self.rows_since_check >= GUARD_ROW_INTERVAL {
            self.rows_since_check = 0;
            check_bulk_guard(self.guard, self.tmp_path, self.db_path, stage)?;
        }
        Ok(())
    }

    fn insert_meta(&mut self, key: &str, value: &str) -> Result<(), DbError> {
        let mut stmt = self
            .tx
            .prepare_cached("INSERT INTO meta(key, value) VALUES (?, ?)")?;
        stmt.execute(params![key, value])?;
        Ok(())
    }

    fn insert_vtable(&mut self, vt: RawVtable, count_top_level: bool) -> Result<(), DbError> {
        let vtable_rva = vt.vtable_rva.unwrap_or(0);
        let class_name = vt.class_name.as_deref().unwrap_or("");
        let mangled_class_name = vt.mangled_class_name.as_deref().unwrap_or("");
        let col_rva = vt.col_rva.unwrap_or(0);
        let suboff = vt.subobject_offset.unwrap_or(0);
        let cd_offset = vt.cd_offset.unwrap_or(0);
        let is_primary = vt.is_primary.unwrap_or(suboff == 0);
        let base_subobject = vt.base_subobject.as_deref();
        let slots = vt.slots.as_deref();
        let slot_count = slots.map_or(0usize, <[RawVtableSlot]>::len);

        {
            let mut vt_stmt = self.tx.prepare_cached(
                "INSERT OR REPLACE INTO vtables(
                    vtable_rva, class_name, mangled_class_name, col_rva,
                    subobject_offset, cd_offset, is_primary, base_subobject, slot_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            vt_stmt.execute(params![
                vtable_rva,
                class_name,
                mangled_class_name,
                col_rva,
                suboff,
                cd_offset,
                is_primary as i64,
                base_subobject,
                slot_count as i64,
            ])?;
        }
        self.counts.vtables += 1;
        if count_top_level {
            self.top_vtable_count += 1;
        }
        self.maybe_check_guard("while ingesting vtables")?;

        if let Some(list) = slots {
            let mut sl_stmt = self.tx.prepare_cached(
                "INSERT OR REPLACE INTO vtable_slots(
                    vtable_rva, slot_index, byte_offset, func_rva, is_pure_stub,
                    adjustor_delta, resolved_target_rva, class_name,
                    subobject_offset, is_primary, base_subobject
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )?;
            for sl in list {
                let slot_idx = sl.index.unwrap_or(0);
                let func_rva = sl.func_rva.unwrap_or(0);
                sl_stmt.execute(params![
                    vtable_rva,
                    slot_idx,
                    sl.byte_offset.unwrap_or(slot_idx * 8),
                    func_rva,
                    sl.is_pure_stub.unwrap_or(false) as i64,
                    sl.adjustor_delta,
                    sl.resolved_target_rva.unwrap_or(func_rva),
                    class_name,
                    suboff,
                    is_primary as i64,
                    base_subobject,
                ])?;
                self.counts.vtable_slots += 1;
                self.maybe_check_guard("while ingesting vtables")?;
            }
        }
        Ok(())
    }
}

struct LenientOptString;

impl<'de> DeserializeSeed<'de> for LenientOptString {
    type Value = Option<String>;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for LenientOptString {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("any JSON value")
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Some(v.to_string()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
        Ok(Some(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_none<E: de::Error>(self) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Self::Value, E> {
        Ok(None)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(None)
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
        Ok(None)
    }
}

struct CountingSeqSeed;

impl<'de> DeserializeSeed<'de> for CountingSeqSeed {
    type Value = usize;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for CountingSeqSeed {
    type Value = usize;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array or null")
    }

    fn visit_unit<E: de::Error>(self) -> Result<usize, E> {
        Ok(0)
    }

    fn visit_none<E: de::Error>(self) -> Result<usize, E> {
        Ok(0)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
        let mut count = 0usize;
        while seq.next_element::<IgnoredAny>()?.is_some() {
            count += 1;
        }
        Ok(count)
    }
}

struct SymbolsSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for SymbolsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for SymbolsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object or null for `symbols`")
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut stmt = self
            .state
            .tx
            .prepare_cached("INSERT OR REPLACE INTO symbols(rva, name) VALUES (?, ?)")
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
        while let Some(k) = map.next_key::<String>()? {
            if let Some(name) = map.next_value_seed(LenientOptString)? {
                let rva = parse_int_key(&k).map_err(|e| self.state.fail(e))?;
                stmt.execute(params![rva as i64, name])
                    .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
                self.state.counts.symbols += 1;
                self.state
                    .maybe_check_guard("while ingesting symbols")
                    .map_err(|e| self.state.fail(e))?;
            }
        }
        Ok(())
    }
}

struct FunctionsSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for FunctionsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for FunctionsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array for `functions`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut fn_stmt = self
            .state
            .tx
            .prepare_cached(
                "INSERT INTO functions(
                    primary_rva, name, display_name, primary_end, chunk_count, chunks_json,
                    size_bytes, insn_count, is_leaf_inferred, is_thunk, has_cold_chunks,
                    icf_group_id, prolog_size, stack_alloc_bytes, has_ehandler, eh_kind,
                    callers_count, callees_count, provenance
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
        let mut str_stmt = self
            .state
            .tx
            .prepare_cached("INSERT INTO strings(func_rva, value, value_lower) VALUES (?, ?, ?)")
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;

        while let Some(f) = seq.next_element::<RawFunction>()? {
            let primary_rva = f
                .primary_rva
                .ok_or_else(|| self.state.fail(DbError::Message("function missing `primary_rva`".to_string())))?
                as u32;
            let name = f.name.as_deref();
            let display_name = name
                .map(str::to_string)
                .unwrap_or_else(|| format!("sub_{primary_rva:x}"));
            let chunks = f.chunks.as_deref();
            let chunk_count = chunks.map_or(0usize, <[Value]>::len);
            let primary_end = chunks
                .and_then(|c| c.first())
                .and_then(Value::as_object)
                .and_then(|c| c.get("end"))
                .and_then(Value::as_u64)
                .unwrap_or(primary_rva as u64);
            let chunks_json = chunks
                .map(|c| serde_json::to_string(c).unwrap_or_else(|_| "[]".to_string()))
                .unwrap_or_else(|| "[]".to_string());
            let is_leaf_inferred = f.is_leaf_inferred.unwrap_or(false);
            let provenance = f.provenance.as_deref().unwrap_or(if is_leaf_inferred {
                "referenced_leaf"
            } else {
                "pdata"
            });

            fn_stmt
                .execute(params![
                    primary_rva as i64,
                    name,
                    display_name,
                    primary_end as i64,
                    chunk_count as i64,
                    chunks_json,
                    f.size_bytes.unwrap_or(0),
                    f.insn_count.unwrap_or(0),
                    is_leaf_inferred as i64,
                    f.is_thunk.unwrap_or(false) as i64,
                    f.has_cold_chunks.unwrap_or(false) as i64,
                    f.icf_group_id,
                    f.prolog_size.unwrap_or(0),
                    f.stack_alloc_bytes.unwrap_or(0),
                    f.has_ehandler.unwrap_or(false) as i64,
                    f.eh_kind.as_deref().unwrap_or("None"),
                    f.callers_count.unwrap_or(0),
                    f.callees_count.unwrap_or(0),
                    provenance,
                ])
                .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
            self.state.counts.functions += 1;
            self.state
                .maybe_check_guard("while ingesting functions")
                .map_err(|e| self.state.fail(e))?;

            if let Some(strs) = f.strings {
                for s in strs.into_iter().flatten() {
                    let lower = s.to_lowercase();
                    str_stmt
                        .execute(params![primary_rva as i64, s, lower])
                        .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
                    self.state.counts.strings += 1;
                    self.state
                        .maybe_check_guard("while ingesting functions")
                        .map_err(|e| self.state.fail(e))?;
                }
            }
        }
        Ok(())
    }
}

struct CallEdgesSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for CallEdgesSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for CallEdgesSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array for `call_edges`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut stmt = self
            .state
            .tx
            .prepare_cached(
                "INSERT INTO call_edges(
                    caller_rva, site_rva, raw_target_rva, callee_rva, kind, via_thunk,
                    import_iat_rva, import_dll, import_name, import_ordinal, import_display
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;

        while let Some(e) = seq.next_element::<RawCallEdge>()? {
            let callee_rva = e
                .callee_rva
                .ok_or_else(|| self.state.fail(DbError::Message("call_edge missing `callee_rva`".to_string())))?;
            let imp = e.import.as_ref();
            stmt.execute(params![
                e.caller_rva.unwrap_or(0),
                e.site_rva.unwrap_or(0),
                e.raw_target_rva.unwrap_or(callee_rva),
                callee_rva,
                e.kind.as_deref().unwrap_or("DirectCall"),
                e.via_thunk.unwrap_or(false) as i64,
                imp.and_then(|i| i.iat_rva),
                imp.and_then(|i| i.dll.as_deref()),
                imp.and_then(|i| i.name.as_deref()),
                imp.and_then(|i| i.ordinal),
                format_import_display_raw(imp),
            ])
            .map_err(|err| self.state.fail(DbError::Sqlite(err)))?;
            self.state.counts.call_edges += 1;
            self.state
                .maybe_check_guard("while ingesting call_edges")
                .map_err(|err| self.state.fail(err))?;
        }
        Ok(())
    }
}

struct IndirectCallsSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for IndirectCallsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for IndirectCallsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array for `indirect_calls`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut stmt = self
            .state
            .tx
            .prepare_cached(
                "INSERT INTO indirect_calls(
                    caller_rva, site_rva, kind, base_reg, slot_offset, rip_target, is_tail
                ) VALUES (?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;

        while let Some(ic) = seq.next_element::<RawIndirectCall>()? {
            stmt.execute(params![
                ic.caller_rva.unwrap_or(0),
                ic.site_rva.unwrap_or(0),
                ic.kind.as_deref().unwrap_or("OtherMem"),
                ic.base_reg.as_deref(),
                ic.slot_offset,
                ic.rip_target,
                ic.is_tail.unwrap_or(false) as i64,
            ])
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
            self.state.counts.indirect_calls += 1;
            self.state
                .maybe_check_guard("while ingesting indirect_calls")
                .map_err(|e| self.state.fail(e))?;
        }
        Ok(())
    }
}

struct VtableListSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
    count_top_level: bool,
    allow_null: bool,
}

impl<'de> DeserializeSeed<'de> for VtableListSeed<'_, '_, '_, '_> {
    type Value = usize;

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<usize, D::Error> {
        if self.allow_null {
            deserializer.deserialize_any(self)
        } else {
            deserializer.deserialize_seq(self)
        }
    }
}

impl<'de> Visitor<'de> for VtableListSeed<'_, '_, '_, '_> {
    type Value = usize;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.allow_null {
            f.write_str("an array or null for `vtables`")
        } else {
            f.write_str("an array for `vtables`")
        }
    }

    fn visit_unit<E: de::Error>(self) -> Result<usize, E> {
        Ok(0)
    }

    fn visit_none<E: de::Error>(self) -> Result<usize, E> {
        Ok(0)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<usize, A::Error> {
        let mut count = 0usize;
        while let Some(vt) = seq.next_element::<RawVtable>()? {
            self.state
                .insert_vtable(vt, self.count_top_level)
                .map_err(|e| self.state.fail(e))?;
            count += 1;
        }
        Ok(count)
    }
}

struct ClassEntrySeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for ClassEntrySeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for ClassEntrySeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a class entry object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let mut demangled_name: Option<String> = None;
        let mut mangled_name: Option<String> = None;
        let mut type_descriptor_rva: Option<i64> = None;
        let mut hierarchy_rva: Option<i64> = None;
        let mut attributes: Option<u64> = None;
        let mut direct_bases: Option<Vec<Value>> = None;
        let mut derived_classes: Option<Vec<Value>> = None;
        let mut bases: Option<Vec<Value>> = None;
        let mut ctors: Option<Vec<Value>> = None;
        let mut dtors: Option<Vec<Value>> = None;
        let mut vt_count = 0usize;

        while let Some(key) = map.next_key::<String>()? {
            match key.as_str() {
                "demangled_name" => demangled_name = map.next_value()?,
                "mangled_name" => mangled_name = map.next_value()?,
                "type_descriptor_rva" => type_descriptor_rva = map.next_value()?,
                "hierarchy_rva" => hierarchy_rva = map.next_value()?,
                "attributes" => attributes = map.next_value()?,
                "direct_bases" => direct_bases = map.next_value()?,
                "derived_classes" => derived_classes = map.next_value()?,
                "bases" => bases = map.next_value()?,
                "ctors" => ctors = map.next_value()?,
                "dtors" => dtors = map.next_value()?,
                "vtables" => {
                    if self.state.top_vtables_seen && self.state.top_vtable_count == 0 {
                        vt_count = map.next_value_seed(VtableListSeed {
                            state: self.state,
                            count_top_level: false,
                            allow_null: true,
                        })?;
                    } else {
                        vt_count = map.next_value_seed(CountingSeqSeed)?;
                        if !self.state.top_vtables_seen && vt_count > 0 {
                            self.state.classes_had_embedded_vtables = true;
                        }
                    }
                }
                _ => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }

        let attrs = attributes.unwrap_or(0) as u32;
        let direct_bases_json = direct_bases
            .as_deref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()))
            .unwrap_or_else(|| "[]".to_string());
        let derived_classes_json = derived_classes
            .as_deref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()))
            .unwrap_or_else(|| "[]".to_string());
        let bases_json = bases
            .as_deref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()))
            .unwrap_or_else(|| "[]".to_string());
        let ctors_json = ctors
            .as_deref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()))
            .unwrap_or_else(|| "[]".to_string());
        let dtors_json = dtors
            .as_deref()
            .map(|v| serde_json::to_string(v).unwrap_or_else(|_| "[]".to_string()))
            .unwrap_or_else(|| "[]".to_string());

        let mut stmt = self
            .state
            .tx
            .prepare_cached(
                "INSERT OR REPLACE INTO classes(
                    demangled_name, mangled_name, type_descriptor_rva, hierarchy_rva,
                    attributes, has_multiple_inheritance, has_virtual_inheritance,
                    direct_bases_json, derived_classes_json, bases_json,
                    ctors_json, dtors_json, vtable_count
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
        stmt.execute(params![
            demangled_name.as_deref().unwrap_or(""),
            mangled_name.as_deref().unwrap_or(""),
            type_descriptor_rva.unwrap_or(0),
            hierarchy_rva.unwrap_or(0),
            attrs as i64,
            ((attrs & CHD_MULTINH) != 0) as i64,
            ((attrs & CHD_VIRTINH) != 0) as i64,
            direct_bases_json,
            derived_classes_json,
            bases_json,
            ctors_json,
            dtors_json,
            vt_count as i64,
        ])
        .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
        self.state.counts.classes += 1;
        self.state
            .maybe_check_guard("while ingesting classes")
            .map_err(|e| self.state.fail(e))?;
        Ok(())
    }
}

struct ClassesSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for ClassesSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for ClassesSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array for `classes`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(ClassEntrySeed { state: self.state })?
            .is_some()
        {}
        Ok(())
    }
}

struct VcallResolutionsSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for VcallResolutionsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for VcallResolutionsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array for `vcall_resolutions`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut stmt = self
            .state
            .tx
            .prepare_cached(
                "INSERT OR REPLACE INTO vcall_resolutions(
                    site_rva, caller_rva, slot_offset, slot_index, base_reg,
                    is_tail, confidence, narrowed_class, narrowed_classes_json,
                    narrowed_roots_json, candidate_count, candidates_truncated, candidates_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;

        while let Some(vc) = seq.next_element::<RawVcallResolution>()? {
            let cands = vc.candidates.as_deref();
            let cand_len = cands.map_or(0u64, |c| c.len() as u64);
            let total_cands = vc.total_candidate_count.unwrap_or(0).max(cand_len);
            let narrowed_class = vc.narrowed_class.as_deref();
            let raw_roots: Vec<String> = match vc.narrowed_classes {
                Some(arr) if !arr.is_empty() => arr.into_iter().flatten().collect(),
                _ => narrowed_class.map(str::to_string).into_iter().collect(),
            };
            let raw_scopes: Vec<NarrowedRootScope> = match vc.narrowed_roots {
                Some(arr) if !arr.is_empty() => arr
                    .into_iter()
                    .flatten()
                    .map(|s| NarrowedRootScope {
                        class_name: s.class_name.unwrap_or_default(),
                        subobject_offset: s.subobject_offset.map(|v| v as u32),
                    })
                    .collect(),
                _ => raw_roots
                    .iter()
                    .map(|name| NarrowedRootScope {
                        class_name: name.clone(),
                        subobject_offset: None,
                    })
                    .collect(),
            };
            let cands_json = cands
                .map(|c| serde_json::to_string(c).unwrap_or_else(|_| "[]".to_string()))
                .unwrap_or_else(|| "[]".to_string());
            let roots_json =
                serde_json::to_string(&raw_roots).map_err(|e| self.state.fail(DbError::Json(e)))?;
            let scopes_json =
                serde_json::to_string(&raw_scopes).map_err(|e| self.state.fail(DbError::Json(e)))?;

            stmt.execute(params![
                vc.site_rva.unwrap_or(0),
                vc.caller_rva.unwrap_or(0),
                vc.slot_offset.unwrap_or(0),
                vc.slot_index.unwrap_or(0),
                vc.base_reg.as_deref(),
                vc.is_tail.unwrap_or(false) as i64,
                vc.confidence.as_deref().unwrap_or("SlotWide"),
                narrowed_class,
                roots_json,
                scopes_json,
                total_cands as i64,
                vc.candidates_truncated.unwrap_or(false) as i64,
                cands_json,
            ])
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;
            self.state.counts.vcall_resolutions += 1;
            self.state
                .maybe_check_guard("while ingesting vcall_resolutions")
                .map_err(|e| self.state.fail(e))?;
        }
        Ok(())
    }
}

struct HookAuditsSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for HookAuditsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for HookAuditsSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array or null for `hook_audits`")
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_none<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let mut stmt = self
            .state
            .tx
            .prepare_cached(
                "INSERT OR REPLACE INTO hook_audits(
                    target_rva, target_va, func_primary_rva, is_mid_function,
                    overall_verdict, recommended_strategy, export_names_json,
                    signature_pattern, signature_is_unique, signature_match_count,
                    detour_5b_verdict, detour_14b_verdict,
                    reloc_5b_count, reloc_14b_count,
                    branch_hazard_5b_count, branch_hazard_14b_count,
                    splits_prolog, has_non_standard_abi, report_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .map_err(|e| self.state.fail(DbError::Sqlite(e)))?;

        while let Some(ha) = seq.next_element::<Value>()? {
            let (target_rva, needs_va_fixup) =
                insert_hook_audit_row(&mut stmt, self.state.image_base, &ha)
                    .map_err(|e| self.state.fail(e))?;
            if needs_va_fixup {
                self.state.pending_hook_va.insert(target_rva);
            } else {
                self.state.pending_hook_va.remove(&target_rva);
            }
            self.state.counts.hook_audits += 1;
            self.state
                .maybe_check_guard("while ingesting hook_audits")
                .map_err(|e| self.state.fail(e))?;
        }
        Ok(())
    }
}

struct BundleStreamSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for BundleStreamSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for BundleStreamSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a callmap.v1 JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if !self.state.seen_keys.insert(key.clone()) {
                return Err(self.state.fail(DbError::Message(format!(
                    "invalid callmap.v1 bundle: duplicate top-level key `{key}`"
                ))));
            }
            match key.as_str() {
                "schema" => {
                    let val: Value = map.next_value()?;
                    let schema = val.as_str().ok_or_else(|| {
                        self.state.fail(DbError::Message(
                            "unsupported bundle schema (expected `callmap.v1`)".to_string(),
                        ))
                    })?;
                    if schema != CALLMAP_SCHEMA_V1 {
                        return Err(self.state.fail(DbError::Message(format!(
                            "unsupported bundle schema `{schema}` (expected `{CALLMAP_SCHEMA_V1}`)"
                        ))));
                    }
                    self.state.schema = Some(schema.to_string());
                }
                "binary_name" => {
                    let val: Value = map.next_value()?;
                    let name = val.as_str().ok_or_else(|| {
                        self.state.fail(DbError::Message(
                            "invalid callmap.v1 bundle: field `binary_name` must be a string"
                                .to_string(),
                        ))
                    })?;
                    self.state.binary_name = Some(name.to_string());
                }
                "image_base" => {
                    let val: Value = map.next_value()?;
                    let base = val.as_u64().ok_or_else(|| {
                        self.state.fail(DbError::Message(
                            "invalid callmap.v1 bundle: field `image_base` must be an integer"
                                .to_string(),
                        ))
                    })?;
                    self.state.image_base = Some(base);
                }
                "pe_sha256" => {
                    let val: Value = map.next_value()?;
                    if !val.is_null() {
                        let sha = val.as_str().ok_or_else(|| {
                            self.state.fail(DbError::Message(
                                "invalid callmap.v1 bundle: field `pe_sha256` must be a string"
                                    .to_string(),
                            ))
                        })?;
                        let trimmed = sha.trim();
                        if !trimmed.is_empty() {
                            self.state.pe_sha256 = Some(trimmed.to_ascii_lowercase());
                        }
                    }
                }
                "pe_summary" => {
                    let val: Value = map.next_value()?;
                    if !val.is_object() {
                        return Err(self.state.fail(DbError::Message(
                            "invalid callmap.v1 bundle: field `pe_summary` must be an object"
                                .to_string(),
                        )));
                    }
                    // serde_json::Map is backed by BTreeMap (keys are already sorted).
                    let json = serde_json::to_string(&val)
                        .map_err(|e| self.state.fail(DbError::Json(e)))?;
                    self.state
                        .insert_meta("pe_summary_json", &json)
                        .map_err(|e| self.state.fail(e))?;
                }
                "graph_summary" => {
                    let val: Value = map.next_value()?;
                    let obj = val.as_object().ok_or_else(|| {
                        self.state.fail(DbError::Message(
                            "invalid callmap.v1 bundle: field `graph_summary` must be an object"
                                .to_string(),
                        ))
                    })?;
                    let extract = |field: &str| {
                        obj.get(field).and_then(Value::as_u64).ok_or_else(|| {
                            DbError::Message(format!(
                                "invalid callmap.v1 bundle: missing or invalid `graph_summary.{field}`"
                            ))
                        })
                    };
                    self.state.declared_functions =
                        Some(extract("function_count").map_err(|e| self.state.fail(e))?);
                    self.state.declared_call_edges =
                        Some(extract("call_edge_count").map_err(|e| self.state.fail(e))?);
                    self.state.declared_indirect_calls =
                        Some(extract("indirect_call_count").map_err(|e| self.state.fail(e))?);
                    let json = serde_json::to_string(&val)
                        .map_err(|e| self.state.fail(DbError::Json(e)))?;
                    self.state
                        .insert_meta("graph_summary_json", &json)
                        .map_err(|e| self.state.fail(e))?;
                }
                "rtti_summary" => {
                    let val: Value = map.next_value()?;
                    let obj = val.as_object().ok_or_else(|| {
                        self.state.fail(DbError::Message(
                            "invalid callmap.v1 bundle: field `rtti_summary` must be an object"
                                .to_string(),
                        ))
                    })?;
                    let extract = |field: &str| {
                        obj.get(field).and_then(Value::as_u64).ok_or_else(|| {
                            DbError::Message(format!(
                                "invalid callmap.v1 bundle: missing or invalid `rtti_summary.{field}`"
                            ))
                        })
                    };
                    self.state.declared_classes =
                        Some(extract("class_count").map_err(|e| self.state.fail(e))?);
                    self.state.declared_vtables =
                        Some(extract("vtable_count").map_err(|e| self.state.fail(e))?);
                    self.state.declared_vcalls =
                        Some(extract("vcall_count").map_err(|e| self.state.fail(e))?);
                    let json = serde_json::to_string(&val)
                        .map_err(|e| self.state.fail(DbError::Json(e)))?;
                    self.state
                        .insert_meta("rtti_summary_json", &json)
                        .map_err(|e| self.state.fail(e))?;
                }
                "reloc" | "hook_portfolio" | "unwind" | "merged_trace" | "addrlib_validation"
                | "contract_report" => {
                    let val: Value = map.next_value()?;
                    if !val.is_null() {
                        let meta_key = format!("{key}_json");
                        let json = serde_json::to_string(&val)
                            .map_err(|e| self.state.fail(DbError::Json(e)))?;
                        self.state
                            .insert_meta(&meta_key, &json)
                            .map_err(|e| self.state.fail(e))?;
                    }
                }
                "symbols" => {
                    map.next_value_seed(SymbolsSeed { state: self.state })?;
                }
                "functions" => {
                    map.next_value_seed(FunctionsSeed { state: self.state })?;
                }
                "call_edges" => {
                    map.next_value_seed(CallEdgesSeed { state: self.state })?;
                }
                "indirect_calls" => {
                    map.next_value_seed(IndirectCallsSeed { state: self.state })?;
                }
                "classes" => {
                    map.next_value_seed(ClassesSeed { state: self.state })?;
                }
                "vtables" => {
                    self.state.top_vtables_seen = true;
                    map.next_value_seed(VtableListSeed {
                        state: self.state,
                        count_top_level: true,
                        allow_null: false,
                    })?;
                }
                "vcall_resolutions" => {
                    map.next_value_seed(VcallResolutionsSeed { state: self.state })?;
                }
                "hook_audits" => {
                    map.next_value_seed(HookAuditsSeed { state: self.state })?;
                }
                _ => {
                    let _: IgnoredAny = map.next_value()?;
                }
            }
        }
        Ok(())
    }
}

struct FallbackClassSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for FallbackClassSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FallbackClassSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a class entry object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "vtables" {
                map.next_value_seed(VtableListSeed {
                    state: self.state,
                    count_top_level: false,
                    allow_null: true,
                })?;
            } else {
                let _: IgnoredAny = map.next_value()?;
            }
        }
        Ok(())
    }
}

struct FallbackClassesSeqSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for FallbackClassesSeqSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for FallbackClassesSeqSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array for `classes`")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq
            .next_element_seed(FallbackClassSeed { state: self.state })?
            .is_some()
        {}
        Ok(())
    }
}

struct FallbackVtablesSeed<'a, 'tx, 'conn, 'g> {
    state: &'a mut IngestState<'tx, 'conn, 'g>,
}

impl<'de> DeserializeSeed<'de> for FallbackVtablesSeed<'_, '_, '_, '_> {
    type Value = ();

    fn deserialize<D: de::Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_map(self)
    }
}

impl<'de> Visitor<'de> for FallbackVtablesSeed<'_, '_, '_, '_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a callmap.v1 JSON object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while let Some(key) = map.next_key::<String>()? {
            if key == "classes" {
                map.next_value_seed(FallbackClassesSeqSeed { state: self.state })?;
            } else {
                let _: IgnoredAny = map.next_value()?;
            }
        }
        Ok(())
    }
}

/// Ingest a `callmap.v1` JSON bundle into a freshly indexed `callmap.sqlite.v1` SQLite database,
/// streaming top-level arrays directly into SQLite and validating schema and all 6 declared summary
/// counts before replacing `db_path` atomically.
pub fn ingest_bundle_json(
    bundle_path: &Path,
    db_path: &Path,
    low_ram: bool,
    guard: Option<&MemoryGuard>,
) -> Result<CacheIngestStats, DbError> {
    if !bundle_path.exists() {
        return Err(DbError::NotFound(bundle_path.to_path_buf()));
    }
    if let Some(g) = guard {
        g.check("before reading callmap.v1 JSON")?;
    }
    let mut file = File::open(bundle_path).map_err(|source| DbError::Io {
        path: bundle_path.to_path_buf(),
        source,
    })?;
    let source_bundle = bundle_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_string();

    // Declare tmp_guard before conn so errors drop tx -> conn -> tmp_guard in that order.
    let tmp_guard = TempDbGuard::new(db_path)?;
    check_bulk_guard(guard, tmp_guard.path(), db_path, "before opening SQLite cache")?;

    let mut conn = Connection::open(tmp_guard.path())?;
    configure_bulk_writer(&conn, low_ram)?;
    conn.execute_batch(SCHEMA_DDL)?;

    let (schema, binary_name, image_base, image_base_hex, counts) = {
        let tx = conn.transaction()?;
        let mut state = IngestState::new(&tx, guard, tmp_guard.path(), db_path);

        let de_res = {
            let mut de = serde_json::Deserializer::from_reader(BufReader::with_capacity(
                64 * 1024,
                &mut file,
            ));
            BundleStreamSeed { state: &mut state }
                .deserialize(&mut de)
                .and_then(|()| de.end())
        };
        if let Some(err) = state.abort_err.take() {
            return Err(err);
        }
        de_res?;

        let schema = state.schema.clone().ok_or_else(|| {
            DbError::Message("unsupported bundle schema (expected `callmap.v1`)".to_string())
        })?;
        if schema != CALLMAP_SCHEMA_V1 {
            return Err(DbError::Message(format!(
                "unsupported bundle schema `{schema}` (expected `{CALLMAP_SCHEMA_V1}`)"
            )));
        }
        let binary_name = state.binary_name.clone().ok_or_else(|| {
            DbError::Message(
                "incomplete callmap.v1 bundle: missing required field `binary_name`".to_string(),
            )
        })?;
        if !state.seen_keys.contains("pe_summary") {
            return Err(DbError::Message(
                "incomplete callmap.v1 bundle: missing required field `pe_summary`".to_string(),
            ));
        }
        let image_base = state.image_base.ok_or_else(|| {
            DbError::Message(
                "incomplete callmap.v1 bundle: missing required field `image_base`".to_string(),
            )
        })?;
        if !state.seen_keys.contains("graph_summary") {
            return Err(DbError::Message(
                "incomplete callmap.v1 bundle: missing required field `graph_summary`".to_string(),
            ));
        }
        if !state.seen_keys.contains("rtti_summary") {
            return Err(DbError::Message(
                "incomplete callmap.v1 bundle: missing required field `rtti_summary`".to_string(),
            ));
        }
        for list_field in [
            "functions",
            "call_edges",
            "indirect_calls",
            "classes",
            "vtables",
            "vcall_resolutions",
        ] {
            if !state.seen_keys.contains(list_field) {
                return Err(DbError::Message(format!(
                    "incomplete callmap.v1 bundle: missing required field `{list_field}`"
                )));
            }
        }

        let checks = [
            (
                "graph_summary",
                "function_count",
                state.declared_functions,
                state.counts.functions as u64,
            ),
            (
                "graph_summary",
                "call_edge_count",
                state.declared_call_edges,
                state.counts.call_edges as u64,
            ),
            (
                "graph_summary",
                "indirect_call_count",
                state.declared_indirect_calls,
                state.counts.indirect_calls as u64,
            ),
            (
                "rtti_summary",
                "class_count",
                state.declared_classes,
                state.counts.classes as u64,
            ),
            (
                "rtti_summary",
                "vtable_count",
                state.declared_vtables,
                state.top_vtable_count,
            ),
            (
                "rtti_summary",
                "vcall_count",
                state.declared_vcalls,
                state.counts.vcall_resolutions as u64,
            ),
        ];
        for (summary_name, count_key, declared_opt, actual) in checks {
            let declared = declared_opt.ok_or_else(|| {
                DbError::Message(format!(
                    "invalid callmap.v1 bundle: missing or invalid `{summary_name}.{count_key}`"
                ))
            })?;
            if actual != declared {
                return Err(DbError::Message(format!(
                    "inconsistent callmap.v1 bundle: {summary_name}.{count_key}={declared} but list contains {actual} item(s)"
                )));
            }
        }

        let image_base_hex = format!("0x{image_base:x}");
        let image_base_str = image_base.to_string();
        for (k, v) in [
            ("cache_schema", SQLITE_CACHE_SCHEMA_V1),
            ("schema", schema.as_str()),
            ("binary_name", binary_name.as_str()),
            ("image_base", image_base_str.as_str()),
            ("image_base_hex", image_base_hex.as_str()),
            ("source_bundle", source_bundle.as_str()),
        ] {
            state.insert_meta(k, v)?;
        }
        if let Some(sha) = state.pe_sha256.clone() {
            state.insert_meta("pe_sha256", &sha)?;
        }

        if !state.pending_hook_va.is_empty() {
            let mut upd = state
                .tx
                .prepare_cached("UPDATE hook_audits SET target_va = ?1 WHERE target_rva = ?2")?;
            for rva in &state.pending_hook_va {
                let va = image_base.saturating_add(*rva);
                upd.execute(params![va as i64, *rva as i64])?;
            }
        }

        // Only replay classes[*].vtables when `classes` arrived before an empty top-level `vtables`.
        if state.top_vtable_count == 0 && state.classes_had_embedded_vtables {
            file.rewind().map_err(|source| DbError::Io {
                path: bundle_path.to_path_buf(),
                source,
            })?;
            let fb_res = {
                let mut de = serde_json::Deserializer::from_reader(BufReader::with_capacity(
                    64 * 1024,
                    &mut file,
                ));
                FallbackVtablesSeed { state: &mut state }
                    .deserialize(&mut de)
                    .and_then(|()| de.end())
            };
            if let Some(err) = state.abort_err.take() {
                return Err(err);
            }
            fb_res?;
        }

        let counts = std::mem::take(&mut state.counts);
        drop(state);
        tx.commit()?;
        (schema, binary_name, image_base, image_base_hex, counts)
    };

    check_bulk_guard(guard, tmp_guard.path(), db_path, "before building SQLite indexes")?;
    conn.execute_batch(INDEX_DDL)?;
    conn.execute_batch("ANALYZE;")?;
    finalize_temp_db(conn, tmp_guard, db_path, guard)?;

    Ok(CacheIngestStats {
        schema,
        binary_name,
        image_base,
        image_base_hex,
        db_path: db_path.display().to_string(),
        counts,
    })
}

fn is_clean_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn readonly_authorizer(ctx: AuthContext<'_>) -> Authorization {
    match ctx.action {
        AuthAction::Select | AuthAction::Read { .. } | AuthAction::Recursive => {
            Authorization::Allow
        }
        AuthAction::Function { function_name } => {
            if function_name.eq_ignore_ascii_case("load_extension") {
                Authorization::Deny
            } else {
                Authorization::Allow
            }
        }
        AuthAction::Pragma {
            pragma_name,
            pragma_value,
        } => {
            let pragma = pragma_name.to_ascii_lowercase();
            if matches!(
                pragma.as_str(),
                "table_info" | "table_xinfo" | "index_list" | "index_info"
            ) {
                match pragma_value {
                    Some(v) if is_clean_ident(v) => Authorization::Allow,
                    _ => Authorization::Deny,
                }
            } else if pragma_value.is_none()
                && matches!(pragma.as_str(), "table_list" | "database_list" | "query_only")
            {
                Authorization::Allow
            } else {
                Authorization::Deny
            }
        }
        _ => Authorization::Deny,
    }
}

fn normalize_verdict(verdict: &str) -> Result<&'static str, DbError> {
    let key = verdict
        .trim()
        .to_ascii_lowercase()
        .replace(['-', ' '], "");
    match key.as_str() {
        "safe" => Ok("Safe"),
        "caution" => Ok("Caution"),
        "unsafe" => Ok("Unsafe"),
        "notapplicable" | "not_applicable" => Ok("NotApplicable"),
        _ => Err(DbError::Message(format!(
            "invalid --verdict `{verdict}` (expected one of: Safe, Caution, Unsafe, NotApplicable)"
        ))),
    }
}

fn value_ref_to_json(val: ValueRef<'_>) -> Value {
    match val {
        ValueRef::Null => Value::Null,
        ValueRef::Integer(i) => Value::from(i),
        ValueRef::Real(f) => serde_json::Number::from_f64(f)
            .map(Value::Number)
            .unwrap_or(Value::Null),
        ValueRef::Text(bytes) => Value::String(String::from_utf8_lossy(bytes).into_owned()),
        ValueRef::Blob(bytes) => {
            let mut s = String::with_capacity(2 + bytes.len() * 2);
            s.push_str("0x");
            for b in bytes {
                s.push_str(&format!("{b:02x}"));
            }
            Value::String(s)
        }
    }
}

/// Read-only handle to a `callmap.sqlite.v1` SQLite cache database.
pub struct CacheDb {
    conn: Connection,
}

impl CacheDb {
    /// Open an existing SQLite cache database strictly read-only (`SQLITE_OPEN_READ_ONLY`,
    /// `PRAGMA query_only = ON`).
    pub fn open_readonly(db_path: &Path) -> Result<Self, DbError> {
        if !db_path.exists() {
            return Err(DbError::NotFound(db_path.to_path_buf()));
        }
        let conn = Connection::open_with_flags(
            db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.execute_batch("PRAGMA busy_timeout = 2000; PRAGMA query_only = ON;")?;
        Ok(Self { conn })
    }

    /// Open strictly read-only with the SQLite authorizer installed to deny all writes,
    /// DDL, `ATTACH`, mutating `PRAGMA`s, and `load_extension`.
    pub fn open_readonly_guarded(db_path: &Path) -> Result<Self, DbError> {
        let mut db = Self::open_readonly(db_path)?;
        db.conn.authorizer(Some(readonly_authorizer))?;
        Ok(db)
    }

    fn get_meta(&self) -> Result<HashMap<String, String>, DbError> {
        let mut stmt = self.conn.prepare("SELECT key, value FROM meta")?;
        let mut rows = stmt.query([])?;
        let mut out = HashMap::new();
        while let Some(r) = rows.next()? {
            out.insert(r.get::<_, String>(0)?, r.get::<_, String>(1)?);
        }
        Ok(out)
    }

    fn display_name_for_rva(&self, rva: u32) -> Result<String, DbError> {
        let rva_i = rva as i64;
        if let Ok(name) = self.conn.query_row(
            "SELECT display_name FROM functions WHERE primary_rva = ?",
            [rva_i],
            |r| r.get::<_, String>(0),
        ) {
            return Ok(name);
        }
        if let Ok(name) = self.conn.query_row(
            "SELECT name FROM symbols WHERE rva = ?",
            [rva_i],
            |r| r.get::<_, String>(0),
        ) {
            return Ok(name);
        }
        if let Ok(name) = self.conn.query_row(
            "SELECT import_display FROM call_edges WHERE callee_rva = ? AND import_display IS NOT NULL LIMIT 1",
            [rva_i],
            |r| r.get::<_, String>(0),
        ) {
            return Ok(name);
        }
        if let Ok((cls, base_opt)) = self.conn.query_row(
            "SELECT class_name, base_subobject FROM vtables WHERE vtable_rva = ?",
            [rva_i],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
        ) {
            return Ok(match base_opt {
                Some(b) => format!("{cls}::`vftable'{{for `{b}`}}"),
                None => format!("{cls}::`vftable'"),
            });
        }
        if let Ok((cls, base_opt, slot_idx)) = self.conn.query_row(
            "SELECT class_name, base_subobject, slot_index FROM vtable_slots \
             WHERE resolved_target_rva = ? OR func_rva = ? \
             ORDER BY is_primary DESC, slot_index ASC LIMIT 1",
            [rva_i, rva_i],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            },
        ) {
            return Ok(match base_opt {
                Some(b) => format!("{cls}[{b}]::slot_{slot_idx}"),
                None => format!("{cls}::slot_{slot_idx}"),
            });
        }
        Ok(format!("sub_{rva:x}"))
    }

    fn resolve_target(&self, spec: &str) -> Result<(u32, String), DbError> {
        let raw = spec.trim();
        if raw.is_empty() {
            return Err(DbError::Message("target specification cannot be empty".to_string()));
        }
        let meta = self.get_meta()?;
        let image_base = meta
            .get("image_base")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);

        let normalize = |val: u64| -> Result<u32, DbError> {
            let rva = if image_base > 0 && val >= image_base {
                val - image_base
            } else {
                val
            };
            u32::try_from(rva).map_err(|_| {
                DbError::Message(format!(
                    "address 0x{val:x} out of 32-bit RVA range (image_base=0x{image_base:x})"
                ))
            })
        };

        let low = raw.to_ascii_lowercase();
        if let Some(hex) = low.strip_prefix("0x") {
            let val = u64::from_str_radix(hex, 16)
                .map_err(|_| DbError::Message(format!("invalid hex target `{spec}`")))?;
            let rva = normalize(val)?;
            return Ok((rva, self.display_name_for_rva(rva)?));
        }
        if let Some(hex) = low.strip_prefix("sub_") {
            if !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                let val = u64::from_str_radix(hex, 16)
                    .map_err(|_| DbError::Message(format!("invalid sub_ target `{spec}`")))?;
                let rva = normalize(val)?;
                return Ok((rva, self.display_name_for_rva(rva)?));
            }
        }

        // Exact case-sensitive match.
        if let Ok(pair) = self.conn.query_row(
            "SELECT primary_rva, display_name FROM functions WHERE name = ? OR display_name = ? LIMIT 1",
            [raw, raw],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?)),
        ) {
            return Ok(pair);
        }
        if let Ok(pair) = self.conn.query_row(
            "SELECT rva, name FROM symbols WHERE name = ? LIMIT 1",
            [raw],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?)),
        ) {
            return Ok(pair);
        }
        if let Ok(pair) = self.conn.query_row(
            "SELECT callee_rva, import_display FROM call_edges WHERE import_display = ? LIMIT 1",
            [raw],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?)),
        ) {
            return Ok(pair);
        }

        // Exact case-insensitive match.
        if let Ok(pair) = self.conn.query_row(
            "SELECT primary_rva, display_name FROM functions \
             WHERE name = ? COLLATE NOCASE OR display_name = ? COLLATE NOCASE LIMIT 1",
            [raw, raw],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?)),
        ) {
            return Ok(pair);
        }
        if let Ok(pair) = self.conn.query_row(
            "SELECT rva, name FROM symbols WHERE name = ? COLLATE NOCASE LIMIT 1",
            [raw],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?)),
        ) {
            return Ok(pair);
        }
        if let Ok(pair) = self.conn.query_row(
            "SELECT callee_rva, import_display FROM call_edges WHERE import_display = ? COLLATE NOCASE LIMIT 1",
            [raw],
            |r| Ok((r.get::<_, i64>(0)? as u32, r.get::<_, String>(1)?)),
        ) {
            return Ok(pair);
        }

        // Bare hex or decimal number.
        if raw.bytes().all(|b| b.is_ascii_hexdigit()) {
            if raw.bytes().any(|b| b.is_ascii_alphabetic()) {
                let val = u64::from_str_radix(raw, 16)
                    .map_err(|_| DbError::Message(format!("invalid hex target `{spec}`")))?;
                let rva = normalize(val)?;
                return Ok((rva, self.display_name_for_rva(rva)?));
            }
            let dec_val = raw
                .parse::<u64>()
                .map_err(|_| DbError::Message(format!("invalid numeric target `{spec}`")))?;
            let dec_rva = normalize(dec_val)?;
            let dec_known = self
                .conn
                .query_row(
                    "SELECT 1 FROM functions WHERE primary_rva = ? UNION SELECT 1 FROM symbols WHERE rva = ? LIMIT 1",
                    [dec_rva as i64, dec_rva as i64],
                    |_| Ok(()),
                )
                .is_ok();
            if dec_known {
                return Ok((dec_rva, self.display_name_for_rva(dec_rva)?));
            }
            let hex_val = u64::from_str_radix(raw, 16)
                .map_err(|_| DbError::Message(format!("invalid hex target `{spec}`")))?;
            let hex_rva = normalize(hex_val)?;
            let hex_known = self
                .conn
                .query_row(
                    "SELECT 1 FROM functions WHERE primary_rva = ? UNION SELECT 1 FROM symbols WHERE rva = ? LIMIT 1",
                    [hex_rva as i64, hex_rva as i64],
                    |_| Ok(()),
                )
                .is_ok();
            if hex_known {
                return Ok((hex_rva, self.display_name_for_rva(hex_rva)?));
            }
            return Ok((dec_rva, self.display_name_for_rva(dec_rva)?));
        }

        // Unambiguous case-insensitive substring fallback.
        let like_pat = format!("%{raw}%");
        let mut stmt = self.conn.prepare(
            "SELECT primary_rva AS rva, display_name AS label FROM functions \
             WHERE name LIKE ? COLLATE NOCASE OR display_name LIKE ? COLLATE NOCASE \
             UNION \
             SELECT rva, name AS label FROM symbols WHERE name LIKE ? COLLATE NOCASE \
             ORDER BY rva LIMIT 10",
        )?;
        let mut rows = stmt.query([&like_pat, &like_pat, &like_pat])?;
        let mut unique: BTreeMap<u32, String> = BTreeMap::new();
        while let Some(r) = rows.next()? {
            let rva = r.get::<_, i64>(0)? as u32;
            let label = r.get::<_, String>(1)?;
            unique.entry(rva).or_insert(label);
        }
        if unique.len() == 1 {
            let (rva, label) = unique.into_iter().next().unwrap();
            return Ok((rva, label));
        }
        if unique.len() > 1 {
            let choices: Vec<String> = unique
                .iter()
                .take(5)
                .map(|(&rva, lbl)| format!("{lbl} ({})", fmt_rva(rva)))
                .collect();
            return Err(DbError::Message(format!(
                "ambiguous target `{spec}`; candidates: {}",
                choices.join(", ")
            )));
        }

        Err(DbError::Message(format!(
            "target not found in database: `{spec}`"
        )))
    }

    fn vcall_columns(&self) -> Result<HashSet<String>, DbError> {
        let mut stmt = self.conn.prepare("PRAGMA table_info(vcall_resolutions)")?;
        let mut rows = stmt.query([])?;
        let mut cols = HashSet::new();
        while let Some(r) = rows.next()? {
            cols.insert(r.get::<_, String>(1)?);
        }
        Ok(cols)
    }

    /// Return the PE SHA-256 stored in `meta`, if present.
    pub fn pe_sha256(&self) -> Result<Option<String>, DbError> {
        let val = self
            .conn
            .query_row("SELECT value FROM meta WHERE key = 'pe_sha256'", [], |r| {
                r.get::<_, String>(0)
            })
            .optional()?;
        Ok(val)
    }

    /// Query cataloged functions with optional substring and boolean filters.
    pub fn funcs(
        &self,
        filter: Option<&str>,
        cold_only: bool,
        leaf_only: bool,
        icf_only: bool,
        limit: Option<usize>,
    ) -> Result<Vec<SearchFunctionRow>, DbError> {
        let mut sql = String::from(
            "SELECT primary_rva, name, display_name, size_bytes, insn_count, \
             callers_count, callees_count, has_cold_chunks, is_leaf_inferred, eh_kind \
             FROM functions WHERE 1=1",
        );
        if cold_only {
            sql.push_str(" AND has_cold_chunks = 1");
        }
        if leaf_only {
            sql.push_str(" AND is_leaf_inferred = 1");
        }
        if icf_only {
            sql.push_str(" AND icf_group_id IS NOT NULL");
        }
        let pat = filter.map(|s| format!("%{}%", s.to_ascii_lowercase()));
        if pat.is_some() {
            sql.push_str(
                " AND (lower(display_name) LIKE ?1 OR lower(coalesce(name,'')) LIKE ?1 \
                 OR lower(printf('0x%x', primary_rva)) LIKE ?1)",
            );
        }
        sql.push_str(" ORDER BY primary_rva");
        if let Some(lim) = limit {
            sql.push_str(&format!(" LIMIT {lim}"));
        }
        let mut stmt = self.conn.prepare(&sql)?;
        let map_row = |r: &rusqlite::Row<'_>| -> rusqlite::Result<SearchFunctionRow> {
            let rva = r.get::<_, i64>(0)? as u32;
            Ok(SearchFunctionRow {
                primary_rva: rva,
                rva_hex: fmt_rva(rva),
                name: r.get(1)?,
                display_name: r.get(2)?,
                size_bytes: r.get::<_, i64>(3)? as u32,
                insn_count: r.get::<_, i64>(4)? as u32,
                callers_count: r.get::<_, i64>(5)? as usize,
                callees_count: r.get::<_, i64>(6)? as usize,
                has_cold_chunks: r.get::<_, i64>(7)? != 0,
                is_leaf_inferred: r.get::<_, i64>(8)? != 0,
                eh_kind: r.get(9)?,
            })
        };
        let mut out = Vec::new();
        let rows = if let Some(ref p) = pat {
            stmt.query_map([p], map_row)?
        } else {
            stmt.query_map([], map_row)?
        };
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Query cached string xrefs matching a case-insensitive substring.
    pub fn strings_matching(&self, substr: &str) -> Result<Vec<SearchStringRow>, DbError> {
        let pat = format!("%{}%", substr.to_ascii_lowercase());
        let mut stmt = self.conn.prepare(
            "SELECT s.func_rva, coalesce(f.display_name, printf('sub_%x', s.func_rva)), s.value \
             FROM strings s LEFT JOIN functions f ON f.primary_rva = s.func_rva \
             WHERE s.value_lower LIKE ?1 ORDER BY s.func_rva, s.value",
        )?;
        let mut out = Vec::new();
        for row in stmt.query_map([pat], |r| {
            let rva = r.get::<_, i64>(0)? as u32;
            Ok(SearchStringRow {
                func_rva: rva,
                func_rva_hex: fmt_rva(rva),
                func_name: r.get(1)?,
                value: r.get(2)?,
            })
        })? {
            out.push(row?);
        }
        Ok(out)
    }

    /// Resolve a target specifier to the owning function's `primary_rva` (checking exact
    /// match, primary range `[primary_rva, primary_end)`, and cold chunks).
    pub fn resolve_function_rva(&self, spec: &str) -> Result<u32, DbError> {
        let (rva, _) = self.resolve_target(spec)?;
        if let Some(owner) = self.find_owning_function_rva(rva)? {
            return Ok(owner);
        }
        Ok(rva)
    }

    fn find_owning_function_rva(&self, rva: u32) -> Result<Option<u32>, DbError> {
        let rva_i = rva as i64;
        if let Some(primary) = self
            .conn
            .query_row(
                "SELECT primary_rva FROM functions WHERE primary_rva = ?1 LIMIT 1",
                [rva_i],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            return Ok(Some(primary as u32));
        }
        if let Some(primary) = self
            .conn
            .query_row(
                "SELECT primary_rva FROM functions \
                 WHERE primary_rva <= ?1 AND primary_end > ?1 \
                 ORDER BY primary_rva DESC LIMIT 1",
                [rva_i],
                |r| r.get::<_, i64>(0),
            )
            .optional()?
        {
            return Ok(Some(primary as u32));
        }
        let mut stmt = self
            .conn
            .prepare("SELECT primary_rva, chunks_json FROM functions WHERE has_cold_chunks = 1")?;
        let mut rows = stmt.query([])?;
        while let Some(r) = rows.next()? {
            let primary = r.get::<_, i64>(0)? as u32;
            let chunks_json: String = r.get(1)?;
            let chunks: Vec<AddrRange> = serde_json::from_str(&chunks_json).unwrap_or_default();
            if chunks.iter().any(|c| c.start <= rva && rva < c.end) {
                return Ok(Some(primary));
            }
        }
        Ok(None)
    }

    /// Return `true` if `rva` is a cataloged function primary entry point.
    pub fn has_function(&self, rva: u32) -> Result<bool, DbError> {
        let found = self
            .conn
            .query_row(
                "SELECT 1 FROM functions WHERE primary_rva = ?1 LIMIT 1",
                [rva as i64],
                |_| Ok(()),
            )
            .optional()?;
        Ok(found.is_some())
    }

    /// Return a formatted vtable label (`Class::`vftable'` or `Class::`vftable'{for `Base`}`)
    /// if `rva` starts a cataloged vtable.
    pub fn vtable_label_at(&self, rva: u32) -> Result<Option<String>, DbError> {
        let row = self
            .conn
            .query_row(
                "SELECT class_name, base_subobject FROM vtables WHERE vtable_rva = ?1 LIMIT 1",
                [rva as i64],
                |r| Ok((r.get::<_, String>(0)?, r.get::<_, Option<String>>(1)?)),
            )
            .optional()?;
        Ok(row.map(|(class_name, base_subobject)| match base_subobject {
            Some(base) => format!("{class_name}::`vftable'{{for `{base}`}}"),
            None => format!("{class_name}::`vftable'"),
        }))
    }

    /// Return the best cached label at `rva`: symbol table name, named function, or vtable label.
    pub fn label_at(&self, rva: u32) -> Result<Option<String>, DbError> {
        let rva_i = rva as i64;
        if let Some(name) = self
            .conn
            .query_row(
                "SELECT name FROM symbols WHERE rva = ?1 LIMIT 1",
                [rva_i],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(Some(name));
        }
        if let Some(name) = self
            .conn
            .query_row(
                "SELECT name FROM functions WHERE primary_rva = ?1 AND name IS NOT NULL LIMIT 1",
                [rva_i],
                |r| r.get::<_, String>(0),
            )
            .optional()?
        {
            return Ok(Some(name));
        }
        self.vtable_label_at(rva)
    }

    /// Load all cached metadata, edges, indirect calls, vcall resolutions, and vtable slot
    /// references needed to disassemble a single function without building a full `CallGraph`.
    pub fn function_dump(&self, target_rva: u32) -> Result<Option<CachedFuncDump>, DbError> {
        let Some(primary_rva) = self.find_owning_function_rva(target_rva)? else {
            return Ok(None);
        };
        let rva_i = primary_rva as i64;
        let row = self
            .conn
            .query_row(
                "SELECT display_name, provenance, primary_end, chunks_json, size_bytes, \
                        insn_count, has_cold_chunks, prolog_size, stack_alloc_bytes, eh_kind, \
                        callers_count, callees_count \
                 FROM functions WHERE primary_rva = ?1 LIMIT 1",
                [rva_i],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, i64>(2)? as u32,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)? as u32,
                        r.get::<_, i64>(5)? as u32,
                        r.get::<_, i64>(6)? != 0,
                        r.get::<_, i64>(7)? as u8,
                        r.get::<_, i64>(8)? as u64,
                        r.get::<_, String>(9)?,
                        r.get::<_, i64>(10)? as usize,
                        r.get::<_, i64>(11)? as usize,
                    ))
                },
            )
            .optional()?;
        let Some((
            display_name,
            provenance,
            primary_end,
            chunks_json,
            size_bytes,
            insn_count,
            has_cold_chunks,
            prolog_size,
            stack_alloc_bytes,
            eh_kind,
            callers_count,
            callees_count,
        )) = row
        else {
            return Ok(None);
        };

        let mut chunks: Vec<AddrRange> = serde_json::from_str(&chunks_json).unwrap_or_default();
        if chunks.is_empty() && primary_end > primary_rva {
            chunks.push(AddrRange {
                start: primary_rva,
                end: primary_end,
            });
        }

        let mut call_edges = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT site_rva, callee_rva, kind, via_thunk, import_display \
                 FROM call_edges WHERE caller_rva = ?1 \
                 ORDER BY site_rva, callee_rva",
            )?;
            let mut rows = stmt.query([rva_i])?;
            while let Some(r) = rows.next()? {
                call_edges.push(CachedCallEdgeRow {
                    site_rva: r.get::<_, i64>(0)? as u32,
                    callee_rva: r.get::<_, i64>(1)? as u32,
                    kind: r.get(2)?,
                    via_thunk: r.get::<_, i64>(3)? != 0,
                    import_display: r.get(4)?,
                });
            }
        }

        let mut indirect_calls = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT site_rva, kind, base_reg, slot_offset, is_tail \
                 FROM indirect_calls WHERE caller_rva = ?1 \
                 ORDER BY site_rva",
            )?;
            let mut rows = stmt.query([rva_i])?;
            while let Some(r) = rows.next()? {
                indirect_calls.push(CachedIndirectCallRow {
                    site_rva: r.get::<_, i64>(0)? as u32,
                    kind: r.get(1)?,
                    base_reg: r.get(2)?,
                    slot_offset: r.get::<_, Option<i64>>(3)?.map(|v| v as u32),
                    is_tail: r.get::<_, i64>(4)? != 0,
                });
            }
        }

        let mut vcalls = Vec::new();
        {
            let vcall_cols = self.vcall_columns()?;
            let roots_expr = if vcall_cols.contains("narrowed_classes_json") {
                "narrowed_classes_json"
            } else {
                "'[]'"
            };
            let sql = format!(
                "SELECT site_rva, slot_offset, slot_index, confidence, narrowed_class, \
                        {roots_expr}, candidate_count, candidates_json \
                 FROM vcall_resolutions WHERE caller_rva = ?1 ORDER BY site_rva"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query([rva_i])?;
            while let Some(r) = rows.next()? {
                let site_rva = r.get::<_, i64>(0)? as u32;
                let slot_offset = r.get::<_, i64>(1)? as u32;
                let slot_index = r.get::<_, i64>(2)? as usize;
                let confidence: String = r.get(3)?;
                let narrowed_class: Option<String> = r.get(4)?;
                let roots_json: String = r.get(5)?;
                let candidate_count = r.get::<_, i64>(6)? as usize;
                let cands_json: String = r.get(7)?;
                let mut narrowed_classes: Vec<String> =
                    serde_json::from_str(&roots_json).unwrap_or_default();
                if narrowed_classes.is_empty() {
                    if let Some(nc) = &narrowed_class {
                        narrowed_classes.push(nc.clone());
                    }
                }
                let raw_cands: Vec<VcallCandidate> =
                    serde_json::from_str(&cands_json).unwrap_or_default();
                let mut candidates = Vec::with_capacity(raw_cands.len());
                for c in raw_cands {
                    let target_name = self.display_name_for_rva(c.resolved_target_rva)?;
                    candidates.push(VcallCandidateRow {
                        class_name: c.class_name,
                        subobject_offset: c.subobject_offset,
                        resolved_target_rva: c.resolved_target_rva,
                        resolved_target_rva_hex: fmt_rva(c.resolved_target_rva),
                        target_name,
                        adjustor_delta: c.adjustor_delta,
                    });
                }
                vcalls.push(CachedVcallRow {
                    site_rva,
                    slot_offset,
                    slot_index,
                    confidence,
                    narrowed_class,
                    narrowed_classes,
                    candidate_count,
                    candidates,
                });
            }
        }

        let mut vtable_slots = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT vtable_rva, slot_index, byte_offset, func_rva, resolved_target_rva, \
                        adjustor_delta, is_pure_stub, class_name, subobject_offset, is_primary, base_subobject \
                 FROM vtable_slots \
                 WHERE func_rva = ?1 OR resolved_target_rva = ?1 \
                 ORDER BY class_name, subobject_offset, slot_index",
            )?;
            let mut rows = stmt.query([rva_i])?;
            while let Some(r) = rows.next()? {
                let vt_rva = r.get::<_, i64>(0)? as u32;
                let func_rva = r.get::<_, i64>(3)? as u32;
                let resolved_rva = r.get::<_, i64>(4)? as u32;
                vtable_slots.push(VtableSlotCallerRow {
                    class_name: r.get(7)?,
                    vtable_rva: vt_rva,
                    vtable_rva_hex: fmt_rva(vt_rva),
                    subobject_offset: r.get::<_, i64>(8)? as u32,
                    is_primary: r.get::<_, i64>(9)? != 0,
                    base_subobject: r.get(10)?,
                    slot_index: r.get::<_, i64>(1)? as usize,
                    byte_offset: r.get::<_, i64>(2)? as u32,
                    func_rva,
                    func_rva_hex: fmt_rva(func_rva),
                    resolved_target_rva: resolved_rva,
                    resolved_target_rva_hex: fmt_rva(resolved_rva),
                    adjustor_delta: r.get(5)?,
                    is_pure_stub: r.get::<_, i64>(6)? != 0,
                });
            }
        }

        Ok(Some(CachedFuncDump {
            primary_rva,
            display_name,
            provenance,
            chunks,
            size_bytes,
            insn_count,
            has_cold_chunks,
            prolog_size,
            stack_alloc_bytes,
            eh_kind,
            callers_count,
            callees_count,
            vtable_slots,
            call_edges,
            indirect_calls,
            vcalls,
        }))
    }

    /// Query database metadata, table counts, EH kinds, hook verdicts, and stored summaries.
    pub fn stats(&self) -> Result<CacheStats, DbError> {
        let meta = self.get_meta()?;
        let count_of = |tbl: &str| -> Result<usize, DbError> {
            let sql = format!("SELECT COUNT(*) FROM {tbl}");
            let n: i64 = self.conn.query_row(&sql, [], |r| r.get(0))?;
            Ok(n.max(0) as usize)
        };
        let counts = CacheTableCounts {
            symbols: count_of("symbols")?,
            functions: count_of("functions")?,
            call_edges: count_of("call_edges")?,
            indirect_calls: count_of("indirect_calls")?,
            classes: count_of("classes")?,
            vtables: count_of("vtables")?,
            vtable_slots: count_of("vtable_slots")?,
            vcall_resolutions: count_of("vcall_resolutions")?,
            hook_audits: count_of("hook_audits")?,
            strings: count_of("strings")?,
        };

        let mut eh_kinds = BTreeMap::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT eh_kind, COUNT(*) AS cnt FROM functions WHERE eh_kind != 'None' GROUP BY eh_kind ORDER BY eh_kind",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                eh_kinds.insert(r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize);
            }
        }

        let mut hook_verdicts = BTreeMap::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT overall_verdict, COUNT(*) AS cnt FROM hook_audits GROUP BY overall_verdict ORDER BY overall_verdict",
            )?;
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                hook_verdicts.insert(r.get::<_, String>(0)?, r.get::<_, i64>(1)? as usize);
            }
        }

        let optional_sections: Vec<String> = [
            "reloc",
            "hook_portfolio",
            "unwind",
            "merged_trace",
            "addrlib_validation",
            "contract_report",
        ]
        .iter()
        .filter(|sec| meta.contains_key(&format!("{sec}_json")))
        .map(|s| (*s).to_string())
        .collect();

        let parse_meta_json = |key: &str| -> Value {
            meta.get(key)
                .and_then(|s| serde_json::from_str(s).ok())
                .unwrap_or_else(|| json!({}))
        };

        Ok(CacheStats {
            schema: meta.get("schema").cloned().unwrap_or_default(),
            cache_schema: meta.get("cache_schema").cloned().unwrap_or_default(),
            binary_name: meta.get("binary_name").cloned().unwrap_or_default(),
            image_base: meta
                .get("image_base")
                .and_then(|s| s.parse::<u64>().ok())
                .unwrap_or(0),
            image_base_hex: meta
                .get("image_base_hex")
                .cloned()
                .unwrap_or_else(|| "0x0".to_string()),
            source_bundle: meta.get("source_bundle").cloned().unwrap_or_default(),
            counts,
            eh_kinds,
            hook_verdicts,
            optional_sections,
            pe_summary: parse_meta_json("pe_summary_json"),
            graph_summary: parse_meta_json("graph_summary_json"),
            rtti_summary: parse_meta_json("rtti_summary_json"),
        })
    }

    /// Case-insensitive substring search across functions, RTTI classes, and string xrefs.
    pub fn search(&self, query: &str, limit: usize) -> Result<CacheSearchResult, DbError> {
        let q = query.trim();
        let like = format!("%{q}%");
        let like_lower = format!("%{}%", q.to_lowercase());
        let lim_i = limit as i64;

        let mut functions = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT primary_rva, name, display_name, size_bytes, insn_count,
                        callers_count, callees_count, has_cold_chunks, is_leaf_inferred, eh_kind
                 FROM functions
                 WHERE name LIKE ? COLLATE NOCASE
                    OR display_name LIKE ? COLLATE NOCASE
                    OR printf('0x%x', primary_rva) LIKE ? COLLATE NOCASE
                 ORDER BY primary_rva
                 LIMIT ?",
            )?;
            let mut rows = stmt.query(params![like, like, like, lim_i])?;
            while let Some(r) = rows.next()? {
                let rva = r.get::<_, i64>(0)? as u32;
                functions.push(SearchFunctionRow {
                    primary_rva: rva,
                    rva_hex: fmt_rva(rva),
                    name: r.get(1)?,
                    display_name: r.get(2)?,
                    size_bytes: r.get::<_, i64>(3)? as u32,
                    insn_count: r.get::<_, i64>(4)? as u32,
                    callers_count: r.get::<_, i64>(5)? as usize,
                    callees_count: r.get::<_, i64>(6)? as usize,
                    has_cold_chunks: r.get::<_, i64>(7)? != 0,
                    is_leaf_inferred: r.get::<_, i64>(8)? != 0,
                    eh_kind: r.get(9)?,
                });
            }
        }

        let mut classes = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT demangled_name, mangled_name, has_multiple_inheritance,
                        has_virtual_inheritance, direct_bases_json, derived_classes_json, vtable_count
                 FROM classes
                 WHERE demangled_name LIKE ? COLLATE NOCASE
                    OR mangled_name LIKE ? COLLATE NOCASE
                    OR direct_bases_json LIKE ? COLLATE NOCASE
                    OR derived_classes_json LIKE ? COLLATE NOCASE
                 ORDER BY demangled_name
                 LIMIT ?",
            )?;
            let mut rows = stmt.query(params![like, like, like, like, lim_i])?;
            while let Some(r) = rows.next()? {
                let direct_json: String = r.get(4)?;
                let derived_json: String = r.get(5)?;
                classes.push(SearchClassRow {
                    demangled_name: r.get(0)?,
                    mangled_name: r.get(1)?,
                    has_multiple_inheritance: r.get::<_, i64>(2)? != 0,
                    has_virtual_inheritance: r.get::<_, i64>(3)? != 0,
                    direct_bases: serde_json::from_str(&direct_json).unwrap_or_default(),
                    derived_classes: serde_json::from_str(&derived_json).unwrap_or_default(),
                    vtable_count: r.get::<_, i64>(6)? as usize,
                });
            }
        }

        let mut strings = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT s.func_rva, COALESCE(f.display_name, printf('sub_%x', s.func_rva)) AS func_name, s.value
                 FROM strings s
                 LEFT JOIN functions f ON f.primary_rva = s.func_rva
                 WHERE s.value_lower LIKE ?
                 ORDER BY s.func_rva, s.value
                 LIMIT ?",
            )?;
            let mut rows = stmt.query(params![like_lower, lim_i])?;
            while let Some(r) = rows.next()? {
                let rva = r.get::<_, i64>(0)? as u32;
                strings.push(SearchStringRow {
                    func_rva: rva,
                    func_rva_hex: fmt_rva(rva),
                    func_name: r.get(1)?,
                    value: r.get(2)?,
                });
            }
        }

        Ok(CacheSearchResult {
            query: q.to_string(),
            limit,
            functions,
            classes,
            strings,
        })
    }

    fn load_class_info_for_vcall(&self, cls_name: &str) -> Result<Option<ClassInfo>, DbError> {
        let row_opt = self
            .conn
            .query_row(
                "SELECT mangled_name, bases_json, derived_classes_json FROM classes WHERE demangled_name = ?",
                [cls_name],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                    ))
                },
            )
            .ok();
        let Some((mangled_name, bases_json, derived_json)) = row_opt else {
            return Ok(None);
        };
        let bases: Vec<BaseClassInfo> = serde_json::from_str(&bases_json).unwrap_or_default();
        let derived_classes: Vec<String> = serde_json::from_str(&derived_json).unwrap_or_default();

        let mut vtables = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT vtable_rva, subobject_offset, base_subobject FROM vtables WHERE class_name = ?",
            )?;
            let mut rows = stmt.query([cls_name])?;
            while let Some(r) = rows.next()? {
                let vtable_rva = r.get::<_, i64>(0)? as u32;
                let subobject_offset = r.get::<_, i64>(1)? as u32;
                let base_subobject: Option<String> = r.get(2)?;
                vtables.push(VtableInfo {
                    class_name: cls_name.to_string(),
                    mangled_class_name: mangled_name.clone(),
                    vtable_rva,
                    col_rva: 0,
                    subobject_offset,
                    cd_offset: 0,
                    is_primary: subobject_offset == 0,
                    base_subobject,
                    slots: Vec::new(),
                });
            }
        }

        Ok(Some(ClassInfo {
            mangled_name,
            demangled_name: cls_name.to_string(),
            type_descriptor_rva: 0,
            hierarchy_rva: 0,
            attributes: 0,
            bases,
            direct_bases: Vec::new(),
            derived_classes,
            vtables,
            ctors: Vec::new(),
            dtors: Vec::new(),
        }))
    }

    /// List direct callers, vtable slots, and resolved virtual call sites targeting `target_spec`.
    pub fn callers(&self, target_spec: &str) -> Result<CacheCallersResult, DbError> {
        let (target_rva, target_name) = self.resolve_target(target_spec)?;
        let target_i = target_rva as i64;

        let mut direct_callers = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT e.caller_rva, e.site_rva, e.kind, e.via_thunk, e.import_display,
                        COALESCE(f.display_name, printf('sub_%x', e.caller_rva)) AS caller_name
                 FROM call_edges e
                 LEFT JOIN functions f ON f.primary_rva = e.caller_rva
                 WHERE e.callee_rva = ? OR e.raw_target_rva = ?
                 ORDER BY e.caller_rva, e.site_rva",
            )?;
            let mut rows = stmt.query([target_i, target_i])?;
            while let Some(r) = rows.next()? {
                let caller_rva = r.get::<_, i64>(0)? as u32;
                let site_rva = r.get::<_, i64>(1)? as u32;
                direct_callers.push(DirectCallerRow {
                    caller_rva,
                    caller_rva_hex: fmt_rva(caller_rva),
                    caller_name: r.get(5)?,
                    site_rva,
                    site_rva_hex: fmt_rva(site_rva),
                    kind: r.get(2)?,
                    via_thunk: r.get::<_, i64>(3)? != 0,
                    import_display: r.get(4)?,
                });
            }
        }

        let mut vtable_slots = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT vtable_rva, slot_index, byte_offset, func_rva, resolved_target_rva,
                        adjustor_delta, is_pure_stub, class_name, subobject_offset, is_primary, base_subobject
                 FROM vtable_slots
                 WHERE resolved_target_rva = ? OR func_rva = ?
                 ORDER BY class_name, subobject_offset, slot_index",
            )?;
            let mut rows = stmt.query([target_i, target_i])?;
            while let Some(r) = rows.next()? {
                let vt_rva = r.get::<_, i64>(0)? as u32;
                let func_rva = r.get::<_, i64>(3)? as u32;
                let resolved_rva = r.get::<_, i64>(4)? as u32;
                vtable_slots.push(VtableSlotCallerRow {
                    class_name: r.get(7)?,
                    vtable_rva: vt_rva,
                    vtable_rva_hex: fmt_rva(vt_rva),
                    subobject_offset: r.get::<_, i64>(8)? as u32,
                    is_primary: r.get::<_, i64>(9)? != 0,
                    base_subobject: r.get(10)?,
                    slot_index: r.get::<_, i64>(1)? as usize,
                    byte_offset: r.get::<_, i64>(2)? as u32,
                    func_rva,
                    func_rva_hex: fmt_rva(func_rva),
                    resolved_target_rva: resolved_rva,
                    resolved_target_rva_hex: fmt_rva(resolved_rva),
                    adjustor_delta: r.get(5)?,
                    is_pure_stub: r.get::<_, i64>(6)? != 0,
                });
            }
        }

        let mut vcall_callers = Vec::new();
        if !vtable_slots.is_empty() {
            let mut non_pure_slot_entries: HashMap<usize, Vec<&VtableSlotCallerRow>> =
                HashMap::new();
            let mut pure_slots_by_index: HashMap<usize, HashSet<&str>> = HashMap::new();
            for vs in &vtable_slots {
                if vs.is_pure_stub {
                    pure_slots_by_index
                        .entry(vs.slot_index)
                        .or_default()
                        .insert(vs.class_name.as_str());
                } else {
                    non_pure_slot_entries
                        .entry(vs.slot_index)
                        .or_default()
                        .push(vs);
                }
            }

            let mut class_info_cache: HashMap<String, Option<ClassInfo>> = HashMap::new();
            let mut hierarchy_cache: HashMap<String, HashSet<String>> = HashMap::new();
            let mut slot_has_non_pure_cache: HashMap<usize, bool> = HashMap::new();

            let vcall_cols = self.vcall_columns()?;
            let trunc_expr = if vcall_cols.contains("candidates_truncated") {
                "v.candidates_truncated"
            } else {
                "0"
            };
            let roots_expr = if vcall_cols.contains("narrowed_classes_json") {
                "v.narrowed_classes_json"
            } else {
                "'[]'"
            };
            let scopes_expr = if vcall_cols.contains("narrowed_roots_json") {
                "v.narrowed_roots_json"
            } else {
                "'[]'"
            };

            let sql = format!(
                "SELECT v.site_rva, v.caller_rva, v.slot_offset, v.slot_index, v.confidence,
                        v.narrowed_class, {roots_expr}, {scopes_expr},
                        v.candidate_count, {trunc_expr}, v.candidates_json,
                        COALESCE(f.display_name, printf('sub_%x', v.caller_rva)) AS caller_name
                 FROM vcall_resolutions v
                 LEFT JOIN functions f ON f.primary_rva = v.caller_rva
                 ORDER BY v.caller_rva, v.site_rva"
            );
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query([])?;

            while let Some(r) = rows.next()? {
                let site_rva = r.get::<_, i64>(0)? as u32;
                let caller_rva = r.get::<_, i64>(1)? as u32;
                let slot_offset = r.get::<_, i64>(2)? as u32;
                let slot_index = r.get::<_, i64>(3)? as usize;
                let confidence: String = r.get(4)?;
                let narrowed_class: Option<String> = r.get(5)?;
                let roots_json: String = r.get(6)?;
                let scopes_json: String = r.get(7)?;
                let candidate_count = r.get::<_, i64>(8)? as usize;
                let candidates_truncated = r.get::<_, i64>(9)? != 0;
                let cands_json: String = r.get(10)?;
                let caller_name: String = r.get(11)?;

                let cands: Vec<VcallCandidate> =
                    serde_json::from_str(&cands_json).unwrap_or_default();
                let mut matched_set: HashSet<String> = HashSet::new();
                for c in &cands {
                    if c.resolved_target_rva == target_rva || c.func_rva == target_rva {
                        matched_set.insert(c.class_name.clone());
                    }
                }

                let mut roots: Vec<String> = serde_json::from_str(&roots_json).unwrap_or_default();
                if roots.is_empty() {
                    if let Some(nc) = &narrowed_class {
                        roots.push(nc.clone());
                    }
                }
                let mut scopes: Vec<NarrowedRootScope> =
                    serde_json::from_str(&scopes_json).unwrap_or_default();
                if scopes.is_empty() {
                    scopes = roots
                        .iter()
                        .map(|rc| NarrowedRootScope {
                            class_name: rc.clone(),
                            subobject_offset: None,
                        })
                        .collect();
                }

                if matched_set.is_empty() && candidates_truncated {
                    if confidence == "SlotWide" {
                        if let Some(non_pure) = non_pure_slot_entries.get(&slot_index) {
                            for vs in non_pure {
                                matched_set.insert(vs.class_name.clone());
                            }
                        } else if let Some(pure) = pure_slots_by_index.get(&slot_index) {
                            let has_any_np = *slot_has_non_pure_cache
                                .entry(slot_index)
                                .or_insert_with(|| {
                                    self.conn
                                        .query_row(
                                            "SELECT 1 FROM vtable_slots WHERE slot_index = ? AND is_pure_stub = 0 LIMIT 1",
                                            [slot_index as i64],
                                            |_| Ok(()),
                                        )
                                        .is_ok()
                                });
                            if !has_any_np {
                                for cls in pure {
                                    matched_set.insert((*cls).to_string());
                                }
                            }
                        }
                    } else if confidence == "HierarchyNarrowed" && !scopes.is_empty() {
                        if let Some(non_pure) = non_pure_slot_entries.get(&slot_index) {
                            for vs in non_pure {
                                let mut matches = false;
                                for scope in &scopes {
                                    if !hierarchy_cache.contains_key(&scope.class_name) {
                                        let mut members = HashSet::new();
                                        members.insert(scope.class_name.clone());
                                        if let Some(info) = class_info_cache
                                            .entry(scope.class_name.clone())
                                            .or_insert_with(|| {
                                                self.load_class_info_for_vcall(&scope.class_name)
                                                    .ok()
                                                    .flatten()
                                            })
                                        {
                                            for d in &info.derived_classes {
                                                members.insert(d.clone());
                                            }
                                        }
                                        hierarchy_cache.insert(scope.class_name.clone(), members);
                                    }
                                    if !hierarchy_cache[&scope.class_name].contains(&vs.class_name) {
                                        continue;
                                    }
                                    let Some(root_off) = scope.subobject_offset else {
                                        matches = true;
                                        break;
                                    };
                                    if !class_info_cache.contains_key(&vs.class_name) {
                                        let loaded = self
                                            .load_class_info_for_vcall(&vs.class_name)?
                                            ;
                                        class_info_cache.insert(vs.class_name.clone(), loaded);
                                    }
                                    if !class_info_cache.contains_key(&scope.class_name) {
                                        let loaded = self
                                            .load_class_info_for_vcall(&scope.class_name)?
                                            ;
                                        class_info_cache.insert(scope.class_name.clone(), loaded);
                                    }
                                    if let (Some(cls_info), Some(root_info)) = (
                                        class_info_cache.get(&vs.class_name).and_then(Option::as_ref),
                                        class_info_cache.get(&scope.class_name).and_then(Option::as_ref),
                                    ) {
                                        if corresponding_vtables(cls_info, root_info, root_off)
                                            .any(|(_, vt)| vt.vtable_rva == vs.vtable_rva)
                                        {
                                            matches = true;
                                            break;
                                        }
                                    }
                                }
                                if matches {
                                    matched_set.insert(vs.class_name.clone());
                                }
                            }
                        }
                    }
                }

                if !matched_set.is_empty() {
                    let mut matched_classes: Vec<String> = matched_set.into_iter().collect();
                    matched_classes.sort();
                    vcall_callers.push(VcallCallerRow {
                        caller_rva,
                        caller_rva_hex: fmt_rva(caller_rva),
                        caller_name,
                        site_rva,
                        site_rva_hex: fmt_rva(site_rva),
                        slot_offset,
                        slot_index,
                        confidence,
                        narrowed_class,
                        narrowed_classes: roots,
                        narrowed_roots: scopes,
                        candidate_count,
                        candidates_truncated,
                        matched_classes,
                    });
                }
            }
        }

        Ok(CacheCallersResult {
            target_rva,
            target_rva_hex: fmt_rva(target_rva),
            target_name,
            direct_callers,
            vtable_slots,
            vcall_callers,
        })
    }

    /// BFS direct callees up to `depth`, plus indirect and virtual call sites inside `target_spec`.
    pub fn callees(&self, target_spec: &str, depth: usize) -> Result<CacheCalleesResult, DbError> {
        if depth < 1 {
            return Err(DbError::Message("--depth must be >= 1".to_string()));
        }
        let (target_rva, target_name) = self.resolve_target(target_spec)?;

        let mut direct_callees = Vec::new();
        let mut visited: HashSet<u32> = HashSet::new();
        visited.insert(target_rva);
        let mut queue: VecDeque<(u32, usize)> = VecDeque::new();
        queue.push_back((target_rva, 1));

        let mut edge_stmt = self.conn.prepare(
            "SELECT caller_rva, site_rva, callee_rva, kind, via_thunk, import_display
             FROM call_edges
             WHERE caller_rva = ?
             ORDER BY site_rva, callee_rva",
        )?;

        while let Some((cur_rva, cur_depth)) = queue.pop_front() {
            let mut rows = edge_stmt.query([cur_rva as i64])?;
            let mut next_nodes = Vec::new();
            while let Some(r) = rows.next()? {
                let caller_rva = r.get::<_, i64>(0)? as u32;
                let site_rva = r.get::<_, i64>(1)? as u32;
                let callee_rva = r.get::<_, i64>(2)? as u32;
                let kind: String = r.get(3)?;
                let via_thunk = r.get::<_, i64>(4)? != 0;
                let import_display: Option<String> = r.get(5)?;
                let is_import = import_display.is_some();
                let callee_name = match &import_display {
                    Some(imp) => imp.clone(),
                    None => self.display_name_for_rva(callee_rva)?,
                };
                direct_callees.push(DirectCalleeRow {
                    depth: cur_depth,
                    caller_rva,
                    caller_rva_hex: fmt_rva(caller_rva),
                    site_rva,
                    site_rva_hex: fmt_rva(site_rva),
                    callee_rva,
                    callee_rva_hex: fmt_rva(callee_rva),
                    callee_name,
                    kind,
                    via_thunk,
                    import_display,
                });
                if cur_depth < depth && !is_import && visited.insert(callee_rva) {
                    next_nodes.push((callee_rva, cur_depth + 1));
                }
            }
            drop(rows);
            queue.extend(next_nodes);
        }

        let mut indirect_calls = Vec::new();
        {
            let mut stmt = self.conn.prepare(
                "SELECT site_rva, kind, base_reg, slot_offset, rip_target, is_tail
                 FROM indirect_calls
                 WHERE caller_rva = ?
                 ORDER BY site_rva",
            )?;
            let mut rows = stmt.query([target_rva as i64])?;
            while let Some(r) = rows.next()? {
                let site_rva = r.get::<_, i64>(0)? as u32;
                let rip_target = r.get::<_, Option<i64>>(4)?.map(|v| v as u32);
                indirect_calls.push(IndirectCalleeRow {
                    site_rva,
                    site_rva_hex: fmt_rva(site_rva),
                    kind: r.get(1)?,
                    base_reg: r.get(2)?,
                    slot_offset: r.get::<_, Option<i64>>(3)?.map(|v| v as u32),
                    rip_target,
                    rip_target_hex: rip_target.map(fmt_rva),
                    is_tail: r.get::<_, i64>(5)? != 0,
                });
            }
        }

        let vcall_cols = self.vcall_columns()?;
        let trunc_expr = if vcall_cols.contains("candidates_truncated") {
            "candidates_truncated"
        } else {
            "0"
        };
        let roots_expr = if vcall_cols.contains("narrowed_classes_json") {
            "narrowed_classes_json"
        } else {
            "'[]'"
        };
        let scopes_expr = if vcall_cols.contains("narrowed_roots_json") {
            "narrowed_roots_json"
        } else {
            "'[]'"
        };
        let sql = format!(
            "SELECT site_rva, slot_offset, slot_index, base_reg, is_tail,
                    confidence, narrowed_class, {roots_expr}, {scopes_expr},
                    candidate_count, {trunc_expr}, candidates_json
             FROM vcall_resolutions
             WHERE caller_rva = ?
             ORDER BY site_rva"
        );
        let mut vcall_resolutions = Vec::new();
        {
            let mut stmt = self.conn.prepare(&sql)?;
            let mut rows = stmt.query([target_rva as i64])?;
            while let Some(r) = rows.next()? {
                let site_rva = r.get::<_, i64>(0)? as u32;
                let narrowed_class: Option<String> = r.get(6)?;
                let roots_json: String = r.get(7)?;
                let scopes_json: String = r.get(8)?;
                let cands_json: String = r.get(11)?;

                let mut roots: Vec<String> = serde_json::from_str(&roots_json).unwrap_or_default();
                if roots.is_empty() {
                    if let Some(nc) = &narrowed_class {
                        roots.push(nc.clone());
                    }
                }
                let mut scopes: Vec<NarrowedRootScope> =
                    serde_json::from_str(&scopes_json).unwrap_or_default();
                if scopes.is_empty() {
                    scopes = roots
                        .iter()
                        .map(|rc| NarrowedRootScope {
                            class_name: rc.clone(),
                            subobject_offset: None,
                        })
                        .collect();
                }

                let raw_cands: Vec<VcallCandidate> =
                    serde_json::from_str(&cands_json).unwrap_or_default();
                let mut candidates = Vec::with_capacity(raw_cands.len());
                for c in raw_cands {
                    let target_name = self.display_name_for_rva(c.resolved_target_rva)?;
                    candidates.push(VcallCandidateRow {
                        class_name: c.class_name,
                        subobject_offset: c.subobject_offset,
                        resolved_target_rva: c.resolved_target_rva,
                        resolved_target_rva_hex: fmt_rva(c.resolved_target_rva),
                        target_name,
                        adjustor_delta: c.adjustor_delta,
                    });
                }

                vcall_resolutions.push(VcallCalleeRow {
                    site_rva,
                    site_rva_hex: fmt_rva(site_rva),
                    slot_offset: r.get::<_, i64>(1)? as u32,
                    slot_index: r.get::<_, i64>(2)? as usize,
                    base_reg: r.get(3)?,
                    is_tail: r.get::<_, i64>(4)? != 0,
                    confidence: r.get(5)?,
                    narrowed_class,
                    narrowed_classes: roots,
                    narrowed_roots: scopes,
                    candidate_count: r.get::<_, i64>(9)? as usize,
                    candidates_truncated: r.get::<_, i64>(10)? != 0,
                    candidates,
                });
            }
        }

        Ok(CacheCalleesResult {
            target_rva,
            target_rva_hex: fmt_rva(target_rva),
            target_name,
            depth,
            direct_callees,
            indirect_calls,
            vcall_resolutions,
        })
    }

    /// Query RTTI classes, inheritance, ctors/dtors, and vtables matching `pattern`
    /// (preserving duplicate demangled names via `mangled_class_name`).
    pub fn query_class(&self, pattern: &str) -> Result<CacheClassResult, DbError> {
        let pat = pattern.trim();
        let like = format!("%{pat}%");

        let mut stmt = self.conn.prepare(
            "SELECT demangled_name, mangled_name, type_descriptor_rva, hierarchy_rva,
                    attributes, has_multiple_inheritance, has_virtual_inheritance,
                    direct_bases_json, derived_classes_json, ctors_json, dtors_json
             FROM classes
             WHERE demangled_name LIKE ? COLLATE NOCASE OR mangled_name LIKE ? COLLATE NOCASE
             ORDER BY demangled_name",
        )?;
        let mut rows = stmt.query([&like, &like])?;
        let mut classes = Vec::new();
        let mut vt_stmt = self.conn.prepare(
            "SELECT vtable_rva, col_rva, subobject_offset, cd_offset, is_primary, base_subobject, slot_count
             FROM vtables
             WHERE mangled_class_name = ?
             ORDER BY subobject_offset, vtable_rva",
        )?;
        let mut sl_stmt = self.conn.prepare(
            "SELECT slot_index, byte_offset, func_rva, is_pure_stub, adjustor_delta, resolved_target_rva
             FROM vtable_slots
             WHERE vtable_rva = ?
             ORDER BY slot_index",
        )?;

        while let Some(r) = rows.next()? {
            let demangled_name: String = r.get(0)?;
            let mangled_name: String = r.get(1)?;
            let td_rva = r.get::<_, i64>(2)? as u32;
            let hier_rva = r.get::<_, i64>(3)? as u32;
            let attributes = r.get::<_, i64>(4)? as u32;
            let has_mi = r.get::<_, i64>(5)? != 0;
            let has_vi = r.get::<_, i64>(6)? != 0;
            let direct_json: String = r.get(7)?;
            let derived_json: String = r.get(8)?;
            let ctors_json: String = r.get(9)?;
            let dtors_json: String = r.get(10)?;

            let ctor_rvas: Vec<u32> = serde_json::from_str(&ctors_json).unwrap_or_default();
            let dtor_rvas: Vec<u32> = serde_json::from_str(&dtors_json).unwrap_or_default();
            let mut ctors = Vec::with_capacity(ctor_rvas.len());
            for rva in ctor_rvas {
                ctors.push(ClassFuncRefRow {
                    rva,
                    rva_hex: fmt_rva(rva),
                    name: self.display_name_for_rva(rva)?,
                });
            }
            let mut dtors = Vec::with_capacity(dtor_rvas.len());
            for rva in dtor_rvas {
                dtors.push(ClassFuncRefRow {
                    rva,
                    rva_hex: fmt_rva(rva),
                    name: self.display_name_for_rva(rva)?,
                });
            }

            let mut vtables = Vec::new();
            let mut vt_rows = vt_stmt.query([&mangled_name])?;
            while let Some(vt) = vt_rows.next()? {
                let vt_rva = vt.get::<_, i64>(0)? as u32;
                let col_rva = vt.get::<_, i64>(1)? as u32;
                let mut slots = Vec::new();
                let mut sl_rows = sl_stmt.query([vt_rva as i64])?;
                while let Some(s) = sl_rows.next()? {
                    let func_rva = s.get::<_, i64>(2)? as u32;
                    let resolved_rva = s.get::<_, i64>(5)? as u32;
                    slots.push(ClassVtableSlotRow {
                        slot_index: s.get::<_, i64>(0)? as usize,
                        byte_offset: s.get::<_, i64>(1)? as u32,
                        func_rva,
                        func_rva_hex: fmt_rva(func_rva),
                        resolved_target_rva: resolved_rva,
                        resolved_target_rva_hex: fmt_rva(resolved_rva),
                        target_name: self.display_name_for_rva(resolved_rva)?,
                        is_pure_stub: s.get::<_, i64>(3)? != 0,
                        adjustor_delta: s.get(4)?,
                    });
                }
                vtables.push(ClassVtableRow {
                    vtable_rva: vt_rva,
                    vtable_rva_hex: fmt_rva(vt_rva),
                    col_rva,
                    col_rva_hex: fmt_rva(col_rva),
                    subobject_offset: vt.get::<_, i64>(2)? as u32,
                    cd_offset: vt.get::<_, i64>(3)? as u32,
                    is_primary: vt.get::<_, i64>(4)? != 0,
                    base_subobject: vt.get(5)?,
                    slot_count: vt.get::<_, i64>(6)? as usize,
                    slots,
                });
            }

            classes.push(ClassQueryRow {
                demangled_name,
                mangled_name,
                type_descriptor_rva: td_rva,
                type_descriptor_rva_hex: fmt_rva(td_rva),
                hierarchy_rva: hier_rva,
                hierarchy_rva_hex: fmt_rva(hier_rva),
                attributes,
                has_multiple_inheritance: has_mi,
                has_virtual_inheritance: has_vi,
                direct_bases: serde_json::from_str(&direct_json).unwrap_or_default(),
                derived_classes: serde_json::from_str(&derived_json).unwrap_or_default(),
                ctors,
                dtors,
                vtables,
            });
        }

        Ok(CacheClassResult {
            pattern: pat.to_string(),
            match_count: classes.len(),
            classes,
        })
    }

    /// List audited hook targets, optionally filtered by `Safe`, `Caution`, `Unsafe`, or `NotApplicable`.
    pub fn hooks(&self, verdict: Option<&str>) -> Result<CacheHooksResult, DbError> {
        let norm = match verdict {
            Some(v) => Some(normalize_verdict(v)?),
            None => None,
        };

        let base_cols = "target_rva, target_va, func_primary_rva, is_mid_function,
            overall_verdict, recommended_strategy, export_names_json,
            signature_pattern, signature_is_unique, signature_match_count,
            detour_5b_verdict, detour_14b_verdict,
            reloc_5b_count, reloc_14b_count,
            branch_hazard_5b_count, branch_hazard_14b_count,
            splits_prolog, has_non_standard_abi";
        let sql = if norm.is_some() {
            format!("SELECT {base_cols} FROM hook_audits WHERE overall_verdict = ? ORDER BY target_rva")
        } else {
            format!("SELECT {base_cols} FROM hook_audits ORDER BY target_rva")
        };

        let mut stmt = self.conn.prepare(&sql)?;
        let mut rows = match norm {
            Some(v) => stmt.query([v])?,
            None => stmt.query([])?,
        };
        let mut hook_audits = Vec::new();
        while let Some(r) = rows.next()? {
            let target_rva = r.get::<_, i64>(0)? as u32;
            let target_va = r.get::<_, i64>(1)? as u64;
            let exports_json: String = r.get(6)?;
            hook_audits.push(HookAuditRow {
                target_rva,
                target_rva_hex: fmt_rva(target_rva),
                target_va,
                target_va_hex: format!("0x{target_va:x}"),
                target_name: self.display_name_for_rva(target_rva)?,
                func_primary_rva: r.get::<_, Option<i64>>(2)?.map(|v| v as u32),
                is_mid_function: r.get::<_, i64>(3)? != 0,
                overall_verdict: r.get(4)?,
                recommended_strategy: r.get(5)?,
                export_names: serde_json::from_str(&exports_json).unwrap_or_default(),
                signature_pattern: r.get(7)?,
                signature_is_unique: r.get::<_, Option<i64>>(8)?.map(|v| v != 0),
                signature_match_count: r.get::<_, Option<i64>>(9)?.map(|v| v as u64),
                detour_5b_verdict: r.get(10)?,
                detour_14b_verdict: r.get(11)?,
                reloc_5b_count: r.get::<_, i64>(12)? as usize,
                reloc_14b_count: r.get::<_, i64>(13)? as usize,
                branch_hazard_5b_count: r.get::<_, i64>(14)? as usize,
                branch_hazard_14b_count: r.get::<_, i64>(15)? as usize,
                splits_prolog: r.get::<_, i64>(16)? != 0,
                has_non_standard_abi: r.get::<_, i64>(17)? != 0,
            });
        }

        Ok(CacheHooksResult {
            verdict_filter: norm.map(str::to_string),
            count: hook_audits.len(),
            hook_audits,
        })
    }

    /// Execute a single read-only SQL query against `db_path` under the read-only authorizer.
    pub fn query_sql(db_path: &Path, sql_text: &str) -> Result<CacheSqlResult, DbError> {
        let stmt_text = sql_text.trim();
        if stmt_text.is_empty() {
            return Err(DbError::Message("SQL query cannot be empty".to_string()));
        }
        let db = Self::open_readonly_guarded(db_path)?;
        let mut stmt = db.conn.prepare(stmt_text)?;
        let columns: Vec<String> = stmt.column_names().map(str::to_string).collect();
        let col_count = columns.len();
        let mut rows_iter = stmt.query([])?;
        let mut rows = Vec::new();
        while let Some(r) = rows_iter.next()? {
            let mut obj = Map::with_capacity(col_count);
            for (i, name) in columns.iter().enumerate() {
                obj.insert(name.clone(), value_ref_to_json(r.get_ref(i)?));
            }
            rows.push(obj);
        }
        Ok(CacheSqlResult {
            query: stmt_text.to_string(),
            columns,
            row_count: rows.len(),
            rows,
        })
    }

    /// Fetch the compact function catalog joined with primary vtable class ownership for live views.
    pub fn live_catalog(&self) -> Result<CacheLiveCatalog, DbError> {
        let meta = self.get_meta()?;
        let binary_name = meta.get("binary_name").cloned().unwrap_or_default();
        let image_base = meta
            .get("image_base")
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let pe_sha256 = meta.get("pe_sha256").cloned();

        let mut stmt = self.conn.prepare(
            "SELECT f.primary_rva, f.name, f.display_name, f.size_bytes, f.insn_count,
                    f.is_thunk, f.has_cold_chunks, f.callers_count, f.callees_count,
                    f.provenance,
                    (SELECT vs.class_name FROM vtable_slots vs
                     WHERE vs.resolved_target_rva = f.primary_rva
                     ORDER BY vs.is_primary DESC, vs.subobject_offset ASC, vs.slot_index ASC,
                              vs.class_name ASC, vs.vtable_rva ASC
                     LIMIT 1) AS class_name
             FROM functions f
             ORDER BY f.primary_rva",
        )?;
        let mut rows = stmt.query([])?;
        let mut functions = Vec::new();
        let mut total_code_bytes = 0u64;
        while let Some(r) = rows.next()? {
            let size_bytes = r.get::<_, i64>(3)?.max(0) as u32;
            total_code_bytes += u64::from(size_bytes);
            functions.push(CacheFunctionCatalogRow {
                primary_rva: r.get::<_, i64>(0)? as u32,
                name: r.get(1)?,
                display_name: r.get(2)?,
                size_bytes,
                insn_count: r.get::<_, i64>(4)?.max(0) as u32,
                is_thunk: r.get::<_, i64>(5)? != 0,
                has_cold_chunks: r.get::<_, i64>(6)? != 0,
                callers_count: r.get::<_, i64>(7)?.max(0) as u32,
                callees_count: r.get::<_, i64>(8)?.max(0) as u32,
                provenance: r.get(9)?,
                class_name: r.get(10)?,
            });
        }

        Ok(CacheLiveCatalog {
            binary_name,
            image_base,
            pe_sha256,
            total_code_bytes,
            functions,
        })
    }

    /// Fetch callers, callees, and vtable slots for a single function RVA on demand.
    pub fn function_detail(
        &self,
        rva: u32,
        edge_limit: usize,
    ) -> Result<Option<CacheFunctionDetail>, DbError> {
        let rva_i = rva as i64;
        let lim_i = i64::try_from(edge_limit).unwrap_or(i64::MAX);
        let row_opt = self
            .conn
            .query_row(
                "SELECT f.primary_rva, f.name, f.display_name, f.size_bytes, f.insn_count,
                        f.is_thunk, f.has_cold_chunks, f.callers_count, f.callees_count,
                        f.provenance,
                        (SELECT vs.class_name FROM vtable_slots vs
                         WHERE vs.resolved_target_rva = f.primary_rva
                         ORDER BY vs.is_primary DESC, vs.subobject_offset ASC, vs.slot_index ASC,
                                  vs.class_name ASC, vs.vtable_rva ASC
                         LIMIT 1) AS class_name
                 FROM functions f
                 WHERE f.primary_rva = ?",
                [rva_i],
                |r| {
                    Ok(CacheFunctionCatalogRow {
                        primary_rva: r.get::<_, i64>(0)? as u32,
                        name: r.get(1)?,
                        display_name: r.get(2)?,
                        size_bytes: r.get::<_, i64>(3)?.max(0) as u32,
                        insn_count: r.get::<_, i64>(4)?.max(0) as u32,
                        is_thunk: r.get::<_, i64>(5)? != 0,
                        has_cold_chunks: r.get::<_, i64>(6)? != 0,
                        callers_count: r.get::<_, i64>(7)?.max(0) as u32,
                        callees_count: r.get::<_, i64>(8)?.max(0) as u32,
                        provenance: r.get(9)?,
                        class_name: r.get(10)?,
                    })
                },
            )
            .optional()?;
        let Some(row) = row_opt else {
            return Ok(None);
        };

        let mut callers_stmt = self.conn.prepare(
            "SELECT DISTINCT e.caller_rva, COALESCE(f.display_name, printf('sub_%x', e.caller_rva)), e.kind
             FROM call_edges e
             LEFT JOIN functions f ON f.primary_rva = e.caller_rva
             WHERE e.callee_rva = ?
             ORDER BY e.caller_rva, e.kind
             LIMIT ?",
        )?;
        let mut callers = Vec::new();
        let mut crows = callers_stmt.query(params![rva_i, lim_i])?;
        while let Some(r) = crows.next()? {
            let crva = r.get::<_, i64>(0)? as u32;
            callers.push(CacheEdgeBrief {
                rva: crva,
                rva_hex: format!("0x{crva:x}"),
                display_name: r.get(1)?,
                kind: r.get(2)?,
            });
        }

        let mut callees_stmt = self.conn.prepare(
            "SELECT DISTINCT e.callee_rva,
                    COALESCE(e.import_display, f.display_name, printf('sub_%x', e.callee_rva)),
                    e.kind
             FROM call_edges e
             LEFT JOIN functions f ON f.primary_rva = e.callee_rva
             WHERE e.caller_rva = ?
             ORDER BY e.callee_rva, e.kind
             LIMIT ?",
        )?;
        let mut callees = Vec::new();
        let mut erows = callees_stmt.query(params![rva_i, lim_i])?;
        while let Some(r) = erows.next()? {
            let erva = r.get::<_, i64>(0)? as u32;
            callees.push(CacheEdgeBrief {
                rva: erva,
                rva_hex: format!("0x{erva:x}"),
                display_name: r.get(1)?,
                kind: r.get(2)?,
            });
        }

        let mut vt_stmt = self.conn.prepare(
            "SELECT class_name, slot_index, subobject_offset
             FROM vtable_slots
             WHERE resolved_target_rva = ?
             ORDER BY is_primary DESC, class_name, slot_index
             LIMIT 32",
        )?;
        let mut vtable_slots = Vec::new();
        let mut vrows = vt_stmt.query([rva_i])?;
        while let Some(r) = vrows.next()? {
            let cls: String = r.get(0)?;
            let slot: i64 = r.get(1)?;
            let off: i64 = r.get(2)?;
            if off == 0 {
                vtable_slots.push(format!("{cls}::slot_{slot}"));
            } else {
                vtable_slots.push(format!("{cls}+0x{off:x}::slot_{slot}"));
            }
        }

        Ok(Some(CacheFunctionDetail {
            row,
            callers,
            callees,
            vtable_slots,
        }))
    }
}

/// Compact per-function metadata row returned by [`CacheDb::live_catalog`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheFunctionCatalogRow {
    pub primary_rva: u32,
    pub name: Option<String>,
    pub display_name: String,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub is_thunk: bool,
    pub has_cold_chunks: bool,
    pub callers_count: u32,
    pub callees_count: u32,
    pub provenance: String,
    pub class_name: Option<String>,
}

/// Full binary catalog loaded from a `callmap.sqlite.v1` cache for the live progress view.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheLiveCatalog {
    pub binary_name: String,
    pub image_base: u64,
    pub pe_sha256: Option<String>,
    pub total_code_bytes: u64,
    pub functions: Vec<CacheFunctionCatalogRow>,
}

/// Compact caller/callee edge record for the live-view function inspector drawer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheEdgeBrief {
    pub rva: u32,
    pub rva_hex: String,
    pub display_name: String,
    pub kind: String,
}

/// Detailed on-demand record for a single function in `callmap.sqlite.v1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheFunctionDetail {
    pub row: CacheFunctionCatalogRow,
    pub callers: Vec<CacheEdgeBrief>,
    pub callees: Vec<CacheEdgeBrief>,
    pub vtable_slots: Vec<String>,
}

/// Outgoing direct/tail/import call edge for cached single-function disassembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedCallEdgeRow {
    pub site_rva: u32,
    pub callee_rva: u32,
    pub kind: String,
    pub via_thunk: bool,
    pub import_display: Option<String>,
}

/// Indirect call site for cached single-function disassembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedIndirectCallRow {
    pub site_rva: u32,
    pub kind: String,
    pub base_reg: Option<String>,
    pub slot_offset: Option<u32>,
    pub is_tail: bool,
}

/// Resolved virtual call site for cached single-function disassembly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedVcallRow {
    pub site_rva: u32,
    pub slot_offset: u32,
    pub slot_index: usize,
    pub confidence: String,
    pub narrowed_class: Option<String>,
    pub narrowed_classes: Vec<String>,
    pub candidate_count: usize,
    pub candidates: Vec<VcallCandidateRow>,
}

/// Complete cached metadata bundle for disassembling a single function without a full `CallGraph`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CachedFuncDump {
    pub primary_rva: u32,
    pub display_name: String,
    pub provenance: String,
    pub chunks: Vec<AddrRange>,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub has_cold_chunks: bool,
    pub prolog_size: u8,
    pub stack_alloc_bytes: u64,
    pub eh_kind: String,
    pub callers_count: usize,
    pub callees_count: usize,
    pub vtable_slots: Vec<VtableSlotCallerRow>,
    pub call_edges: Vec<CachedCallEdgeRow>,
    pub indirect_calls: Vec<CachedIndirectCallRow>,
    pub vcalls: Vec<CachedVcallRow>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_pe_sha256_funcs_and_strings_queries_work() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_DDL).unwrap();
        conn.execute("INSERT INTO meta(key, value) VALUES ('pe_sha256', 'abcd')", [])
            .unwrap();
        conn.execute(
            "INSERT INTO functions VALUES (4096, 'alpha', 'alpha', 4112, 1, '[]', 16, 4, 1, 0, 0, 7, 0, 0, 0, 'None', 2, 0, 'pdata')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO functions VALUES (8192, 'beta', 'beta', 8256, 2, '[]', 64, 12, 0, 0, 1, NULL, 0, 0, 0, 'None', 0, 1, 'pdata')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO strings(func_rva, value, value_lower) VALUES (4096, 'HelloWorld', 'helloworld')",
            [],
        ).unwrap();
        let cache = CacheDb { conn };
        assert_eq!(cache.pe_sha256().unwrap().as_deref(), Some("abcd"));
        assert_eq!(cache.funcs(None, false, true, false, None).unwrap().len(), 1);
        assert_eq!(cache.funcs(None, true, false, false, None).unwrap()[0].display_name, "beta");
        assert_eq!(cache.funcs(None, false, false, true, None).unwrap()[0].display_name, "alpha");
        assert_eq!(cache.funcs(Some("0x2000"), false, false, false, None).unwrap()[0].display_name, "beta");
        let hits = cache.strings_matching("world").unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].func_name, "alpha");
    }

    #[test]
    fn cache_function_dump_and_label_helpers_work() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA_DDL).unwrap();
        conn.execute("INSERT INTO symbols VALUES (12288, 'g_global')", []).unwrap();
        conn.execute(
            "INSERT INTO functions VALUES (4096, 'alpha', 'alpha', 4128, 1, '[{\"start\":4096,\"end\":4128}]', 32, 6, 0, 0, 0, NULL, 4, 40, 0, 'None', 1, 1, 'pdata')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO functions VALUES (8192, NULL, 'sub_2000', 8224, 2, '[{\"start\":8192,\"end\":8224},{\"start\":16384,\"end\":16400}]', 48, 8, 0, 0, 1, NULL, 0, 0, 0, 'None', 0, 0, 'pdata')",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO call_edges(caller_rva, site_rva, raw_target_rva, callee_rva, kind, via_thunk, import_iat_rva, import_dll, import_name, import_ordinal, import_display) \
             VALUES (4096, 4100, 8192, 8192, 'DirectCall', 0, NULL, NULL, NULL, NULL, NULL)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO indirect_calls(caller_rva, site_rva, kind, base_reg, slot_offset, rip_target, is_tail) \
             VALUES (4096, 4110, 'VtableSlot', 'rax', 8, NULL, 0)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO vtables VALUES (20480, 'Foo', '.?AVFoo@@', 20400, 0, 0, 1, NULL, 1)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO vtables VALUES (20544, 'Bar', '.?AVBar@@', 20464, 8, 0, 0, 'Base', 1)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO vtable_slots VALUES (20480, 1, 8, 4096, 0, NULL, 4096, 'Foo', 0, 1, NULL)",
            [],
        ).unwrap();
        conn.execute(
            "INSERT INTO vcall_resolutions VALUES (4110, 4096, 8, 1, 'rax', 0, 'SlotWide', 'Foo', '[\"Foo\"]', '[]', 1, 0, '[{\"class_name\":\"Foo\",\"mangled_class_name\":\".?AVFoo@@\",\"vtable_rva\":20480,\"subobject_offset\":0,\"func_rva\":4096,\"resolved_target_rva\":4096,\"adjustor_delta\":null}]')",
            [],
        ).unwrap();
        let cache = CacheDb { conn };
        assert!(cache.has_function(4096).unwrap());
        assert!(!cache.has_function(12288).unwrap());
        assert_eq!(cache.resolve_function_rva("alpha").unwrap(), 4096);
        assert_eq!(cache.resolve_function_rva("0x1008").unwrap(), 4096);
        assert_eq!(cache.resolve_function_rva("0x4004").unwrap(), 8192);
        assert_eq!(cache.label_at(12288).unwrap().as_deref(), Some("g_global"));
        assert_eq!(cache.label_at(4096).unwrap().as_deref(), Some("alpha"));
        assert_eq!(cache.label_at(8192).unwrap(), None);
        assert_eq!(cache.vtable_label_at(20480).unwrap().as_deref(), Some("Foo::`vftable'"));
        assert_eq!(cache.vtable_label_at(20544).unwrap().as_deref(), Some("Bar::`vftable'{for `Base`}"));
        assert_eq!(cache.label_at(20480).unwrap().as_deref(), Some("Foo::`vftable'"));

        let dump = cache.function_dump(4100).unwrap().expect("function dump");
        assert_eq!(dump.primary_rva, 4096);
        assert_eq!(dump.chunks.len(), 1);
        assert_eq!(dump.prolog_size, 4);
        assert_eq!(dump.stack_alloc_bytes, 40);
        assert_eq!(dump.call_edges.len(), 1);
        assert_eq!(dump.call_edges[0].callee_rva, 8192);
        assert_eq!(dump.indirect_calls.len(), 1);
        assert_eq!(dump.vcalls.len(), 1);
        assert_eq!(dump.vcalls[0].narrowed_classes, vec!["Foo"]);
        assert_eq!(dump.vcalls[0].candidates[0].target_name, "alpha");
        assert_eq!(dump.vtable_slots.len(), 1);
        assert_eq!(dump.vtable_slots[0].class_name, "Foo");
        assert!(cache.function_dump(12288).unwrap().is_none());
    }
}

