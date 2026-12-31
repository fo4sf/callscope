//! Pure-Rust SQLite cache writer/query engine (`callmap.sqlite.v1`), clean-room
//! version-portable annotation map database (`callscope.map.v1`), and live
//! mapping/decompilation progress ledger (`callscope.progress.v1`).

pub mod cache;
pub mod map;
pub mod progress;
pub mod work;

pub use cache::{
    ingest_bundle_json, write_cache_db_direct, CacheCallersResult, CacheCalleesResult,
    CacheClassResult, CacheDb, CacheEdgeBrief, CacheFunctionCatalogRow, CacheFunctionDetail,
    CacheHooksResult, CacheIngestStats, CacheLiveCatalog, CacheSearchResult, CacheSqlResult,
    CacheStats, CacheTableCounts, CachedCallEdgeRow, CachedFuncDump, CachedIndirectCallRow,
    CachedVcallRow, DbError, CALLMAP_SCHEMA_V1, SQLITE_CACHE_SCHEMA_V1,
};
pub use map::{
    is_placeholder_symbol_name, AddNoteRequest, AnchorRecord, BuildRecord, CarryOverRequest,
    CarryOverSummary, ClaimHistoryRow, EntityDetail, ImportSymbolsRequest, ImportSymbolsSummary,
    MapConfidence, MapDb, MapEntityKind, MapListEntry, MapLiveAnchor, MapLiveSnapshot, NoteRecord,
    RollbackSummary, RosettaSeedRequest, RosettaSeedSummary, SetNameOutcome, SetNameRequest,
    MAP_SCHEMA_V1,
};
pub use progress::{
    append_progress_event, current_result, decode_utf8_no_bom, import_c2scope_json,
    import_c2scope_json_detailed, infer_cause_for_status, now_utc_iso, parse_progress_jsonl,
    parse_u64_addr, percent, read_all_progress_events, shareable_cause, summarize_progress,
    FinishStatus, FunctionProgress, ProgressEvent, ProgressLedger, ProgressLogWriter,
    ProgressSummary, ProgressTailer, KNOWN_DIFF_CAUSES, PROGRESS_SCHEMA_V1,
};
