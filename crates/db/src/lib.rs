//! Pure-Rust SQLite cache writer/query engine (`callmap.sqlite.v1`) and clean-room
//! version-portable annotation map database (`callscope.map.v1`) backed by bundled SQLite.

pub mod cache;
pub mod map;

pub use cache::{
    ingest_bundle_json, write_cache_db_direct, CacheCallersResult, CacheCalleesResult,
    CacheClassResult, CacheDb, CacheHooksResult, CacheIngestStats, CacheSearchResult,
    CacheSqlResult, CacheStats, CacheTableCounts, DbError, CALLMAP_SCHEMA_V1,
    SQLITE_CACHE_SCHEMA_V1,
};
pub use map::{
    AddNoteRequest, AnchorRecord, BuildRecord, CarryOverRequest, CarryOverSummary,
    ClaimHistoryRow, EntityDetail, MapConfidence, MapDb, MapEntityKind, MapListEntry, NoteRecord,
    RollbackSummary, RosettaSeedRequest, RosettaSeedSummary, SetNameOutcome, SetNameRequest,
    MAP_SCHEMA_V1,
};
