//! Pure-Rust SQLite cache writer and read-only query engine (`callmap.sqlite.v1`)
//! backed by bundled SQLite via `rusqlite` (zero Python dependency).

pub mod cache;

pub use cache::{
    ingest_bundle_json, write_cache_db_direct, CacheCallersResult, CacheCalleesResult,
    CacheClassResult, CacheDb, CacheHooksResult, CacheIngestStats, CacheSearchResult,
    CacheSqlResult, CacheStats, CacheTableCounts, DbError, CALLMAP_SCHEMA_V1,
    SQLITE_CACHE_SCHEMA_V1,
};
