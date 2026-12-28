//! Pure-Rust loopback HTTP + SSE live progress server for `callscope view`.
//!
//! Serves an embedded offline HTML5 dashboard (`export::render_live_view_html`)
//! alongside live JSON endpoints and a Server-Sent Events stream backed by:
//! - an optional `callmap.sqlite.v1` cache (`--db`) or in-memory PE catalog (`--pe`),
//! - an optional `callscope.map.v1` WAL SQLite map (`--map`),
//! - an optional `callscope.progress.v1` JSONL ledger (`--progress`), and
//! - an optional `c2scope` verification JSON file (`--c2-json`).
//!
//! Zero external HTTP crates are required. Binds to `127.0.0.1` by default and marks the
//! page `[LOCAL-ONLY]`. An address that other computers can reach needs `allow_lan`, and the
//! page then shows that address instead. Requests must name this server in their `Host`
//! header, so that a web page cannot read it through DNS rebinding.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime};

use db::{
    current_result, import_c2scope_json, parse_u64_addr, percent, shareable_cause, CacheDb,
    CacheEdgeBrief, CacheFunctionCatalogRow, CacheFunctionDetail, FinishStatus, MapDb,
    MapLiveAnchor, NoteRecord, ProgressEvent, ProgressLedger, ProgressTailer,
};
use export::{
    check_clean_room_leaks, render_live_view_html, render_live_view_html_with_badge,
};
use serde::Serialize;
use serde_json::json;

const MAX_FEED_EVENTS: usize = 500;
const MAX_CONCURRENT_CONNS: usize = 32;
const MAX_CONCURRENT_SSE: usize = 16;
const MAX_TIMELINE_PER_FUNC: usize = 64;
const MAX_REQUEST_HEAD_BYTES: usize = 16 * 1024;
const REQUEST_HEAD_DEADLINE: Duration = Duration::from_secs(5);

/// Configuration for the loopback HTTP/SSE live view server and snapshot builder.
#[derive(Debug, Clone)]
pub struct LiveViewConfig {
    pub db: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub progress: Option<PathBuf>,
    pub c2_json: Option<PathBuf>,
    pub pe: Option<PathBuf>,
    /// Hash of the program behind `db`, when it is known from the program itself.
    pub pe_sha256: Option<String>,
    pub bind: String,
    /// Allow a `bind` address that other computers can reach.
    pub allow_lan: bool,
    pub port: u16,
    pub poll_ms: u64,
    pub open_browser: bool,
}

impl Default for LiveViewConfig {
    fn default() -> Self {
        Self {
            db: None,
            map: None,
            progress: None,
            c2_json: None,
            pe: None,
            pe_sha256: None,
            bind: "127.0.0.1".to_string(),
            allow_lan: false,
            port: 7842,
            poll_ms: 500,
            open_browser: false,
        }
    }
}

/// Optional in-memory PE catalog seed built by `commands.rs` when `--pe` is passed without `--db`.
#[derive(Debug, Clone, Default)]
pub struct PeViewSeed {
    pub binary_name: String,
    pub image_base: u64,
    pub pe_sha256: Option<String>,
    pub functions: Vec<CacheFunctionCatalogRow>,
    pub edges_by_caller: HashMap<u32, Vec<CacheEdgeBrief>>,
    pub edges_by_callee: HashMap<u32, Vec<CacheEdgeBrief>>,
    pub vtable_slots: HashMap<u32, Vec<String>>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FileStamp {
    exists: bool,
    len: u64,
    modified: Option<SystemTime>,
}

fn file_stamp(path: &Path) -> FileStamp {
    match fs::metadata(path) {
        Ok(m) => FileStamp {
            exists: true,
            len: m.len(),
            modified: m.modified().ok(),
        },
        Err(_) => FileStamp {
            exists: false,
            len: 0,
            modified: None,
        },
    }
}

#[derive(Debug, Clone, Default, Serialize)]
struct ClassRow {
    class_name: String,
    total: usize,
    byte_exact: usize,
    byte_exact_asm: usize,
    not_byte_exact: usize,
    decompiled: usize,
    failed: usize,
    in_progress: usize,
    mapped: usize,
    total_bytes: u64,
}

#[derive(Debug, Clone, Serialize)]
struct MergedFunctionRow {
    rva: u32,
    rva_hex: String,
    va_hex: String,
    name: String,
    class_name: Option<String>,
    size_bytes: u32,
    insn_count: u32,
    callers_count: u32,
    callees_count: u32,
    map_confidence: Option<String>,
    map_agent: Option<String>,
    map_note_count: usize,
    status: FinishStatus,
    has_source: bool,
    byte_match: Option<bool>,
    diff_bytes: Option<u32>,
    diff_insns: Option<u32>,
    diff_cause: Option<String>,
    agent: Option<String>,
    tool: Option<String>,
    compiler: Option<String>,
    elapsed_ms: Option<u64>,
    updated_at_utc: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
struct OverviewPayload {
    binary_name: String,
    image_base_hex: String,
    revision: u64,
    total_events: usize,
    total_functions: usize,
    total_bytes: u64,
    status_counts: BTreeMap<String, usize>,
    status_bytes: BTreeMap<String, u64>,
    with_source: usize,
    with_source_bytes: u64,
    map_counts: BTreeMap<String, usize>,
    map_bytes: BTreeMap<String, u64>,
    classes: Vec<ClassRow>,
    by_cause: BTreeMap<String, usize>,
    build_id: Option<String>,
    build_label: Option<String>,
}

struct InnerState {
    binary_name: String,
    image_base: u64,
    /// Hash of the program on the page, when a database, `--pe` or `--pe` seed gave one.
    pe_sha256: Option<String>,
    /// Build picked from the map because it was the only one. Never overrides `pe_sha256`.
    map_pin: Option<String>,
    build_id: Option<String>,
    build_label: Option<String>,
    revision: u64,
    /// Rows read from the progress log.
    log_events: usize,
    catalog: BTreeMap<u32, CacheFunctionCatalogRow>,
    pe_seed: Option<PeViewSeed>,
    map_anchors: HashMap<u32, MapLiveAnchor>,
    /// Results from the progress log and from the c2scope file, kept apart so that the order in
    /// which the two files were read never matters.
    log: ProgressLedger,
    c2: ProgressLedger,
    timelines: HashMap<u32, VecDeque<ProgressEvent>>,
    feed: VecDeque<ProgressEvent>,
    recent_rvas: Vec<String>,
}

/// What tells one state of a map file from another: its change counters and its builds.
type MapWatermark = ((i64, i64, i64, i64), Vec<(String, String)>);

fn map_watermark(db: &MapDb) -> Option<MapWatermark> {
    Some((db.change_watermark().ok()?, db.builds_identity().ok()?))
}

/// Read the c2scope file. `Ok(None)` means that it could not be opened right now, for example
/// because its writer still holds it, and that it is worth trying again.
fn load_c2(c2_path: &Path, image_base: u64) -> Result<Option<ProgressLedger>, String> {
    let Ok(text) = fs::read_to_string(c2_path) else {
        return Ok(None);
    };
    let events = import_c2scope_json(&text, image_base, None, None)
        .map_err(|e| format!("failed to parse c2scope JSON: {e}"))?;
    let mut ledger = ProgressLedger::default();
    for ev in events {
        ledger.record(ev);
    }
    Ok(Some(ledger))
}

/// A new state of the c2scope results, compared with the one on the page.
struct C2Update {
    ledger: ProgressLedger,
    changed: Vec<ProgressEvent>,
    removed: usize,
}

impl InnerState {
    fn from_sources(
        cfg: &LiveViewConfig,
        pe_seed: Option<PeViewSeed>,
    ) -> Result<(Self, Option<MapWatermark>, FileStamp), String> {
        let mut binary_name = String::new();
        let mut image_base = 0u64;
        let mut pe_sha256 = None;
        let mut catalog = BTreeMap::new();

        if let Some(db_path) = &cfg.db {
            let db = CacheDb::open_readonly(db_path)
                .map_err(|e| format!("failed to open cache DB `{}`: {e}", db_path.display()))?;
            let cat = db
                .live_catalog()
                .map_err(|e| format!("failed to read cache catalog: {e}"))?;
            binary_name = cat.binary_name;
            image_base = cat.image_base;
            pe_sha256 = cat.pe_sha256;
            for row in cat.functions {
                catalog.insert(row.primary_rva, row);
            }
        } else if let Some(seed) = &pe_seed {
            binary_name = seed.binary_name.clone();
            image_base = seed.image_base;
            pe_sha256 = seed.pe_sha256.clone();
            for row in &seed.functions {
                catalog.insert(row.primary_rva, row.clone());
            }
        }

        if let Some(sha) = &cfg.pe_sha256 {
            if pe_sha256.as_ref().is_some_and(|known| known != sha) {
                return Err(
                    "`--db` was made from a different program than the one given with `--pe`"
                        .to_string(),
                );
            }
            pe_sha256 = Some(sha.clone());
        }

        if binary_name.is_empty() {
            binary_name = cfg
                .map
                .as_ref()
                .or(cfg.progress.as_ref())
                .or(cfg.c2_json.as_ref())
                .and_then(|p| p.file_name())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_else(|| "CallScope Live".to_string());
        }

        let mut state = Self {
            binary_name,
            image_base,
            pe_sha256,
            map_pin: None,
            build_id: None,
            build_label: None,
            revision: 1,
            log_events: 0,
            catalog,
            pe_seed,
            map_anchors: HashMap::new(),
            log: ProgressLedger::default(),
            c2: ProgressLedger::default(),
            timelines: HashMap::new(),
            feed: VecDeque::new(),
            recent_rvas: Vec::new(),
        };

        let mut map_watermark = None;
        if let Some(map_path) = &cfg.map {
            if let Ok(db) = MapDb::open_readonly(map_path) {
                state.pick_map_build(&db)?;
                let guessed = state.pe_sha256.is_none() && cfg.db.is_some();
                map_watermark = state.reload_map(&db).ok().flatten();
                if guessed && state.build_id.is_some() {
                    eprintln!(
                        "warning: `--db` does not say which program it was made from; using the only build in `--map`. Pass --pe to be sure the names belong to it."
                    );
                }
            }
        }

        let mut c2_stamp = FileStamp {
            exists: false,
            len: 0,
            modified: None,
        };
        if let Some(c2_path) = &cfg.c2_json {
            let stamp = file_stamp(c2_path);
            match load_c2(c2_path, state.image_base) {
                Ok(Some(next)) => {
                    let update = state.compare_c2(next);
                    state.apply_c2(update);
                    c2_stamp = stamp;
                }
                // Unreadable right now: keep the "missing" stamp, so that it is tried again.
                Ok(None) => {}
                Err(_) => c2_stamp = stamp,
            }
        }

        Ok((state, map_watermark, c2_stamp))
    }

    /// Hash of the build whose names are shown. Refuses to guess between several builds in a map,
    /// because names would land on wrong functions.
    fn pick_map_build(&self, db: &MapDb) -> Result<Option<String>, String> {
        if self.pe_sha256.is_some() {
            return Ok(self.pe_sha256.clone());
        }
        let builds = db
            .builds_identity()
            .map_err(|e| format!("failed to read the builds in `--map`: {e}"))?;
        if let Some(pin) = &self.map_pin {
            if builds.iter().any(|(sha, _)| sha == pin) {
                return Ok(Some(pin.clone()));
            }
        }
        match builds.as_slice() {
            [] => Ok(None),
            [(sha, _)] => Ok(Some(sha.clone())),
            _ => Err(format!(
                "`--map` holds names for {} builds and it is not known which one is shown; pass --pe <game.exe> to pick the right one",
                builds.len()
            )),
        }
    }

    /// Forget all names, for a map that was deleted or no longer has this build.
    fn clear_map(&mut self) -> bool {
        let had_names = !self.map_anchors.is_empty() || self.build_id.is_some();
        self.map_anchors.clear();
        self.map_pin = None;
        self.build_id = None;
        self.build_label = None;
        had_names
    }

    fn reload_map(&mut self, db: &MapDb) -> Result<Option<MapWatermark>, String> {
        let wm = map_watermark(db);
        let sha = match self.pick_map_build(db) {
            Ok(Some(sha)) => sha,
            Ok(None) => {
                self.clear_map();
                return Ok(wm);
            }
            Err(e) => {
                self.clear_map();
                return Err(e);
            }
        };
        let snap_opt = db
            .live_snapshot(Some(&sha), 50)
            .map_err(|e| format!("failed to read map snapshot: {e}"))?;
        let Some(snap) = snap_opt else {
            self.clear_map();
            return Ok(wm);
        };
        if self.image_base == 0 && snap.image_base > 0 {
            self.image_base = snap.image_base;
        }
        // Stay on this build, also when names for another one are added later.
        self.map_pin = Some(snap.pe_sha256);
        self.build_id = Some(snap.build_id);
        self.build_label = Some(snap.build_label);
        self.map_anchors.clear();
        for a in snap.anchors {
            self.recent_rvas.push(format!("0x{:x}", a.rva));
            self.map_anchors.insert(a.rva, a);
        }
        if self.recent_rvas.len() > 24 {
            let drain = self.recent_rvas.len() - 24;
            self.recent_rvas.drain(..drain);
        }
        Ok(wm)
    }

    /// Compare newly read c2scope results with the ones on the page. Needs no write access, so
    /// the page keeps answering meanwhile.
    fn compare_c2(&self, mut ledger: ProgressLedger) -> C2Update {
        // Rows carry the time they were read, so a row that did not change keeps its first one.
        let mut unchanged = Vec::new();
        let mut changed = Vec::new();
        for (rva, fp) in ledger.iter() {
            match self.c2.get(rva) {
                Some(prev) if prev.same_results(fp) => unchanged.push((rva, prev.clone())),
                _ => changed.extend(fp.current().cloned()),
            }
        }
        let removed = self
            .c2
            .iter()
            .filter(|(rva, _)| ledger.get(*rva).is_none())
            .count();
        for (rva, prev) in unchanged {
            ledger.set(rva, prev);
        }
        C2Update {
            ledger,
            changed,
            removed,
        }
    }

    /// Returns the previous results, so that the caller can drop them after releasing the lock.
    fn apply_c2(&mut self, update: C2Update) -> ProgressLedger {
        for ev in update.changed {
            self.push_history(ev);
        }
        std::mem::replace(&mut self.c2, update.ledger)
    }

    /// Forget the c2scope results, for a file that was deleted.
    fn clear_c2(&mut self) -> bool {
        let had_rows = !self.c2.is_empty();
        self.c2.clear();
        had_rows
    }

    /// The result that counts for one function. See the rule in `db::progress`.
    fn current(&self, rva: u32) -> Option<&ProgressEvent> {
        current_result(self.log.get(rva), self.c2.get(rva))
    }

    fn reset_progress_events(&mut self) {
        self.log.clear();
        self.log_events = 0;
        self.timelines.clear();
        self.feed.clear();
        let c2_rows: Vec<ProgressEvent> = self
            .c2
            .iter()
            .filter_map(|(_, fp)| fp.current().cloned())
            .collect();
        for ev in c2_rows {
            self.push_history(ev);
        }
    }

    /// Add one row of the progress log.
    fn record_event(&mut self, ev: ProgressEvent) {
        self.log_events += 1;
        self.log.record(ev.clone());
        self.push_history(ev);
    }

    /// Show an event in the function's history and in the feed, whatever result counts.
    fn push_history(&mut self, ev: ProgressEvent) {
        let rva_hex = ev.rva_hex.clone();
        let tl = self.timelines.entry(ev.rva).or_default();
        tl.push_back(ev.clone());
        while tl.len() > MAX_TIMELINE_PER_FUNC {
            tl.pop_front();
        }
        self.feed.push_front(ev);
        while self.feed.len() > MAX_FEED_EVENTS {
            self.feed.pop_back();
        }
        if !self.recent_rvas.iter().any(|r| r == &rva_hex) {
            self.recent_rvas.push(rva_hex);
            if self.recent_rvas.len() > 24 {
                self.recent_rvas.remove(0);
            }
        }
    }

    fn merged_rows(&self) -> Vec<MergedFunctionRow> {
        let mut rvas: BTreeMap<u32, ()> = BTreeMap::new();
        for &r in self.catalog.keys() {
            rvas.insert(r, ());
        }
        for &r in self.map_anchors.keys() {
            rvas.insert(r, ());
        }
        for (r, _) in self.log.iter().chain(self.c2.iter()) {
            rvas.insert(r, ());
        }

        let mut rows = Vec::with_capacity(rvas.len());
        for rva in rvas.into_keys() {
            let cat = self.catalog.get(&rva);
            let map = self.map_anchors.get(&rva);
            let ev = self.current(rva);
            // Size, name and class given by earlier rows, for rows that leave them out.
            let known = [self.log.get(rva), self.c2.get(rva)];
            let has_source = known.iter().flatten().any(|k| k.has_source);
            let mut known = known.iter().flatten();

            let name = map
                .map(|m| m.name.clone())
                .or_else(|| ev.and_then(|e| e.name.clone()))
                .or_else(|| cat.and_then(|c| c.name.clone()))
                .or_else(|| known.clone().find_map(|k| k.name.clone()))
                .or_else(|| cat.map(|c| c.display_name.clone()))
                .unwrap_or_else(|| format!("sub_{rva:x}"));
            let class_name = cat
                .and_then(|c| c.class_name.clone())
                .or_else(|| ev.and_then(|e| e.class_name.clone()))
                .or_else(|| known.clone().find_map(|k| k.class_name.clone()));
            let size_bytes = cat
                .map(|c| c.size_bytes)
                .or_else(|| ev.and_then(|e| e.size_bytes))
                .or_else(|| known.find_map(|k| k.size_bytes))
                .unwrap_or(0);
            let insn_count = cat.map(|c| c.insn_count).unwrap_or(0);
            let status = ev.map(|e| e.status).unwrap_or(FinishStatus::Unstarted);
            let va = self.image_base.saturating_add(u64::from(rva));

            rows.push(MergedFunctionRow {
                rva,
                rva_hex: format!("0x{rva:x}"),
                va_hex: if self.image_base > 0 {
                    format!("0x{va:x}")
                } else {
                    String::new()
                },
                name,
                class_name,
                size_bytes,
                insn_count,
                callers_count: cat.map(|c| c.callers_count).unwrap_or(0),
                callees_count: cat.map(|c| c.callees_count).unwrap_or(0),
                map_confidence: map.map(|m| m.confidence.as_str().to_string()),
                map_agent: map.map(|m| m.agent_id.clone()),
                map_note_count: map.map(|m| m.note_count).unwrap_or(0),
                status,
                has_source,
                byte_match: status.byte_match(),
                diff_bytes: ev.and_then(|e| e.diff_bytes),
                diff_insns: ev.and_then(|e| e.diff_insns),
                diff_cause: ev.and_then(|e| e.diff_cause.clone()),
                agent: ev.and_then(|e| e.agent.clone()),
                tool: ev.and_then(|e| e.tool.clone()),
                compiler: ev.and_then(|e| e.compiler.clone()),
                elapsed_ms: ev.and_then(|e| e.elapsed_ms),
                updated_at_utc: ev
                    .map(|e| e.timestamp_utc.clone())
                    .or_else(|| map.map(|m| m.updated_at_utc.clone())),
            });
        }
        rows
    }

    fn overview(&self) -> OverviewPayload {
        let rows = self.merged_rows();
        let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut status_bytes: BTreeMap<String, u64> = BTreeMap::new();
        let mut map_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut map_bytes: BTreeMap<String, u64> = BTreeMap::new();
        let mut by_cause: BTreeMap<String, usize> = BTreeMap::new();
        let mut class_map: BTreeMap<String, ClassRow> = BTreeMap::new();
        let mut total_bytes = 0u64;
        let mut with_source = 0usize;
        let mut with_source_bytes = 0u64;

        for st in [
            "byte_exact",
            "byte_exact_asm",
            "equiv_nonmatching",
            "near_miss",
            "decompiled",
            "in_progress",
            "build_error",
            "failed",
            "unstarted",
        ] {
            status_counts.insert(st.to_string(), 0);
            status_bytes.insert(st.to_string(), 0);
        }
        for mc in ["confirmed", "carried_over", "ai_guess", "unmapped"] {
            map_counts.insert(mc.to_string(), 0);
            map_bytes.insert(mc.to_string(), 0);
        }

        for r in &rows {
            let sz = u64::from(r.size_bytes);
            total_bytes += sz;
            if r.has_source {
                with_source += 1;
                with_source_bytes += sz;
            }
            let st_key = r.status.as_str().to_string();
            *status_counts.entry(st_key.clone()).or_insert(0) += 1;
            *status_bytes.entry(st_key).or_insert(0) += sz;

            let mc_key = r
                .map_confidence
                .clone()
                .unwrap_or_else(|| "unmapped".to_string());
            *map_counts.entry(mc_key.clone()).or_insert(0) += 1;
            *map_bytes.entry(mc_key).or_insert(0) += sz;

            if matches!(
                r.status,
                FinishStatus::NearMiss
                    | FinishStatus::EquivNonmatching
                    | FinishStatus::BuildError
                    | FinishStatus::Failed
            ) {
                if let Some(c) = &r.diff_cause {
                    *by_cause.entry(c.clone()).or_insert(0) += 1;
                }
            }

            let cls_key = r
                .class_name
                .clone()
                .unwrap_or_else(|| "(no class)".to_string());
            let cr = class_map.entry(cls_key.clone()).or_insert_with(|| ClassRow {
                class_name: cls_key,
                ..Default::default()
            });
            cr.total += 1;
            cr.total_bytes += sz;
            if r.map_confidence.is_some() {
                cr.mapped += 1;
            }
            match r.status {
                FinishStatus::ByteExact => cr.byte_exact += 1,
                FinishStatus::ByteExactAsm => cr.byte_exact_asm += 1,
                FinishStatus::NearMiss
                | FinishStatus::EquivNonmatching
                | FinishStatus::BuildError => cr.not_byte_exact += 1,
                FinishStatus::Decompiled => cr.decompiled += 1,
                FinishStatus::Failed => cr.failed += 1,
                FinishStatus::InProgress => cr.in_progress += 1,
                FinishStatus::Unstarted => {}
            }
        }

        let mut classes: Vec<ClassRow> = class_map.into_values().collect();
        classes.sort_by(|a, b| {
            let done = |c: &ClassRow| {
                c.byte_exact + c.byte_exact_asm + c.not_byte_exact + c.decompiled + c.failed
            };
            done(b)
                .cmp(&done(a))
                .then_with(|| b.total.cmp(&a.total))
                .then_with(|| a.class_name.cmp(&b.class_name))
        });
        classes.truncate(250);

        OverviewPayload {
            binary_name: self.binary_name.clone(),
            image_base_hex: if self.image_base > 0 {
                format!("0x{:x}", self.image_base)
            } else {
                String::new()
            },
            revision: self.revision,
            // Counted from the sources themselves, so a restart gives the same number.
            total_events: self.log_events + self.c2.len(),
            total_functions: rows.len(),
            total_bytes,
            status_counts,
            status_bytes,
            with_source,
            with_source_bytes,
            map_counts,
            map_bytes,
            classes,
            by_cause,
            build_id: self.build_id.clone(),
            build_label: self.build_label.clone(),
        }
    }

    fn safe_summary(&self) -> Result<(String, serde_json::Value), String> {
        let ov = self.overview();
        let exact = ov.status_counts.get("byte_exact").copied().unwrap_or(0)
            + ov.status_counts.get("byte_exact_asm").copied().unwrap_or(0);
        let exact_asm = ov.status_counts.get("byte_exact_asm").copied().unwrap_or(0);
        let near = ov.status_counts.get("near_miss").copied().unwrap_or(0);
        let equiv = ov
            .status_counts
            .get("equiv_nonmatching")
            .copied()
            .unwrap_or(0);
        let decomp = ov.status_counts.get("decompiled").copied().unwrap_or(0);
        let working = ov.status_counts.get("in_progress").copied().unwrap_or(0);
        let build_err = ov.status_counts.get("build_error").copied().unwrap_or(0);
        let failed = ov.status_counts.get("failed").copied().unwrap_or(0);
        let unstarted = ov.status_counts.get("unstarted").copied().unwrap_or(0);
        // A failed tool compared nothing, so it counts in neither of the byte-match numbers.
        let checked = exact + near + equiv + build_err;
        let with_source = ov.with_source;
        let exact_rate_pct = percent(exact as u64, checked as u64);
        let drafted_pct = percent(with_source as u64, ov.total_functions as u64);
        let compared_pct = percent(checked as u64, ov.total_functions as u64);
        let conf = ov.map_counts.get("confirmed").copied().unwrap_or(0);
        let carry = ov.map_counts.get("carried_over").copied().unwrap_or(0);
        let ai = ov.map_counts.get("ai_guess").copied().unwrap_or(0);

        let md = format!(
            "# CallScope Clean-Room Progress Summary\n\
             - Tracked functions: {}\n\
             - Total code bytes: {}\n\
             - With source: {} ({:.1}% of functions)\n\
             - Compared: {} ({:.1}% of functions)\n\
             - Byte-exact: {} ({:.1}% of compared; with asm/goto: {})\n\
             - Not byte-exact: {} (near miss: {}, equiv non-matching: {}, build error: {})\n\
             - Drafts not compared: {}\n\
             - Tool failed: {}\n\
             - In progress: {}\n\
             - Unstarted: {}\n\
             - Mapped names: {} (confirmed: {}, carried over: {}, ai_guess: {})\n",
            ov.total_functions,
            ov.total_bytes,
            with_source,
            drafted_pct,
            checked,
            compared_pct,
            exact,
            exact_rate_pct,
            exact_asm,
            near + equiv + build_err,
            near,
            equiv,
            build_err,
            decomp,
            failed,
            working,
            unstarted,
            conf + carry + ai,
            conf,
            carry,
            ai,
        );

        let mut safe_causes: BTreeMap<String, usize> = BTreeMap::new();
        for (k, &v) in &ov.by_cause {
            *safe_causes.entry(shareable_cause(k).to_string()).or_insert(0) += v;
        }

        let payload = json!({
            "schema": "callscope.progress.safe_summary.v1",
            "tracked_functions": ov.total_functions,
            "total_code_bytes": ov.total_bytes,
            "byte_exact": exact,
            "byte_exact_asm": exact_asm,
            "near_miss": near,
            "equiv_nonmatching": equiv,
            "build_error": build_err,
            "failed": failed,
            "with_source": with_source,
            "with_source_pct": drafted_pct,
            "compared": checked,
            "compared_pct": compared_pct,
            "byte_exact_rate_pct": exact_rate_pct,
            "drafts_ready": decomp,
            "in_progress": working,
            "unstarted": unstarted,
            "mapped_confirmed": conf,
            "mapped_carried_over": carry,
            "mapped_ai_guess": ai,
            "by_cause": safe_causes,
            "markdown": md,
        });

        let payload_str = serde_json::to_string(&payload)
            .map_err(|e| format!("failed to serialize safe summary: {e}"))?;
        let leaks = check_clean_room_leaks(&payload_str);
        if !leaks.is_empty() {
            return Err(format!(
                "clean-room leak guard blocked safe summary: {}",
                leaks.join(", ")
            ));
        }
        Ok((md, payload))
    }
}

/// Shared state driving the live server endpoints and background polling thread.
struct SharedServer {
    cfg: LiveViewConfig,
    /// Header label with the address the page is really served on.
    badge: String,
    inner: RwLock<InnerState>,
    notifier: (Mutex<u64>, Condvar),
    shutdown: AtomicBool,
    active_conns: AtomicUsize,
    active_sse: AtomicUsize,
}

impl SharedServer {
    fn read_inner(&self) -> std::sync::RwLockReadGuard<'_, InnerState> {
        self.inner.read().unwrap_or_else(|e| e.into_inner())
    }

    fn bump_revision(&self) {
        let rev = {
            let mut g = self.inner.write().unwrap_or_else(|e| e.into_inner());
            g.revision += 1;
            g.revision
        };
        let (lock, cv) = &self.notifier;
        if let Ok(mut n) = lock.lock() {
            *n = rev;
            cv.notify_all();
        }
    }
}

/// Running loopback live-view server handle (used for clean shutdown in tests).
pub struct RunningServer {
    addr: SocketAddr,
    shared: Arc<SharedServer>,
    accept_thread: Option<JoinHandle<()>>,
    watch_thread: Option<JoinHandle<()>>,
}

impl RunningServer {
    #[cfg(test)]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    #[cfg(test)]
    pub fn shutdown(mut self) {
        self.stop_inner();
    }

    fn stop_inner(&mut self) {
        self.shared.shutdown.store(true, Ordering::SeqCst);
        let (lock, cv) = &self.shared.notifier;
        if let Ok(mut n) = lock.lock() {
            *n = n.wrapping_add(1);
            cv.notify_all();
        }
        if let Some(h) = self.watch_thread.take() {
            let _ = h.join();
        }
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

impl Drop for RunningServer {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

/// Build a self-contained offline snapshot HTML file from `cfg` without starting a server.
pub fn build_snapshot_html(
    cfg: &LiveViewConfig,
    pe_seed: Option<PeViewSeed>,
) -> Result<String, String> {
    let (mut inner, _, _) = InnerState::from_sources(cfg, pe_seed)?;
    if let Some(prog_path) = &cfg.progress {
        if prog_path.exists() {
            let mut tailer = ProgressTailer::new(prog_path);
            let (evs, _) = tailer
                .poll()
                .map_err(|e| format!("failed to read progress log: {e}"))?;
            for ev in evs {
                inner.record_event(ev);
            }
        }
    }
    let title = inner.binary_name.clone();
    let overview = inner.overview();
    let functions = inner.merged_rows();
    let feed: Vec<ProgressEvent> = inner.feed.iter().cloned().collect();
    let snap = json!({
        "overview": overview,
        "functions": functions,
        "feed": feed,
    });
    let snap_json = serde_json::to_string(&snap)
        .map_err(|e| format!("failed to serialize snapshot JSON: {e}"))?;
    Ok(render_live_view_html(Some(&snap_json), &title))
}

/// Resolve `--bind`, refusing addresses that other computers can reach unless that was allowed.
fn resolve_bind(cfg: &LiveViewConfig) -> Result<Vec<SocketAddr>, String> {
    let addrs: Vec<SocketAddr> = (bare_host(&cfg.bind), cfg.port)
        .to_socket_addrs()
        .map_err(|e| format!("invalid `--bind` address `{}`: {e}", cfg.bind))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("`--bind` address `{}` was not found", cfg.bind));
    }
    if !cfg.allow_lan && addrs.iter().any(|a| !a.ip().is_loopback()) {
        return Err(format!(
            "`--bind {}` can be reached by other computers, and the page has no password. Add --allow-lan if that is what you want.",
            cfg.bind
        ));
    }
    Ok(addrs)
}

/// `[::1]` and `::1` mean the same address.
fn bare_host(raw: &str) -> &str {
    let raw = raw.trim();
    raw.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(raw)
}

/// Start the live-view server and return immediately with its bound address and threads.
pub fn start_server(
    cfg: LiveViewConfig,
    pe_seed: Option<PeViewSeed>,
) -> Result<RunningServer, String> {
    let bind_addrs = resolve_bind(&cfg)?;
    let (mut inner, init_map_watermark, init_c2_stamp) = InnerState::from_sources(&cfg, pe_seed)?;
    let mut tailer = cfg.progress.as_ref().map(ProgressTailer::new);
    if let Some(t) = tailer.as_mut() {
        if let Ok((evs, _)) = t.poll() {
            for ev in evs {
                inner.record_event(ev);
            }
        }
    }

    let listener = TcpListener::bind(bind_addrs.as_slice()).map_err(|e| {
        format!(
            "failed to bind live view server on `{}` port {}: {e}",
            cfg.bind, cfg.port
        )
    })?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("failed to read bound address: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("failed to configure nonblocking listener: {e}"))?;

    let init_rev = inner.revision;
    let shared = Arc::new(SharedServer {
        cfg: cfg.clone(),
        badge: if addr.ip().is_loopback() {
            format!("LOCAL-ONLY · {}", addr.ip())
        } else {
            format!("NETWORK · {addr}")
        },
        inner: RwLock::new(inner),
        notifier: (Mutex::new(init_rev), Condvar::new()),
        shutdown: AtomicBool::new(false),
        active_conns: AtomicUsize::new(0),
        active_sse: AtomicUsize::new(0),
    });

    // Background polling thread for JSONL tail, c2scope JSON, and WAL map updates.
    let watch_shared = Arc::clone(&shared);
    let watch_thread = thread::spawn(move || {
        let mut last_map_watermark = init_map_watermark;
        let mut last_c2_stamp = init_c2_stamp;
        let mut last_map_error = String::new();
        let mut map_was_missing = false;
        let poll_dur = Duration::from_millis(watch_shared.cfg.poll_ms.max(25));

        while !watch_shared.shutdown.load(Ordering::Relaxed) {
            thread::sleep(poll_dur);
            if watch_shared.shutdown.load(Ordering::Relaxed) {
                break;
            }
            let mut changed = false;

            // 1. Tail progress JSONL ledger.
            if let Some(t) = tailer.as_mut() {
                if let Ok((evs, was_reset)) = t.poll() {
                    if was_reset || !evs.is_empty() {
                        let mut g = watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                        if was_reset {
                            g.reset_progress_events();
                        }
                        for ev in evs {
                            g.record_event(ev);
                        }
                        changed = true;
                    }
                }
            }

            // 2. Watch c2scope JSON file mtime/len (deduplicates unchanged entries).
            if let Some(c2_path) = &watch_shared.cfg.c2_json {
                let st = file_stamp(c2_path);
                if !st.exists && !last_c2_stamp.exists {
                    // Missing twice in a row: deleted, and not just being replaced.
                    let mut g = watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                    changed |= g.clear_c2();
                } else if !st.exists {
                    last_c2_stamp = st;
                } else if st != last_c2_stamp {
                    let image_base = watch_shared.read_inner().image_base;
                    match load_c2(c2_path, image_base) {
                        Ok(Some(next)) => {
                            last_c2_stamp = st;
                            let update = watch_shared.read_inner().compare_c2(next);
                            if !update.changed.is_empty() || update.removed > 0 {
                                changed = true;
                                let mut g =
                                    watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                                let old = g.apply_c2(update);
                                drop(g);
                                drop(old);
                            }
                        }
                        // Its writer still holds it: the old stamp makes the next poll try again.
                        Ok(None) => {}
                        // Not valid yet. A finished write changes the stamp again.
                        Err(_) => last_c2_stamp = st,
                    }
                }
            }

            // 3. Poll MapDb cross-connection watermark directly so WAL updates are detected even
            // when file mtime/len stay constant on Windows or Linux.
            if let Some(map_path) = &watch_shared.cfg.map {
                if !map_path.exists() {
                    // As above: gone twice in a row means deleted.
                    if map_was_missing {
                        let mut g = watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                        changed |= g.clear_map();
                        last_map_watermark = None;
                    }
                    map_was_missing = true;
                } else if let Ok(db) = MapDb::open_readonly(map_path) {
                    map_was_missing = false;
                    let wm = map_watermark(&db);
                    if wm != last_map_watermark {
                        let mut g = watch_shared.inner.write().unwrap_or_else(|e| e.into_inner());
                        let base_before = g.image_base;
                        match g.reload_map(&db) {
                            Ok(new_wm) => {
                                last_map_watermark = new_wm;
                                last_map_error.clear();
                                changed = true;
                                // The c2scope rows depend on the image base: read them again.
                                if g.image_base != base_before {
                                    last_c2_stamp = FileStamp {
                                        exists: true,
                                        len: u64::MAX,
                                        modified: None,
                                    };
                                }
                            }
                            Err(e) => {
                                if e != last_map_error {
                                    eprintln!("warning: {e}");
                                    last_map_error = e;
                                    changed = true;
                                }
                            }
                        }
                    }
                }
            }

            if changed {
                watch_shared.bump_revision();
            }
        }
    });

    // Accept loop thread.
    let accept_shared = Arc::clone(&shared);
    let accept_thread = thread::spawn(move || {
        while !accept_shared.shutdown.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((stream, _peer)) => {
                    if accept_shared.active_conns.load(Ordering::Relaxed) >= MAX_CONCURRENT_CONNS {
                        let mut s = stream;
                        let _ = write_http_response(
                            &mut s,
                            "503 Service Unavailable",
                            "application/json",
                            br#"{"error":"server busy"}"#,
                        );
                        continue;
                    }
                    let conn_shared = Arc::clone(&accept_shared);
                    conn_shared.active_conns.fetch_add(1, Ordering::Relaxed);
                    thread::spawn(move || {
                        let _ = handle_connection(stream, &conn_shared);
                        conn_shared.active_conns.fetch_sub(1, Ordering::Relaxed);
                    });
                }
                Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(50));
                }
                Err(_) => {
                    thread::sleep(Duration::from_millis(50));
                }
            }
        }
    });

    Ok(RunningServer {
        addr,
        shared,
        accept_thread: Some(accept_thread),
        watch_thread: Some(watch_thread),
    })
}

/// Start the server, print its URL and whether others can reach it, and block until process exit.
pub fn run_server_blocking(
    cfg: LiveViewConfig,
    pe_seed: Option<PeViewSeed>,
) -> Result<(), String> {
    let open = cfg.open_browser;
    let server = start_server(cfg, pe_seed)?;
    let url = server.url();
    let ip = server.addr.ip();
    let label = if ip.is_loopback() {
        "LOCAL-ONLY"
    } else {
        eprintln!(
            "warning: other computers can open this page, and it has no password. It shows function names and addresses."
        );
        "NETWORK"
    };
    println!("[{label}] CallScope Live View listening on {url}");
    println!("Press Ctrl+C to stop.");
    let _ = io::stdout().flush();

    if open {
        // 0.0.0.0 and [::] mean "every address" and cannot be opened themselves.
        if ip.is_unspecified() {
            open_in_browser(&format!("http://127.0.0.1:{}", server.addr.port()));
        } else {
            open_in_browser(&url);
        }
    }

    while !server.shared.shutdown.load(Ordering::Relaxed) {
        thread::sleep(Duration::from_millis(250));
    }
    Ok(())
}

fn open_in_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = std::process::Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

enum RequestHead {
    Complete(String),
    TooLarge,
    TimedOut,
    Closed,
}

/// Read the request line and headers, with one limit on their size and one on the total time.
fn read_request_head(stream: &mut TcpStream) -> io::Result<RequestHead> {
    let deadline = Instant::now() + REQUEST_HEAD_DEADLINE;
    let mut head: Vec<u8> = Vec::with_capacity(1024);
    let mut buf = [0u8; 2048];
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(RequestHead::TimedOut);
        }
        stream.set_read_timeout(Some(left.max(Duration::from_millis(1))))?;
        let n = match stream.read(&mut buf) {
            Ok(0) => return Ok(RequestHead::Closed),
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {
                return Ok(RequestHead::TimedOut);
            }
            Err(e) => return Err(e),
        };
        let from = head.len().saturating_sub(2);
        head.extend_from_slice(&buf[..n]);
        let tail = &head[from..];
        let ended = tail.windows(2).any(|w| w == b"\n\n") || tail.windows(3).any(|w| w == b"\n\r\n");
        if head.len() > MAX_REQUEST_HEAD_BYTES {
            return Ok(RequestHead::TooLarge);
        }
        if ended {
            return Ok(RequestHead::Complete(
                String::from_utf8_lossy(&head).into_owned(),
            ));
        }
    }
}

/// The host part of a `Host` header, without its port. `None` when it is malformed.
fn host_without_port(raw: &str) -> Option<&str> {
    let raw = raw.trim();
    let (host, port) = if raw.starts_with('[') {
        let end = raw.find(']')?;
        (&raw[1..end], &raw[end + 1..])
    } else {
        let end = raw.find(':').unwrap_or(raw.len());
        (&raw[..end], &raw[end..])
    };
    let port_ok = port.is_empty()
        || port
            .strip_prefix(':')
            .is_some_and(|p| p.bytes().all(|b| b.is_ascii_digit()));
    (port_ok && !host.is_empty()).then_some(host)
}

/// Whether the request was meant for this server.
///
/// A web page can point its own domain name at this computer (DNS rebinding) and read the answers,
/// but the browser then still sends that name. So names are refused, except `localhost` and the
/// one given with `--bind`. Plain addresses other than loopback need `--allow-lan`.
fn host_is_allowed(head: &str, cfg: &LiveViewConfig) -> bool {
    let mut hosts = head
        .lines()
        .skip(1)
        .filter_map(|line| line.split_once(':'))
        .filter(|(name, _)| name.trim().eq_ignore_ascii_case("host"))
        .map(|(_, value)| value);
    let (Some(raw), None) = (hosts.next(), hosts.next()) else {
        return false;
    };
    let Some(host) = host_without_port(raw) else {
        return false;
    };
    host.eq_ignore_ascii_case("localhost")
        || host.eq_ignore_ascii_case(bare_host(&cfg.bind))
        || host
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback() || cfg.allow_lan)
}

fn handle_connection(mut stream: TcpStream, shared: &SharedServer) -> io::Result<()> {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let head = match read_request_head(&mut stream)? {
        RequestHead::Complete(head) => head,
        RequestHead::Closed => return Ok(()),
        RequestHead::TimedOut => {
            return write_http_response(
                &mut stream,
                "408 Request Timeout",
                "text/plain; charset=utf-8",
                b"request took too long",
            );
        }
        RequestHead::TooLarge => {
            write_http_response(
                &mut stream,
                "431 Request Header Fields Too Large",
                "text/plain; charset=utf-8",
                b"request headers too large",
            )?;
            // Closing with unread data would reset the connection before the answer arrives.
            let _ = stream.shutdown(Shutdown::Write);
            let _ = stream.set_read_timeout(Some(Duration::from_millis(100)));
            let mut sink = [0u8; 4096];
            for _ in 0..64 {
                if !matches!(stream.read(&mut sink), Ok(n) if n > 0) {
                    break;
                }
            }
            return Ok(());
        }
    };
    if !host_is_allowed(&head, &shared.cfg) {
        return write_http_response(
            &mut stream,
            "403 Forbidden",
            "text/plain; charset=utf-8",
            b"this address is not served here; open the page by its IP address or as localhost",
        );
    }

    let request_line = head.lines().next().unwrap_or("");
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");
    if method != "GET" && method != "HEAD" {
        return write_http_response(
            &mut stream,
            "405 Method Not Allowed",
            "application/json",
            br#"{"error":"only GET allowed"}"#,
        );
    }

    let (path, query_str) = raw_target
        .split_once('?')
        .map_or((raw_target, ""), |(p, q)| (p, q));
    let query = parse_query(query_str);

    match path {
        "/" | "/index.html" => {
            let title = shared
                .inner
                .read()
                .map(|g| g.binary_name.clone())
                .unwrap_or_else(|_| "CallScope Live".to_string());
            let html = render_live_view_html_with_badge(None, &title, &shared.badge);
            write_http_response(&mut stream, "200 OK", "text/html; charset=utf-8", html.as_bytes())
        }
        "/api/overview" => {
            let ov = shared.inner.read().unwrap_or_else(|e| e.into_inner()).overview();
            let body = serde_json::to_vec(&ov).unwrap_or_else(|_| b"{}".to_vec());
            write_http_response(&mut stream, "200 OK", "application/json", &body)
        }
        "/api/functions" => {
            let body = handle_api_functions(shared, &query);
            write_http_response(&mut stream, "200 OK", "application/json", &body)
        }
        "/api/feed" => {
            let limit = query
                .get("limit")
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(80)
                .clamp(1, MAX_FEED_EVENTS);
            let events: Vec<ProgressEvent> = shared
                .inner
                .read()
                .unwrap_or_else(|e| e.into_inner())
                .feed
                .iter()
                .take(limit)
                .cloned()
                .collect();
            let body = serde_json::to_vec(&json!({ "events": events }))
                .unwrap_or_else(|_| b"{}".to_vec());
            write_http_response(&mut stream, "200 OK", "application/json", &body)
        }
        "/api/safe-summary" => {
            let res = shared.inner.read().unwrap_or_else(|e| e.into_inner()).safe_summary();
            match res {
                Ok((_, payload)) => {
                    let body = serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec());
                    write_http_response(&mut stream, "200 OK", "application/json", &body)
                }
                Err(msg) => {
                    let body = serde_json::to_vec(&json!({ "error": msg }))
                        .unwrap_or_else(|_| b"{}".to_vec());
                    write_http_response(
                        &mut stream,
                        "500 Internal Server Error",
                        "application/json",
                        &body,
                    )
                }
            }
        }
        "/api/events" => handle_sse(stream, shared),
        p if p.starts_with("/api/function/") => {
            let raw_rva = pct_decode(&p["/api/function/".len()..]);
            let Ok(addr) = parse_u64_addr(&raw_rva, true) else {
                return write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"invalid rva"}"#,
                );
            };
            let Ok(rva) = u32::try_from(addr) else {
                return write_http_response(
                    &mut stream,
                    "400 Bad Request",
                    "application/json",
                    br#"{"error":"rva out of range"}"#,
                );
            };
            let (status, body) = handle_api_function_detail(shared, rva);
            write_http_response(&mut stream, status, "application/json", &body)
        }
        _ => write_http_response(
            &mut stream,
            "404 Not Found",
            "application/json",
            br#"{"error":"not found"}"#,
        ),
    }
}

fn handle_api_functions(shared: &SharedServer, query: &HashMap<String, String>) -> Vec<u8> {
    let filter = query.get("filter").map(String::as_str).unwrap_or("all");
    let q = query
        .get("q")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let cls_filter = query
        .get("class")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let cause_filter = query
        .get("cause")
        .map(|s| s.trim().to_string())
        .unwrap_or_default();
    let sort_key = query.get("sort").map(String::as_str).unwrap_or("rva");
    let desc = query.get("dir").is_some_and(|d| d == "desc");
    let offset = query
        .get("offset")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let limit = query
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);

    let mut rows: Vec<MergedFunctionRow> = shared
        .inner
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .merged_rows()
        .into_iter()
        .filter(|r| match filter {
            "all" | "" => true,
            "byte_exact_any" => r.status.is_byte_exact(),
            "not_byte_exact" => r.status.byte_match() == Some(false),
            "near_miss" => r.status == FinishStatus::NearMiss,
            "equiv_nonmatching" => r.status == FinishStatus::EquivNonmatching,
            "decompiled" => r.status == FinishStatus::Decompiled,
            "in_progress" => r.status == FinishStatus::InProgress,
            "failed_any" => matches!(r.status, FinishStatus::Failed | FinishStatus::BuildError),
            "mapped" => r.map_confidence.is_some(),
            "conf_confirmed" => r.map_confidence.as_deref() == Some("confirmed"),
            "conf_carried_over" => r.map_confidence.as_deref() == Some("carried_over"),
            "conf_ai_guess" => r.map_confidence.as_deref() == Some("ai_guess"),
            "conf_unmapped" => r.map_confidence.is_none(),
            other if other.starts_with("st_") => r.status.as_str() == &other[3..],
            _ => true,
        })
        .filter(|r| {
            if cls_filter.is_empty() {
                return true;
            }
            let c = r.class_name.as_deref().unwrap_or("(no class)");
            c == cls_filter
        })
        .filter(|r| {
            if cause_filter.is_empty() {
                return true;
            }
            r.diff_cause.as_deref() == Some(cause_filter.as_str())
        })
        .filter(|r| {
            if q.is_empty() {
                return true;
            }
            r.rva_hex.to_ascii_lowercase().contains(&q)
                || r.name.to_ascii_lowercase().contains(&q)
                || r.class_name
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                || r.diff_cause
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                || r.agent
                    .as_deref()
                    .is_some_and(|s| s.to_ascii_lowercase().contains(&q))
                || r.status.as_str().contains(&q)
        })
        .collect();

    rows.sort_by(|a, b| {
        let ord = match sort_key {
            "name" => a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()),
            "class" => a.class_name.cmp(&b.class_name),
            "map" => a.map_confidence.cmp(&b.map_confidence),
            "status" => a.status.as_str().cmp(b.status.as_str()),
            "byte_match" => a.byte_match.cmp(&b.byte_match),
            "size" => a.size_bytes.cmp(&b.size_bytes),
            "diff" => {
                let da = a.diff_insns.or(a.diff_bytes).unwrap_or(0);
                let db = b.diff_insns.or(b.diff_bytes).unwrap_or(0);
                da.cmp(&db)
            }
            "cause" => a.diff_cause.cmp(&b.diff_cause),
            _ => a.rva.cmp(&b.rva),
        };
        if desc {
            ord.reverse()
        } else {
            ord
        }
        .then_with(|| a.rva.cmp(&b.rva))
    });

    let total = rows.len();
    let page_rows: Vec<MergedFunctionRow> = rows.into_iter().skip(offset).take(limit).collect();
    serde_json::to_vec(&json!({
        "total": total,
        "offset": offset,
        "limit": limit,
        "rows": page_rows,
    }))
    .unwrap_or_else(|_| b"{}".to_vec())
}

fn handle_api_function_detail(shared: &SharedServer, rva: u32) -> (&'static str, Vec<u8>) {
    let (row_opt, timeline, build_id_opt, pe_seed_detail) = {
        let g = shared.inner.read().unwrap_or_else(|e| e.into_inner());
        let row_opt = g.merged_rows().into_iter().find(|r| r.rva == rva);
        let timeline: Vec<ProgressEvent> = g
            .timelines
            .get(&rva)
            .map(|dq| dq.iter().rev().cloned().collect())
            .unwrap_or_default();
        let build_id_opt = g.build_id.clone();
        let pe_seed_detail = g.pe_seed.as_ref().map(|seed| {
            (
                seed.edges_by_callee.get(&rva).cloned().unwrap_or_default(),
                seed.edges_by_caller.get(&rva).cloned().unwrap_or_default(),
                seed.vtable_slots.get(&rva).cloned().unwrap_or_default(),
            )
        });
        (row_opt, timeline, build_id_opt, pe_seed_detail)
    };

    let Some(row) = row_opt else {
        return ("404 Not Found", br#"{"error":"function not found"}"#.to_vec());
    };

    let (mut callers, mut callees, mut vtable_slots) =
        pe_seed_detail.unwrap_or_else(|| (Vec::new(), Vec::new(), Vec::new()));

    if let Some(db_path) = &shared.cfg.db {
        if let Ok(db) = CacheDb::open_readonly(db_path) {
            if let Ok(Some(CacheFunctionDetail {
                callers: c,
                callees: e,
                vtable_slots: v,
                ..
            })) = db.function_detail(rva, 40)
            {
                callers = c;
                callees = e;
                vtable_slots = v;
            }
        }
    }

    let mut notes: Vec<NoteRecord> = Vec::new();
    let mut map_history_len = 0usize;
    if let (Some(map_path), Some(bid)) = (&shared.cfg.map, &build_id_opt) {
        if let Ok(db) = MapDb::open_readonly(map_path) {
            if let Ok(Some(detail)) = db.show_by_build_anchor(bid, rva) {
                notes = detail.notes;
                map_history_len = detail.history.len();
            }
        }
    }

    let payload = json!({
        "rva": row.rva,
        "rva_hex": row.rva_hex,
        "va_hex": row.va_hex,
        "name": row.name,
        "class_name": row.class_name,
        "size_bytes": row.size_bytes,
        "insn_count": row.insn_count,
        "map_confidence": row.map_confidence,
        "map_agent": row.map_agent,
        "map_history_count": map_history_len,
        "status": row.status,
        "byte_match": row.byte_match,
        "diff_bytes": row.diff_bytes,
        "diff_insns": row.diff_insns,
        "diff_cause": row.diff_cause,
        "agent": row.agent,
        "tool": row.tool,
        "compiler": row.compiler,
        "elapsed_ms": row.elapsed_ms,
        "timeline": timeline,
        "notes": notes,
        "callers": callers,
        "callees": callees,
        "vtable_slots": vtable_slots,
    });
    (
        "200 OK",
        serde_json::to_vec(&payload).unwrap_or_else(|_| b"{}".to_vec()),
    )
}

fn handle_sse(mut stream: TcpStream, shared: &SharedServer) -> io::Result<()> {
    if shared.active_sse.fetch_add(1, Ordering::Relaxed) >= MAX_CONCURRENT_SSE {
        shared.active_sse.fetch_sub(1, Ordering::Relaxed);
        return write_http_response(
            &mut stream,
            "503 Service Unavailable",
            "text/plain; charset=utf-8",
            b"too many SSE clients",
        );
    }
    struct SseGuard<'a>(&'a AtomicUsize);
    impl Drop for SseGuard<'_> {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::Relaxed);
        }
    }
    let _guard = SseGuard(&shared.active_sse);

    let header = "HTTP/1.1 200 OK\r\n\
                  Content-Type: text/event-stream; charset=utf-8\r\n\
                  Cache-Control: no-cache\r\n\
                  Connection: keep-alive\r\n\
                  X-Accel-Buffering: no\r\n\r\n";
    stream.write_all(header.as_bytes())?;
    stream.flush()?;

    let mut last_rev = {
        let g = shared.inner.read().unwrap_or_else(|e| e.into_inner());
        let msg = json!({
            "revision": g.revision,
            "recent_rvas": g.recent_rvas,
        });
        write!(stream, "event: update\ndata: {msg}\n\n")?;
        stream.flush()?;
        g.revision
    };

    let (lock, cv) = &shared.notifier;
    while !shared.shutdown.load(Ordering::Relaxed) {
        let guard = match lock.lock() {
            Ok(g) => g,
            Err(_) => break,
        };
        let (guard, timeout_res) = match cv.wait_timeout(guard, Duration::from_secs(15)) {
            Ok(pair) => pair,
            Err(_) => break,
        };
        let cur_rev = *guard;
        drop(guard);
        if shared.shutdown.load(Ordering::Relaxed) {
            break;
        }
        if cur_rev != last_rev {
            last_rev = cur_rev;
            let recent_rvas = shared
                .inner
                .read()
                .map(|g| g.recent_rvas.clone())
                .unwrap_or_default();
            let msg = json!({
                "revision": cur_rev,
                "recent_rvas": recent_rvas,
            });
            if write!(stream, "event: update\ndata: {msg}\n\n").is_err() || stream.flush().is_err() {
                break;
            }
        } else if timeout_res.timed_out()
            && (stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err())
        {
            break;
        }
    }
    Ok(())
}

fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &[u8],
) -> io::Result<()> {
    let header = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()
}

fn pct_decode(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2])) {
                    out.push((hi << 4) | lo);
                    i += 3;
                } else {
                    out.push(bytes[i]);
                    i += 1;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn parse_query(raw: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for pair in raw.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        out.insert(pct_decode(k), pct_decode(v));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use db::{append_progress_event, MapConfidence, MapEntityKind, SetNameRequest};
    use std::sync::atomic::AtomicU64;

    static SEQ: AtomicU64 = AtomicU64::new(0);

    fn temp_dir(tag: &str) -> PathBuf {
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "callscope_server_{}_{}_{}",
            std::process::id(),
            id,
            tag
        ));
        let _ = fs::create_dir_all(&dir);
        dir
    }

    fn http_get(addr: SocketAddr, path: &str) -> (String, String) {
        let mut s = TcpStream::connect(addr).expect("connect");
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(s, "GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        s.flush().unwrap();
        let mut buf = String::new();
        s.read_to_string(&mut buf).unwrap();
        let (hdr, body) = buf.split_once("\r\n\r\n").unwrap();
        (hdr.to_string(), body.to_string())
    }

    #[test]
    fn live_server_streams_progress_map_updates_and_clean_safe_summary() {
        let dir = temp_dir("live");
        let map_path = dir.join("test.map.sqlite3");
        let prog_path = dir.join("progress.jsonl");
        let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

        let mut map = MapDb::init(&map_path, Some("synthetic")).unwrap();
        map.register_build("b1", sha, 0x1_4000_0000, 1, 0x8000)
            .unwrap();

        let seed = PeViewSeed {
            binary_name: "synthetic_view.dll".to_string(),
            image_base: 0x1_4000_0000,
            pe_sha256: Some(sha.to_string()),
            functions: vec![
                CacheFunctionCatalogRow {
                    primary_rva: 0x1000,
                    name: Some("Widget::Draw".to_string()),
                    display_name: "Widget::Draw".to_string(),
                    size_bytes: 96,
                    insn_count: 24,
                    is_thunk: false,
                    has_cold_chunks: false,
                    callers_count: 0,
                    callees_count: 1,
                    provenance: "pdata".to_string(),
                    class_name: Some("Widget".to_string()),
                },
                CacheFunctionCatalogRow {
                    primary_rva: 0x1100,
                    name: None,
                    display_name: "sub_1100".to_string(),
                    size_bytes: 32,
                    insn_count: 8,
                    is_thunk: false,
                    has_cold_chunks: false,
                    callers_count: 1,
                    callees_count: 0,
                    provenance: "pdata".to_string(),
                    class_name: None,
                },
            ],
            edges_by_caller: HashMap::new(),
            edges_by_callee: HashMap::new(),
            vtable_slots: HashMap::new(),
        };

        let cfg = LiveViewConfig {
            map: Some(map_path.clone()),
            progress: Some(prog_path.clone()),
            port: 0,
            poll_ms: 40,
            ..Default::default()
        };
        let srv = start_server(cfg, Some(seed)).expect("start server");
        let addr = srv.addr();

        let (hdr, html) = http_get(addr, "/");
        assert!(hdr.starts_with("HTTP/1.1 200 OK"));
        assert!(html.contains("LOCAL-ONLY"));
        assert!(html.contains("synthetic_view.dll"));

        let (_, ov0_s) = http_get(addr, "/api/overview");
        let ov0: serde_json::Value = serde_json::from_str(&ov0_s).unwrap();
        assert_eq!(ov0["total_functions"].as_u64(), Some(2));
        assert_eq!(ov0["status_counts"]["byte_exact"].as_u64(), Some(0));

        let read_sse_event = |stream: &mut TcpStream, mut carry: String| -> (String, String) {
            let mut buf = [0u8; 1024];
            loop {
                if let Some(pos) = carry.find("event: update") {
                    if let Some(end) = carry[pos..].find("\n\n") {
                        let frame = carry[pos..pos + end + 2].to_string();
                        let rest = carry[pos + end + 2..].to_string();
                        return (frame, rest);
                    }
                }
                let n = stream.read(&mut buf).unwrap();
                assert!(n > 0, "SSE closed before event: update ({carry:?})");
                carry.push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        };

        // Open SSE stream before appending an update.
        let mut sse = TcpStream::connect(addr).unwrap();
        sse.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        write!(
            sse,
            "GET /api/events HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n"
        )
        .unwrap();
        sse.flush().unwrap();
        let (init_frame, sse_carry) = read_sse_event(&mut sse, String::new());
        assert!(init_frame.contains("event: update"));

        // Append progress event and update WAL map.
        let mut ev = ProgressEvent::new(0x1000, FinishStatus::ByteExact);
        ev.diff_bytes = Some(0);
        ev.tool = Some("unit-test".to_string());
        append_progress_event(&prog_path, &ev).unwrap();
        map.set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("b1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x8000,
            rva: 0x1100,
            kind: MapEntityKind::Function,
            name: "Widget::Helper".to_string(),
            signature: None,
            confidence: MapConfidence::Confirmed,
            agent_id: "tester".to_string(),
            batch_id: "b1".to_string(),
            evidence_ref: "test".to_string(),
            force: false,
        })
        .unwrap();

        // Read SSE update notification.
        let (upd_frame, _sse_carry) = read_sse_event(&mut sse, sse_carry);
        assert!(upd_frame.contains("event: update"), "got: {upd_frame}");
        drop(sse);

        // Wait briefly if map WAL polled slightly after JSONL.
        let mut saw_map = false;
        for _ in 0..20 {
            let (_, fn_s) = http_get(addr, "/api/functions?filter=mapped");
            let fn_j: serde_json::Value = serde_json::from_str(&fn_s).unwrap();
            if fn_j["total"].as_u64() == Some(1) {
                saw_map = true;
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
        assert!(saw_map, "expected live map update to appear");

        let (_, det_s) = http_get(addr, "/api/function/0x1000");
        let det: serde_json::Value = serde_json::from_str(&det_s).unwrap();
        assert_eq!(det["status"].as_str(), Some("byte_exact"));
        assert_eq!(det["byte_match"].as_bool(), Some(true));
        assert_eq!(det["timeline"].as_array().unwrap().len(), 1);

        let (ss_hdr, ss_body) = http_get(addr, "/api/safe-summary");
        assert!(ss_hdr.starts_with("HTTP/1.1 200 OK"));
        assert_eq!(check_clean_room_leaks(&ss_body), Vec::<String>::new());
        let ss: serde_json::Value = serde_json::from_str(&ss_body).unwrap();
        assert_eq!(ss["byte_exact"].as_u64(), Some(1));
        assert_eq!(ss["mapped_confirmed"].as_u64(), Some(1));

        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    fn overview_of(addr: SocketAddr) -> serde_json::Value {
        serde_json::from_str(&http_get(addr, "/api/overview").1).unwrap()
    }

    /// Everything on the page that comes from results: the overview and every function row.
    /// The revision and the times rows were read are left out.
    fn page_state(addr: SocketAddr) -> (serde_json::Value, serde_json::Value) {
        let rows = serde_json::from_str(&http_get(addr, "/api/functions?limit=500").1).unwrap();
        normalized(overview_of(addr), rows)
    }

    fn normalized(
        mut ov: serde_json::Value,
        mut rows: serde_json::Value,
    ) -> (serde_json::Value, serde_json::Value) {
        ov.as_object_mut().unwrap().remove("revision");
        let mut list = rows["rows"].take();
        for r in list.as_array_mut().unwrap() {
            r.as_object_mut().unwrap().remove("updated_at_utc");
        }
        (ov, list)
    }

    fn wait_for(addr: SocketAddr, what: &str, ok: impl Fn(&serde_json::Value) -> bool) {
        for _ in 0..100 {
            if ok(&overview_of(addr)) {
                return;
            }
            thread::sleep(Duration::from_millis(30));
        }
        panic!("page never showed: {what}; last overview {}", overview_of(addr));
    }

    fn count(ov: &serde_json::Value, status: &str) -> u64 {
        ov["status_counts"][status].as_u64().unwrap()
    }

    fn log(path: &Path, rva: u32, status: FinishStatus) {
        append_progress_event(path, &ProgressEvent::new(rva, status)).unwrap();
    }

    fn watch_cfg(prog: &Path, c2: Option<&Path>) -> LiveViewConfig {
        LiveViewConfig {
            progress: Some(prog.to_path_buf()),
            c2_json: c2.map(Path::to_path_buf),
            port: 0,
            poll_ms: 25,
            ..Default::default()
        }
    }

    #[test]
    fn a_draft_or_failed_tool_does_not_erase_a_match_on_the_page() {
        let dir = temp_dir("draft");
        let prog = dir.join("p.jsonl");
        for rva in 1..=4 {
            log(&prog, rva, FinishStatus::ByteExact);
        }
        let srv = start_server(watch_cfg(&prog, None), None).unwrap();
        log(&prog, 1, FinishStatus::Decompiled);
        log(&prog, 2, FinishStatus::Failed);
        log(&prog, 9, FinishStatus::Failed);
        wait_for(srv.addr(), "7 events", |ov| ov["total_events"] == 7);
        let ov = overview_of(srv.addr());
        assert_eq!((count(&ov, "byte_exact"), count(&ov, "failed")), (4, 1));

        // The failed function was never compared, so it is not a miss.
        let (_, body) = http_get(srv.addr(), "/api/functions?filter=not_byte_exact");
        let list: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(list["total"], 0);
        assert_eq!(ov["classes"][0]["not_byte_exact"], 0);
        let (_, body) = http_get(srv.addr(), "/api/safe-summary");
        let safe: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(safe["byte_exact_rate_pct"], 100.0);

        // The draft is still in the function's history.
        let (_, body) = http_get(srv.addr(), "/api/function/0x1");
        let detail: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(detail["status"], "byte_exact");
        assert_eq!(detail["timeline"].as_array().unwrap().len(), 2);
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_restarted_reset_and_snapshot_pages_agree() {
        let dir = temp_dir("agree");
        let prog = dir.join("p.jsonl");
        let c2 = dir.join("c2.json");
        let write_c2 = |a: &str, b: &str| {
            fs::write(
                &c2,
                format!(r#"{{"1000":{{"size":16,"status":"{a}"}},"2000":{{"size":32,"status":"{b}"}}}}"#),
            )
            .unwrap();
        };
        write_c2("no match", "does not build");
        log(&prog, 0x1000, FinishStatus::NearMiss);
        log(&prog, 0x2000, FinishStatus::ByteExact);
        log(&prog, 0x3000, FinishStatus::ByteExact);

        let srv = start_server(watch_cfg(&prog, Some(&c2)), None).unwrap();
        // Results change in both files while the page is open.
        write_c2("match", "no match");
        wait_for(srv.addr(), "new c2 result", |ov| {
            count(ov, "byte_exact") == 2 && count(ov, "near_miss") == 1
        });
        log(&prog, 0x1000, FinishStatus::Decompiled);
        log(&prog, 0x4000, FinishStatus::NearMiss);
        wait_for(srv.addr(), "new log row", |ov| ov["total_functions"] == 4);
        let live = page_state(srv.addr());

        let again = start_server(watch_cfg(&prog, Some(&c2)), None).unwrap();
        assert_eq!(live, page_state(again.addr()), "after a restart");
        again.shutdown();

        let html = build_snapshot_html(&watch_cfg(&prog, Some(&c2)), None).unwrap();
        let (_, rest) = html
            .split_once("id=\"callscope-snapshot\" type=\"application/json\">")
            .unwrap();
        let snap: serde_json::Value =
            serde_json::from_str(rest.split_once("</script>").unwrap().0).unwrap();
        let rows = json!({ "rows": snap["functions"] });
        assert_eq!(live, normalized(snap["overview"].clone(), rows), "in a snapshot");

        // The log is replaced by a shorter one with a single row.
        fs::write(&prog, "").unwrap();
        wait_for(srv.addr(), "reset log", |ov| ov["total_functions"] == 2);
        let reset = page_state(srv.addr());
        let again = start_server(watch_cfg(&prog, Some(&c2)), None).unwrap();
        assert_eq!(reset, page_state(again.addr()), "after a log reset");
        again.shutdown();
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rows_removed_from_the_c2_file_leave_the_page() {
        let dir = temp_dir("removed");
        let prog = dir.join("p.jsonl");
        let c2 = dir.join("c2.json");
        fs::write(&c2, r#"{"1000":{"status":"match"},"2000":{"status":"match"}}"#).unwrap();
        let srv = start_server(watch_cfg(&prog, Some(&c2)), None).unwrap();
        let before = overview_of(srv.addr());
        assert_eq!(count(&before, "byte_exact"), 2);

        fs::write(&c2, r#"{"1000":{"status":"match"}}"#).unwrap();
        wait_for(srv.addr(), "one c2 row", |ov| count(ov, "byte_exact") == 1);
        let after = overview_of(srv.addr());
        assert_eq!(after["total_functions"], 1);
        assert!(after["revision"].as_u64() > before["revision"].as_u64(), "no update was sent");

        fs::remove_file(&c2).unwrap();
        wait_for(srv.addr(), "no c2 rows", |ov| ov["total_functions"] == 0);
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn safe_summary_shows_no_cause_text_from_outside() {
        let dir = temp_dir("causes");
        let prog = dir.join("p.jsonl");
        for (rva, cause) in [
            (1, "reg_alloc"),
            (2, "MyClass::Update in SomeGame.exe"),
            (3, "secretname"),
        ] {
            let mut ev = ProgressEvent::new(rva, FinishStatus::NearMiss);
            ev.diff_cause = Some(cause.to_string());
            append_progress_event(&prog, &ev).unwrap();
        }
        let srv = start_server(watch_cfg(&prog, None), None).unwrap();
        let (hdr, body) = http_get(srv.addr(), "/api/safe-summary");
        assert!(hdr.starts_with("HTTP/1.1 200 OK"));
        let safe: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(safe["by_cause"], json!({ "other": 2, "reg_alloc": 1 }));
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    fn map_with_builds(path: &Path, builds: &[(&str, char, &str)]) {
        let mut map = if path.exists() {
            MapDb::open_or_create(path).unwrap()
        } else {
            MapDb::init(path, Some("synthetic")).unwrap()
        };
        for (label, sha_char, name) in builds {
            map.set_name(&SetNameRequest {
                pe_sha256: sha_char.to_string().repeat(64),
                build_label: Some(label.to_string()),
                image_base: 0x1_4000_0000,
                timestamp: 1,
                size_of_image: 0x8000,
                rva: 0x1000,
                kind: MapEntityKind::Function,
                name: name.to_string(),
                signature: None,
                confidence: MapConfidence::Confirmed,
                agent_id: "t".to_string(),
                batch_id: "b".to_string(),
                evidence_ref: "t".to_string(),
                force: true,
            })
            .unwrap();
        }
    }

    #[test]
    fn names_are_never_taken_from_a_guessed_build() {
        let dir = temp_dir("builds");
        let map = dir.join("m.sqlite3");
        let cfg = LiveViewConfig {
            map: Some(map.clone()),
            port: 0,
            poll_ms: 25,
            ..Default::default()
        };
        // One build: no doubt. A second one added later does not take over the page.
        map_with_builds(&map, &[("v1", 'a', "Old::Name")]);
        let srv = start_server(cfg.clone(), None).unwrap();
        map_with_builds(&map, &[("v2", 'b', "New::Name")]);
        map_with_builds(&map, &[("v1", 'a', "Newer::Name")]);
        let shows = |name: &str| http_get(srv.addr(), "/api/functions").1.contains(name);
        for _ in 0..100 {
            if shows("Newer::Name") {
                break;
            }
            thread::sleep(Duration::from_millis(30));
        }
        assert!(shows("Newer::Name"), "updates of the shown build must still arrive");
        assert_eq!(overview_of(srv.addr())["build_label"], "v1");
        srv.shutdown();

        // Two builds and no program: refuse, and say what to do.
        let err = start_server(cfg.clone(), None).err().expect("must refuse to guess");
        assert!(err.contains("--pe"), "{err}");
        assert!(build_snapshot_html(&cfg, None).is_err());

        // Two builds and a known program: use that one.
        let seed = PeViewSeed {
            pe_sha256: Some("a".repeat(64)),
            ..Default::default()
        };
        let srv = start_server(cfg, Some(seed)).unwrap();
        assert_eq!(overview_of(srv.addr())["build_label"], "v1");
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_of_a_replaced_or_deleted_map_leave_the_page() {
        let dir = temp_dir("mapswap");
        let map = dir.join("m.sqlite3");
        map_with_builds(&map, &[("v1", 'a', "Old::Name")]);
        let cfg = LiveViewConfig {
            map: Some(map.clone()),
            port: 0,
            poll_ms: 25,
            ..Default::default()
        };
        let srv = start_server(cfg, None).unwrap();
        let remove_map = || {
            for suffix in ["", "-wal", "-shm"] {
                let file = dir.join(format!("m.sqlite3{suffix}"));
                for _ in 0..200 {
                    if !file.exists() || fs::remove_file(&file).is_ok() {
                        break;
                    }
                    thread::sleep(Duration::from_millis(5));
                }
            }
        };
        assert_eq!(overview_of(srv.addr())["map_counts"]["confirmed"], 1);
        remove_map();
        map_with_builds(&map, &[("v2", 'b', "New::Name")]);
        wait_for(srv.addr(), "the new map", |ov| ov["build_label"] == "v2");
        let (_, rows) = http_get(srv.addr(), "/api/functions");
        assert!(rows.contains("New::Name") && !rows.contains("Old::Name"), "{rows}");
        remove_map();
        wait_for(srv.addr(), "no names", |ov| ov["total_functions"] == 0);
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn a_c2_file_that_is_locked_while_written_is_read_afterwards() {
        use std::os::windows::fs::OpenOptionsExt as _;
        let dir = temp_dir("c2lock");
        let c2 = dir.join("c2.json");
        fs::write(&c2, r#"{"1000":{"status":"no match"}}"#).unwrap();
        let srv = start_server(watch_cfg(&dir.join("p.jsonl"), Some(&c2)), None).unwrap();
        let mut writer = fs::OpenOptions::new()
            .write(true)
            .truncate(true)
            .share_mode(0)
            .open(&c2)
            .unwrap();
        writer
            .write_all(br#"{"1000":{"status":"match"},"2000":{"status":"match"}}"#)
            .unwrap();
        writer.sync_all().unwrap();
        thread::sleep(Duration::from_millis(300));
        drop(writer);
        wait_for(srv.addr(), "both matches", |ov| count(ov, "byte_exact") == 2);
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_changed_size_in_a_doubled_c2_row_is_seen() {
        let dir = temp_dir("c2size");
        let c2 = dir.join("c2.json");
        let write_c2 = |size: u32| {
            fs::write(
                &c2,
                format!(
                    r#"[{{"va":"1000","size":{size},"status":"match"}},{{"va":"1000","status":"match"}}]"#
                ),
            )
            .unwrap();
        };
        write_c2(10);
        let srv = start_server(watch_cfg(&dir.join("p.jsonl"), Some(&c2)), None).unwrap();
        assert_eq!(overview_of(srv.addr())["total_bytes"], 10);
        write_c2(999);
        wait_for(srv.addr(), "the new size", |ov| ov["total_bytes"] == 999);
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Send raw bytes and return the status line, or an empty string if nothing came back.
    fn raw_status(addr: SocketAddr, request: &[u8]) -> String {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(8))).unwrap();
        let _ = s.write_all(request);
        let mut buf = Vec::new();
        let _ = s.read_to_end(&mut buf);
        String::from_utf8_lossy(&buf)
            .lines()
            .next()
            .unwrap_or("")
            .to_string()
    }

    #[test]
    fn requests_meant_for_another_site_are_refused() {
        let dir = temp_dir("host");
        let srv = start_server(watch_cfg(&dir.join("p.jsonl"), None), None).unwrap();
        let ask = |headers: &str| {
            raw_status(
                srv.addr(),
                format!("GET /api/overview HTTP/1.1\r\n{headers}\r\n").as_bytes(),
            )
        };
        for good in [
            "Host: 127.0.0.1:7842\r\n",
            "host: LOCALHOST\r\n",
            "Host: [::1]:7842\r\n",
        ] {
            assert!(ask(good).contains("200"), "{good:?}: {}", ask(good));
        }
        for bad in [
            "Host: evil.example:7842\r\n",
            "Host: 127.0.0.1.evil.example\r\n",
            "Host: localhost.evil.example\r\n",
            "Host: 192.168.1.20:7842\r\n",
            "Host: 127.0.0.1:x\r\n",
            "Host: 127.0.0.1\r\nHost: evil.example\r\n",
            "Host:\r\n",
            "Accept: */*\r\n",
        ] {
            assert!(ask(bad).contains("403"), "{bad:?}: {}", ask(bad));
        }
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_public_bind_address_is_refused_by_default() {
        let dir = temp_dir("bind");
        let mut cfg = watch_cfg(&dir.join("p.jsonl"), None);
        cfg.bind = "0.0.0.0".to_string();
        let err = start_server(cfg, None).err().expect("must be refused");
        assert!(err.contains("--allow-lan"), "{err}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_and_slow_requests_are_cut_off() {
        let dir = temp_dir("limits");
        let srv = start_server(watch_cfg(&dir.join("p.jsonl"), None), None).unwrap();
        let addr = srv.addr();
        let big = format!("GET /{} HTTP/1.1\r\nHost: localhost\r\n\r\n", "a".repeat(40_000));
        let status = raw_status(addr, big.as_bytes());
        assert!(status.contains("431"), "{status:?}");

        // A client that keeps sending a little does not get more time.
        let mut slow = TcpStream::connect(addr).unwrap();
        slow.write_all(b"GET / HTTP/1.1\r\n").unwrap();
        let start = std::time::Instant::now();
        while start.elapsed() < Duration::from_secs(12) {
            if slow.write_all(b"X: y\r\n").is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(250));
        }
        assert!(start.elapsed() < Duration::from_secs(8), "slow client was never cut off");
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn allow_lan_shows_the_real_address_instead_of_local_only() {
        let dir = temp_dir("lan");
        let mut cfg = watch_cfg(&dir.join("p.jsonl"), None);
        cfg.bind = "0.0.0.0".to_string();
        cfg.allow_lan = true;
        let srv = start_server(cfg, None).unwrap();
        let addr = SocketAddr::from(([127, 0, 0, 1], srv.addr().port()));
        let (_, html) = http_get(addr, "/");
        assert!(!html.contains("LOCAL-ONLY"));
        assert!(html.contains(&format!("[NETWORK · 0.0.0.0:{}]", srv.addr().port())));
        let ask = |host: &str| {
            raw_status(addr, format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n").as_bytes())
        };
        assert!(ask("192.168.1.20:7842").contains("200"));
        assert!(ask("evil.example").contains("403"));
        srv.shutdown();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn earlier_names_do_not_beat_names_from_the_program() {
        let row = |rva, name: Option<&str>| CacheFunctionCatalogRow {
            primary_rva: rva,
            name: name.map(str::to_string),
            display_name: name.map_or_else(|| format!("sub_{rva:x}"), str::to_string),
            size_bytes: 16,
            insn_count: 4,
            is_thunk: false,
            has_cold_chunks: false,
            callers_count: 0,
            callees_count: 0,
            provenance: "pdata".to_string(),
            class_name: None,
        };
        let seed = PeViewSeed {
            binary_name: "x.dll".to_string(),
            functions: vec![row(1, Some("Program::Name")), row(2, None)],
            ..Default::default()
        };
        let (mut state, _, _) =
            InnerState::from_sources(&LiveViewConfig::default(), Some(seed)).unwrap();
        for rva in [1, 2, 3] {
            let mut named = ProgressEvent::new(rva, FinishStatus::NearMiss);
            named.name = Some("Logged::Name".to_string());
            named.size_bytes = Some(99);
            state.record_event(named);
            state.record_event(ProgressEvent::new(rva, FinishStatus::ByteExact));
        }
        let rows: Vec<_> = state
            .merged_rows()
            .into_iter()
            .map(|r| (r.name, r.size_bytes))
            .collect();
        let expected = [("Program::Name", 16), ("Logged::Name", 16), ("Logged::Name", 99)];
        assert_eq!(rows, expected.map(|(n, s)| (n.to_string(), s)));
    }
}
