//! Machine-local discovery metadata and verification receipts. Never part of a map export.
use super::*;
use serde::Deserialize;
use serde_json::{json, Value};

pub(super) const EXTENSION: &str = "
CREATE TABLE functions(
    task TEXT PRIMARY KEY REFERENCES tasks(task),
    sha256 TEXT NOT NULL, rva INTEGER NOT NULL, size INTEGER NOT NULL,
    name TEXT, origin TEXT NOT NULL, UNIQUE(sha256,rva)
);
CREATE TABLE checks(
    id INTEGER PRIMARY KEY, task TEXT NOT NULL REFERENCES tasks(task),
    token INTEGER NOT NULL, at INTEGER NOT NULL, status TEXT NOT NULL,
    source_sha256 TEXT NOT NULL, compiler TEXT NOT NULL, diffs INTEGER, receipt TEXT NOT NULL
);
CREATE INDEX latest_check ON checks(task,token,id DESC);
CREATE INDEX task_events ON events(task,id DESC);
CREATE INDEX by_owner ON tasks(owner);
";

pub(super) const REVIEWS: &str = "
CREATE TABLE replays(
    id INTEGER PRIMARY KEY, check_id INTEGER NOT NULL REFERENCES checks(id),
    at INTEGER NOT NULL, reviewer TEXT NOT NULL, status TEXT NOT NULL,
    receipt TEXT NOT NULL
);
CREATE INDEX latest_replay ON replays(check_id,id DESC);
";

const WORK_KEEP: &str = "
CREATE TABLE IF NOT EXISTS work_keep(
    task TEXT PRIMARY KEY,
    order_d INTEGER NOT NULL,
    size_d INTEGER NOT NULL,
    slots_d INTEGER NOT NULL,
    regs_local_d INTEGER NOT NULL,
    regs_eval_d INTEGER NOT NULL,
    bytes_d INTEGER NOT NULL,
    exact INTEGER NOT NULL CHECK(exact IN (0,1)),
    source_sha256 TEXT,
    evidence TEXT,
    agent TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
";

/// Only an explicit upgrade can add tables to an existing queue. Names alone
/// cannot distinguish a complete queue from a partial or altered schema.
fn validate_upgrade_schema(db: &Connection, version: i64) -> Result<(), DbError> {
    fn definitions(conn: &Connection) -> rusqlite::Result<Vec<String>> {
        let mut stmt = conn.prepare(
            "SELECT sql FROM sqlite_schema
             WHERE sql IS NOT NULL AND NOT (type='table' AND name='work_keep')
             ORDER BY type,name",
        )?;
        let rows = stmt.query_map([], |row| {
            // Preserve token boundaries when comparing DDL from different hosts.
            let sql: String = row.get(0)?;
            Ok(sql.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
        })?;
        rows.collect()
    }

    let reference = Connection::open_in_memory()?;
    reference.execute_batch(SCHEMA)?;
    if version >= 2 {
        reference.execute_batch(EXTENSION)?;
    }
    if version == 3 {
        reference.execute_batch(REVIEWS)?;
    }
    if definitions(db)? != definitions(&reference)? {
        return Err(error("incomplete or altered work queue schema, upgrade refused"));
    }
    Ok(())
}

/// Upgrade a backup copy under the same IMMEDIATE transaction as validation.
/// Manual tasks and events stay in place, without inferred catalog rows, checks
/// or review credit. Version 3 fences older writers after the commit.
pub fn upgrade_queue(path: &Path, agent: &str, guard: &MemoryGuard) -> Result<Value, DbError> {
    if !identifier(agent) { return Err(error("invalid agent")); }
    with_queue(path, false, false, Some(guard), |db, _, version| {
        validate_upgrade_schema(db, version)?;
        if version == 1 {
            db.execute_batch(EXTENSION)?;
        }
        if version < 3 {
            db.execute_batch(REVIEWS)?;
            db.pragma_update(None, "user_version", 3)?;
        }
        Ok(json!({"op":"upgrade","previous_version":version,"queue_version":3,
                  "changed":version < 3,"agent":agent.to_ascii_lowercase()}))
    })
}

pub(super) fn require_replay(db: &Connection, version: i64, id: i64, agent: &str) -> Result<(),DbError> {
    if version != 3 {
        return Err(error("recorded replays require a v3 queue. Back up the queue and use work upgrade on a copy"));
    }
    let eligible: bool = db.query_row(
        "SELECT status='exact' AND reviewer=?2 FROM replays WHERE check_id=?1 ORDER BY id DESC LIMIT 1",
        params![id,agent], |row| row.get(0),
    ).optional()?.unwrap_or(false);
    if !eligible {
        return Err(error("the accepting reviewer must run the latest successful work replay --record"));
    }
    Ok(())
}

#[derive(Debug, Serialize, PartialEq, Eq)]
pub struct Function {
    pub sha256: String,
    pub rva: u32,
    pub size: u32,
    pub name: Option<String>,
    pub origin: String,
}

fn hex(s: &str, count: usize) -> bool {
    s.len() == count && s.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

impl Function {
    pub fn key(&self) -> String {
        format!("fn.{}.{:08x}", self.sha256, self.rva)
    }

    pub fn is_key(value: &str) -> bool {
        value.strip_prefix("fn.").and_then(|s| s.split_once('.'))
            .is_some_and(|(a, b)| hex(a, 64) && hex(b, 8))
    }
}

pub(super) fn read_function(row: &rusqlite::Row<'_>) -> rusqlite::Result<Function> {
    Ok(Function { sha256: row.get(0)?, rva: row.get(1)?, size: row.get(2)?,
        name: row.get(3)?, origin: row.get(4)? })
}

fn catalog(version: i64) -> Result<(), DbError> {
    if matches!(version, 2 | 3) { Ok(()) } else {
        Err(error("discovery and verification require a catalog. Back up the queue and use work upgrade on a copy"))
    }
}

/// Publish one bounded batch atomically. Repeating discovery never changes a lease.
pub fn seed_functions(path: &Path, agent: &str, rows: &[Function], guard: &MemoryGuard) -> Result<usize, DbError> {
    if !identifier(agent) { return Err(error("invalid agent")); }
    if rows.is_empty() { return Ok(0); }
    let agent = agent.to_ascii_lowercase();
    with_queue(path, false, true, Some(guard), |db, now, version| {
        catalog(version)?;
        let mut inserted = 0;
        let mut find = db.prepare("SELECT sha256,rva,size,name,origin FROM functions WHERE task=?")?;
        let mut add = db.prepare("INSERT INTO functions(task,sha256,rva,size,name,origin) VALUES(?,?,?,?,?,?)")?;
        let mut task = db.prepare("INSERT INTO tasks(task,brief,status) VALUES(?,?,'ready')")?;
        let mut event = db.prepare("INSERT INTO events(task,action,agent,at) VALUES(?,'discover',?,?)")?;
        for (i, f) in rows.iter().enumerate() {
            if i % 256 == 0 { guard.check("seeding discovered tasks")?; }
            if !hex(&f.sha256, 64) || f.size == 0 || f.rva.checked_add(f.size).is_none()
                || !identifier(&f.origin) || f.name.as_ref().is_some_and(|s| !text(s, 1024))
            {
                return Err(error("invalid discovered metadata"));
            }
            let key = f.key();
            if let Some(old) = find.query_row([&key], read_function).optional()? {
                if old != *f { return Err(error("conflicting discovery for an existing function")); }
                continue;
            }
            task.execute(params![key, format!("Review a {} byte function", f.size)])?;
            add.execute(params![key, f.sha256, f.rva, f.size, f.name, f.origin])?;
            event.execute(params![key, agent, now])?;
            inserted += 1;
        }
        Ok(inserted)
    })
}

fn owned(db: &Connection, now: i64, task: &str, agent: &str, token: i64) -> Result<Function, DbError> {
    let t = db.query_row(SELECT_TASKS, params![now,task], read_task)?;
    require_owner(&t, token, &agent.to_ascii_lowercase())?;
    let f = db.query_row("SELECT sha256,rva,size,name,origin FROM functions WHERE task=?",
        [task], read_function).optional()?.ok_or_else(|| error("verification requires a discovered function"))?;
    if f.key() != task { return Err(error("inconsistent function identity")); }
    Ok(f)
}

/// Validate ownership before doing expensive work. The write transaction checks it again.
pub fn verification_target(path: &Path, task: &str, agent: &str, token: i64, guard: &MemoryGuard)
    -> Result<Function, DbError>
{
    with_queue(path, true, false, Some(guard), |db, now, version| {
        catalog(version)?;
        owned(db, now, task, agent, token)
    })
}

/// Keep failed attempts accessible even after a task is returned and reassigned.
pub fn checks(path: &Path, key: &str, guard: &MemoryGuard) -> Result<Value,DbError> {
    with_queue(path, true, false, Some(guard), |db, _, version| {
        catalog(version)?;
        let mut stmt=db.prepare("SELECT id,task,token,at,status,source_sha256,compiler,diffs,receipt
            FROM checks WHERE task=? ORDER BY id DESC LIMIT 100")?;
        let checks=values(&mut stmt,[key])?;
        let replays=if version==3 {
            let mut stmt=db.prepare("SELECT r.id,r.check_id,c.task,c.token,r.at,r.reviewer,r.status,r.receipt
                FROM replays r JOIN checks c ON c.id=r.check_id WHERE c.task=? ORDER BY r.id DESC LIMIT 100")?;
            values(&mut stmt,[key])?
        } else { vec![] };
        Ok(json!({"checks":checks,"replays":replays,"queue_version":version}))
    })
}

/// A reviewer can reproduce a submitted check without owning or changing the lease.
pub fn replay_target(
    path: &Path, task: &str, reviewer: &str, token: i64, guard: &MemoryGuard,
) -> Result<(Function, Value), DbError> {
    review_input(path,task,reviewer,token,guard,false)
}

pub fn replay_target_for_recording(
    path: &Path, task: &str, reviewer: &str, token: i64, guard: &MemoryGuard,
) -> Result<(Function, Value), DbError> {
    review_input(path,task,reviewer,token,guard,true)
}

fn review_input(
    path: &Path, task: &str, reviewer: &str, token: i64, guard: &MemoryGuard, record: bool,
) -> Result<(Function, Value), DbError> {
    with_queue(path, true, false, Some(guard), |db, now, version| {
        catalog(version)?;
        let t = db.query_row(SELECT_TASKS, params![now, task], read_task)?;
        require_token(&t, token)?;
        if record && (version != 3 || t.status != "submitted") {
            return Err(error("recording requires a pending submission on a v3 queue"));
        }
        if !identifier(reviewer) || !matches!(t.status.as_str(), "submitted" | "accepted")
            || t.owner.as_ref().is_none_or(|s| s.eq_ignore_ascii_case(reviewer))
        {
            return Err(error("replay requires a different reviewer and a submitted or accepted task"));
        }
        let f = db.query_row("SELECT sha256,rva,size,name,origin FROM functions WHERE task=?",
            [task], read_function)?;
        let raw: Option<String> = db.query_row(
            "SELECT receipt FROM checks WHERE task=? AND token=? ORDER BY id DESC LIMIT 1",
            params![task, token], |r| r.get(0),
        ).optional()?;
        let receipt: Value = raw.and_then(|v| serde_json::from_str(&v).ok())
            .ok_or_else(|| error("no receipt for this assignment"))?;
        if f.key() != task || receipt["task"] != task || receipt["token"] != token
            || receipt["function"] != json!(f) || receipt["result"]["status"] != "exact"
        {
            return Err(error("an exact receipt for this function and token is required"));
        }
        Ok((f, receipt))
    })
}

/// Fence any in-flight replay if the submission was returned or accepted.
/// A completed negative check supersedes earlier successes on this assignment.
pub fn record_replay(
    path: &Path, reviewer: &str, submitted: &Value, replay: &Value, guard: &MemoryGuard,
) -> Result<i64, DbError> {
    let task = submitted["task"].as_str().ok_or_else(|| error("missing task"))?;
    let token = submitted["token"].as_i64().ok_or_else(|| error("missing assignment"))?;
    let reviewer = reviewer.to_ascii_lowercase();
    if !identifier(&reviewer) || !replay["agent"].as_str().is_some_and(|a| a.eq_ignore_ascii_case(&reviewer)) {
        return Err(error("replay reviewer does not match"));
    }
    let result = &replay["result"];
    let status = result["status"].as_str().unwrap_or("");
    let mut expected = submitted.clone();
    expected["agent"] = replay["agent"].clone();
    expected["result"] = result.clone();
    let raw = replay.to_string();
    if &expected != replay || raw.len() > 16384 || submitted["schema"] != "callscope.check.v1"
        || submitted["result"]["status"] != "exact"
        || !matches!(status, "exact" | "mismatch" | "unverified")
        || (status == "exact" && (result["checker"] != "x64check.compare"
            || result["diagnostics"] != 0 || !result["relocations"].is_u64()
            || result["relocations"] != submitted["result"]["relocations"]
            || !hex(result["object_sha256"].as_str().unwrap_or(""), 64)))
    {
        return Err(error("invalid independent replay evidence"));
    }
    with_queue(path, false, false, Some(guard), |db, now, version| {
        if version != 3 {
            return Err(error("recorded replays require a v3 queue. Back up the queue and use work upgrade on a copy"));
        }
        let t = db.query_row(SELECT_TASKS, params![now, task], read_task)?;
        require_token(&t, token)?;
        if t.status != "submitted" || t.owner.as_deref().is_none_or(|owner| {
            owner == reviewer || !submitted["agent"].as_str().is_some_and(|a| owner.eq_ignore_ascii_case(a))
        }) {
            return Err(error("recording requires a pending submission by another agent"));
        }
        let (id, prior): (i64,String) = db.query_row(
            "SELECT id,receipt FROM checks WHERE task=? AND token=? AND status='exact' AND source_sha256=?
             AND id=(SELECT max(id) FROM checks WHERE task=?1 AND token=?2)",
            params![task, token, submitted["source_sha256"].as_str()], |row| Ok((row.get(0)?,row.get(1)?)),
        ).optional()?.ok_or_else(||error("no current exact check for this assignment"))?;
        if serde_json::from_str::<Value>(&prior).ok().as_ref() != Some(submitted) {
            return Err(error("submission changed during replay"));
        }
        db.execute("INSERT INTO replays(check_id,at,reviewer,status,receipt) VALUES(?,?,?,?,?)",
            params![id,now,reviewer,status,raw])?;
        let replay_id=db.last_insert_rowid();
        db.execute("INSERT INTO events(task,action,agent,at,token,note) VALUES(?,'replay',?,?,?,?)",
            params![task,reviewer,now,token,status])?;
        Ok(replay_id)
    })
}

pub struct Check<'a> {
    pub function: &'a Function,
    pub agent: &'a str,
    pub token: i64,
    pub source_sha256: &'a str,
    pub compiler: &'a str,
    pub status: &'a str,
    pub diffs: Option<u32>,
    pub receipt: &'a Value,
}

pub fn record_check(path: &Path, c: Check<'_>, guard: &MemoryGuard) -> Result<(), DbError> {
    record_check_id(path, c, guard).map(|_| ())
}

pub fn record_check_id(path: &Path, c: Check<'_>, guard: &MemoryGuard) -> Result<i64, DbError> {
    let key = c.function.key();
    with_queue(path, false, false, Some(guard), |db, now, version| {
        catalog(version)?;
        if owned(db, now, &key, c.agent, c.token)? != *c.function
            || !hex(c.source_sha256, 64) || !text(c.compiler, 256)
            || !matches!(c.status, "exact" | "mismatch" | "unverified")
            || (c.status == "exact" && c.diffs != Some(0))
        { return Err(error("inconsistent check result")); }
        let receipt = c.receipt.to_string();
        if receipt.len() > 16384 { return Err(error("check receipt too large")); }
        db.execute("INSERT INTO checks(task,token,at,status,source_sha256,compiler,diffs,receipt)
                    VALUES(?,?,?,?,?,?,?,?)",
            params![key, c.token, now, c.status, c.source_sha256, c.compiler, c.diffs, receipt])?;
        let id = db.last_insert_rowid();
        db.execute("INSERT INTO events(task,action,agent,at,token,note) VALUES(?,'verify',?,?,?,?)",
            params![key, c.agent.to_ascii_lowercase(), now, c.token, c.status])?;
        Ok(id)
    })
}

/// Find a prior non-exact check with the exact same source, toolchain, checker and flags.
/// Never returns an `exact` hit so correctness is never inferred from a cache entry.
#[allow(clippy::too_many_arguments)]
pub fn find_duplicate_request(
    path: &Path,
    task: &str,
    source_sha256: &str,
    compiler_sha256: &str,
    backend_sha256: Option<&str>,
    checker_sha256: &str,
    adapter_sha256: &str,
    flags: &[&str],
    guard: &MemoryGuard,
) -> Result<Option<(i64, String)>, DbError> {
    with_queue(path, true, false, Some(guard), |db, _, version| {
        catalog(version)?;
        let mut stmt = db.prepare(
            "SELECT id, status, receipt FROM checks
             WHERE task=?1 AND source_sha256=?2 AND status<>'exact'
             ORDER BY id DESC LIMIT 50",
        )?;
        let mut rows = stmt.query(params![task, source_sha256])?;
        let want_backend = json!(backend_sha256);
        let want_flags = json!(flags);
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let status: String = r.get(1)?;
            let raw: String = r.get(2)?;
            if let Ok(rec) = serde_json::from_str::<Value>(&raw) {
                if rec["compiler_sha256"] == compiler_sha256
                    && rec["backend_sha256"] == want_backend
                    && rec["checker_sha256"] == checker_sha256
                    && rec["adapter_sha256"] == adapter_sha256
                    && rec["flags"] == want_flags
                {
                    return Ok(Some((id, status)));
                }
            }
        }
        Ok(None)
    })
}

/// Find an earlier check for the same task that compiled to identical machine output bytes.
pub fn find_duplicate_compiled(
    path: &Path,
    task: &str,
    compiled_sha256: &str,
    exclude_id: i64,
    guard: &MemoryGuard,
) -> Result<Option<(i64, String, String)>, DbError> {
    with_queue(path, true, false, Some(guard), |db, _, version| {
        catalog(version)?;
        let mut stmt = db.prepare(
            "SELECT id, status, source_sha256, receipt FROM checks
             WHERE task=?1 AND id<>?2 ORDER BY id DESC LIMIT 200",
        )?;
        let mut rows = stmt.query(params![task, exclude_id])?;
        while let Some(r) = rows.next()? {
            let id: i64 = r.get(0)?;
            let status: String = r.get(1)?;
            let src_sha: String = r.get(2)?;
            let raw: String = r.get(3)?;
            if let Ok(rec) = serde_json::from_str::<Value>(&raw) {
                if rec["result"]["compiled_sha256"].as_str() == Some(compiled_sha256) {
                    return Ok(Some((id, status, src_sha)));
                }
            }
        }
        Ok(None)
    })
}

/// Lexicographic distance tuple stored in the queue's optional `work_keep` table.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct WorkDistance {
    pub order: u32,
    pub size: u32,
    pub slots: u32,
    pub regs_local: u32,
    pub regs_eval: u32,
    pub bytes: u32,
}

impl WorkDistance {
    pub const ZERO: Self = Self {
        order: 0,
        size: 0,
        slots: 0,
        regs_local: 0,
        regs_eval: 0,
        bytes: 0,
    };

    pub fn is_exact(&self) -> bool {
        *self == Self::ZERO
    }

    pub fn display_line(&self) -> String {
        format!(
            "DISTANCE order={} size={} slots={} regs_local={} regs_eval={} bytes={}",
            self.order, self.size, self.slots, self.regs_local, self.regs_eval, self.bytes
        )
    }
}

impl std::fmt::Display for WorkDistance {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "DISTANCE order={} size={} slots={} regs_local={} regs_eval={} bytes={}",
            self.order, self.size, self.slots, self.regs_local, self.regs_eval, self.bytes
        )
    }
}

/// Decision produced by the keep ratchet when evaluating a candidate distance.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeepDecision {
    KeptExact,
    KeptCloser,
    KeptFirst,
    RefusedAlreadyExact,
    RefusedNotCloser,
}

impl KeepDecision {
    pub fn kept(self) -> bool {
        matches!(self, Self::KeptExact | Self::KeptCloser | Self::KeptFirst)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::KeptExact => "kept_exact",
            Self::KeptCloser => "kept_closer",
            Self::KeptFirst => "kept_first",
            Self::RefusedAlreadyExact => "refused_already_exact",
            Self::RefusedNotCloser => "refused_not_closer",
        }
    }
}

/// Structured result of recording or evaluating a keep candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepOutcome {
    pub task: String,
    pub decision: KeepDecision,
    pub kept: bool,
    pub old_distance: Option<WorkDistance>,
    pub new_distance: WorkDistance,
    pub old_exact: bool,
    pub new_exact: bool,
    pub old_line: Option<String>,
    pub new_line: String,
}

/// One kept non-exact task returned by [`score_open_keeps`] or [`get_keep_state`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KeepScoreEntry {
    pub task: String,
    pub distance: WorkDistance,
    pub display: String,
    pub source_sha256: Option<String>,
    pub evidence: Option<String>,
    pub agent: String,
    pub updated_at: i64,
}

/// Pure ratchet evaluation helper (never overwrites an existing `exact` entry).
pub fn evaluate_keep(
    old_distance: Option<WorkDistance>,
    old_exact: bool,
    new_distance: WorkDistance,
) -> KeepDecision {
    if old_exact {
        return KeepDecision::RefusedAlreadyExact;
    }
    if new_distance.is_exact() {
        return KeepDecision::KeptExact;
    }
    match old_distance {
        None => KeepDecision::KeptFirst,
        Some(old) if new_distance < old => KeepDecision::KeptCloser,
        Some(_) => KeepDecision::RefusedNotCloser,
    }
}

fn read_keep_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<(KeepScoreEntry, bool)> {
    let distance = WorkDistance {
        order: row.get(1)?,
        size: row.get(2)?,
        slots: row.get(3)?,
        regs_local: row.get(4)?,
        regs_eval: row.get(5)?,
        bytes: row.get(6)?,
    };
    let exact: i64 = row.get(7)?;
    let display = distance.display_line();
    Ok((
        KeepScoreEntry {
            task: row.get(0)?,
            distance,
            display,
            source_sha256: row.get(8)?,
            evidence: row.get(9)?,
            agent: row.get(10)?,
            updated_at: row.get(11)?,
        },
        exact != 0,
    ))
}

fn has_work_keep_table(db: &Connection) -> Result<bool, DbError> {
    let exists: bool = db.query_row(
        "SELECT EXISTS(SELECT 1 FROM sqlite_schema WHERE type='table' AND name='work_keep')",
        [],
        |r| r.get(0),
    )?;
    Ok(exists)
}

fn task_is_accepted_exact(db: &Connection, now: i64, version: i64, task: &str) -> Result<bool, DbError> {
    if version != 3 {
        return Ok(false);
    }
    let exact: bool = db
        .query_row(
            &format!("{STATE} SELECT coalesce(max(exact), 0) = 1 FROM state WHERE task = ?2"),
            params![now, task],
            |r| r.get(0),
        )
        .optional()?
        .unwrap_or(false);
    Ok(exact)
}

/// Evaluate and persist a candidate distance inside the queue DB's optional `work_keep` table.
///
/// Creates `work_keep` lazily if absent without altering existing queue tables or `user_version`.
/// Never overwrites a task already marked `exact` in `work_keep` or accepted exact in the queue.
pub fn record_keep_candidate(
    path: &Path,
    task: &str,
    agent: &str,
    new_distance: WorkDistance,
    source_sha256: Option<&str>,
    evidence: Option<&str>,
    guard: Option<&MemoryGuard>,
) -> Result<KeepOutcome, DbError> {
    if !identifier(task) {
        return Err(error("invalid --task identifier"));
    }
    let actor = agent.to_ascii_lowercase();
    if !identifier(&actor) {
        return Err(error("a valid --agent identifier is required"));
    }
    if let Some(sha) = source_sha256 {
        if !hex(sha, 64) {
            return Err(error("source_sha256 must be 64 lowercase hex characters"));
        }
    }
    if let Some(ev) = evidence {
        if !text(ev, 1024) {
            return Err(error("evidence must be one line of 1 to 1024 bytes"));
        }
    }
    with_queue(path, false, false, guard, |db, now, version| {
        db.execute_batch(WORK_KEEP)?;
        let prior = db
            .query_row(
                "SELECT task, order_d, size_d, slots_d, regs_local_d, regs_eval_d, bytes_d,
                        exact, source_sha256, evidence, agent, updated_at
                 FROM work_keep WHERE task=?1",
                [task],
                read_keep_entry,
            )
            .optional()?;
        let (old_distance, mut old_exact) = match &prior {
            Some((entry, is_exact)) => (Some(entry.distance), *is_exact),
            None => (None, false),
        };
        if !old_exact && task_is_accepted_exact(db, now, version, task)? {
            old_exact = true;
        }
        let decision = evaluate_keep(old_distance, old_exact, new_distance);
        let kept = decision.kept();
        let new_exact = if kept { new_distance.is_exact() } else { old_exact };
        if kept {
            db.execute(
                "INSERT INTO work_keep(
                    task, order_d, size_d, slots_d, regs_local_d, regs_eval_d, bytes_d,
                    exact, source_sha256, evidence, agent, updated_at
                 ) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)
                 ON CONFLICT(task) DO UPDATE SET
                    order_d=excluded.order_d,
                    size_d=excluded.size_d,
                    slots_d=excluded.slots_d,
                    regs_local_d=excluded.regs_local_d,
                    regs_eval_d=excluded.regs_eval_d,
                    bytes_d=excluded.bytes_d,
                    exact=excluded.exact,
                    source_sha256=excluded.source_sha256,
                    evidence=excluded.evidence,
                    agent=excluded.agent,
                    updated_at=excluded.updated_at",
                params![
                    task,
                    new_distance.order,
                    new_distance.size,
                    new_distance.slots,
                    new_distance.regs_local,
                    new_distance.regs_eval,
                    new_distance.bytes,
                    i64::from(new_exact),
                    source_sha256,
                    evidence,
                    actor,
                    now,
                ],
            )?;
        }
        Ok(KeepOutcome {
            task: task.to_owned(),
            decision,
            kept,
            old_distance,
            new_distance,
            old_exact,
            new_exact,
            old_line: old_distance.map(|d| d.display_line()),
            new_line: new_distance.display_line(),
        })
    })
}

/// Inspect the stored keep entry for a single task (read-only; returns `None` if absent).
pub fn get_keep_state(
    path: &Path,
    task: &str,
    guard: Option<&MemoryGuard>,
) -> Result<Option<KeepScoreEntry>, DbError> {
    if !identifier(task) {
        return Err(error("invalid --task identifier"));
    }
    with_queue(path, true, false, guard, |db, _, _| {
        if !has_work_keep_table(db)? {
            return Ok(None);
        }
        let row = db
            .query_row(
                "SELECT task, order_d, size_d, slots_d, regs_local_d, regs_eval_d, bytes_d,
                        exact, source_sha256, evidence, agent, updated_at
                 FROM work_keep WHERE task=?1",
                [task],
                read_keep_entry,
            )
            .optional()?;
        Ok(row.map(|(entry, _)| entry))
    })
}

/// Return kept non-exact tasks sorted nearest-first by [`WorkDistance`].
pub fn score_open_keeps(
    path: &Path,
    limit: Option<usize>,
    guard: Option<&MemoryGuard>,
) -> Result<Vec<KeepScoreEntry>, DbError> {
    with_queue(path, true, false, guard, |db, _, _| {
        if !has_work_keep_table(db)? {
            return Ok(Vec::new());
        }
        let cap = limit.unwrap_or(usize::MAX).min(i64::MAX as usize) as i64;
        let mut stmt = db.prepare(
            "SELECT task, order_d, size_d, slots_d, regs_local_d, regs_eval_d, bytes_d,
                    exact, source_sha256, evidence, agent, updated_at
             FROM work_keep
             WHERE exact = 0
             ORDER BY order_d, size_d, slots_d, regs_local_d, regs_eval_d, bytes_d, task
             LIMIT ?1",
        )?;
        let rows = stmt.query_map([cap], read_keep_entry)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?.0);
        }
        Ok(out)
    })
}

#[derive(Default)]
pub struct BoardQuery {
    pub offset: u32,
    pub limit: u32,
    pub search: String,
    pub status: String,
    pub task: Option<String>,
}

/// Shared by the board and goal selection. Bind the transaction time to ?1.
pub(super) const STATE: &str = "WITH state AS (
    SELECT t.id,t.task,t.brief,t.owner,t.token,t.expires_at,t.evidence,t.note,t.reviewer,
           CASE WHEN t.status='claimed' AND t.expires_at<=?1 THEN 'expired' ELSE t.status END status,
           f.sha256,f.rva,f.size,f.name,f.origin,c.source_sha256,c.status verification,c.compiler,c.diffs,c.receipt,
           CASE WHEN r.status='exact' THEN r.reviewer END replayed_by,
           r.status replay_status,
           CASE WHEN t.status='accepted' AND c.status='exact' AND r.status='exact'
                 AND r.reviewer=t.reviewer AND t.reviewer<>t.owner THEN 1 ELSE 0 END exact,
           CASE WHEN t.status='accepted' AND c.status='exact' AND r.id IS NULL THEN 1 ELSE 0 END legacy_exact
    FROM tasks t LEFT JOIN functions f ON f.task=t.task
    LEFT JOIN checks c ON c.id=(SELECT id FROM checks WHERE task=t.task AND token=t.token
                                AND t.token IS NOT NULL ORDER BY id DESC LIMIT 1)
    LEFT JOIN replays r ON r.id=(SELECT id FROM replays WHERE check_id=c.id
                                AND c.id IS NOT NULL ORDER BY id DESC LIMIT 1)
) ";

/// All panels read the same transaction and clock tick. Only the last check
/// under the current assignment is eligible for review and credit.
pub fn board(path: &Path, query: &BoardQuery, guard: &MemoryGuard) -> Result<Value, DbError> {
    if query.search.len() > 256 || query.limit > 200 || query.task.as_deref().is_some_and(|t| !identifier(t))
        || !matches!(query.status.as_str(), "" | "all" | "claimed" | "expired" | "submitted" | "accepted" | "ready" | "exact")
    { return Err(error("invalid board filter or limit over 200")); }
    with_queue(path, true, false, Some(guard), |db, now, version| {
        // Temporary empty tables give original v1 queues a read-only board.
        if version == 1 {
            db.execute_batch("CREATE TEMP TABLE functions(task,sha256,rva,size,name,origin);
                              CREATE TEMP TABLE checks(id,task,token,status,source_sha256,compiler,diffs,receipt);")?;
        }
        if version < 3 {
            db.execute_batch("CREATE TEMP TABLE replays(id,check_id,reviewer,status);")?;
        }
        let view = STATE;
        let filter = " WHERE (?2 IN ('','all') OR status=?2 OR (?2='exact' AND exact=1))
            AND (?3='' OR instr(lower(task||' '||brief||' '||coalesce(name,'')||' '||coalesce(owner,'')),lower(?3))>0)
            AND (?4 IS NULL OR task=?4)";
        let mut counts = json!({"ready":0,"claimed":0,"expired":0,"submitted":0,"accepted":0,"exact":0,"bytes":0,"exact_bytes":0});
        let mut total=0_i64;
        let mut stmt = db.prepare(&format!("{view} SELECT status,count(*),sum(exact),total(size),total(exact*size),
            sum(legacy_exact),total(legacy_exact*size) FROM state GROUP BY status"))?;
        let mut rows = stmt.query([now])?;
        let (mut exact,mut bytes,mut exact_bytes)=(0_i64,0_i64,0_i64);
        let (mut legacy,mut legacy_bytes)=(0_i64,0_i64);
        while let Some(r) = rows.next()? {
            let n:i64=r.get(1)?;
            counts[r.get::<_,String>(0)?]=json!(n);
            total+=n;
            exact+=r.get::<_,i64>(2)?;
            bytes+=r.get::<_,f64>(3)? as i64;
            exact_bytes+=r.get::<_,f64>(4)? as i64;
            legacy+=r.get::<_,i64>(5)?;
            legacy_bytes+=r.get::<_,f64>(6)? as i64;
        }
        counts["exact"]=json!(exact);
        counts["bytes"]=json!(bytes);
        counts["exact_bytes"]=json!(exact_bytes);
        counts["legacy_exact"]=json!(legacy);
        counts["legacy_exact_bytes"]=json!(legacy_bytes);
        let filtered:i64=db.query_row(&format!("{view} SELECT count(*) FROM state{filter}"),
            params![now,query.status,query.search,query.task],|r| r.get(0))?;
        let mut stmt=db.prepare(&format!("{view} SELECT task,brief,status,owner,token,expires_at,evidence,note,reviewer,
            sha256,rva,size,name,origin,source_sha256,coalesce(verification,'unverified') verification,compiler,diffs,receipt,
            replayed_by,replay_status,exact,legacy_exact
            FROM state{filter} ORDER BY id LIMIT ?5 OFFSET ?6"))?;
        let limit=if query.limit==0 {50} else {query.limit};
        let tasks=values(&mut stmt,params![now,query.status,query.search,query.task,limit,query.offset])?;
        let mut stmt=db.prepare(&format!("{view} SELECT owner agent,sum(status='claimed') claimed,
            sum(status='submitted') submitted,sum(status='accepted') accepted,sum(exact) exact,
            coalesce(sum(exact*size),0) bytes FROM state WHERE owner IS NOT NULL AND status!='ready'
            GROUP BY owner ORDER BY bytes DESC,accepted DESC,claimed DESC,agent LIMIT 100"))?;
        let leaders=values(&mut stmt,[now])?;
        // A lease is evidence of an assignment, never of a running process.
        // Group before limiting the roster so counts stay correct on large teams.
        // Event IDs break ties when a worker finishes and claims in the same second.
        let mut stmt=db.prepare(
            "WITH engaged AS (
                SELECT t.owner agent,t.status,t.task,t.expires_at,t.token,
                       (SELECT e.id FROM events e WHERE e.task=t.task AND e.token=t.token
                        AND e.agent=t.owner ORDER BY e.id DESC LIMIT 1) AS last_id
                FROM tasks t WHERE t.owner IS NOT NULL AND
                      (t.status='submitted' OR (t.status='claimed' AND t.expires_at>?1))
            ), ranked AS (
                SELECT *,sum(status='claimed') OVER w AS claimed,sum(status='submitted') OVER w AS submitted,
                       max(last_id) OVER w AS latest,
                       row_number() OVER (PARTITION BY agent ORDER BY (status='claimed') DESC,
                                          last_id DESC,token DESC) AS rank
                FROM engaged WINDOW w AS (PARTITION BY agent)
            ), roster AS (
                SELECT *,count(*) OVER () AS total,sum(claimed>0) OVER () AS active,
                       sum(submitted>0) OVER () AS pending
                FROM ranked WHERE rank=1
            )
            SELECT r.agent,r.claimed,r.submitted,r.task,f.name,r.expires_at,e.at last_at,
                   e.action last_action,e.task last_task,r.total,r.active,r.pending
            FROM roster r LEFT JOIN functions f ON f.task=r.task
            LEFT JOIN events e ON e.id=r.latest
            ORDER BY (r.claimed>0) DESC,r.latest DESC,r.agent LIMIT 50")?;
        let mut agents=values(&mut stmt,[now])?;
        let totals=agents.first().map(|r| (r["total"].as_u64().unwrap_or(0),
            r["active"].as_u64().unwrap_or(0),r["pending"].as_u64().unwrap_or(0))).unwrap_or_default();
        for row in &mut agents {
            if let Some(obj)=row.as_object_mut() {
                for key in ["total","active","pending"] { obj.remove(key); }
            }
        }
        let events=if let Some(key)=&query.task {
            let mut stmt=db.prepare("SELECT * FROM events WHERE task=? ORDER BY id DESC LIMIT 100")?;
            values(&mut stmt,[key])?
        } else {
            let mut stmt=db.prepare("SELECT * FROM events ORDER BY id DESC LIMIT 30")?;
            values(&mut stmt,[])?
        };
        Ok(json!({"schema":"callscope.board.v1","queue_version":version,"now":now,"total":total,"filtered":filtered,
            "agents":agents,"agent_total":totals.0,"active_agents":totals.1,"pending_agents":totals.2,
            "counts":counts,"tasks":tasks,"events":events,"leaders":leaders,"limit":limit,"offset":query.offset}))
    })
}

fn values(stmt: &mut rusqlite::Statement<'_>, params: impl rusqlite::Params) -> Result<Vec<Value>, DbError> {
    let names:Vec<_>=stmt.column_names().map(str::to_owned).collect();
    let mut rows=stmt.query(params)?;
    let mut result=Vec::new();
    while let Some(row)=rows.next()? {
        let mut item=serde_json::Map::new();
        for (i, name) in names.iter().enumerate() {
            use rusqlite::types::ValueRef;
            let value=match row.get_ref(i)? {
                ValueRef::Integer(n)=>json!(n),
                ValueRef::Text(_) => json!(row.get::<_,String>(i)?),
                ValueRef::Null=>Value::Null,
                _=>return Err(error("unexpected column type in work queue")),
            };
            let value=if name=="receipt" {
                value.as_str().and_then(|s| serde_json::from_str(s).ok()).unwrap_or(Value::Null)
            } else { value };
            item.insert(name.clone(),value);
        }
        result.push(Value::Object(item));
    }
    Ok(result)
}

#[cfg(test)]
mod migration_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(super) fn fixture(label: &str) -> (PathBuf, MemoryGuard, Function) {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!(
            "callscope-catalog-{}-{label}-{nonce}.sqlite3", std::process::id()
        ));
        let guard = MemoryGuard::from_spec(pe64::MemoryLimitSpec::Auto, Some(1));
        let function = Function {
            sha256: "a".repeat(64), rva: 4096, size: 17, name: None, origin: "pdata".into(),
        };
        (path, guard, function)
    }

    fn claim(path: &Path, key: &str) -> i64 {
        let action = Action::Claim { seconds: 300 };
        let Reply::Task(t) = execute(path, Some(key), Some("author"), action, None).unwrap()
        else { panic!("expected a claim") };
        t.token.unwrap()
    }

    fn exact(path: &Path, guard: &MemoryGuard, f: &Function, token: i64, hash: &str)
        -> Result<(), DbError>
    {
        let receipt=json!({"schema":"callscope.check.v1","task":f.key(),"token":token,
            "agent":"author","function":f,"source_sha256":hash,"status":"exact",
            "result":{"checker":"x64check.compare","diagnostics":0,"status":"exact",
                      "relocations":1,"object_sha256":"e".repeat(64)}});
        record_check(path, Check {
            function: f, agent: "author", token, source_sha256: hash, compiler: "fixture",
            status: "exact", diffs: Some(0), receipt: &receipt,
        }, guard)
    }

    #[test]
    fn latest_exact_source_required_at_both_submit_and_accept() {
        let (path, guard, f) = fixture("review");
        seed_functions(&path, "lead", std::slice::from_ref(&f), &guard).unwrap();
        let key = f.key();
        let token = claim(&path, &key);
        let prior = pe64::sha256_hex(b"prior");
        let current = pe64::sha256_hex(b"current");
        exact(&path, &guard, &f, token, &prior).unwrap();
        exact(&path, &guard, &f, token, &current).unwrap();
        let snapshot = || board(&path, &BoardQuery::default(), &guard).unwrap();
        let submit = |hash| execute_with_source(&path, Some(&key), Some("author"),
            Action::Submit { token, evidence: "run", note: None }, Some(&guard), hash);
        let accept = |hash| execute_with_source(&path, Some(&key), Some("reviewer"),
            Action::Accept { token, note: None }, Some(&guard), hash);
        let claimed = snapshot();
        assert_eq!(claimed["tasks"][0]["source_sha256"], current);
        for hash in [None, Some(prior.as_str())] {
            assert!(submit(hash).unwrap_err().to_string().contains("--source"));
        }
        assert_eq!(snapshot()["events"], claimed["events"]);
        submit(Some(&current)).unwrap();
        let submitted = snapshot();
        assert_eq!(submitted["counts"]["submitted"], 1);
        assert_eq!(submitted["counts"]["exact"], 0);
        assert_eq!(submitted["counts"]["exact_bytes"], 0);
        for hash in [None, Some(prior.as_str())] {
            assert!(accept(hash).unwrap_err().to_string().contains("--source"));
        }
        assert_eq!(snapshot()["events"], submitted["events"]);
        assert!(accept(Some(&current)).unwrap_err().to_string().contains("--record"));
        let (_, source)=replay_target(&path,&key,"reviewer",token,&guard).unwrap();
        let mut replay=source.clone();
        assert!(record_replay(&path,"author",&source,&replay,&guard).is_err());
        replay["agent"]=json!("Reviewer");
        replay["result"]["relocations"]=json!(2);
        assert!(record_replay(&path,"reviewer",&source,&replay,&guard).is_err());
        assert_eq!(snapshot()["events"], submitted["events"]);
        replay["result"]["relocations"]=json!(1);
        record_replay(&path,"reviewer",&source,&replay,&guard).unwrap();
        assert_eq!(snapshot()["tasks"][0]["replayed_by"],"reviewer");
        assert!(execute_with_source(&path,Some(&key),Some("third"),
            Action::Accept{token,note:None},Some(&guard),Some(&current)).is_err());
        let mut failed=replay.clone();
        failed["result"]=json!({"status":"mismatch"});
        record_replay(&path,"reviewer",&source,&failed,&guard).unwrap();
        assert!(snapshot()["tasks"][0]["replayed_by"].is_null());
        assert!(accept(Some(&current)).is_err());
        record_replay(&path,"reviewer",&source,&replay,&guard).unwrap();
        accept(Some(&current)).unwrap();
        assert!(replay_target_for_recording(&path,&key,"reviewer",token,&guard).is_err());
        assert!(replay_target(&path,&key,"reviewer",token,&guard).is_ok());
        assert!(record_replay(&path,"reviewer",&source,&replay,&guard).is_err());
        assert_eq!(checks(&path,&key,&guard).unwrap()["replays"].as_array().unwrap().len(),3);
        let reviewed = snapshot();
        assert_eq!(reviewed["counts"]["accepted"], 1);
        assert_eq!(reviewed["counts"]["exact"], 1);
        assert_eq!(reviewed["counts"]["exact_bytes"], f.size);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn reassignment_fences_pending_verification_and_preserves_only_history() {
        let (path, guard, f) = fixture("reclaim");
        seed_functions(&path, "lead", std::slice::from_ref(&f), &guard).unwrap();
        let key = f.key();
        let old = claim(&path, &key);
        let hash = pe64::sha256_hex(b"candidate");
        exact(&path, &guard, &f, old, &hash).unwrap();
        // Another verifier starts work, then the task changes hands before it finishes.
        let pending = verification_target(&path, &key, "author", old, &guard).unwrap();
        execute_with_source(&path, Some(&key), Some("author"),
            Action::Submit { token: old, evidence: "run", note: None }, None, Some(&hash)).unwrap();
        let (_, old_source)=replay_target(&path,&key,"reviewer",old,&guard).unwrap();
        let mut replay=old_source.clone();
        replay["agent"]=json!("reviewer");
        execute(&path, Some(&key), Some("reviewer"),
            Action::Return { token: old, note: "retry" }, None).unwrap();
        let new = claim(&path, &key);
        assert_ne!(new, old);
        assert!(record_replay(&path,"reviewer",&old_source,&replay,&guard).is_err());
        assert!(verification_target(&path, &key, "author", old, &guard).is_err());
        assert!(exact(&path, &guard, &pending, old, &hash).is_err());
        let history = checks(&path, &key, &guard).unwrap();
        assert_eq!(history["checks"].as_array().unwrap().len(), 1);
        assert_eq!(history["checks"][0]["token"], old);
        assert_eq!(history["checks"][0]["receipt"]["status"], "exact");

        // Even the same author gets a fresh assignment. No previous hash may
        // block a manual handoff or supply exact-match credit for it.
        execute(&path, Some(&key), Some("author"),
            Action::Submit { token: new, evidence: "retry", note: None }, None).unwrap();
        execute(&path, Some(&key), Some("reviewer"),
            Action::Accept { token: new, note: None }, None).unwrap();
        let state = board(&path, &BoardQuery::default(), &guard).unwrap();
        assert_eq!(state["tasks"][0]["verification"], "unverified");
        assert!(state["tasks"][0]["receipt"].is_null());
        assert!(state["tasks"][0]["source_sha256"].is_null());
        assert_eq!(state["counts"]["accepted"], 1);
        assert_eq!(state["counts"]["exact"], 0);
        assert_eq!(state["counts"]["exact_bytes"], 0);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn roster_tracks_claim_submit_next_expiry_and_handoff_across_pages() {
        let (path,guard,mut f) = fixture("roster");
        f.name = Some("alpha".into());
        seed_functions(&path,"lead",std::slice::from_ref(&f),&guard).unwrap();
        let run=|key:&str,worker:&str,action| execute(&path,Some(key),Some(worker),action,None).unwrap();
        let view=||board(&path,&BoardQuery { search:"missing".into(),..BoardQuery::default() },&guard).unwrap();
        assert_eq!(view()["agent_total"],0);
        let key=f.key();
        let first=claim(&path,&key);
        let s=view();
        assert_eq!(s["filtered"],0);
        assert_eq!(s["agents"][0]["name"],"alpha");
        assert_eq!(s["agents"][0]["last_action"],"claim");
        run(&key,"author",Action::Submit{token:first,evidence:"notes",note:None});
        run("beta","lead",Action::Add{brief:"next"});
        let second=claim(&path,"beta");
        run("beta","author",Action::Renew{token:second,seconds:600});
        let s=view();
        assert_eq!(s["active_agents"],1);
        assert_eq!(s["pending_agents"],1);
        assert_eq!(s["agent_total"],1);
        let a=&s["agents"][0];
        assert_eq!(a["task"],"beta");
        assert_eq!(a["last_action"],"renew");
        assert_eq!(a["claimed"],1);
        assert_eq!(a["submitted"],1);
        Connection::open(&path).unwrap().execute("UPDATE tasks SET expires_at=1 WHERE task='beta'",[]).unwrap();
        let s=view();
        assert_eq!(s["active_agents"],0);
        assert_eq!(s["agents"][0]["task"],key);
        assert_eq!(s["agents"][0]["last_action"],"submit");
        run("beta","Other",Action::Claim{seconds:120});
        assert_eq!(view()["agents"][0]["agent"],"other");
        assert_eq!(view()["agent_total"],2);
        run(&key,"other",Action::Accept{token:first,note:None});
        assert_eq!(view()["pending_agents"],0);
        assert_eq!(view()["agent_total"],1);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn roster_counts_owners_outside_the_visible_fifty() {
        let (path,guard,_) = fixture("many");
        execute(&path,Some("start"),Some("lead"),Action::Add{brief:"test"},None).unwrap();
        let mut db=Connection::open(&path).unwrap();
        let tx=db.transaction().unwrap();
        for n in 0..52 {
            let key=format!("job-{n}");
            apply(&tx,Some(&key),"lead",Action::Add{brief:"test"},7).unwrap();
            apply(&tx,Some(&key),&format!("agent-{n}"),Action::Claim{seconds:60},4_000_000_000).unwrap();
        }
        tx.commit().unwrap();
        drop(db);
        let s=board(&path,&BoardQuery::default(),&guard).unwrap();
        assert_eq!(s["agent_total"],52);
        assert_eq!(s["active_agents"],52);
        assert_eq!(s["agents"].as_array().unwrap().len(),50);
        assert_eq!(s["agents"][0]["task"],"job-51");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn refuse_partial_v2_queue_before_upgrading() {
        let (path, guard, _)=fixture("partial");
        let db=Connection::open(&path).unwrap();
        db.pragma_update(None,"application_id",APP_ID).unwrap();
        db.pragma_update(None,"user_version",2).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        db.execute_batch(EXTENSION).unwrap();
        db.execute_batch("DROP TABLE checks;").unwrap();
        drop(db);
        let original=fs::read(&path).unwrap();
        assert!(upgrade_queue(&path,"lead",&guard).is_err());
        assert_eq!(fs::read(&path).unwrap(),original);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn upgrade_preserves_history_without_inventing_review_credit() {
        let (path,guard,f)=fixture("upgrade");
        seed_functions(&path,"lead",std::slice::from_ref(&f),&guard).unwrap();
        let key=f.key();
        let token=claim(&path,&key);
        let hash=pe64::sha256_hex(b"old");
        exact(&path,&guard,&f,token,&hash).unwrap();
        execute_with_source(&path,Some(&key),Some("author"),
            Action::Submit{token,evidence:"ref",note:None},None,Some(&hash)).unwrap();
        let db=Connection::open(&path).unwrap();
        db.execute_batch("DROP TABLE replays; PRAGMA user_version=2;").unwrap();
        apply(&db,Some(&key),"reviewer",Action::Accept{token,note:None},4).unwrap();
        drop(db);
        let before=fs::read(&path).unwrap();
        let view=||board(&path,&BoardQuery::default(),&guard).unwrap();
        let original=view();
        assert_eq!(original["queue_version"],2);
        assert_eq!(original["counts"]["legacy_exact_bytes"],f.size);
        assert_eq!(original["counts"]["exact_bytes"],0);
        assert_eq!(fs::read(&path).unwrap(),before);
        assert_eq!(upgrade_queue(&path,"lead",&guard).unwrap()["changed"],true);
        assert_eq!(upgrade_queue(&path,"lead",&guard).unwrap()["changed"],false);
        let next=view();
        assert_eq!(next["queue_version"],3);
        assert_eq!(next["counts"],original["counts"]);
        assert_eq!(next["events"],original["events"]);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn v1_board_reads_tasks_without_upgrading_the_queue() {
        let (path, guard, f) = fixture("legacy");
        File::create_new(&path).unwrap();
        let db = Connection::open(&path).unwrap();
        db.pragma_update(None, "application_id", APP_ID).unwrap();
        db.pragma_update(None, "user_version", 1).unwrap();
        db.execute_batch(SCHEMA).unwrap();
        apply(&db, Some("legacy"), "lead", Action::Add { brief: "review" }, 1).unwrap();
        drop(db);
        let original = fs::read(&path).unwrap();
        let state = board(&path, &BoardQuery::default(), &guard).unwrap();
        assert_eq!(state["counts"]["ready"], 1);
        assert_eq!(state["tasks"][0]["task"], "legacy");
        assert_eq!(state["tasks"][0]["verification"], "unverified");
        assert!(state["tasks"][0]["sha256"].is_null());
        assert_eq!(state["events"][0]["action"], "add");
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(seed_functions(&path, "lead", &[f], &guard).is_err());
        assert!(checks(&path, "legacy", &guard).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn duplicate_request_skips_exact_and_compiled_fingerprint_matches() {
        let (path, guard, f) = fixture("dedup");
        seed_functions(&path, "lead", std::slice::from_ref(&f), &guard).unwrap();
        let key = f.key();
        let token = claim(&path, &key);
        let src_a = pe64::sha256_hex(b"src_a");
        let src_b = pe64::sha256_hex(b"src_b");
        let comp = pe64::sha256_hex(b"cl");
        let chk = pe64::sha256_hex(b"chk");
        let adp = pe64::sha256_hex(b"adp");
        let out_fp = pe64::sha256_hex(b"obj");
        let rec_a = json!({
            "compiler_sha256": comp, "backend_sha256": null,
            "checker_sha256": chk, "adapter_sha256": adp,
            "flags": ["/O2", "/GS-"],
            "result": {"status": "mismatch", "compiled_sha256": out_fp}
        });
        let id1 = record_check_id(&path, Check {
            function: &f, agent: "author", token, source_sha256: &src_a,
            compiler: "cl", status: "mismatch", diffs: Some(1), receipt: &rec_a,
        }, &guard).unwrap();
        assert_eq!(
            find_duplicate_request(&path, &key, &src_a, &comp, None, &chk, &adp, &["/O2", "/GS-"], &guard).unwrap(),
            Some((id1, "mismatch".to_owned()))
        );
        // Different flags miss pre-compile dedup.
        assert_eq!(
            find_duplicate_request(&path, &key, &src_a, &comp, None, &chk, &adp, &["/O1", "/GS-"], &guard).unwrap(),
            None
        );
        // Different source compiling to same output matches post-compile dedup.
        let rec_b = json!({
            "compiler_sha256": comp, "backend_sha256": null,
            "checker_sha256": chk, "adapter_sha256": adp,
            "flags": ["/O2", "/GS-"],
            "result": {"status": "mismatch", "compiled_sha256": out_fp}
        });
        let id2 = record_check_id(&path, Check {
            function: &f, agent: "author", token, source_sha256: &src_b,
            compiler: "cl", status: "mismatch", diffs: Some(1), receipt: &rec_b,
        }, &guard).unwrap();
        assert_eq!(
            find_duplicate_compiled(&path, &key, &out_fp, id2, &guard).unwrap(),
            Some((id1, "mismatch".to_owned(), src_a.clone()))
        );
        // Exact checks must NEVER be returned by find_duplicate_request.
        let src_c = pe64::sha256_hex(b"src_c");
        let rec_c = json!({
            "compiler_sha256": comp, "backend_sha256": null,
            "checker_sha256": chk, "adapter_sha256": adp,
            "flags": ["/O2", "/GS-"],
            "result": {"status": "exact", "compiled_sha256": pe64::sha256_hex(b"exact_obj")}
        });
        record_check_id(&path, Check {
            function: &f, agent: "author", token, source_sha256: &src_c,
            compiler: "cl", status: "exact", diffs: Some(0), receipt: &rec_c,
        }, &guard).unwrap();
        assert_eq!(
            find_duplicate_request(&path, &key, &src_c, &comp, None, &chk, &adp, &["/O2", "/GS-"], &guard).unwrap(),
            None
        );
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn keep_ratchet_keeps_first_and_closer_refuses_equal_worse_and_exact_overwrite() {
        let (path, guard, f) = fixture("keep-ratchet");
        seed_functions(&path, "lead", std::slice::from_ref(&f), &guard).unwrap();
        let key = f.key();
        assert_eq!(score_open_keeps(&path, None, Some(&guard)).unwrap(), vec![]);

        let d_far = WorkDistance { order: 2, size: 4, slots: 1, regs_local: 0, regs_eval: 1, bytes: 8 };
        let d_mid = WorkDistance { order: 1, size: 0, slots: 0, regs_local: 0, regs_eval: 2, bytes: 3 };
        let d_near = WorkDistance { order: 0, size: 0, slots: 0, regs_local: 0, regs_eval: 1, bytes: 1 };
        let sha_a = pe64::sha256_hex(b"a");
        let sha_b = pe64::sha256_hex(b"b");

        // First candidate kept.
        let r1 = record_keep_candidate(&path, &key, "alice", d_far, Some(&sha_a), Some("ev/1"), Some(&guard)).unwrap();
        assert_eq!(r1.decision, KeepDecision::KeptFirst);
        assert!(r1.kept);
        assert_eq!(r1.old_distance, None);
        assert_eq!(r1.new_line, "DISTANCE order=2 size=4 slots=1 regs_local=0 regs_eval=1 bytes=8");

        // Equal and worse refused.
        let r_eq = record_keep_candidate(&path, &key, "alice", d_far, Some(&sha_b), Some("ev/eq"), Some(&guard)).unwrap();
        assert_eq!(r_eq.decision, KeepDecision::RefusedNotCloser);
        assert!(!r_eq.kept);
        let d_worse = WorkDistance { order: 3, size: 0, slots: 0, regs_local: 0, regs_eval: 0, bytes: 0 };
        let r_worse = record_keep_candidate(&path, &key, "alice", d_worse, Some(&sha_b), Some("ev/w"), Some(&guard)).unwrap();
        assert_eq!(r_worse.decision, KeepDecision::RefusedNotCloser);
        assert!(!r_worse.kept);

        // Strictly closer kept.
        let r2 = record_keep_candidate(&path, &key, "bob", d_mid, Some(&sha_b), Some("ev/2"), Some(&guard)).unwrap();
        assert_eq!(r2.decision, KeepDecision::KeptCloser);
        assert!(r2.kept);
        assert_eq!(r2.old_distance, Some(d_far));
        assert_eq!(r2.new_distance, d_mid);

        // Second task for score ordering.
        execute(&path, Some("other"), Some("lead"), Action::Add { brief: "other" }, Some(&guard)).unwrap();
        record_keep_candidate(&path, "other", "bob", d_near, None, None, Some(&guard)).unwrap();
        let scored = score_open_keeps(&path, None, Some(&guard)).unwrap();
        assert_eq!(scored.len(), 2);
        assert_eq!(scored[0].task, "other");
        assert_eq!(scored[1].task, key);
        assert_eq!(scored[0].distance, d_near);
        assert_eq!(scored[1].distance, d_mid);

        // Mark exact.
        let r_exact = record_keep_candidate(&path, &key, "bob", WorkDistance::ZERO, Some(&sha_b), Some("ev/exact"), Some(&guard)).unwrap();
        assert_eq!(r_exact.decision, KeepDecision::KeptExact);
        assert!(r_exact.kept);
        assert!(r_exact.new_exact);

        // Exact task excluded from open scores.
        let open_after = score_open_keeps(&path, None, Some(&guard)).unwrap();
        assert_eq!(open_after.len(), 1);
        assert_eq!(open_after[0].task, "other");

        // Exact can never be overwritten by non-exact OR another exact draft.
        let r_over_non = record_keep_candidate(&path, &key, "carol", d_near, Some(&sha_a), Some("ev/no"), Some(&guard)).unwrap();
        assert_eq!(r_over_non.decision, KeepDecision::RefusedAlreadyExact);
        assert!(!r_over_non.kept);
        assert!(r_over_non.old_exact && r_over_non.new_exact);

        let r_over_exact = record_keep_candidate(&path, &key, "carol", WorkDistance::ZERO, Some(&sha_a), Some("ev/dup"), Some(&guard)).unwrap();
        assert_eq!(r_over_exact.decision, KeepDecision::RefusedAlreadyExact);
        assert!(!r_over_exact.kept);

        // Original exact metadata preserved intact.
        let saved = get_keep_state(&path, &key, Some(&guard)).unwrap().unwrap();
        assert_eq!(saved.distance, WorkDistance::ZERO);
        assert_eq!(saved.source_sha256.as_deref(), Some(sha_b.as_str()));
        assert_eq!(saved.agent, "bob");

        // Existing board reads still succeed cleanly with work_keep present.
        let snap = board(&path, &BoardQuery::default(), &guard).unwrap();
        assert_eq!(snap["queue_version"], 3);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn keep_refuses_to_overwrite_queue_accepted_exact_task() {
        let (path, guard, f) = fixture("keep-queue-exact");
        seed_functions(&path, "lead", std::slice::from_ref(&f), &guard).unwrap();
        let key = f.key();
        let tok = claim(&path, &key);
        let hash = pe64::sha256_hex(b"accepted");
        exact(&path, &guard, &f, tok, &hash).unwrap();
        execute_with_source(
            &path,
            Some(&key),
            Some("author"),
            Action::Submit { token: tok, evidence: "ev/sub", note: None },
            Some(&guard),
            Some(&hash),
        ).unwrap();
        let (_, source) = replay_target(&path, &key, "reviewer", tok, &guard).unwrap();
        let mut replay = source.clone();
        replay["agent"] = json!("reviewer");
        record_replay(&path, "reviewer", &source, &replay, &guard).unwrap();
        execute_with_source(
            &path,
            Some(&key),
            Some("reviewer"),
            Action::Accept { token: tok, note: None },
            Some(&guard),
            Some(&hash),
        ).unwrap();

        let d = WorkDistance { order: 0, size: 0, slots: 0, regs_local: 0, regs_eval: 0, bytes: 1 };
        let res = record_keep_candidate(&path, &key, "alice", d, Some(&hash), Some("ev/late"), Some(&guard)).unwrap();
        assert_eq!(res.decision, KeepDecision::RefusedAlreadyExact);
        assert!(!res.kept);
        assert!(res.old_exact);
        fs::remove_file(path).unwrap();
    }
}
