//! Local collaboration between cooperative processes. A queue is deliberately
//! separate from every annotation map, binary cache and verification ledger.
use std::fs::{self, File};
use std::io::Read;
use std::path::Path;
use std::time::Duration;

use pe64::MemoryGuard;
use rusqlite::{params, Connection, OpenFlags, OptionalExtension, TransactionBehavior};
use serde::Serialize;

use crate::DbError;

mod catalog;
mod next;
pub use next::next_task;
pub use catalog::{
    board, checks, evaluate_keep, find_duplicate_compiled, find_duplicate_request, get_keep_state,
    record_check, record_check_id, record_keep_candidate, record_replay, replay_target,
    replay_target_for_recording, score_open_keeps, seed_functions, upgrade_queue,
    verification_target, BoardQuery, Check, Function, KeepDecision, KeepOutcome, KeepScoreEntry,
    WorkDistance,
};

const APP_ID: i64 = 0x43535731; // CSW1

/// Identify the file type before routing a dropped queue. Opening it still
/// requires the full queue schema and application checks.
pub fn queue_header(header: &[u8; 72]) -> bool {
    header.starts_with(b"SQLite format 3\0") && header[68..72] == (APP_ID as u32).to_be_bytes()
}

const SCHEMA: &str = "
CREATE TABLE tasks (
    id INTEGER PRIMARY KEY,
    task TEXT UNIQUE NOT NULL,
    brief TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('ready','claimed','submitted','accepted')),
    owner TEXT,
    token INTEGER,
    expires_at INTEGER,
    evidence TEXT,
    note TEXT,
    reviewer TEXT
);
CREATE TABLE events (
    id INTEGER PRIMARY KEY,
    task TEXT NOT NULL,
    action TEXT NOT NULL,
    agent TEXT NOT NULL,
    at INTEGER NOT NULL,
    token INTEGER,
    expires_at INTEGER,
    evidence TEXT,
    note TEXT
);";

#[derive(Debug)]
pub enum Action<'a> {
    Add { brief: &'a str },
    Claim { seconds: i64 },
    Renew { token: i64, seconds: i64 },
    Release { token: i64, note: Option<&'a str> },
    Submit { token: i64, evidence: &'a str, note: Option<&'a str> },
    Accept { token: i64, note: Option<&'a str> },
    Return { token: i64, note: &'a str },
    List,
    History,
}

#[derive(Debug, Serialize)]
pub struct Task {
    pub task: String,
    pub brief: String,
    pub status: String,
    pub owner: Option<String>,
    pub token: Option<i64>,
    pub expires_at: Option<i64>,
    pub evidence: Option<String>,
    pub note: Option<String>,
    pub reviewer: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct Event {
    pub id: i64,
    pub task: String,
    pub action: String,
    pub agent: String,
    pub at: i64,
    pub token: Option<i64>,
    pub expires_at: Option<i64>,
    pub evidence: Option<String>,
    pub note: Option<String>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Reply {
    Task(Task),
    Tasks(Vec<Task>),
    Events(Vec<Event>),
}

fn error(message: &str) -> DbError {
    DbError::Message(message.to_owned())
}

fn text(value: &str, limit: usize) -> bool {
    !value.trim().is_empty() && value.len() <= limit && !value.chars().any(char::is_control)
}

pub fn identifier(value: &str) -> bool {
    text(value, 128)
        && value.bytes().all(|b| b.is_ascii_alphanumeric() || b"_.:-".contains(&b))
}

fn read_task(row: &rusqlite::Row<'_>) -> rusqlite::Result<Task> {
    Ok(Task {
        task: row.get(0)?,
        brief: row.get(1)?,
        status: row.get(2)?,
        owner: row.get(3)?,
        token: row.get(4)?,
        expires_at: row.get(5)?,
        evidence: row.get(6)?,
        note: row.get(7)?,
        reviewer: row.get(8)?,
    })
}

// Expiry is derived even during read-only inspection. No timer process, stale
// assignment cleanup, or unlocked read-modify-write cycle is required.
const SELECT_TASKS: &str = "
    SELECT task, brief,
           CASE WHEN status='claimed' AND expires_at<=?1 THEN 'expired' ELSE status END,
           owner, token, expires_at, evidence, note, reviewer
    FROM tasks WHERE (?2 IS NULL OR task=?2) ORDER BY id";

fn inspect(
    conn: &Connection,
    task: Option<&str>,
    history: bool,
    now: i64,
) -> Result<Reply, DbError> {
    if history {
        let mut stmt = conn.prepare(
            "SELECT id,task,action,agent,at,token,expires_at,evidence,note FROM events
             WHERE (?1 IS NULL OR task=?1) ORDER BY id",
        )?;
        let rows = stmt.query_map([task], |r| {
            Ok(Event {
                id: r.get(0)?,
                task: r.get(1)?,
                action: r.get(2)?,
                agent: r.get(3)?,
                at: r.get(4)?,
                token: r.get(5)?,
                expires_at: r.get(6)?,
                evidence: r.get(7)?,
                note: r.get(8)?,
            })
        })?;
        Ok(Reply::Events(rows.collect::<Result<_, _>>()?))
    } else {
        let mut stmt = conn.prepare(SELECT_TASKS)?;
        let rows = stmt.query_map(params![now, task], read_task)?;
        Ok(Reply::Tasks(rows.collect::<Result<_, _>>()?))
    }
}

fn require_token(task: &Task, token: i64) -> Result<(), DbError> {
    if task.token != Some(token) {
        return Err(error("stale assignment token"));
    }
    Ok(())
}

fn require_owner(task: &Task, token: i64, actor: &str) -> Result<(), DbError> {
    require_token(task, token)?;
    if task.status != "claimed" || task.owner.as_deref() != Some(actor) {
        return Err(error("current lease required for this agent"));
    }
    Ok(())
}

// Called inside BEGIN IMMEDIATE. Every successful change appends an event
// and commits atomically with the task state.
fn apply(
    conn: &Connection,
    key: Option<&str>,
    agent: &str,
    action: Action<'_>,
    now: i64,
) -> Result<Reply, DbError> {
    let id = match key {
        Some(key) => key.to_owned(),
        None if matches!(action, Action::Claim { .. }) => conn
            .query_row(
                "SELECT task FROM tasks
                 WHERE status='ready' OR (status='claimed' AND expires_at<=?1)
                 ORDER BY id LIMIT 1",
                [now],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| error("no task is available"))?,
        None => return Err(error("missing --task")),
    };
    let lookup = || conn.query_row(SELECT_TASKS, params![now, id], read_task);
    if let Action::Add { brief } = action {
        if !text(brief, 1024) {
            return Err(error("brief must be one line of 1 to 1024 bytes"));
        }
        if let Some(task) = lookup().optional()? {
            return if task.brief == brief {
                Ok(Reply::Task(task))
            } else {
                Err(error("task already exists with a different brief"))
            };
        }
        conn.execute(
            "INSERT INTO tasks(task,brief,status) VALUES (?1,?2,'ready')",
            params![id, brief],
        )?;
        conn.execute(
            "INSERT INTO events(task,action,agent,at,note) VALUES (?1,'add',?2,?3,?4)",
            params![id, agent, now, brief],
        )?;
        return Ok(Reply::Task(lookup()?));
    }
    let mut task = lookup().optional()?.ok_or_else(|| error("unknown task"))?;
    let expiry = |seconds| {
        if !(1..=86400).contains(&seconds) {
            return Err(error("lease must be 1 to 86400 seconds"));
        }
        Ok(Some(now + seconds))
    };
    let (verb, note, evidence) = match action {
        Action::Claim { seconds } => {
            if !matches!(task.status.as_str(), "ready" | "expired") {
                return Err(error("task is unavailable"));
            }
            task.status = "claimed".into();
            task.owner = Some(agent.to_owned());
            // Queue-wide generation: a reused agent name alone cannot fence
            // a completion from a previous assignment or another task.
            task.token = Some(conn.query_row(
                "SELECT COALESCE(MAX(id),0)+1 FROM events", [], |r| r.get(0),
            )?);
            task.expires_at = expiry(seconds)?;
            task.reviewer = None;
            ("claim", None, None)
        }
        Action::Renew { token, seconds } => {
            require_owner(&task, token, agent)?;
            task.expires_at = expiry(seconds)?;
            ("renew", None, None)
        }
        Action::Release { token, note } => {
            require_owner(&task, token, agent)?;
            task.status = "ready".into();
            task.owner = None;
            task.expires_at = None;
            ("release", note, None)
        }
        Action::Submit { token, evidence, note } => {
            require_owner(&task, token, agent)?;
            // Evidence is a reference only. Check both path styles on every host.
            if !text(evidence, 1024) || evidence.trim() != evidence
                || evidence.contains(':') || evidence.starts_with(['/', '\\', '~'])
                || evidence.split(['/', '\\']).any(|s| matches!(s.trim(), ".." | "~"))
            {
                return Err(error("use a short symbolic or relative evidence reference without a drive, root, home prefix or parent traversal"));
            }
            task.status = "submitted".into();
            task.expires_at = None;
            task.evidence = Some(evidence.into());
            task.note = None;
            ("submit", note, Some(evidence))
        }
        Action::Accept { token, .. } | Action::Return { token, .. } => {
            require_token(&task, token)?;
            if task.status != "submitted" || task.owner.as_deref() == Some(agent) {
                return Err(error("a submitted task and a different reviewer are required"));
            }
            task.reviewer = Some(agent.to_owned());
            if let Action::Accept { note, .. } = action {
                task.status = "accepted".into();
                ("accept", note, None)
            } else if let Action::Return { note, .. } = action {
                task.status = "ready".into();
                task.owner = None;
                ("return", Some(note), None)
            } else {
                unreachable!()
            }
        }
        Action::Add { .. } | Action::List | Action::History => unreachable!(),
    };
    if let Some(note) = note {
        if !text(note, 1024) {
            return Err(error("note must be one line of 1 to 1024 bytes"));
        }
        task.note = Some(note.into());
    }
    conn.execute(
        "INSERT INTO events(task,action,agent,at,token,expires_at,evidence,note)
         VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
        params![id, verb, agent, now, task.token, task.expires_at, evidence, note],
    )?;
    if task.status == "ready" {
        task.token = None;
    }
    conn.execute(
        "UPDATE tasks SET status=?2,owner=?3,token=?4,expires_at=?5,evidence=?6,note=?7,reviewer=?8
         WHERE task=?1",
        params![id, task.status, task.owner, task.token, task.expires_at, task.evidence,
                task.note, task.reviewer],
    )?;
    Ok(Reply::Task(task))
}

/// Read a snapshot or apply a single work item transition. Only add may
/// initialize a file, and only if it did not exist. Existing database files
/// are identified before SQLite can create a journal or a shared memory file.
pub fn execute(
    path: &Path,
    task: Option<&str>,
    agent: Option<&str>,
    action: Action<'_>,
    guard: Option<&MemoryGuard>,
) -> Result<Reply, DbError> {
    execute_with_source(path, task, agent, action, guard, None)
}

/// A review cannot credit code other than the bytes checked for this assignment.
pub fn execute_with_source(
    path: &Path, task: Option<&str>, agent: Option<&str>, action: Action<'_>,
    guard: Option<&MemoryGuard>, source_sha256: Option<&str>,
) -> Result<Reply, DbError> {
    let read = matches!(action, Action::List | Action::History);
    if task.is_some_and(|key| !identifier(key)) {
        return Err(error("invalid --task identifier"));
    }
    let actor = agent.unwrap_or("").to_ascii_lowercase();
    if !read && !identifier(&actor) {
        return Err(error("a valid --agent identifier is required"));
    }
    if let Some(g) = guard {
        g.check("opening work queue")?;
    }
    with_queue(path, read, matches!(action, Action::Add { .. }), guard, |tx, now, version| {
        if version >= 2 {
            if let Action::Submit{token,..} | Action::Accept{token,..} = &action {
                let last = tx.query_row(
                    "SELECT status,source_sha256,id FROM checks WHERE task=? AND token=? ORDER BY id DESC LIMIT 1",
                    params![task,token], |row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?,row.get::<_,i64>(2)?)),
                ).optional()?;
                if let Some((status, digest, check_id)) = last {
                    if (status=="exact" || source_sha256.is_some()) && source_sha256!=Some(&digest) {
                        return Err(error("supply --source with the same contents as the verified candidate"));
                    }
                    if status == "exact" && matches!(action, Action::Accept { .. }) {
                        catalog::require_replay(tx, version, check_id, &actor)?;
                    }
                }
            }
        }
        if read {
            inspect(tx, task, matches!(action, Action::History), now)
        } else {
            apply(tx, task, &actor, action, now)
        }
    })
}

fn with_queue<T>(
    path: &Path, read: bool, create: bool, guard: Option<&MemoryGuard>,
    operation: impl FnOnce(&Connection, i64, i64) -> Result<T, DbError>,
) -> Result<T, DbError> {
    if path.as_os_str().is_empty() || path == Path::new(":memory:") {
        return Err(error("use a separate local queue file"));
    }
    let io = |source| DbError::Io { path: path.to_owned(), source };
    let created = match fs::symlink_metadata(path) {
        Ok(meta) => {
            if !meta.file_type().is_file() || meta.len() < 100 {
                return Err(error("existing path is not a work queue"));
            }
            let mut header = [0; 72];
            File::open(path).and_then(|mut f| f.read_exact(&mut header)).map_err(io)?;
            if !queue_header(&header) {
                return Err(error("existing file is not a CallScope work queue"));
            }
            false
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound && create => {
            File::create_new(path).map_err(io)?;
            true
        }
        Err(e) => return Err(io(e)),
    };

    let result = (|| {
        // No URI mode. The checked path and SQLite filename must be identical.
        let flags = if read { OpenFlags::SQLITE_OPEN_READ_ONLY } else { OpenFlags::SQLITE_OPEN_READ_WRITE };
        let mut conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(Duration::from_secs(30))?;
        let behavior = if read { TransactionBehavior::Deferred } else { TransactionBehavior::Immediate };
        let tx = conn.transaction_with_behavior(behavior)?;
        if created {
            tx.pragma_update(None, "application_id", APP_ID)?;
            tx.pragma_update(None, "user_version", 3)?;
            tx.execute_batch(SCHEMA)?;
            tx.execute_batch(catalog::EXTENSION)?;
            tx.execute_batch(catalog::REVIEWS)?;
        } else {
            let valid: bool = tx.query_row(
                "SELECT (SELECT application_id FROM pragma_application_id)=?1
                 AND (SELECT user_version FROM pragma_user_version) IN (1,2,3)
                 AND ((SELECT user_version FROM pragma_user_version)=1 OR
                      (SELECT count(*) FROM sqlite_schema WHERE type='table'
                       AND name IN ('functions','checks'))=2)
                 AND ((SELECT user_version FROM pragma_user_version)<>3 OR
                      (SELECT count(*) FROM sqlite_schema WHERE type='table'
                       AND name IN ('functions','checks','replays'))=3)
                 AND (SELECT count(*) FROM sqlite_schema WHERE type='table'
                      AND name IN ('tasks','events'))=2
                 AND NOT EXISTS (SELECT 1 FROM sqlite_schema
                     WHERE sql IS NOT NULL AND name NOT IN ('tasks','events')
                       AND NOT (type='table' AND name='work_keep')
                       AND ((SELECT user_version FROM pragma_user_version)=1 OR
                            (name NOT IN ('functions','checks','latest_check','task_events','by_owner')
                             AND ((SELECT user_version FROM pragma_user_version)<>3 OR
                                  name NOT IN ('replays','latest_replay')))))",
                [APP_ID], |r| r.get(0),
            )?;
            if !valid {
                return Err(error("unsupported or mixed work queue schema"));
            }
        }
        // Sample time only once the write lock has been acquired.
        let now = tx.query_row("SELECT unixepoch()", [], |r| r.get(0))?;
        let version: i64 = tx.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        let reply = operation(&tx, now, version)?;
        if let Some(g) = guard {
            g.check("finishing work queue operation")?;
            // An IMMEDIATE transaction can return without writing (e.g. resume).
            // This connection is fresh. SQLite counts row changes but excludes
            // DDL, so charge creation and queue format upgrades explicitly.
            if !read && (created || tx.total_changes() != 0
                || tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? != version)
            {
                let bytes: i64 = tx.query_row(
                    "SELECT page_count * page_size FROM pragma_page_count, pragma_page_size",
                    [], |r| r.get(0),
                )?;
                g.check_storage_write(path, bytes as u64)?;
            }
        }
        tx.commit()?;
        Ok(reply)
    })();
    if created && result.is_err() {
        // This invocation exclusively created the file. Never remove any
        // preexisting file, including zero-length inputs.
        let _ = fs::remove_file(path);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::thread;

    fn path(label: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "callscope-work-{}-{label}-{}.sqlite3",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ))
    }

    fn token(result: Reply) -> i64 {
        let Reply::Task(task) = result else { panic!("expected one task") };
        task.token.unwrap()
    }

    #[test]
    fn work_queue_grants_only_one_concurrent_claim() {
        let path = path("race");
        for _ in 0..2 {
            execute(&path, Some("one"), Some("seed"), Action::Add { brief: "inspect" }, None)
                .unwrap();
        }
        assert!(execute(&path, Some("one"), Some("seed"), Action::Add { brief: "different" }, None)
            .is_err());
        let barrier = Arc::new(Barrier::new(4));
        let handles: Vec<_> = (0..4)
            .map(|i| {
                let start = barrier.clone();
                let path = path.clone();
                thread::spawn(move || {
                    start.wait();
                    let name = format!("agent-{i}");
                    let action = Action::Claim { seconds: 300 };
                    match execute(&path, None, Some(&name), action, None) {
                        Ok(reply) => Some((name, token(reply))),
                        Err(err) => {
                            assert!(err.to_string().contains("no task is available"), "{err}");
                            None
                        }
                    }
                })
            })
            .collect();
        let winners: Vec<_> = handles.into_iter().filter_map(|h| h.join().unwrap()).collect();
        assert_eq!(winners.len(), 1);
        let Reply::Events(events) = execute(&path, None, None, Action::History, None).unwrap()
        else { panic!("expected events") };
        assert_eq!(events.len(), 2);
        assert_eq!(events[1].agent, winners[0].0);
        assert_eq!(events[1].token, Some(winners[0].1));
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn work_queue_expiry_fences_late_writes_even_for_same_agent() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let run = |time, action| apply(&conn, Some("t"), "agent", action, time);
        run(1, Action::Add { brief: "check" }).unwrap();
        let first = token(run(5, Action::Claim { seconds: 10 }).unwrap());
        let renew = || Action::Renew { token: first, seconds: 10 };
        run(14, renew()).unwrap();
        assert!(run(15, Action::Claim { seconds: 10 }).is_err());
        assert!(run(24, renew()).is_err());
        let second = token(run(24, Action::Claim { seconds: 10 }).unwrap());
        assert_ne!(first, second);
        assert!(run(25, Action::Submit { token: first, evidence: "old", note: None }).is_err());
        assert!(run(25, Action::Release { token: first, note: None }).is_err());
        run(25, Action::Release { token: second, note: Some("handoff") }).unwrap();
        let Reply::Task(next) = run(26, Action::Claim { seconds: 10 }).unwrap()
        else { panic!("expected claim") };
        assert_eq!(next.note.as_deref(), Some("handoff"));
    }

    #[test]
    fn submission_accepts_relative_references_only_and_keeps_rejected_leases() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch(SCHEMA).unwrap();
        let run = |time, action| apply(&conn, Some("job"), "agent", action, time);
        run(1, Action::Add { brief: "check" }).unwrap();
        let token = token(run(2, Action::Claim { seconds: 60 }).unwrap());
        let submit = |evidence| Action::Submit { token, evidence, note: None };
        let changes = conn.total_changes();
        for bad in [r"C:\secret", r"\\server\share", "/private", r"\root", "../up",
                    r"ev\..\up", "~/home", "~reviewer/ev.md", r"~reviewer\ev.md",
                    "file:///name", " ev/report", "bad\nline"] {
            assert!(run(3, submit(bad)).is_err(), "accepted {bad:?}");
            assert_eq!(conn.total_changes(), changes);
        }
        run(4, submit("ev/v1.md")).unwrap();
    }

    #[test]
    fn work_queue_handoff_rejects_self_review_and_stale_review() {
        let path = path("handoff");
        let run = |actor, action| execute(&path, Some("x"), Some(actor), action, None);
        run("lead", Action::Add { brief: "check" }).unwrap();
        let first = token(run("alice", Action::Claim { seconds: 300 }).unwrap());
        let submit = |token| Action::Submit { token, evidence: "report.md", note: None };
        let review = |token| Action::Accept { token, note: None };
        assert!(run("bob", submit(first)).is_err());
        run("alice", submit(first)).unwrap();
        assert!(run("ALICE", review(first)).is_err());
        run("bob", Action::Return { token: first, note: "expand tests" }).unwrap();
        let second = token(run("carol", Action::Claim { seconds: 300 }).unwrap());
        run("carol", submit(second)).unwrap();
        assert!(run("bob", review(first)).is_err());
        let Reply::Task(accepted) = run("bob", review(second)).unwrap()
        else { panic!("expected accepted work") };
        assert_eq!(accepted.status, "accepted");
        assert_eq!(accepted.reviewer.as_deref(), Some("bob"));
        assert_eq!(accepted.owner.as_deref(), Some("carol"));
        assert!(run("alice", Action::Claim { seconds: 300 }).is_err());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn map_and_cache_targets_cannot_overwrite_a_live_queue() {
        let path = path("protected");
        execute(&path, Some("job"), Some("lead"), Action::Add { brief: "inspect" }, None).unwrap();
        let before = fs::read(&path).unwrap();
        assert!(crate::cache::check_safe_db_target(&path).is_err());
        assert!(crate::MapDb::open_or_create(&path).is_err());
        assert_eq!(before, fs::read(&path).unwrap());
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn work_queue_refuses_unrelated_files_without_rewriting_them() {
        let path = path("foreign");
        let add = || execute(&path, Some("x"), Some("seed"), Action::Add { brief: "inspect" }, None);
        assert!(execute(&path, None, None, Action::List, None).is_err());
        assert!(!path.exists());
        File::create_new(&path).unwrap();
        assert!(add().is_err());
        assert_eq!(fs::metadata(&path).unwrap().len(), 0);
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE map_meta (key TEXT, value TEXT)").unwrap();
        drop(conn);
        let pristine = fs::read(&path).unwrap();
        assert!(add().is_err());
        assert_eq!(fs::read(&path).unwrap(), pristine);
        fs::remove_file(path).unwrap();
    }
}
