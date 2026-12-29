//! Single-project queue with optional private, immutable source submissions.
//! Acceptance records independent review. The hub never verifies binaries.
use crate::jobs;
use rusqlite::{params, Connection, OptionalExtension, TransactionBehavior};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const MAX_TASKS: usize = 5000;
/// A claim ends after this many lease periods, however often it is renewed.
const MAX_LEASES: i64 = 3;
const MAX_BYTES: i64 = 16 * 1024 * 1024;
const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

#[derive(Debug)]
pub enum Error {
    WrongPin,
    Quota(&'static str),
    Conflict(&'static str),
    Missing,
    Invalid(&'static str),
    Sql(rusqlite::Error),
}

impl From<rusqlite::Error> for Error {
    fn from(value: rusqlite::Error) -> Self {
        Self::Sql(value)
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Action<'a> {
    /// Resume the oldest claim of this key, otherwise reserve the first ready function.
    Next,
    /// Reserve one more function, up to the account's claim limit.
    Another,
    Claim(&'a str),
    Renew(&'a str, i64),
    Release(&'a str, i64),
    Revise(&'a str, i64),
    Submit(&'a str, i64, &'a str, Option<&'a str>, &'a str),
    Accept(&'a str, i64),
    Return(&'a str, i64, &'a str),
}

fn valid_key(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
}

/// Called once during the operator's bootstrap transaction.
pub fn init(db: &Connection) -> Result<(), Error> {
    db.execute_batch(
        "CREATE TABLE hub_tasks (
            id TEXT PRIMARY KEY NOT NULL,
            bytes INTEGER NOT NULL CHECK(bytes BETWEEN 1 AND 16777216),
            status TEXT NOT NULL DEFAULT 'ready',
            owner TEXT,
            token INTEGER NOT NULL DEFAULT 0,
            expires_at INTEGER,
            reference TEXT,
            reviewer TEXT,
            source_sha256 TEXT,
            CHECK (
              (status='ready' AND owner IS NULL AND token=0 AND expires_at IS NULL
                  AND reference IS NULL AND reviewer IS NULL AND source_sha256 IS NULL) OR
              (status='claimed' AND owner IS NOT NULL AND token>0 AND expires_at IS NOT NULL
                  AND reference IS NULL AND reviewer IS NULL AND source_sha256 IS NULL) OR
              (status='submitted' AND owner IS NOT NULL AND token>0 AND expires_at IS NULL
                  AND reference IS NOT NULL AND reviewer IS NULL) OR
              (status='accepted' AND owner IS NOT NULL AND token>0 AND expires_at IS NULL
                  AND reference IS NOT NULL AND reviewer IS NOT NULL AND owner<>reviewer)
            )
        ) STRICT;
        CREATE INDEX hub_claims ON hub_tasks(owner) WHERE status='claimed';
        CREATE INDEX hub_next ON hub_tasks(status, id);
        CREATE TABLE hub_events (
            seq INTEGER PRIMARY KEY,
            task TEXT NOT NULL REFERENCES hub_tasks(id),
            kind TEXT NOT NULL CHECK(kind IN ('import','claim','renew','release','expire','submit','accept','return')),
            actor TEXT,
            at INTEGER NOT NULL,
            token INTEGER NOT NULL,
            expires_at INTEGER,
            reference TEXT,
            source_sha256 TEXT
        ) STRICT;
        CREATE TABLE hub_sources (
            task TEXT NOT NULL REFERENCES hub_tasks(id),
            token INTEGER PRIMARY KEY CHECK(token>0),
            author TEXT NOT NULL,
            body TEXT NOT NULL CHECK(length(CAST(body AS BLOB)) BETWEEN 1 AND 262144),
            sha256 TEXT NOT NULL CHECK(length(sha256)=64 AND sha256 NOT GLOB '*[^0-9a-f]*')
        ) STRICT;
        CREATE TRIGGER hub_source_update BEFORE UPDATE ON hub_sources
            BEGIN SELECT RAISE(ABORT, 'immutable source'); END;
        CREATE TRIGGER hub_source_delete BEFORE DELETE ON hub_sources
            BEGIN SELECT RAISE(ABORT, 'immutable source'); END;
        CREATE INDEX hub_history ON hub_events(task, seq);
        CREATE TRIGGER hub_append_only_update BEFORE UPDATE ON hub_events
            BEGIN SELECT RAISE(ABORT, 'immutable event'); END;
        CREATE TRIGGER hub_append_only_delete BEFORE DELETE ON hub_events
            BEGIN SELECT RAISE(ABORT, 'immutable event'); END;"
    )?;
    jobs::init(db)?;
    crate::quota::init(db)?;
    crate::accounts::init(db)?;
    crate::join::init(db)?;
    Ok(())
}

/// Identical rows are retry-safe. Conflicting metadata or exceeding the project
/// cap rolls back the entire batch, including all of its import events.
pub fn import(db: &mut Connection, functions: &[(String, i64)], now: i64) -> Result<usize, Error> {
    if functions.is_empty() || functions.len() > MAX_TASKS {
        return Err(Error::Invalid("expected 1 to 5000 functions"));
    }
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    let mut added = 0;
    {
        let mut insert = tx.prepare(
            "INSERT INTO hub_tasks(id,bytes) VALUES (?1,?2) ON CONFLICT(id) DO NOTHING",
        )?;
        let mut lookup = tx.prepare("SELECT bytes FROM hub_tasks WHERE id=?1")?;
        let mut log = tx.prepare(
            "INSERT INTO hub_events(task,kind,at,token) VALUES (?1,'import',?2,0)",
        )?;
        for (id, size) in functions {
            if !valid_key(id) || !(1..=MAX_BYTES).contains(size) {
                return Err(Error::Invalid("invalid function ID or size"));
            }
            if insert.execute(params![id, size])? == 1 {
                log.execute(params![id, now])?;
                added += 1;
            } else if lookup.query_row([id], |row| row.get::<_, i64>(0))? != *size {
                return Err(Error::Conflict(
                    "function already exists with a different size",
                ));
            }
        }
    }
    let total: i64 = tx.query_row("SELECT count(*) FROM hub_tasks", [], |r| r.get(0))?;
    if total > MAX_TASKS as i64 {
        return Err(Error::Conflict("project limit of 5000 functions reached"));
    }
    tx.commit()?;
    Ok(added)
}

#[derive(serde::Serialize)]
struct Task {
    id: String,
    bytes: i64,
    status: String,
    owner: Option<String>,
    token: i64,
    expires_at: Option<i64>,
    reference: Option<String>,
    reviewer: Option<String>,
    source_sha256: Option<String>,
    verification: Option<String>,
    model: Option<String>,
}

impl Task {
    fn from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            bytes: row.get(1)?,
            status: row.get(2)?,
            owner: row.get(3)?,
            token: row.get(4)?,
            expires_at: row.get(5)?,
            reference: row.get(6)?,
            reviewer: row.get(7)?,
            source_sha256: row.get(8)?,
            verification: row.get(9)?,
            model: row.get(10)?,
        })
    }

    fn clear(&mut self) {
        self.status = "ready".to_owned();
        self.owner = None;
        self.token = 0;
        self.expires_at = None;
        self.reference = None;
        self.reviewer = None;
        self.source_sha256 = None;
        self.verification = None;
        self.model = None;
    }
}

fn task(db: &Connection, id: &str) -> Result<Task, Error> {
    db.query_row(
        "SELECT id,bytes,status,owner,token,expires_at,reference,reviewer,source_sha256,c.state,m.model
         FROM hub_tasks LEFT JOIN hub_checks c USING(token) LEFT JOIN hub_models m USING(token) WHERE id=?1",
        [id],
        Task::from_row,
    )
    .optional()?
    .ok_or(Error::Missing)
}

/// One consistent snapshot. Public requests only query counters. Expiry is
/// visible without a timer thread or any writes from GET requests.
pub fn board(db: &mut Connection, private: bool, now: i64) -> Result<Value, Error> {
    let tx = db.transaction()?;
    if !private {
        let result=crate::accounts::public(&tx)?;
        tx.commit()?;
        return Ok(result);
    }
    let counts = tx.query_row(
        "SELECT count(*) FILTER(WHERE status='ready' OR expires_at<=?1),
                count(*) FILTER(WHERE status='claimed' AND expires_at>?1),
                count(*) FILTER(WHERE status='submitted'),
                count(*) FILTER(WHERE status='accepted'),
                count(*), coalesce(sum(bytes),0),
                coalesce(sum(bytes) FILTER(WHERE status='accepted'),0)
         FROM hub_tasks",
        [now],
        |r| {
            Ok(json!({
                "ready": r.get::<_, i64>(0)?,
                "claimed": r.get::<_, i64>(1)?,
                "submitted": r.get::<_, i64>(2)?,
                "accepted": r.get::<_, i64>(3)?,
                "total": r.get::<_, i64>(4)?,
                "bytes": r.get::<_, i64>(5)?,
                "accepted_bytes": r.get::<_, i64>(6)?,
            }))
        },
    )?;
    let mut tasks = Vec::new();
    {
        let mut stmt = tx.prepare(
            "SELECT id,bytes,status,owner,token,expires_at,reference,reviewer,source_sha256,
             CASE WHEN c.deadline<=?1 THEN
                CASE WHEN c.attempts>=?2 THEN 'held' ELSE 'queued' END
             ELSE c.state END, m.model
             FROM hub_tasks LEFT JOIN hub_checks c USING(token) LEFT JOIN hub_models m USING(token) ORDER BY id",
        )?;
        for row in stmt.query_map(params![now, jobs::MAX_ATTEMPTS], Task::from_row)? {
            let mut t = row?;
            if t.expires_at.is_some_and(|when| when <= now) {
                t.clear();
            }
            tasks.push(t);
        }
    }
    let mut result = json!({"counts": counts, "tasks": tasks});
    result["verification_enabled"] = json!(jobs::enabled(&tx)?);
    result["checker"] = jobs::status(&tx,now)?;
    tx.commit()?;
    Ok(result)
}

/// Reap stale leases only under the writer lock before assigning work.
/// Expiry events retain the previous fencing token, even for a same-owner retry.
fn expire(tx: &Connection, now: i64) -> Result<(), Error> {
    tx.execute(
        "INSERT INTO hub_events(task,kind,actor,at,token,expires_at)
         SELECT id,'expire',owner,?1,token,expires_at FROM hub_tasks
         WHERE status='claimed' AND expires_at<=?1",
        [now],
    )?;
    tx.execute(
        "UPDATE hub_tasks SET status='ready',owner=NULL,token=0,expires_at=NULL
         WHERE status='claimed' AND expires_at<=?1",
        [now],
    )?;
    Ok(())
}

fn assign(
    tx: &Connection,
    actor: &str,
    id: Option<&str>,
    another: bool,
    now: i64,
    until: i64,
) -> Result<Option<Task>, Error> {
    expire(tx, now)?;
    if !another {
        let held: Option<String> = tx
            .query_row(
                "SELECT id FROM hub_tasks WHERE status='claimed' AND owner=?1 AND (?2 IS NULL OR id=?2)
                 ORDER BY token LIMIT 1",
                params![actor, id],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(active) = held {
            // Returning a lost response never extends a lease.
            return task(tx, &active).map(Some);
        }
    }
    let (held, limit) = crate::quota::claims(tx, actor, now)?;
    if held >= limit {
        return Err(Error::Conflict("Claim limit reached. Submit or release a function first."));
    }
    crate::quota::claim_rate(tx, actor, now)?;
    let key = match id {
        Some(id) => id.to_owned(),
        None => {
            let first: Option<String> = tx
                .query_row(
                    // Prefer work that has a brief. Offer what this account gave up in the last day last.
                    "SELECT id FROM hub_tasks t WHERE status='ready' ORDER BY EXISTS(
                        SELECT 1 FROM hub_events e WHERE e.task=t.id AND e.kind IN ('release','expire') AND e.at>?2
                        AND e.actor IN (SELECT ?1 UNION SELECT member FROM hub_accounts
                            WHERE github_id=(SELECT github_id FROM hub_accounts WHERE member=?1))),
                     NOT EXISTS(SELECT 1 FROM hub_briefs b WHERE b.task=t.id), id LIMIT 1",
                    params![actor, now - 86_400],
                    |r| r.get(0),
                )
                .optional()?;
            let Some(id) = first else {
                return Ok(None);
            };
            id
        }
    };
    let mut t = task(tx, &key)?;
    if t.status != "ready" {
        return Err(Error::Conflict("function is not available"));
    }
    // Allocate a project-wide assignment number from the append-only event
    // sequence in this same IMMEDIATE transaction.
    t.token = tx.query_row("SELECT coalesce(max(seq),0)+1 FROM hub_events", [], |r| {
        r.get(0)
    })?;
    if t.token > MAX_SAFE_INTEGER {
        return Err(Error::Conflict("claim sequence exhausted"));
    }
    t.status = "claimed".into();
    t.owner = Some(actor.to_owned());
    t.expires_at = Some(until);
    save(tx, &t, "claim", actor, now, t.token)?;
    Ok(Some(t))
}

fn save(
    tx: &Connection,
    t: &Task,
    kind: &str,
    actor: &str,
    now: i64,
    token: i64,
) -> Result<(), Error> {
    tx.execute(
        "UPDATE hub_tasks SET status=?2,owner=?3,token=?4,expires_at=?5,
          reference=?6,reviewer=?7,source_sha256=?8 WHERE id=?1",
        params![t.id, t.status, t.owner, t.token, t.expires_at, t.reference, t.reviewer, t.source_sha256],
    )?;
    tx.execute(
        "INSERT INTO hub_events(task,kind,actor,at,token,expires_at,reference,source_sha256)
         VALUES(?1,?2,?3,?4,?5,?6,?7,?8)",
        params![t.id, kind, actor, now, token, t.expires_at, t.reference, t.source_sha256],
    )?;
    Ok(())
}

const MAX_SOURCE: usize = 262_144;

fn attach(tx: &Connection, id: &str, token: i64, actor: &str, body: &str) -> Result<String, Error> {
    if body.len() > MAX_SOURCE
        || body.trim().is_empty()
        || body.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
    {
        return Err(Error::Invalid("expected nonblank UTF-8 source up to 262144 bytes"));
    }
    // Hash the precise UTF-8 representation. Never normalize whitespace or execute it.
    let digest = format!("{:x}", Sha256::digest(body.as_bytes()));
    tx.execute(
        "INSERT INTO hub_sources(task,token,author,body,sha256) VALUES(?1,?2,?3,?4,?5)",
        params![id, token, actor, body, digest],
    )?;
    Ok(digest)
}

/// Source is private to the original author and review roles. A different
/// agent holding the same function on a later lease obtains no prior source.
pub fn source(
    db: &Connection,
    actor: &str,
    can_review: bool,
    id: &str,
    token: i64,
) -> Result<Value, Error> {
    if !valid_key(actor) || !valid_key(id) || token <= 0 {
        return Err(Error::Missing);
    }
    let (body, digest): (String, String) = db
        .query_row(
            "SELECT body,sha256 FROM hub_sources
             WHERE task=?1 AND token=?2 AND (?4 OR author=?3 OR author IN (SELECT member FROM hub_accounts
             WHERE github_id=(SELECT github_id FROM hub_accounts WHERE member=?3)))",
            params![id, token, actor.to_ascii_lowercase(), can_review],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or(Error::Missing)?;
    if digest != format!("{:x}", Sha256::digest(body.as_bytes())) {
        return Err(Error::Conflict("stored source digest mismatch"));
    }
    Ok(json!({"id": id, "token": token, "sha256": digest, "source": body}))
}

/// Immutable feedback is tied to the original assignment, never the next owner.
pub fn returns(db:&Connection, actor:&str, review:bool, request:Option<(&str,i64)>) -> Result<Value, Error> {
    let (id,token)=request.unzip();
    let mut stmt = db.prepare(
        "SELECT task,token,author,reviewer,at,reason FROM hub_returns
         WHERE (?2 OR author=?1 OR author IN (SELECT member FROM hub_accounts
         WHERE github_id=(SELECT github_id FROM hub_accounts WHERE member=?1))) AND (?3 IS NULL OR (task=?3 AND token=?4))
         ORDER BY at DESC,token DESC LIMIT 20")?;
    let rows=stmt.query_map(params![actor,review,id,token],|r|Ok(json!({
        "id":r.get::<_,String>(0)?, "token":r.get::<_,i64>(1)?,
        "author":r.get::<_,String>(2)?, "reviewer":r.get::<_,String>(3)?,
        "at":r.get::<_,i64>(4)?, "reason":r.get::<_,String>(5)?,
    })))?.collect::<rusqlite::Result<Vec<_>>>()?;
    if request.is_some() && rows.is_empty() { return Err(Error::Missing); }
    Ok(json!(rows))
}

pub fn act(
    db: &mut Connection,
    actor: &str,
    can_review: bool,
    action: Action<'_>,
    now: i64,
    lease_seconds: i64,
) -> Result<Option<Value>, Error> {
    use Action::*;
    if !valid_key(actor)
        || !(1..=86400).contains(&lease_seconds)
        || !(0..=MAX_SAFE_INTEGER - lease_seconds).contains(&now)
    {
        return Err(Error::Invalid("invalid actor, clock or lease"));
    }
    let actor = actor.to_ascii_lowercase();
    let until = now + lease_seconds;
    let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
    if matches!(action,Submit(..)|Revise(..)|Accept(..)|Return(..))
        && crate::accounts::identity(&tx,&actor)?.is_none() {
        return Err(Error::Conflict("Link your GitHub account before submitting or reviewing."));
    }
    let result = match action {
        Next => assign(&tx, &actor, None, false, now, until)?,
        Another => assign(&tx, &actor, None, true, now, until)?,
        Claim(id) if valid_key(id) => assign(&tx, &actor, Some(id), false, now, until)?,
        Claim(_) => return Err(Error::Invalid("invalid function ID")),
        Revise(id, token) => {
            if !valid_key(id) || token <= 0 {
                return Err(Error::Invalid("invalid function ID or token"));
            }
            let mut prior = task(&tx, id)?;
            if prior.token != token
                || prior.status != "submitted"
                || !crate::accounts::same(&tx, &actor, prior.owner.as_deref().unwrap_or_default())?
                || !matches!(prior.verification.as_deref(), Some("mismatch" | "compile_error" | "unsupported"))
                || !jobs::enabled(&tx)?
            {
                return Err(Error::Conflict("current failed submission by this author required"));
            }
            // A return by the author followed by a claim in the same transaction
            // denotes a revision. A full claim allowance rolls both events back.
            // History, source and terminal check stay bound to the previous token.
            prior.clear();
            save(&tx, &prior, "return", &actor, now, token)?;
            assign(&tx, &actor, Some(id), false, now, until)?
        }
        Renew(id, token)
        | Release(id, token)
        | Submit(id, token, _, _, _)
        | Accept(id, token)
        | Return(id, token, _) => {
            if !valid_key(id) || token <= 0 {
                return Err(Error::Invalid("invalid function ID or token"));
            }
            let mut t = task(&tx, id)?;
            if token != t.token {
                return Err(Error::Conflict("outdated token"));
            }
            let mine = t.owner.as_deref() == Some(actor.as_str());
            if matches!(action, Accept(..) | Return(..)) {
                let author=crate::accounts::identity(&tx,t.owner.as_deref().unwrap_or_default())?;
                if !can_review || mine || author.is_none() || author==crate::accounts::identity(&tx,&actor)? {
                    return Err(Error::Conflict("independent reviewer required"));
                }
                if t.status != "submitted" {
                    return Err(Error::Conflict("submission required"));
                }
            } else if !(mine || matches!(action, Renew(..) | Release(..))
                && crate::accounts::same(&tx, &actor, t.owner.as_deref().unwrap_or_default())?)
                || t.status != "claimed" || t.expires_at.is_none_or(|when| when <= now) {
                return Err(Error::Conflict("live claim required"));
            }
            let kind = match action {
                Renew(..) => {
                    let expires = t.expires_at.unwrap_or(now);
                    if (expires - now) * 2 > lease_seconds {
                        // Plenty of time left. Nothing to record.
                        return Ok(Some(json!(t)));
                    }
                    let claimed: i64 = tx.query_row(
                        "SELECT at FROM hub_events WHERE task=?1 AND token=?2 AND kind='claim'",
                        params![id, token], |r| r.get(0))?;
                    let until = until.min(claimed + MAX_LEASES * lease_seconds);
                    if until <= expires {
                        return Err(Error::Conflict("This claim has used its longest time. Submit or release it."));
                    }
                    t.expires_at = Some(until);
                    "renew"
                }
                Release(..) => {
                    t.clear();
                    "release"
                }
                Submit(_, _, reference, body, model) => {
                    if body.is_none() && jobs::enabled(&tx)? {
                        return Err(Error::Invalid("Automatic verification requires C++ source."));
                    }
                    if !valid_key(reference) {
                        return Err(Error::Invalid("expected an opaque result reference"));
                    }
                    if !model.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
                        || model.len()>64 || !model.bytes().all(|b|b.is_ascii_alphanumeric() || matches!(b,b'_'|b'.'|b'+'|b'-')) {
                        return Err(Error::Invalid("Specify a model label of 1–64 characters or none."));
                    }
                    let model=model.to_ascii_lowercase();
                    tx.execute("INSERT INTO hub_models(token,model) VALUES(?1,?2)",params![token,model])?;
                    t.model=Some(model);
                    crate::quota::check(&tx, &actor, now, body.map_or(0, str::len))?;
                    if let Some(body) = body {
                        t.source_sha256 = Some(attach(&tx, id, token, &actor, body)?);
                        t.verification = jobs::submit(&tx, token)?;
                    }
                    t.status = "submitted".into();
                    t.expires_at = None;
                    t.reference = Some(reference.to_owned());
                    "submit"
                }
                Accept(..) => {
                    if t.verification.as_deref().is_some_and(|outcome| outcome != "exact") {
                        return Err(Error::Conflict("an exact verification result is required"));
                    }
                    t.status = "accepted".into();
                    t.reviewer = Some(actor.clone());
                    "accept"
                }
                Return(_, _, reason) => {
                    if reason.trim().is_empty() || reason.chars().count() > 1000
                        || reason.chars().any(|c| c.is_control() && !matches!(c, '\t' | '\n' | '\r'))
                    {
                        return Err(Error::Invalid("expected a nonblank return reason of 1–1000 characters"));
                    }
                    tx.execute("INSERT INTO hub_returns(token,task,author,reviewer,at,reason)
                                VALUES(?1,?2,?3,?4,?5,?6)",
                               params![token,id,t.owner,actor,now,reason])?;
                    jobs::cancel(&tx, token)?;
                    t.clear();
                    "return"
                }
                Next | Another | Claim(..) | Revise(..) => unreachable!(),
            };
            save(&tx, &t, kind, &actor, now, token)?;
            Some(t)
        }
    };
    tx.commit()?;
    Ok(result.map(|t| json!(t)))
}

/// Free every live claim of a removed key. Submitted work stays.
pub fn release_all(tx: &Connection, owner: &str, actor: &str, now: i64) -> Result<(), Error> {
    expire(tx, now)?;
    let held = tx.prepare("SELECT id FROM hub_tasks WHERE status='claimed' AND owner=?1")?
        .query_map([owner], |r| r.get::<_, String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
    for id in held {
        let mut t = task(tx, &id)?;
        let token = t.token;
        t.clear();
        save(tx, &t, "release", actor, now, token)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Action::*;
    use super::*;
    use std::sync::{Arc, Barrier};

    fn seeded() -> Connection {
        let mut db = Connection::open_in_memory().unwrap();
        init(&db).unwrap();
        crate::accounts::seed(&db);
        import(&mut db, &[("b".into(), 17), ("a".into(), 19)], 100).unwrap();
        db
    }

    fn events(db: &Connection) -> i64 {
        db.query_row("SELECT count(*) FROM hub_events", [], |r| r.get(0)).unwrap()
    }

    fn perform(db: &mut Connection, actor: &str, action: Action<'_>, now: i64) -> Value {
        act(db, actor, true, action, now, 10).unwrap().unwrap()
    }

    #[test]
    fn imports_are_bounded_atomic_and_idempotent() {
        let mut db = seeded();
        let held = perform(&mut db, "sam", Next, 100);
        assert_eq!(import(&mut db, &[("a".into(), 19)], 101).unwrap(), 0);
        for (id, size) in [("a", 21), ("../local.cpp", 3), ("c", 0), ("c", MAX_BYTES + 1)] {
            assert!(import(&mut db, &[("z".into(), 1), (id.into(), size)], 102).is_err());
        }
        let over_limit: Vec<_> = (0..MAX_TASKS - 1).map(|n| (format!("fn{n}"), 1)).collect();
        assert!(import(&mut db, &over_limit, 103).is_err());
        let snap = board(&mut db, true, 104).unwrap();
        assert_eq!(snap["counts"]["total"], 2);
        assert_eq!(snap["tasks"][0], held);
        assert_eq!(events(&db), 3);
    }

    #[test]
    fn next_resumes_current_lease_and_rejects_wrong_actor() {
        let mut db = seeded();
        let first = perform(&mut db, "sam", Next, 100);
        assert_eq!(first["id"], "a");
        assert_eq!(first["expires_at"], 110);
        assert_eq!(perform(&mut db, "SAM", Claim("a"), 101), first);
        assert_eq!(perform(&mut db, "sam", Next, 102), first);
        let token = first["token"].as_i64().unwrap();
        crate::quota::configure(&mut db, None, None, None, None, Some(1)).unwrap();
        for more in [Claim("b"), Another] {
            assert!(matches!(act(&mut db, "sam", false, more, 103, 10), Err(Error::Conflict(_))));
        }
        for action in [Claim("a"), Renew("a", token), Release("a", token), Submit("a", token, "R1", None, "none")] {
            assert!(act(&mut db, "bob", true, action, 104, 10).is_err());
        }
        assert_eq!(events(&db), 3);
        let other = perform(&mut db, "bob", Next, 105);
        assert_eq!(other["id"], "b");
        assert_ne!(other["token"], first["token"]);
        assert!(act(&mut db, "alice", false, Next, 105, 10).unwrap().is_none());
        assert_eq!(perform(&mut db, "sam", Renew("a", token), 106)["expires_at"], 116);
        assert_eq!(perform(&mut db, "sam", Release("a", token), 107)["token"], 0);
        assert_ne!(perform(&mut db, "sam", Next, 108)["token"], token);
    }

    #[test]
    fn renewing_is_bounded_and_released_work_goes_to_the_back() {
        let mut db = seeded();
        let first = perform(&mut db, "sam", Next, 100);
        let (id, token) = (first["id"].as_str().unwrap().to_owned(), first["token"].as_i64().unwrap());
        let before = events(&db);
        for _ in 0..5 { assert_eq!(perform(&mut db, "sam", Renew(&id, token), 101)["expires_at"], 110); }
        assert_eq!(events(&db), before);
        for (now, until) in [(106, 116), (112, 122), (118, 128), (124, 130)] {
            assert_eq!(perform(&mut db, "sam", Renew(&id, token), now)["expires_at"], until);
        }
        assert!(matches!(act(&mut db, "sam", false, Renew(&id, token), 126, 10), Err(Error::Conflict(r)) if r.contains("longest")));
        perform(&mut db, "sam", Release(&id, token), 127);
        assert_ne!(perform(&mut db, "sam", Next, 128)["id"], id.as_str());
        assert_eq!(perform(&mut db, "alice", Next, 128)["id"], id.as_str());
    }

    #[test]
    fn several_claims_are_explicit_and_each_keeps_its_own_token() {
        let mut db = seeded();
        import(&mut db, &[("c".into(), 5), ("d".into(), 5)], 100).unwrap();
        crate::quota::configure(&mut db, None, None, None, None, Some(3)).unwrap();
        let a = perform(&mut db, "sam", Next, 100);
        let c = perform(&mut db, "sam", Claim("c"), 101);
        assert_eq!(perform(&mut db, "sam", Claim("c"), 102), c);
        assert_eq!(perform(&mut db, "sam", Next, 102), a);
        let b = perform(&mut db, "sam", Another, 103);
        assert_eq!((&a["id"], &b["id"], &c["id"]), (&json!("a"), &json!("b"), &json!("c")));
        assert!(act(&mut db, "sam", false, Another, 104, 10).is_err());
        assert!(act(&mut db, "sam", false, Claim("d"), 104, 10).is_err());
        let token = |t: &Value| t["token"].as_i64().unwrap();
        assert!(act(&mut db, "sam", false, Release("b", token(&c)), 104, 10).is_err());
        perform(&mut db, "sam", Submit("c", token(&c), "r", None, "none"), 104);
        perform(&mut db, "sam", Release("a", token(&a)), 105);
        assert_eq!(perform(&mut db, "sam", Next, 106), b);
        assert_eq!(perform(&mut db, "sam", Claim("d"), 107)["id"], "d");
        assert_eq!(board(&mut db, true, 107).unwrap()["counts"]["claimed"], 2);
    }

    #[test]
    fn expiry_is_visible_without_writes_and_fences_previous_claim() {
        let mut db = seeded();
        let expired = perform(&mut db, "sam", Next, 100)["token"].as_i64().unwrap();
        db.pragma_update(None, "query_only", true).unwrap();
        let snap = board(&mut db, true, 110).unwrap();
        assert_eq!(snap["counts"]["ready"], 2);
        assert_eq!(snap["counts"]["claimed"], 0);
        assert_eq!(snap["tasks"][0]["status"], "ready");
        assert_eq!(snap["tasks"][0]["token"], 0);
        assert!(snap["tasks"][0]["owner"].is_null());
        assert_eq!(events(&db), 3);
        db.pragma_update(None, "query_only", false).unwrap();
        assert!(act(&mut db, "sam", true, Renew("a", expired), 110, 10).is_err());
        let renewed = perform(&mut db, "sam", Claim("a"), 110);
        assert_ne!(renewed["token"], expired);
        assert!(act(&mut db, "sam", false, Submit("a", expired, "old", None, "none"), 111, 10).is_err());
        assert_eq!(events(&db), 5); // Two imports, first claim, expiry and new claim.
    }

    #[test]
    fn independent_review_binds_one_submission_and_returns_preserve_history() {
        let mut db = seeded();
        let token = perform(&mut db, "worker", Next, 100)["token"].as_i64().unwrap();
        for reference in ["", "C:/temp/out.cpp", "https://example.com", "file\nname"] {
            assert!(act(&mut db, "worker", false, Submit("a", token, reference, None, "none"), 101, 10).is_err());
        }
        perform(&mut db, "worker", Submit("a", token, "opaqueRef", None, "none"), 102);
        assert!(act(&mut db, "WORKER", true, Accept("a", token), 110, 10).is_err());
        assert!(act(&mut db, "peer", false, Accept("a", token), 110, 10).is_err());
        assert!(act(&mut db, "worker", true, Release("a", token), 110, 10).is_err());
        assert_eq!(perform(&mut db, "worker", Next, 111)["id"], "b");
        let returned = perform(&mut db, "peer", Return("a", token, "revise"), 112);
        assert_eq!(returned["status"], "ready");
        assert!(returned["reference"].is_null());
        let replacement = perform(&mut db, "alex", Next, 113)["token"].as_i64().unwrap();
        perform(&mut db, "alex", Submit("a", replacement, "nextRef", None, "none"), 114);
        assert!(act(&mut db, "peer", true, Accept("a", token), 115, 10).is_err());
        let verified = perform(&mut db, "peer", Accept("a", replacement), 116);
        assert_eq!(verified["reviewer"], "peer");
        assert_eq!(verified["reference"], "nextRef");
        assert!(act(&mut db, "peer", true, Return("a", replacement, "revise"), 117, 10).is_err());
        let public = board(&mut db, false, 118).unwrap();
        assert_eq!(public, json!({
            "accounts":[{"login":"alex","functions":1,"bytes":19}],
            "models":[{"model":"none","functions":1,"bytes":19,"self_reported":true}],
            "counts": {"accepted":1,
                       "total":2, "bytes":36, "accepted_bytes":19}
        }));
        let old: String = db.query_row(
            "SELECT reference FROM hub_events WHERE kind='submit' AND token=?1",
            [token], |r| r.get(0)
        ).unwrap();
        assert_eq!(old, "opaqueRef");
        assert!(db.execute("DELETE FROM hub_events", []).is_err());
        assert!(db.execute("UPDATE hub_events SET actor='x'", []).is_err());
    }

    #[test]
    fn private_source_is_bound_to_the_author_and_original_token() {
        let mut db = seeded();
        let token = perform(&mut db, "alice", Next, 100)["token"].as_i64().unwrap();
        let cpp = "// synthetic π\r\nint increment(int x) {\n\treturn x + 1;\n}\n";
        let digest = format!("{:x}", Sha256::digest(cpp.as_bytes()));
        let sub = perform(&mut db, "alice", Submit("a", token, "v1", Some(cpp), "none"), 101);
        assert_eq!(sub["source_sha256"], digest);
        assert!(sub.get("source").is_none());
        for private in [false, true] {
            let snapshot = board(&mut db, private, 102).unwrap().to_string();
            assert!(!snapshot.contains("increment"));
            assert_eq!(snapshot.contains(&digest), private);
        }
        let saved = source(&db, "alice", false, "a", token).unwrap();
        assert_eq!(saved, json!({"id":"a", "token":token, "source":cpp, "sha256":digest}));
        assert_eq!(source(&db, "peer", true, "a", token).unwrap(), saved);
        assert!(matches!(source(&db, "bob", false, "a", token), Err(Error::Missing)));
        assert!(matches!(source(&db, "peer", true, "b", token), Err(Error::Missing)));
        let returned = perform(&mut db, "peer", Return("a", token, "revise"), 103);
        assert!(returned["source_sha256"].is_null());
        let leased = perform(&mut db, "bob", Next, 104)["token"].as_i64().unwrap();
        assert!(matches!(source(&db, "bob", false, "a", token), Err(Error::Missing)));
        perform(&mut db, "bob", Submit("a", leased, "v2", None, "none"), 105);
        perform(&mut db, "peer", Accept("a", leased), 106);
        assert!(matches!(source(&db, "peer", true, "a", leased), Err(Error::Missing)));
        assert_eq!(source(&db, "alice", false, "a", token).unwrap(), saved);
        assert!(db.execute("UPDATE hub_sources SET body='new'", []).is_err());
        assert!(db.execute("DELETE FROM hub_sources", []).is_err());
    }

    #[test]
    fn source_byte_limit_and_failed_event_are_atomic() {
        let mut db = seeded();
        let token = perform(&mut db, "sam", Next, 100)["token"].as_i64().unwrap();
        let at_limit = "π".repeat(MAX_SOURCE / 2);
        let oversized = format!("{at_limit}!");
        for body in ["", " \t\r\n", "x\0y", "a\u{1b}b", "z\u{85}", oversized.as_str()] {
            let bad = Submit("a", token, "result", Some(body), "none");
            assert!(matches!(act(&mut db, "sam", false, bad, 101, 10), Err(Error::Invalid(_))));
        }
        db.execute_batch(
            "CREATE TRIGGER fail_submission BEFORE INSERT ON hub_events
             WHEN NEW.kind='submit' BEGIN SELECT RAISE(ABORT, 'fail'); END;",
        ).unwrap();
        let send = Submit("a", token, "result", Some(&at_limit), "none");
        assert!(matches!(act(&mut db, "sam", false, send, 102, 10), Err(Error::Sql(_))));
        assert_eq!(events(&db), 3);
        assert_eq!(task(&db, "a").unwrap().status, "claimed");
        assert!(matches!(source(&db, "sam", false, "a", token), Err(Error::Missing)));
        db.execute_batch("DROP TRIGGER fail_submission").unwrap();
        let submitted = perform(&mut db, "sam", send, 103);
        let accepted = perform(&mut db, "peer", Accept("a", token), 104);
        let saved = source(&db, "peer", true, "a", token).unwrap();
        assert_eq!(saved["source"], at_limit);
        assert_eq!(saved["sha256"], submitted["source_sha256"]);
        assert_eq!(saved["sha256"], accepted["source_sha256"]);
    }

    #[test]
    fn separate_connections_race_one_claim_and_resume_after_reopen() {
        let path = std::env::temp_dir().join(format!(
            "hub-unit-{}-{}.sqlite3",
            std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        std::fs::File::create_new(&path).unwrap();
        {
            let mut db = Connection::open(&path).unwrap();
            init(&db).unwrap();
            import(&mut db, &[("task".into(), 7)], 1).unwrap();
        }
        let gate = Arc::new(Barrier::new(6));
        let winners = std::thread::scope(|scope| {
            let mut workers = vec![];
            for index in 0..6 {
                let gate = gate.clone();
                let file = &path;
                workers.push(scope.spawn(move || {
                    let mut db = Connection::open(file).unwrap();
                    db.busy_timeout(std::time::Duration::from_secs(5)).unwrap();
                    gate.wait();
                    match act(&mut db, &format!("agent{index}"), false, Claim("task"), 10, 60) {
                        Ok(Some(row)) => Some(row),
                        Err(Error::Conflict(_)) => None,
                        other => panic!("unexpected concurrent claim result {other:?}"),
                    }
                }));
            }
            workers.into_iter().filter_map(|w| w.join().unwrap()).collect::<Vec<_>>()
        });
        assert_eq!(winners.len(), 1);
        let mut db = Connection::open(&path).unwrap();
        let owner = winners[0]["owner"].as_str().unwrap();
        assert_eq!(perform(&mut db, owner, Next, 12), winners[0]);
        assert_eq!(events(&db), 2);
        drop(db);
        std::fs::remove_file(&path).unwrap();
    }
}
