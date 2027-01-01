//! One opt-in verifier credential per board. Only immutable source submissions
//! made while enabled enter this queue. Verification never accepts a task.
use crate::store::Error;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const LEASE_SECONDS: i64 = 180;
pub const MAX_ATTEMPTS: i64 = 5;

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE hub_verifier (
            id INTEGER PRIMARY KEY CHECK(id=1),
            key_hash BLOB CHECK(key_hash IS NULL OR (length(key_hash)=32 AND pin IS NOT NULL)),
            pin TEXT CHECK(pin IS NULL OR (length(pin)=64 AND pin NOT GLOB '*[^0-9a-f]*'))
        ) STRICT;
        INSERT INTO hub_verifier VALUES(1, NULL, NULL);"
    )?;
    protect_pin(db)?;
    create_checks(db)
}

fn protect_pin(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TRIGGER hub_protect_pin BEFORE UPDATE OF pin ON hub_verifier
         WHEN OLD.pin IS NOT NULL AND NEW.pin IS NOT OLD.pin
         BEGIN SELECT RAISE(ABORT, 'immutable verifier pin'); END;"
    )
}

fn create_checks(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE hub_checker (
            id INTEGER PRIMARY KEY CHECK(id=1),
            last_contact INTEGER,
            paused INTEGER NOT NULL CHECK(paused IN (0,1))
        ) STRICT;
        INSERT INTO hub_checker VALUES(1,NULL,0);
        CREATE TABLE hub_checks (
            token INTEGER PRIMARY KEY REFERENCES hub_sources(token),
            state TEXT NOT NULL CHECK(state IN ('queued','running','exact','mismatch',
                'compile_error','unsupported','worker_error','cancelled','held')),
            attempts INTEGER NOT NULL DEFAULT 0 CHECK(attempts>=0),
            lease TEXT UNIQUE,
            deadline INTEGER,
            CHECK ((state='running' AND lease IS NOT NULL AND deadline IS NOT NULL)
                OR (state<>'running' AND lease IS NULL AND deadline IS NULL))
        ) STRICT;
        CREATE INDEX hub_pending_checks ON hub_checks(state,token);
        CREATE TRIGGER hub_guard_accept BEFORE UPDATE OF status ON hub_tasks
        WHEN NEW.status='accepted' AND EXISTS(
            SELECT 1 FROM hub_checks WHERE token=NEW.token AND state<>'exact'
        ) BEGIN SELECT RAISE(ABORT, 'verification required'); END;"
    )
}

// Some early schema-3 boards have account limits but no held state. Rebuild
// the constrained table atomically, preserving checks, nonces and deadlines.
pub fn needs_upgrade(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row("SELECT NOT EXISTS(SELECT 1 FROM sqlite_schema
                 WHERE type='table' AND name='hub_checker')",[],|r|r.get(0))
}

pub fn upgrade(tx: &Transaction<'_>) -> rusqlite::Result<()> {
    if needs_upgrade(tx)? {
        tx.execute_batch(
            "DROP TRIGGER hub_guard_accept;
             DROP INDEX hub_pending_checks;
             ALTER TABLE hub_checks RENAME TO hub_checks_previous;"
        )?;
        create_checks(tx)?;
        tx.execute_batch(
            "INSERT INTO hub_checks(token,state,attempts,lease,deadline)
             SELECT token,state,attempts,lease,deadline FROM hub_checks_previous;
             DROP TABLE hub_checks_previous;"
        )?;
    }
    Ok(())
}

pub fn configure(tx: &Transaction<'_>, key: Option<&[u8]>, pin: Option<&str>) -> rusqlite::Result<bool> {
    // A disabled board retains its first pin so a future worker cannot mix
    // different verification inputs with an existing history of exact checks.
    if tx.execute(
        "UPDATE hub_verifier SET key_hash=?1,pin=coalesce(pin,?2)
         WHERE id=1 AND (pin IS NULL OR ?2 IS NULL OR pin=?2)", params![key,pin],
    )? != 1 {
        return Ok(false);
    }
    // Rotation is a fence, including for jobs another process is still working on.
    tx.execute_batch("UPDATE hub_checks SET state='queued',lease=NULL,deadline=NULL,
                      attempts=max(attempts-1,0) WHERE state='running';
                      UPDATE hub_checker SET last_contact=NULL,paused=0 WHERE id=1;")?;
    Ok(true)
}

/// Replace the pin after the operator compared both private manifests with
/// `callscope-verifier extends`. Accepted work keeps its result. Everything
/// else that was exact or in progress is checked again under the new pin.
/// Each pin a board has used is kept with the time of its replacement.
pub fn extend(tx: &Transaction<'_>, from: &str, pin: &str, now: i64) -> rusqlite::Result<Option<usize>> {
    let current: Option<String> = tx.query_row("SELECT pin FROM hub_verifier WHERE id=1", [], |r| r.get(0))?;
    tx.execute_batch("CREATE TABLE IF NOT EXISTS hub_previous_pins (
                          pin TEXT PRIMARY KEY, replaced_at INTEGER NOT NULL) STRICT;")?;
    let reused = tx.query_row("SELECT EXISTS(SELECT 1 FROM hub_previous_pins WHERE pin=?1)", [pin], |r| r.get::<_,bool>(0))?;
    if current.as_deref() != Some(from) || pin == from || reused {
        return Ok(None);
    }
    tx.execute("INSERT INTO hub_previous_pins VALUES(?1,?2)", params![from,now])?;
    tx.execute_batch("DROP TRIGGER hub_protect_pin;")?;
    tx.execute("UPDATE hub_verifier SET pin=?1 WHERE id=1", [pin])?;
    protect_pin(tx)?;
    let again = tx.execute(
        "UPDATE hub_checks SET attempts=CASE WHEN state='running' THEN max(attempts-1,0) ELSE 0 END,
                state='queued',lease=NULL,deadline=NULL
         WHERE state='running' OR (state='exact' AND EXISTS(
             SELECT 1 FROM hub_tasks t WHERE t.token=hub_checks.token AND t.status='submitted'))", [],
    )?;
    tx.execute("UPDATE hub_checker SET last_contact=NULL,paused=0 WHERE id=1", [])?;
    Ok(Some(again))
}

pub fn enabled(db: &Connection) -> rusqlite::Result<bool> {
    db.query_row("SELECT key_hash IS NOT NULL FROM hub_verifier WHERE id=1", [], |r| r.get(0))
}

pub fn authorized(tx: &Connection, digest: &[u8;32]) -> rusqlite::Result<bool> {
    tx.query_row(
        "SELECT key_hash IS ?1 FROM hub_verifier WHERE id=1",
        [&digest[..]], |r| r.get(0),
    )
}

pub fn submit(tx: &Transaction<'_>, token: i64) -> rusqlite::Result<Option<String>> {
    if !enabled(tx)? {
        return Ok(None);
    }
    tx.execute("INSERT INTO hub_checks(token,state) VALUES(?1,'queued')", [token])?;
    Ok(Some("queued".into()))
}

pub fn cancel(tx: &Transaction<'_>, token: i64) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE hub_checks SET state='cancelled',lease=NULL,deadline=NULL
         WHERE token=?1 AND state IN ('queued','running','held')", [token],
    )?;
    Ok(())
}

fn reap(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE hub_checks SET lease=NULL,deadline=NULL,
            state=CASE WHEN attempts>=?2 THEN 'held' ELSE 'queued' END
         WHERE state='running' AND deadline<=?1", params![now, MAX_ATTEMPTS],
    )?;
    Ok(())
}

fn check_pin(tx: &Transaction<'_>, pin: &str) -> Result<(), Error> {
    let matches = tx.query_row(
        "SELECT key_hash IS NOT NULL AND pin IS ?1 FROM hub_verifier WHERE id=1",
        [pin], |r| r.get::<_,bool>(0),
    )?;
    if !matches {
        return Err(Error::WrongPin);
    }
    Ok(())
}

pub fn heartbeat(tx:&Transaction<'_>, now:i64, paused:bool) -> rusqlite::Result<()> {
    tx.execute("UPDATE hub_checker SET last_contact=?1,paused=?2 WHERE id=1",
               params![now,paused])?;
    Ok(())
}

pub fn status(db:&Connection, now:i64) -> rusqlite::Result<Value> {
    db.query_row("SELECT CASE WHEN last_contact IS NULL OR last_contact<=?1 THEN 'offline'
                    WHEN paused THEN 'paused' ELSE 'online' END, last_contact,
                    (SELECT count(*) FROM hub_checks WHERE state IN ('queued','running','held'))
                  FROM hub_checker WHERE id=1", [now-300], |r| Ok(json!({
                    "state":r.get::<_,String>(0)?,
                    "last_contact":r.get::<_,Option<i64>>(1)?,
                    "waiting":r.get::<_,i64>(2)?,
                  })))
}

/// Current machine-exact results for every key of this member's account.
/// A replaced or returned attempt stays on its old token and is not counted.
/// Other accounts are never included. Callers omit a zero result so a member
/// who cannot see someone else's check never receives the outcome word.
pub fn machine_exact(db: &Connection, member: &str) -> rusqlite::Result<Value> {
    let (functions, bytes): (i64, i64) = db.query_row(
        "SELECT count(*), coalesce(sum(t.bytes),0)
         FROM hub_tasks t
         JOIN hub_checks c ON c.token=t.token
         WHERE c.state='exact' AND t.owner IN (
            SELECT ?1
            UNION
            SELECT member FROM hub_accounts
            WHERE github_id=(SELECT github_id FROM hub_accounts WHERE member=?1))",
        [member],
        |r| Ok((r.get(0)?, r.get(1)?)),
    )?;
    Ok(json!({"functions": functions, "bytes": bytes}))
}

pub fn contact(tx:&Transaction<'_>, pin:&str, now:i64, paused:bool) -> Result<Value,Error> {
    check_pin(tx,pin)?;
    heartbeat(tx,now,paused)?;
    Ok(json!({"ok":true}))
}

pub fn next(tx: &Transaction<'_>, project: &str, pin: &str, now: i64,
            skip: Option<Vec<i64>>) -> Result<Value, Error> {
    check_pin(tx, pin)?;
    reap(tx, now)?;
    // A drain remembers only its own temporary deferrals. No global cursor
    // can strand smaller tokens whose old leases expire during this run.
    let with_leases=skip.is_some();
    let skip=skip.unwrap_or_default();
    if skip.len()>5000 || skip.iter().any(|n|*n<=0) {
        return Err(Error::Invalid("expected at most 5000 positive deferred tokens"));
    }
    let skip=json!(skip).to_string();
    let mut response=json!({"job":null});
    if with_leases {
        let leased:i64=tx.query_row("SELECT count(*) FROM hub_checks WHERE state='running'
            AND token NOT IN (SELECT value FROM json_each(?1))",[&skip],|r|r.get(0))?;
        response["leased"]=json!(leased);
    }
    let candidate = tx.query_row(
        "SELECT t.id,t.bytes,t.token,s.sha256,s.body
         FROM hub_checks c JOIN hub_sources s ON s.token=c.token
         JOIN hub_tasks t ON t.id=s.task AND t.token=s.token
         WHERE c.state='queued' AND t.status='submitted'
            AND t.owner=s.author AND t.source_sha256=s.sha256
            AND c.token NOT IN (SELECT value FROM json_each(?1))
         ORDER BY c.token LIMIT 1", [&skip],
        |r| Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,
                r.get::<_,String>(3)?,r.get::<_,String>(4)?)),
    ).optional()?;
    let Some((id,bytes,token,source_sha256,source)) = candidate else {
        return Ok(response);
    };
    if source_sha256 != format!("{:x}", Sha256::digest(source.as_bytes())) {
        return Err(Error::Conflict("stored source digest mismatch"));
    }
    // Fresh nonce independent of the member-visible assignment number.
    // This is a fencing token. Only the verifier key authorizes any job action.
    let lease: String = tx.query_row(
        "UPDATE hub_checks SET state='running',lease=lower(hex(randomblob(16))),
                attempts=attempts+1,deadline=?2
         WHERE token=?1 AND state='queued' RETURNING lease",
        params![token,now + LEASE_SECONDS], |r|r.get(0),
    )?;
    response["job"]=json!({ "project":project, "id":id, "bytes":bytes, "token":token,
                       "lease":lease, "source_sha256":source_sha256, "source":source });
    Ok(response)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Finish {
    pin: String,
    id: String,
    token: i64,
    lease: String,
    source_sha256: String,
    outcome: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lease {
    pin: String,
    id: String,
    token: i64,
    lease: String,
    source_sha256: String,
}

pub fn update_lease(tx:&Transaction<'_>, result:Lease, now:i64, renew:bool) -> Result<Value, Error> {
    check_pin(tx, &result.pin)?;
    let changed=tx.execute(
        "UPDATE hub_checks SET state=CASE WHEN ?6 THEN 'running' ELSE 'queued' END,
                lease=CASE WHEN ?6 THEN lease END,deadline=CASE WHEN ?6 THEN ?7 END,
                attempts=CASE WHEN ?6 THEN attempts ELSE attempts-1 END
         WHERE token=?1 AND state='running' AND lease=?2 AND deadline>?3 AND EXISTS(
             SELECT 1 FROM hub_tasks t JOIN hub_sources s ON s.task=t.id AND s.token=t.token
             WHERE t.id=?4 AND t.token=?1 AND t.status='submitted'
               AND t.owner=s.author AND s.sha256=?5 AND t.source_sha256=s.sha256
         )",
        params![result.token,result.lease,now,result.id,result.source_sha256,renew,now+LEASE_SECONDS],
    )?;
    if changed != 1 {
        return Err(Error::Conflict("obsolete or inconsistent verification lease"));
    }
    Ok(json!({"ok": true}))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReleaseHeld {
    pin:String,
    token:i64,
    source_sha256:String,
}

pub fn release(tx:&Transaction<'_>, result:ReleaseHeld, now:i64) -> Result<Value,Error> {
    check_pin(tx,&result.pin)?;
    reap(tx,now)?;
    if tx.execute(
        "UPDATE hub_checks SET state='queued',attempts=0
         WHERE token=?1 AND state='held' AND EXISTS(
             SELECT 1 FROM hub_tasks t JOIN hub_sources s ON s.task=t.id AND s.token=t.token
             WHERE t.token=?1 AND t.status='submitted' AND t.owner=s.author
               AND t.source_sha256=?2 AND s.sha256=?2
         )",
        params![result.token,result.source_sha256])? != 1 {
        return Err(Error::Conflict("expected a held submission and its matching source hash"));
    }
    Ok(json!({"ok":true}))
}

pub fn finish(tx: &Transaction<'_>, result: Finish, now: i64) -> Result<Value, Error> {
    check_pin(tx, &result.pin)?;
    if !matches!(result.outcome.as_str(), "exact" | "mismatch" | "compile_error" | "unsupported" | "worker_error" | "held") {
        return Err(Error::Invalid("unknown verification outcome"));
    }
    let changed = tx.execute(
        "UPDATE hub_checks SET state=?1,lease=NULL,deadline=NULL
         WHERE token=?2 AND state='running' AND lease=?3 AND deadline>?4 AND EXISTS(
             SELECT 1 FROM hub_tasks t JOIN hub_sources s ON s.task=t.id AND s.token=t.token
             WHERE t.id=?5 AND t.token=?2 AND t.status='submitted'
               AND t.owner=s.author AND s.sha256=?6 AND t.source_sha256=s.sha256
         )",
        params![result.outcome,result.token,result.lease,now,result.id,result.source_sha256],
    )?;
    if changed != 1 {
        return Err(Error::Conflict("obsolete or inconsistent verification lease"));
    }
    Ok(json!({"ok": true}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{db, store::{self, Action::*}};

    const CPP: &str = "// π\r\nint sample(){return 5;}\n";
    const PIN: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn board() -> Connection {
        let mut db = Connection::open_in_memory().unwrap();
        store::init(&db).unwrap();
        crate::accounts::seed(&db);
        store::import(&mut db,&[("fn1".into(), 12)], 1).unwrap();
        db::configure_verifier(&mut db, Some(PIN)).unwrap();
        db
    }

    fn submit_one(db: &mut Connection, body: Option<&str>) -> i64 {
        let claim = store::act(db,"alice",false,Next,2,30).unwrap().unwrap();
        let token = claim["token"].as_i64().unwrap();
        store::act(db,"alice",false,Submit("fn1",token,"result",body,"none"),3,30).unwrap();
        token
    }

    fn acquire(db: &mut Connection, now:i64) -> Value {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
        let result = next(&tx,"demo",PIN,now,None).unwrap();
        tx.commit().unwrap();
        result["job"].clone()
    }

    fn report(job:&Value, outcome:&str) -> Finish {
        Finish {
            pin: PIN.into(),
            id:job["id"].as_str().unwrap().to_owned(),
            token:job["token"].as_i64().unwrap(),
            lease:job["lease"].as_str().unwrap().to_owned(),
            source_sha256:job["source_sha256"].as_str().unwrap().to_owned(),
            outcome:outcome.into(),
        }
    }

    fn complete(db:&mut Connection, result:Finish, now:i64) -> Result<(), Error> {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        finish(&tx,result,now)?;
        Ok(tx.commit()?)
    }

    fn status(db:&mut Connection, now:i64) -> Value {
        store::board(db,true,now).unwrap()["tasks"][0]["verification"].clone()
    }

    #[test]
    fn board_pin_is_immutable_and_required_before_claim_and_finish() {
        let mut db = board();
        let other = "d".repeat(64);
        submit_one(&mut db, Some(CPP));
        for wrong in ["", "bad", &PIN.to_ascii_uppercase(), &other] {
            assert!(db::configure_verifier(&mut db, Some(wrong)).is_err());
            let tx = db.transaction().unwrap();
            assert!(matches!(next(&tx, "demo", wrong, 4, None), Err(Error::WrongPin)));
        }
        assert_eq!(status(&mut db, 5), "queued");
        let job = acquire(&mut db, 6);
        let mut wrong = report(&job, "exact");
        wrong.pin = other.clone();
        assert!(matches!(complete(&mut db, wrong, 7), Err(Error::WrongPin)));
        assert_eq!(status(&mut db, 8), "running");
        complete(&mut db, report(&job, "exact"), 9).unwrap();
        db::configure_verifier(&mut db, None).unwrap();
        assert!(db::configure_verifier(&mut db, Some(&other)).is_err());
        assert!(!enabled(&db).unwrap());
        assert!(db.execute("UPDATE hub_verifier SET pin=NULL", []).is_err());
        db::configure_verifier(&mut db, Some(PIN)).unwrap();
        assert_eq!(status(&mut db, 10), "exact");
    }

    #[test]
    fn extended_pin_keeps_accepted_work_and_checks_the_rest_again() {
        let mut db = board();
        let new = "e".repeat(64);
        let key = db::configure_verifier(&mut db, Some(PIN)).unwrap().unwrap();
        let digest: [u8;32] = Sha256::digest(key).into();
        store::import(&mut db, &[("fn2".into(), 5), ("fn3".into(), 5), ("fn4".into(), 5)], 1).unwrap();
        let mut tokens = Vec::new();
        for id in ["fn1", "fn2", "fn3", "fn4"] {
            let task = store::act(&mut db, "alice", false, Claim(id), 2, 30).unwrap().unwrap();
            let token = task["token"].as_i64().unwrap();
            store::act(&mut db, "alice", false, Submit(id, token, "result", Some(CPP), "none"), 3, 30).unwrap();
            tokens.push(token);
        }
        for outcome in ["exact", "exact", "mismatch"] {
            let job = acquire(&mut db, 4);
            complete(&mut db, report(&job, outcome), 5).unwrap();
        }
        store::act(&mut db, "peer", true, Accept("fn1", tokens[0]), 6, 30).unwrap();
        let running = acquire(&mut db, 7);
        for (from, pin) in [(new.as_str(), new.as_str()), (new.as_str(), PIN), (PIN, PIN), (PIN, "bad")] {
            assert!(db::extend_verifier(&mut db, from, pin, 8).is_err());
        }
        assert_eq!(db::extend_verifier(&mut db, PIN, &new, 8).unwrap(), 2);
        let states: Vec<String> = tokens.iter().map(|t| db.query_row(
            "SELECT state FROM hub_checks WHERE token=?1", [t], |r| r.get(0)).unwrap()).collect();
        assert_eq!(states, ["exact", "queued", "mismatch", "queued"]);
        assert!(authorized(&db, &digest).unwrap());
        assert!(matches!(complete(&mut db, report(&running, "exact"), 9), Err(Error::WrongPin)));
        assert!(store::act(&mut db, "peer", true, Accept("fn2", tokens[1]), 9, 30).is_err());
        assert!(db.execute("UPDATE hub_verifier SET pin=?1", [PIN]).is_err());
        assert!(db::extend_verifier(&mut db, &new, PIN, 9).is_err());
        assert!(db::configure_verifier(&mut db, Some(PIN)).is_err());
        let tx = db.transaction().unwrap();
        assert_eq!(next(&tx, "demo", &new, 9, None).unwrap()["job"]["id"], "fn2");
    }

    #[test]
    fn exact_is_bound_to_one_live_lease_and_still_needs_independent_review() {
        let mut db = board();
        let token = submit_one(&mut db,Some(CPP));
        assert_eq!(status(&mut db,4),"queued");
        let job = acquire(&mut db,5);
        assert_eq!(job["project"],"demo");
        assert_eq!(job["source"],CPP);
        assert_eq!(job["bytes"],12);
        assert_eq!(job["token"],token);
        assert_eq!(job["source_sha256"],format!("{:x}",Sha256::digest(CPP.as_bytes())));
        assert_eq!(status(&mut db,6),"running");
        assert!(acquire(&mut db,7).is_null());
        let mut wrong_id = report(&job,"exact");
        wrong_id.id = "fn2".into();
        let mut wrong_token = report(&job,"exact");
        wrong_token.token += 1;
        let mut wrong_digest = report(&job,"exact");
        wrong_digest.source_sha256 = "f".repeat(64);
        for bad in [wrong_id,wrong_token,wrong_digest,report(&job,"accepted")] {
            assert!(complete(&mut db,bad,8).is_err());
        }
        assert!(store::act(&mut db,"peer",true,Accept("fn1",token),9,30).is_err());
        complete(&mut db,report(&job,"exact"),10).unwrap();
        assert!(complete(&mut db,report(&job,"mismatch"),11).is_err());
        assert_eq!(status(&mut db,12),"exact");
        assert_eq!(store::board(&mut db,false,12).unwrap()["counts"]["accepted"],0);
        assert!(store::act(&mut db,"alice",true,Accept("fn1",token),12,30).is_err());
        store::act(&mut db,"peer",true,Accept("fn1",token),13,30).unwrap();
        assert_eq!(store::board(&mut db,false,14).unwrap()["counts"]["accepted"],1);
    }

    #[test]
    fn machine_exact_counts_only_the_viewers_current_account() {
        let mut db = board();
        store::import(&mut db, &[("fn2".into(), 20), ("fn3".into(), 7)], 1).unwrap();
        db.execute("INSERT INTO hub_members(id,role) VALUES('alias','agent')", []).unwrap();
        crate::accounts::link(&db, "alias", 1, "alice", true).unwrap();
        let submit = |db: &mut Connection, actor: &str, id: &str| {
            let task = store::act(db, actor, false, Claim(id), 2, 30).unwrap().unwrap();
            let token = task["token"].as_i64().unwrap();
            store::act(db, actor, false, Submit(id, token, "result", Some(CPP), "none"), 3, 30).unwrap();
            token
        };
        let alice = submit(&mut db, "alice", "fn1");
        let alias = submit(&mut db, "alias", "fn2");
        submit(&mut db, "bob", "fn3");
        for _ in 0..3 {
            let job = acquire(&mut db, 4);
            let outcome = if job["id"] == "fn3" { "mismatch" } else { "exact" };
            complete(&mut db, report(&job, outcome), 5).unwrap();
        }
        assert_eq!(machine_exact(&db, "alice").unwrap(), json!({"functions": 2, "bytes": 32}));
        assert_eq!(machine_exact(&db, "alias").unwrap(), json!({"functions": 2, "bytes": 32}));
        assert_eq!(machine_exact(&db, "bob").unwrap(), json!({"functions": 0, "bytes": 0}));
        store::act(&mut db, "peer", true, Return("fn1", alice, "revise"), 6, 30).unwrap();
        assert_eq!(machine_exact(&db, "alice").unwrap(), json!({"functions": 1, "bytes": 20}));
        store::act(&mut db, "peer", true, Accept("fn2", alias), 7, 30).unwrap();
        assert_eq!(machine_exact(&db, "alias").unwrap(), json!({"functions": 1, "bytes": 20}));
        assert!(store::board(&mut db, false, 8).unwrap().get("machine_exact").is_none());
    }

    #[test]
    fn no_backfill_and_nonmatches_cannot_be_accepted() {
        let mut db = board();
        db::configure_verifier(&mut db,None).unwrap();
        let old = submit_one(&mut db,Some(CPP));
        db::configure_verifier(&mut db,Some(PIN)).unwrap();
        assert!(acquire(&mut db,4).is_null());
        store::act(&mut db,"peer",true,Return("fn1",old,"revise"),5,30).unwrap();
        for outcome in ["unsupported","worker_error","compile_error","mismatch"] {
            let token = submit_one(&mut db,Some(CPP));
            let job = acquire(&mut db,4);
            complete(&mut db,report(&job,outcome),5).unwrap();
            assert_eq!(status(&mut db,6),outcome);
            assert!(store::act(&mut db,"peer",true,Accept("fn1",token),7,30).is_err());
            store::act(&mut db,"peer",true,Return("fn1",token,"revise"),8,30).unwrap();
        }
    }

    #[test]
    fn source_required_at_submit_preserves_claim_and_manual_mode() {
        let mut db = board();
        let claim = store::act(&mut db,"alice",false,Next,2,30).unwrap().unwrap();
        let token = claim["token"].as_i64().unwrap();
        let before = db.total_changes();
        assert!(matches!(
            store::act(&mut db,"alice",false,Submit("fn1",token,"ref",None,"none"),3,30),
            Err(Error::Invalid(reason)) if reason.contains("source")
        ));
        assert_eq!(db.total_changes(),before);
        assert!(acquire(&mut db,4).is_null());
        store::act(&mut db,"alice",false,Submit("fn1",token,"ref",Some(CPP),"none"),5,30).unwrap();
        assert_eq!(acquire(&mut db,6)["token"],token);

        let mut db = board();
        db::configure_verifier(&mut db,None).unwrap();
        let manual = submit_one(&mut db,None);
        db::configure_verifier(&mut db,Some(PIN)).unwrap();
        assert!(acquire(&mut db,9).is_null());
        store::act(&mut db,"peer",true,Accept("fn1",manual),10,30).unwrap();
    }

    #[test]
    fn expiring_leases_are_fenced_and_exhaustion_is_visible_without_writes() {
        let mut db = board();
        submit_one(&mut db,Some(CPP));
        let first = acquire(&mut db,4);
        let due = 4+LEASE_SECONDS;
        assert!(complete(&mut db,report(&first,"exact"),due).is_err());
        assert_eq!(status(&mut db,due),"queued");
        let retry = acquire(&mut db,due);
        assert_ne!(first["lease"],retry["lease"]);
        assert!(complete(&mut db,report(&first,"exact"),due+1).is_err());
        for n in 2..MAX_ATTEMPTS-1 {
            assert!(!acquire(&mut db,4+n*LEASE_SECONDS).is_null());
        }
        let last = acquire(&mut db,4+(MAX_ATTEMPTS-1)*LEASE_SECONDS);
        assert_ne!(last["lease"],retry["lease"]);
        let end = 4+MAX_ATTEMPTS*LEASE_SECONDS;
        db.pragma_update(None,"query_only",true).unwrap();
        assert_eq!(status(&mut db,end),"held");
        db.pragma_update(None,"query_only",false).unwrap();
        assert!(acquire(&mut db,end).is_null());
        assert!(complete(&mut db,report(&last,"exact"),end).is_err());
        assert_eq!(status(&mut db,end),"held");
        let tx=db.transaction().unwrap();
        let held=report(&last,"held");
        release(&tx,ReleaseHeld{pin:PIN.into(),token:held.token,source_sha256:held.source_sha256},end).unwrap();
        assert_eq!(tx.query_row("SELECT attempts FROM hub_checks",[],|r|r.get::<_,i64>(0)).unwrap(),0);
        tx.commit().unwrap();
        assert!(!acquire(&mut db,end+1).is_null());
    }

    #[test]
    fn prior_process_expiry_can_finish_after_four_retries_and_long_renewal() {
        let mut db=board();
        let token=submit_one(&mut db,Some(CPP));
        let start=4;
        for n in 0..4 {
            assert_eq!(acquire(&mut db,start+n*LEASE_SECONDS)["token"],token);
        }
        let acquired=start+4*LEASE_SECONDS;
        let job=acquire(&mut db,acquired);
        let lease=||serde_json::from_value::<Lease>(json!({
            "pin":PIN,"id":"fn1","token":token,"source_sha256":job["source_sha256"],"lease":job["lease"]
        })).unwrap();
        for n in 1..=3 {
            let tx=db.transaction().unwrap();
            update_lease(&tx,lease(),acquired+n*120,true).unwrap();
            tx.commit().unwrap();
        }
        assert_eq!(status(&mut db,acquired+400),"running");
        complete(&mut db,report(&job,"exact"),acquired+400).unwrap();
        assert_eq!(status(&mut db,acquired+401),"exact");
        assert!(update_lease(&db.transaction().unwrap(),lease(),acquired+402,true).is_err());
    }

    #[test]
    fn checker_goes_offline_at_five_minutes_without_losing_the_contact_time() {
        let mut db=board();
        let tx=db.transaction().unwrap();
        contact(&tx,PIN,100,true).unwrap();
        tx.commit().unwrap();
        assert_eq!(super::status(&db,399).unwrap()["state"],"paused");
        assert_eq!(super::status(&db,400).unwrap(),
            json!({"state":"offline","last_contact":100,"waiting":0}));
    }

    #[test]
    fn upgrade_preserves_live_checks_and_audit_log_on_pre_held_boards() {
        for version in [2,3] {
            let path = std::env::temp_dir().join(format!("hub-old-checks-{}-{}.sqlite3",
                std::process::id(),std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()));
            db::init(&path,"demo").unwrap();
            let (token,job,event_count)={
                let (mut db,_)=db::open(&path).unwrap();
                crate::accounts::seed(&db);
                store::import(&mut db,&[("fn1".into(), 12)], 1).unwrap();
                db::configure_verifier(&mut db,Some(PIN)).unwrap();
                let token=submit_one(&mut db,Some(CPP));
                let job=acquire(&mut db,4);
                let count:i64=db.query_row("SELECT count(*) FROM hub_events",[],|r|r.get(0)).unwrap();
                crate::accounts::remove_for_legacy_fixture(&db);
                db.execute_batch("DROP TABLE hub_checker;").unwrap();
                if version==2 {
                    db.execute_batch("DROP TABLE hub_returns; DROP TABLE hub_limits; DROP TABLE hub_accounts;").unwrap();
                } else {
                    db.execute_batch("ALTER TABLE hub_limits DROP COLUMN claims; DROP INDEX hub_claims;
                        CREATE UNIQUE INDEX hub_active_owner ON hub_tasks(owner) WHERE status='claimed';
                        UPDATE hub_limits SET hourly=7;").unwrap();
                }
                db.pragma_update(None,"user_version",version).unwrap();
                (token,job,count)
            };
            let (mut db,_)=db::open(&path).unwrap();
            assert!(!needs_upgrade(&db).unwrap());
            assert_eq!(db.pragma_query_value(None,"user_version",|r|r.get::<_,i64>(0)).unwrap(),5);
            assert_eq!(db.query_row("SELECT hourly,claims FROM hub_limits WHERE owner='*'",[],
                |r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?))).unwrap(),(if version==3 {7} else {120},5));
            assert_eq!(db.query_row("SELECT group_concat(name) FROM sqlite_schema
                WHERE name IN ('hub_active_owner','hub_claims')",[],|r|r.get::<_,String>(0)).unwrap(),"hub_claims");
            assert_eq!(db.query_row("SELECT count(*) FROM hub_events",[],|r|r.get::<_,i64>(0)).unwrap(),event_count);
            assert_eq!(store::source(&db,"alice",false,"fn1",token).unwrap()["source"],CPP);
            assert_eq!(status(&mut db,5),"running");
            complete(&mut db,report(&job,"held"),6).unwrap();
            assert_eq!(status(&mut db,7),"held");
            assert!(db.execute("UPDATE hub_tasks SET status='accepted', reviewer='bob' WHERE id='fn1'",[]).is_err());
            assert_eq!(db.query_row("PRAGMA integrity_check",[],|r|r.get::<_,String>(0)).unwrap(),"ok");
            drop(db);
            std::fs::remove_file(path).unwrap();
        }
    }

    #[test]
    fn rotate_disable_and_return_fence_workers_without_bypassing_review() {
        let mut db = board();
        let first_key = db::configure_verifier(&mut db,Some(PIN)).unwrap().unwrap();
        let digest:[u8;32] = Sha256::digest(first_key).into();
        let token = submit_one(&mut db,Some(CPP));
        let job = acquire(&mut db,4);
        assert!(authorized(&db.transaction().unwrap(),&digest).unwrap());
        db::configure_verifier(&mut db,Some(PIN)).unwrap();
        assert!(!authorized(&db.transaction().unwrap(),&digest).unwrap());
        let second = acquire(&mut db,5);
        assert!(complete(&mut db,report(&job,"exact"),6).is_err());
        db::configure_verifier(&mut db,None).unwrap();
        assert!(!enabled(&db).unwrap());
        assert!(complete(&mut db,report(&second,"exact"),7).is_err());
        assert!(store::act(&mut db,"peer",true,Accept("fn1",token),8,30).is_err());
        db::configure_verifier(&mut db,Some(PIN)).unwrap();
        let last = acquire(&mut db,9);
        store::act(&mut db,"peer",true,Return("fn1",token,"revise"),10,30).unwrap();
        assert_ne!(submit_one(&mut db,Some(CPP)),token);
        assert!(complete(&mut db,report(&last,"exact"),11).is_err());
        assert_eq!(status(&mut db,12),"queued");
    }

    #[test]
    fn atomic_submission_rolls_back_source_and_job_when_event_fails() {
        let mut db = board();
        let task = store::act(&mut db,"alice",false,Next,2,30).unwrap().unwrap();
        let token = task["token"].as_i64().unwrap();
        db.execute_batch("CREATE TRIGGER fail BEFORE INSERT ON hub_events BEGIN SELECT RAISE(ABORT,'fail'); END;").unwrap();
        assert!(store::act(&mut db,"alice",false,Submit("fn1",token,"result",Some(CPP),"none"),3,30).is_err());
        assert_eq!(db.query_row("SELECT (SELECT count(*) FROM hub_sources) + (SELECT count(*) FROM hub_checks)",[],|r| r.get::<_,i64>(0)).unwrap(),0);
        assert!(acquire(&mut db,4).is_null());
    }

    #[test]
    fn upgrade_preserves_manual_work_and_concurrent_verifiers_lease_once() {
        let path = std::env::temp_dir().join(format!(
            "hub-upgrade-{}-{}.sqlite3", std::process::id(),
            std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos()
        ));
        db::init(&path, "demo").unwrap();
        let old_token = {
            let (mut db, _) = db::open(&path).unwrap();
            crate::accounts::seed(&db);
            store::import(&mut db, &[("fn1".into(), 12)], 1).unwrap();
            let token = submit_one(&mut db, Some(CPP));
            crate::accounts::remove_for_legacy_fixture(&db);
            // Recreate v1 with an existing, never-opted-in private source.
            db.execute_batch("DROP TRIGGER hub_guard_accept;
                              DROP TABLE hub_checker;
                              DROP TABLE hub_checks;
                              DROP TABLE hub_verifier;
                              DROP TABLE hub_returns;
                              DROP TABLE hub_limits;
                              DROP TABLE hub_accounts;
                              PRAGMA user_version=1;").unwrap();
            token
        };
        {
            let (mut db, project) = db::open(&path).unwrap();
            assert_eq!(project, "demo");
            assert_eq!(db.pragma_query_value(None,"user_version",|r|r.get::<_,i64>(0)).unwrap(),5);
            assert!(!enabled(&db).unwrap());
            let saved = store::source(&db, "alice", false, "fn1", old_token).unwrap();
            assert_eq!(saved["source"], CPP);
            db::configure_verifier(&mut db, Some(PIN)).unwrap();
            assert!(acquire(&mut db, 4).is_null());
            assert!(store::act(&mut db, "peer", true, Return("fn1", old_token,"revise"), 5, 30).is_err());
            crate::accounts::seed(&db);
            store::act(&mut db, "peer", true, Return("fn1", old_token,"revise"), 5, 30).unwrap();
            submit_one(&mut db, Some(CPP));
        }
        let gate = std::sync::Barrier::new(4);
        let count = std::thread::scope(|scope| {
            let mut handles = Vec::new();
            for _ in 0..4 {
                handles.push(scope.spawn(|| {
                    gate.wait();
                    let (mut db, _) = db::open(&path).unwrap();
                    acquire(&mut db, 6)
                }));
            }
            handles.into_iter().map(|h| h.join().unwrap()).filter(|j| !j.is_null()).count()
        });
        assert_eq!(count, 1);
        std::fs::remove_file(path).unwrap();
    }
}
