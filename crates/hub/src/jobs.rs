//! One opt-in verifier credential per board. Only immutable source submissions
//! made while enabled enter this queue. Verification never accepts a task.
use crate::store::Error;
use rusqlite::{Connection, OptionalExtension, Transaction, params};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const LEASE_SECONDS: i64 = 180;
pub const MAX_ATTEMPTS: i64 = 3;

pub fn init(db: &Connection) -> rusqlite::Result<()> {
    db.execute_batch(
        "CREATE TABLE hub_verifier (
            id INTEGER PRIMARY KEY CHECK(id=1),
            key_hash BLOB CHECK(key_hash IS NULL OR (length(key_hash)=32 AND pin IS NOT NULL)),
            pin TEXT CHECK(pin IS NULL OR (length(pin)=64 AND pin NOT GLOB '*[^0-9a-f]*'))
        ) STRICT;
        INSERT INTO hub_verifier VALUES(1, NULL, NULL);
        CREATE TRIGGER hub_protect_pin BEFORE UPDATE OF pin ON hub_verifier
        WHEN OLD.pin IS NOT NULL AND NEW.pin IS NOT OLD.pin
        BEGIN SELECT RAISE(ABORT, 'immutable verifier pin'); END;
        CREATE TABLE hub_checks (
            token INTEGER PRIMARY KEY REFERENCES hub_sources(token),
            state TEXT NOT NULL CHECK(state IN ('queued','running','exact','mismatch',
                'compile_error','unsupported','worker_error','cancelled')),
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
    reap(tx, i64::MAX)?;
    Ok(true)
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
         WHERE token=?1 AND state IN ('queued','running')", [token],
    )?;
    Ok(())
}

fn reap(tx: &Transaction<'_>, now: i64) -> rusqlite::Result<()> {
    tx.execute(
        "UPDATE hub_checks SET lease=NULL,deadline=NULL,
            state=CASE WHEN attempts>=?2 THEN 'worker_error' ELSE 'queued' END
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

pub fn next(tx: &Transaction<'_>, project: &str, pin: &str, now: i64) -> Result<Value, Error> {
    check_pin(tx, pin)?;
    reap(tx, now)?;
    let candidate = tx.query_row(
        "SELECT t.id,t.bytes,t.token,s.sha256,s.body
         FROM hub_checks c JOIN hub_sources s ON s.token=c.token
         JOIN hub_tasks t ON t.id=s.task AND t.token=s.token
         WHERE c.state='queued' AND t.status='submitted'
            AND t.owner=s.author AND t.source_sha256=s.sha256
         ORDER BY c.token LIMIT 1", [],
        |r| Ok((r.get::<_,String>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?,
                r.get::<_,String>(3)?,r.get::<_,String>(4)?)),
    ).optional()?;
    let Some((id,bytes,token,source_sha256,source)) = candidate else {
        return Ok(json!({"job": null}));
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
    Ok(json!({"job": { "project":project, "id":id, "bytes":bytes, "token":token,
                       "lease":lease, "source_sha256":source_sha256, "source":source }}))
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
pub struct Handback {
    pin: String,
    id: String,
    token: i64,
    lease: String,
    source_sha256: String,
}

pub fn handback(tx:&Transaction<'_>, result:Handback, now:i64) -> Result<Value, Error> {
    check_pin(tx, &result.pin)?;
    let changed=tx.execute(
        "UPDATE hub_checks SET state='queued',lease=NULL,deadline=NULL,attempts=attempts-1
         WHERE token=?1 AND state='running' AND lease=?2 AND deadline>?3 AND EXISTS(
             SELECT 1 FROM hub_tasks t JOIN hub_sources s ON s.task=t.id AND s.token=t.token
             WHERE t.id=?4 AND t.token=?1 AND t.status='submitted'
               AND t.owner=s.author AND s.sha256=?5 AND t.source_sha256=s.sha256
         )",
        params![result.token,result.lease,now,result.id,result.source_sha256],
    )?;
    if changed != 1 {
        return Err(Error::Conflict("obsolete or inconsistent verification lease"));
    }
    Ok(json!({"ok": true}))
}

pub fn finish(tx: &Transaction<'_>, result: Finish, now: i64) -> Result<Value, Error> {
    check_pin(tx, &result.pin)?;
    if !matches!(result.outcome.as_str(), "exact" | "mismatch" | "compile_error" | "unsupported" | "worker_error") {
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
        store::import(&mut db,&[("fn1".into(), 12)], 1).unwrap();
        db::configure_verifier(&mut db, Some(PIN)).unwrap();
        db
    }

    fn submit_one(db: &mut Connection, body: Option<&str>) -> i64 {
        let claim = store::act(db,"alice",false,Next,2,30).unwrap().unwrap();
        let token = claim["token"].as_i64().unwrap();
        store::act(db,"alice",false,Submit("fn1",token,"result",body),3,30).unwrap();
        token
    }

    fn acquire(db: &mut Connection, now:i64) -> Value {
        let tx = db.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate).unwrap();
        let result = next(&tx,"demo",PIN,now).unwrap();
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
            assert!(matches!(next(&tx, "demo", wrong, 4), Err(Error::WrongPin)));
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
    fn no_backfill_reference_only_manual_and_nonmatches_cannot_be_accepted() {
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
        let manual = submit_one(&mut db,None);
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
        let last = acquire(&mut db,due+LEASE_SECONDS);
        assert_ne!(last["lease"],retry["lease"]);
        let end = 4+MAX_ATTEMPTS*LEASE_SECONDS;
        db.pragma_update(None,"query_only",true).unwrap();
        assert_eq!(status(&mut db,end),"worker_error");
        db.pragma_update(None,"query_only",false).unwrap();
        assert!(acquire(&mut db,end).is_null());
        assert!(complete(&mut db,report(&last,"exact"),end).is_err());
        assert_eq!(status(&mut db,end),"worker_error");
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
        assert!(store::act(&mut db,"alice",false,Submit("fn1",token,"result",Some(CPP)),3,30).is_err());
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
            store::import(&mut db, &[("fn1".into(), 12)], 1).unwrap();
            let token = submit_one(&mut db, Some(CPP));
            // Recreate v1 with an existing, never-opted-in private source.
            db.execute_batch("DROP TRIGGER hub_guard_accept;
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
            assert_eq!(db.pragma_query_value(None,"user_version",|r|r.get::<_,i64>(0)).unwrap(),3);
            assert!(!enabled(&db).unwrap());
            let saved = store::source(&db, "alice", false, "fn1", old_token).unwrap();
            assert_eq!(saved["source"], CPP);
            db::configure_verifier(&mut db, Some(PIN)).unwrap();
            assert!(acquire(&mut db, 4).is_null());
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
