//! A single cooperative scheduling step. The caller owns the loop and any work.
use super::*;
use serde_json::{json, Value};

/// Count accepted work, then resume or lease one item in the same writer
/// transaction. The threshold stops new assignments, never cancels live ones.
/// A retry after a lost reply returns the live token without extending its lease.
pub fn next_task(
    path: &Path,
    agent: &str,
    goal: &str,
    target: i64,
    seconds: i64,
    guard: &MemoryGuard,
) -> Result<Value, DbError> {
    if !identifier(agent) {
        return Err(error("a valid --agent identifier is required"));
    }
    if !matches!(goal, "accepted" | "exact" | "exact_bytes") {
        return Err(error("expected --goal accepted, exact or exact_bytes"));
    }
    if !(1..=9_007_199_254_740_991).contains(&target) {
        return Err(error("--target must be a positive safe integer"));
    }
    if !(1..=86400).contains(&seconds) {
        return Err(error("lease must be 1 to 86400 seconds"));
    }

    let agent = agent.to_ascii_lowercase();
    with_queue(path, false, false, Some(guard), |db, now, version| {
        if version != 3 {
            return Err(error("work next requires v3; use work upgrade on a backup copy"));
        }
        // Share the board's current-token and latest-replay checks. Historical
        // exact claims and manual acceptances cannot contribute exact credit.
        let progress: i64 = if goal == "accepted" {
            db.query_row("SELECT count(*) FROM tasks WHERE status='accepted'", [], |r| r.get(0))?
        } else {
            let units = if goal == "exact" { "1" } else { "size" };
            let sql = format!(
                // Filter on task state before SQLite probes checks and replays.
                "{} SELECT coalesce(sum({units}),0) FROM state WHERE status='accepted' AND exact=1",
                catalog::STATE
            );
            db.query_row(&sql, [now], |r| r.get(0))?
        };
        let (state, task) = if progress >= target {
            ("reached", None)
        } else {
            pick(db, now, &agent, seconds, goal != "accepted")?
        };
        let function = match &task {
            Some(t) => db.query_row(
                "SELECT sha256,rva,size,name,origin FROM functions WHERE task=?",
                [&t.task],
                catalog::read_function,
            ).optional()?,
            None => None,
        };
        if let (Some(t), Some(f)) = (&task, &function) {
            if f.key() != t.task {
                return Err(error("inconsistent function identity"));
            }
        }
        Ok(json!({
            "op":"next", "state":state, "goal":goal, "target":target,
            "progress":progress, "remaining":(target - progress).max(0),
            "task":task, "function":function
        }))
    })
}

fn pick(
    db: &Connection,
    now: i64,
    agent: &str,
    seconds: i64,
    checkable: bool,
) -> Result<(&'static str, Option<Task>), DbError> {
    // Only contiguous .pdata functions are eligible for the current checker.
    // Use the same insertion order as claim, within each priority class.
    let eligible = if checkable {
        "EXISTS (SELECT 1 FROM functions f WHERE f.task=t.task AND f.origin='pdata')"
    } else {
        "1"
    };
    let query = |condition: &str| format!(
        "SELECT t.task FROM tasks t WHERE ({condition}) AND {eligible} ORDER BY t.id LIMIT 1"
    );
    let key = |r: &rusqlite::Row<'_>| r.get::<_, String>(0);
    let active = query("t.owner=?1 AND t.status='claimed' AND t.expires_at>?2");
    if let Some(id) = db.query_row(&active, params![agent, now], key).optional()? {
        let task = db.query_row(SELECT_TASKS, params![now, id], read_task)?;
        return Ok(("resume", Some(task)));
    }

    // Prefer untouched work. Never loop back automatically to a task this
    // actor released or had returned. A deliberate manual claim still works.
    let fresh = query(
        "t.status='ready' AND (SELECT action FROM events WHERE task=t.task
         ORDER BY id DESC LIMIT 1) IN ('add','discover')"
    );
    let mut id = db.query_row(&fresh, [], key).optional()?;
    if id.is_none() {
        let retry = query(
            "(t.status='ready' OR (t.status='claimed' AND t.expires_at<=?1))
             AND NOT EXISTS (
                 SELECT 1 FROM events e WHERE e.task=t.task AND (
                     (e.action='release' AND e.agent=?2)
                     OR (e.action='return' AND EXISTS (
                         SELECT 1 FROM events s WHERE s.task=e.task AND s.token=e.token
                         AND s.action='submit' AND s.agent=?2
                     ))
                 )
             )"
        );
        id = db.query_row(&retry, params![now, agent], key).optional()?;
    }
    if let Some(id) = id {
        let Reply::Task(task) = apply(db, Some(&id), agent, Action::Claim { seconds }, now)?
        else { return Err(error("expected one claimed task")) };
        return Ok(("claimed", Some(task)));
    }

    // Waiting can change after review or lease expiry. Exhausted describes
    // this agent's eligible work only; another agent may still have retries.
    let pending = query("t.status='submitted' OR (t.status='claimed' AND t.expires_at>?1)");
    let waiting = db.query_row(&pending, [now], key).optional()?.is_some();
    Ok((if waiting { "waiting" } else { "exhausted" }, None))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn setup(label: &str) -> (std::path::PathBuf, MemoryGuard) {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let path = std::env::temp_dir().join(format!(
            "callscope-next-{}-{label}-{nonce}.sqlite3", std::process::id()
        ));
        (path, MemoryGuard::from_spec(pe64::MemoryLimitSpec::Auto, Some(1)))
    }

    #[test]
    fn retries_share_a_lease_and_fresh_work_wins_over_prior_attempts() {
        let (path, guard) = setup("race");
        for key in ["first", "second"] {
            execute(&path, Some(key), Some("lead"), Action::Add { brief: "check" }, None).unwrap();
        }
        let next = |agent: &str| next_task(&path, agent, "accepted", 2, 300, &guard).unwrap();
        let barrier = std::sync::Barrier::new(2);
        let race = |agent: &str| {
            barrier.wait();
            next(agent)
        };
        let (a, b) = std::thread::scope(|s| {
            let other = s.spawn(|| race("ALICE"));
            (race("alice"), other.join().unwrap())
        });
        assert_eq!(a["task"], b["task"]);
        assert_ne!(a["state"], b["state"]);
        assert_eq!(a["task"]["task"], "first");
        let token = a["task"]["token"].as_i64().unwrap();
        execute(&path, Some("first"), Some("alice"), Action::Release { token, note: None }, None).unwrap();
        let fresh = next("bob");
        assert_eq!(fresh["task"]["task"], "second");
        let submit = Action::Submit {
            token: fresh["task"]["token"].as_i64().unwrap(), evidence: "check.md", note: None,
        };
        execute(&path, Some("second"), Some("bob"), submit, None).unwrap();
        assert_eq!(next("alice")["state"], "waiting");
        let reject = Action::Return {
            token: fresh["task"]["token"].as_i64().unwrap(), note: "review again",
        };
        execute(&path, Some("second"), Some("alice"), reject, None).unwrap();
        let second = next("alice");
        assert_eq!(second["task"]["task"], "second");
        assert_ne!(second["task"]["token"], fresh["task"]["token"]);
        assert_eq!(next("bob")["task"]["task"], "first");
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn released_and_returned_work_is_not_reclaimed_in_a_loop() {
        let db = Connection::open_in_memory().unwrap();
        db.execute_batch(SCHEMA).unwrap();
        let act = |agent, op| apply(&db, Some("t"), agent, op, 100).unwrap();
        apply(&db, Some("t"), "lead", Action::Add { brief: "check" }, 70).unwrap();
        let (_, original) = pick(&db, 80, "alice", 10, false).unwrap();
        let old = original.unwrap().token.unwrap();
        let (_, expired) = pick(&db, 90, "alice", 20, false).unwrap();
        let token = expired.unwrap().token.unwrap();
        assert_ne!(old, token);
        act("alice", Action::Release { token, note: None });
        assert_eq!(pick(&db, 100, "alice", 20, false).unwrap().0, "exhausted");
        let (_, claim) = pick(&db, 100, "bob", 20, false).unwrap();
        let token = claim.unwrap().token.unwrap();
        act("bob", Action::Submit { token, evidence: "v1", note: None });
        act("alice", Action::Return { token, note: "needs more work" });
        let before = db.total_changes();
        for agent in ["alice", "bob"] {
            assert_eq!(pick(&db, 100, agent, 20, false).unwrap().0, "exhausted");
        }
        assert_eq!(db.total_changes(), before);
        assert_eq!(pick(&db, 100, "peer", 20, false).unwrap().0, "claimed");
    }

    #[test]
    fn only_eligible_functions_are_claimed_and_credit_matches_the_board() {
        let (path, guard) = setup("goals");
        execute(&path, Some("manual"), Some("lead"), Action::Add { brief: "manual" }, None).unwrap();
        let function = |rva, origin: &str| Function {
            sha256: "a".repeat(64), rva, size: 17, name: None, origin: origin.into(),
        };
        let rows = [function(10, "export"), function(50, "pdata_multi"), function(100, "pdata")];
        seed_functions(&path, "lead", &rows, &guard).unwrap();
        let next = |goal, target| next_task(&path, "author", goal, target, 300, &guard).unwrap();
        let manual = next("accepted", 1);
        let token = manual["task"]["token"].as_i64().unwrap();
        assert!(manual["function"].is_null());
        execute(&path, Some("manual"), Some("author"),
            Action::Submit { token, evidence: "doc", note: None }, None).unwrap();
        execute(&path, Some("manual"), Some("peer"), Action::Accept { token, note: None }, None).unwrap();
        assert_eq!(next("accepted", 1)["state"], "reached");
        let f = &rows[2];
        let key = f.key();
        let job = next("exact", 1);
        assert_eq!(job["function"], json!(f));
        assert_eq!(job["progress"], 0);
        let token = job["task"]["token"].as_i64().unwrap();
        let hash = "b".repeat(64);
        let receipt = json!({
            "schema":"callscope.check.v1", "task":key, "token":token, "agent":"author",
            "function":f, "source_sha256":hash,
            "result":{"checker":"x64check.compare", "diagnostics":0, "status":"exact",
                      "relocations":1, "object_sha256":"e".repeat(64)}
        });
        record_check(&path, Check {
            function:f, agent:"author", token, source_sha256:&hash, compiler:"fixture",
            status:"exact", diffs:Some(0), receipt:&receipt,
        }, &guard).unwrap();
        execute_with_source(&path, Some(&key), Some("author"),
            Action::Submit { token, evidence: "input", note: None }, None, Some(&hash)).unwrap();
        let mut replay = receipt.clone();
        replay["agent"] = json!("peer");
        record_replay(&path, "peer", &receipt, &replay, &guard).unwrap();
        let wait = next("exact_bytes", 1);
        assert_eq!(wait["state"], "waiting");
        assert_eq!(wait["progress"], 0);
        execute_with_source(&path, Some(&key), Some("peer"),
            Action::Accept { token, note: None }, None, Some(&hash)).unwrap();
        let snapshot = board(&path, &BoardQuery::default(), &guard).unwrap();
        let before = fs::read(&path).unwrap();
        for (goal, expected) in [("accepted",2), ("exact",1), ("exact_bytes",17)] {
            let stop = next(goal, 1);
            assert_eq!(stop["progress"], expected);
            assert_eq!(stop["progress"], snapshot["counts"][goal]);
            assert_eq!(stop["state"], "reached");
            assert_eq!(stop["remaining"], 0);
            assert!(stop["task"].is_null());
        }
        let remaining = next("exact_bytes", 18);
        assert_eq!(remaining["state"], "exhausted");
        assert_eq!(remaining["remaining"], 1);
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn disk_cap_blocks_writes_but_allows_unchanged_queue_replies() {
        let (path, guard) = setup("disk-cap");
        let cap = MemoryGuard::from_options(
            pe64::MemoryLimitSpec::Auto, pe64::StorageLimitSpec::Bytes(1), Some(1), false,
        );
        let add = |g| execute(&path, Some("first"), Some("lead"),
            Action::Add { brief: "review" }, Some(g));
        assert!(matches!(add(&cap), Err(DbError::MemoryLimit(_))));
        assert!(!path.exists());
        add(&guard).unwrap();
        let next = |agent, goal| next_task(&path, agent, goal, 1, 300, &cap);
        let ready = fs::read(&path).unwrap();
        assert_eq!(upgrade_queue(&path, "lead", &cap).unwrap()["changed"], false);
        assert_eq!(next("alice", "exact").unwrap()["state"], "exhausted");
        assert!(matches!(next("alice", "accepted"), Err(DbError::MemoryLimit(_))));
        assert_eq!(fs::read(&path).unwrap(), ready);

        let job = next_task(&path, "alice", "accepted", 1, 300, &guard).unwrap();
        let token = job["task"]["token"].as_i64().unwrap();
        let leased = fs::read(&path).unwrap();
        let resume = next("alice", "accepted").unwrap();
        assert_eq!(resume["state"], "resume");
        assert_eq!(resume["task"], job["task"]);
        assert_eq!(next("bob", "accepted").unwrap()["state"], "waiting");
        assert_eq!(fs::read(&path).unwrap(), leased);

        execute(&path, Some("first"), Some("alice"),
            Action::Submit { token, evidence: "notes", note: None }, None).unwrap();
        execute(&path, Some("first"), Some("bob"),
            Action::Accept { token, note: None }, None).unwrap();
        let done = fs::read(&path).unwrap();
        assert_eq!(next("alice", "accepted").unwrap()["state"], "reached");
        assert_eq!(fs::read(&path).unwrap(), done);
        fs::remove_file(path).unwrap();
    }

    #[test]
    fn invalid_input_and_legacy_versions_never_write() {
        for version in [1, 2] {
            let (path, guard) = setup("legacy");
            let db = Connection::open(&path).unwrap();
            db.execute_batch(SCHEMA).unwrap();
            if version == 2 { db.execute_batch(catalog::EXTENSION).unwrap(); }
            db.pragma_update(None, "application_id", APP_ID).unwrap();
            db.pragma_update(None, "user_version", version).unwrap();
            drop(db);
            let before = fs::read(&path).unwrap();
            let run = |name, goal, n, secs| next_task(&path, name, goal, n, secs, &guard);
            assert!(run("worker", "accepted", 1, 30).unwrap_err().to_string().contains("upgrade"));
            assert!(run("", "accepted", 1, 30).is_err());
            assert!(run("worker", "bytes", 1, 30).is_err());
            assert!(run("worker", "accepted", 0, 30).is_err());
            assert!(run("worker", "exact", 1, 0).is_err());
            assert_eq!(fs::read(&path).unwrap(), before);
            fs::remove_file(path).unwrap();
        }
    }
}
