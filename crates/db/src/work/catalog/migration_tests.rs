use super::{tests::fixture, *};
use pe64::{MemoryLimitSpec, StorageLimitSpec};

fn v1(path: &Path) -> Connection {
    let db = Connection::open(path).unwrap();
    db.pragma_update(None, "application_id", APP_ID).unwrap();
    db.pragma_update(None, "user_version", 1).unwrap();
    db.execute_batch(SCHEMA).unwrap();
    db
}

fn snapshot(path: &Path) -> (Vec<Value>, Vec<Value>) {
    let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let rows = |table| {
        let mut stmt = db.prepare(&format!("SELECT * FROM {table} ORDER BY id")).unwrap();
        values(&mut stmt, []).unwrap()
    };
    (rows("tasks"), rows("events"))
}

#[test]
fn v1_preserves_manual_work_and_tokens_without_inventing_credit() {
    let (path, guard, mut f) = fixture("v1-history");
    let db = v1(&path);
    let now: i64 = db.query_row("SELECT unixepoch()", [], |r| r.get(0)).unwrap();
    let run = |key, agent, action, at| {
        let Reply::Task(t) = apply(&db, Some(key), agent, action, at).unwrap()
        else { panic!("expected task") };
        t
    };
    // A manual key may even look like the identity of a discovered function.
    let manual = f.key();
    for key in ["ready", "active", "expired", "pending", &manual] {
        run(key, "lead", Action::Add { brief: "manual" }, now - 100);
    }
    let claim = |key, at| run(key, "worker", Action::Claim { seconds: 60 }, at).token.unwrap();
    let active = claim("active", now);
    let expired = claim("expired", now - 100);
    let submit = |key| {
        let token = claim(key, now);
        run(key, "worker", Action::Submit { token, evidence: "ev/a.md", note: Some("review") }, now);
        token
    };
    let pending = submit("pending");
    let accepted = submit(&manual);
    run(&manual, "peer", Action::Accept { token: accepted, note: Some("done") }, now);
    drop(db);

    let before = snapshot(&path);
    let view = || board(&path, &BoardQuery::default(), &guard).unwrap();
    let previous = view();
    assert_eq!(previous["queue_version"], 1);
    assert_eq!(previous["counts"]["expired"], 1);
    let change = upgrade_queue(&path, "Lead", &guard).unwrap();
    assert_eq!(change["previous_version"], 1);
    assert_eq!(change["queue_version"], 3);
    assert_eq!(change["changed"], true);
    assert_eq!(snapshot(&path), before);
    let after = view();
    assert_eq!(after["counts"], previous["counts"]);
    assert_eq!(after["counts"]["accepted"], 1);
    for key in ["bytes", "exact", "legacy_exact", "exact_bytes", "legacy_exact_bytes"] {
        assert_eq!(after["counts"][key], 0);
    }
    let data = fs::read(&path).unwrap();
    assert_eq!(upgrade_queue(&path, "lead", &guard).unwrap()["changed"], false);
    assert_eq!(fs::read(&path).unwrap(), data);

    // Discovery cannot silently turn a manual task into a verified function.
    assert!(seed_functions(&path, "lead", std::slice::from_ref(&f), &guard).is_err());
    assert_eq!(snapshot(&path), before);
    f.rva += 64;
    assert_eq!(seed_functions(&path, "lead", &[f], &guard).unwrap(), 1);
    let op = |key, agent, action| execute(&path, Some(key), Some(agent), action, None);
    op("active", "worker", Action::Renew { token: active, seconds: 300 }).unwrap();
    op("pending", "peer", Action::Accept { token: pending, note: None }).unwrap();
    let Reply::Task(next) = op("expired", "worker", Action::Claim { seconds: 60 }).unwrap()
    else { panic!("expected claim") };
    assert!(next.token.unwrap() > accepted);
    assert!(op("expired", "worker", Action::Renew { token: expired, seconds: 60 }).is_err());
    assert_eq!(view()["counts"]["exact_bytes"], 0);
    fs::remove_file(path).unwrap();
}

#[test]
fn v1_storage_refusal_rolls_back_ddl_and_version() {
    let (path, guard, _) = fixture("v1-cap");
    let db = v1(&path);
    apply(&db, Some("keep"), "agent", Action::Add { brief: "manual" }, 1).unwrap();
    drop(db);
    let original = fs::read(&path).unwrap();
    let cap = MemoryGuard::from_options(
        MemoryLimitSpec::Auto, StorageLimitSpec::Bytes(1), Some(1), false,
    );
    assert!(matches!(upgrade_queue(&path, "lead", &cap), Err(DbError::MemoryLimit(_))));
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_eq!(upgrade_queue(&path, "lead", &guard).unwrap()["previous_version"], 1);
    fs::remove_file(path).unwrap();
}

#[test]
fn upgrade_rejects_altered_definitions_even_when_names_match() {
    for (version, sql) in [
        (1, "ALTER TABLE tasks RENAME COLUMN evidence TO other"),
        (1, "ALTER TABLE events ADD COLUMN extra TEXT"),
        (2, "DROP INDEX latest_check"),
        (3, "ALTER TABLE replays DROP COLUMN reviewer"),
    ] {
        let (path, guard, _) = fixture("bad-schema");
        let db = v1(&path);
        if version >= 2 {
            db.execute_batch(EXTENSION).unwrap();
        }
        if version == 3 {
            db.execute_batch(REVIEWS).unwrap();
        }
        db.pragma_update(None, "user_version", version).unwrap();
        db.execute_batch(sql).unwrap();
        drop(db);
        let original = fs::read(&path).unwrap();
        assert!(upgrade_queue(&path, "lead", &guard).is_err());
        assert_eq!(fs::read(&path).unwrap(), original);
        fs::remove_file(path).unwrap();
    }
}
