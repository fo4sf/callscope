//! Check legacy evidence decisions before the outer rollback guards can mask them.
//! Each fixture uses a real in-memory map schema. The negative controls include
//! incomplete histories that current writers would never intentionally emit.
use super::{Legacy, MapDb};
use rusqlite::Connection;

fn fixture() -> Connection {
    let db = MapDb::initialize(Connection::open_in_memory().unwrap()).unwrap().conn;
    db.execute_batch(
        "INSERT INTO entities(entity_id,kind,created_at_utc) VALUES(1,'function','2026-01-01T00:00:00Z');
         INSERT INTO builds VALUES
           ('a','A','a',0,0,4096,'2026-01-01T00:00:00Z'),
           ('b','B','b',0,0,4096,'2026-01-01T00:00:00Z');",
    ).unwrap();
    db
}

fn claim(db: &Connection, batch: &str, action: &str, from: Option<i64>, to: i64) -> i64 {
    db.execute(
        "INSERT INTO claim_history
           (entity_id,prev_name,new_name,prev_confidence,new_confidence,prev_status,new_status,
            action,agent_id,batch_id,evidence_ref,recorded_at_utc)
         VALUES(1,CASE WHEN ?1 IS NOT NULL THEN 'Alpha' END,'Alpha',?1,?2,
                CASE WHEN ?1 IS NOT NULL THEN 'active' END,'active',?3,'tester',?4,'fixture','2026-01-01T00:00:00Z')",
        rusqlite::params![from, to, action, batch],
    ).unwrap();
    db.last_insert_rowid()
}

fn anchor(db: &Connection, build: &str, batch: &str, action: &str, from: Option<i64>, to: i64) -> i64 {
    db.execute(
        "INSERT INTO anchor_history
           (build_id,rva,entity_id,prev_entity_id,prev_confidence,new_confidence,prev_status,new_status,
            action,agent_id,batch_id,evidence_ref,recorded_at_utc)
         VALUES(?1,64,1,CASE WHEN ?2 IS NOT NULL THEN 1 END,?2,?3,
                CASE WHEN ?2 IS NOT NULL THEN 'active' END,'active',?4,'tester',?5,'fixture','2026-01-01T00:00:00Z')",
        rusqlite::params![build, from, to, action, batch],
    ).unwrap();
    db.last_insert_rowid()
}

fn live(db: &Connection, build: &str, batch: &str, tier: i64) {
    db.execute(
        "INSERT INTO build_anchors
           (build_id,rva,entity_id,confidence,status,agent_id,batch_id,evidence_ref,updated_at_utc)
         VALUES(?1,64,1,?2,'active','tester',?3,'fixture','2026-01-01T00:00:00Z')",
        rusqlite::params![build, tier, batch],
    ).unwrap();
}

// F2. B was confirmed before a forced downgrade on A. The legacy set-name
// then raised only the shared claim. Only B can account for that operation.
fn prior_confirmation() -> (Connection, i64) {
    let db = fixture();
    claim(&db, "seed", "import_symbols", None, 30);
    anchor(&db, "a", "seed", "import_symbols", None, 30);
    anchor(&db, "b", "carry", "carry_over", None, 20);
    let earlier = anchor(&db, "b", "earlier", "unchanged", Some(20), 30);
    claim(&db, "down", "import_force", Some(30), 10);
    anchor(&db, "a", "down", "import_force", Some(30), 10);
    live(&db, "a", "down", 10);
    live(&db, "b", "earlier", 30);
    claim(&db, "later", "upgrade", Some(10), 30);
    assert!(!Legacy::inspect(&db, "later", None).unwrap().independent(earlier));
    (db, earlier)
}

#[test]
fn prior_confirmation_requires_one_confirmed_target() {
    let (db, earlier) = prior_confirmation();
    db.execute("UPDATE build_anchors SET confidence=30 WHERE build_id='a'", []).unwrap();
    assert!(Legacy::inspect(&db, "later", None).unwrap().independent(earlier));
}

#[test]
fn prior_confirmation_requires_the_final_claim() {
    let (db, earlier) = prior_confirmation();
    claim(&db, "last", "import_replace", Some(30), 30);
    assert!(Legacy::inspect(&db, "later", None).unwrap().independent(earlier));
}

#[test]
fn prior_confirmation_excludes_other_anchor_writers() {
    let (db, earlier) = prior_confirmation();
    anchor(&db, "a", "extra", "rollback", Some(10), 10);
    assert!(Legacy::inspect(&db, "later", None).unwrap().independent(earlier));
}

#[test]
fn prior_confirmation_requires_a_preceding_forced_downgrade() {
    let (db, earlier) = prior_confirmation();
    db.execute("UPDATE claim_history SET action='rollback' WHERE batch_id='down'", []).unwrap();
    assert!(Legacy::inspect(&db, "later", None).unwrap().independent(earlier));
}

// Check both directions of the pairing. Neither an unbound claim nor an
// independent anchor may be excused when a competing history is possible.
fn check_pair(db: &Connection, c: i64, h: i64, expected: bool) {
    let evidence = Legacy::inspect(db, "up", None).unwrap();
    assert_eq!(evidence.paired(h), expected);
    assert_eq!(evidence.unbound(c, h), !expected);
}

// F3. A second rise is safe when the only target and the shared claim were
// downgraded together immediately before the promotion.
fn repeated_rise() -> (Connection, i64, i64) {
    let db = fixture();
    claim(&db, "seed", "import_symbols", None, 30);
    anchor(&db, "a", "seed", "import_symbols", None, 30);
    claim(&db, "down", "import_force", Some(30), 10);
    anchor(&db, "a", "down", "import_force", Some(30), 10);
    let c = claim(&db, "up", "import_upgrade", Some(10), 30);
    let h = anchor(&db, "a", "up", "import_upgrade", Some(10), 30);
    live(&db, "a", "up", 30);
    check_pair(&db, c, h, true);
    (db, c, h)
}

#[test]
fn repeated_rise_excludes_even_a_former_target() {
    let (db, c, h) = repeated_rise();
    anchor(&db, "b", "other", "carry_over", None, 20);
    check_pair(&db, c, h, false);
}

#[test]
fn repeated_rise_excludes_live_target_missing_from_history() {
    let (db, c, h) = repeated_rise();
    live(&db, "b", "other", 20);
    check_pair(&db, c, h, false);
}

#[test]
fn repeated_rise_requires_both_downgrades_to_be_forced() {
    for table in ["claim_history", "anchor_history"] {
        let (db, c, h) = repeated_rise();
        db.execute(&format!("UPDATE {table} SET action='rollback' WHERE batch_id='down'"), []).unwrap();
        check_pair(&db, c, h, false);
    }
}

#[test]
fn first_rise_must_be_first_in_each_history_independently() {
    // A second build disallows the single-target exception. Holding one
    // history below 30 isolates the earlier high watermark in the other.
    for (prior_claim, prior_anchor, paired) in [(20,20,true), (30,20,false), (20,30,false)] {
        let db = fixture();
        claim(&db, "seed", "import_symbols", None, prior_claim);
        anchor(&db, "a", "seed", "import_symbols", None, prior_anchor);
        anchor(&db, "b", "carry", "carry_over", None, 20);
        live(&db, "b", "carry", 20);
        claim(&db, "down", "import_force", Some(prior_claim), 10);
        anchor(&db, "a", "down", "import_force", Some(prior_anchor), 10);
        let c = claim(&db, "up", "import_upgrade", Some(10), 30);
        let h = anchor(&db, "a", "up", "import_upgrade", Some(10), 30);
        live(&db, "a", "up", 30);
        check_pair(&db, c, h, paired);
    }
}
