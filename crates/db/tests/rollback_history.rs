//! Synthetic cross-build histories. No PE files, symbol dumps or fixture DLLs required.

use db::MapConfidence::{AiGuess, CarriedOver, Confirmed};
use db::{
    AddNoteRequest, CarryOverRequest, ImportSymbolsRequest, MapConfidence, MapDb, MapEntityKind,
    SetNameRequest,
};
use reloc::{FunctionMatch, MatchWave, RelocReport, RelocStatus};

const RVA: u32 = 64;

fn empty_map() -> MapDb {
    // Import preview on an absent file gives each test a fresh in-memory map.
    let path = std::env::temp_dir().join(format!("empty-rollback-{}.db", std::process::id()));
    assert!(!path.exists());
    MapDb::open_import_preview(&path).unwrap()
}

fn sha(build: char) -> String {
    build.to_string().repeat(64)
}

fn name(db: &mut MapDb, build: char, value: &str, confidence: MapConfidence, batch: &str) {
    db.set_name(&name_request(build, value, confidence, batch)).unwrap();
}

fn name_request(build: char, value: &str, confidence: MapConfidence, batch: &str) -> SetNameRequest {
    SetNameRequest {
        pe_sha256: sha(build),
        build_label: None,
        image_base: 0,
        timestamp: 1,
        size_of_image: 4096,
        rva: RVA,
        kind: MapEntityKind::Function,
        name: value.into(),
        signature: None,
        confidence,
        agent_id: "reviewer".into(),
        batch_id: batch.into(),
        evidence_ref: "manual".into(),
        force: false,
    }
}

fn import_request(build: char, confidence: MapConfidence, batch: &str) -> ImportSymbolsRequest {
    ImportSymbolsRequest {
        pe_sha256: sha(build),
        build_label: None,
        image_base: 0,
        timestamp: 1,
        size_of_image: 4096,
        kind: MapEntityKind::Function,
        confidence,
        agent_id: "loader".into(),
        batch_id: batch.into(),
        evidence_ref: "symbols".into(),
        force: false,
        dry_run: false,
    }
}

fn import(db: &mut MapDb, value: &str, batch: &str) {
    let req = import_request('a', Confirmed, batch);
    let report = db.import_symbols(&req, &[(RVA, value.into())]).unwrap();
    assert_eq!(report.inserted + report.updated, 1);
}

fn carry(db: &mut MapDb, to: char, batch: &str) {
    let req = CarryOverRequest {
        old_pe_sha256: sha('a'),
        new_pe_sha256: sha(to),
        new_label: to.to_string(),
        new_image_base: 0,
        new_timestamp: 1,
        new_size_of_image: 4096,
        min_score: 0.9,
        include_ai_guess: true,
        agent_id: "mapper".into(),
        batch_id: batch.into(),
    };
    let wave = MatchWave::ExactAnchor;
    let report = RelocReport {
        old_image_base: 0,
        new_image_base: 0,
        use_export_names: false,
        matches: vec![FunctionMatch {
            old_rva: RVA,
            new_rva: Some(RVA),
            status: RelocStatus::Matched {
                new_rva: RVA,
                wave,
                anchor: None,
            },
            wave: Some(wave),
            confidence: 1.0,
            old_size_bytes: 16,
            new_size_bytes: Some(16),
            code_changed: false,
            evidence: vec![],
        }],
        vtable_diffs: vec![],
        unmatched_new_functions: vec![],
        summary: Default::default(),
    };
    let result = db.apply_reloc_carry_over(&req, &report).unwrap();
    assert_eq!(result.carried_over + result.carried_ai_guess, 1);
}

fn expect(db: &MapDb, build: char, value: &str, tier: MapConfidence) {
    assert_eq!(
        db.symbols_for_build(&sha(build), AiGuess).unwrap(),
        vec![(RVA, value.into(), tier)],
        "wrong effective overlay for build {build}"
    );
}

fn expect_conflict(db: &mut MapDb, batch: &str) {
    let entity = db.show_by_anchor(&sha('a'), RVA).unwrap();
    let watermark = db.change_watermark().unwrap();
    let err = db.rollback_batch(batch, "undo").unwrap_err();
    assert!(err.to_string().contains("rollback conflict"), "{err}");
    assert_eq!(db.show_entity(entity.entity_id).unwrap(), entity);
    assert_eq!(db.change_watermark().unwrap(), watermark);
}

#[test]
fn new_confirmation_owns_evidence_even_on_one_build_and_preview_is_read_only() {
    for shared in [false, true] {
        let mut db = empty_map();
        import(&mut db, "Read", "initial");
        if shared {
            carry(&mut db, 'b', "carry");
        }
        let build = if shared { 'b' } else { 'a' };
        if shared {
            name(&mut db, build, "Read", Confirmed, "first");
        }
        let mut req = import_request(build, Confirmed, "review");
        let symbols = [(RVA, "Read".into())];
        let before = db.change_watermark().unwrap();
        req.dry_run = true;
        assert_eq!(db.import_symbols(&req, &symbols).unwrap().reconfirmed, 1);
        assert_eq!(db.change_watermark().unwrap(), before);
        assert!(db.rollback_batch("review", "undo").is_err());
        req.dry_run = false;
        assert_eq!(db.import_symbols(&req, &symbols).unwrap().reconfirmed, 1);
        let after = db.change_watermark().unwrap();
        assert_eq!(db.import_symbols(&req, &symbols).unwrap().unchanged, 1);
        assert_eq!(db.change_watermark().unwrap(), after);
        let prior = if shared { "first" } else { "initial" };
        expect_conflict(&mut db, prior);
        db.rollback_batch("review", "undo").unwrap();
        db.rollback_batch("review", "undo").unwrap();
        expect(&db, build, "Read", Confirmed);
        db.rollback_batch(prior, "undo").unwrap();
        if shared {
            expect(&db, build, "Read", CarriedOver);
        }
    }
}

#[test]
fn shared_confirmations_record_one_marker_and_require_newest_first_in_both_orders() {
    for via_import in [true, false] {
        for force in [true, false] {
            let path = legacy_path();
            {
                let mut db = MapDb::open_or_create(&path).unwrap();
                import(&mut db, "X", "seed");
                carry(&mut db, 'b', "carry");
                name(&mut db, 'b', "X", Confirmed, "bob");
                import(&mut db, "Y", "carol");
                expect_conflict(&mut db, "bob");
                expect(&db, 'b', "Y", Confirmed);
                for _ in 0..2 {
                    if via_import {
                        let mut request = import_request('b', Confirmed, "review");
                        request.force = force;
                        db.import_symbols(&request, &[(RVA, "Y".into())]).unwrap();
                    } else {
                        let mut request = name_request('b', "Y", Confirmed, "review");
                        request.force = force;
                        db.set_name(&request).unwrap();
                    }
                }
                let markers: i64 = rusqlite::Connection::open(&path).unwrap().query_row(
                    "SELECT COUNT(*) FROM anchor_history
                     WHERE batch_id='review' AND action='confirm_existing'", [], |r| r.get(0),
                ).unwrap();
                assert_eq!(markers, 1);
                expect_conflict(&mut db, "carol");
                db.rollback_batch("review", "undo").unwrap();
                db.rollback_batch("carol", "undo").unwrap();
                expect(&db, 'b', "X", Confirmed);
                db.rollback_batch("bob", "undo").unwrap();
                expect(&db, 'b', "X", CarriedOver);
            }
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[test]
fn another_build_can_explicitly_reconfirm_a_shared_signature_once_per_batch() {
    let mut db = empty_map();
    name(&mut db, 'a', "Read", Confirmed, "first");
    carry(&mut db, 'b', "work");
    let mut change = name_request('b', "Read", Confirmed, "work");
    change.signature = Some("int Read(int)".into());
    change.force = true;
    db.set_name(&change).unwrap();

    let mut verify = name_request('a', "Read", Confirmed, "verify");
    verify.signature = change.signature;
    verify.force = true;
    db.set_name(&verify).unwrap();
    let watermark = db.change_watermark().unwrap();
    db.set_name(&verify).unwrap();
    assert_eq!(db.change_watermark().unwrap(), watermark);
    expect_conflict(&mut db, "work");
    db.rollback_batch("verify", "undo").unwrap();
    db.rollback_batch("work", "undo").unwrap();
    expect(&db, 'a', "Read", Confirmed);
    assert!(db.symbols_for_build(&sha('b'), AiGuess).unwrap().is_empty());
}

#[test]
fn forced_import_cannot_downgrade_another_builds_confirmation() {
    let mut db = empty_map();
    import(&mut db, "Read", "first");
    carry(&mut db, 'b', "carry");
    name(&mut db, 'b', "Read", Confirmed, "verify");
    let mut request = import_request('a', AiGuess, "mistake");
    request.force = true;
    for dry_run in [true, false] {
        request.dry_run = dry_run;
        let report = db.import_symbols(&request, &[(RVA, "Guess".into())]).unwrap();
        assert_eq!(report.skipped_higher_confidence, 1);
        assert_eq!(report.updated, 0);
        expect(&db, 'a', "Read", Confirmed);
        expect(&db, 'b', "Read", Confirmed);
    }
    db.rollback_batch("verify", "undo").unwrap();
    let report = db.import_symbols(&request, &[(RVA, "Guess".into())]).unwrap();
    assert_eq!(report.updated, 1);
    db.rollback_batch("mistake", "undo").unwrap();
    expect(&db, 'b', "Read", CarriedOver);
}

#[test]
fn undoing_an_upgrade_must_not_downgrade_a_later_confirmation() {
    let mut db = empty_map();
    name(&mut db, 'a', "Read", AiGuess, "guess");
    name(&mut db, 'a', "Read", Confirmed, "upgrade");
    carry(&mut db, 'b', "carry");
    name(&mut db, 'b', "Read", Confirmed, "verify");

    expect_conflict(&mut db, "upgrade");
    expect(&db, 'b', "Read", Confirmed);
    db.rollback_batch("verify", "undo").unwrap();
    db.rollback_batch("upgrade", "undo").unwrap();
    expect(&db, 'a', "Read", AiGuess);
    expect(&db, 'b', "Read", AiGuess);
}

#[test]
fn undoing_an_equal_tier_import_keeps_the_earlier_carry() {
    let mut db = empty_map();
    import(&mut db, "Read", "initial");
    carry(&mut db, 'b', "carry");
    import(&mut db, "Mistake", "bad");
    expect(&db, 'b', "Mistake", CarriedOver);

    db.rollback_batch("bad", "undo").unwrap();
    expect(&db, 'a', "Read", Confirmed);
    expect(&db, 'b', "Read", CarriedOver);
    db.rollback_batch("carry", "undo").unwrap();
    db.rollback_batch("initial", "undo").unwrap();
}

#[test]
fn later_carry_in_the_same_batch_cannot_hide_an_intervening_confirmation() {
    let mut db = empty_map();
    import(&mut db, "Original", "initial");
    carry(&mut db, 'b', "carry");
    import(&mut db, "Revised", "mixed");
    name(&mut db, 'b', "Revised", Confirmed, "verify");
    carry(&mut db, 'c', "mixed");

    expect_conflict(&mut db, "mixed");
    expect(&db, 'b', "Revised", Confirmed);
    expect(&db, 'c', "Revised", CarriedOver);
    db.rollback_batch("verify", "undo").unwrap();
    db.rollback_batch("mixed", "undo").unwrap();
    expect(&db, 'a', "Original", Confirmed);
    expect(&db, 'b', "Original", CarriedOver);
    assert!(db.symbols_for_build(&sha('c'), AiGuess).unwrap().is_empty());
}

#[test]
fn earlier_carry_in_the_same_batch_must_not_block_a_later_correction() {
    let mut db = empty_map();
    import(&mut db, "Original", "initial");
    carry(&mut db, 'b', "carry");
    carry(&mut db, 'c', "mixed");
    name(&mut db, 'b', "Original", Confirmed, "verify");
    import(&mut db, "Mistake", "mixed");

    // This restores the name B confirmed, and only removes the unrelated carry to C.
    db.rollback_batch("mixed", "undo").unwrap();
    expect(&db, 'a', "Original", Confirmed);
    expect(&db, 'b', "Original", Confirmed);
    assert!(db.symbols_for_build(&sha('c'), AiGuess).unwrap().is_empty());
}

#[test]
fn removing_a_carry_and_rename_protects_the_last_surviving_confirmation() {
    let mut db = empty_map();
    name(&mut db, 'a', "Original", AiGuess, "guess");
    carry(&mut db, 'b', "mixed");
    name(&mut db, 'b', "Revised", Confirmed, "mixed");
    name(&mut db, 'a', "Revised", Confirmed, "verify");

    expect_conflict(&mut db, "mixed");
    expect(&db, 'a', "Revised", Confirmed);
    db.rollback_batch("verify", "undo").unwrap();
    db.rollback_batch("mixed", "undo").unwrap();
    expect(&db, 'a', "Original", AiGuess);
    assert!(db.symbols_for_build(&sha('b'), AiGuess).unwrap().is_empty());
}

fn add_confirmed_note(db: &mut MapDb) {
    db.add_note(&AddNoteRequest {
        entity_id: None,
        pe_sha256: Some(sha('a')),
        build_label: None,
        image_base: 0,
        timestamp: 1,
        size_of_image: 4096,
        rva: Some(RVA),
        kind: MapEntityKind::Function,
        body: "Seed anchor".into(),
        confidence: Confirmed,
        agent_id: "annotator".into(),
        batch_id: "note".into(),
        evidence_ref: "manual".into(),
    })
    .unwrap();
}

#[test]
fn an_anchor_created_by_a_note_can_acquire_a_name_and_a_carry() {
    let mut db = empty_map();
    add_confirmed_note(&mut db);
    name(&mut db, 'a', "Read", Confirmed, "name");
    carry(&mut db, 'b', "carry");

    expect_conflict(&mut db, "note");
    expect(&db, 'a', "Read", Confirmed);
    expect(&db, 'b', "Read", CarriedOver);
    db.rollback_batch("carry", "undo").unwrap();
    db.rollback_batch("name", "undo").unwrap();
    assert_eq!(db.notes_for_anchor(&sha('a'), RVA).unwrap().len(), 1);
    let undo = db.rollback_batch("note", "undo").unwrap();
    assert_eq!(undo.notes_retracted, 1);
}

#[test]
fn importing_a_guess_preserves_a_stronger_note_anchor() {
    let mut db = empty_map();
    add_confirmed_note(&mut db);
    let req = import_request('a', AiGuess, "symbols");
    db.import_symbols(&req, &[(RVA, "Read".into())]).unwrap();
    expect(&db, 'a', "Read", AiGuess);
    let entity = db.show_by_anchor(&sha('a'), RVA).unwrap();
    assert_eq!(entity.claim_confidence, Some(AiGuess));
    assert_eq!(entity.anchors[0].confidence, Confirmed);

    db.rollback_batch("symbols", "undo").unwrap();
    assert!(db.symbols_for_build(&sha('a'), AiGuess).unwrap().is_empty());
    assert_eq!(db.notes_for_anchor(&sha('a'), RVA).unwrap().len(), 1);
    let restored = db.show_entity(entity.entity_id).unwrap();
    assert_eq!(restored.anchors[0].confidence, Confirmed);
}

#[test]
fn a_same_tier_import_on_the_destination_depends_on_its_carry() {
    let mut db = empty_map();
    let first = import_request('a', AiGuess, "initial");
    db.import_symbols(&first, &[(RVA, "Original".into())]).unwrap();
    carry(&mut db, 'b', "carry");
    let next = import_request('b', AiGuess, "change");
    db.import_symbols(&next, &[(RVA, "Revised".into())]).unwrap();

    expect_conflict(&mut db, "carry");
    expect(&db, 'b', "Revised", AiGuess);
    db.rollback_batch("change", "undo").unwrap();
    expect(&db, 'b', "Original", AiGuess);
    db.rollback_batch("carry", "undo").unwrap();
    expect(&db, 'a', "Original", AiGuess);
    assert!(db.symbols_for_build(&sha('b'), AiGuess).unwrap().is_empty());
}

#[test]
fn an_identical_confirmed_import_in_the_same_batch_adds_no_history() {
    let mut db = empty_map();
    import(&mut db, "Read", "initial");
    let before = db.show_by_anchor(&sha('a'), RVA).unwrap();
    let watermark = db.change_watermark().unwrap();
    let req = import_request('a', Confirmed, "initial");
    let summary = db.import_symbols(&req, &[(RVA, "Read".into())]).unwrap();
    assert_eq!(summary.unchanged, 1);
    assert_eq!(db.change_watermark().unwrap(), watermark);
    assert_eq!(db.show_entity(before.entity_id).unwrap(), before);
    db.rollback_batch("initial", "undo").unwrap();
    assert!(db.symbols_for_build(&sha('a'), AiGuess).unwrap().is_empty());
}

fn legacy_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!(
        "legacy-replacement-{}-{}.db",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ))
}

fn legacy_replace(path: &std::path::Path) {
    // Pre-fix import of a same-tier replacement. No corresponding
    // anchor_history row, so the originating build cannot be recovered.
    rusqlite::Connection::open(path)
        .unwrap()
        .execute_batch(
            "INSERT INTO claim_history(
                entity_id, prev_name, new_name, prev_confidence, new_confidence,
                prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
             ) SELECT entity_id, name, 'Revised', confidence, confidence, status, status,
                      'import_replace', 'loader', 'legacy', 'symbols', updated_at_utc
               FROM entity_claims;
             UPDATE entity_claims SET name = 'Revised', agent_id = 'loader',
                    batch_id = 'legacy', evidence_ref = 'symbols';",
        )
        .unwrap();
}

#[test]
fn legacy_paired_upgrades_unwind_with_an_earlier_guess_or_later_replacement() {
    for guess in [true, false] {
        let path = legacy_path();
        {
            let mut db = MapDb::open_or_create(&path).unwrap();
            if guess {
                db.import_symbols(&import_request('a', AiGuess, "g"), &[(RVA, "X".into())]).unwrap();
            }
            import(&mut db, "X", "p");
            carry(&mut db, 'b', "c");
            db.import_symbols(&import_request('b', Confirmed, "q"), &[(RVA, "Y".into())]).unwrap();
        }
        // PR17 and R8 recorded both halves of an upgrade under one action.
        rusqlite::Connection::open(&path).unwrap().execute_batch(
            "UPDATE anchor_history SET action='import_upgrade' WHERE action='import_claim';
             UPDATE claim_history SET action='import_upgrade' WHERE action='import_upgrade_anchored';"
        ).unwrap();
        if !guess {
            legacy_replace(&path);
        }
        {
            let mut db = MapDb::open_or_create(&path).unwrap();
            if !guess {
                expect_conflict(&mut db, "q");
                db.rollback_batch("legacy", "undo").unwrap();
            }
            expect(&db, 'b', "Y", Confirmed);
            db.rollback_batch("q", "undo").unwrap();
            expect(&db, 'a', "X", Confirmed);
            expect(&db, 'b', "X", CarriedOver);
            db.rollback_batch("c", "undo").unwrap();
            db.rollback_batch("p", "undo").unwrap();
            if guess {
                expect(&db, 'a', "X", AiGuess);
                db.rollback_batch("g", "undo").unwrap();
            }
            assert!(db.symbols_for_build(&sha('a'), AiGuess).unwrap().is_empty());
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[path = "recovery_proofs/mod.rs"]
mod recovery_proofs;

// PR17 could retire the original import even though a confirmed carry
// survived. Reproduce its two missing bindings without shipping an old CLI.
#[test]
fn legacy_reactivation_protects_the_surviving_confirmation_and_carry() {
    for action in ["reactivate", "import_reactivate"] {
        for value in ["Original", "Revised"] {
            let path = legacy_path();
            {
                let mut db = MapDb::open_or_create(&path).unwrap();
                import(&mut db, "Original", "p");
                carry(&mut db, 'b', "q");
                name(&mut db, 'b', "Original", Confirmed, "r");
                // Current writers already refuse this out-of-order undo.
                expect_conflict(&mut db, "p");
            }
            {
                let sql = rusqlite::Connection::open(&path).unwrap();
                sql.execute_batch(
                    "UPDATE anchor_history SET action='unchanged' WHERE batch_id='r';
                     INSERT INTO claim_history(entity_id,prev_name,new_name,prev_confidence,
                         new_confidence,prev_status,new_status,action,agent_id,batch_id,
                         evidence_ref,recorded_at_utc)
                     SELECT entity_id,new_name,new_name,30,30,'active','retracted','rollback',
                         'undo','rollback:p','rollback_of_claim_history:'||id,recorded_at_utc
                         FROM claim_history WHERE batch_id='p';
                     INSERT INTO anchor_history(build_id,rva,entity_id,prev_entity_id,prev_confidence,
                         new_confidence,prev_status,new_status,action,agent_id,batch_id,
                         evidence_ref,recorded_at_utc)
                     SELECT build_id,rva,entity_id,entity_id,30,30,'active','retracted','rollback',
                         'undo','rollback:p','rollback_of_anchor_history:'||id,recorded_at_utc
                         FROM anchor_history WHERE batch_id='p';
                     DELETE FROM build_anchors WHERE batch_id='p';
                     UPDATE entity_claims SET status='retracted',batch_id='rollback:p',
                         agent_id='undo',evidence_ref='rollback_of_claim_history:1';",
                ).unwrap();
            }
            {
                let mut db = MapDb::open_or_create(&path).unwrap();
                if action == "reactivate" {
                    name(&mut db, 'b', value, Confirmed, "t");
                } else {
                    db.import_symbols(&import_request('b', Confirmed, "t"), &[(RVA, value.into())]).unwrap();
                }
            }
            {
                let sql = rusqlite::Connection::open(&path).unwrap();
                let written: String = sql.query_row(
                    "SELECT action FROM claim_history WHERE batch_id='t'", [], |r| r.get(0),
                ).unwrap();
                assert_eq!(written, action);
                // The legacy writer skipped the anchor if it was already confirmed.
                sql.execute_batch(
                    "DELETE FROM anchor_history WHERE batch_id='t';
                     UPDATE build_anchors SET batch_id='r',agent_id='alice',evidence_ref='manual';",
                ).unwrap();
            }
            {
                let mut db = MapDb::open_or_create(&path).unwrap();
                let before = db.change_watermark().unwrap();
                let exported = vec![(RVA, value.to_string(), Confirmed)];
                assert_eq!(db.symbols_for_build(&sha('b'), Confirmed).unwrap(), exported);
                let err = db.rollback_batch("r", "undo").unwrap_err();
                assert!(err.to_string().contains("ambiguous legacy history"), "{err}");
                assert_eq!(db.change_watermark().unwrap(), before);
                assert_eq!(db.symbols_for_build(&sha('b'), Confirmed).unwrap(), exported);
                // The old writer already retired the original name. Undoing
                // t would now leave a live carry with no active claim.
                let err = db.rollback_batch("t", "undo").unwrap_err();
                assert!(err.to_string().contains("hide an active carry-over"), "{err}");
                assert_eq!(db.change_watermark().unwrap(), before);
                assert_eq!(db.symbols_for_build(&sha('b'), Confirmed).unwrap(), exported);
            }
            std::fs::remove_file(path).unwrap();
        }
    }
}

#[test]
fn legacy_replay_allows_only_the_last_evidenced_operation() {
    let path = legacy_path();
    let proof = legacy_path();
    for file in [&path, &proof] {
        let mut db = MapDb::open_or_create(file).unwrap();
        import(&mut db, "Original", "start");
        carry(&mut db, 'b', "carry");
        name(&mut db, 'b', "Original", Confirmed, "verify");
    }
    legacy_replace(&path);
    // This fixture copies the first claim's time. Explicitly tie the
    // disputed events so crossing a wall-clock second cannot invert them.
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "UPDATE anchor_history SET action='unchanged' WHERE batch_id='verify';
         UPDATE claim_history SET recorded_at_utc=(
             SELECT recorded_at_utc FROM anchor_history WHERE batch_id='verify'
         ) WHERE batch_id='legacy';"
    ).unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        let watermark = db.change_watermark().unwrap();
        assert!(db.rollback_with_replay("legacy", "undo", Some(&proof)).is_err());
        {
            let mut replay = MapDb::open_or_create(&proof).unwrap();
            replay.import_symbols(&import_request('b', Confirmed, "legacy"),
                                  &[(RVA, "Revised".into())]).unwrap();
        }
        assert!(db.rollback_with_replay("verify", "undo", Some(&proof)).is_err());
        let connection = rusqlite::Connection::open(&proof).unwrap();
        connection.execute_batch("UPDATE anchor_history SET rva=rva+1 WHERE batch_id='legacy';").unwrap();
        assert!(db.rollback_with_replay("legacy", "undo", Some(&proof)).is_err());
        connection.execute_batch("UPDATE anchor_history SET rva=rva-1 WHERE batch_id='legacy';").unwrap();
        drop(connection);
        assert_eq!(db.change_watermark().unwrap(), watermark);
        let err = db.rollback_with_replay("legacy", "undo", Some(&proof)).unwrap_err();
        assert!(err.to_string().contains("--confirm-legacy-order"));
        assert_eq!(db.change_watermark().unwrap(), watermark);
        db.rollback_with_confirmed_replay("legacy", "undo", &proof).unwrap();
        db.rollback_with_replay("legacy", "undo", Some(&proof)).unwrap();
        expect(&db, 'b', "Original", Confirmed);
        db.rollback_batch("verify", "undo").unwrap();
        expect(&db, 'b', "Original", CarriedOver);
    }
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(proof).unwrap();
}

#[test]
fn missing_name_marker_cannot_orphan_a_note_anchors_claim() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        add_confirmed_note(&mut db);
        name(&mut db, 'a', "Read", Confirmed, "name");
    }
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "DELETE FROM anchor_history WHERE batch_id='name';"
    ).unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        let watermark = db.change_watermark().unwrap();
        let err = db.rollback_batch("note", "undo").unwrap_err();
        assert!(err.to_string().contains("note anchor still has an active claim"), "{err}");
        assert_eq!(watermark, db.change_watermark().unwrap());
        expect(&db, 'a', "Read", Confirmed);
        name(&mut db, 'a', "Read", Confirmed, "verify");
        expect_conflict(&mut db, "name");
        db.rollback_batch("verify", "undo").unwrap();
        db.rollback_batch("name", "undo").unwrap();
        db.rollback_batch("note", "undo").unwrap();
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn single_build_legacy_rename_cannot_undo_an_explicit_confirmation() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "start");
    }
    legacy_replace(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        name(&mut db, 'a', "Revised", Confirmed, "verify");
        expect_conflict(&mut db, "legacy");
        db.rollback_batch("verify", "undo").unwrap();
        db.rollback_batch("legacy", "undo").unwrap();
        expect(&db, 'a', "Original", Confirmed);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn removing_legacy_carry_with_rename_cannot_change_a_surviving_confirmation() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "start");
        carry(&mut db, 'b', "legacy");
    }
    legacy_replace(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        name(&mut db, 'a', "Revised", Confirmed, "verify");
        expect_conflict(&mut db, "legacy");
        expect(&db, 'a', "Revised", Confirmed);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn legacy_upgrade_on_a_just_carried_destination_unwinds_after_source_confirmation() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        name(&mut db, 'a', "X", AiGuess, "p0");
        carry(&mut db, 'b', "mixed");
        db.import_symbols(&import_request('b', Confirmed, "mixed"), &[(RVA, "Y".into())]).unwrap();
        name(&mut db, 'a', "Y", Confirmed, "conf_a");
    }
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "UPDATE anchor_history SET action='import_upgrade' WHERE action='import_claim';
         UPDATE claim_history SET action='import_upgrade' WHERE action='import_upgrade_anchored';
         UPDATE anchor_history SET action='unchanged' WHERE batch_id='conf_a';"
    ).unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect_conflict(&mut db, "mixed");
        expect(&db, 'a', "Y", Confirmed);
        db.rollback_batch("conf_a", "undo").unwrap();
        db.rollback_batch("mixed", "undo").unwrap();
        expect(&db, 'a', "X", AiGuess);
        db.rollback_batch("p0", "undo").unwrap();
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn old_writer_with_no_confirmation_or_destination_record_must_preserve_the_last_name() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "seed");
        carry(&mut db, 'b', "legacy");
    }
    legacy_replace(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        assert!(db.rollback_batch("omitted", "undo").is_err());
        expect_conflict(&mut db, "legacy");
        expect(&db, 'a', "Revised", Confirmed);
        expect(&db, 'b', "Revised", CarriedOver);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn fresh_mixed_carry_and_source_replacement_can_unwind_after_reconfirmation() {
    let mut db = empty_map();
    name(&mut db, 'a', "X", Confirmed, "p0");
    carry(&mut db, 'b', "mixed");
    import(&mut db, "Y", "mixed");
    name(&mut db, 'a', "Y", Confirmed, "conf_a");
    expect_conflict(&mut db, "mixed");
    expect(&db, 'a', "Y", Confirmed);
    db.rollback_batch("conf_a", "undo").unwrap();
    db.rollback_batch("mixed", "undo").unwrap();
    expect(&db, 'a', "X", Confirmed);
}

#[test]
fn repeated_legacy_batch_and_identical_seconds_do_not_disambiguate_imports() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "p");
    }
    legacy_replace(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        carry(&mut db, 'b', "carry");
        name(&mut db, 'b', "Revised", Confirmed, "bob");
    }
    legacy_replace(&path);
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "UPDATE anchor_history SET action='unchanged' WHERE batch_id='bob';
         UPDATE claim_history SET recorded_at_utc='2026-01-01T00:00:00Z' WHERE batch_id='legacy';
         UPDATE claim_history SET new_name='Final' WHERE id=(SELECT MAX(id) FROM claim_history);
         UPDATE entity_claims SET name='Final';"
    ).unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect_conflict(&mut db, "legacy");
        expect_conflict(&mut db, "bob");
        expect(&db, 'b', "Final", Confirmed);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn old_claim_only_replacement_must_be_undone_before_its_possible_carry() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        name(&mut db, 'a', "Original", AiGuess, "start");
        carry(&mut db, 'b', "carry");
    }
    legacy_replace(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect_conflict(&mut db, "carry");
        expect(&db, 'b', "Revised", AiGuess);
        db.rollback_batch("legacy", "undo").unwrap();
        expect(&db, 'b', "Original", AiGuess);
        db.rollback_batch("carry", "undo").unwrap();
        expect(&db, 'a', "Original", AiGuess);
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn legacy_forced_import_at_the_carried_tier_depends_on_that_anchor() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "start");
        carry(&mut db, 'b', "carry");
    }
    // An old forced import at B's existing tier changed the global claim
    // without changing B's anchor. The CLI now skips that downgrade.
    legacy_replace(&path);
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE claim_history SET action = 'import_force', new_confidence = 20
                WHERE batch_id = 'legacy';
             UPDATE entity_claims SET confidence = 20 WHERE batch_id = 'legacy';",
        )
        .unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect_conflict(&mut db, "carry");
        expect(&db, 'b', "Revised", CarriedOver);
        db.rollback_batch("legacy", "undo").unwrap();
        expect(&db, 'a', "Original", Confirmed);
        expect(&db, 'b', "Original", CarriedOver);
        db.rollback_batch("carry", "undo").unwrap();
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn earlier_upgrade_and_weaker_carry_do_not_deadlock_legacy_replacement() {
    for carry_first in [false, true] {
        let path = legacy_path();
        {
            let mut db = MapDb::open_or_create(&path).unwrap();
            name(&mut db, 'a', "Original", AiGuess, "start");
            name(&mut db, 'a', "Original", Confirmed, "upgrade");
            if carry_first {
                carry(&mut db, 'b', "carry");
            }
        }
        legacy_replace(&path);
        {
            let mut db = MapDb::open_or_create(&path).unwrap();
            if carry_first {
                db.rollback_batch("legacy", "undo").unwrap();
                expect(&db, 'b', "Original", CarriedOver);
                db.rollback_batch("carry", "undo").unwrap();
            } else {
                carry(&mut db, 'b', "carry");
                db.rollback_batch("carry", "undo").unwrap();
                expect(&db, 'a', "Revised", Confirmed);
                db.rollback_batch("legacy", "undo").unwrap();
            }
            expect(&db, 'a', "Original", Confirmed);
            db.rollback_batch("upgrade", "undo").unwrap();
            expect(&db, 'a', "Original", AiGuess);
            db.rollback_batch("start", "undo").unwrap();
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn legacy_confirmation_and_unordered_import_require_a_trusted_checkpoint() {
    for action in ["import_upgrade", "unchanged"] {
        let path = legacy_path();
        {
            let mut db = MapDb::open_or_create(&path).unwrap();
            import(&mut db, "Original", "start");
            carry(&mut db, 'b', "carry");
            name(&mut db, 'b', "Original", Confirmed, "verify");
        }
        legacy_replace(&path);
        // These rows can also mean that A was renamed first, then B confirmed
        // that rename. The old anchor event does not say what B confirmed.
        rusqlite::Connection::open(&path)
            .unwrap()
            .execute(
                "UPDATE anchor_history SET action = ? WHERE batch_id = 'verify'",
                [action],
            )
            .unwrap();
        {
            let mut db = MapDb::open_or_create(&path).unwrap();
            expect_conflict(&mut db, "verify");
            expect_conflict(&mut db, "legacy");
            expect(&db, 'b', "Revised", Confirmed);
        }
        std::fs::remove_file(path).unwrap();
    }
}

#[test]
fn skipped_downgrade_has_a_distinct_receipt_but_dry_run_and_typo_do_not() {
    let mut db = empty_map();
    import(&mut db, "Original", "start");
    carry(&mut db, 'b', "carry");
    let req = import_request('b', Confirmed, "verify");
    db.import_symbols(&req, &[(RVA, "Q".into())]).unwrap();
    let mut down = import_request('a', AiGuess, "down");
    down.force = true;
    down.dry_run = true;
    let before = db.change_watermark().unwrap();
    db.import_symbols(&down, &[(RVA, "D".into())]).unwrap();
    assert!(db.rollback_batch("down", "undo").is_err());
    down.dry_run = false;
    let summary = db.import_symbols(&down, &[(RVA, "D".into())]).unwrap();
    assert_eq!(summary.skipped_higher_confidence, 1);
    assert!(db.rollback_batch("dowm", "undo").is_err());
    let result = db.rollback_batch("down", "undo").unwrap();
    assert!(result.skipped_import);
    assert_eq!(result.claims_reverted + result.anchors_reverted + result.notes_retracted, 0);
    assert_eq!(before, db.change_watermark().unwrap());
    expect(&db, 'b', "Q", Confirmed);
    for batch in ["verify", "carry", "start"] {
        db.rollback_batch(batch, "undo").unwrap();
    }
}

#[test]
fn first_failed_undo_on_an_older_file_does_not_commit_schema_changes() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "X", "first");
        import(&mut db, "Y", "second");
    }
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "DROP INDEX idx_anchor_undo; DROP TABLE skipped_import_batches;"
    ).unwrap();
    {
        let mut db = MapDb::open_for_rollback(&path).unwrap();
        expect_conflict(&mut db, "first");
    }
    let added: i64 = rusqlite::Connection::open(&path).unwrap().query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE name IN ('idx_anchor_undo', 'skipped_import_batches')",
        [], |r| r.get(0),
    ).unwrap();
    assert_eq!(added, 0);
    std::fs::remove_file(path).unwrap();
}

#[test]
fn legacy_forced_downgrade_can_restore_a_prior_confirmation() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "start");
        carry(&mut db, 'b', "carry");
        let req = import_request('b', Confirmed, "verify");
        db.import_symbols(&req, &[(RVA, "Revised".into())]).unwrap();
    }
    // Reproduce the old writer: a forced downgrade on A suppressed B's
    // confirmation. B's recorded anchor predates the downgrade.
    rusqlite::Connection::open(&path)
        .unwrap()
        .execute_batch(
            "UPDATE anchor_history SET action = 'import_upgrade' WHERE batch_id = 'verify';
             UPDATE claim_history SET action = 'import_upgrade' WHERE batch_id = 'verify';
             INSERT INTO claim_history(
                 entity_id, prev_name, new_name, prev_confidence, new_confidence,
                 prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
             ) SELECT entity_id, name, 'Guess', 30, 10, status, status, 'import_force',
                      'loader', 'down', 'symbols', updated_at_utc FROM entity_claims;
             INSERT INTO anchor_history(
                 build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
                 prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
             ) SELECT build_id, rva, entity_id, entity_id, 30, 10, status, status,
                      'import_force', 'loader', 'down', 'symbols', updated_at_utc
               FROM build_anchors WHERE batch_id = 'start';
             UPDATE entity_claims SET name = 'Guess', confidence = 10, batch_id = 'down';
             UPDATE build_anchors SET confidence = 10, batch_id = 'down' WHERE batch_id = 'start';",
        )
        .unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect(&db, 'b', "Guess", AiGuess);
        for batch in ["down", "verify", "carry", "start"] {
            db.rollback_batch(batch, "undo").unwrap();
            if batch == "down" {
                expect(&db, 'b', "Revised", Confirmed);
            }
        }
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn legacy_replacement_still_protects_an_anchor_only_confirmation() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        name(&mut db, 'a', "Original", Confirmed, "start");
        carry(&mut db, 'b', "carry");
    }
    legacy_replace(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        name(&mut db, 'b', "Revised", Confirmed, "verify");
        expect_conflict(&mut db, "legacy");
        expect(&db, 'b', "Revised", Confirmed);
        db.rollback_batch("verify", "undo").unwrap();
        db.rollback_batch("legacy", "undo").unwrap();
        expect(&db, 'b', "Original", CarriedOver);
    }
    std::fs::remove_file(path).unwrap();
}

// Old writers allowed a forced downgrade of the claim and A's anchor even
// when another build still had a confirmed anchor. Current imports skip it.
fn legacy_lower_a(path: &std::path::Path) {
    rusqlite::Connection::open(path).unwrap().execute_batch(
        "INSERT INTO claim_history(
            entity_id, prev_name, new_name, prev_confidence, new_confidence, prev_status, new_status,
            action, agent_id, batch_id, evidence_ref, recorded_at_utc
         ) SELECT entity_id, name, 'Revised', 30, 10, status, status, 'import_force',
                  'loader', 'down', 'symbols', updated_at_utc FROM entity_claims;
         INSERT INTO anchor_history(
            build_id, rva, entity_id, prev_entity_id, prev_confidence, new_confidence,
            prev_status, new_status, action, agent_id, batch_id, evidence_ref, recorded_at_utc
         ) SELECT build_id, rva, entity_id, entity_id, 30, 10, status, status,
                  'import_force', 'loader', 'down', 'symbols', updated_at_utc
             FROM build_anchors WHERE batch_id = 'seed';
         UPDATE entity_claims SET name='Revised', confidence=10, batch_id='down';
         UPDATE build_anchors SET confidence=10, batch_id='down' WHERE batch_id='seed';",
    ).unwrap();
}

#[test]
fn legacy_set_name_upgrade_without_anchor_protects_confirmed_export() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "seed");
        carry(&mut db, 'b', "carry");
        name(&mut db, 'b', "Original", Confirmed, "earlier");
    }
    legacy_lower_a(&path);
    // The old set-name on B only raised the shared claim. Its own anchor
    // already had confidence 30 and therefore has no matching upgrade row.
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "UPDATE anchor_history SET action='unchanged' WHERE batch_id='earlier';
         INSERT INTO claim_history(
            entity_id, prev_name, new_name, prev_confidence, new_confidence, prev_status, new_status,
            action, agent_id, batch_id, evidence_ref, recorded_at_utc
         ) SELECT entity_id, name, name, 10, 30, status, status, 'upgrade',
                  'reviewer', 'later', 'manual', updated_at_utc FROM entity_claims;
         UPDATE entity_claims SET confidence=30, batch_id='later';",
    ).unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect_conflict(&mut db, "earlier");
        assert_eq!(db.symbols_for_build(&sha('b'), Confirmed).unwrap(),
                   vec![(RVA, "Revised".to_owned(), Confirmed)]);
        db.rollback_batch("later", "undo").unwrap();
        expect(&db, 'b', "Revised", AiGuess);
        db.rollback_batch("down", "undo").unwrap();
        expect(&db, 'b', "Original", Confirmed);
        db.rollback_batch("earlier", "undo").unwrap();
        expect(&db, 'b', "Original", CarriedOver);
        db.rollback_batch("carry", "undo").unwrap();
        db.rollback_batch("seed", "undo").unwrap();
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn single_target_legacy_repromotion_unwinds_newest_first() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "seed");
    }
    legacy_replace(&path);
    legacy_lower_a(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Revised", "up");
    }
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "UPDATE anchor_history SET action='import_upgrade' WHERE batch_id='up';
         UPDATE claim_history SET action='import_upgrade' WHERE batch_id='up';
         UPDATE anchor_history SET recorded_at_utc='2026-01-01T00:00:00Z';
         UPDATE claim_history SET recorded_at_utc='2026-01-01T00:00:00Z';",
    ).unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect_conflict(&mut db, "down");
        expect_conflict(&mut db, "legacy");
        expect(&db, 'a', "Revised", Confirmed);
        db.rollback_batch("up", "undo").unwrap();
        expect(&db, 'a', "Revised", AiGuess);
        db.rollback_batch("down", "undo").unwrap();
        expect(&db, 'a', "Revised", Confirmed);
        db.rollback_batch("legacy", "undo").unwrap();
        expect(&db, 'a', "Original", Confirmed);
        db.rollback_batch("seed", "undo").unwrap();
        assert!(db.symbols_for_build(&sha('a'), AiGuess).unwrap().is_empty());
    }
    std::fs::remove_file(path).unwrap();
}

#[test]
fn repeated_legacy_rise_with_another_target_remains_ambiguous() {
    let path = legacy_path();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Original", "seed");
        carry(&mut db, 'b', "carry");
    }
    legacy_replace(&path);
    legacy_lower_a(&path);
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        import(&mut db, "Revised", "up");
    }
    rusqlite::Connection::open(&path).unwrap().execute_batch(
        "UPDATE anchor_history SET action='import_upgrade' WHERE batch_id='up';
         UPDATE claim_history SET action='import_upgrade' WHERE batch_id='up';",
    ).unwrap();
    {
        let mut db = MapDb::open_or_create(&path).unwrap();
        expect_conflict(&mut db, "up");
        expect(&db, 'a', "Revised", Confirmed);
        expect(&db, 'b', "Revised", CarriedOver);
    }
    std::fs::remove_file(path).unwrap();
}
