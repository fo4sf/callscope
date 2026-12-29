//! Isolated legacy recovery regression cases on disposable synthetic maps.
use super::*;
use std::path::Path;

fn sql(file: &Path, query: &str) {
    rusqlite::Connection::open(file).unwrap().execute_batch(query).unwrap();
}

fn write_history(path: &Path, rename_last: bool) {
    let mut db = MapDb::open_or_create(path).unwrap();
    import(&mut db, "Original", "start");
    carry(&mut db, 'b', "carry");
    if rename_last {
        name(&mut db, 'b', "Original", Confirmed, "verify");
        import(&mut db, "Revised", "rename");
    } else {
        import(&mut db, "Revised", "rename");
        name(&mut db, 'b', "Revised", Confirmed, "verify");
    }
}

fn pair(original: bool, replay: bool, check: impl FnOnce(&Path, &Path)) {
    let path = legacy_path();
    let proof = path.with_extension("proof");
    write_history(&path, original);
    write_history(&proof, replay);
    // Pre-anchored imports left only the claim for the same-tier rename.
    // Set deterministic clocks separately in the two maps.
    sql(&path, "DELETE FROM anchor_history WHERE batch_id='rename';
        UPDATE anchor_history SET action='unchanged' WHERE batch_id='verify';
        UPDATE claim_history SET action='import_replace' WHERE batch_id='rename';
        UPDATE anchor_history SET recorded_at_utc='2020-01-01T00:00:00Z';
        UPDATE claim_history SET recorded_at_utc='2020-01-01T00:00:00Z';");
    sql(&proof, "UPDATE anchor_history SET recorded_at_utc='2021-01-01T00:00:00Z';
                 UPDATE claim_history SET recorded_at_utc='2021-01-01T00:00:00Z';");
    check(&path, &proof);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_file(proof).unwrap();
}

fn refusal(db: &mut MapDb, proof: &Path, batch: &str) -> String {
    let before = db.change_watermark().unwrap();
    let state = db.show_by_anchor(&sha('b'), RVA).unwrap();
    let err = db.rollback_with_replay(batch, "reviewer", Some(proof)).unwrap_err();
    assert_eq!(before, db.change_watermark().unwrap());
    assert_eq!(state, db.show_by_anchor(&sha('b'), RVA).unwrap());
    // Explicit confirmation must never waive the other proof requirements.
    db.rollback_with_confirmed_replay(batch, "reviewer", proof).unwrap_err();
    assert_eq!(before, db.change_watermark().unwrap());
    assert_eq!(state, db.show_by_anchor(&sha('b'), RVA).unwrap());
    err.to_string()
}

#[test]
fn final_legacy_tie_blocks_correct_and_plausible_inverted_proofs_by_default() {
    for original in [true, false] {
        for proposed in [true, false] {
            pair(original, proposed, |path, proof| {
                let newest = if proposed { "rename" } else { "verify" };
                let mut db = MapDb::open_or_create(path).unwrap();
                let before = db.change_watermark().unwrap();
                let history = db.show_by_anchor(&sha('b'), RVA).unwrap();
                // A distinct clock in the separate reconstruction must not
                // hide the ambiguity in the original legacy database.
                for distinct in [false, true] {
                    if distinct {
                        sql(proof, &format!(
                            "UPDATE anchor_history SET recorded_at_utc='2021-01-01T00:00:01Z' WHERE batch_id='{newest}';
                             UPDATE claim_history SET recorded_at_utc='2021-01-01T00:00:01Z' WHERE batch_id='{newest}';"
                        ));
                    }
                    let err = db.rollback_with_replay(newest, "reviewer", Some(proof)).unwrap_err();
                    assert!(err.to_string().contains("--confirm-legacy-order"), "{err}");
                    assert_eq!(before, db.change_watermark().unwrap());
                    assert_eq!(history, db.show_by_anchor(&sha('b'), RVA).unwrap());
                }
                if original == proposed {
                    // A confirmed order resolves the timestamp tie only.
                    // It must never authorize undo of the penultimate batch.
                    let older = if original { "verify" } else { "rename" };
                    let err = db.rollback_with_confirmed_replay(older, "reviewer", proof).unwrap_err();
                    assert!(err.to_string().contains("this batch as newest"), "{err}");
                    assert_eq!(before, db.change_watermark().unwrap());
                    assert_eq!(history, db.show_by_anchor(&sha('b'), RVA).unwrap());
                    db.rollback_with_confirmed_replay(newest, "reviewer", proof).unwrap();
                    if original {
                        expect(&db, 'b', "Original", Confirmed);
                    } else {
                        expect(&db, 'b', "Revised", CarriedOver);
                    }
                }
            });
        }
    }
}

#[test]
fn replay_refuses_rename_before_carry_even_with_confirmed_order() {
    pair(false, false, |path, proof| {
        // Removing the rename marker leaves the same three anchor rows for
        // both orders. Only the supported replay carries the original name.
        let early = proof.with_extension("early");
        {
            let mut replay = MapDb::open_or_create(&early).unwrap();
            import(&mut replay, "Original", "start");
            import(&mut replay, "Revised", "rename");
            carry(&mut replay, 'b', "carry");
            name(&mut replay, 'b', "Revised", Confirmed, "verify");
            expect(&replay, 'b', "Revised", Confirmed);
        }
        sql(&early, "UPDATE anchor_history SET recorded_at_utc='2021-01-01T00:00:00Z';
                     UPDATE claim_history SET recorded_at_utc='2021-01-01T00:00:00Z';");
        let mut db = MapDb::open_or_create(path).unwrap();
        assert!(refusal(&mut db, &early, "verify").contains("rollback conflict"));
        expect(&db, 'b', "Revised", Confirmed);
        db.rollback_with_confirmed_replay("verify", "reviewer", proof).unwrap();
        expect(&db, 'b', "Revised", CarriedOver);
        std::fs::remove_file(early).unwrap();
    });
}

#[test]
fn malformed_original_clock_blocks_even_confirmed_replay() {
    pair(true, true, |path, proof| {
        sql(path, "UPDATE claim_history SET recorded_at_utc='2020-02-30T01:00:00Z' WHERE batch_id='rename';");
        let mut db = MapDb::open_or_create(path).unwrap();
        assert!(refusal(&mut db, proof, "rename").contains("rollback conflict"));
    });
}

#[test]
fn clock_contradictions_veto_both_inverted_orders() {
    for rename_last in [true, false] {
        pair(rename_last, !rename_last, |path, proof| {
            let (table, newest, wrong) = if rename_last {
                ("claim_history", "rename", "verify")
            } else {
                ("anchor_history", "verify", "rename")
            };
            sql(path, &format!(
                "UPDATE {table} SET recorded_at_utc='2020-01-01T00:00:07Z' WHERE batch_id='{newest}';"
            ));
            let mut db = MapDb::open_or_create(path).unwrap();
            assert!(refusal(&mut db, proof, wrong).contains("timestamps contradict"));
            // Even distinct times cannot substitute for an independent replay.
            expect_conflict(&mut db, newest);
        });
        pair(rename_last, rename_last, |path, proof| {
            let newest = if rename_last { "rename" } else { "verify" };
            // A fast replay may tie even if the original did not.
            sql(path, &format!(
                "UPDATE anchor_history SET recorded_at_utc='2020-01-01T00:00:07Z' WHERE batch_id='{newest}';
                 UPDATE claim_history SET recorded_at_utc='2020-01-01T00:00:07Z' WHERE batch_id='{newest}';"
            ));
            let mut db = MapDb::open_or_create(path).unwrap();
            db.rollback_with_replay(newest, "reviewer", Some(proof)).unwrap();
            if rename_last {
                expect(&db, 'b', "Original", Confirmed);
            } else {
                expect(&db, 'b', "Revised", CarriedOver);
            }
        });
    }
}

#[test]
fn replay_compares_live_values_and_each_history_separately() {
    // Each mutation reaches a different comparison, leaving all others intact.
    for mutation in [
        "UPDATE entity_claims SET name='Unrelated';",
        "UPDATE claim_history SET prev_name='Unrelated' WHERE batch_id='rename';",
        "UPDATE anchor_history SET evidence_ref='Unrelated' WHERE batch_id='verify';",
        "UPDATE anchor_history SET recorded_at_utc='' WHERE batch_id='carry';",
        "UPDATE anchor_history SET recorded_at_utc='2021-01-01T00:00:10Z' WHERE batch_id='verify';",
    ] {
        pair(true, true, |path, proof| {
            sql(proof, mutation);
            let mut db = MapDb::open_or_create(path).unwrap();
            assert!(refusal(&mut db, proof, "rename").contains("rollback conflict"), "{mutation}");
        });
    }
}

#[test]
fn replay_protects_active_notes_and_note_only_batches() {
    pair(true, true, |path, proof| {
        let mut db = MapDb::open_or_create(path).unwrap();
        add_confirmed_note(&mut db);
        refusal(&mut db, proof, "rename");
        refusal(&mut db, proof, "note");
        assert_eq!(db.notes_for_anchor(&sha('a'), RVA).unwrap().len(), 1);
        // A note unconnected with the target batch survives an accurate replay.
        add_confirmed_note(&mut MapDb::open_or_create(proof).unwrap());
        db.rollback_with_confirmed_replay("rename", "reviewer", proof).unwrap();
        assert_eq!(db.notes_for_anchor(&sha('a'), RVA).unwrap().len(), 1);
        assert_eq!(db.rollback_batch("note", "reviewer").unwrap().notes_retracted, 1);
    });
}

#[test]
fn replay_refuses_target_batch_notes_on_other_entities_in_either_map() {
    for in_proof in [false, true] {
        pair(true, true, |path, proof| {
            let file = if in_proof { proof } else { path };
            let mut other = name_request('a', "Separate", Confirmed, "other");
            other.rva += 32;
            MapDb::open_or_create(file).unwrap().set_name(&other).unwrap();
            sql(file, "INSERT INTO notes(entity_id,body,confidence,agent_id,batch_id,evidence_ref,created_at_utc)
                SELECT entity_id,'Review',30,'author','rename','manual','2020-01-01T00:00:00Z'
                FROM entity_claims WHERE name='Separate';");
            let mut db = MapDb::open_or_create(path).unwrap();
            refusal(&mut db, proof, "rename");
            let other_db = MapDb::open_readonly(file).unwrap();
            assert_eq!(other_db.notes_for_anchor(&sha('a'), other.rva).unwrap().len(), 1);
        });
    }
}
