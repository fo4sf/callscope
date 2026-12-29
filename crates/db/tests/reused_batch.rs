//! A shared rename must invalidate an older confirmation batch on either build.
use db::MapConfidence::Confirmed;
use db::{CarryOverRequest, ImportSymbolsRequest, MapDb, MapEntityKind, SetNameRequest};
use reloc::{FunctionMatch, MatchWave, RelocReport, RelocStatus};

const RVA: u32 = 64;

fn name(build: &str, value: &str, batch: &str) -> SetNameRequest {
    SetNameRequest {
        pe_sha256: build.repeat(64),
        build_label: None,
        image_base: 0,
        timestamp: 1,
        size_of_image: 4096,
        rva: RVA,
        kind: MapEntityKind::Function,
        name: value.into(),
        signature: None,
        confidence: Confirmed,
        agent_id: "alice".into(),
        batch_id: batch.into(),
        evidence_ref: "manual".into(),
        force: false,
    }
}

fn import(build: &str, batch: &str) -> ImportSymbolsRequest {
    ImportSymbolsRequest {
        pe_sha256: build.repeat(64),
        build_label: None,
        image_base: 0,
        timestamp: 1,
        size_of_image: 4096,
        kind: MapEntityKind::Function,
        confidence: Confirmed,
        agent_id: "bob".into(),
        batch_id: batch.into(),
        evidence_ref: "symbols".into(),
        force: false,
        dry_run: false,
    }
}

fn shared() -> MapDb {
    let path = std::env::temp_dir().join(format!("reused-batch-{}.db", std::process::id()));
    assert!(!path.exists());
    let mut db = MapDb::open_import_preview(&path).unwrap();
    db.set_name(&name("a", "Original", "seed")).unwrap();
    let carry = CarryOverRequest {
        old_pe_sha256: "a".repeat(64),
        new_pe_sha256: "b".repeat(64),
        new_label: "b".into(),
        new_image_base: 0,
        new_timestamp: 1,
        new_size_of_image: 4096,
        min_score: 0.9,
        include_ai_guess: false,
        agent_id: "mapper".into(),
        batch_id: "carry".into(),
    };
    let wave = MatchWave::ExactAnchor;
    let report = RelocReport {
        old_image_base: 0,
        new_image_base: 0,
        use_export_names: false,
        matches: vec![FunctionMatch {
            old_rva: RVA,
            new_rva: Some(RVA),
            status: RelocStatus::Matched { new_rva: RVA, wave, anchor: None },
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
    assert_eq!(db.apply_reloc_carry_over(&carry, &report).unwrap().carried_over, 1);
    db.set_name(&name("b", "Original", "old")).unwrap();
    db
}

#[test]
fn stale_confirmation_refuses_both_rename_paths_and_can_unwind() {
    for via_import in [false, true] {
        let mut db = shared();
        if via_import {
            db.import_symbols(&import("a", "edit"), &[(RVA, "Revised".into())]).unwrap();
        } else {
            let mut rename = name("a", "Revised", "edit");
            rename.force = true;
            db.set_name(&rename).unwrap();
        }
        let mut confirm = name("b", "Revised", "old");
        confirm.agent_id = "bob".into();
        let before = db.change_watermark().unwrap();
        for force in [false, true] {
            confirm.force = force;
            let err = db.set_name(&confirm).unwrap_err();
            assert!(err.to_string().contains("new --batch"), "{err}");
            assert_eq!(db.change_watermark().unwrap(), before);
        }
        confirm.batch_id = "new".into();
        assert_eq!(db.set_name(&confirm).unwrap().action, "reconfirmed");
        assert!(db.rollback_batch("edit", "undo").is_err());
        db.rollback_batch("new", "undo").unwrap();
        db.rollback_batch("edit", "undo").unwrap();
        // Both intervening writes have been undone. The original retry is safe.
        let after = db.change_watermark().unwrap();
        assert_eq!(db.set_name(&name("b", "Original", "old")).unwrap().action, "unchanged");
        assert_eq!(db.change_watermark().unwrap(), after);
        for batch in ["old", "carry", "seed"] {
            db.rollback_batch(batch, "undo").unwrap();
        }
    }
}

#[test]
fn another_confirmation_at_the_same_place_invalidates_a_retry_until_undone() {
    let mut db = shared();
    // Neither the name nor the tier changes. Only the newer confirmation
    // at this exact build and RVA distinguishes a stale batch from a retry.
    let mut later = name("b", "Original", "later");
    later.agent_id = "bob".into();
    assert_eq!(db.set_name(&later).unwrap().action, "reconfirmed");
    let before = db.change_watermark().unwrap();
    let old = name("b", "Original", "old");
    assert!(db.set_name(&old).unwrap_err().to_string().contains("new --batch"));
    let rows = [(16, "Earlier".into()), (RVA, "Original".into())];
    let err = db.import_symbols(&import("b", "old"), &rows).unwrap_err().to_string();
    assert!(err.contains("import entry 2 (RVA 0x40, name \"Original\")"), "{err}");
    assert_eq!(db.change_watermark().unwrap(), before);
    assert_eq!(
        db.symbols_for_build(&old.pe_sha256, Confirmed).unwrap(),
        vec![(RVA, "Original".into(), Confirmed)]
    );
    db.rollback_batch("later", "undo").unwrap();
    assert_eq!(db.set_name(&old).unwrap().action, "unchanged");
}

#[test]
fn stale_row_aborts_bulk_import_and_unrelated_entries_do_not_break_retries() {
    let mut db = shared();
    let mut batch = import("b", "old");
    let other = [(16, "Other".into())];
    assert_eq!(db.import_symbols(&batch, &other).unwrap().inserted, 1);
    db.import_symbols(&import("a", "edit"), &[(RVA, "Revised".into())]).unwrap();
    assert_eq!(db.import_symbols(&batch, &other).unwrap().unchanged, 1);
    let before = db.change_watermark().unwrap();
    let rows = [(16, "Changed".into()), (32, "Added".into()), (RVA, "Revised".into())];
    for force in [false, true] {
        batch.force = force;
        for preview in [false, true] {
            batch.dry_run = preview;
            let err = db.import_symbols(&batch, &rows).unwrap_err();
            assert!(err.to_string().contains("new --batch"), "{err}");
            assert!(err.to_string().contains("import entry 3 (RVA 0x40, name \"Revised\")"), "{err}");
            assert_eq!(db.change_watermark().unwrap(), before);
            assert_eq!(
                db.symbols_for_build(&batch.pe_sha256, Confirmed).unwrap(),
                vec![(16, "Other".into(), Confirmed), (RVA, "Revised".into(), Confirmed)]
            );
        }
    }
    batch.batch_id = "new".into();
    batch.dry_run = false;
    let report = db.import_symbols(&batch, &rows).unwrap();
    assert_eq!((report.updated, report.inserted, report.reconfirmed), (1, 1, 1));
    assert_eq!(db.import_symbols(&batch, &rows).unwrap().unchanged, 3);
    assert!(db.rollback_batch("edit", "undo").is_err());
    for batch in ["new", "edit", "old", "carry", "seed"] {
        db.rollback_batch(batch, "undo").unwrap();
    }
}
