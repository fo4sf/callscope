//! Integration tests for `callscope.map.v1` (`crates/db/src/map.rs`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use db::{
    AddNoteRequest, CarryOverRequest, MapConfidence, MapDb, MapEntityKind, RosettaSeedRequest,
    SetNameRequest, MAP_SCHEMA_V1,
};
use export::check_clean_room_leaks;
use graph::CallGraph;
use pe64::Pe64;
use reloc::{
    relocate_binaries, rosetta_match_prepared, PreparedRosettaBinary, RelocOptions, RelocStatus,
    RosettaOptions,
};
use rtti::RttiIndex;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn fixture(name: &str) -> PathBuf {
    workspace_root().join("fixtures").join("build").join(name)
}

fn temp_dir(label: &str) -> PathBuf {
    let n = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "callscope_map_test_{}_{}_{}",
        std::process::id(),
        n,
        label
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn export_rva(pe: &Pe64, name: &str) -> u32 {
    pe.exports
        .iter()
        .find(|e| e.name.as_deref() == Some(name) && e.forwarder.is_none())
        .unwrap_or_else(|| panic!("missing export `{name}`"))
        .rva
}

#[test]
fn wal_mode_precedence_notes_history_rollback_and_clean_room_export() {
    let dir = temp_dir("lifecycle");
    let map_path = dir.join("game.map.sqlite3");
    let sha_a = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let mut db = MapDb::init(&map_path, Some("test_game")).expect("init map");
    assert_eq!(db.journal_mode().unwrap().to_ascii_lowercase(), "wal");
    let meta = db.meta().unwrap();
    assert_eq!(meta.get("map_schema").map(String::as_str), Some(MAP_SCHEMA_V1));
    assert_eq!(meta.get("game_id").map(String::as_str), Some("test_game"));

    // Create as AiGuess (10).
    let r1 = db
        .set_name(&SetNameRequest {
            pe_sha256: sha_a.to_string(),
            build_label: Some("v1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1200,
            kind: MapEntityKind::Function,
            name: "Actor::GuessUpdate".to_string(),
            signature: None,
            confidence: MapConfidence::AiGuess,
            agent_id: "agent-a".to_string(),
            batch_id: "b1".to_string(),
            evidence_ref: "xref:dialog".to_string(),
            force: false,
        })
        .expect("set ai_guess");
    assert_eq!(r1.action, "create");

    // Upgrade 10 -> 20 -> 30.
    let r2 = db
        .set_name(&SetNameRequest {
            pe_sha256: sha_a.to_string(),
            build_label: Some("v1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1200,
            kind: MapEntityKind::Function,
            name: "Actor::CarriedUpdate".to_string(),
            signature: None,
            confidence: MapConfidence::CarriedOver,
            agent_id: "agent-a".to_string(),
            batch_id: "b2".to_string(),
            evidence_ref: "reloc:wave2".to_string(),
            force: false,
        })
        .expect("upgrade to carried_over");
    assert_eq!(r2.action, "upgrade");
    assert_eq!(r2.entity_id, r1.entity_id);

    let r3 = db
        .set_name(&SetNameRequest {
            pe_sha256: sha_a.to_string(),
            build_label: Some("v1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1200,
            kind: MapEntityKind::Function,
            name: "Actor::Update".to_string(),
            signature: Some("void(void*)".to_string()),
            confidence: MapConfidence::Confirmed,
            agent_id: "reviewer".to_string(),
            batch_id: "b3".to_string(),
            evidence_ref: "unit-test".to_string(),
            force: false,
        })
        .expect("upgrade to confirmed");
    assert_eq!(r3.action, "upgrade");

    // Downgrade 30 -> 20 or 30 -> 10 must fail.
    for low in [MapConfidence::CarriedOver, MapConfidence::AiGuess] {
        let err = db
            .set_name(&SetNameRequest {
                pe_sha256: sha_a.to_string(),
                build_label: None,
                image_base: 0x1_4000_0000,
                timestamp: 1,
                size_of_image: 0x10_000,
                rva: 0x1200,
                kind: MapEntityKind::Function,
                name: "Actor::BadDowngrade".to_string(),
                signature: None,
                confidence: low,
                agent_id: "agent-b".to_string(),
                batch_id: "b-bad".to_string(),
                evidence_ref: "none".to_string(),
                force: true,
            })
            .expect_err("downgrade must be refused");
        assert!(err.to_string().contains("cannot be downgraded"));
    }

    // Identical same-tier write is unchanged.
    let same = db
        .set_name(&SetNameRequest {
            pe_sha256: sha_a.to_string(),
            build_label: None,
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1200,
            kind: MapEntityKind::Function,
            name: "Actor::Update".to_string(),
            signature: Some("void(void*)".to_string()),
            confidence: MapConfidence::Confirmed,
            agent_id: "reviewer".to_string(),
            batch_id: "b3-repeat".to_string(),
            evidence_ref: "unit-test".to_string(),
            force: false,
        })
        .expect("same name unchanged");
    assert_eq!(same.action, "unchanged");

    // Same-tier different name refused without force, accepted with force.
    let conflict = db
        .set_name(&SetNameRequest {
            pe_sha256: sha_a.to_string(),
            build_label: None,
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1200,
            kind: MapEntityKind::Function,
            name: "Actor::Tick".to_string(),
            signature: Some("void(void*)".to_string()),
            confidence: MapConfidence::Confirmed,
            agent_id: "reviewer2".to_string(),
            batch_id: "b4".to_string(),
            evidence_ref: "override-review".to_string(),
            force: false,
        })
        .expect_err("same-tier conflict must fail without force");
    assert!(conflict.to_string().contains("same-tier conflict"));

    let forced = db
        .set_name(&SetNameRequest {
            pe_sha256: sha_a.to_string(),
            build_label: None,
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1200,
            kind: MapEntityKind::Function,
            name: "Actor::Tick".to_string(),
            signature: Some("void(void*)".to_string()),
            confidence: MapConfidence::Confirmed,
            agent_id: "reviewer2".to_string(),
            batch_id: "b4".to_string(),
            evidence_ref: "override-review".to_string(),
            force: true,
        })
        .expect("forced replace");
    assert_eq!(forced.action, "replace_forced");

    db.add_note(&AddNoteRequest {
        entity_id: Some(r1.entity_id),
        pe_sha256: None,
        build_label: None,
        image_base: 0,
        timestamp: 0,
        size_of_image: 0,
        rva: None,
        kind: MapEntityKind::Function,
        body: "Called once per simulation frame".to_string(),
        confidence: MapConfidence::Confirmed,
        agent_id: "reviewer2".to_string(),
        batch_id: "b4".to_string(),
        evidence_ref: "observation".to_string(),
    })
    .expect("add note");

    // Clean-room JSONL must contain no anchors/RVAs/build hashes and pass D-PIP-34 leak checker.
    let clean_jsonl = db.export_jsonl(true).expect("clean-room export");
    assert!(!clean_jsonl.contains("\"anchors\""));
    assert!(!clean_jsonl.contains("\"build_id\""));
    assert!(!clean_jsonl.contains("\"rva\""));
    assert!(!clean_jsonl.contains("\"rva_hex\""));
    assert!(!clean_jsonl.contains(sha_a));
    assert_eq!(check_clean_room_leaks(&clean_jsonl), Vec::<String>::new());

    // Roll back batch b4 -> restores Actor::Update and retracts note.
    let rb = db.rollback_batch("b4", "undo-agent").expect("rollback b4");
    assert_eq!(rb.claims_reverted, 1);
    assert_eq!(rb.notes_retracted, 1);

    let detail = db.show_by_anchor(sha_a, 0x1200).expect("show after rollback");
    assert_eq!(detail.name.as_deref(), Some("Actor::Update"));
    assert_eq!(detail.claim_confidence, Some(MapConfidence::Confirmed));
    assert!(detail.notes.is_empty());
    assert!(db.history(Some(r1.entity_id), None, 20).unwrap().len() >= 5);
    assert!(db.notes_for_anchor(sha_a, 0x1200).unwrap().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn fixture_reloc_carry_over_rules() {
    let dir = temp_dir("carry_over");
    let map_path = dir.join("fixture.map.sqlite3");

    let v1 = Pe64::open(fixture("fixture_v1.dll")).expect("open v1");
    let g1 = CallGraph::build(&v1);
    let r1 = RttiIndex::scan(&v1, &g1);
    let v2 = Pe64::open(fixture("fixture_v2.dll")).expect("open v2");
    let g2 = CallGraph::build(&v2);
    let r2 = RttiIndex::scan(&v2, &g2);

    let v1_sha = v1.sha256_hex();
    let v2_sha = v2.sha256_hex();
    let opts = RelocOptions {
        use_export_names: true,
        ..RelocOptions::default()
    };
    let report = relocate_binaries(&v1, &g1, &r1, &v2, &g2, &r2, &opts);

    let alpha_v1 = export_rva(&v1, "entry_alpha");
    let gamma_v1 = export_rva(&v1, "leaf_gamma");
    let mid_beta_v1 = export_rva(&v1, "mid_beta");
    let hook_clean_v1 = export_rva(&v1, "hook_clean_frame");
    let hook_clean_v2 = export_rva(&v2, "hook_clean_frame");

    // Sanity-check fixture_v2 status of mid_beta (expected InlinedIntoCallers).
    let mid_status = &report
        .matches
        .iter()
        .find(|m| m.old_rva == mid_beta_v1)
        .expect("mid_beta in reloc matches")
        .status;
    assert!(
        matches!(mid_status, RelocStatus::InlinedIntoCallers { .. }),
        "expected mid_beta to be inlined into callers, got {mid_status:?}"
    );

    let mut db = MapDb::init(&map_path, Some("fixture")).expect("init");
    db.set_name(&SetNameRequest {
        pe_sha256: v1_sha.clone(),
        build_label: Some("v1".to_string()),
        image_base: v1.image_base,
        timestamp: v1.timestamp,
        size_of_image: v1.size_of_image,
        rva: alpha_v1,
        kind: MapEntityKind::Function,
        name: "EntryAlpha".to_string(),
        signature: None,
        confidence: MapConfidence::Confirmed,
        agent_id: "seed".to_string(),
        batch_id: "seed".to_string(),
        evidence_ref: "manifest".to_string(),
        force: false,
    })
    .unwrap();
    db.set_name(&SetNameRequest {
        pe_sha256: v1_sha.clone(),
        build_label: Some("v1".to_string()),
        image_base: v1.image_base,
        timestamp: v1.timestamp,
        size_of_image: v1.size_of_image,
        rva: gamma_v1,
        kind: MapEntityKind::Function,
        name: "LeafGammaGuess".to_string(),
        signature: None,
        confidence: MapConfidence::AiGuess,
        agent_id: "seed".to_string(),
        batch_id: "seed".to_string(),
        evidence_ref: "guess".to_string(),
        force: false,
    })
    .unwrap();
    db.set_name(&SetNameRequest {
        pe_sha256: v1_sha.clone(),
        build_label: Some("v1".to_string()),
        image_base: v1.image_base,
        timestamp: v1.timestamp,
        size_of_image: v1.size_of_image,
        rva: mid_beta_v1,
        kind: MapEntityKind::Function,
        name: "MidBeta".to_string(),
        signature: None,
        confidence: MapConfidence::Confirmed,
        agent_id: "seed".to_string(),
        batch_id: "seed".to_string(),
        evidence_ref: "manifest".to_string(),
        force: false,
    })
    .unwrap();
    db.set_name(&SetNameRequest {
        pe_sha256: v1_sha.clone(),
        build_label: Some("v1".to_string()),
        image_base: v1.image_base,
        timestamp: v1.timestamp,
        size_of_image: v1.size_of_image,
        rva: hook_clean_v1,
        kind: MapEntityKind::Function,
        name: "OldHookCleanName".to_string(),
        signature: None,
        confidence: MapConfidence::Confirmed,
        agent_id: "seed".to_string(),
        batch_id: "seed".to_string(),
        evidence_ref: "manifest".to_string(),
        force: false,
    })
    .unwrap();
    // Pre-confirm hook_clean_frame on v2 so carry-over must leave it untouched.
    db.set_name(&SetNameRequest {
        pe_sha256: v2_sha.clone(),
        build_label: Some("v2".to_string()),
        image_base: v2.image_base,
        timestamp: v2.timestamp,
        size_of_image: v2.size_of_image,
        rva: hook_clean_v2,
        kind: MapEntityKind::Function,
        name: "NewHookCleanConfirmed".to_string(),
        signature: None,
        confidence: MapConfidence::Confirmed,
        agent_id: "human".to_string(),
        batch_id: "v2-seed".to_string(),
        evidence_ref: "verified-v2".to_string(),
        force: false,
    })
    .unwrap();

    // First pass: exclude AI guesses.
    let s1 = db
        .apply_reloc_carry_over(
            &CarryOverRequest {
                old_pe_sha256: v1_sha.clone(),
                new_pe_sha256: v2_sha.clone(),
                new_label: "v2".to_string(),
                new_image_base: v2.image_base,
                new_timestamp: v2.timestamp,
                new_size_of_image: v2.size_of_image,
                min_score: 0.70,
                include_ai_guess: false,
                agent_id: "callscope".to_string(),
                batch_id: "carry-1".to_string(),
            },
            &report,
        )
        .expect("carry-over pass 1");
    assert_eq!(s1.carried_over, 1);
    assert_eq!(s1.carried_ai_guess, 0);
    assert_eq!(s1.skipped_confirmed, 1);
    assert_eq!(s1.skipped_ai_guess, 1);
    assert!(s1.skipped_non_matched >= 1);

    // old_build stays Confirmed (30), new_build entry_alpha is CarriedOver (20).
    let alpha_v2 = export_rva(&v2, "entry_alpha");
    let v1_syms = db.symbols_for_build(&v1_sha, MapConfidence::Confirmed).unwrap();
    assert!(v1_syms.iter().any(|(r, n, c)| *r == alpha_v1 && n == "EntryAlpha" && *c == MapConfidence::Confirmed));
    let v2_carried = db.symbols_for_build(&v2_sha, MapConfidence::CarriedOver).unwrap();
    assert!(v2_carried.iter().any(|(r, n, c)| *r == alpha_v2 && n == "EntryAlpha" && *c == MapConfidence::CarriedOver));
    assert!(v2_carried.iter().any(|(r, n, c)| *r == hook_clean_v2 && n == "NewHookCleanConfirmed" && *c == MapConfidence::Confirmed));

    // Second pass: include AI guesses -> leaf_gamma arrives at AiGuess (10).
    let s2 = db
        .apply_reloc_carry_over(
            &CarryOverRequest {
                old_pe_sha256: v1_sha.clone(),
                new_pe_sha256: v2_sha.clone(),
                new_label: "v2".to_string(),
                new_image_base: v2.image_base,
                new_timestamp: v2.timestamp,
                new_size_of_image: v2.size_of_image,
                min_score: 0.70,
                include_ai_guess: true,
                agent_id: "callscope".to_string(),
                batch_id: "carry-2".to_string(),
            },
            &report,
        )
        .expect("carry-over pass 2");
    assert_eq!(s2.carried_ai_guess, 1);
    assert_eq!(s2.unchanged, 1);

    let gamma_v2 = export_rva(&v2, "leaf_gamma");
    let v2_all = db.symbols_for_build(&v2_sha, MapConfidence::AiGuess).unwrap();
    assert!(v2_all.iter().any(|(r, n, c)| *r == gamma_v2 && n == "LeafGammaGuess" && *c == MapConfidence::AiGuess));

    // High min_score skips matched entries.
    let s3 = db
        .apply_reloc_carry_over(
            &CarryOverRequest {
                old_pe_sha256: v1_sha,
                new_pe_sha256: v2_sha,
                new_label: "v2".to_string(),
                new_image_base: v2.image_base,
                new_timestamp: v2.timestamp,
                new_size_of_image: v2.size_of_image,
                min_score: 1.01,
                include_ai_guess: true,
                agent_id: "callscope".to_string(),
                batch_id: "carry-3".to_string(),
            },
            &report,
        )
        .expect("carry-over pass 3");
    assert!(s3.skipped_low_score >= 3);
    assert_eq!(s3.carried_over, 0);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn eight_thread_concurrent_wal_stress() {
    let dir = temp_dir("wal_stress");
    let map_path = dir.join("stress.map.sqlite3");
    let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    // Pre-create schema once before spawning concurrent writers.
    let mut init_db = MapDb::init(&map_path, Some("stress")).expect("init");
    init_db
        .register_build("b1", sha, 0x1_4000_0000, 1, 0x10_0000)
        .expect("register");
    drop(init_db);

    let handles: Vec<_> = (0..8u32)
        .map(|tid| {
            let p = map_path.clone();
            thread::spawn(move || {
                let mut db = MapDb::open_or_create(&p).expect("open wal");
                for i in 0..25u32 {
                    let rva = 0x1000 + tid * 0x1000 + i * 0x10;
                    let res = db
                        .set_name(&SetNameRequest {
                            pe_sha256: sha.to_string(),
                            build_label: Some("b1".to_string()),
                            image_base: 0x1_4000_0000,
                            timestamp: 1,
                            size_of_image: 0x10_0000,
                            rva,
                            kind: MapEntityKind::Function,
                            name: format!("Func_t{tid}_i{i}"),
                            signature: None,
                            confidence: MapConfidence::AiGuess,
                            agent_id: format!("worker-{tid}"),
                            batch_id: format!("batch-{tid}"),
                            evidence_ref: "stress".to_string(),
                            force: false,
                        })
                        .expect("concurrent set_name must not fail with SQLITE_BUSY");
                    db.add_note(&AddNoteRequest {
                        entity_id: Some(res.entity_id),
                        pe_sha256: None,
                        build_label: None,
                        image_base: 0,
                        timestamp: 0,
                        size_of_image: 0,
                        rva: None,
                        kind: MapEntityKind::Function,
                        body: format!("note {tid}:{i}"),
                        confidence: MapConfidence::AiGuess,
                        agent_id: format!("worker-{tid}"),
                        batch_id: format!("batch-{tid}"),
                        evidence_ref: "stress".to_string(),
                    })
                    .expect("concurrent add_note must not fail with SQLITE_BUSY");
                }
            })
        })
        .collect();

    for h in handles {
        h.join().expect("thread join");
    }

    let db = MapDb::open_readonly(&map_path).expect("open ro");
    let entries = db.list_entries(Some(sha), None, 500).expect("list all");
    assert_eq!(entries.len(), 200);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn seed_rosetta_guesses_clean_room_and_rollback() {
    let dir = temp_dir("rosetta_seed");
    let map_path = dir.join("rosetta.map.sqlite3");

    let v1 = Pe64::open(fixture("fixture_v1.dll")).expect("open v1");
    let g1 = CallGraph::build(&v1);
    let r1 = RttiIndex::scan(&v1, &g1);
    let v2 = Pe64::open(fixture("fixture_v2.dll")).expect("open v2");
    let g2 = CallGraph::build(&v2);
    let r2 = RttiIndex::scan(&v2, &g2);

    let v1_sha = v1.sha256_hex();
    let v2_sha = v2.sha256_hex();

    let manifest_str =
        fs::read_to_string(fixture("fixture_manifest.json")).expect("read fixture_manifest.json");
    let manifest: serde_json::Value =
        serde_json::from_str(&manifest_str).expect("parse fixture_manifest.json");
    let v1_base_tick = manifest["v1"]["internal_symbols"]["BaseA::tick"]
        .as_u64()
        .unwrap() as u32;
    let v2_base_tick = manifest["v2"]["internal_symbols"]["BaseA::tick"]
        .as_u64()
        .unwrap() as u32;
    let v1_derived_tick = manifest["v1"]["internal_symbols"]["Derived::tick"]
        .as_u64()
        .unwrap() as u32;
    let v2_derived_tick = manifest["v2"]["internal_symbols"]["Derived::tick"]
        .as_u64()
        .unwrap() as u32;

    let mut s1 = pe64::SymbolTable::new(v1.image_base);
    s1.insert(v1_base_tick, "BaseTickName");
    s1.insert(v1_derived_tick, "DerivedTickName");
    let s2 = pe64::SymbolTable::new(v2.image_base);

    let src = PreparedRosettaBinary::extract(&v1, &g1, &r1, &s1, false);
    let tgt = PreparedRosettaBinary::extract(&v2, &g2, &r2, &s2, false);
    let report = rosetta_match_prepared(&src, &tgt, &RosettaOptions::default());

    let mut db = MapDb::init(&map_path, Some("fixture")).expect("init map");
    // Pre-confirm BaseA::tick on v2 so seed_rosetta_guesses must leave it untouched.
    db.set_name(&SetNameRequest {
        pe_sha256: v2_sha.clone(),
        build_label: Some("v2".to_string()),
        image_base: v2.image_base,
        timestamp: v2.timestamp,
        size_of_image: v2.size_of_image,
        rva: v2_base_tick,
        kind: MapEntityKind::Function,
        name: "ExistingConfirmedBaseTick".to_string(),
        signature: None,
        confidence: MapConfidence::Confirmed,
        agent_id: "human".to_string(),
        batch_id: "pre-existing".to_string(),
        evidence_ref: "verified".to_string(),
        force: false,
    })
    .expect("seed existing confirmed");

    let summary = db
        .seed_rosetta_guesses(
            &RosettaSeedRequest {
                target_pe_sha256: v2_sha.clone(),
                target_label: "v2".to_string(),
                target_image_base: v2.image_base,
                target_timestamp: v2.timestamp,
                target_size_of_image: v2.size_of_image,
                min_score: 0.65,
                min_margin: 0.10,
                agent_id: "callscope-rosetta".to_string(),
                batch_id: "rosetta-seed".to_string(),
            },
            &report,
        )
        .expect("seed rosetta guesses");

    assert!(
        summary.seeded >= 1,
        "expected >=1 seeded rosetta guess, got {summary:?}"
    );
    assert!(
        summary.skipped_existing >= 1,
        "expected pre-existing confirmed anchor to be skipped, got {summary:?}"
    );

    let v2_syms = db
        .symbols_for_build(&v2_sha, MapConfidence::AiGuess)
        .expect("symbols for v2");
    assert!(
        v2_syms
            .iter()
            .any(|(r, n, c)| *r == v2_base_tick && n == "ExistingConfirmedBaseTick" && *c == MapConfidence::Confirmed),
        "pre-existing Confirmed anchor must remain untouched: {v2_syms:?}"
    );
    assert!(
        v2_syms
            .iter()
            .any(|(r, n, c)| *r == v2_derived_tick && n == "DerivedTickName" && *c == MapConfidence::AiGuess),
        "expected DerivedTickName seeded as AiGuess at 0x{v2_derived_tick:x}: {v2_syms:?}"
    );

    // Clean-room export must omit anchors/build_ids/RVAs/hashes and pass D-PIP-34 leak check.
    let clean_jsonl = db.export_jsonl(true).expect("clean-room jsonl");
    assert!(!clean_jsonl.contains("\"anchors\""));
    assert!(!clean_jsonl.contains("\"build_id\""));
    assert!(!clean_jsonl.contains("\"rva\""));
    assert!(!clean_jsonl.contains("\"rva_hex\""));
    assert!(!clean_jsonl.contains(&v1_sha));
    assert!(!clean_jsonl.contains(&v2_sha));
    assert_eq!(check_clean_room_leaks(&clean_jsonl), Vec::<String>::new());

    // Roll back rosetta-seed batch: removes seeded AiGuess entries, leaves pre-existing intact.
    let rb = db
        .rollback_batch("rosetta-seed", "undo")
        .expect("rollback rosetta-seed");
    assert_eq!(rb.claims_reverted, summary.seeded);
    assert_eq!(rb.anchors_reverted, summary.seeded);

    let after = db
        .symbols_for_build(&v2_sha, MapConfidence::AiGuess)
        .expect("symbols after rollback");
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].0, v2_base_tick);
    assert_eq!(after[0].1, "ExistingConfirmedBaseTick");
    assert_eq!(after[0].2, MapConfidence::Confirmed);

    let _ = fs::remove_dir_all(&dir);
}

