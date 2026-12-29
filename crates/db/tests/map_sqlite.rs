//! Integration tests for `callscope.map.v1` (`crates/db/src/map.rs`).

use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

use db::{
    is_placeholder_symbol_name, AddNoteRequest, CarryOverRequest, ImportSymbolsRequest,
    MapConfidence, MapDb, MapEntityKind, RosettaSeedRequest, SetNameRequest, MAP_SCHEMA_V1,
};
use export::check_clean_room_leaks;
use graph::CallGraph;
use pe64::Pe64;
use reloc::rosetta::{
    rosetta_match_combined, RelocPick, RosettaAgreement, RosettaCandidate, RosettaConfidence,
    RosettaMatch, RosettaReport, RosettaSummary,
};
use reloc::{
    relocate_binaries, MatchWave, PreparedRosettaBinary, RelocOptions, RelocStatus, RosettaOptions,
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
        .expect("a new batch can reconfirm an existing name");
    assert_eq!(same.action, "reconfirmed");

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
fn open_initialized_wal_does_not_wait_for_an_unrelated_writer() {
    let dir = temp_dir("wal_open");
    let path = dir.join("ready.map.sqlite3");
    drop(MapDb::init(&path, Some("before")).expect("init"));
    let mut writer = rusqlite::Connection::open(&path).unwrap();
    let tx = writer.transaction().unwrap();
    tx.execute("UPDATE map_meta SET value='pending' WHERE key='game_id'", [])
        .unwrap();
    let other = MapDb::open_or_create(&path).expect("open without requesting a write lock");
    assert_eq!(other.meta().unwrap()["game_id"], "before");
    tx.commit().unwrap();
    assert_eq!(other.meta().unwrap()["game_id"], "pending");
    drop(other);
    drop(writer);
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
    let reloc_opts = RelocOptions {
        use_export_names: false,
        cross_game: true,
        ..RelocOptions::default()
    };
    let reloc_report = relocate_binaries(&v1, &g1, &r1, &v2, &g2, &r2, &reloc_opts);
    let report = rosetta_match_combined(&src, &tgt, &reloc_report, &RosettaOptions::default());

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
                min_score: 0.0,
                min_margin: 0.0,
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
    assert_eq!(summary.skipped_target_conflict, 0);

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
    let derived_detail = db
        .show_by_anchor(&v2_sha, v2_derived_tick)
        .expect("show derived anchor");
    assert_eq!(derived_detail.claim_confidence, Some(MapConfidence::AiGuess));
    assert_eq!(derived_detail.anchors.len(), 1);
    assert_eq!(derived_detail.anchors[0].confidence, MapConfidence::AiGuess);
    let ev = derived_detail.evidence_ref.as_deref().unwrap_or("");
    assert!(
        ev.starts_with("rosetta:both_agree:"),
        "expected clean-room both_agree evidence_ref, got {ev:?}"
    );
    assert_eq!(check_clean_room_leaks(ev), Vec::<String>::new());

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

#[allow(clippy::too_many_arguments)]
fn synthetic_match(
    source_rva: u32,
    source_name: Option<&str>,
    confidence: RosettaConfidence,
    agreement: RosettaAgreement,
    target_rva: Option<u32>,
    top_score: f64,
    margin: f64,
    reloc_pick: Option<RelocPick>,
    candidates: Vec<RosettaCandidate>,
) -> RosettaMatch {
    RosettaMatch {
        source_rva,
        source_rva_hex: format!("0x{source_rva:x}"),
        source_name: source_name.map(str::to_string),
        confidence,
        agreement,
        target_rva,
        target_rva_hex: target_rva.map(|t| format!("0x{t:x}")),
        target_name: None,
        top_score,
        margin,
        reloc_pick,
        candidates,
    }
}

fn synthetic_reloc_pick(target_rva: u32, score: f64) -> RelocPick {
    RelocPick {
        target_rva,
        target_rva_hex: format!("0x{target_rva:x}"),
        target_name: None,
        score,
        wave: MatchWave::StructuralFingerprint,
        anchor_kind: None,
        evidence: "structural:0.95".to_string(),
    }
}

fn synthetic_candidate(target_rva: u32, score: f64) -> RosettaCandidate {
    RosettaCandidate {
        target_rva,
        target_rva_hex: format!("0x{target_rva:x}"),
        target_name: None,
        score,
        signals: vec!["rtti:Actor".to_string(), "string:foo".to_string()],
    }
}

#[test]
fn seed_rosetta_guesses_skips_non_high_matches() {
    let dir = temp_dir("rosetta_non_high");
    let map_path = dir.join("non_high.map.sqlite3");
    let target_sha = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    let mut db = MapDb::init(&map_path, Some("test_game")).expect("init map");

    let report = RosettaReport {
        summary: RosettaSummary::default(),
        matches: vec![
            synthetic_match(
                0x1100,
                Some("RosettaOnlyFunc"),
                RosettaConfidence::Low,
                RosettaAgreement::RosettaOnly,
                Some(0x2100),
                0.95,
                0.50,
                None,
                vec![synthetic_candidate(0x2100, 0.95)],
            ),
            synthetic_match(
                0x1200,
                Some("RelocOnlyFunc"),
                RosettaConfidence::Medium,
                RosettaAgreement::RelocOnly,
                Some(0x2200),
                0.95,
                0.0,
                Some(synthetic_reloc_pick(0x2200, 0.95)),
                vec![],
            ),
            synthetic_match(
                0x1300,
                Some("DisagreeFunc"),
                RosettaConfidence::Low,
                RosettaAgreement::Disagree,
                None,
                0.95,
                0.50,
                Some(synthetic_reloc_pick(0x2300, 0.95)),
                vec![synthetic_candidate(0x2400, 0.95)],
            ),
        ],
    };

    let summary = db
        .seed_rosetta_guesses(
            &RosettaSeedRequest {
                target_pe_sha256: target_sha.to_string(),
                target_label: "tgt".to_string(),
                target_image_base: 0x1_4000_0000,
                target_timestamp: 1,
                target_size_of_image: 0x10_000,
                min_score: 0.0,
                min_margin: 0.0,
                agent_id: "callscope-rosetta".to_string(),
                batch_id: "non-high-batch".to_string(),
            },
            &report,
        )
        .expect("seed non-high report");

    assert_eq!(summary.seeded, 0, "got {summary:?}");
    assert_eq!(summary.skipped_not_high, 3, "got {summary:?}");
    assert_eq!(summary.skipped_target_conflict, 0, "got {summary:?}");
    assert!(
        db.symbols_for_build(target_sha, MapConfidence::AiGuess)
            .unwrap()
            .is_empty(),
        "no non-High rows may be inserted into target build"
    );
    assert!(db.list_entries(Some(target_sha), None, 100).unwrap().is_empty());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn seed_rosetta_guesses_skips_both_sources_on_target_collision() {
    let dir = temp_dir("rosetta_collision");
    let map_path = dir.join("collision.map.sqlite3");
    let target_sha = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    let mut db = MapDb::init(&map_path, Some("test_game")).expect("init map");

    // Pre-existing Confirmed anchor that a unique High match must never overwrite.
    db.set_name(&SetNameRequest {
        pe_sha256: target_sha.to_string(),
        build_label: Some("tgt".to_string()),
        image_base: 0x1_4000_0000,
        timestamp: 1,
        size_of_image: 0x10_000,
        rva: 0x3300,
        kind: MapEntityKind::Function,
        name: "PreExistingConfirmed".to_string(),
        signature: None,
        confidence: MapConfidence::Confirmed,
        agent_id: "human".to_string(),
        batch_id: "pre-existing".to_string(),
        evidence_ref: "verified".to_string(),
        force: false,
    })
    .expect("seed confirmed");

    let report = RosettaReport {
        summary: RosettaSummary::default(),
        matches: vec![
            synthetic_match(
                0x1100,
                Some("CollidingSrcA"),
                RosettaConfidence::High,
                RosettaAgreement::BothAgree,
                Some(0x3000),
                0.95,
                0.50,
                Some(synthetic_reloc_pick(0x3000, 0.92)),
                vec![synthetic_candidate(0x3000, 0.95)],
            ),
            synthetic_match(
                0x1200,
                Some("CollidingSrcB"),
                RosettaConfidence::High,
                RosettaAgreement::BothAgree,
                Some(0x3000),
                0.90,
                0.40,
                Some(synthetic_reloc_pick(0x3000, 0.88)),
                vec![synthetic_candidate(0x3000, 0.90)],
            ),
            synthetic_match(
                0x1300,
                Some("UniqueHighSrc"),
                RosettaConfidence::High,
                RosettaAgreement::BothAgree,
                Some(0x3100),
                0.85,
                0.30,
                Some(synthetic_reloc_pick(0x3100, 0.84)),
                vec![synthetic_candidate(0x3100, 0.85)],
            ),
            synthetic_match(
                0x1400,
                Some("ShouldNotOverwriteConfirmed"),
                RosettaConfidence::High,
                RosettaAgreement::BothAgree,
                Some(0x3300),
                0.99,
                0.70,
                Some(synthetic_reloc_pick(0x3300, 0.99)),
                vec![synthetic_candidate(0x3300, 0.99)],
            ),
        ],
    };

    let summary = db
        .seed_rosetta_guesses(
            &RosettaSeedRequest {
                target_pe_sha256: target_sha.to_string(),
                target_label: "tgt".to_string(),
                target_image_base: 0x1_4000_0000,
                target_timestamp: 1,
                target_size_of_image: 0x10_000,
                min_score: 0.0,
                min_margin: 0.0,
                agent_id: "callscope-rosetta".to_string(),
                batch_id: "collision-batch".to_string(),
            },
            &report,
        )
        .expect("seed collision report");

    assert_eq!(summary.seeded, 1, "got {summary:?}");
    assert_eq!(summary.skipped_target_conflict, 2, "got {summary:?}");
    assert_eq!(summary.skipped_existing, 1, "got {summary:?}");
    assert_eq!(summary.skipped_not_high, 0, "got {summary:?}");

    let syms = db
        .symbols_for_build(target_sha, MapConfidence::AiGuess)
        .expect("symbols");
    assert_eq!(
        syms,
        vec![
            (0x3100, "UniqueHighSrc".to_string(), MapConfidence::AiGuess),
            (
                0x3300,
                "PreExistingConfirmed".to_string(),
                MapConfidence::Confirmed
            ),
        ]
    );

    let detail = db.show_by_anchor(target_sha, 0x3100).expect("show 0x3100");
    assert_eq!(detail.claim_confidence, Some(MapConfidence::AiGuess));
    assert_eq!(detail.anchors[0].confidence, MapConfidence::AiGuess);
    assert_eq!(
        detail.evidence_ref.as_deref(),
        Some("rosetta:both_agree:score=0.8500:reloc=0.8400:signals=rtti,string")
    );
    assert_eq!(
        check_clean_room_leaks(detail.evidence_ref.as_deref().unwrap()),
        Vec::<String>::new()
    );

    // An unnamed High/BothAgree claim still counts toward collision detection.
    let unnamed_collision_report = RosettaReport {
        summary: RosettaSummary::default(),
        matches: vec![
            synthetic_match(
                0x1500,
                None,
                RosettaConfidence::High,
                RosettaAgreement::BothAgree,
                Some(0x3200),
                0.91,
                0.40,
                Some(synthetic_reloc_pick(0x3200, 0.91)),
                vec![synthetic_candidate(0x3200, 0.91)],
            ),
            synthetic_match(
                0x1600,
                Some("NamedClaimingSameTarget"),
                RosettaConfidence::High,
                RosettaAgreement::BothAgree,
                Some(0x3200),
                0.92,
                0.40,
                Some(synthetic_reloc_pick(0x3200, 0.92)),
                vec![synthetic_candidate(0x3200, 0.92)],
            ),
        ],
    };
    let s2 = db
        .seed_rosetta_guesses(
            &RosettaSeedRequest {
                target_pe_sha256: target_sha.to_string(),
                target_label: "tgt".to_string(),
                target_image_base: 0x1_4000_0000,
                target_timestamp: 1,
                target_size_of_image: 0x10_000,
                min_score: 0.0,
                min_margin: 0.0,
                agent_id: "callscope-rosetta".to_string(),
                batch_id: "unnamed-collision-batch".to_string(),
            },
            &unnamed_collision_report,
        )
        .expect("seed unnamed collision");
    assert_eq!(s2.seeded, 0, "got {s2:?}");
    assert_eq!(s2.skipped_unnamed, 1, "got {s2:?}");
    assert_eq!(s2.skipped_target_conflict, 1, "got {s2:?}");
    assert!(db
        .symbols_for_build(target_sha, MapConfidence::AiGuess)
        .unwrap()
        .iter()
        .all(|(r, _, _)| *r != 0x3200));

    let clean_jsonl = db.export_jsonl(true).expect("clean-room export");
    assert_eq!(check_clean_room_leaks(&clean_jsonl), Vec::<String>::new());

    let rb = db
        .rollback_batch("collision-batch", "undo")
        .expect("rollback collision-batch");
    assert_eq!(rb.claims_reverted, 1);
    assert_eq!(rb.anchors_reverted, 1);
    let after = db
        .symbols_for_build(target_sha, MapConfidence::AiGuess)
        .unwrap();
    assert_eq!(
        after,
        vec![(
            0x3300,
            "PreExistingConfirmed".to_string(),
            MapConfidence::Confirmed
        )]
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn map_live_snapshot_and_data_version_reflect_wal_updates() {
    let dir = temp_dir("live_snapshot");
    let map_path = dir.join("live.map.sqlite3");
    let sha = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

    let mut writer = MapDb::init(&map_path, Some("synthetic")).expect("init map");
    let build = writer
        .register_build("build-1", sha, 0x1_4000_0000, 1, 0x10_000)
        .expect("register build");

    let reader = MapDb::open_readonly(&map_path).expect("open readonly");
    let v0 = reader.data_version().expect("data_version v0");
    let snap0 = reader.live_snapshot(Some(sha), 10).expect("snap0").expect("build exists");
    assert!(snap0.anchors.is_empty());

    writer
        .set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("build-1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1000,
            kind: MapEntityKind::Function,
            name: "Actor::Tick".to_string(),
            signature: Some("void Actor::Tick(void)".to_string()),
            confidence: MapConfidence::Confirmed,
            agent_id: "tester".to_string(),
            batch_id: "b1".to_string(),
            evidence_ref: "synthetic".to_string(),
            force: false,
        })
        .expect("set_name");
    writer
        .add_note(&AddNoteRequest {
            entity_id: None,
            pe_sha256: Some(sha.to_string()),
            build_label: Some("build-1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: Some(0x1000),
            kind: MapEntityKind::Function,
            body: "tick loop".to_string(),
            confidence: MapConfidence::Confirmed,
            agent_id: "tester".to_string(),
            batch_id: "b1".to_string(),
            evidence_ref: "synthetic".to_string(),
        })
        .expect("add_note");

    let v1 = reader.data_version().expect("data_version v1");
    assert_ne!(v0, v1, "WAL write should bump PRAGMA data_version on reader");

    let snap1 = reader.live_snapshot(None, 10).expect("snap1").expect("build exists");
    assert_eq!(snap1.build_id, build.build_id);
    assert_eq!(snap1.anchors.len(), 1);
    assert_eq!(snap1.anchors[0].rva, 0x1000);
    assert_eq!(snap1.anchors[0].name, "Actor::Tick");
    assert_eq!(snap1.anchors[0].confidence, MapConfidence::Confirmed);
    assert_eq!(snap1.anchors[0].note_count, 1);
    assert_eq!(snap1.recent_claims.len(), 1);

    let detail = reader
        .show_by_build_anchor(&build.build_id, 0x1000)
        .expect("show_by_build_anchor")
        .expect("anchor exists");
    assert_eq!(detail.name.as_deref(), Some("Actor::Tick"));
    assert!(reader.show_by_build_anchor(&build.build_id, 0x9999).unwrap().is_none());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn map_live_snapshot_lists_functions_only() {
    let dir = temp_dir("live_snapshot_kinds");
    let map_path = dir.join("kinds.map.sqlite3");
    let sha = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let mut db = MapDb::init(&map_path, Some("synthetic")).expect("init map");
    for (rva, kind, name) in [
        (0x1000, MapEntityKind::Function, "Actor::Tick"),
        (0x5000, MapEntityKind::Global, "g_actor_count"),
        (0x6000, MapEntityKind::Vtable, "Actor::vtable"),
    ] {
        db.set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("build-1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva,
            kind,
            name: name.to_string(),
            signature: None,
            confidence: MapConfidence::Confirmed,
            agent_id: "tester".to_string(),
            batch_id: "b1".to_string(),
            evidence_ref: "synthetic".to_string(),
            force: false,
        })
        .expect("set_name");
    }
    let snap = db.live_snapshot(Some(sha), 10).unwrap().expect("build exists");
    let names: Vec<&str> = snap.anchors.iter().map(|a| a.name.as_str()).collect();
    assert_eq!(names, ["Actor::Tick"]);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn map_change_watermark_detects_note_only_rollback_and_errors_propagate() {
    let dir = temp_dir("watermark_note_rollback");
    let map_path = dir.join("wm.map.sqlite3");
    let sha = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";

    let mut writer = MapDb::init(&map_path, Some("synthetic")).expect("init map");
    let build = writer
        .register_build("build-1", sha, 0x1_4000_0000, 1, 0x10_000)
        .expect("register build");

    writer
        .set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("build-1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: 0x1000,
            kind: MapEntityKind::Function,
            name: "Actor::Tick".to_string(),
            signature: None,
            confidence: MapConfidence::Confirmed,
            agent_id: "tester".to_string(),
            batch_id: "b1".to_string(),
            evidence_ref: "synthetic".to_string(),
            force: false,
        })
        .expect("set_name");
    writer
        .add_note(&AddNoteRequest {
            entity_id: None,
            pe_sha256: Some(sha.to_string()),
            build_label: Some("build-1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x10_000,
            rva: Some(0x1000),
            kind: MapEntityKind::Function,
            body: "temporary note".to_string(),
            confidence: MapConfidence::Confirmed,
            agent_id: "tester".to_string(),
            batch_id: "b2_note_only".to_string(),
            evidence_ref: "synthetic".to_string(),
        })
        .expect("add_note");

    let reader = MapDb::open_readonly(&map_path).expect("open readonly");
    let wm1 = reader.change_watermark().expect("wm1");
    assert_eq!(wm1.4, 1, "expected 1 active note before rollback");

    let rb = writer
        .rollback_batch("b2_note_only", "tester")
        .expect("rollback note-only batch");
    assert_eq!(rb.notes_retracted, 1);

    let wm2 = reader.change_watermark().expect("wm2");
    assert_eq!(wm2.4, 0, "expected 0 active notes after rollback");
    assert_ne!(wm1, wm2, "note-only rollback must change change_watermark()");

    // Verify SQLite schema errors propagate instead of being masked as Ok(None).
    let wrong_db_path = dir.join("empty.sqlite3");
    let conn = rusqlite::Connection::open(&wrong_db_path).expect("create empty sqlite");
    drop(conn);
    let bad_map = MapDb::open_readonly(&wrong_db_path).expect("open empty sqlite readonly");
    assert!(bad_map.live_snapshot(None, 10).is_err());
    assert!(bad_map.show_by_build_anchor(&build.build_id, 0x1000).is_err());

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn import_preview_keeps_unrelated_sqlite_intact_and_reads_committed_wal_rows() {
    let dir = temp_dir("import_preview");
    let unrelated = dir.join("unrelated.sqlite3");
    let conn = rusqlite::Connection::open(&unrelated).unwrap();
    conn.execute_batch("CREATE TABLE unrelated (x INTEGER); INSERT INTO unrelated VALUES (42);")
        .unwrap();
    drop(conn);
    let original = fs::read(&unrelated).unwrap();
    let preview = MapDb::open_import_preview(&unrelated).unwrap();
    assert_eq!(preview.meta().unwrap()["map_schema"], MAP_SCHEMA_V1);
    drop(preview);
    assert_eq!(fs::read(&unrelated).unwrap(), original);

    let path = dir.join("live.map.sqlite3");
    let _map = MapDb::init(&path, Some("committed")).unwrap();
    let writer = rusqlite::Connection::open(&path).unwrap();
    writer
        .execute_batch(
            "BEGIN IMMEDIATE;
             UPDATE map_meta SET value = 'pending' WHERE key = 'game_id';",
        )
        .unwrap();
    let preview = MapDb::open_import_preview(&path).unwrap();
    assert_eq!(preview.meta().unwrap()["game_id"], "committed");
    writer.execute_batch("ROLLBACK").unwrap();
}

#[test]
fn map_import_symbols_filters_placeholders_respects_confidence_and_rolls_back() {
    let dir = temp_dir("import_symbols");
    let map_path = dir.join("import.map.sqlite3");
    let sha = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    // Sanity-check placeholder filter directly.
    assert!(is_placeholder_symbol_name("FUN_140001000"));
    assert!(is_placeholder_symbol_name("sub_1000"));
    assert!(is_placeholder_symbol_name("nullsub_42"));
    assert!(is_placeholder_symbol_name("j_sub_1200"));
    assert!(is_placeholder_symbol_name("DAT_140002000"));
    assert!(is_placeholder_symbol_name("loc_1004"));
    assert!(is_placeholder_symbol_name("   "));
    assert!(!is_placeholder_symbol_name("sub_menu"));
    assert!(!is_placeholder_symbol_name("byte_count"));
    assert!(!is_placeholder_symbol_name("fun_fact"));
    assert!(!is_placeholder_symbol_name("Player::Update"));

    let mut db = MapDb::init(&map_path, Some("synthetic")).expect("init map");

    // Pre-seed:
    // 1. Confirmed name at 0x1000 (must be protected against lower-confidence import without --force)
    // 2. AiGuess name at 0x1050 with signature (will be upgraded to CarriedOver and later restored on rollback)
    // 3. CarriedOver name at 0x1080 (exact unchanged duplicate must produce no redundant history)
    let confirmed_out = db
        .set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("v1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x20_000,
            rva: 0x1000,
            kind: MapEntityKind::Function,
            name: "VerifiedConfirmed".to_string(),
            signature: Some("void VerifiedConfirmed(void)".to_string()),
            confidence: MapConfidence::Confirmed,
            agent_id: "reviewer".to_string(),
            batch_id: "seed".to_string(),
            evidence_ref: "manual".to_string(),
            force: false,
        })
        .expect("seed confirmed");
    let guess_out = db
        .set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("v1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x20_000,
            rva: 0x1050,
            kind: MapEntityKind::Function,
            name: "InitialAiGuess".to_string(),
            signature: Some("int(void*)".to_string()),
            confidence: MapConfidence::AiGuess,
            agent_id: "agent".to_string(),
            batch_id: "seed".to_string(),
            evidence_ref: "guess".to_string(),
            force: false,
        })
        .expect("seed ai_guess");
    let unchanged_out = db
        .set_name(&SetNameRequest {
            pe_sha256: sha.to_string(),
            build_label: Some("v1".to_string()),
            image_base: 0x1_4000_0000,
            timestamp: 1,
            size_of_image: 0x20_000,
            rva: 0x1080,
            kind: MapEntityKind::Function,
            name: "AlreadyCarried".to_string(),
            signature: None,
            confidence: MapConfidence::CarriedOver,
            agent_id: "agent".to_string(),
            batch_id: "seed".to_string(),
            evidence_ref: "reloc".to_string(),
            force: false,
        })
        .expect("seed carried_over");

    let symbols: Vec<(u32, String)> = vec![
        // Placeholders (7)
        (0x1100, "FUN_140001000".to_string()),
        (0x1110, "sub_1000".to_string()),
        (0x1120, "nullsub_42".to_string()),
        (0x1130, "j_sub_1200".to_string()),
        (0x1140, "DAT_140002000".to_string()),
        (0x1150, "loc_1004".to_string()),
        (0x1160, "   ".to_string()),
        // Out of range (2): RVA 0 and RVA >= size_of_image
        (0x0, "ZeroRvaFunc".to_string()),
        (0x20_000, "PastEndFunc".to_string()),
        // Real new names (4) + duplicate RVA (1)
        (0x1200, "sub_menu".to_string()),
        (0x1200, "sub_menu_duplicate".to_string()),
        (0x1300, "byte_count".to_string()),
        (0x1400, "fun_fact".to_string()),
        (0x1500, "Player::Update".to_string()),
        // Existing anchors: protected confirmed (1), upgraded ai_guess (1), unchanged (1)
        (0x1000, "LowerConfidenceOverwrite".to_string()),
        (0x1050, "UpgradedCarriedName".to_string()),
        (0x1080, "AlreadyCarried".to_string()),
    ];

    let base_req = ImportSymbolsRequest {
        pe_sha256: sha.to_string(),
        build_label: Some("v1".to_string()),
        image_base: 0x1_4000_0000,
        timestamp: 1,
        size_of_image: 0x20_000,
        kind: MapEntityKind::Function,
        confidence: MapConfidence::CarriedOver,
        agent_id: "importer".to_string(),
        batch_id: "bulk-1".to_string(),
        evidence_ref: "symbol-import".to_string(),
        force: false,
        dry_run: true,
    };

    // 1. Dry-run produces exact counts without mutating DB or change_watermark().
    let wm_before = db.change_watermark().expect("watermark before dry_run");
    let dry_summary = db.import_symbols(&base_req, &symbols).expect("dry run");
    assert!(dry_summary.dry_run);
    assert_eq!(dry_summary.total_input, 17);
    assert_eq!(dry_summary.inserted, 4);
    assert_eq!(dry_summary.updated, 1);
    assert_eq!(dry_summary.unchanged, 1);
    assert_eq!(dry_summary.skipped_placeholders, 7);
    assert_eq!(dry_summary.skipped_higher_confidence, 1);
    assert_eq!(dry_summary.skipped_out_of_range, 2);
    assert_eq!(dry_summary.skipped_duplicates, 1);
    assert_eq!(
        db.change_watermark().expect("watermark after dry_run"),
        wm_before,
        "dry_run must leave change_watermark() untouched"
    );
    assert_eq!(
        db.symbols_for_build(sha, MapConfidence::AiGuess)
            .unwrap()
            .len(),
        3
    );

    // 2. Real import commits with identical counts and writes no redundant history for unchanged rows.
    let unchanged_hist_before = db
        .history(Some(unchanged_out.entity_id), None, 20)
        .unwrap()
        .len();
    let real_req = ImportSymbolsRequest {
        dry_run: false,
        ..base_req.clone()
    };
    let real_summary = db.import_symbols(&real_req, &symbols).expect("real import");
    assert!(!real_summary.dry_run);
    assert_eq!(real_summary.build_id, dry_summary.build_id);
    assert_eq!(real_summary.total_input, dry_summary.total_input);
    assert_eq!(real_summary.inserted, dry_summary.inserted);
    assert_eq!(real_summary.updated, dry_summary.updated);
    assert_eq!(real_summary.unchanged, dry_summary.unchanged);
    assert_eq!(
        real_summary.skipped_placeholders,
        dry_summary.skipped_placeholders
    );
    assert_eq!(
        real_summary.skipped_higher_confidence,
        dry_summary.skipped_higher_confidence
    );
    assert_eq!(
        real_summary.skipped_out_of_range,
        dry_summary.skipped_out_of_range
    );
    assert_eq!(
        real_summary.skipped_duplicates,
        dry_summary.skipped_duplicates
    );

    assert_eq!(
        db.history(Some(unchanged_out.entity_id), None, 20)
            .unwrap()
            .len(),
        unchanged_hist_before,
        "unchanged duplicate must not append redundant claim_history rows"
    );

    let syms_after = db.symbols_for_build(sha, MapConfidence::AiGuess).unwrap();
    assert_eq!(
        syms_after,
        vec![
            (
                0x1000,
                "VerifiedConfirmed".to_string(),
                MapConfidence::Confirmed
            ),
            (
                0x1050,
                "UpgradedCarriedName".to_string(),
                MapConfidence::CarriedOver
            ),
            (
                0x1080,
                "AlreadyCarried".to_string(),
                MapConfidence::CarriedOver
            ),
            (0x1200, "sub_menu".to_string(), MapConfidence::CarriedOver),
            (0x1300, "byte_count".to_string(), MapConfidence::CarriedOver),
            (0x1400, "fun_fact".to_string(), MapConfidence::CarriedOver),
            (
                0x1500,
                "Player::Update".to_string(),
                MapConfidence::CarriedOver
            ),
        ]
    );
    let clean_jsonl = db.export_jsonl(true).expect("clean-room export");
    assert_eq!(check_clean_room_leaks(&clean_jsonl), Vec::<String>::new());

    // 3. Confirmed name is protected against ai_guess without --force and overwritten with --force.
    let ai_no_force = db
        .import_symbols(
            &ImportSymbolsRequest {
                confidence: MapConfidence::AiGuess,
                batch_id: "ai-no-force".to_string(),
                force: false,
                dry_run: false,
                ..base_req.clone()
            },
            &[(0x1000, "AiGuessAttempt".to_string())],
        )
        .expect("ai_guess without force");
    assert_eq!(ai_no_force.skipped_higher_confidence, 1);
    assert_eq!(ai_no_force.updated, 0);
    assert_eq!(
        db.show_entity(confirmed_out.entity_id)
            .unwrap()
            .name
            .as_deref(),
        Some("VerifiedConfirmed")
    );

    let ai_forced = db
        .import_symbols(
            &ImportSymbolsRequest {
                confidence: MapConfidence::AiGuess,
                batch_id: "ai-forced".to_string(),
                force: true,
                dry_run: false,
                ..base_req.clone()
            },
            &[(0x1000, "ForcedAiName".to_string())],
        )
        .expect("ai_guess with force");
    assert_eq!(ai_forced.updated, 1);
    assert_eq!(ai_forced.skipped_higher_confidence, 0);
    let forced_detail = db.show_entity(confirmed_out.entity_id).unwrap();
    assert_eq!(forced_detail.name.as_deref(), Some("ForcedAiName"));
    assert_eq!(forced_detail.claim_confidence, Some(MapConfidence::AiGuess));
    assert_eq!(forced_detail.anchors[0].confidence, MapConfidence::AiGuess);

    let rb_force = db
        .rollback_batch("ai-forced", "undo")
        .expect("rollback forced overwrite");
    assert_eq!(rb_force.claims_reverted, 1);
    assert_eq!(rb_force.anchors_reverted, 1);
    let restored_confirmed = db.show_entity(confirmed_out.entity_id).unwrap();
    assert_eq!(restored_confirmed.name.as_deref(), Some("VerifiedConfirmed"));
    assert_eq!(
        restored_confirmed.signature.as_deref(),
        Some("void VerifiedConfirmed(void)")
    );
    assert_eq!(
        restored_confirmed.claim_confidence,
        Some(MapConfidence::Confirmed)
    );
    assert_eq!(
        restored_confirmed.anchors[0].confidence,
        MapConfidence::Confirmed
    );

    // 4. Rolling back bulk-1 removes all inserted names and restores overwritten lower-confidence
    //    names while leaving untouched confirmed/carried names intact.
    let rb = db
        .rollback_batch("bulk-1", "undo")
        .expect("rollback bulk-1");
    assert_eq!(rb.claims_reverted, 5);
    assert_eq!(rb.anchors_reverted, 5);
    assert_eq!(
        db.symbols_for_build(sha, MapConfidence::AiGuess).unwrap(),
        vec![
            (
                0x1000,
                "VerifiedConfirmed".to_string(),
                MapConfidence::Confirmed
            ),
            (
                0x1050,
                "InitialAiGuess".to_string(),
                MapConfidence::AiGuess
            ),
            (
                0x1080,
                "AlreadyCarried".to_string(),
                MapConfidence::CarriedOver
            ),
        ]
    );
    let restored_guess = db.show_entity(guess_out.entity_id).unwrap();
    assert_eq!(restored_guess.signature.as_deref(), Some("int(void*)"));
    assert_eq!(restored_guess.claim_confidence, Some(MapConfidence::AiGuess));
    assert_eq!(restored_guess.anchors[0].confidence, MapConfidence::AiGuess);

    // 5. Re-importing after rollback works cleanly.
    let reimport = db
        .import_symbols(
            &ImportSymbolsRequest {
                batch_id: "bulk-2".to_string(),
                dry_run: false,
                ..base_req
            },
            &symbols,
        )
        .expect("re-import after rollback");
    assert_eq!(reimport.inserted, 4);
    assert_eq!(reimport.updated, 1);
    assert_eq!(reimport.unchanged, 1);
    assert_eq!(reimport.skipped_higher_confidence, 1);
    assert_eq!(
        db.symbols_for_build(sha, MapConfidence::AiGuess)
            .unwrap()
            .len(),
        7
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn map_import_symbols_bulk_10k_single_transaction_and_rollback() {
    let dir = temp_dir("import_symbols_10k");
    let map_path = dir.join("bulk10k.map.sqlite3");
    let sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";

    let mut db = MapDb::init(&map_path, Some("bulk10k")).expect("init map");
    let symbols: Vec<(u32, String)> = (0..10_000u32)
        .map(|i| (0x1000 + i * 0x10, format!("Engine::Func_{i:05}")))
        .collect();

    let req = ImportSymbolsRequest {
        pe_sha256: sha.to_string(),
        build_label: Some("bulk-v1".to_string()),
        image_base: 0x1_4000_0000,
        timestamp: 42,
        size_of_image: 0x200_000,
        kind: MapEntityKind::Function,
        confidence: MapConfidence::CarriedOver,
        agent_id: "bulk-importer".to_string(),
        batch_id: "bulk-10k".to_string(),
        evidence_ref: "symbol-import".to_string(),
        force: false,
        dry_run: false,
    };

    let summary = db
        .import_symbols(&req, &symbols)
        .expect("bulk 10k import in single transaction");
    assert_eq!(summary.total_input, 10_000);
    assert_eq!(summary.inserted, 10_000);
    assert_eq!(summary.updated, 0);
    assert_eq!(summary.unchanged, 0);
    assert_eq!(summary.skipped_placeholders, 0);
    assert_eq!(summary.skipped_higher_confidence, 0);
    assert_eq!(summary.skipped_out_of_range, 0);
    assert_eq!(summary.skipped_duplicates, 0);

    let snap = db
        .live_snapshot(Some(sha), 10)
        .expect("live_snapshot")
        .expect("build exists");
    assert_eq!(snap.anchors.len(), 10_000);
    assert_eq!(snap.anchors[0].rva, 0x1000);
    assert_eq!(snap.anchors[0].name, "Engine::Func_00000");
    assert_eq!(snap.anchors[9_999].rva, 0x1000 + 9_999 * 0x10);
    assert_eq!(snap.anchors[9_999].name, "Engine::Func_09999");

    // Re-running identical import is an unchanged no-op.
    let repeat = db
        .import_symbols(
            &ImportSymbolsRequest {
                batch_id: "bulk-10k-repeat".to_string(),
                ..req
            },
            &symbols,
        )
        .expect("repeat 10k import");
    assert_eq!(repeat.unchanged, 10_000);
    assert_eq!(repeat.inserted, 0);
    assert_eq!(repeat.updated, 0);

    // Roll back all 10,000 cleanly in one call.
    let rb = db
        .rollback_batch("bulk-10k", "undo-bulk")
        .expect("rollback 10k batch");
    assert_eq!(rb.claims_reverted, 10_000);
    assert_eq!(rb.anchors_reverted, 10_000);

    let snap_after = db
        .live_snapshot(Some(sha), 10)
        .expect("live_snapshot after rollback")
        .expect("build still registered");
    assert!(
        snap_after.anchors.is_empty(),
        "expected 0 active anchors after rollback, got {}",
        snap_after.anchors.len()
    );
    assert!(db
        .symbols_for_build(sha, MapConfidence::AiGuess)
        .unwrap()
        .is_empty());

    let _ = fs::remove_dir_all(&dir);
}
