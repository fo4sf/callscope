//! Integration tests for cross-game Rosetta Stone matching (`crates/reloc/src/rosetta.rs`)
//! on `fixture_v1.dll -> fixture_v2.dll` and synthetic 1-hop neighborhood propagation.

use std::collections::BTreeSet;
use std::path::PathBuf;

use graph::CallGraph;
use pe64::Pe64;
use reloc::rosetta::{
    evaluate_rosetta_pairs, rosetta_match_combined, KnownPair, RosettaAgreement,
    RosettaConfidence,
};
use reloc::{
    relocate_binaries, rosetta_match_prepared, PreparedRosettaBinary, PreparedRosettaFunc,
    RelocOptions, RosettaOptions,
};
use rtti::RttiIndex;
use serde_json::Value;

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn load_fixtures() -> (Pe64, CallGraph, RttiIndex, Pe64, CallGraph, RttiIndex, Value) {
    let root = workspace_root();
    let v1_path = root.join("fixtures/build/fixture_v1.dll");
    let v2_path = root.join("fixtures/build/fixture_v2.dll");
    let manifest_path = root.join("fixtures/build/fixture_manifest.json");

    let old_pe = Pe64::open(&v1_path).expect("open fixture_v1.dll");
    let new_pe = Pe64::open(&v2_path).expect("open fixture_v2.dll");
    let old_graph = CallGraph::build(&old_pe);
    let new_graph = CallGraph::build(&new_pe);
    let old_rtti = RttiIndex::scan(&old_pe, &old_graph);
    let new_rtti = RttiIndex::scan(&new_pe, &new_graph);

    let manifest_str =
        std::fs::read_to_string(&manifest_path).expect("read fixture_manifest.json");
    let manifest: Value =
        serde_json::from_str(&manifest_str).expect("parse fixture_manifest.json");

    (old_pe, old_graph, old_rtti, new_pe, new_graph, new_rtti, manifest)
}

fn manifest_rva(manifest: &Value, build: &str, group: &str, name: &str) -> u32 {
    manifest[build][group][name]
        .as_u64()
        .unwrap_or_else(|| panic!("missing manifest[{build}][{group}][{name}]")) as u32
}

#[test]
fn fixture_rosetta_matches_vtable_strings_imports_and_shifted_slots() {
    let (v1, g1, r1, v2, g2, r2, manifest) = load_fixtures();

    // 1. Export-only mode verifies rare string and import anchors on real fixture DLLs.
    let s1_exp = v1.symbol_table();
    let s2_exp = v2.symbol_table();
    let src_exp = PreparedRosettaBinary::extract(&v1, &g1, &r1, &s1_exp, true);
    let tgt_exp = PreparedRosettaBinary::extract(&v2, &g2, &r2, &s2_exp, true);

    let exp_opts = RosettaOptions {
        min_score: 0.15,
        ..RosettaOptions::default()
    };
    let exp_report = rosetta_match_prepared(&src_exp, &tgt_exp, &exp_opts);
    assert!(
        exp_report.summary.shared_rtti_classes >= 3,
        "expected >=3 shared RTTI classes, got {}",
        exp_report.summary.shared_rtti_classes
    );
    assert!(
        exp_report.summary.shared_rare_strings >= 1,
        "expected >=1 shared rare string, got {}",
        exp_report.summary.shared_rare_strings
    );
    assert!(
        exp_report.summary.matched_candidates >= 1,
        "expected >=1 matched candidate in export mode"
    );

    // String-anchored match: verify at least one match carries a `string:` signal to its true v2 RVA.
    let string_match = exp_report.matches.iter().find(|m| {
        m.candidates
            .first()
            .is_some_and(|c| c.signals.iter().any(|s| s.starts_with("string:")))
    });
    let sm = string_match.expect("expected at least one string-anchored Rosetta match");
    let sm_name = sm.source_name.as_deref().expect("named export");
    let expected_sm_v2 = manifest_rva(&manifest, "v2", "exports", sm_name);
    assert_eq!(
        sm.candidates[0].target_rva, expected_sm_v2,
        "string-anchored match for {sm_name} pointed to wrong v2 RVA"
    );

    // Import-anchored match: `call_host_bridge` calls synthetic_host.dll imports.
    let imp_v1 = manifest_rva(&manifest, "v1", "exports", "call_host_bridge");
    let imp_v2 = manifest_rva(&manifest, "v2", "exports", "call_host_bridge");
    let imp_match = exp_report
        .matches
        .iter()
        .find(|m| m.source_rva == imp_v1)
        .expect("call_host_bridge in rosetta matches");
    assert!(
        imp_match
            .candidates
            .iter()
            .any(|c| c.target_rva == imp_v2 && c.signals.iter().any(|s| s.starts_with("import:"))),
        "expected call_host_bridge to match v2 0x{imp_v2:x} with import: signal, got {imp_match:?}"
    );

    // 2. Overlay-name mode (no export names): verifies exact & shifted RTTI vtable slots.
    let mut s1_ov = pe64::SymbolTable::new(v1.image_base);
    let base_tick_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "BaseA::tick");
    let base_tick_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "BaseA::tick");
    let derived_tick_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::tick");
    let derived_tick_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "Derived::tick");
    let derived_compute_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::compute");
    let derived_compute_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "Derived::compute");

    s1_ov.insert(base_tick_v1, "BaseA::tick");
    s1_ov.insert(derived_tick_v1, "Derived::tick");
    s1_ov.insert(derived_compute_v1, "Derived::compute");

    let s2_empty = pe64::SymbolTable::new(v2.image_base);
    let src_ov = PreparedRosettaBinary::extract(&v1, &g1, &r1, &s1_ov, false);
    let tgt_ov = PreparedRosettaBinary::extract(&v2, &g2, &r2, &s2_empty, false);

    let ov_report = rosetta_match_prepared(
        &src_ov,
        &tgt_ov,
        &RosettaOptions {
            min_score: 0.25,
            ..RosettaOptions::default()
        },
    );
    assert_eq!(
        ov_report.summary.matched_high_confidence, 0,
        "standalone rosetta must never mark High without reloc agreement, got {:?}",
        ov_report.summary
    );
    assert!(
        ov_report.summary.matched_low_confidence >= 1,
        "expected >=1 low-confidence standalone exact vtable slot match, got {:?}",
        ov_report.summary
    );
    assert_eq!(
        ov_report.summary.rosetta_only,
        ov_report.summary.matched_candidates
    );

    // Exact vtable slot match (BaseA::tick or Derived::tick).
    let tick_match = ov_report
        .matches
        .iter()
        .find(|m| m.source_rva == derived_tick_v1)
        .expect("Derived::tick evaluated");
    assert_eq!(
        tick_match.candidates.first().map(|c| c.target_rva),
        Some(derived_tick_v2),
        "expected Derived::tick -> 0x{derived_tick_v2:x}, got {tick_match:?}"
    );
    assert!(
        tick_match.candidates[0]
            .signals
            .iter()
            .any(|s| s.starts_with("vtable:")),
        "expected vtable: signal for Derived::tick, got {:?}",
        tick_match.candidates[0].signals
    );

    let base_match = ov_report
        .matches
        .iter()
        .find(|m| m.source_rva == base_tick_v1)
        .expect("BaseA::tick evaluated");
    assert_eq!(
        base_match.candidates.first().map(|c| c.target_rva),
        Some(base_tick_v2),
        "expected BaseA::tick -> 0x{base_tick_v2:x}, got {base_match:?}"
    );
    assert!(
        base_match.candidates[0]
            .signals
            .iter()
            .any(|s| s.starts_with("vtable:")),
        "expected vtable: signal for BaseA::tick, got {:?}",
        base_match.candidates[0].signals
    );

    // Shifted vtable slot match: Derived::compute shifted slot 2 -> 3 in v2.
    let shifted_match = ov_report
        .matches
        .iter()
        .find(|m| m.source_rva == derived_compute_v1)
        .expect("Derived::compute evaluated");
    assert!(
        shifted_match.candidates.iter().any(|c| {
            c.target_rva == derived_compute_v2
                && c.signals.iter().any(|s| s.starts_with("vtable_shifted:"))
        }),
        "expected Derived::compute -> 0x{derived_compute_v2:x} with vtable_shifted: signal, got {shifted_match:?}"
    );
}

#[test]
fn rosetta_one_hop_neighbor_propagation_and_bounded_candidates() {
    // Source: caller (0x1000, no direct anchors) calls anchor (0x2000, unique rare string).
    let src_funcs = vec![
        PreparedRosettaFunc {
            primary_rva: 0x1000,
            size_bytes: 32,
            insn_count: 8,
            name: Some("CallerNoAnchors".to_string()),
            vtable_slots: Vec::new(),
            rtti_refs: Vec::new(),
            strings: Vec::new(),
            imports: Vec::new(),
            callees: vec![0x2000],
            callers: Vec::new(),
        },
        PreparedRosettaFunc {
            primary_rva: 0x2000,
            size_bytes: 48,
            insn_count: 12,
            name: Some("UniqueStringAnchor".to_string()),
            vtable_slots: Vec::new(),
            rtti_refs: Vec::new(),
            strings: vec!["UNIQUE_ROSETTA_ANCHOR_STRING".to_string()],
            imports: vec!["unique_rosetta_api".to_string()],
            callees: Vec::new(),
            callers: vec![0x1000],
        },
    ];
    let src = PreparedRosettaBinary {
        rva_to_idx: src_funcs
            .iter()
            .enumerate()
            .map(|(i, f)| (f.primary_rva, i))
            .collect(),
        funcs: src_funcs,
        rtti_class_names: BTreeSet::new(),
    };

    // Target: matching caller (0x5000) calls matching anchor (0x6000), plus 12 noisy decoys
    // sharing a common string to test candidate bounding.
    let mut tgt_funcs = vec![
        PreparedRosettaFunc {
            primary_rva: 0x5000,
            size_bytes: 32,
            insn_count: 8,
            name: None,
            vtable_slots: Vec::new(),
            rtti_refs: Vec::new(),
            strings: Vec::new(),
            imports: Vec::new(),
            callees: vec![0x6000],
            callers: Vec::new(),
        },
        PreparedRosettaFunc {
            primary_rva: 0x6000,
            size_bytes: 48,
            insn_count: 12,
            name: None,
            vtable_slots: Vec::new(),
            rtti_refs: Vec::new(),
            strings: vec!["UNIQUE_ROSETTA_ANCHOR_STRING".to_string()],
            imports: vec!["unique_rosetta_api".to_string()],
            callees: Vec::new(),
            callers: vec![0x5000],
        },
    ];
    for i in 0..12u32 {
        tgt_funcs.push(PreparedRosettaFunc {
            primary_rva: 0x7000 + i * 0x20,
            size_bytes: 16,
            insn_count: 4,
            name: None,
            vtable_slots: Vec::new(),
            rtti_refs: Vec::new(),
            strings: vec!["NOISY_SHARED_TOKEN".to_string()],
            imports: Vec::new(),
            callees: Vec::new(),
            callers: Vec::new(),
        });
    }
    let tgt = PreparedRosettaBinary {
        rva_to_idx: tgt_funcs
            .iter()
            .enumerate()
            .map(|(i, f)| (f.primary_rva, i))
            .collect(),
        funcs: tgt_funcs,
        rtti_class_names: BTreeSet::new(),
    };

    let report = rosetta_match_prepared(
        &src,
        &tgt,
        &RosettaOptions {
            min_score: 0.20,
            top_k: 3,
            max_candidates_per_source: 4,
            ..RosettaOptions::default()
        },
    );

    let anchor_m = report
        .matches
        .iter()
        .find(|m| m.source_rva == 0x2000)
        .expect("anchor match");
    assert_eq!(anchor_m.candidates.first().map(|c| c.target_rva), Some(0x6000));

    let caller_m = report
        .matches
        .iter()
        .find(|m| m.source_rva == 0x1000)
        .expect("caller match via 1-hop neighbor boost");
    assert_eq!(
        caller_m.candidates.first().map(|c| c.target_rva),
        Some(0x5000),
        "expected caller to match 0x5000 via neighbor propagation, got {caller_m:?}"
    );
    assert!(
        caller_m.candidates[0]
            .signals
            .iter()
            .any(|s| s == "neighbor:UniqueStringAnchor"),
        "expected neighbor:UniqueStringAnchor signal, got {:?}",
        caller_m.candidates[0].signals
    );

    // Bounded candidate count check: noisy function with 12 target postings is capped at max_candidates_per_source=4 / top_k=3.
    let noisy_src = PreparedRosettaBinary {
        funcs: vec![PreparedRosettaFunc {
            primary_rva: 0x3000,
            size_bytes: 16,
            insn_count: 4,
            name: Some("NoisyFn".to_string()),
            vtable_slots: Vec::new(),
            rtti_refs: Vec::new(),
            strings: vec!["NOISY_SHARED_TOKEN".to_string()],
            imports: Vec::new(),
            callees: Vec::new(),
            callers: Vec::new(),
        }],
        rva_to_idx: [(0x3000, 0)].into_iter().collect(),
        rtti_class_names: BTreeSet::new(),
    };
    let noisy_report = rosetta_match_prepared(
        &noisy_src,
        &tgt,
        &RosettaOptions {
            min_score: 0.05,
            top_k: 10,
            max_candidates_per_source: 4,
            ..RosettaOptions::default()
        },
    );
    assert!(
        noisy_report.matches[0].candidates.len() <= 4,
        "expected bounded candidate list <=4, got {}",
        noisy_report.matches[0].candidates.len()
    );
}

#[test]
fn fixture_rosetta_use_rtti_matched_only_and_limit() {
    let (v1, g1, r1, v2, g2, r2, _manifest) = load_fixtures();
    let s1_empty = pe64::SymbolTable::new(v1.image_base);
    let s2_empty = pe64::SymbolTable::new(v2.image_base);

    let mut src = PreparedRosettaBinary::extract(&v1, &g1, &r1, &s1_empty, false);
    let mut tgt = PreparedRosettaBinary::extract(&v2, &g2, &r2, &s2_empty, false);
    src.apply_rtti_vtable_names();
    tgt.apply_rtti_vtable_names();

    let full = rosetta_match_prepared(
        &src,
        &tgt,
        &RosettaOptions {
            matched_only: true,
            ..RosettaOptions::default()
        },
    );
    assert!(
        full.summary.source_evaluated >= 1,
        "expected RTTI-labeled source functions to be evaluated"
    );
    assert_eq!(
        full.summary.matched_high_confidence, 0,
        "standalone rosetta must never mark High without reloc agreement, got {:?}",
        full.summary
    );
    assert!(
        full.summary.matched_low_confidence >= 1,
        "expected >=1 low-confidence RTTI slot match, got {:?}",
        full.summary
    );
    assert!(
        full.matches.iter().all(|m| {
            m.confidence == RosettaConfidence::Low && m.agreement == RosettaAgreement::RosettaOnly
        }),
        "standalone matched_only rows must all be Low/RosettaOnly"
    );
    assert!(
        full.matches.iter().all(|m| !m.candidates.is_empty()),
        "matched_only=true must omit unmatched rows"
    );
    assert_eq!(
        full.matches.len(),
        full.summary.matched_candidates,
        "matched_only rows must match summary.matched_candidates"
    );
    assert_eq!(
        full.summary.matched_candidates + full.summary.unmatched,
        full.summary.source_evaluated
    );

    let limited = rosetta_match_prepared(
        &src,
        &tgt,
        &RosettaOptions {
            matched_only: true,
            limit: Some(2),
            ..RosettaOptions::default()
        },
    );
    assert!(limited.matches.len() <= 2);
    assert_eq!(limited.summary.source_evaluated, full.summary.source_evaluated);
    assert_eq!(limited.summary.unmatched, full.summary.unmatched);
}

#[test]
fn fixture_rosetta_combined_and_eval() {
    let (v1, g1, r1, v2, g2, r2, manifest) = load_fixtures();
    let mut s1_ov = pe64::SymbolTable::new(v1.image_base);
    let base_tick_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "BaseA::tick");
    let base_tick_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "BaseA::tick");
    let derived_tick_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::tick");
    let derived_tick_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "Derived::tick");
    s1_ov.insert(base_tick_v1, "BaseA::tick");
    s1_ov.insert(derived_tick_v1, "Derived::tick");

    let s2_empty = pe64::SymbolTable::new(v2.image_base);
    let src_ov = PreparedRosettaBinary::extract(&v1, &g1, &r1, &s1_ov, false);
    let tgt_ov = PreparedRosettaBinary::extract(&v2, &g2, &r2, &s2_empty, false);

    let reloc_opts = RelocOptions {
        use_export_names: false,
        ..RelocOptions::default()
    };
    let reloc_report = relocate_binaries(&v1, &g1, &r1, &v2, &g2, &r2, &reloc_opts);
    let combined = rosetta_match_combined(
        &src_ov,
        &tgt_ov,
        &reloc_report,
        &RosettaOptions {
            min_score: 0.25,
            ..RosettaOptions::default()
        },
    );

    assert!(
        combined.summary.matched_high_confidence >= 1,
        "expected >=1 High BothAgree match in combined mode, got {:?}",
        combined.summary
    );
    assert_eq!(
        combined.summary.both_agree,
        combined.summary.matched_high_confidence + combined.summary.target_conflicts_demoted
    );

    let derived = combined
        .matches
        .iter()
        .find(|m| m.source_rva == derived_tick_v1)
        .expect("Derived::tick in combined report");
    assert_eq!(derived.confidence, RosettaConfidence::High);
    assert_eq!(derived.agreement, RosettaAgreement::BothAgree);
    assert_eq!(derived.target_rva, Some(derived_tick_v2));

    let pairs = vec![
        KnownPair {
            source_rva: base_tick_v1,
            target_rva: Some(base_tick_v2),
            label: Some("BaseA::tick".to_string()),
        },
        KnownPair {
            source_rva: derived_tick_v1,
            target_rva: Some(derived_tick_v2),
            label: Some("Derived::tick".to_string()),
        },
    ];
    let eval = evaluate_rosetta_pairs(&pairs, &combined);
    assert_eq!(eval.total_pairs, 2);
    assert!(eval.high.right >= 1, "expected >=1 high.right, got {eval:?}");
    assert_eq!(eval.high.wrong, 0, "unexpected wrong high match: {eval:?}");
    assert_eq!(eval.high.right + eval.high.wrong + eval.high.no_answer, 2);
}

