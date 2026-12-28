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

#[test]
fn fixture_rosetta_combined_reuses_vtable_diffs_for_shifted_slot() {
    use reloc::vtable::VtableSlotStatus;

    let (v1, g1, r1, v2, g2, r2, manifest) = load_fixtures();
    let derived_compute_v1 = manifest_rva(&manifest, "v1", "internal_symbols", "Derived::compute");
    let derived_compute_v2 = manifest_rva(&manifest, "v2", "internal_symbols", "Derived::compute");

    let mut s1_ov = pe64::SymbolTable::new(v1.image_base);
    s1_ov.insert(derived_compute_v1, "Derived::compute");
    let s2_empty = pe64::SymbolTable::new(v2.image_base);
    let src_ov = PreparedRosettaBinary::extract(&v1, &g1, &r1, &s1_ov, false);
    let tgt_ov = PreparedRosettaBinary::extract(&v2, &g2, &r2, &s2_empty, false);

    let reloc_opts = RelocOptions {
        cross_game: true,
        use_export_names: false,
        ..RelocOptions::default()
    };
    let reloc_report = relocate_binaries(&v1, &g1, &r1, &v2, &g2, &r2, &reloc_opts);
    assert!(
        reloc_report.vtable_diffs.iter().any(|vd| {
            vd.class_name == "Derived"
                && vd.slots.iter().any(|sd| {
                    matches!(
                        sd.status,
                        VtableSlotStatus::SlotShifted {
                            old_index: 2,
                            new_index: 3
                        }
                    )
                })
        }),
        "expected Derived slot 2->3 Shift in reloc.vtable_diffs"
    );

    let combined = rosetta_match_combined(&src_ov, &tgt_ov, &reloc_report, &RosettaOptions::default());
    let dc = combined
        .matches
        .iter()
        .find(|m| m.source_rva == derived_compute_v1)
        .expect("Derived::compute in combined report");
    assert_eq!(dc.confidence, RosettaConfidence::High, "Derived::compute: {dc:?}");
    assert_eq!(dc.agreement, RosettaAgreement::BothAgree, "Derived::compute: {dc:?}");
    assert_eq!(dc.target_rva, Some(derived_compute_v2), "Derived::compute: {dc:?}");
    assert!(
        dc.top_score >= 0.70,
        "expected Derived::compute top_score >= 0.70, got {dc:?}"
    );
    assert!(
        dc.candidates[0]
            .signals
            .iter()
            .any(|s| s.starts_with("vtable_aligned:")),
        "expected vtable_aligned: signal for Derived::compute, got {:?}",
        dc.candidates[0].signals
    );
}

// --- Step 2B-c: pure-Rust Win64 PE32+ builder for unrelated-binary guard test ---

const SYNTH_IMAGE_BASE: u64 = 0x0001_4000_0000;
const SYNTH_TEXT_RVA: u32 = 0x1000;
const SYNTH_RDATA_RVA: u32 = 0x2000;
const SYNTH_PDATA_RVA: u32 = 0x3000;
const SYNTH_RELOC_RVA: u32 = 0x4000;
const SYNTH_XDATA_RVA: u32 = 0x2F00;
const SYNTH_BCD_HASPCHD: u32 = 0x40;

fn w_u16(buf: &mut [u8], off: usize, v: u16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}
fn w_u32(buf: &mut [u8], off: usize, v: u32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn w_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}
fn w_u64(buf: &mut [u8], off: usize, v: u64) {
    buf[off..off + 8].copy_from_slice(&v.to_le_bytes());
}
fn w_cstr(buf: &mut [u8], off: usize, s: &str) {
    let bytes = s.as_bytes();
    buf[off..off + bytes.len()].copy_from_slice(bytes);
    buf[off + bytes.len()] = 0;
}

fn emit_lea_rax_rip(buf: &mut Vec<u8>, func_rva: u32, target_rva: u32) {
    let next_rva = func_rva + buf.len() as u32 + 7;
    let disp = (target_rva as i64 - next_rva as i64) as i32;
    buf.extend_from_slice(&[0x48, 0x8D, 0x05]);
    buf.extend_from_slice(&disp.to_le_bytes());
}

fn emit_call_iat_rip(buf: &mut Vec<u8>, func_rva: u32, iat_slot_rva: u32) {
    let next_rva = func_rva + buf.len() as u32 + 6;
    let disp = (iat_slot_rva as i64 - next_rva as i64) as i32;
    buf.extend_from_slice(&[0xFF, 0x15]);
    buf.extend_from_slice(&disp.to_le_bytes());
}

fn emit_call_rel32(buf: &mut Vec<u8>, func_rva: u32, target_rva: u32) {
    let next_rva = func_rva + buf.len() as u32 + 5;
    let disp = (target_rva as i64 - next_rva as i64) as i32;
    buf.push(0xE8);
    buf.extend_from_slice(&disp.to_le_bytes());
}

struct SyntheticPeSpec<'a> {
    class_mangled: &'a str,
    strings: [&'a str; 3],
    import_dll: &'a str,
    import_names: [&'a str; 2],
    variant: u8,
}

fn build_unrelated_pe(spec: &SyntheticPeSpec<'_>) -> Pe64 {
    let mut rdata = vec![0u8; 0x1000];
    let mut relocs = Vec::new();

    // Minimal UNWIND_INFO (version=1, prolog=0, codes=0, frame=0).
    let xdata_off = (SYNTH_XDATA_RVA - SYNTH_RDATA_RVA) as usize;
    rdata[xdata_off..xdata_off + 4].copy_from_slice(&[0x01, 0x00, 0x00, 0x00]);

    // Strings at rdata offsets 0x100, 0x180, 0x200.
    let str_rvas = [
        SYNTH_RDATA_RVA + 0x100,
        SYNTH_RDATA_RVA + 0x180,
        SYNTH_RDATA_RVA + 0x200,
    ];
    for (i, s) in spec.strings.iter().enumerate() {
        w_cstr(&mut rdata, 0x100 + i * 0x80, s);
    }

    // Import directory (1 DLL, 2 functions) at rdata offset 0xA00.
    let imp_dir_rva = SYNTH_RDATA_RVA + 0xA00;
    let ilt_rva = SYNTH_RDATA_RVA + 0xA40;
    let iat_rva = SYNTH_RDATA_RVA + 0xA60;
    let dll_name_rva = SYNTH_RDATA_RVA + 0xA80;
    let hn0_rva = SYNTH_RDATA_RVA + 0xAC0;
    let hn1_rva = SYNTH_RDATA_RVA + 0xB00;
    w_u32(&mut rdata, 0xA00, ilt_rva); // OriginalFirstThunk
    w_u32(&mut rdata, 0xA0C, dll_name_rva); // Name
    w_u32(&mut rdata, 0xA10, iat_rva); // FirstThunk
    w_u64(&mut rdata, 0xA40, hn0_rva as u64);
    w_u64(&mut rdata, 0xA48, hn1_rva as u64);
    w_u64(&mut rdata, 0xA60, hn0_rva as u64);
    w_u64(&mut rdata, 0xA68, hn1_rva as u64);
    w_cstr(&mut rdata, 0xA80, spec.import_dll);
    w_u16(&mut rdata, 0xAC0, 1);
    w_cstr(&mut rdata, 0xAC2, spec.import_names[0]);
    w_u16(&mut rdata, 0xB00, 2);
    w_cstr(&mut rdata, 0xB02, spec.import_names[1]);

    // Build distinct functions in .text (starting at RVA 0x1000).
    let mut text = Vec::new();
    let mut pdata = Vec::new();
    let push_fn = |code: Vec<u8>, text: &mut Vec<u8>, pdata: &mut Vec<(u32, u32, u32)>| -> u32 {
        while text.len() % 16 != 0 {
            text.push(0xCC);
        }
        let start = SYNTH_TEXT_RVA + text.len() as u32;
        text.extend_from_slice(&code);
        let end = SYNTH_TEXT_RVA + text.len() as u32;
        pdata.push((start, end, SYNTH_XDATA_RVA));
        start
    };

    // Function 0: leaf worker with distinct arithmetic/branching.
    let fn0_rva = SYNTH_TEXT_RVA;
    let mut fn0 = Vec::new();
    if spec.variant == 0 {
        // Audio helper: xor/add/shl loop + string ref + import call.
        fn0.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]); // sub rsp, 0x28
        fn0.extend_from_slice(&[0xB8, 0x44, 0xAC, 0x00, 0x00]); // mov eax, 44100
        fn0.extend_from_slice(&[0x3B, 0xC8]); // cmp ecx, eax
        fn0.extend_from_slice(&[0x74, 0x0D]); // je +13
        emit_lea_rax_rip(&mut fn0, fn0_rva, str_rvas[0]);
        emit_call_iat_rip(&mut fn0, fn0_rva, iat_rva);
        fn0.extend_from_slice(&[0xC1, 0xE1, 0x03]); // shl ecx, 3
        fn0.extend_from_slice(&[0x8D, 0x41, 0x7F]); // lea eax, [rcx+0x7f]
        fn0.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]); // add rsp, 0x28; ret
    } else {
        // Net helper: bitwise flags, stack frame, distinct constants, string ref + import call.
        fn0.extend_from_slice(&[0x40, 0x53]); // push rbx
        fn0.extend_from_slice(&[0x48, 0x83, 0xEC, 0x20]); // sub rsp, 0x20
        fn0.extend_from_slice(&[0x8B, 0xD9]); // mov ebx, ecx
        fn0.extend_from_slice(&[0x81, 0xE3, 0xFF, 0x03, 0x00, 0x00]); // and ebx, 0x3ff
        fn0.extend_from_slice(&[0x81, 0xCB, 0x10, 0x27, 0x00, 0x00]); // or ebx, 10000
        fn0.extend_from_slice(&[0x85, 0xD2]); // test edx, edx
        fn0.extend_from_slice(&[0x75, 0x0D]); // jne +13
        emit_lea_rax_rip(&mut fn0, fn0_rva, str_rvas[0]);
        emit_call_iat_rip(&mut fn0, fn0_rva, iat_rva);
        fn0.extend_from_slice(&[0x69, 0xC3, 0x3D, 0x00, 0x00, 0x00]); // imul eax, ebx, 61
        fn0.extend_from_slice(&[0x35, 0xA5, 0x5A, 0x00, 0x00]); // xor eax, 0x5aa5
        fn0.extend_from_slice(&[0x48, 0x83, 0xC4, 0x20, 0x5B, 0xC3]); // add rsp, 0x20; pop rbx; ret
    }
    let fn0_rva = push_fn(fn0, &mut text, &mut pdata);

    // Function 1: vtable slot 0.
    while text.len() % 16 != 0 {
        text.push(0xCC);
    }
    let fn1_rva = SYNTH_TEXT_RVA + text.len() as u32;
    let mut fn1 = Vec::new();
    if spec.variant == 0 {
        fn1.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut fn1, fn1_rva, str_rvas[1]);
        fn1.extend_from_slice(&[0x48, 0x8B, 0xD0]); // mov rdx, rax
        fn1.extend_from_slice(&[0x41, 0xB8, 0x00, 0x02, 0x00, 0x00]); // mov r8d, 512
        emit_call_iat_rip(&mut fn1, fn1_rva, iat_rva + 8);
        emit_call_rel32(&mut fn1, fn1_rva, fn0_rva);
        fn1.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    } else {
        fn1.extend_from_slice(&[0x40, 0x57, 0x48, 0x83, 0xEC, 0x30]);
        fn1.extend_from_slice(&[0x48, 0x8B, 0xF9]); // mov rdi, rcx
        emit_lea_rax_rip(&mut fn1, fn1_rva, str_rvas[1]);
        fn1.extend_from_slice(&[0x48, 0x89, 0x44, 0x24, 0x20]); // mov [rsp+20], rax
        fn1.extend_from_slice(&[0xBA, 0xB3, 0x01, 0x00, 0x00]); // mov edx, 435
        emit_call_iat_rip(&mut fn1, fn1_rva, iat_rva + 8);
        fn1.extend_from_slice(&[0x48, 0x8B, 0xCF]); // mov rcx, rdi
        fn1.extend_from_slice(&[0xF7, 0xD0]); // not eax
        emit_call_rel32(&mut fn1, fn1_rva, fn0_rva);
        fn1.extend_from_slice(&[0x48, 0x83, 0xC4, 0x30, 0x5F, 0xC3]);
    }
    let fn1_rva = push_fn(fn1, &mut text, &mut pdata);

    // Function 2: vtable slot 1.
    while text.len() % 16 != 0 {
        text.push(0xCC);
    }
    let fn2_rva = SYNTH_TEXT_RVA + text.len() as u32;
    let mut fn2 = Vec::new();
    if spec.variant == 0 {
        fn2.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut fn2, fn2_rva, str_rvas[2]);
        fn2.extend_from_slice(&[0xB9, 0x02, 0x00, 0x00, 0x00]); // mov ecx, 2
        fn2.extend_from_slice(&[0x8D, 0x14, 0x89]); // lea edx, [rcx+rcx*4]
        fn2.extend_from_slice(&[0x0F, 0xB6, 0x00]); // movzx eax, byte ptr [rax]
        fn2.extend_from_slice(&[0x03, 0xC2]); // add eax, edx
        fn2.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    } else {
        fn2.extend_from_slice(&[0x48, 0x89, 0x5C, 0x24, 0x08]); // mov [rsp+8], rbx
        fn2.extend_from_slice(&[0x48, 0x83, 0xEC, 0x28]);
        emit_lea_rax_rip(&mut fn2, fn2_rva, str_rvas[2]);
        fn2.extend_from_slice(&[0x48, 0x8B, 0xD8]); // mov rbx, rax
        fn2.extend_from_slice(&[0x0F, 0xB7, 0x43, 0x02]); // movzx eax, word ptr [rbx+2]
        fn2.extend_from_slice(&[0xC1, 0xE8, 0x05]); // shr eax, 5
        fn2.extend_from_slice(&[0x48, 0x8B, 0x5C, 0x24, 0x30]); // mov rbx, [rsp+30]
        fn2.extend_from_slice(&[0x48, 0x83, 0xC4, 0x28, 0xC3]);
    }
    let fn2_rva = push_fn(fn2, &mut text, &mut pdata);

    // Function 3 & 4: trivial small stub functions.
    let (_stub0, _stub1) = if spec.variant == 0 {
        (
            push_fn(vec![0x33, 0xC0, 0xC3], &mut text, &mut pdata), // xor eax, eax; ret
            push_fn(vec![0xC3], &mut text, &mut pdata),             // ret
        )
    } else {
        (
            push_fn(vec![0x33, 0xC0, 0xC3], &mut text, &mut pdata), // xor eax, eax; ret
            push_fn(vec![0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3], &mut text, &mut pdata), // mov eax, 1; ret
        )
    };

    // MSVC x64 RTTI vtable layout in .rdata:
    // vtable[-1] at 0x000 -> VA of COL (0x2400)
    // vtable[0]  at 0x008 -> VA of fn1_rva
    // vtable[1]  at 0x010 -> VA of fn2_rva
    let col_rva = SYNTH_RDATA_RVA + 0x400;
    let td_rva = SYNTH_RDATA_RVA + 0x440;
    let chd_rva = SYNTH_RDATA_RVA + 0x4C0;
    let bca_rva = SYNTH_RDATA_RVA + 0x500;
    let bcd_rva = SYNTH_RDATA_RVA + 0x520;

    w_u64(&mut rdata, 0x000, SYNTH_IMAGE_BASE + col_rva as u64);
    w_u64(&mut rdata, 0x008, SYNTH_IMAGE_BASE + fn1_rva as u64);
    w_u64(&mut rdata, 0x010, SYNTH_IMAGE_BASE + fn2_rva as u64);
    relocs.push(SYNTH_RDATA_RVA);
    relocs.push(SYNTH_RDATA_RVA + 0x008);
    relocs.push(SYNTH_RDATA_RVA + 0x010);

    // COL (signature=1, offset=0, cdOffset=0, td, chd, self)
    w_u32(&mut rdata, 0x400, 1);
    w_u32(&mut rdata, 0x40C, td_rva);
    w_u32(&mut rdata, 0x410, chd_rva);
    w_u32(&mut rdata, 0x414, col_rva);
    // TypeDescriptor (+16 mangled name)
    w_cstr(&mut rdata, 0x440 + 16, spec.class_mangled);
    // ClassHierarchyDescriptor (sig=0, attrs=0, numBaseClasses=1, pBaseClassArray)
    w_u32(&mut rdata, 0x4C8, 1);
    w_u32(&mut rdata, 0x4CC, bca_rva);
    // BaseClassArray
    w_u32(&mut rdata, 0x500, bcd_rva);
    // BaseClassDescriptor
    w_u32(&mut rdata, 0x520, td_rva);
    w_u32(&mut rdata, 0x524, 0);
    w_i32(&mut rdata, 0x528, 0);
    w_i32(&mut rdata, 0x52C, -1);
    w_i32(&mut rdata, 0x530, 0);
    w_u32(&mut rdata, 0x534, SYNTH_BCD_HASPCHD);
    w_u32(&mut rdata, 0x538, chd_rva);

    let mut pdata_bytes = Vec::new();
    for (b, e, u) in pdata {
        pdata_bytes.extend_from_slice(&b.to_le_bytes());
        pdata_bytes.extend_from_slice(&e.to_le_bytes());
        pdata_bytes.extend_from_slice(&u.to_le_bytes());
    }

    relocs.sort_unstable();
    let mut reloc_bytes = Vec::new();
    let page = SYNTH_RDATA_RVA;
    let mut entries: Vec<u16> = relocs
        .into_iter()
        .map(|r| (pe64::IMAGE_REL_BASED_DIR64 << 12) | ((r & 0xFFF) as u16))
        .collect();
    if entries.len() % 2 == 1 {
        entries.push(0);
    }
    let block_size = (8 + entries.len() * 2) as u32;
    reloc_bytes.extend_from_slice(&page.to_le_bytes());
    reloc_bytes.extend_from_slice(&block_size.to_le_bytes());
    for e in entries {
        reloc_bytes.extend_from_slice(&e.to_le_bytes());
    }

    // Section file layout: headers 0x400, .text 0x400..0x1400, .rdata 0x1400..0x2400,
    // .pdata 0x2400..0x2800, .reloc 0x2800..0x2C00.
    let mut img = vec![0u8; 0x2C00];
    img[0x400..0x400 + text.len()].copy_from_slice(&text);
    img[0x1400..0x1400 + rdata.len()].copy_from_slice(&rdata);
    img[0x2400..0x2400 + pdata_bytes.len()].copy_from_slice(&pdata_bytes);
    img[0x2800..0x2800 + reloc_bytes.len()].copy_from_slice(&reloc_bytes);

    w_u16(&mut img, 0, pe64::DOS_MAGIC);
    let pe_off = 0x80usize;
    w_u32(&mut img, 0x3C, pe_off as u32);
    w_u32(&mut img, pe_off, pe64::PE_SIGNATURE);

    let coff = pe_off + 4;
    w_u16(&mut img, coff, pe64::IMAGE_FILE_MACHINE_AMD64);
    w_u16(&mut img, coff + 2, 4);
    w_u16(&mut img, coff + 16, 240);
    w_u16(&mut img, coff + 18, 0x2022);

    let opt = coff + 20;
    w_u16(&mut img, opt, pe64::PE32PLUS_MAGIC);
    w_u64(&mut img, opt + 24, SYNTH_IMAGE_BASE);
    w_u32(&mut img, opt + 32, 0x1000);
    w_u32(&mut img, opt + 36, 0x200);
    w_u32(&mut img, opt + 56, 0x5000);
    w_u32(&mut img, opt + 60, 0x400);
    w_u32(&mut img, opt + 108, 16);

    let dd = opt + 112;
    w_u32(&mut img, dd + pe64::IMAGE_DIRECTORY_ENTRY_IMPORT * 8, imp_dir_rva);
    w_u32(&mut img, dd + pe64::IMAGE_DIRECTORY_ENTRY_IMPORT * 8 + 4, 40);
    w_u32(&mut img, dd + pe64::IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8, SYNTH_PDATA_RVA);
    w_u32(
        &mut img,
        dd + pe64::IMAGE_DIRECTORY_ENTRY_EXCEPTION * 8 + 4,
        pdata_bytes.len() as u32,
    );
    w_u32(&mut img, dd + pe64::IMAGE_DIRECTORY_ENTRY_BASERELOC * 8, SYNTH_RELOC_RVA);
    w_u32(
        &mut img,
        dd + pe64::IMAGE_DIRECTORY_ENTRY_BASERELOC * 8 + 4,
        reloc_bytes.len() as u32,
    );

    struct SecDef<'a> {
        name: &'a [u8; 8],
        vsz: u32,
        vaddr: u32,
        rsz: u32,
        rptr: u32,
        chars: u32,
    }
    let sections = [
        SecDef {
            name: b".text\0\0\0",
            vsz: 0x1000,
            vaddr: SYNTH_TEXT_RVA,
            rsz: 0x1000,
            rptr: 0x400,
            chars: pe64::IMAGE_SCN_CNT_CODE | pe64::IMAGE_SCN_MEM_EXECUTE | pe64::IMAGE_SCN_MEM_READ,
        },
        SecDef {
            name: b".rdata\0\0",
            vsz: 0x1000,
            vaddr: SYNTH_RDATA_RVA,
            rsz: 0x1000,
            rptr: 0x1400,
            chars: pe64::IMAGE_SCN_CNT_INITIALIZED_DATA | pe64::IMAGE_SCN_MEM_READ,
        },
        SecDef {
            name: b".pdata\0\0",
            vsz: 0x400,
            vaddr: SYNTH_PDATA_RVA,
            rsz: 0x400,
            rptr: 0x2400,
            chars: pe64::IMAGE_SCN_CNT_INITIALIZED_DATA | pe64::IMAGE_SCN_MEM_READ,
        },
        SecDef {
            name: b".reloc\0\0",
            vsz: 0x400,
            vaddr: SYNTH_RELOC_RVA,
            rsz: 0x400,
            rptr: 0x2800,
            chars: pe64::IMAGE_SCN_CNT_INITIALIZED_DATA | pe64::IMAGE_SCN_MEM_READ,
        },
    ];
    let sec = opt + 240;
    for (i, d) in sections.iter().enumerate() {
        let s = sec + i * 40;
        img[s..s + 8].copy_from_slice(d.name);
        w_u32(&mut img, s + 8, d.vsz);
        w_u32(&mut img, s + 12, d.vaddr);
        w_u32(&mut img, s + 16, d.rsz);
        w_u32(&mut img, s + 20, d.rptr);
        w_u32(&mut img, s + 36, d.chars);
    }

    Pe64::from_bytes(img).expect("synthetic PE64 should parse")
}

#[test]
fn unrelated_synthetic_pes_never_produce_high_confidence_matches() {
    let pe_a = build_unrelated_pe(&SyntheticPeSpec {
        class_mangled: ".?AVAudioMixer@@",
        strings: [
            "AUDIO_SAMPLE_RATE_HZ_INVALID",
            "MIXER_PCM_BUFFER_UNDERRUN",
            "AUDIO_BUS_GAIN_CLAMPED",
        ],
        import_dll: "audio_drv.dll",
        import_names: ["open_pcm_stream", "submit_pcm_frames"],
        variant: 0,
    });
    let pe_b = build_unrelated_pe(&SyntheticPeSpec {
        class_mangled: ".?AVPacketRouter@@",
        strings: [
            "NET_SOCKET_BACKLOG_OVERFLOW",
            "ROUTER_TLS_HANDSHAKE_RESET",
            "PACKET_CHECKSUM_MISMATCH",
        ],
        import_dll: "net_stack.dll",
        import_names: ["bind_udp_endpoint", "flush_socket_ring"],
        variant: 1,
    });

    let g_a = CallGraph::build(&pe_a);
    let g_b = CallGraph::build(&pe_b);
    let r_a = RttiIndex::scan(&pe_a, &g_a);
    let r_b = RttiIndex::scan(&pe_b, &g_b);
    assert_eq!(r_a.classes.len(), 1, "expected AudioMixer RTTI in PE A");
    assert_eq!(r_b.classes.len(), 1, "expected PacketRouter RTTI in PE B");
    assert_ne!(r_a.classes[0].demangled_name, r_b.classes[0].demangled_name);

    let sym_a = pe64::SymbolTable::new(pe_a.image_base);
    let sym_b = pe64::SymbolTable::new(pe_b.image_base);
    let mut src = PreparedRosettaBinary::extract(&pe_a, &g_a, &r_a, &sym_a, false);
    let mut tgt = PreparedRosettaBinary::extract(&pe_b, &g_b, &r_b, &sym_b, false);
    src.apply_rtti_vtable_names();
    tgt.apply_rtti_vtable_names();
    assert_eq!(src.function_count(), 5, "expected 3 workers + 2 stubs in PE A");
    assert_eq!(tgt.function_count(), 5, "expected 3 workers + 2 stubs in PE B");
    assert!(src.funcs.iter().any(|f| !f.strings.is_empty()));
    assert!(tgt.funcs.iter().any(|f| !f.strings.is_empty()));
    assert!(src.funcs.iter().any(|f| !f.imports.is_empty()));
    assert!(tgt.funcs.iter().any(|f| !f.imports.is_empty()));

    let reloc_opts = RelocOptions {
        cross_game: true,
        use_export_names: false,
        ..RelocOptions::default()
    };
    let reloc = relocate_binaries(&pe_a, &g_a, &r_a, &pe_b, &g_b, &r_b, &reloc_opts);
    let combined = rosetta_match_combined(
        &src,
        &tgt,
        &reloc,
        &RosettaOptions {
            include_unnamed: true,
            ..RosettaOptions::default()
        },
    );

    assert_eq!(combined.summary.source_evaluated, 5);
    let high_ge_060: Vec<_> = combined
        .matches
        .iter()
        .filter(|m| m.confidence == RosettaConfidence::High && m.top_score >= 0.60)
        .collect();
    assert!(
        high_ge_060.is_empty(),
        "expected 0 High matches with score >= 0.60 on unrelated PEs, got {high_ge_060:?}"
    );
    assert!(
        combined.matches.iter().all(|m| {
            if m.agreement == RosettaAgreement::RelocOnly {
                m.confidence == RosettaConfidence::Medium
            } else {
                true
            }
        }),
        "RelocOnly matches must remain strictly Medium, got {:?}",
        combined.matches
    );
    assert_eq!(combined.summary.shared_rtti_classes, 0);
    assert_eq!(combined.summary.shared_rare_strings, 0);
}

