//! Address Library (`versionlib-*.bin` v2 & v5) binary parser, PE32+ / `.pdata` / RTTI /
//! vtable cross-validator, cross-version diffing engine, declarative fail-closed contract
//! verifier, and clean-room C++17 guard header generator for `callscope`.

pub mod contract;
pub mod format;
pub mod scanner;
pub mod validate;

pub use contract::{
    generate_cpp_guard_header, verify_contracts, ClassContract, ClassContractResult,
    ContractCheckResult, ContractManifest, ContractReport, FunctionContract,
    FunctionContractResult, RefuseStep, SlotExpectation, CONTRACT_MANIFEST_SCHEMA,
};
pub use format::{
    AddrLib, AddrLibError, AddrLibFormat, FORMAT_V1, FORMAT_V2, FORMAT_V5, HEADER_V5_NAME_LEN,
    HEADER_V5_SIZE,
};
pub use scanner::{
    scan_plugin_sources, PluginComponentSummary, PluginScanReport, RelocVariant, ScanOptions,
    ScannedHookEntry, ScannedHookPortfolio, ScannedHookSite, ScannedRefKind, ScannedReference,
    ScannedVersionPin, PLUGIN_SCAN_SCHEMA, SCANNED_HOOK_PORTFOLIO_SCHEMA,
};
pub use validate::{
    diff_addrlibs, diff_addrlibs_from_snapshot, validate_addrlib, AddrLibDiffReport, AddrLibIssue,
    AddrLibValidationReport, DiffEntry, DiffStatus, IdKind, IssueSeverity, OldAddrLibSnapshot,
    ValidatedIdEntry,
};

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use hookaudit::StrategyKind;

    use super::*;

    #[test]
    fn v5_parse_encode_roundtrip_and_error_handling() {
        let mut entries = BTreeMap::new();
        entries.insert(1u64, 0x1000u32);
        entries.insert(5u64, 0x2040u32);
        entries.insert(6u64, 0x2040u32); // duplicate RVA
        entries.insert(42u64, 0x3100u32);

        let lib = AddrLib::from_entries(
            AddrLibFormat::V5,
            [1, 10, 163, 0],
            "test_mod.dll",
            8,
            entries,
        );
        assert_eq!(lib.len(), 4);
        assert!(!lib.is_empty());
        assert_eq!(lib.version_string(), "1.10.163.0");
        assert_eq!(lib.rva_for_id(5), Some(0x2040));
        assert_eq!(lib.rva_for_id(99), None);
        assert_eq!(lib.ids_for_rva(0x2040), &[5, 6]);
        assert_eq!(lib.ids_for_rva(0xDEAD), &[] as &[u64]);

        let raw = lib.encode_v5_with_count(64).expect("encode_v5_with_count");
        assert_eq!(raw.len(), HEADER_V5_SIZE + 64 * 4);
        let parsed = AddrLib::parse(&raw).expect("parse v5");
        assert_eq!(parsed, lib);

        // JSON round-trip.
        let json = parsed.to_json_pretty().expect("AddrLib::to_json_pretty");
        assert_eq!(AddrLib::from_json(&json).expect("AddrLib::from_json"), lib);

        // Truncated header & truncated payload.
        assert!(matches!(AddrLib::parse(&raw[..3]), Err(AddrLibError::Truncated)));
        assert!(matches!(AddrLib::parse(&raw[..95]), Err(AddrLibError::Truncated)));
        assert!(matches!(
            AddrLib::parse(&raw[..raw.len() - 1]),
            Err(AddrLibError::Truncated)
        ));

        // Unsupported version word.
        let mut bad_ver = raw.clone();
        bad_ver[0..4].copy_from_slice(&3u32.to_le_bytes());
        assert!(matches!(
            AddrLib::parse(&bad_ver),
            Err(AddrLibError::UnsupportedVersion(3))
        ));

        // Invalid UTF-8 in module name.
        let mut bad_utf8 = raw.clone();
        bad_utf8[20] = 0xFF;
        bad_utf8[21] = 0xFE;
        assert!(matches!(
            AddrLib::parse(&bad_utf8),
            Err(AddrLibError::InvalidUtf8)
        ));

        // Invalid pointer_size, data_format, and negative offset_count.
        let mut bad_ptr = raw.clone();
        bad_ptr[84..88].copy_from_slice(&0i32.to_le_bytes());
        assert!(matches!(
            AddrLib::parse(&bad_ptr),
            Err(AddrLibError::InvalidFormat(_))
        ));

        let mut bad_df = raw.clone();
        bad_df[88..92].copy_from_slice(&1i32.to_le_bytes());
        assert!(matches!(
            AddrLib::parse(&bad_df),
            Err(AddrLibError::InvalidFormat(_))
        ));

        let mut bad_cnt = raw;
        bad_cnt[92..96].copy_from_slice(&(-4i32).to_le_bytes());
        assert!(matches!(
            AddrLib::parse(&bad_cnt),
            Err(AddrLibError::InvalidFormat(_))
        ));
    }

    #[test]
    fn v2_all_nibble_opcodes_scaled_and_unscaled_and_errors() {
        // Construct a raw v2 buffer exercising EVERY lo opcode (0..=7) and hi opcode (0..=7)
        // both unscaled (hi & 8 == 0) and pointer_size-scaled (hi & 8 != 0).
        let name = b"all_ops.exe";
        let ptr_sz = 8u32;
        let mut buf = Vec::new();
        buf.extend_from_slice(&FORMAT_V2.to_le_bytes());
        for v in [1u32, 14, 70, 0] {
            buf.extend_from_slice(&v.to_le_bytes());
        }
        buf.extend_from_slice(&(name.len() as u32).to_le_bytes());
        buf.extend_from_slice(name);
        buf.extend_from_slice(&ptr_sz.to_le_bytes());
        buf.extend_from_slice(&9u32.to_le_bytes()); // 9 records

        // Rec 0: lo=0 (u64 id = 0x10000), hi=0 (u64 off = 0x1000)
        buf.push(0x00);
        buf.extend_from_slice(&0x1_0000u64.to_le_bytes());
        buf.extend_from_slice(&0x1000u64.to_le_bytes());

        // Rec 1: lo=1 (prev+1 => 0x10001), hi=8|1 (scaled prev/8 + 1 => 0x1008)
        buf.push((0x09 << 4) | 0x01);

        // Rec 2: lo=2 (prev+u8(10) => 0x1000B), hi=8|2 (scaled +u8(4) => 0x1008 + 32 = 0x1028)
        buf.push((0x0A << 4) | 0x02);
        buf.push(10);
        buf.push(4);

        // Rec 3: lo=3 (prev-u8(5) => 0x10006), hi=8|3 (scaled -u8(2) => 0x1028 - 16 = 0x1018)
        buf.push((0x0B << 4) | 0x03);
        buf.push(5);
        buf.push(2);

        // Rec 4: lo=4 (prev+u16(0x0200) => 0x10206), hi=8|4 (scaled +u16(0x0100) => 0x1018 + 0x800 = 0x1818)
        buf.push((0x0C << 4) | 0x04);
        buf.extend_from_slice(&0x0200u16.to_le_bytes());
        buf.extend_from_slice(&0x0100u16.to_le_bytes());

        // Rec 5: lo=5 (prev-u16(0x0100) => 0x10106), hi=8|5 (scaled -u16(0x0080) => 0x1818 - 0x400 = 0x1418)
        buf.push((0x0D << 4) | 0x05);
        buf.extend_from_slice(&0x0100u16.to_le_bytes());
        buf.extend_from_slice(&0x0080u16.to_le_bytes());

        // Rec 6: lo=6 (u16 id = 500), hi=1 (unscaled prev+1 => 0x1419)
        buf.push((0x01 << 4) | 0x06);
        buf.extend_from_slice(&500u16.to_le_bytes());

        // Rec 7: lo=7 (u32 id = 0x0002_0000), hi=6 (unscaled u16 off = 0x3333)
        buf.push((0x06 << 4) | 0x07);
        buf.extend_from_slice(&0x0002_0000u32.to_le_bytes());
        buf.extend_from_slice(&0x3333u16.to_le_bytes());

        // Rec 8: lo=1 (prev+1 => 0x20001), hi=7 (unscaled u32 off = 0x0005_4321)
        buf.push((0x07 << 4) | 0x01);
        buf.extend_from_slice(&0x0005_4321u32.to_le_bytes());

        let lib = AddrLib::parse(&buf).expect("parse v2 all ops");
        assert_eq!(lib.format, AddrLibFormat::V2);
        assert_eq!(lib.module_name, "all_ops.exe");
        assert_eq!(lib.game_version, [1, 14, 70, 0]);
        assert_eq!(lib.pointer_size, 8);
        assert_eq!(lib.len(), 9);
        assert_eq!(lib.rva_for_id(0x1_0000), Some(0x1000));
        assert_eq!(lib.rva_for_id(0x1_0001), Some(0x1008));
        assert_eq!(lib.rva_for_id(0x1_000B), Some(0x1028));
        assert_eq!(lib.rva_for_id(0x1_0006), Some(0x1018));
        assert_eq!(lib.rva_for_id(0x1_0206), Some(0x1818));
        assert_eq!(lib.rva_for_id(0x1_0106), Some(0x1418));
        assert_eq!(lib.rva_for_id(500), Some(0x1419));
        assert_eq!(lib.rva_for_id(0x2_0000), Some(0x3333));
        assert_eq!(lib.rva_for_id(0x2_0001), Some(0x0005_4321));

        // Round-trip through encode_v2 -> parse!
        let reencoded = lib.encode_v2().expect("encode_v2");
        let reparsed = AddrLib::parse(&reencoded).expect("parse reencoded v2");
        assert_eq!(reparsed, lib);

        // Invalid lo nibble (>= 8) must fail cleanly.
        let mut bad_lo = Vec::new();
        bad_lo.extend_from_slice(&FORMAT_V2.to_le_bytes());
        bad_lo.extend_from_slice(&[0u8; 16]);
        bad_lo.extend_from_slice(&1u32.to_le_bytes());
        bad_lo.push(b'x');
        bad_lo.extend_from_slice(&8u32.to_le_bytes());
        bad_lo.extend_from_slice(&1u32.to_le_bytes());
        bad_lo.push(0x18); // lo = 8 (invalid)
        assert!(matches!(
            AddrLib::parse(&bad_lo),
            Err(AddrLibError::InvalidFormat(_))
        ));

        // Underflow on prev-u8 when prev==0 must fail cleanly without panicking.
        let mut bad_underflow = bad_lo.clone();
        *bad_underflow.last_mut().unwrap() = 0x13; // lo=3 (prev-u8), hi=1
        bad_underflow.push(1);
        assert!(matches!(
            AddrLib::parse(&bad_underflow),
            Err(AddrLibError::InvalidFormat(_))
        ));

        // Truncated record stream must return Truncated.
        assert!(matches!(
            AddrLib::parse(&buf[..buf.len() - 2]),
            Err(AddrLibError::Truncated)
        ));
    }

    #[test]
    fn contract_manifest_json_roundtrip_and_empty_cpp_header() {
        let manifest = ContractManifest {
            schema: CONTRACT_MANIFEST_SCHEMA.to_string(),
            name: "unit_test_suite".to_string(),
            module_name: Some("unit.dll".to_string()),
            functions: vec![FunctionContract {
                label: "clean_fn".to_string(),
                id: Some(1001),
                rva: None,
                require_function_entry: true,
                require_hook_strategy: Some(StrategyKind::InlineDetour5B),
                require_unique_sig: true,
                expected_vtable_class: None,
                expected_slot_index: None,
            }],
            classes: vec![],
        };
        let json = manifest.to_json_pretty().expect("serialize manifest");
        let parsed = ContractManifest::from_json(&json).expect("deserialize manifest");
        assert_eq!(parsed, manifest);

        // Invalid JSON produces ContractParse error.
        assert!(matches!(
            ContractManifest::from_json("{ not valid json"),
            Err(AddrLibError::ContractParse(_))
        ));

        // Empty manifest produces valid, clean-room C++17 header with zero `0x` hex leaks.
        let empty_manifest = ContractManifest {
            name: "empty_suite".into(),
            module_name: Some("empty.dll".into()),
            ..ContractManifest::default()
        };
        let empty_report = ContractReport {
            manifest_name: "empty_suite".into(),
            module_name: "empty.dll".into(),
            game_version: [1, 0, 0, 0],
            passed: true,
            total_contracts: 0,
            passed_contracts: 0,
            failed_contracts: 0,
            total_checks: 0,
            passed_checks: 0,
            failed_checks: 0,
            function_results: vec![],
            class_results: vec![],
        };
        let hdr = generate_cpp_guard_header(&empty_manifest, &empty_report, "my::guards::v1");
        assert!(hdr.contains("#pragma once"));
        assert!(hdr.contains("namespace my::guards::v1 {"));
        assert!(hdr.contains("std::array<FunctionContract, 0> kFunctionContracts{};"));
        assert!(hdr.contains("std::array<ClassContract, 0> kClassContracts{};"));
        assert!(!hdr.contains("0x") && !hdr.contains("0X"));
    }

    #[test]
    fn v1_format_parse_roundtrip() {
        let mut entries = BTreeMap::new();
        entries.insert(10u64, 0x1000u32);
        entries.insert(11u64, 0x1020u32);
        let lib_v2 = AddrLib::from_entries(
            AddrLibFormat::V2,
            [1, 5, 97, 0],
            "test_v1.dll",
            8,
            entries.clone(),
        );
        let mut raw_v1 = lib_v2.encode_v2().expect("encode v2 base");
        raw_v1[0..4].copy_from_slice(&FORMAT_V1.to_le_bytes());
        let parsed = AddrLib::parse(&raw_v1).expect("parse v1 header");
        assert_eq!(parsed.format, AddrLibFormat::V1);
        assert_eq!(parsed.format.as_u32(), FORMAT_V1);
        assert_eq!(parsed.format.to_string(), "v1");
        assert_eq!(parsed.id_to_rva, entries);
    }
}
