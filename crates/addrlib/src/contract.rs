//! Declarative fail-closed offline contract verifier and clean-room C++17 guard header generator.
//!
//! Contracts express structural invariants purely in terms of symbolic Address Library IDs,
//! RTTI class names, `BaseClassDescriptor` `mdisp` subobject offsets, 0-based vtable slot indices,
//! `this`-adjustor displacements, constructor `lea -> vtable` bindings, and `hookaudit` safety
//! strategies. Generated C++17 guard headers contain **zero raw RVAs, zero raw hex bytes, and
//! zero quoted assembly**.

use std::collections::hash_map::RandomState;
use std::fmt::{self, Write as _};
use std::fs;
use std::path::Path;

use graph::CallGraph;
use hashbrown::HashMap as FastMap;
use hookaudit::{audit_function, HookAuditReport, StrategyKind, Verdict};
use pe64::Pe64;
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::format::{AddrLib, AddrLibError};

/// Default schema identifier for [`ContractManifest`].
pub const CONTRACT_MANIFEST_SCHEMA: &str = "callscope.contract.v1";

fn default_contract_schema() -> String {
    CONTRACT_MANIFEST_SCHEMA.to_string()
}

const fn default_true() -> bool {
    true
}

/// Top-level JSON-deserializable declarative contract manifest specifying function-level and
/// class/RTTI/vtable-level invariants to verify statically offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractManifest {
    /// Schema tag (default: `"callscope.contract.v1"`).
    #[serde(default = "default_contract_schema")]
    pub schema: String,
    /// Human-readable contract suite name (e.g. `"fixture_v1_guards"`).
    #[serde(default)]
    pub name: String,
    /// Optional expected target module name (e.g. `"fixture_v1.dll"`).
    #[serde(default)]
    pub module_name: Option<String>,
    /// Function-level entry, hook-safety, signature, and vtable-membership contracts.
    #[serde(default)]
    pub functions: Vec<FunctionContract>,
    /// Class-level RTTI, vtable, subobject-offset, base-layout, pure-slot, and constructor contracts.
    #[serde(default)]
    pub classes: Vec<ClassContract>,
}

impl Default for ContractManifest {
    fn default() -> Self {
        Self {
            schema: default_contract_schema(),
            name: String::new(),
            module_name: None,
            functions: Vec::new(),
            classes: Vec::new(),
        }
    }
}

impl ContractManifest {
    /// Load and parse a [`ContractManifest`] JSON file from disk.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AddrLibError> {
        let text = fs::read_to_string(path)?;
        Self::from_json(&text)
    }

    /// Deserialize a [`ContractManifest`] from a JSON string.
    pub fn from_json(s: &str) -> Result<Self, AddrLibError> {
        serde_json::from_str(s).map_err(|e| AddrLibError::ContractParse(e.to_string()))
    }

    /// Serialize this manifest to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this manifest to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Declarative contract for a single function target (by Address Library ID and/or explicit RVA).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionContract {
    /// Clean-room symbolic name for this function contract (e.g. `"hook_clean_frame"`).
    pub label: String,
    /// Optional Address Library ID resolved through [`AddrLib`].
    #[serde(default)]
    pub id: Option<u64>,
    /// Optional explicit RVA (used when `id` is `None`, or cross-checked against `id` if both set).
    #[serde(default)]
    pub rva: Option<u32>,
    /// Require the resolved RVA to be an exact function entry (`.pdata` primary entry or inferred leaf).
    #[serde(default = "default_true")]
    pub require_function_entry: bool,
    /// Require `hookaudit::audit_function` to grade this strategy as [`Verdict::Safe`].
    #[serde(default)]
    pub require_hook_strategy: Option<StrategyKind>,
    /// Require `hookaudit` to produce a verified-unique byte signature (`is_unique && match_count == 1`).
    #[serde(default)]
    pub require_unique_sig: bool,
    /// Optional RTTI class name (demangled or mangled) expected to reference this function in a vtable.
    #[serde(default)]
    pub expected_vtable_class: Option<String>,
    /// Optional 0-based vtable slot index expected for this function.
    #[serde(default)]
    pub expected_slot_index: Option<usize>,
}

impl Default for FunctionContract {
    fn default() -> Self {
        Self {
            label: String::new(),
            id: None,
            rva: None,
            require_function_entry: true,
            require_hook_strategy: None,
            require_unique_sig: false,
            expected_vtable_class: None,
            expected_slot_index: None,
        }
    }
}

/// Declarative expectation for a single virtual method slot inside a [`ClassContract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotExpectation {
    /// 0-based virtual method slot index (`vtable[slot_index]`).
    pub slot_index: usize,
    /// Clean-room symbolic method label (e.g. `"compute"`, `"render"`).
    pub label: String,
    /// Optional Address Library ID expected to match the slot's raw or resolved function RVA.
    #[serde(default)]
    pub expected_id: Option<u64>,
    /// Optional pure-virtual expectation (`Some(true)` requires `_purecall` trap stub;
    /// `Some(false)` requires a concrete non-pure implementation).
    #[serde(default)]
    pub expect_pure_stub: Option<bool>,
    /// Optional signed MI `this`-pointer adjustor displacement (e.g. `Some(-16)`).
    #[serde(default)]
    pub expect_adjustor_delta: Option<i64>,
    /// Require the slot's function pointer and resolved target to be known function entries.
    #[serde(default = "default_true")]
    pub require_function_entry: bool,
    /// Optional primary-vtable slot index whose `resolved_target_rva` must equal this slot's
    /// `resolved_target_rva` (verifies secondary MI adjustor thunks still dispatch to the right primary method).
    #[serde(default)]
    pub expect_same_target_as_primary_slot: Option<usize>,
    /// Optional `hookaudit` strategy required to be [`Verdict::Safe`] on this slot's resolved target.
    #[serde(default)]
    pub require_hook_strategy: Option<StrategyKind>,
}

impl Default for SlotExpectation {
    fn default() -> Self {
        Self {
            slot_index: 0,
            label: String::new(),
            expected_id: None,
            expect_pure_stub: None,
            expect_adjustor_delta: None,
            require_function_entry: true,
            expect_same_target_as_primary_slot: None,
            require_hook_strategy: None,
        }
    }
}

/// Declarative RTTI class, vtable, subobject-offset, base-layout, pure-virtual, and constructor
/// contract verified against [`RttiIndex`], [`CallGraph`], and [`AddrLib`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassContract {
    /// Demangled (e.g. `"Derived"`) or raw mangled (e.g. `".?AVDerived@@"`) RTTI class name.
    pub class_name: String,
    /// Optional Address Library ID pointing to `vtable[0]`.
    #[serde(default)]
    pub vtable_id: Option<u64>,
    /// Optional explicit vtable RVA (used when `vtable_id` is `None`, or cross-checked against it).
    #[serde(default)]
    pub vtable_rva: Option<u32>,
    /// Expected subobject byte offset (`0` = primary vtable, `> 0` = secondary MI base vtable).
    #[serde(default)]
    pub subobject_offset: u32,
    /// Minimum number of virtual method slots required in this vtable.
    #[serde(default)]
    pub min_slots: usize,
    /// Expected `(base_class_name, mdisp)` entries in the class's `RTTIBaseClassArray`.
    #[serde(default)]
    pub expected_bases: Vec<(String, i32)>,
    /// 0-based slot indices required to point to a pure-virtual stub (`_purecall`).
    #[serde(default)]
    pub expected_pure_slots: Vec<usize>,
    /// Address Library IDs of functions required to be constructors installing this vtable via `lea -> vtable`.
    #[serde(default)]
    pub expected_ctor_ids: Vec<u64>,
    /// Detailed per-slot invariants (adjustor deltas, concrete vs pure, target matching, hook safety).
    #[serde(default)]
    pub slot_checks: Vec<SlotExpectation>,
}

/// Explicit fail-closed diagnostic refusal code produced by [`verify_contracts`] and mirrored
/// 1-to-1 in C++ headers emitted by [`generate_cpp_guard_header`].
#[repr(u32)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum RefuseStep {
    /// Check passed (no refusal).
    Ok = 0,
    /// Neither an Address Library ID nor an explicit RVA was supplied.
    MissingTargetSpecifier = 1,
    /// Required Address Library ID was absent from [`AddrLib`].
    IdNotFound = 2,
    /// Both `id` and explicit `rva` were provided, and they resolved to different RVAs.
    IdRvaMismatch = 3,
    /// Resolved target RVA is zero or outside `[0, pe.size_of_image)`.
    TargetOutOfImage = 4,
    /// Resolved target RVA lies in PE headers, unmapped gap, or a discardable section.
    InvalidSection = 5,
    /// Resolved target RVA is mid-function or not a known function entry.
    NotFunctionEntry = 6,
    /// Requested `hookaudit` strategy is [`Verdict::NotApplicable`].
    HookStrategyNotApplicable = 7,
    /// Requested `hookaudit` strategy returned [`Verdict::Caution`] (refused fail-closed).
    HookStrategyCaution = 8,
    /// Requested `hookaudit` strategy returned [`Verdict::Unsafe`].
    HookStrategyUnsafe = 9,
    /// Generated byte signature is not unique (`match_count != 1`).
    SignatureNotUnique = 10,
    /// Function does not appear in any vtable of the expected RTTI class.
    VtableMembershipMismatch = 11,
    /// Function appears in a vtable, but not at the expected 0-based slot index.
    VtableSlotIndexMismatch = 12,
    /// Expected RTTI class (`TypeDescriptor` / `ClassInfo`) was not found in [`RttiIndex`].
    RttiClassNotFound = 13,
    /// Expected vtable was not recovered at the resolved RVA or class.
    VtableNotFound = 14,
    /// Resolved vtable belongs to a different RTTI class than declared.
    VtableClassMismatch = 15,
    /// Vtable `subobject_offset` does not match `ClassContract::subobject_offset`.
    SubobjectOffsetMismatch = 16,
    /// Vtable slot count is strictly less than `ClassContract::min_slots`.
    InsufficientVtableSlots = 17,
    /// Expected `(base_class_name, mdisp)` entry was absent or had wrong `mdisp` in `RTTIBaseClassArray`.
    BaseClassLayoutMismatch = 18,
    /// Expected pure-virtual slot was out of range or did not target a pure-virtual stub.
    PureSlotMismatch = 19,
    /// Expected constructor ID is not a recognized constructor installing this vtable via `lea -> vtable`.
    ConstructorVtableMismatch = 20,
    /// Slot check `slot_index` is out of bounds for the recovered vtable.
    SlotOutOfBounds = 21,
    /// Slot check failed `expect_pure_stub` constraint.
    SlotPureMismatch = 22,
    /// Slot check failed `expect_adjustor_delta` constraint.
    SlotAdjustorMismatch = 23,
    /// Slot check failed `expect_same_target_as_primary_slot` constraint.
    SlotTargetMismatch = 24,
    /// Slot check failed `expected_id` target correspondence.
    SlotIdMismatch = 25,
    /// Slot check target RVA is not a valid function entry.
    SlotNotFunctionEntry = 26,
}

impl RefuseStep {
    /// Ordered list of every [`RefuseStep`] variant, in numeric code order.
    pub const ALL: &'static [RefuseStep] = &[
        RefuseStep::Ok,
        RefuseStep::MissingTargetSpecifier,
        RefuseStep::IdNotFound,
        RefuseStep::IdRvaMismatch,
        RefuseStep::TargetOutOfImage,
        RefuseStep::InvalidSection,
        RefuseStep::NotFunctionEntry,
        RefuseStep::HookStrategyNotApplicable,
        RefuseStep::HookStrategyCaution,
        RefuseStep::HookStrategyUnsafe,
        RefuseStep::SignatureNotUnique,
        RefuseStep::VtableMembershipMismatch,
        RefuseStep::VtableSlotIndexMismatch,
        RefuseStep::RttiClassNotFound,
        RefuseStep::VtableNotFound,
        RefuseStep::VtableClassMismatch,
        RefuseStep::SubobjectOffsetMismatch,
        RefuseStep::InsufficientVtableSlots,
        RefuseStep::BaseClassLayoutMismatch,
        RefuseStep::PureSlotMismatch,
        RefuseStep::ConstructorVtableMismatch,
        RefuseStep::SlotOutOfBounds,
        RefuseStep::SlotPureMismatch,
        RefuseStep::SlotAdjustorMismatch,
        RefuseStep::SlotTargetMismatch,
        RefuseStep::SlotIdMismatch,
        RefuseStep::SlotNotFunctionEntry,
    ];

    /// Numeric code for this refusal step.
    pub const fn code(self) -> u32 {
        self as u32
    }

    /// True iff this step is [`RefuseStep::Ok`].
    pub const fn is_ok(self) -> bool {
        matches!(self, RefuseStep::Ok)
    }

    /// Exact identifier name of this variant (used identically in Rust diagnostics and C++17 output).
    pub const fn variant_name(self) -> &'static str {
        match self {
            RefuseStep::Ok => "Ok",
            RefuseStep::MissingTargetSpecifier => "MissingTargetSpecifier",
            RefuseStep::IdNotFound => "IdNotFound",
            RefuseStep::IdRvaMismatch => "IdRvaMismatch",
            RefuseStep::TargetOutOfImage => "TargetOutOfImage",
            RefuseStep::InvalidSection => "InvalidSection",
            RefuseStep::NotFunctionEntry => "NotFunctionEntry",
            RefuseStep::HookStrategyNotApplicable => "HookStrategyNotApplicable",
            RefuseStep::HookStrategyCaution => "HookStrategyCaution",
            RefuseStep::HookStrategyUnsafe => "HookStrategyUnsafe",
            RefuseStep::SignatureNotUnique => "SignatureNotUnique",
            RefuseStep::VtableMembershipMismatch => "VtableMembershipMismatch",
            RefuseStep::VtableSlotIndexMismatch => "VtableSlotIndexMismatch",
            RefuseStep::RttiClassNotFound => "RttiClassNotFound",
            RefuseStep::VtableNotFound => "VtableNotFound",
            RefuseStep::VtableClassMismatch => "VtableClassMismatch",
            RefuseStep::SubobjectOffsetMismatch => "SubobjectOffsetMismatch",
            RefuseStep::InsufficientVtableSlots => "InsufficientVtableSlots",
            RefuseStep::BaseClassLayoutMismatch => "BaseClassLayoutMismatch",
            RefuseStep::PureSlotMismatch => "PureSlotMismatch",
            RefuseStep::ConstructorVtableMismatch => "ConstructorVtableMismatch",
            RefuseStep::SlotOutOfBounds => "SlotOutOfBounds",
            RefuseStep::SlotPureMismatch => "SlotPureMismatch",
            RefuseStep::SlotAdjustorMismatch => "SlotAdjustorMismatch",
            RefuseStep::SlotTargetMismatch => "SlotTargetMismatch",
            RefuseStep::SlotIdMismatch => "SlotIdMismatch",
            RefuseStep::SlotNotFunctionEntry => "SlotNotFunctionEntry",
        }
    }
}

impl fmt::Display for RefuseStep {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.variant_name())
    }
}

/// Outcome of a single atomic verification check inside a function or class contract.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractCheckResult {
    /// Machine-readable check identifier (e.g. `"id_resolve"`, `"hook_strategy"`, `"subobject_offset"`).
    pub check: String,
    /// True iff this check passed (`refuse_step == RefuseStep::Ok`).
    pub passed: bool,
    /// Explicit refusal code (`RefuseStep::Ok` on pass).
    pub refuse_step: RefuseStep,
    /// Human-readable offline diagnostic detail (never emitted into clean-room C++ headers).
    pub detail: String,
}

impl ContractCheckResult {
    fn pass(check: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            check: check.into(),
            passed: true,
            refuse_step: RefuseStep::Ok,
            detail: detail.into(),
        }
    }

    fn fail(
        check: impl Into<String>,
        refuse_step: RefuseStep,
        detail: impl Into<String>,
    ) -> Self {
        Self {
            check: check.into(),
            passed: false,
            refuse_step,
            detail: detail.into(),
        }
    }
}

/// Offline verification result for one [`FunctionContract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FunctionContractResult {
    pub label: String,
    pub id: Option<u64>,
    pub resolved_rva: Option<u32>,
    pub passed: bool,
    pub first_refusal: Option<RefuseStep>,
    pub checks: Vec<ContractCheckResult>,
    pub recommended_strategy: Option<StrategyKind>,
    pub requested_strategy_verdict: Option<Verdict>,
    pub signature_unique: Option<bool>,
}

/// Offline verification result for one [`ClassContract`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassContractResult {
    pub class_name: String,
    pub vtable_id: Option<u64>,
    pub resolved_vtable_rva: Option<u32>,
    pub subobject_offset: u32,
    pub slot_count: Option<usize>,
    pub passed: bool,
    pub first_refusal: Option<RefuseStep>,
    pub checks: Vec<ContractCheckResult>,
}

/// Complete offline verification report produced by [`verify_contracts`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractReport {
    pub manifest_name: String,
    pub module_name: String,
    pub game_version: [u32; 4],
    /// True iff EVERY function contract and EVERY class contract passed with zero refusals.
    pub passed: bool,
    pub total_contracts: usize,
    pub passed_contracts: usize,
    pub failed_contracts: usize,
    pub total_checks: usize,
    pub passed_checks: usize,
    pub failed_checks: usize,
    pub function_results: Vec<FunctionContractResult>,
    pub class_results: Vec<ClassContractResult>,
}

impl ContractReport {
    /// Collect all failed `(contract_label, refuse_step, detail)` triples across the report.
    pub fn all_refusals(&self) -> Vec<(String, RefuseStep, String)> {
        let mut out = Vec::new();
        for fr in &self.function_results {
            for chk in &fr.checks {
                if !chk.passed {
                    out.push((
                        format!("fn:{}:{}", fr.label, chk.check),
                        chk.refuse_step,
                        chk.detail.clone(),
                    ));
                }
            }
        }
        for cr in &self.class_results {
            for chk in &cr.checks {
                if !chk.passed {
                    out.push((
                        format!("class:{}[+{}]:{}", cr.class_name, cr.subobject_offset, chk.check),
                        chk.refuse_step,
                        chk.detail.clone(),
                    ));
                }
            }
        }
        out
    }

    /// Look up the verification result for a function contract by `label`.
    pub fn function_result(&self, label: &str) -> Option<&FunctionContractResult> {
        self.function_results.iter().find(|r| r.label == label)
    }

    /// Look up the verification result for a class contract by `(class_name, subobject_offset)`.
    pub fn class_result(
        &self,
        class_name: &str,
        subobject_offset: u32,
    ) -> Option<&ClassContractResult> {
        self.class_results
            .iter()
            .find(|r| r.class_name == class_name && r.subobject_offset == subobject_offset)
    }

    /// Serialize this report to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this report to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a contract report from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Statically verify every [`FunctionContract`] and [`ClassContract`] in `manifest` against
/// `pe`, `graph`, `rtti`, and `lib`, failing closed on any broken invariant.
pub fn verify_contracts(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    lib: &AddrLib,
    manifest: &ContractManifest,
) -> ContractReport {
    let mut audit_cache: FastMap<u32, HookAuditReport, RandomState> =
        FastMap::with_capacity_and_hasher(manifest.functions.len(), RandomState::new());

    let mut function_results = Vec::with_capacity(manifest.functions.len());
    for fc in &manifest.functions {
        function_results.push(verify_function_contract(
            pe,
            graph,
            rtti,
            lib,
            fc,
            &mut audit_cache,
        ));
    }

    let mut class_results = Vec::with_capacity(manifest.classes.len());
    for cc in &manifest.classes {
        class_results.push(verify_class_contract(
            pe,
            graph,
            rtti,
            lib,
            cc,
            &mut audit_cache,
        ));
    }

    let total_contracts = function_results.len() + class_results.len();
    let passed_contracts = function_results.iter().filter(|r| r.passed).count()
        + class_results.iter().filter(|r| r.passed).count();
    let failed_contracts = total_contracts - passed_contracts;

    let mut total_checks = 0usize;
    let mut passed_checks = 0usize;
    for fr in &function_results {
        total_checks += fr.checks.len();
        passed_checks += fr.checks.iter().filter(|c| c.passed).count();
    }
    for cr in &class_results {
        total_checks += cr.checks.len();
        passed_checks += cr.checks.iter().filter(|c| c.passed).count();
    }
    let failed_checks = total_checks - passed_checks;

    let module_name = manifest
        .module_name
        .clone()
        .unwrap_or_else(|| lib.module_name.clone());

    ContractReport {
        manifest_name: manifest.name.clone(),
        module_name,
        game_version: lib.game_version,
        passed: failed_contracts == 0 && failed_checks == 0,
        total_contracts,
        passed_contracts,
        failed_contracts,
        total_checks,
        passed_checks,
        failed_checks,
        function_results,
        class_results,
    }
}

fn verify_function_contract(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    lib: &AddrLib,
    fc: &FunctionContract,
    audit_cache: &mut FastMap<u32, HookAuditReport, RandomState>,
) -> FunctionContractResult {
    let mut checks = Vec::new();
    let mut recommended_strategy: Option<StrategyKind> = None;
    let mut requested_strategy_verdict: Option<Verdict> = None;
    let mut signature_unique: Option<bool> = None;

    // 1. Resolve target RVA from ID and/or explicit RVA.
    let rva = match (fc.id, fc.rva) {
        (Some(id), explicit) => match lib.rva_for_id(id) {
            None => {
                checks.push(ContractCheckResult::fail(
                    "id_resolve",
                    RefuseStep::IdNotFound,
                    format!("Address Library ID {id} not found"),
                ));
                return finalize_function_result(
                    fc,
                    None,
                    checks,
                    recommended_strategy,
                    requested_strategy_verdict,
                    signature_unique,
                );
            }
            Some(id_rva) => {
                if let Some(exp_rva) = explicit {
                    if id_rva != exp_rva {
                        checks.push(ContractCheckResult::fail(
                            "id_rva_match",
                            RefuseStep::IdRvaMismatch,
                            format!(
                                "ID {id} resolved to 0x{id_rva:x}, expected explicit RVA 0x{exp_rva:x}"
                            ),
                        ));
                        return finalize_function_result(
                            fc,
                            Some(id_rva),
                            checks,
                            recommended_strategy,
                            requested_strategy_verdict,
                            signature_unique,
                        );
                    }
                }
                checks.push(ContractCheckResult::pass(
                    "id_resolve",
                    format!("ID {id} resolved to 0x{id_rva:x}"),
                ));
                id_rva
            }
        },
        (None, Some(exp_rva)) => {
            checks.push(ContractCheckResult::pass(
                "target_resolve",
                format!("explicit target RVA 0x{exp_rva:x}"),
            ));
            exp_rva
        }
        (None, None) => {
            checks.push(ContractCheckResult::fail(
                "target_specifier",
                RefuseStep::MissingTargetSpecifier,
                "function contract specifies neither `id` nor `rva`",
            ));
            return finalize_function_result(
                fc,
                None,
                checks,
                recommended_strategy,
                requested_strategy_verdict,
                signature_unique,
            );
        }
    };

    // 2. Image & section bounds.
    if rva == 0 || !pe.contains_rva(rva) {
        checks.push(ContractCheckResult::fail(
            "image_bounds",
            RefuseStep::TargetOutOfImage,
            format!(
                "RVA 0x{rva:x} is outside image range [0x1, 0x{:x})",
                pe.size_of_image
            ),
        ));
        return finalize_function_result(
            fc,
            Some(rva),
            checks,
            recommended_strategy,
            requested_strategy_verdict,
            signature_unique,
        );
    }

    match pe.section_of_rva(rva) {
        Some(sec) if !sec.is_discardable() => {
            checks.push(ContractCheckResult::pass(
                "image_bounds",
                format!("RVA 0x{rva:x} lies in section `{}`", sec.name),
            ));
        }
        Some(sec) => {
            checks.push(ContractCheckResult::fail(
                "image_bounds",
                RefuseStep::InvalidSection,
                format!("RVA 0x{rva:x} lies in discardable section `{}`", sec.name),
            ));
            return finalize_function_result(
                fc,
                Some(rva),
                checks,
                recommended_strategy,
                requested_strategy_verdict,
                signature_unique,
            );
        }
        None => {
            checks.push(ContractCheckResult::fail(
                "image_bounds",
                RefuseStep::InvalidSection,
                format!("RVA 0x{rva:x} does not fall within any mapped PE section"),
            ));
            return finalize_function_result(
                fc,
                Some(rva),
                checks,
                recommended_strategy,
                requested_strategy_verdict,
                signature_unique,
            );
        }
    }

    // 3. Exact function entry check (`.pdata` primary entry or inferred leaf).
    if fc.require_function_entry {
        if let Some(gf) = graph.func(rva) {
            let kind_str = if gf.is_leaf_inferred {
                "inferred leaf function entry"
            } else {
                ".pdata primary function entry"
            };
            checks.push(ContractCheckResult::pass(
                "function_entry",
                format!("0x{rva:x} is a verified {kind_str}"),
            ));
        } else if pe.func_by_primary(rva).is_some() {
            checks.push(ContractCheckResult::pass(
                "function_entry",
                format!("0x{rva:x} is a verified .pdata primary function entry"),
            ));
        } else if let Some(owner) = graph.func_containing(rva) {
            checks.push(ContractCheckResult::fail(
                "function_entry",
                RefuseStep::NotFunctionEntry,
                format!(
                    "0x{rva:x} lands mid-function inside 0x{:x} (+0x{:x})",
                    owner.primary_rva,
                    rva.saturating_sub(owner.primary_rva)
                ),
            ));
        } else {
            checks.push(ContractCheckResult::fail(
                "function_entry",
                RefuseStep::NotFunctionEntry,
                format!("0x{rva:x} is not a known function entry in .pdata or CallGraph"),
            ));
        }
    }

    // 4. Hook safety strategy & unique byte signature checks via `hookaudit`.
    if fc.require_hook_strategy.is_some() || fc.require_unique_sig {
        let audit = audit_cache
            .entry(rva)
            .or_insert_with(|| audit_function(pe, graph, rtti, rva));
        recommended_strategy = audit.recommended_strategy;

        if let Some(req_strat) = fc.require_hook_strategy {
            let (check_res, verdict) = evaluate_strategy_verdict("hook_strategy", audit, req_strat);
            requested_strategy_verdict = Some(verdict);
            checks.push(check_res);
        }

        if fc.require_unique_sig {
            match &audit.signature {
                Some(sig) if sig.is_unique && sig.match_count == 1 => {
                    signature_unique = Some(true);
                    checks.push(ContractCheckResult::pass(
                        "unique_sig",
                        format!(
                            "verified unique masked signature ({} bytes, {} solid)",
                            sig.byte_len, sig.solid_bytes
                        ),
                    ));
                }
                Some(sig) => {
                    signature_unique = Some(false);
                    checks.push(ContractCheckResult::fail(
                        "unique_sig",
                        RefuseStep::SignatureNotUnique,
                        format!(
                            "signature is not unique (match_count={}, {} bytes)",
                            sig.match_count, sig.byte_len
                        ),
                    ));
                }
                None => {
                    signature_unique = Some(false);
                    checks.push(ContractCheckResult::fail(
                        "unique_sig",
                        RefuseStep::SignatureNotUnique,
                        "no executable byte signature could be generated for target",
                    ));
                }
            }
        }
    }

    // 5. Vtable class membership & 0-based slot index checks.
    if fc.expected_vtable_class.is_some() || fc.expected_slot_index.is_some() {
        let slot_refs = rtti.vtables_containing_func(rva);
        let matching_class_refs: Vec<_> = match &fc.expected_vtable_class {
            Some(cls_name) => slot_refs
                .iter()
                .filter(|r| r.class_name == *cls_name || r.mangled_class_name == *cls_name)
                .collect(),
            None => slot_refs.iter().collect(),
        };

        if let Some(cls_name) = &fc.expected_vtable_class {
            if matching_class_refs.is_empty() {
                checks.push(ContractCheckResult::fail(
                    "vtable_membership",
                    RefuseStep::VtableMembershipMismatch,
                    format!(
                        "function 0x{rva:x} not found in any vtable of class `{cls_name}`"
                    ),
                ));
            } else {
                checks.push(ContractCheckResult::pass(
                    "vtable_membership",
                    format!(
                        "function 0x{rva:x} present in {} vtable slot(s) of class `{cls_name}`",
                        matching_class_refs.len()
                    ),
                ));
            }
        } else if matching_class_refs.is_empty() {
            checks.push(ContractCheckResult::fail(
                "vtable_membership",
                RefuseStep::VtableMembershipMismatch,
                format!("function 0x{rva:x} does not appear in any recovered RTTI vtable"),
            ));
        }

        if let Some(exp_slot) = fc.expected_slot_index {
            if !matching_class_refs.is_empty() {
                if let Some(hit) = matching_class_refs
                    .iter()
                    .find(|r| r.slot_index == exp_slot)
                {
                    checks.push(ContractCheckResult::pass(
                        "vtable_slot_index",
                        format!(
                            "matched slot {} in {} (subobject_offset={})",
                            hit.slot_index, hit.class_name, hit.subobject_offset
                        ),
                    ));
                } else {
                    let actual: Vec<String> = matching_class_refs
                        .iter()
                        .map(|r| {
                            format!(
                                "{}[+{}]:slot {}",
                                r.class_name, r.subobject_offset, r.slot_index
                            )
                        })
                        .collect();
                    checks.push(ContractCheckResult::fail(
                        "vtable_slot_index",
                        RefuseStep::VtableSlotIndexMismatch,
                        format!(
                            "expected slot {exp_slot}, found only [{}]",
                            actual.join(", ")
                        ),
                    ));
                }
            }
        }
    }

    finalize_function_result(
        fc,
        Some(rva),
        checks,
        recommended_strategy,
        requested_strategy_verdict,
        signature_unique,
    )
}

fn finalize_function_result(
    fc: &FunctionContract,
    resolved_rva: Option<u32>,
    checks: Vec<ContractCheckResult>,
    recommended_strategy: Option<StrategyKind>,
    requested_strategy_verdict: Option<Verdict>,
    signature_unique: Option<bool>,
) -> FunctionContractResult {
    let first_refusal = checks.iter().find(|c| !c.passed).map(|c| c.refuse_step);
    FunctionContractResult {
        label: fc.label.clone(),
        id: fc.id,
        resolved_rva,
        passed: first_refusal.is_none(),
        first_refusal,
        checks,
        recommended_strategy,
        requested_strategy_verdict,
        signature_unique,
    }
}

fn verify_class_contract(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    lib: &AddrLib,
    cc: &ClassContract,
    audit_cache: &mut FastMap<u32, HookAuditReport, RandomState>,
) -> ClassContractResult {
    let mut checks = Vec::new();
    let mut resolved_vtable_rva: Option<u32> = None;
    let mut slot_count: Option<usize> = None;

    // 1. Resolve RTTI `ClassInfo` (`TypeDescriptor`).
    let Some(cls) = rtti.class_by_name(&cc.class_name) else {
        checks.push(ContractCheckResult::fail(
            "rtti_class",
            RefuseStep::RttiClassNotFound,
            format!("RTTI class `{}` not found in RttiIndex", cc.class_name),
        ));
        return finalize_class_result(cc, resolved_vtable_rva, slot_count, checks);
    };
    checks.push(ContractCheckResult::pass(
        "rtti_class",
        format!(
            "found RTTI class `{}` ({}) at TypeDescriptor 0x{:x}",
            cls.demangled_name, cls.mangled_name, cls.type_descriptor_rva
        ),
    ));

    // 2. Resolve vtable RVA (from `vtable_id` / `vtable_rva`, or by `(cls, subobject_offset)`).
    let explicit_vt_rva = match (cc.vtable_id, cc.vtable_rva) {
        (Some(vid), explicit) => match lib.rva_for_id(vid) {
            None => {
                checks.push(ContractCheckResult::fail(
                    "vtable_id_resolve",
                    RefuseStep::IdNotFound,
                    format!("vtable Address Library ID {vid} not found"),
                ));
                return finalize_class_result(cc, resolved_vtable_rva, slot_count, checks);
            }
            Some(id_rva) => {
                if let Some(exp_rva) = explicit {
                    if id_rva != exp_rva {
                        checks.push(ContractCheckResult::fail(
                            "vtable_id_rva_match",
                            RefuseStep::IdRvaMismatch,
                            format!(
                                "vtable ID {vid} resolved to 0x{id_rva:x}, expected explicit RVA 0x{exp_rva:x}"
                            ),
                        ));
                        return finalize_class_result(
                            cc,
                            Some(id_rva),
                            slot_count,
                            checks,
                        );
                    }
                }
                checks.push(ContractCheckResult::pass(
                    "vtable_id_resolve",
                    format!("vtable ID {vid} resolved to 0x{id_rva:x}"),
                ));
                Some(id_rva)
            }
        },
        (None, Some(exp_rva)) => Some(exp_rva),
        (None, None) => None,
    };

    let vt = if let Some(vt_rva) = explicit_vt_rva {
        resolved_vtable_rva = Some(vt_rva);
        if vt_rva == 0 || !pe.contains_rva(vt_rva) {
            checks.push(ContractCheckResult::fail(
                "vtable_bounds",
                RefuseStep::TargetOutOfImage,
                format!(
                    "vtable RVA 0x{vt_rva:x} is outside image range [0x1, 0x{:x})",
                    pe.size_of_image
                ),
            ));
            return finalize_class_result(cc, resolved_vtable_rva, slot_count, checks);
        }
        let Some(vt) = rtti.vtable_at(vt_rva) else {
            checks.push(ContractCheckResult::fail(
                "vtable_lookup",
                RefuseStep::VtableNotFound,
                format!("no RTTI vtable recovered at RVA 0x{vt_rva:x}"),
            ));
            return finalize_class_result(cc, resolved_vtable_rva, slot_count, checks);
        };
        if vt.class_name != cls.demangled_name && vt.mangled_class_name != cls.mangled_name {
            checks.push(ContractCheckResult::fail(
                "vtable_class",
                RefuseStep::VtableClassMismatch,
                format!(
                    "vtable at 0x{vt_rva:x} belongs to `{}`, expected `{}`",
                    vt.class_name, cls.demangled_name
                ),
            ));
            return finalize_class_result(cc, resolved_vtable_rva, Some(vt.len()), checks);
        }
        if vt.subobject_offset != cc.subobject_offset {
            checks.push(ContractCheckResult::fail(
                "subobject_offset",
                RefuseStep::SubobjectOffsetMismatch,
                format!(
                    "vtable at 0x{vt_rva:x} has subobject_offset {}, expected {}",
                    vt.subobject_offset, cc.subobject_offset
                ),
            ));
        } else {
            checks.push(ContractCheckResult::pass(
                "subobject_offset",
                format!(
                    "vtable 0x{vt_rva:x} matches `{}` at subobject_offset {}",
                    cls.demangled_name, vt.subobject_offset
                ),
            ));
        }
        vt
    } else if let Some(vt) = cls.vtable_at_offset(cc.subobject_offset) {
        resolved_vtable_rva = Some(vt.vtable_rva);
        checks.push(ContractCheckResult::pass(
            "subobject_offset",
            format!(
                "found `{}` vtable at subobject_offset {} (0x{:x})",
                cls.demangled_name, vt.subobject_offset, vt.vtable_rva
            ),
        ));
        vt
    } else if !cls.vtables.is_empty() {
        let available: Vec<u32> = cls.vtables.iter().map(|v| v.subobject_offset).collect();
        checks.push(ContractCheckResult::fail(
            "subobject_offset",
            RefuseStep::SubobjectOffsetMismatch,
            format!(
                "class `{}` has no vtable at subobject_offset {} (available offsets: {:?})",
                cls.demangled_name, cc.subobject_offset, available
            ),
        ));
        return finalize_class_result(cc, resolved_vtable_rva, slot_count, checks);
    } else {
        checks.push(ContractCheckResult::fail(
            "vtable_lookup",
            RefuseStep::VtableNotFound,
            format!("class `{}` has no recovered vtables", cls.demangled_name),
        ));
        return finalize_class_result(cc, resolved_vtable_rva, slot_count, checks);
    };

    slot_count = Some(vt.len());

    // 3. Minimum vtable slot count check.
    if vt.len() < cc.min_slots {
        checks.push(ContractCheckResult::fail(
            "min_slots",
            RefuseStep::InsufficientVtableSlots,
            format!(
                "vtable has {} slot(s), contract requires at least {}",
                vt.len(),
                cc.min_slots
            ),
        ));
    } else {
        checks.push(ContractCheckResult::pass(
            "min_slots",
            format!("vtable has {} slot(s) (>= {})", vt.len(), cc.min_slots),
        ));
    }

    // 4. `RTTIBaseClassDescriptor` base-class + `mdisp` layout checks.
    for (base_name, expected_mdisp) in &cc.expected_bases {
        let matched = cls.bases.iter().any(|b| {
            (b.demangled_name == *base_name || b.mangled_name == *base_name)
                && b.pmd.mdisp == *expected_mdisp
        });
        if matched {
            checks.push(ContractCheckResult::pass(
                format!("base_layout:{base_name}"),
                format!("base `{base_name}` verified at mdisp={expected_mdisp}"),
            ));
        } else {
            let actual: Vec<String> = cls
                .bases
                .iter()
                .map(|b| format!("{}@{}", b.demangled_name, b.pmd.mdisp))
                .collect();
            checks.push(ContractCheckResult::fail(
                format!("base_layout:{base_name}"),
                RefuseStep::BaseClassLayoutMismatch,
                format!(
                    "expected base `{base_name}` at mdisp={expected_mdisp}; recovered bases: [{}]",
                    actual.join(", ")
                ),
            ));
        }
    }

    // 5. Expected pure-virtual stub slots.
    for &slot_idx in &cc.expected_pure_slots {
        match vt.slot(slot_idx) {
            Some(slot) if slot.is_pure_stub => {
                checks.push(ContractCheckResult::pass(
                    format!("pure_slot:{slot_idx}"),
                    format!("slot {slot_idx} verified as pure-virtual stub"),
                ));
            }
            Some(_) => {
                checks.push(ContractCheckResult::fail(
                    format!("pure_slot:{slot_idx}"),
                    RefuseStep::PureSlotMismatch,
                    format!("slot {slot_idx} is concrete, expected pure-virtual stub"),
                ));
            }
            None => {
                checks.push(ContractCheckResult::fail(
                    format!("pure_slot:{slot_idx}"),
                    RefuseStep::PureSlotMismatch,
                    format!(
                        "expected pure slot {slot_idx} is out of bounds (vtable len={})",
                        vt.len()
                    ),
                ));
            }
        }
    }

    // 6. Constructor `lea -> vtable` verification for every expected constructor ID.
    for &ctor_id in &cc.expected_ctor_ids {
        let Some(ctor_rva) = lib.rva_for_id(ctor_id) else {
            checks.push(ContractCheckResult::fail(
                format!("ctor:{ctor_id}"),
                RefuseStep::IdNotFound,
                format!("constructor Address Library ID {ctor_id} not found"),
            ));
            continue;
        };
        let is_func = graph.func(ctor_rva).is_some() || pe.func_by_primary(ctor_rva).is_some();
        let has_lea_to_vt = graph
            .xrefs_from(ctor_rva)
            .iter()
            .any(|x| x.is_lea && x.target_rva == vt.vtable_rva);
        let is_rtti_ctor = cls.ctors.contains(&ctor_rva);

        if is_func && has_lea_to_vt && is_rtti_ctor {
            checks.push(ContractCheckResult::pass(
                format!("ctor:{ctor_id}"),
                format!(
                    "constructor ID {ctor_id} (0x{ctor_rva:x}) verified as `{}` ctor with lea -> vtable 0x{:x}",
                    cls.demangled_name, vt.vtable_rva
                ),
            ));
        } else {
            checks.push(ContractCheckResult::fail(
                format!("ctor:{ctor_id}"),
                RefuseStep::ConstructorVtableMismatch,
                format!(
                    "ID {ctor_id} (0x{ctor_rva:x}) failed ctor verification for `{}` (is_func={is_func}, lea_to_vtable={has_lea_to_vt}, rtti_ctor={is_rtti_ctor})",
                    cls.demangled_name
                ),
            ));
        }
    }

    // 7. Per-slot expectations (function entry, ID match, pure stub, adjustor delta, primary target match, hook strategy).
    for sc in &cc.slot_checks {
        let prefix = format!("slot[{}]:{}", sc.slot_index, sc.label);
        let Some(slot) = vt.slot(sc.slot_index) else {
            checks.push(ContractCheckResult::fail(
                prefix,
                RefuseStep::SlotOutOfBounds,
                format!(
                    "slot {} is out of bounds for `{}` vtable (len={})",
                    sc.slot_index,
                    cls.demangled_name,
                    vt.len()
                ),
            ));
            continue;
        };

        let mut slot_failed = false;

        if sc.require_function_entry {
            let raw_ok =
                graph.func(slot.func_rva).is_some() || pe.func_by_primary(slot.func_rva).is_some();
            let resolved_ok = graph.func(slot.resolved_target_rva).is_some()
                || pe.func_by_primary(slot.resolved_target_rva).is_some();
            if !raw_ok || !resolved_ok {
                slot_failed = true;
                checks.push(ContractCheckResult::fail(
                    format!("{prefix}:entry"),
                    RefuseStep::SlotNotFunctionEntry,
                    format!(
                        "slot {} target (raw=0x{:x}, resolved=0x{:x}) is not a valid function entry",
                        sc.slot_index, slot.func_rva, slot.resolved_target_rva
                    ),
                ));
            }
        }

        if let Some(exp_id) = sc.expected_id {
            match lib.rva_for_id(exp_id) {
                None => {
                    slot_failed = true;
                    checks.push(ContractCheckResult::fail(
                        format!("{prefix}:id"),
                        RefuseStep::IdNotFound,
                        format!("expected slot ID {exp_id} not found in AddrLib"),
                    ));
                }
                Some(id_rva) => {
                    if id_rva != slot.func_rva && id_rva != slot.resolved_target_rva {
                        slot_failed = true;
                        checks.push(ContractCheckResult::fail(
                            format!("{prefix}:id"),
                            RefuseStep::SlotIdMismatch,
                            format!(
                                "slot {} (raw=0x{:x}, resolved=0x{:x}) does not match ID {exp_id} (0x{id_rva:x})",
                                sc.slot_index, slot.func_rva, slot.resolved_target_rva
                            ),
                        ));
                    }
                }
            }
        }

        if let Some(exp_pure) = sc.expect_pure_stub {
            if slot.is_pure_stub != exp_pure {
                slot_failed = true;
                checks.push(ContractCheckResult::fail(
                    format!("{prefix}:pure"),
                    RefuseStep::SlotPureMismatch,
                    format!(
                        "slot {} is_pure_stub={}, expected {}",
                        sc.slot_index, slot.is_pure_stub, exp_pure
                    ),
                ));
            }
        }

        if let Some(exp_delta) = sc.expect_adjustor_delta {
            if slot.adjustor_delta.unwrap_or(0) != exp_delta {
                slot_failed = true;
                checks.push(ContractCheckResult::fail(
                    format!("{prefix}:adjustor"),
                    RefuseStep::SlotAdjustorMismatch,
                    format!(
                        "slot {} adjustor_delta={:?}, expected Some({exp_delta})",
                        sc.slot_index, slot.adjustor_delta
                    ),
                ));
            }
        }

        if let Some(prim_slot_idx) = sc.expect_same_target_as_primary_slot {
            let primary_target = cls
                .primary_vtable()
                .and_then(|pv| pv.slot(prim_slot_idx))
                .map(|ps| ps.resolved_target_rva);
            if primary_target != Some(slot.resolved_target_rva) {
                slot_failed = true;
                checks.push(ContractCheckResult::fail(
                    format!("{prefix}:primary_target"),
                    RefuseStep::SlotTargetMismatch,
                    format!(
                        "slot {} resolved target 0x{:x} does not match primary slot {} ({:?})",
                        sc.slot_index, slot.resolved_target_rva, prim_slot_idx, primary_target
                    ),
                ));
            }
        }

        if let Some(req_strat) = sc.require_hook_strategy {
            let audit = audit_cache
                .entry(slot.resolved_target_rva)
                .or_insert_with(|| audit_function(pe, graph, rtti, slot.resolved_target_rva));
            let (chk, _) = evaluate_strategy_verdict(&format!("{prefix}:hook"), audit, req_strat);
            if !chk.passed {
                slot_failed = true;
            }
            checks.push(chk);
        }

        if !slot_failed {
            checks.push(ContractCheckResult::pass(
                prefix,
                format!(
                    "slot {} (`{}`) verified (pure={}, adjustor={:?})",
                    sc.slot_index, sc.label, slot.is_pure_stub, slot.adjustor_delta
                ),
            ));
        }
    }

    finalize_class_result(cc, resolved_vtable_rva, slot_count, checks)
}

fn finalize_class_result(
    cc: &ClassContract,
    resolved_vtable_rva: Option<u32>,
    slot_count: Option<usize>,
    checks: Vec<ContractCheckResult>,
) -> ClassContractResult {
    let first_refusal = checks.iter().find(|c| !c.passed).map(|c| c.refuse_step);
    ClassContractResult {
        class_name: cc.class_name.clone(),
        vtable_id: cc.vtable_id,
        resolved_vtable_rva,
        subobject_offset: cc.subobject_offset,
        slot_count,
        passed: first_refusal.is_none(),
        first_refusal,
        checks,
    }
}

fn evaluate_strategy_verdict(
    check_name: &str,
    audit: &HookAuditReport,
    req_strat: StrategyKind,
) -> (ContractCheckResult, Verdict) {
    match audit.strategy(req_strat) {
        Some(assess) => match assess.verdict {
            Verdict::Safe => (
                ContractCheckResult::pass(
                    check_name,
                    format!("strategy {:?} verified Safe (rank {})", req_strat, assess.rank),
                ),
                Verdict::Safe,
            ),
            Verdict::Caution => (
                ContractCheckResult::fail(
                    check_name,
                    RefuseStep::HookStrategyCaution,
                    format!(
                        "strategy {:?} returned Caution (refused fail-closed): {}",
                        req_strat, assess.summary
                    ),
                ),
                Verdict::Caution,
            ),
            Verdict::Unsafe => (
                ContractCheckResult::fail(
                    check_name,
                    RefuseStep::HookStrategyUnsafe,
                    format!(
                        "strategy {:?} returned Unsafe: {}",
                        req_strat, assess.summary
                    ),
                ),
                Verdict::Unsafe,
            ),
            Verdict::NotApplicable => (
                ContractCheckResult::fail(
                    check_name,
                    RefuseStep::HookStrategyNotApplicable,
                    format!(
                        "strategy {:?} is NotApplicable: {}",
                        req_strat, assess.summary
                    ),
                ),
                Verdict::NotApplicable,
            ),
        },
        None => (
            ContractCheckResult::fail(
                check_name,
                RefuseStep::HookStrategyNotApplicable,
                format!("strategy {:?} absent from hook audit report", req_strat),
            ),
            Verdict::NotApplicable,
        ),
    }
}

/// Emit a clean-room, self-contained C++17 guard header encoding `manifest` and its offline
/// `report` verification status as `constexpr` contract tables.
///
/// **Clean-room invariant (D-PIP-34):** the generated header contains ONLY symbolic Address
/// Library IDs, 0-based vtable slot indices, `mdisp` subobject offsets, signed adjustor deltas,
/// class/method labels, and [`RefuseStep`] codes — **zero raw RVAs, zero raw hex bytes, and zero
/// quoted assembly**.
pub fn generate_cpp_guard_header(
    manifest: &ContractManifest,
    report: &ContractReport,
    namespace: &str,
) -> String {
    let ns = sanitize_cpp_namespace(namespace);
    let manifest_name = if manifest.name.is_empty() {
        report.manifest_name.as_str()
    } else {
        manifest.name.as_str()
    };
    let module_name = manifest
        .module_name
        .as_deref()
        .unwrap_or(report.module_name.as_str());

    // Flatten variable-length per-class sub-tables into contiguous `constexpr` arrays.
    let mut flat_bases: Vec<(&str, i32)> = Vec::new();
    let mut flat_pure_slots: Vec<usize> = Vec::new();
    let mut flat_ctor_ids: Vec<u64> = Vec::new();
    let mut flat_slot_checks: Vec<(&str, u32, &SlotExpectation)> = Vec::new();

    struct ClassRanges {
        base_begin: usize,
        base_count: usize,
        pure_begin: usize,
        pure_count: usize,
        ctor_begin: usize,
        ctor_count: usize,
        slot_begin: usize,
        slot_count: usize,
    }

    let mut class_ranges = Vec::with_capacity(manifest.classes.len());
    for cc in &manifest.classes {
        let base_begin = flat_bases.len();
        for (bname, mdisp) in &cc.expected_bases {
            flat_bases.push((bname.as_str(), *mdisp));
        }
        let base_count = flat_bases.len() - base_begin;

        let pure_begin = flat_pure_slots.len();
        flat_pure_slots.extend_from_slice(&cc.expected_pure_slots);
        let pure_count = flat_pure_slots.len() - pure_begin;

        let ctor_begin = flat_ctor_ids.len();
        flat_ctor_ids.extend_from_slice(&cc.expected_ctor_ids);
        let ctor_count = flat_ctor_ids.len() - ctor_begin;

        let slot_begin = flat_slot_checks.len();
        for sc in &cc.slot_checks {
            flat_slot_checks.push((cc.class_name.as_str(), cc.subobject_offset, sc));
        }
        let slot_count = flat_slot_checks.len() - slot_begin;

        class_ranges.push(ClassRanges {
            base_begin,
            base_count,
            pure_begin,
            pure_count,
            ctor_begin,
            ctor_count,
            slot_begin,
            slot_count,
        });
    }

    let mut out = String::with_capacity(4096);
    writeln!(out, "// Generated by callscope::addrlib — clean-room C++17 contract guard header.").unwrap();
    writeln!(
        out,
        "// Manifest: {} | Module: {} | Version: {}.{}.{}.{}",
        sanitize_comment(manifest_name),
        sanitize_comment(module_name),
        report.game_version[0],
        report.game_version[1],
        report.game_version[2],
        report.game_version[3],
    )
    .unwrap();
    writeln!(
        out,
        "// Offline verification: {} ({}/{} contracts passed, {}/{} checks passed).",
        if report.passed { "PASSED" } else { "REFUSED" },
        report.passed_contracts,
        report.total_contracts,
        report.passed_checks,
        report.total_checks,
    )
    .unwrap();
    writeln!(
        out,
        "// Symbolic IDs, slot indices, and class names only (no raw RVAs, bytes, or assembly)."
    )
    .unwrap();
    writeln!(out, "#pragma once").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "#include <array>").unwrap();
    writeln!(out, "#include <cstddef>").unwrap();
    writeln!(out, "#include <cstdint>").unwrap();
    writeln!(out, "#include <string_view>").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "namespace {ns} {{").unwrap();
    writeln!(out).unwrap();

    // RefuseStep enum + name helper
    writeln!(out, "enum class RefuseStep : std::uint32_t {{").unwrap();
    for step in RefuseStep::ALL {
        writeln!(out, "    {} = {}U,", step.variant_name(), step.code()).unwrap();
    }
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    writeln!(
        out,
        "constexpr std::string_view RefuseStepName(RefuseStep step) noexcept {{"
    )
    .unwrap();
    writeln!(out, "    switch (step) {{").unwrap();
    for step in RefuseStep::ALL {
        writeln!(
            out,
            "    case RefuseStep::{0}: return \"{0}\";",
            step.variant_name()
        )
        .unwrap();
    }
    writeln!(out, "    }}").unwrap();
    writeln!(out, "    return \"Unknown\";").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    // HookStrategy enum
    writeln!(out, "enum class HookStrategy : std::uint8_t {{").unwrap();
    writeln!(out, "    None = 0U,").unwrap();
    writeln!(out, "    IatHook = 1U,").unwrap();
    writeln!(out, "    VtableSwap = 2U,").unwrap();
    writeln!(out, "    CallsitePatch = 3U,").unwrap();
    writeln!(out, "    InlineDetour5B = 4U,").unwrap();
    writeln!(out, "    InlineDetour14B = 5U,").unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    // Clean-room descriptor structs
    writeln!(out, "struct BaseLayoutContract {{").unwrap();
    writeln!(out, "    std::string_view base_name;").unwrap();
    writeln!(out, "    std::int32_t expected_mdisp;").unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "struct VtableSlotContract {{").unwrap();
    writeln!(out, "    std::string_view class_name;").unwrap();
    writeln!(out, "    std::uint32_t subobject_offset;").unwrap();
    writeln!(out, "    std::size_t slot_index;").unwrap();
    writeln!(out, "    std::string_view label;").unwrap();
    writeln!(out, "    std::uint64_t expected_id;").unwrap();
    writeln!(out, "    bool has_expected_id;").unwrap();
    writeln!(out, "    bool check_pure_stub;").unwrap();
    writeln!(out, "    bool expect_pure_stub;").unwrap();
    writeln!(out, "    bool check_adjustor_delta;").unwrap();
    writeln!(out, "    std::int64_t expected_adjustor_delta;").unwrap();
    writeln!(out, "    bool check_primary_slot_match;").unwrap();
    writeln!(out, "    std::size_t expected_primary_slot;").unwrap();
    writeln!(out, "    bool require_function_entry;").unwrap();
    writeln!(out, "    HookStrategy required_strategy;").unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "struct FunctionContract {{").unwrap();
    writeln!(out, "    std::string_view label;").unwrap();
    writeln!(out, "    std::uint64_t id;").unwrap();
    writeln!(out, "    bool has_id;").unwrap();
    writeln!(out, "    bool require_function_entry;").unwrap();
    writeln!(out, "    HookStrategy required_strategy;").unwrap();
    writeln!(out, "    bool require_unique_sig;").unwrap();
    writeln!(out, "    std::string_view expected_vtable_class;").unwrap();
    writeln!(out, "    bool has_expected_slot_index;").unwrap();
    writeln!(out, "    std::size_t expected_slot_index;").unwrap();
    writeln!(out, "    bool offline_verified;").unwrap();
    writeln!(out, "    RefuseStep offline_refusal;").unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "struct ClassContract {{").unwrap();
    writeln!(out, "    std::string_view class_name;").unwrap();
    writeln!(out, "    std::uint64_t vtable_id;").unwrap();
    writeln!(out, "    bool has_vtable_id;").unwrap();
    writeln!(out, "    std::uint32_t subobject_offset;").unwrap();
    writeln!(out, "    std::size_t min_slots;").unwrap();
    writeln!(out, "    std::size_t base_begin;").unwrap();
    writeln!(out, "    std::size_t base_count;").unwrap();
    writeln!(out, "    std::size_t pure_slot_begin;").unwrap();
    writeln!(out, "    std::size_t pure_slot_count;").unwrap();
    writeln!(out, "    std::size_t ctor_id_begin;").unwrap();
    writeln!(out, "    std::size_t ctor_id_count;").unwrap();
    writeln!(out, "    std::size_t slot_check_begin;").unwrap();
    writeln!(out, "    std::size_t slot_check_count;").unwrap();
    writeln!(out, "    bool offline_verified;").unwrap();
    writeln!(out, "    RefuseStep offline_refusal;").unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "struct VerificationDescriptor {{").unwrap();
    writeln!(out, "    std::string_view manifest_name;").unwrap();
    writeln!(out, "    std::string_view module_name;").unwrap();
    writeln!(out, "    std::array<std::uint32_t, 4> game_version;").unwrap();
    writeln!(out, "    bool offline_all_passed;").unwrap();
    writeln!(out, "    std::size_t function_contract_count;").unwrap();
    writeln!(out, "    std::size_t class_contract_count;").unwrap();
    writeln!(out, "    std::size_t vtable_slot_contract_count;").unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "struct RuntimeGuardOutcome {{").unwrap();
    writeln!(out, "    RefuseStep step;").unwrap();
    writeln!(out, "    std::string_view contract_name;").unwrap();
    writeln!(out).unwrap();
    writeln!(
        out,
        "    constexpr bool ok() const noexcept {{ return step == RefuseStep::Ok; }}"
    )
    .unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    // kBaseLayouts
    if flat_bases.is_empty() {
        writeln!(
            out,
            "inline constexpr std::array<BaseLayoutContract, 0> kBaseLayouts{{}};"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "inline constexpr std::array<BaseLayoutContract, {}> kBaseLayouts{{{{",
            flat_bases.len()
        )
        .unwrap();
        for (bname, mdisp) in &flat_bases {
            writeln!(
                out,
                "    BaseLayoutContract{{{}, {}}},",
                cpp_string_literal(bname),
                mdisp
            )
            .unwrap();
        }
        writeln!(out, "}}}};").unwrap();
    }
    writeln!(out).unwrap();

    // kPureSlots
    if flat_pure_slots.is_empty() {
        writeln!(
            out,
            "inline constexpr std::array<std::size_t, 0> kPureSlots{{}};"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "inline constexpr std::array<std::size_t, {}> kPureSlots{{{{",
            flat_pure_slots.len()
        )
        .unwrap();
        for slot in &flat_pure_slots {
            writeln!(out, "    {}ULL,", slot).unwrap();
        }
        writeln!(out, "}}}};").unwrap();
    }
    writeln!(out).unwrap();

    // kCtorIds
    if flat_ctor_ids.is_empty() {
        writeln!(
            out,
            "inline constexpr std::array<std::uint64_t, 0> kCtorIds{{}};"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "inline constexpr std::array<std::uint64_t, {}> kCtorIds{{{{",
            flat_ctor_ids.len()
        )
        .unwrap();
        for cid in &flat_ctor_ids {
            writeln!(out, "    {}ULL,", cid).unwrap();
        }
        writeln!(out, "}}}};").unwrap();
    }
    writeln!(out).unwrap();

    // kVtableSlotContracts
    if flat_slot_checks.is_empty() {
        writeln!(
            out,
            "inline constexpr std::array<VtableSlotContract, 0> kVtableSlotContracts{{}};"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "inline constexpr std::array<VtableSlotContract, {}> kVtableSlotContracts{{{{",
            flat_slot_checks.len()
        )
        .unwrap();
        for (cname, sub_off, sc) in &flat_slot_checks {
            writeln!(
                out,
                "    VtableSlotContract{{{}, {}U, {}ULL, {}, {}ULL, {}, {}, {}, {}, {}LL, {}, {}ULL, {}, HookStrategy::{}}},",
                cpp_string_literal(cname),
                sub_off,
                sc.slot_index,
                cpp_string_literal(&sc.label),
                sc.expected_id.unwrap_or(0),
                cpp_bool(sc.expected_id.is_some()),
                cpp_bool(sc.expect_pure_stub.is_some()),
                cpp_bool(sc.expect_pure_stub.unwrap_or(false)),
                cpp_bool(sc.expect_adjustor_delta.is_some()),
                sc.expect_adjustor_delta.unwrap_or(0),
                cpp_bool(sc.expect_same_target_as_primary_slot.is_some()),
                sc.expect_same_target_as_primary_slot.unwrap_or(0),
                cpp_bool(sc.require_function_entry),
                cpp_strategy_name(sc.require_hook_strategy),
            )
            .unwrap();
        }
        writeln!(out, "}}}};").unwrap();
    }
    writeln!(out).unwrap();

    // kFunctionContracts
    if manifest.functions.is_empty() {
        writeln!(
            out,
            "inline constexpr std::array<FunctionContract, 0> kFunctionContracts{{}};"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "inline constexpr std::array<FunctionContract, {}> kFunctionContracts{{{{",
            manifest.functions.len()
        )
        .unwrap();
        for (idx, fc) in manifest.functions.iter().enumerate() {
            let res = report
                .function_results
                .get(idx)
                .filter(|r| r.label == fc.label)
                .or_else(|| report.function_result(&fc.label));
            let verified = res.map(|r| r.passed).unwrap_or(false);
            let refusal = res
                .and_then(|r| r.first_refusal)
                .unwrap_or(if verified {
                    RefuseStep::Ok
                } else {
                    RefuseStep::NotFunctionEntry
                });
            writeln!(
                out,
                "    FunctionContract{{{}, {}ULL, {}, {}, HookStrategy::{}, {}, {}, {}, {}ULL, {}, RefuseStep::{}}},",
                cpp_string_literal(&fc.label),
                fc.id.unwrap_or(0),
                cpp_bool(fc.id.is_some()),
                cpp_bool(fc.require_function_entry),
                cpp_strategy_name(fc.require_hook_strategy),
                cpp_bool(fc.require_unique_sig),
                cpp_string_literal(fc.expected_vtable_class.as_deref().unwrap_or("")),
                cpp_bool(fc.expected_slot_index.is_some()),
                fc.expected_slot_index.unwrap_or(0),
                cpp_bool(verified),
                refusal.variant_name(),
            )
            .unwrap();
        }
        writeln!(out, "}}}};").unwrap();
    }
    writeln!(out).unwrap();

    // kClassContracts
    if manifest.classes.is_empty() {
        writeln!(
            out,
            "inline constexpr std::array<ClassContract, 0> kClassContracts{{}};"
        )
        .unwrap();
    } else {
        writeln!(
            out,
            "inline constexpr std::array<ClassContract, {}> kClassContracts{{{{",
            manifest.classes.len()
        )
        .unwrap();
        for (idx, (cc, ranges)) in manifest.classes.iter().zip(&class_ranges).enumerate() {
            let res = report
                .class_results
                .get(idx)
                .filter(|r| {
                    r.class_name == cc.class_name && r.subobject_offset == cc.subobject_offset
                })
                .or_else(|| report.class_result(&cc.class_name, cc.subobject_offset));
            let verified = res.map(|r| r.passed).unwrap_or(false);
            let refusal = res
                .and_then(|r| r.first_refusal)
                .unwrap_or(if verified {
                    RefuseStep::Ok
                } else {
                    RefuseStep::VtableNotFound
                });
            writeln!(
                out,
                "    ClassContract{{{}, {}ULL, {}, {}U, {}ULL, {}ULL, {}ULL, {}ULL, {}ULL, {}ULL, {}ULL, {}ULL, {}ULL, {}, RefuseStep::{}}},",
                cpp_string_literal(&cc.class_name),
                cc.vtable_id.unwrap_or(0),
                cpp_bool(cc.vtable_id.is_some()),
                cc.subobject_offset,
                cc.min_slots,
                ranges.base_begin,
                ranges.base_count,
                ranges.pure_begin,
                ranges.pure_count,
                ranges.ctor_begin,
                ranges.ctor_count,
                ranges.slot_begin,
                ranges.slot_count,
                cpp_bool(verified),
                refusal.variant_name(),
            )
            .unwrap();
        }
        writeln!(out, "}}}};").unwrap();
    }
    writeln!(out).unwrap();

    // kVerificationDescriptor
    writeln!(
        out,
        "inline constexpr VerificationDescriptor kVerificationDescriptor{{"
    )
    .unwrap();
    writeln!(out, "    {},", cpp_string_literal(manifest_name)).unwrap();
    writeln!(out, "    {},", cpp_string_literal(module_name)).unwrap();
    writeln!(
        out,
        "    std::array<std::uint32_t, 4>{{{{{}U, {}U, {}U, {}U}}}},",
        report.game_version[0],
        report.game_version[1],
        report.game_version[2],
        report.game_version[3],
    )
    .unwrap();
    writeln!(out, "    {},", cpp_bool(report.passed)).unwrap();
    writeln!(out, "    kFunctionContracts.size(),").unwrap();
    writeln!(out, "    kClassContracts.size(),").unwrap();
    writeln!(out, "    kVtableSlotContracts.size(),").unwrap();
    writeln!(out, "}};").unwrap();
    writeln!(out).unwrap();

    // Fail-closed runtime verification descriptor templates
    writeln!(out, "template <typename ResolveIdFn>").unwrap();
    writeln!(
        out,
        "inline RuntimeGuardOutcome VerifyFunctionContractIds(ResolveIdFn&& resolve_id) noexcept {{"
    )
    .unwrap();
    writeln!(out, "    if constexpr (!kFunctionContracts.empty()) {{").unwrap();
    writeln!(out, "        for (const auto& fc : kFunctionContracts) {{").unwrap();
    writeln!(out, "            if (!fc.offline_verified) {{").unwrap();
    writeln!(
        out,
        "                return {{fc.offline_refusal == RefuseStep::Ok ? RefuseStep::NotFunctionEntry : fc.offline_refusal, fc.label}};"
    )
    .unwrap();
    writeln!(out, "            }}").unwrap();
    writeln!(out, "            if (fc.has_id && !resolve_id(fc.id)) {{").unwrap();
    writeln!(out, "                return {{RefuseStep::IdNotFound, fc.label}};").unwrap();
    writeln!(out, "            }}").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }} else {{").unwrap();
    writeln!(out, "        (void)resolve_id;").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "    return {{RefuseStep::Ok, {{}}}};").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "template <typename ResolveIdFn>").unwrap();
    writeln!(
        out,
        "inline RuntimeGuardOutcome VerifyClassContractIds(ResolveIdFn&& resolve_id) noexcept {{"
    )
    .unwrap();
    writeln!(out, "    if constexpr (!kClassContracts.empty()) {{").unwrap();
    writeln!(out, "        for (const auto& cc : kClassContracts) {{").unwrap();
    writeln!(out, "            if (!cc.offline_verified) {{").unwrap();
    writeln!(
        out,
        "                return {{cc.offline_refusal == RefuseStep::Ok ? RefuseStep::VtableNotFound : cc.offline_refusal, cc.class_name}};"
    )
    .unwrap();
    writeln!(out, "            }}").unwrap();
    writeln!(
        out,
        "            if (cc.has_vtable_id && !resolve_id(cc.vtable_id)) {{"
    )
    .unwrap();
    writeln!(
        out,
        "                return {{RefuseStep::IdNotFound, cc.class_name}};"
    )
    .unwrap();
    writeln!(out, "            }}").unwrap();
    writeln!(out, "            if constexpr (!kCtorIds.empty()) {{").unwrap();
    writeln!(
        out,
        "                for (std::size_t i = 0; i < cc.ctor_id_count; ++i) {{"
    )
    .unwrap();
    writeln!(
        out,
        "                    if (!resolve_id(kCtorIds[cc.ctor_id_begin + i])) {{"
    )
    .unwrap();
    writeln!(
        out,
        "                        return {{RefuseStep::IdNotFound, cc.class_name}};"
    )
    .unwrap();
    writeln!(out, "                    }}").unwrap();
    writeln!(out, "                }}").unwrap();
    writeln!(out, "            }}").unwrap();
    writeln!(
        out,
        "            if constexpr (!kVtableSlotContracts.empty()) {{"
    )
    .unwrap();
    writeln!(
        out,
        "                for (std::size_t i = 0; i < cc.slot_check_count; ++i) {{"
    )
    .unwrap();
    writeln!(
        out,
        "                    const auto& sc = kVtableSlotContracts[cc.slot_check_begin + i];"
    )
    .unwrap();
    writeln!(
        out,
        "                    if (sc.has_expected_id && !resolve_id(sc.expected_id)) {{"
    )
    .unwrap();
    writeln!(
        out,
        "                        return {{RefuseStep::IdNotFound, sc.label}};"
    )
    .unwrap();
    writeln!(out, "                    }}").unwrap();
    writeln!(out, "                }}").unwrap();
    writeln!(out, "            }}").unwrap();
    writeln!(out, "        }}").unwrap();
    writeln!(out, "    }} else {{").unwrap();
    writeln!(out, "        (void)resolve_id;").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "    return {{RefuseStep::Ok, {{}}}};").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();

    writeln!(out, "template <typename ResolveIdFn>").unwrap();
    writeln!(
        out,
        "inline RuntimeGuardOutcome VerifyAllContractIds(ResolveIdFn&& resolve_id) noexcept {{"
    )
    .unwrap();
    writeln!(
        out,
        "    if (const auto fn_res = VerifyFunctionContractIds(resolve_id); !fn_res.ok()) {{"
    )
    .unwrap();
    writeln!(out, "        return fn_res;").unwrap();
    writeln!(out, "    }}").unwrap();
    writeln!(out, "    return VerifyClassContractIds(resolve_id);").unwrap();
    writeln!(out, "}}").unwrap();
    writeln!(out).unwrap();
    writeln!(out, "}} // namespace {ns}").unwrap();

    out
}

const fn cpp_bool(v: bool) -> &'static str {
    if v {
        "true"
    } else {
        "false"
    }
}

const fn cpp_strategy_name(s: Option<StrategyKind>) -> &'static str {
    match s {
        None => "None",
        Some(StrategyKind::IatHook) => "IatHook",
        Some(StrategyKind::VtableSwap) => "VtableSwap",
        Some(StrategyKind::CallsitePatch) => "CallsitePatch",
        Some(StrategyKind::InlineDetour5B) => "InlineDetour5B",
        Some(StrategyKind::InlineDetour14B) => "InlineDetour14B",
    }
}

fn sanitize_cpp_namespace(raw: &str) -> String {
    let mut parts = Vec::new();
    for segment in raw.split("::") {
        let trimmed = segment.trim();
        if trimmed.is_empty() {
            continue;
        }
        let mut clean = String::with_capacity(trimmed.len());
        for (i, ch) in trimmed.chars().enumerate() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                if i == 0 && ch.is_ascii_digit() {
                    clean.push('_');
                }
                clean.push(ch);
            } else {
                clean.push('_');
            }
        }
        if !clean.is_empty() {
            parts.push(clean);
        }
    }
    if parts.is_empty() {
        "callscope_guards".to_string()
    } else {
        parts.join("::")
    }
}

fn sanitize_comment(s: &str) -> String {
    s.chars()
        .map(|c| if c == '\n' || c == '\r' { ' ' } else { c })
        .collect()
}

fn cpp_string_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            c => {
                // Keep clean-room output strictly ASCII without hex escapes.
                let _ = write!(out, "?");
                let _ = c;
            }
        }
    }
    out.push('"');
    out
}
