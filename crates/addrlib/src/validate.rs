//! PE32+ / `.pdata` / [`graph::CallGraph`] / [`rtti::RttiIndex`] cross-validation and
//! cross-version diffing for Address Library (`versionlib-*.bin`) mappings.

use std::collections::hash_map::RandomState;
use std::collections::BTreeMap;

use graph::CallGraph;
use hashbrown::HashMap as FastMap;
use pe64::Pe64;
use rtti::RttiIndex;
use serde::{Deserialize, Serialize};

use crate::format::{AddrLib, AddrLibFormat};

/// Structural classification of a single Address Library `(id, rva)` entry against a PE32+ image,
/// static [`CallGraph`], and [`RttiIndex`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IdKind {
    /// Exact primary entry RVA of a `.pdata` exception-directory function.
    FunctionEntry,
    /// Exact primary entry RVA of a non-`.pdata` inferred leaf function in [`CallGraph`].
    InferredLeafEntry,
    /// Exact start RVA (`vtable[0]`) of a recovered MSVC x64 RTTI vtable.
    Vtable,
    /// Exact RVA of a recovered MSVC x64 `RTTICompleteObjectLocator` (COL).
    RttiCol,
    /// Valid data-section target (e.g. `.rdata`/`.data`) that is neither a vtable nor an RTTI COL.
    DataObject,
    /// RVA lands strictly inside a known function body or cold chunk rather than at its entry.
    MidFunction,
    /// RVA is `0` or `>= pe.size_of_image`.
    OutOfImage,
    /// RVA lies in PE headers, unmapped gaps, discardable sections, or non-function code padding.
    InvalidSection,
}

impl IdKind {
    /// True if this classification represents an invalid structural target (`OutOfImage`,
    /// `MidFunction`, or `InvalidSection`).
    pub const fn is_error(self) -> bool {
        matches!(
            self,
            IdKind::MidFunction | IdKind::OutOfImage | IdKind::InvalidSection
        )
    }

    /// True if this classification represents a callable function entry (`FunctionEntry` or
    /// `InferredLeafEntry`).
    pub const fn is_function_entry(self) -> bool {
        matches!(self, IdKind::FunctionEntry | IdKind::InferredLeafEntry)
    }
}

/// Diagnostic severity level for an [`AddrLibIssue`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IssueSeverity {
    /// Hard structural fault (out-of-image RVA, mid-function landing, invalid/discardable section).
    Error,
    /// Aliasing hazard (duplicate RVAs or ICF-folded distinct RVAs).
    Warning,
    /// Informational/advisory notice (non-vtable/non-COL data-section target).
    Info,
}

/// Structured validation diagnostic emitted by [`validate_addrlib`].
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "kind")]
pub enum AddrLibIssue {
    /// Entry RVA is `0` or outside `[0, pe.size_of_image)`.
    OutOfImage { id: u64, rva: u32 },
    /// Entry RVA falls inside a known function (or chained cold chunk) rather than at its entry.
    MidFunction {
        id: u64,
        rva: u32,
        owning_func_rva: u32,
        offset_in_func: u32,
    },
    /// Multiple distinct Address Library IDs resolve to the exact same PE RVA.
    DuplicateRva { rva: u32, ids: Vec<u64> },
    /// Multiple IDs resolve to distinct RVAs whose machine code belongs to the same exact ICF group.
    IcfAliased {
        ids: Vec<u64>,
        rvas: Vec<u32>,
        icf_group_id: usize,
    },
    /// Entry RVA lands in a non-executable data section (`.rdata`/`.data`) and is neither a known
    /// RTTI vtable nor an RTTI `CompleteObjectLocator`.
    NonCodeDataTarget {
        id: u64,
        rva: u32,
        section: String,
    },
    /// Entry RVA falls in PE headers, a discardable section, unmapped slack, or code padding.
    InvalidSection {
        id: u64,
        rva: u32,
        section: Option<String>,
        reason: String,
    },
}

impl AddrLibIssue {
    /// Classify the severity of this diagnostic.
    pub const fn severity(&self) -> IssueSeverity {
        match self {
            AddrLibIssue::OutOfImage { .. }
            | AddrLibIssue::MidFunction { .. }
            | AddrLibIssue::InvalidSection { .. } => IssueSeverity::Error,
            AddrLibIssue::DuplicateRva { .. } | AddrLibIssue::IcfAliased { .. } => {
                IssueSeverity::Warning
            }
            AddrLibIssue::NonCodeDataTarget { .. } => IssueSeverity::Info,
        }
    }
}

/// Per-ID validation and classification record included in [`AddrLibValidationReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedIdEntry {
    /// Address Library symbolic ID.
    pub id: u64,
    /// Decoded PE RVA.
    pub rva: u32,
    /// Structural classification against PE32+, [`CallGraph`], and [`RttiIndex`].
    pub kind: IdKind,
    /// Containing PE section name, if mapped in a section.
    pub section: Option<String>,
    /// Resolved PE export name or synthesized RTTI label, if available.
    pub symbol_name: Option<String>,
    /// Owning function's primary entry RVA when `kind` is `FunctionEntry`, `InferredLeafEntry`,
    /// or `MidFunction`.
    pub owning_func_rva: Option<u32>,
    /// Owning RTTI class name when `kind` is `Vtable` or `RttiCol`.
    pub vtable_class: Option<String>,
    /// Subobject offset inside `vtable_class` when `kind` is `Vtable` or `RttiCol`.
    pub vtable_subobject_offset: Option<u32>,
    /// Exact ICF group ID if this entry is a function participating in an exact ICF cluster.
    pub icf_group_id: Option<usize>,
}

/// Complete PE / `.pdata` / RTTI / Vtable cross-validation report produced by [`validate_addrlib`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrLibValidationReport {
    /// Address Library wire format (`V2` or `V5`).
    pub format: AddrLibFormat,
    /// Target module name recorded in the Address Library header.
    pub module_name: String,
    /// Four-part version recorded in the Address Library header.
    pub game_version: [u32; 4],
    /// Total number of ID entries validated.
    pub total_entries: usize,
    /// Classification counts indexed by [`IdKind`].
    pub kind_counts: BTreeMap<IdKind, usize>,
    /// Per-ID classification details, sorted ascending by `id`.
    pub entries: Vec<ValidatedIdEntry>,
    /// All structured diagnostics (per-ID faults, duplicate RVAs, ICF aliases, and data notices).
    pub issues: Vec<AddrLibIssue>,
    /// Number of [`IssueSeverity::Error`] diagnostics.
    pub error_count: usize,
    /// Number of [`IssueSeverity::Warning`] diagnostics.
    pub warning_count: usize,
    /// Number of [`IssueSeverity::Info`] diagnostics.
    pub info_count: usize,
}

impl AddrLibValidationReport {
    /// True iff zero [`IssueSeverity::Error`] issues (`OutOfImage`, `MidFunction`,
    /// `InvalidSection`) were recorded.
    pub const fn is_valid(&self) -> bool {
        self.error_count == 0
    }

    /// Look up the [`ValidatedIdEntry`] for `id` (binary search over sorted entries).
    pub fn entry(&self, id: u64) -> Option<&ValidatedIdEntry> {
        self.entries
            .binary_search_by_key(&id, |e| e.id)
            .ok()
            .map(|idx| &self.entries[idx])
    }

    /// Return the count of entries classified as `kind`.
    pub fn count_of(&self, kind: IdKind) -> usize {
        self.kind_counts.get(&kind).copied().unwrap_or(0)
    }

    /// Return all error-severity issues.
    pub fn errors(&self) -> Vec<&AddrLibIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity() == IssueSeverity::Error)
            .collect()
    }

    /// Return all warning-severity issues.
    pub fn warnings(&self) -> Vec<&AddrLibIssue> {
        self.issues
            .iter()
            .filter(|i| i.severity() == IssueSeverity::Warning)
            .collect()
    }

    /// Serialize this report to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this report to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a validation report from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Cross-validate every `(id, rva)` entry in `lib` against `pe`, `graph`, and `rtti`.
pub fn validate_addrlib(
    pe: &Pe64,
    graph: &CallGraph,
    rtti: &RttiIndex,
    lib: &AddrLib,
) -> AddrLibValidationReport {
    let mut entries = Vec::with_capacity(lib.len());
    let mut kind_counts: BTreeMap<IdKind, usize> = BTreeMap::new();
    let mut issues: Vec<AddrLibIssue> = Vec::new();
    let mut icf_buckets: FastMap<usize, Vec<(u64, u32)>, RandomState> =
        FastMap::with_capacity_and_hasher(16, RandomState::new());

    for (&id, &rva) in &lib.id_to_rva {
        let mut section: Option<String> = None;
        let mut symbol_name: Option<String> = first_export_name(pe, rva);
        let mut owning_func_rva: Option<u32> = None;
        let mut vtable_class: Option<String> = None;
        let mut vtable_subobject_offset: Option<u32> = None;
        let mut icf_group_id: Option<usize> = None;

        let kind = if rva == 0 || !pe.contains_rva(rva) {
            issues.push(AddrLibIssue::OutOfImage { id, rva });
            IdKind::OutOfImage
        } else if let Some(sec) = pe.section_of_rva(rva) {
            section = Some(sec.name.clone());
            if sec.is_discardable() {
                issues.push(AddrLibIssue::InvalidSection {
                    id,
                    rva,
                    section: Some(sec.name.clone()),
                    reason: format!("section `{}` is marked discardable", sec.name),
                });
                IdKind::InvalidSection
            } else if sec.is_exec() {
                if let Some(gf) = graph.func(rva) {
                    owning_func_rva = Some(gf.primary_rva);
                    if let Some(grp) = graph.icf_group_for(gf.primary_rva) {
                        icf_group_id = Some(grp.id);
                        icf_buckets.entry(grp.id).or_default().push((id, rva));
                    }
                    if gf.is_leaf_inferred {
                        IdKind::InferredLeafEntry
                    } else {
                        IdKind::FunctionEntry
                    }
                } else if let Some(pf) = pe.func_by_primary(rva) {
                    owning_func_rva = Some(pf.primary_rva);
                    if let Some(grp) = graph.icf_group_for(pf.primary_rva) {
                        icf_group_id = Some(grp.id);
                        icf_buckets.entry(grp.id).or_default().push((id, rva));
                    }
                    IdKind::FunctionEntry
                } else if let Some(owner) = graph.func_containing(rva) {
                    let offset_in_func = compute_offset_in_func(rva, owner.primary_rva, &owner.chunks);
                    owning_func_rva = Some(owner.primary_rva);
                    issues.push(AddrLibIssue::MidFunction {
                        id,
                        rva,
                        owning_func_rva: owner.primary_rva,
                        offset_in_func,
                    });
                    IdKind::MidFunction
                } else if let Some(owner) = pe.func_containing(rva) {
                    let offset_in_func = compute_offset_in_func(rva, owner.primary_rva, &owner.chunks);
                    owning_func_rva = Some(owner.primary_rva);
                    issues.push(AddrLibIssue::MidFunction {
                        id,
                        rva,
                        owning_func_rva: owner.primary_rva,
                        offset_in_func,
                    });
                    IdKind::MidFunction
                } else {
                    issues.push(AddrLibIssue::InvalidSection {
                        id,
                        rva,
                        section: Some(sec.name.clone()),
                        reason: format!(
                            "executable section `{}` address does not match any known function",
                            sec.name
                        ),
                    });
                    IdKind::InvalidSection
                }
            } else if let Some(vt) = rtti.vtable_at(rva) {
                vtable_class = Some(vt.class_name.clone());
                vtable_subobject_offset = Some(vt.subobject_offset);
                if symbol_name.is_none() {
                    symbol_name = Some(if vt.subobject_offset == 0 {
                        format!("{}::vftable", vt.class_name)
                    } else {
                        format!("{}::vftable[+{}]", vt.class_name, vt.subobject_offset)
                    });
                }
                IdKind::Vtable
            } else if let Some(vt) = rtti.vtable_for_col(rva) {
                vtable_class = Some(vt.class_name.clone());
                vtable_subobject_offset = Some(vt.subobject_offset);
                if symbol_name.is_none() {
                    symbol_name = Some(if vt.subobject_offset == 0 {
                        format!("{}::RTTICompleteObjectLocator", vt.class_name)
                    } else {
                        format!(
                            "{}::RTTICompleteObjectLocator[+{}]",
                            vt.class_name, vt.subobject_offset
                        )
                    });
                }
                IdKind::RttiCol
            } else {
                issues.push(AddrLibIssue::NonCodeDataTarget {
                    id,
                    rva,
                    section: sec.name.clone(),
                });
                IdKind::DataObject
            }
        } else {
            issues.push(AddrLibIssue::InvalidSection {
                id,
                rva,
                section: None,
                reason: "RVA falls outside all mapped PE sections (header or virtual gap)".into(),
            });
            IdKind::InvalidSection
        };

        *kind_counts.entry(kind).or_insert(0) += 1;
        entries.push(ValidatedIdEntry {
            id,
            rva,
            kind,
            section,
            symbol_name,
            owning_func_rva,
            vtable_class,
            vtable_subobject_offset,
            icf_group_id,
        });
    }

    // Detect duplicate RVAs across multiple IDs (iterating BTreeMap for deterministic order).
    for (&rva, ids) in &lib.rva_to_ids {
        if ids.len() > 1 {
            issues.push(AddrLibIssue::DuplicateRva {
                rva,
                ids: ids.clone(),
            });
        }
    }

    // Detect ICF-aliased IDs pointing to distinct RVAs sharing identical ICF-folded code bytes.
    let mut icf_groups_sorted: Vec<(usize, Vec<(u64, u32)>)> = icf_buckets.into_iter().collect();
    icf_groups_sorted.sort_unstable_by_key(|(gid, _)| *gid);
    for (icf_group_id, pairs) in icf_groups_sorted {
        let mut rvas: Vec<u32> = pairs.iter().map(|&(_, r)| r).collect();
        rvas.sort_unstable();
        rvas.dedup();
        if rvas.len() > 1 {
            let mut ids: Vec<u64> = pairs.iter().map(|&(id, _)| id).collect();
            ids.sort_unstable();
            ids.dedup();
            issues.push(AddrLibIssue::IcfAliased {
                ids,
                rvas,
                icf_group_id,
            });
        }
    }

    let mut error_count = 0usize;
    let mut warning_count = 0usize;
    let mut info_count = 0usize;
    for issue in &issues {
        match issue.severity() {
            IssueSeverity::Error => error_count += 1,
            IssueSeverity::Warning => warning_count += 1,
            IssueSeverity::Info => info_count += 1,
        }
    }

    AddrLibValidationReport {
        format: lib.format,
        module_name: lib.module_name.clone(),
        game_version: lib.game_version,
        total_entries: lib.len(),
        kind_counts,
        entries,
        issues,
        error_count,
        warning_count,
        info_count,
    }
}

/// Classification of how a single ID changed between two Address Library builds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum DiffStatus {
    Added,
    Removed,
    Moved,
    Unchanged,
}

/// Per-ID comparison entry produced by [`diff_addrlibs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiffEntry {
    pub id: u64,
    pub status: DiffStatus,
    pub old_rva: Option<u32>,
    pub new_rva: Option<u32>,
    /// Signed RVA shift (`new_rva as i64 - old_rva as i64`) when present in both builds.
    pub delta: Option<i64>,
    pub old_symbol: Option<String>,
    pub new_symbol: Option<String>,
    pub old_section: Option<String>,
    pub new_section: Option<String>,
}

/// Summary report comparing two Address Libraries (and their corresponding PE32+ binaries).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AddrLibDiffReport {
    pub old_module_name: String,
    pub old_version: [u32; 4],
    pub old_count: usize,
    pub new_module_name: String,
    pub new_version: [u32; 4],
    pub new_count: usize,
    pub added_count: usize,
    pub removed_count: usize,
    pub moved_count: usize,
    pub unchanged_count: usize,
    pub added: Vec<DiffEntry>,
    pub removed: Vec<DiffEntry>,
    pub moved: Vec<DiffEntry>,
    pub unchanged: Vec<DiffEntry>,
}

impl AddrLibDiffReport {
    /// Serialize this diff report to compact JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Serialize this diff report to pretty-printed JSON.
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Deserialize a diff report from JSON.
    pub fn from_json(s: &str) -> Result<Self, serde_json::Error> {
        serde_json::from_str(s)
    }
}

/// Compact pre-extracted metadata for an old [`AddrLib`] against its [`Pe64`] image,
/// allowing callers (e.g. staged low-RAM `update-check`) to drop `old_pe` completely
/// before loading `new_pe` from disk.
#[derive(Debug, Clone)]
pub struct OldAddrLibSnapshot {
    pub module_name: String,
    pub game_version: [u32; 4],
    /// `(id, old_rva, old_symbol, old_section)` in deterministic ascending ID order.
    pub entries: Vec<(u64, u32, Option<String>, Option<String>)>,
}

impl OldAddrLibSnapshot {
    /// Capture lightweight per-ID symbol and section names from `old_pe` + `old_lib`.
    pub fn capture(old_pe: &Pe64, old_lib: &AddrLib) -> Self {
        let mut entries = Vec::with_capacity(old_lib.id_to_rva.len());
        for (&id, &old_rva) in &old_lib.id_to_rva {
            let old_symbol = first_export_name(old_pe, old_rva);
            let old_section = old_pe.section_of_rva(old_rva).map(|s| s.name.clone());
            entries.push((id, old_rva, old_symbol, old_section));
        }
        Self {
            module_name: old_lib.module_name.clone(),
            game_version: old_lib.game_version,
            entries,
        }
    }
}

/// Diff two Address Libraries across two PE32+ builds, partitioning IDs into `added`, `removed`,
/// `moved`, and `unchanged` buckets sorted deterministically by ID.
pub fn diff_addrlibs(
    old_pe: &Pe64,
    old_lib: &AddrLib,
    new_pe: &Pe64,
    new_lib: &AddrLib,
) -> AddrLibDiffReport {
    let snap = OldAddrLibSnapshot::capture(old_pe, old_lib);
    diff_addrlibs_from_snapshot(&snap, new_pe, new_lib)
}

/// Diff a pre-captured [`OldAddrLibSnapshot`] against `(new_pe, new_lib)` without needing
/// `old_pe` resident in memory.
pub fn diff_addrlibs_from_snapshot(
    old_snap: &OldAddrLibSnapshot,
    new_pe: &Pe64,
    new_lib: &AddrLib,
) -> AddrLibDiffReport {
    let mut added = Vec::new();
    let mut removed = Vec::new();
    let mut moved = Vec::new();
    let mut unchanged = Vec::new();
    let mut old_ids = std::collections::HashSet::with_capacity(old_snap.entries.len());

    for (id, old_rva, old_symbol, old_section) in &old_snap.entries {
        let id = *id;
        let old_rva = *old_rva;
        old_ids.insert(id);

        if let Some(&new_rva) = new_lib.id_to_rva.get(&id) {
            let new_symbol = first_export_name(new_pe, new_rva);
            let new_section = new_pe.section_of_rva(new_rva).map(|s| s.name.clone());
            let delta = i64::from(new_rva) - i64::from(old_rva);
            let status = if delta == 0 {
                DiffStatus::Unchanged
            } else {
                DiffStatus::Moved
            };
            let entry = DiffEntry {
                id,
                status,
                old_rva: Some(old_rva),
                new_rva: Some(new_rva),
                delta: Some(delta),
                old_symbol: old_symbol.clone(),
                new_symbol,
                old_section: old_section.clone(),
                new_section,
            };
            if delta == 0 {
                unchanged.push(entry);
            } else {
                moved.push(entry);
            }
        } else {
            removed.push(DiffEntry {
                id,
                status: DiffStatus::Removed,
                old_rva: Some(old_rva),
                new_rva: None,
                delta: None,
                old_symbol: old_symbol.clone(),
                new_symbol: None,
                old_section: old_section.clone(),
                new_section: None,
            });
        }
    }

    for (&id, &new_rva) in &new_lib.id_to_rva {
        if !old_ids.contains(&id) {
            let new_symbol = first_export_name(new_pe, new_rva);
            let new_section = new_pe.section_of_rva(new_rva).map(|s| s.name.clone());
            added.push(DiffEntry {
                id,
                status: DiffStatus::Added,
                old_rva: None,
                new_rva: Some(new_rva),
                delta: None,
                old_symbol: None,
                new_symbol,
                old_section: None,
                new_section,
            });
        }
    }

    AddrLibDiffReport {
        old_module_name: old_snap.module_name.clone(),
        old_version: old_snap.game_version,
        old_count: old_snap.entries.len(),
        new_module_name: new_lib.module_name.clone(),
        new_version: new_lib.game_version,
        new_count: new_lib.len(),
        added_count: added.len(),
        removed_count: removed.len(),
        moved_count: moved.len(),
        unchanged_count: unchanged.len(),
        added,
        removed,
        moved,
        unchanged,
    }
}

fn first_export_name(pe: &Pe64, rva: u32) -> Option<String> {
    let names = pe.export_names_at(rva);
    names.into_iter().next().map(str::to_string)
}

fn compute_offset_in_func(rva: u32, primary_rva: u32, chunks: &[pe64::AddrRange]) -> u32 {
    if rva >= primary_rva {
        rva - primary_rva
    } else if let Some(chunk) = chunks.iter().find(|c| c.contains(rva)) {
        rva - chunk.start
    } else {
        0
    }
}
