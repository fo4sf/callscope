//! Generic C++ / CommonLib / Script Extender plugin source scanner that extracts Address Library
//! IDs, RTTI class/vtable bindings, virtual slot expectations, runtime version pins, and hook
//! call sites into a declarative [`ContractManifest`] and optional hook portfolio.
//!
//! Supported C++ idioms (zero game-specific hardcoding):
//! - `REL::ID(12345)` / `REL::ID{ 12345 }` (literal or resolved `constexpr` / `#define` identifier)
//! - `REL::RelocationID(se, ae[, vr])` and `REL::VariantID(se, ae, vr)`
//! - `REL::Offset(0x1234)` / `REL::Offset{ 0x1234 }`
//! - Named ID struct tables (`{ "Class.Method", 123456, "note" }` / `{ "Class.RTTI", kIdConst, ... }`)
//! - `constexpr` / `static const` / `#define` integer ID constants referenced by the above or
//!   explicitly annotated with `ID::...`, `RTTI::...`, or `VTABLE_...`
//! - Runtime version pins (`REL::Version{ a, b, c, d }`, `MAKE_EXE_VERSION(a, b, c)`,
//!   `(a << 24) | (b << 16) | (c << 4)`)
//! - Hook sites (`write_call<5|6>`, `write_branch<5|6>`, `write_vfunc`, `DetourAttach`,
//!   `MH_CreateHook`, and `.slots[idx] = ...` vtable slot overrides)

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use hookaudit::StrategyKind;
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::contract::{
    ClassContract, ContractManifest, FunctionContract, SlotExpectation, CONTRACT_MANIFEST_SCHEMA,
};
use crate::format::AddrLibError;

/// Schema tag for [`PluginScanReport`].
pub const PLUGIN_SCAN_SCHEMA: &str = "callscope.plugin_scan.v1";

/// Schema tag for [`ScannedHookPortfolio`].
pub const SCANNED_HOOK_PORTFOLIO_SCHEMA: &str = "callscope.hooks.v1";

/// Source file extensions scanned when walking directories.
const SOURCE_EXTENSIONS: &[&str] = &["cpp", "cc", "cxx", "c", "hpp", "hh", "hxx", "h", "inl"];

/// Directory names skipped during recursive traversal.
const SKIP_DIRS: &[&str] = &[
    ".git",
    ".hg",
    ".svn",
    ".vs",
    ".vscode",
    "build",
    "out",
    "target",
    "dist",
    "node_modules",
    "vcpkg_installed",
    "extern",
    "external",
    "third_party",
    "CMakeFiles",
    "x64",
    "Debug",
    "Release",
    "RelWithDebInfo",
];

/// Variant selector for multi-argument `REL::RelocationID(se, ae[, vr])` and `REL::VariantID`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum RelocVariant {
    Se,
    #[default]
    Ae,
    Vr,
}

impl RelocVariant {
    /// Parse `"se"`, `"ae"`, or `"vr"` (case-insensitive).
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "se" | "0" => Ok(Self::Se),
            "ae" | "1" => Ok(Self::Ae),
            "vr" | "2" => Ok(Self::Vr),
            other => Err(format!(
                "invalid --variant `{other}` (expected `se`, `ae`, or `vr`)"
            )),
        }
    }
}

/// Options controlling [`scan_plugin_sources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanOptions {
    /// Suite name placed in the synthesized [`ContractManifest`].
    pub manifest_name: Option<String>,
    /// Optional target module name placed in [`ContractManifest::module_name`].
    pub module_name: Option<String>,
    /// Which argument to select from `REL::RelocationID` / `REL::VariantID` (default: `Ae`).
    pub variant: RelocVariant,
    /// Include explicit `REL::Offset(0x...)` entries as RVA-based [`FunctionContract`]s.
    pub include_explicit_offsets: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            manifest_name: None,
            module_name: None,
            variant: RelocVariant::Ae,
            include_explicit_offsets: true,
        }
    }
}

/// Classification of one discovered plugin dependency on the target executable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ScannedRefKind {
    /// Function target resolved by Address Library ID.
    FunctionId,
    /// Constructor function target (`.ctor` / `::ctor`).
    ConstructorId,
    /// Primary or secondary vtable target (`.vtable` / `VTABLE_...`).
    VtableId,
    /// RTTI `TypeDescriptor` target (`.RTTI` / `RTTI_...`).
    RttiTypeId,
    /// Global / singleton data target (`.Singleton` / `::Singleton`).
    DataId,
    /// Explicit RVA pin via `REL::Offset(0x...)`.
    ExplicitOffset,
}

/// One discovered Address Library ID or explicit offset reference in plugin source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedReference {
    /// Logical plugin/component group inferred from the source path.
    pub plugin: String,
    /// Relative source file path (forward slashes).
    pub file: String,
    /// 1-based line number in `file`.
    pub line: usize,
    /// Symbolic contract label (e.g. `"NativeFunctionBase.GetParam"`).
    pub label: String,
    /// Classification of this dependency.
    pub kind: ScannedRefKind,
    /// Address Library ID, if resolved.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    /// Explicit RVA from `REL::Offset(...)`, if applicable.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub explicit_rva: Option<u32>,
    /// Optional multi-variant IDs `(se, ae, vr)` from `RelocationID` / `VariantID`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub variant_ids: Vec<(String, u64)>,
    /// Inferred RTTI class name (e.g. `"IMenu"`, `"BSScript::NF_util::NativeFunctionBase"`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rtti_class: Option<String>,
    /// Expected 0-based vtable slot index (from `"slot 0x06"` etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_slot_index: Option<usize>,
    /// Expected vtable subobject byte offset (from `"+0x10"` etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub subobject_offset: Option<u32>,
    /// Expected minimum vtable slot count (from `"10 slots"` etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub min_slots: Option<usize>,
    /// Inferred hook strategy if a hook call site binds to this reference.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook_strategy: Option<StrategyKind>,
    /// How this reference was extracted (`"id_table"`, `"rel_id"`, `"relocation_id"`, `"const_decl"`, `"rel_offset"`).
    pub source_pattern: String,
    /// Optional note or trailing annotation comment.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// One discovered runtime version pin in plugin source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedVersionPin {
    pub plugin: String,
    pub file: String,
    pub line: usize,
    pub version: [u32; 4],
    pub version_string: String,
    pub raw_expr: String,
}

/// One discovered hook installation or vtable slot override site in plugin source code.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedHookSite {
    pub plugin: String,
    pub file: String,
    pub line: usize,
    /// Hook mechanism (`"write_call"`, `"write_branch"`, `"write_vfunc"`, `"vtable_slot_override"`, `"DetourAttach"`, `"MH_CreateHook"`).
    pub mechanism: String,
    pub strategy: Option<StrategyKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_label: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub slot_index: Option<usize>,
}

/// Clean-room ID-based hook portfolio entry compatible with `callscope reloc --hooks` and `update-check`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedHookEntry {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub id: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rva: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub strategy: Option<StrategyKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_vtable_class: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected_slot_index: Option<usize>,
    pub plugins: Vec<String>,
}

/// Wrapper JSON matching `load_hook_specs` (`{"hooks": [...]}`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScannedHookPortfolio {
    pub schema: String,
    pub hooks: Vec<ScannedHookEntry>,
}

/// Per-plugin summary rolled up in [`PluginScanReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginComponentSummary {
    pub plugin: String,
    pub files_scanned: usize,
    pub runtime_versions: Vec<String>,
    pub unique_id_count: usize,
    pub function_count: usize,
    pub vtable_count: usize,
    pub rtti_count: usize,
    pub data_count: usize,
    pub explicit_offset_count: usize,
    pub hook_site_count: usize,
    pub contract_labels: Vec<String>,
}

/// Complete result of scanning one or more C++/CommonLib plugin source trees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginScanReport {
    pub schema: String,
    pub plain_english_summary: String,
    pub scanned_roots: Vec<String>,
    pub files_scanned: usize,
    pub plugin_count: usize,
    pub total_references: usize,
    pub unique_id_count: usize,
    pub version_pins: Vec<ScannedVersionPin>,
    pub plugins: Vec<PluginComponentSummary>,
    pub references: Vec<ScannedReference>,
    pub hook_sites: Vec<ScannedHookSite>,
    /// Synthesized fail-closed contract manifest ready for `addrlib-check --contracts` / `update-check`.
    pub manifest: ContractManifest,
    /// Synthesized clean-room hook portfolio ready for `reloc --hooks` / `update-check --hooks`.
    pub hook_portfolio: ScannedHookPortfolio,
}

impl PluginScanReport {
    pub fn to_json_pretty(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

struct CompiledPatterns {
    const_decl: Regex,
    define_decl: Regex,
    rel_version: Regex,
    packed_version: Regex,
    make_exe_version: Regex,
    runtime_macro_version: Regex,
    table_entry: Regex,
    rel_id: Regex,
    rel_reloc_id: Regex,
    rel_offset: Regex,
    hook_write_call: Regex,
    hook_write_branch: Regex,
    hook_write_vfunc: Regex,
    hook_detour_or_mh: Regex,
    vtable_slot_assign: Regex,
    vtable_receiver: Regex,
    function_address: Regex,
    note_vtable_sym: Regex,
    note_rtti_sym: Regex,
    note_slot_idx: Regex,
    note_subobj_off: Regex,
    note_min_slots: Regex,
    comment_id_tag: Regex,
    comment_rtti_tag: Regex,
}

fn patterns() -> &'static CompiledPatterns {
    static PATS: OnceLock<CompiledPatterns> = OnceLock::new();
    PATS.get_or_init(|| CompiledPatterns {
        const_decl: Regex::new(
            r"\b(?:constexpr|const)\s+[A-Za-z0-9_:\s<>]+\b([A-Za-z_][A-Za-z0-9_]*)\s*(?:=\s*|\{\s*)(0[xX][0-9A-Fa-f']+|(?:\d[0-9']*))[uUlL]*\s*[;},)]",
        )
        .unwrap(),
        define_decl: Regex::new(
            r"^\s*#\s*define\s+([A-Za-z_][A-Za-z0-9_]*)\s+\(?\s*(0[xX][0-9A-Fa-f']+|\d[0-9']*)[uUlL]*\s*\)?",
        )
        .unwrap(),
        rel_version: Regex::new(
            r"\bREL::Version\b[^{;(]*[\{\(]\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*(\d+))?\s*[\}\)]",
        )
        .unwrap(),
        packed_version: Regex::new(
            r"\(\s*(\d+)[uUlL]*\s*<<\s*24\s*\)\s*\|\s*\(\s*(\d+)[uUlL]*\s*<<\s*16\s*\)\s*\|\s*\(\s*(\d+)[uUlL]*\s*<<\s*4\s*\)(?:\s*\|\s*\(?\s*(\d+)[uUlL]*\s*\)?)?",
        )
        .unwrap(),
        make_exe_version: Regex::new(
            r"\bMAKE_EXE_VERSION(?:_EX)?\s*\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*(\d+))?\s*\)",
        )
        .unwrap(),
        runtime_macro_version: Regex::new(
            r"\b(?:RUNTIME_VERSION|kRuntime)_(\d+)_(\d+)_(\d+)(?:_(\d+))?\b",
        )
        .unwrap(),
        table_entry: Regex::new(
            r#"\{\s*"([^"]+)"\s*,\s*(0[xX][0-9A-Fa-f']+|\d[0-9']*|[A-Za-z_][A-Za-z0-9_]*)[uUlL]*\s*(?:,\s*([^}]+))?\}"#,
        )
        .unwrap(),
        rel_id: Regex::new(
            r"\bREL::ID\s*[\(\{]\s*(0[xX][0-9A-Fa-f']+|\d[0-9']*|[A-Za-z_][A-Za-z0-9_]*)[uUlL]*\s*[\)\}]",
        )
        .unwrap(),
        rel_reloc_id: Regex::new(
            r"\bREL::(RelocationID|VariantID)\s*[\(\{]\s*([^)\}]*?)\s*[\)\}]",
        )
        .unwrap(),
        rel_offset: Regex::new(
            r"\bREL::Offset\s*[\(\{]\s*(0[xX][0-9A-Fa-f']+|\d[0-9']*|[A-Za-z_][A-Za-z0-9_]*)[uUlL]*\s*[\)\}]",
        )
        .unwrap(),
        hook_write_call: Regex::new(r"\bwrite_call\s*<\s*(\d+)\s*>\s*\(").unwrap(),
        hook_write_branch: Regex::new(r"\bwrite_branch\s*<\s*(\d+)\s*>\s*\(").unwrap(),
        hook_write_vfunc: Regex::new(r"\bwrite_vfunc\s*(?:<[^>]*>)?\s*\(").unwrap(),
        hook_detour_or_mh: Regex::new(r"\b(DetourAttach|MH_CreateHook)\s*\(").unwrap(),
        vtable_slot_assign: Regex::new(
            r"([\w:.\[\]()*>-]*)(?:\.|->)slots\s*\[\s*(0[xX][0-9A-Fa-f]+|\d+)\s*\]\s*=([^=].*)?$",
        )
        .unwrap(),
        vtable_receiver: Regex::new(r"(?i)vtbl|vtable|vftable|vft|vmt|virtual").unwrap(),
        function_address: Regex::new(
            r"(?i)^\s*&|reinterpret_cast|bit_cast|uintptr|void\s*\*|hook|detour",
        )
        .unwrap(),
        note_vtable_sym: Regex::new(r"\bVTABLE_([A-Za-z0-9_]+)(?:\[(\d+)\])?").unwrap(),
        note_rtti_sym: Regex::new(r"\bRTTI_([A-Za-z0-9_]+)").unwrap(),
        note_slot_idx: Regex::new(
            r"(?i)\b(?:vtable\s+)?slot\s+#?(0[xX][0-9A-Fa-f]+|\d+)\b",
        )
        .unwrap(),
        note_subobj_off: Regex::new(
            r"(?i)(?:\+|offset\s*[=:]?\s*)(0[xX][0-9A-Fa-f]+|\d+)\b",
        )
        .unwrap(),
        note_min_slots: Regex::new(r"(?i)\b(\d+)\s+slots\b").unwrap(),
        comment_id_tag: Regex::new(r"\bID::([A-Za-z0-9_:]+)").unwrap(),
        comment_rtti_tag: Regex::new(r"\bRTTI::([A-Za-z0-9_:]+)").unwrap(),
    })
}

/// Scan one or more C++/CommonLib plugin source files or directories and build a complete
/// [`PluginScanReport`] containing a ready-to-verify [`ContractManifest`] and hook portfolio.
pub fn scan_plugin_sources(
    paths: &[&Path],
    options: &ScanOptions,
) -> Result<PluginScanReport, AddrLibError> {
    if paths.is_empty() {
        return Err(AddrLibError::InvalidFormat(
            "at least one plugin source path is required".to_string(),
        ));
    }

    let mut files: Vec<(String, String, PathBuf)> = Vec::new();
    let mut scanned_roots = Vec::with_capacity(paths.len());

    for &root in paths {
        if !root.exists() {
            return Err(AddrLibError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("path does not exist: {}", root.display()),
            )));
        }
        scanned_roots.push(root.display().to_string());
        if root.is_file() {
            let plugin = infer_plugin_name_for_file(root);
            let rel = root
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| root.display().to_string());
            files.push((plugin, rel, root.to_path_buf()));
        } else {
            collect_source_files(root, root, &mut files)?;
        }
    }

    files.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    let mut version_pins = Vec::new();
    let mut references = Vec::new();
    let mut hook_sites = Vec::new();
    let mut files_per_plugin: BTreeMap<String, usize> = BTreeMap::new();

    for (plugin, rel_path, abs_path) in &files {
        *files_per_plugin.entry(plugin.clone()).or_insert(0) += 1;
        let raw = fs::read_to_string(abs_path)?;
        scan_single_file(
            plugin,
            rel_path,
            &raw,
            options,
            &mut version_pins,
            &mut references,
            &mut hook_sites,
        );
    }

    let manifest_name = options
        .manifest_name
        .clone()
        .unwrap_or_else(|| infer_manifest_name(paths));

    let (manifest, hook_portfolio, plugins, unique_id_count) = synthesize_outputs(
        &manifest_name,
        options,
        &files_per_plugin,
        &version_pins,
        &references,
        &hook_sites,
    );

    let plain_english_summary = build_scan_plain_english(
        files.len(),
        plugins.len(),
        unique_id_count,
        &version_pins,
        &manifest,
        &hook_sites,
    );

    Ok(PluginScanReport {
        schema: PLUGIN_SCAN_SCHEMA.to_string(),
        plain_english_summary,
        scanned_roots,
        files_scanned: files.len(),
        plugin_count: plugins.len(),
        total_references: references.len(),
        unique_id_count,
        version_pins,
        plugins,
        references,
        hook_sites,
        manifest,
        hook_portfolio,
    })
}

fn infer_manifest_name(paths: &[&Path]) -> String {
    if paths.len() == 1 {
        if let Some(name) = paths[0].file_name().and_then(|n| n.to_str()) {
            let cleaned: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                        c
                    } else {
                        '_'
                    }
                })
                .collect();
            if !cleaned.is_empty() {
                return format!("{cleaned}_contracts");
            }
        }
    }
    "scanned_plugin_contracts".to_string()
}

fn infer_plugin_name_for_file(file: &Path) -> String {
    if let Some(parent) = file.parent() {
        if let Some(pname) = parent.file_name().and_then(|n| n.to_str()) {
            if !matches!(
                pname.to_ascii_lowercase().as_str(),
                "src" | "include" | "inc" | "source" | "headers"
            ) {
                return pname.to_string();
            }
            if let Some(gp) = parent.parent().and_then(|p| p.file_name()).and_then(|n| n.to_str()) {
                return gp.to_string();
            }
        }
    }
    file.file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("plugin")
        .to_string()
}

fn infer_plugin_name_under_root(root: &Path, abs_path: &Path) -> (String, String) {
    let rel = abs_path.strip_prefix(root).unwrap_or(abs_path);
    let rel_str = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/");

    let comps: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();

    let plugin = if comps.len() >= 2 {
        let first = &comps[0];
        if matches!(
            first.to_ascii_lowercase().as_str(),
            "src" | "include" | "inc" | "source" | "headers"
        ) {
            root.file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("plugin")
                .to_string()
        } else {
            first.clone()
        }
    } else {
        root.file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("plugin")
            .to_string()
    };

    (plugin, rel_str)
}

fn collect_source_files(
    root: &Path,
    dir: &Path,
    out: &mut Vec<(String, String, PathBuf)>,
) -> Result<(), AddrLibError> {
    let mut entries: Vec<PathBuf> = Vec::new();
    for entry in fs::read_dir(dir)? {
        entries.push(entry?.path());
    }
    entries.sort();

    for path in entries {
        if path.is_dir() {
            if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                if SKIP_DIRS.iter().any(|skip| skip.eq_ignore_ascii_case(name)) {
                    continue;
                }
            }
            collect_source_files(root, &path, out)?;
        } else if path.is_file() {
            let is_source = path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    SOURCE_EXTENSIONS
                        .iter()
                        .any(|s| s.eq_ignore_ascii_case(ext))
                });
            if is_source {
                let (plugin, rel) = infer_plugin_name_under_root(root, &path);
                out.push((plugin, rel, path));
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone)]
struct ConstBinding {
    value: u64,
    line: usize,
    comment: String,
}

/// Strip block comments across lines while splitting each line into `(code, line_comment)`.
fn split_code_and_comments(raw: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut in_block = false;

    for raw_line in raw.lines() {
        let bytes = raw_line.as_bytes();
        let mut i = 0usize;
        let mut code = String::with_capacity(raw_line.len());
        let mut comment = String::new();
        let mut in_str = false;
        let mut in_chr = false;

        while i < bytes.len() {
            if in_block {
                if i + 1 < bytes.len() && bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    in_block = false;
                    code.push(' ');
                    i += 2;
                } else {
                    i += 1;
                }
                continue;
            }
            if in_str {
                let ch = raw_line[i..].chars().next().unwrap();
                code.push(ch);
                if ch == '\\' && i + 1 < bytes.len() {
                    let next = raw_line[i + 1..].chars().next().unwrap();
                    code.push(next);
                    i += 1 + next.len_utf8();
                    continue;
                }
                if ch == '"' {
                    in_str = false;
                }
                i += ch.len_utf8();
                continue;
            }
            if in_chr {
                let ch = raw_line[i..].chars().next().unwrap();
                code.push(ch);
                if ch == '\\' && i + 1 < bytes.len() {
                    let next = raw_line[i + 1..].chars().next().unwrap();
                    code.push(next);
                    i += 1 + next.len_utf8();
                    continue;
                }
                if ch == '\'' {
                    in_chr = false;
                }
                i += ch.len_utf8();
                continue;
            }

            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'/' {
                comment.push_str(raw_line[i + 2..].trim());
                break;
            }
            if i + 1 < bytes.len() && bytes[i] == b'/' && bytes[i + 1] == b'*' {
                in_block = true;
                code.push(' ');
                i += 2;
                continue;
            }
            let ch = raw_line[i..].chars().next().unwrap();
            if ch == '"' {
                in_str = true;
            } else if ch == '\'' {
                in_chr = true;
            }
            code.push(ch);
            i += ch.len_utf8();
        }
        out.push((code, comment));
    }

    out
}

fn parse_cpp_u64(raw: &str) -> Option<u64> {
    let cleaned = raw.trim().replace('\'', "");
    let trimmed = cleaned.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<u64>().ok()
    }
}

fn resolve_token_u64(tok: &str, consts: &BTreeMap<String, ConstBinding>) -> Option<u64> {
    parse_cpp_u64(tok).or_else(|| consts.get(tok.trim()).map(|b| b.value))
}

fn looks_like_form_id_comment(comment: &str) -> bool {
    let low = comment.to_ascii_lowercase();
    low.contains(".esm")
        || low.contains(".esp")
        || low.contains(".esl")
        || low.contains("form id")
        || low.contains("formid")
        || low.contains("formtype")
        || low.contains(" avif ")
        || low.contains(" glob ")
        || low.contains(" alch ")
        || low.contains(" misc ")
        || low.contains(" idle ")
}

fn clean_underscored_rtti_name(raw: &str) -> String {
    raw.replace("__", "::")
}

fn parse_slot_from_text(text: &str) -> Option<usize> {
    let caps = patterns().note_slot_idx.captures(text)?;
    let val = parse_cpp_u64(caps.get(1)?.as_str())?;
    usize::try_from(val).ok()
}

fn parse_subobject_offset_from_text(text: &str) -> Option<u32> {
    let caps = patterns().note_subobj_off.captures(text)?;
    let val = parse_cpp_u64(caps.get(1)?.as_str())?;
    u32::try_from(val).ok()
}

fn parse_min_slots_from_text(text: &str) -> Option<usize> {
    let caps = patterns().note_min_slots.captures(text)?;
    let val = parse_cpp_u64(caps.get(1)?.as_str())?;
    usize::try_from(val).ok()
}

fn classify_reference(
    label: &str,
    note: &str,
    comment: &str,
) -> (ScannedRefKind, Option<String>) {
    let combined = format!("{note} {comment}");
    let pats = patterns();
    let label_low = label.to_ascii_lowercase();
    let combined_low = combined.to_ascii_lowercase();

    // Check explicit VTABLE_ annotation or `.vtable` label.
    if let Some(caps) = pats.note_vtable_sym.captures(&combined) {
        let cls = clean_underscored_rtti_name(caps.get(1).unwrap().as_str());
        return (ScannedRefKind::VtableId, Some(cls));
    }
    if label_low.contains(".vtable")
        || label_low.contains("::vtable")
        || label_low.starts_with("vtable_")
    {
        let cls = label
            .strip_prefix("VTABLE_")
            .map(clean_underscored_rtti_name)
            .or_else(|| {
                label
                    .split(".vtable")
                    .next()
                    .or_else(|| label.split("::vtable").next())
                    .filter(|s| !s.is_empty())
                    .map(|s| s.replace('.', "::"))
            });
        return (ScannedRefKind::VtableId, cls);
    }

    // Check explicit RTTI_ annotation or `.RTTI` label.
    if let Some(caps) = pats.note_rtti_sym.captures(&combined) {
        let cls = clean_underscored_rtti_name(caps.get(1).unwrap().as_str());
        return (ScannedRefKind::RttiTypeId, Some(cls));
    }
    if let Some(caps) = pats.comment_rtti_tag.captures(&combined) {
        let cls = caps.get(1).unwrap().as_str().to_string();
        return (ScannedRefKind::RttiTypeId, Some(cls));
    }
    if label_low.ends_with(".rtti")
        || label_low.ends_with("::rtti")
        || label_low.starts_with("rtti_")
        || label_low.ends_with("rttiid")
    {
        let cls = label
            .strip_prefix("RTTI_")
            .map(clean_underscored_rtti_name)
            .or_else(|| {
                label
                    .strip_suffix(".RTTI")
                    .or_else(|| label.strip_suffix("::RTTI"))
                    .or_else(|| label.strip_suffix(".rtti"))
                    .map(|s| s.replace('.', "::"))
            });
        return (ScannedRefKind::RttiTypeId, cls);
    }

    // Singleton / global data pointers.
    if label_low.ends_with(".singleton")
        || label_low.ends_with("::singleton")
        || label_low.contains("singleton")
        || label_low.ends_with(".global")
        || combined_low.contains("::singleton")
    {
        return (ScannedRefKind::DataId, None);
    }

    // Constructors.
    if label_low.ends_with(".ctor")
        || label_low.ends_with("::ctor")
        || label_low.contains("ctor")
    {
        let cls = label
            .split(".ctor")
            .next()
            .or_else(|| label.split("::ctor").next())
            .filter(|s| !s.is_empty() && *s != label)
            .map(|s| s.replace('.', "::"));
        return (ScannedRefKind::ConstructorId, cls);
    }

    // Default: function ID (attempt to infer owning class if label has `Class.Method` / `Class::Method`).
    let owning_cls = if let Some((prefix, _)) = label.rsplit_once("::") {
        Some(prefix.to_string())
    } else if let Some((prefix, _)) = label.rsplit_once('.') {
        Some(prefix.replace('.', "::"))
    } else {
        None
    };

    (ScannedRefKind::FunctionId, owning_cls)
}

fn looks_like_data_filename(label: &str) -> bool {
    let low = label.to_ascii_lowercase();
    const DATA_EXTS: &[&str] = &[
        ".esm", ".esp", ".esl", ".ba2", ".bsa", ".swf", ".pex", ".psc", ".json", ".ini", ".txt",
        ".cfg", ".log", ".wav", ".mp3", ".ogg", ".dds", ".nif", ".dll", ".exe", ".pdb", ".bin",
        ".csv", ".tsv", ".xml", ".yaml", ".yml", ".toml", ".md",
    ];
    DATA_EXTS.iter().any(|ext| low.ends_with(ext))
}

fn infer_table_context_score(
    label: &str,
    id_tok: &str,
    extra: &str,
    comment: &str,
    in_id_table: bool,
) -> bool {
    if looks_like_data_filename(label) {
        return false;
    }
    // Address Library IDs in struct tables are decimal integers or symbolic constants; hex literals
    // like `{ "Mod.esm", 0x000816u, ... }` are almost always game data FormIDs or flags.
    let id_is_hex = id_tok.starts_with("0x") || id_tok.starts_with("0X");
    if in_id_table {
        return !id_is_hex;
    }
    if id_is_hex {
        return false;
    }
    let has_scoped_label =
        (label.contains('.') || label.contains("::") || label.starts_with("VTABLE_") || label.starts_with("RTTI_"))
            && !label.contains(' ');
    let meta = format!("{extra} {comment}").to_ascii_lowercase();
    let has_meta_keyword = meta.contains("libxse")
        || meta.contains("precedent")
        || meta.contains("vtable")
        || meta.contains("rtti")
        || meta.contains("slot")
        || meta.contains("ctor")
        || meta.contains("dtor")
        || meta.contains("singleton")
        || meta.contains("versionlib")
        || meta.contains("addrlib")
        || meta.contains("rel::")
        || meta.contains("@@")
        || extra.contains("&g_");

    has_scoped_label && (has_meta_keyword || !extra.trim().is_empty())
}

fn scan_single_file(
    plugin: &str,
    rel_path: &str,
    raw: &str,
    options: &ScanOptions,
    version_pins: &mut Vec<ScannedVersionPin>,
    references: &mut Vec<ScannedReference>,
    hook_sites: &mut Vec<ScannedHookSite>,
) {
    let pats = patterns();
    let lines = split_code_and_comments(raw);

    // Pass 1: Collect per-file integer constants so symbolic arguments (`REL::ID(kMyId)`) resolve.
    let mut consts: BTreeMap<String, ConstBinding> = BTreeMap::new();
    for (idx, (code, comment)) in lines.iter().enumerate() {
        let line_no = idx + 1;
        for caps in pats.const_decl.captures_iter(code) {
            let ident = caps.get(1).unwrap().as_str().to_string();
            if let Some(val) = parse_cpp_u64(caps.get(2).unwrap().as_str()) {
                consts.insert(
                    ident,
                    ConstBinding {
                        value: val,
                        line: line_no,
                        comment: comment.clone(),
                    },
                );
            }
        }
        if let Some(caps) = pats.define_decl.captures(code) {
            let ident = caps.get(1).unwrap().as_str().to_string();
            if let Some(val) = parse_cpp_u64(caps.get(2).unwrap().as_str()) {
                consts.insert(
                    ident,
                    ConstBinding {
                        value: val,
                        line: line_no,
                        comment: comment.clone(),
                    },
                );
            }
        }
    }

    // Track whether we are currently inside a named ID table initializer block (`kIds{ { ... } }`).
    let mut in_id_table = false;
    let mut table_brace_depth: i32 = 0;
    let mut seen_ids_in_file: BTreeSet<u64> = BTreeSet::new();
    let mut recent_id_ref: Option<(usize, u64, String)> = None;

    for (idx, (code, comment)) in lines.iter().enumerate() {
        let line_no = idx + 1;
        let trimmed = code.trim();
        if trimmed.is_empty() {
            continue;
        }

        // Track entering/leaving ID table array initializers.
        if !in_id_table {
            let low = trimmed.to_ascii_lowercase();
            let looks_like_id_decl = (low.contains("kids")
                || low.contains("kaddr")
                || low.contains("kcontracts")
                || low.contains("idtable")
                || low.contains("address_ids")
                || (low.contains("array<id") || low.contains("id ") || low.contains("id_entry")))
                && trimmed.contains('{');
            if looks_like_id_decl {
                let opens = trimmed.chars().filter(|&c| c == '{').count() as i32;
                let closes = trimmed.chars().filter(|&c| c == '}').count() as i32;
                if opens > closes {
                    in_id_table = true;
                    table_brace_depth = opens - closes;
                }
            }
        } else {
            let opens = trimmed.chars().filter(|&c| c == '{').count() as i32;
            let closes = trimmed.chars().filter(|&c| c == '}').count() as i32;
            table_brace_depth += opens - closes;
            if table_brace_depth <= 0 {
                in_id_table = false;
                table_brace_depth = 0;
            }
        }

        // 1. Runtime version pins.
        for caps in pats.rel_version.captures_iter(code) {
            if let (Some(a), Some(b), Some(c)) = (
                caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()),
                caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok()),
                caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok()),
            ) {
                let d = caps
                    .get(4)
                    .and_then(|m| m.as_str().parse::<u32>().ok())
                    .unwrap_or(0);
                version_pins.push(ScannedVersionPin {
                    plugin: plugin.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    version: [a, b, c, d],
                    version_string: format!("{a}.{b}.{c}.{d}"),
                    raw_expr: caps.get(0).unwrap().as_str().trim().to_string(),
                });
            }
        }
        for caps in pats.packed_version.captures_iter(code) {
            if let (Some(a), Some(b), Some(c)) = (
                caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()),
                caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok()),
                caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok()),
            ) {
                let d = caps
                    .get(4)
                    .and_then(|m| m.as_str().parse::<u32>().ok())
                    .unwrap_or(0);
                version_pins.push(ScannedVersionPin {
                    plugin: plugin.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    version: [a, b, c, d],
                    version_string: format!("{a}.{b}.{c}.{d}"),
                    raw_expr: caps.get(0).unwrap().as_str().trim().to_string(),
                });
            }
        }
        for caps in pats.make_exe_version.captures_iter(code) {
            if let (Some(a), Some(b), Some(c)) = (
                caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()),
                caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok()),
                caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok()),
            ) {
                let d = caps
                    .get(4)
                    .and_then(|m| m.as_str().parse::<u32>().ok())
                    .unwrap_or(0);
                version_pins.push(ScannedVersionPin {
                    plugin: plugin.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    version: [a, b, c, d],
                    version_string: format!("{a}.{b}.{c}.{d}"),
                    raw_expr: caps.get(0).unwrap().as_str().trim().to_string(),
                });
            }
        }
        if !pats.packed_version.is_match(code) && !pats.rel_version.is_match(code) {
            for caps in pats.runtime_macro_version.captures_iter(code) {
                if let (Some(a), Some(b), Some(c)) = (
                    caps.get(1).and_then(|m| m.as_str().parse::<u32>().ok()),
                    caps.get(2).and_then(|m| m.as_str().parse::<u32>().ok()),
                    caps.get(3).and_then(|m| m.as_str().parse::<u32>().ok()),
                ) {
                    let d = caps
                        .get(4)
                        .and_then(|m| m.as_str().parse::<u32>().ok())
                        .unwrap_or(0);
                    let expr = caps.get(0).unwrap().as_str().trim().to_string();
                    if !version_pins.iter().any(|p| p.file == rel_path && p.version == [a, b, c, d]) {
                        version_pins.push(ScannedVersionPin {
                            plugin: plugin.to_string(),
                            file: rel_path.to_string(),
                            line: line_no,
                            version: [a, b, c, d],
                            version_string: format!("{a}.{b}.{c}.{d}"),
                            raw_expr: expr,
                        });
                    }
                }
            }
        }

        // 2. Named ID table entries (`{ "Name", 123456, "note" }`).
        for caps in pats.table_entry.captures_iter(code) {
            let label = caps.get(1).unwrap().as_str().trim();
            let id_tok = caps.get(2).unwrap().as_str().trim();
            let extra = caps.get(3).map(|m| m.as_str().trim()).unwrap_or("");
            if !infer_table_context_score(label, id_tok, extra, comment, in_id_table) {
                continue;
            }
            let Some(id) = resolve_token_u64(id_tok, &consts) else {
                continue;
            };
            if id == 0 {
                continue;
            }
            let note_text = extract_quoted_or_raw_note(extra);
            let combined_meta = format!("{note_text} {comment}");
            let (kind, rtti_class) = classify_reference(label, &note_text, comment);
            let expected_slot_index = parse_slot_from_text(&combined_meta);
            let subobject_offset = if kind == ScannedRefKind::VtableId {
                parse_subobject_offset_from_text(&combined_meta)
            } else {
                None
            };
            let min_slots = if kind == ScannedRefKind::VtableId {
                parse_min_slots_from_text(&combined_meta)
            } else {
                None
            };
            seen_ids_in_file.insert(id);
            recent_id_ref = Some((line_no, id, label.to_string()));
            references.push(ScannedReference {
                plugin: plugin.to_string(),
                file: rel_path.to_string(),
                line: line_no,
                label: label.to_string(),
                kind,
                id: Some(id),
                explicit_rva: None,
                variant_ids: Vec::new(),
                rtti_class,
                expected_slot_index,
                subobject_offset,
                min_slots,
                hook_strategy: None,
                source_pattern: "id_table".to_string(),
                note: if note_text.is_empty() {
                    if comment.is_empty() {
                        None
                    } else {
                        Some(comment.clone())
                    }
                } else {
                    Some(note_text)
                },
            });
        }

        // 3. Direct `REL::ID(...)` / `REL::ID{ ... }`.
        for caps in pats.rel_id.captures_iter(code) {
            let tok = caps.get(1).unwrap().as_str().trim();
            let Some(id) = resolve_token_u64(tok, &consts) else {
                continue;
            };
            if id == 0 {
                continue;
            }
            let const_comment = consts.get(tok).map(|b| b.comment.as_str()).unwrap_or("");
            let merged_comment = if comment.is_empty() {
                const_comment.to_string()
            } else if const_comment.is_empty() {
                comment.clone()
            } else {
                format!("{comment} {const_comment}")
            };
            let label = infer_label_for_direct_id(code, tok, &merged_comment, id);
            let (kind, rtti_class) = classify_reference(&label, "", &merged_comment);
            let expected_slot_index = parse_slot_from_text(&merged_comment);
            let subobject_offset = if kind == ScannedRefKind::VtableId {
                parse_subobject_offset_from_text(&merged_comment)
            } else {
                None
            };
            let min_slots = if kind == ScannedRefKind::VtableId {
                parse_min_slots_from_text(&merged_comment)
            } else {
                None
            };
            seen_ids_in_file.insert(id);
            recent_id_ref = Some((line_no, id, label.clone()));
            references.push(ScannedReference {
                plugin: plugin.to_string(),
                file: rel_path.to_string(),
                line: line_no,
                label,
                kind,
                id: Some(id),
                explicit_rva: None,
                variant_ids: Vec::new(),
                rtti_class,
                expected_slot_index,
                subobject_offset,
                min_slots,
                hook_strategy: None,
                source_pattern: "rel_id".to_string(),
                note: if merged_comment.is_empty() {
                    None
                } else {
                    Some(merged_comment)
                },
            });
        }

        // 4. `REL::RelocationID(se, ae[, vr])` and `REL::VariantID(se, ae, vr)`.
        for caps in pats.rel_reloc_id.captures_iter(code) {
            let ctor_name = caps.get(1).unwrap().as_str();
            let args_raw = caps.get(2).unwrap().as_str();
            let parts: Vec<&str> = args_raw.split(',').map(str::trim).filter(|s| !s.is_empty()).collect();
            if parts.len() < 2 {
                continue;
            }
            let se_id = resolve_token_u64(parts[0], &consts).filter(|&v| v > 0);
            let ae_id = resolve_token_u64(parts[1], &consts).filter(|&v| v > 0);
            let vr_arg = parts
                .get(2)
                .and_then(|p| resolve_token_u64(p, &consts))
                .filter(|&v| v > 0);

            let mut variant_ids = Vec::new();
            if let Some(v) = se_id {
                variant_ids.push(("se".to_string(), v));
            }
            if let Some(v) = ae_id {
                variant_ids.push(("ae".to_string(), v));
            }
            if let Some(v) = vr_arg {
                variant_ids.push(("vr".to_string(), v));
            }

            // Under VR, `VariantID(se, ae, vr_offset)` treats the 3rd arg as a raw offset,
            // while 2-arg `RelocationID(se, ae)` uses `se` without silently mixing editions.
            if ctor_name == "VariantID" && options.variant == RelocVariant::Vr {
                if let Some(vr_off) = vr_arg.and_then(|v| u32::try_from(v).ok()) {
                    let label = infer_label_for_direct_id(code, "", comment, u64::from(vr_off));
                    references.push(ScannedReference {
                        plugin: plugin.to_string(),
                        file: rel_path.to_string(),
                        line: line_no,
                        label,
                        kind: ScannedRefKind::ExplicitOffset,
                        id: None,
                        explicit_rva: Some(vr_off),
                        variant_ids,
                        rtti_class: None,
                        expected_slot_index: None,
                        subobject_offset: None,
                        min_slots: None,
                        hook_strategy: None,
                        source_pattern: "variant_id_vr_offset".to_string(),
                        note: if comment.is_empty() {
                            None
                        } else {
                            Some(comment.clone())
                        },
                    });
                }
                continue;
            }

            let chosen = match options.variant {
                RelocVariant::Se => se_id,
                RelocVariant::Ae => ae_id,
                RelocVariant::Vr => {
                    if parts.len() >= 3 {
                        vr_arg
                    } else {
                        se_id
                    }
                }
            };
            let Some(id) = chosen else {
                continue;
            };
            let label = infer_label_for_direct_id(code, "", comment, id);
            let (kind, rtti_class) = classify_reference(&label, "", comment);
            let expected_slot_index = parse_slot_from_text(comment);
            seen_ids_in_file.insert(id);
            recent_id_ref = Some((line_no, id, label.clone()));
            references.push(ScannedReference {
                plugin: plugin.to_string(),
                file: rel_path.to_string(),
                line: line_no,
                label,
                kind,
                id: Some(id),
                explicit_rva: None,
                variant_ids,
                rtti_class,
                expected_slot_index,
                subobject_offset: None,
                min_slots: None,
                hook_strategy: None,
                source_pattern: if ctor_name == "VariantID" {
                    "variant_id".to_string()
                } else {
                    "relocation_id".to_string()
                },
                note: if comment.is_empty() {
                    None
                } else {
                    Some(comment.clone())
                },
            });
        }

        // 5. `REL::Offset(0x1234)` explicit RVA pins (skip member offsets paired with an ID on the same line).
        let line_has_rel_id = code.contains("REL::ID(")
            || code.contains("REL::ID{")
            || code.contains("REL::RelocationID(")
            || code.contains("REL::RelocationID{")
            || code.contains("REL::VariantID(")
            || code.contains("REL::VariantID{");
        if !line_has_rel_id {
            for caps in pats.rel_offset.captures_iter(code) {
                let tok = caps.get(1).unwrap().as_str().trim();
                let Some(val) = resolve_token_u64(tok, &consts) else {
                    continue;
                };
                if val == 0 {
                    continue;
                }
                let Ok(rva) = u32::try_from(val) else {
                    continue;
                };
                let label = infer_label_for_direct_id(code, tok, comment, val);
                references.push(ScannedReference {
                    plugin: plugin.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    label,
                    kind: ScannedRefKind::ExplicitOffset,
                    id: None,
                    explicit_rva: Some(rva),
                    variant_ids: Vec::new(),
                    rtti_class: None,
                    expected_slot_index: None,
                    subobject_offset: None,
                    min_slots: None,
                    hook_strategy: None,
                    source_pattern: "rel_offset".to_string(),
                    note: if comment.is_empty() {
                        None
                    } else {
                        Some(comment.clone())
                    },
                });
            }
        }

        // 6. Hook installation call sites and vtable slot overrides.
        let nearby_ref = recent_id_ref
            .as_ref()
            .filter(|(ln, _, _)| line_no.saturating_sub(*ln) <= 3)
            .cloned();

        if let Some(caps) = pats.hook_write_call.captures(code) {
            let bytes = caps.get(1).unwrap().as_str();
            let (tid, tlbl) = nearby_ref
                .as_ref()
                .map(|(_, id, lbl)| (Some(*id), Some(lbl.clone())))
                .unwrap_or((None, None));
            if let Some(id) = tid {
                attach_hook_strategy_to_recent(references, id, StrategyKind::CallsitePatch);
            }
            hook_sites.push(ScannedHookSite {
                plugin: plugin.to_string(),
                file: rel_path.to_string(),
                line: line_no,
                mechanism: format!("write_call<{bytes}>"),
                strategy: Some(StrategyKind::CallsitePatch),
                target_id: tid,
                target_label: tlbl,
                slot_index: None,
            });
        }

        if let Some(caps) = pats.hook_write_branch.captures(code) {
            let bytes = caps.get(1).unwrap().as_str();
            let strat = if bytes == "5" {
                StrategyKind::InlineDetour5B
            } else {
                StrategyKind::InlineDetour14B
            };
            let (tid, tlbl) = nearby_ref
                .as_ref()
                .map(|(_, id, lbl)| (Some(*id), Some(lbl.clone())))
                .unwrap_or((None, None));
            if let Some(id) = tid {
                attach_hook_strategy_to_recent(references, id, strat);
            }
            hook_sites.push(ScannedHookSite {
                plugin: plugin.to_string(),
                file: rel_path.to_string(),
                line: line_no,
                mechanism: format!("write_branch<{bytes}>"),
                strategy: Some(strat),
                target_id: tid,
                target_label: tlbl,
                slot_index: None,
            });
        }

        if pats.hook_write_vfunc.is_match(code) {
            let slot_idx = parse_slot_from_text(code).or_else(|| parse_slot_from_text(comment));
            let (tid, tlbl) = nearby_ref
                .as_ref()
                .map(|(_, id, lbl)| (Some(*id), Some(lbl.clone())))
                .unwrap_or((None, None));
            if let Some(id) = tid {
                attach_hook_strategy_to_recent(references, id, StrategyKind::VtableSwap);
            }
            hook_sites.push(ScannedHookSite {
                plugin: plugin.to_string(),
                file: rel_path.to_string(),
                line: line_no,
                mechanism: "write_vfunc".to_string(),
                strategy: Some(StrategyKind::VtableSwap),
                target_id: tid,
                target_label: tlbl,
                slot_index: slot_idx,
            });
        }

        if let Some(caps) = pats.hook_detour_or_mh.captures(code) {
            let api = caps.get(1).unwrap().as_str();
            let (tid, tlbl) = nearby_ref
                .as_ref()
                .map(|(_, id, lbl)| (Some(*id), Some(lbl.clone())))
                .unwrap_or((None, None));
            if let Some(id) = tid {
                attach_hook_strategy_to_recent(references, id, StrategyKind::InlineDetour5B);
            }
            hook_sites.push(ScannedHookSite {
                plugin: plugin.to_string(),
                file: rel_path.to_string(),
                line: line_no,
                mechanism: api.to_string(),
                strategy: Some(StrategyKind::InlineDetour5B),
                target_id: tid,
                target_label: tlbl,
                slot_index: None,
            });
        }

        // `slots` is also a common name for ordinary array members, so ask for a sign of a vtable:
        // the receiver's name, or a function address being stored. A value that continues on the
        // next line cannot be judged here and is still reported.
        if let Some(caps) = pats.vtable_slot_assign.captures(code).filter(|caps| {
            let value = caps.get(3).map_or("", |m| m.as_str().trim());
            value.is_empty()
                || pats.vtable_receiver.is_match(&caps[1])
                || pats.function_address.is_match(value)
        }) {
            if let Some(slot_u64) = parse_cpp_u64(caps.get(2).unwrap().as_str()) {
                let slot_idx = usize::try_from(slot_u64).ok();
                let target_label = code
                    .split('=')
                    .nth(1)
                    .map(|rhs| rhs.trim().trim_end_matches(';').to_string());
                hook_sites.push(ScannedHookSite {
                    plugin: plugin.to_string(),
                    file: rel_path.to_string(),
                    line: line_no,
                    mechanism: "vtable_slot_override".to_string(),
                    strategy: Some(StrategyKind::VtableSwap),
                    target_id: None,
                    target_label,
                    slot_index: slot_idx,
                });
            }
        }
    }

    // Pass 2: Promote explicitly annotated `constexpr` Address Library ID constants that were not
    // already referenced via a literal `kIds` entry or `REL::ID(...)` call (e.g. `constexpr uint32_t
    // kLookupByEditorId = 47403; // libxse ID::TESForm::LookupByEditorID`).
    for (ident, binding) in &consts {
        if binding.value == 0 || seen_ids_in_file.contains(&binding.value) {
            continue;
        }
        if looks_like_form_id_comment(&binding.comment) {
            continue;
        }
        let explicit_label = pats
            .comment_id_tag
            .captures(&binding.comment)
            .map(|c| c.get(1).unwrap().as_str().replace("::", "."))
            .or_else(|| {
                pats.comment_rtti_tag
                    .captures(&binding.comment)
                    .map(|c| format!("{}.RTTI", c.get(1).unwrap().as_str().replace("::", ".")))
            })
            .or_else(|| {
                pats.note_vtable_sym
                    .captures(&binding.comment)
                    .map(|c| format!("{}.vtable", clean_underscored_rtti_name(c.get(1).unwrap().as_str())))
            });
        let Some(label) = explicit_label else {
            continue;
        };
        let (kind, rtti_class) = classify_reference(&label, "", &binding.comment);
        seen_ids_in_file.insert(binding.value);
        references.push(ScannedReference {
            plugin: plugin.to_string(),
            file: rel_path.to_string(),
            line: binding.line,
            label,
            kind,
            id: Some(binding.value),
            explicit_rva: None,
            variant_ids: Vec::new(),
            rtti_class,
            expected_slot_index: parse_slot_from_text(&binding.comment),
            subobject_offset: if kind == ScannedRefKind::VtableId {
                parse_subobject_offset_from_text(&binding.comment)
            } else {
                None
            },
            min_slots: if kind == ScannedRefKind::VtableId {
                parse_min_slots_from_text(&binding.comment)
            } else {
                None
            },
            hook_strategy: None,
            source_pattern: format!("const_decl:{ident}"),
            note: Some(binding.comment.clone()),
        });
    }
}

fn attach_hook_strategy_to_recent(
    references: &mut [ScannedReference],
    target_id: u64,
    strategy: StrategyKind,
) {
    if let Some(r) = references
        .iter_mut()
        .rev()
        .find(|r| r.id == Some(target_id))
    {
        if r.hook_strategy.is_none() {
            r.hook_strategy = Some(strategy);
        }
    }
}

fn extract_quoted_or_raw_note(extra: &str) -> String {
    let mut quoted = Vec::new();
    let mut chars = extra.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '"' {
            let mut s = String::new();
            while let Some(nc) = chars.next() {
                if nc == '\\' {
                    if let Some(esc) = chars.next() {
                        s.push(esc);
                    }
                } else if nc == '"' {
                    break;
                } else {
                    s.push(nc);
                }
            }
            if !s.is_empty() {
                quoted.push(s);
            }
        }
    }
    if !quoted.is_empty() {
        quoted.join(" | ")
    } else {
        extra.trim().trim_matches(&['{', '}'][..]).trim().to_string()
    }
}

fn infer_label_for_direct_id(code: &str, tok: &str, comment: &str, id: u64) -> String {
    let pats = patterns();
    if let Some(caps) = pats.comment_id_tag.captures(comment) {
        return caps.get(1).unwrap().as_str().replace("::", ".");
    }
    if let Some(caps) = pats.comment_rtti_tag.captures(comment) {
        return format!("{}.RTTI", caps.get(1).unwrap().as_str().replace("::", "."));
    }
    if let Some(caps) = pats.note_vtable_sym.captures(comment) {
        return format!("{}.vtable", clean_underscored_rtti_name(caps.get(1).unwrap().as_str()));
    }
    // If a symbolic constant identifier was passed (`REL::ID(kUnequipObjectId)`), clean it nicely.
    if !tok.is_empty()
        && tok
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        let cleaned = tok
            .strip_prefix('k')
            .filter(|rest| rest.chars().next().is_some_and(|c| c.is_ascii_uppercase()))
            .unwrap_or(tok);
        let cleaned = cleaned.strip_suffix("Id").unwrap_or(cleaned);
        if !cleaned.is_empty() {
            return cleaned.to_string();
        }
    }
    // Check LHS assignment identifier (`REL::Relocation<...> fnName{ REL::ID(...) }` or `auto target = REL::ID(...)`).
    if let Some(eq_pos) = code.find("REL::") {
        let lhs = code[..eq_pos].trim().trim_end_matches(&['=', '{', '(', ' '][..]);
        if let Some(ident) = lhs
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .rev()
            .find(|s| !s.is_empty() && !matches!(*s, "auto" | "const" | "constexpr" | "static" | "return"))
        {
            return ident.to_string();
        }
    }
    format!("id_{id}")
}

fn synthesize_outputs(
    manifest_name: &str,
    options: &ScanOptions,
    files_per_plugin: &BTreeMap<String, usize>,
    version_pins: &[ScannedVersionPin],
    references: &[ScannedReference],
    hook_sites: &[ScannedHookSite],
) -> (
    ContractManifest,
    ScannedHookPortfolio,
    Vec<PluginComponentSummary>,
    usize,
) {
    // 1. Collect unique ClassContracts (vtable IDs) first, keyed by (class_name, subobject_offset, vtable_id).
    let mut class_contracts_map: BTreeMap<(String, u32, u64), ClassContract> = BTreeMap::new();
    let mut primary_class_by_short_name: BTreeMap<String, (String, u32, u64)> = BTreeMap::new();

    for r in references {
        if r.kind == ScannedRefKind::VtableId {
            let Some(vid) = r.id else {
                continue;
            };
            let class_name = r
                .rtti_class
                .clone()
                .unwrap_or_else(|| r.label.clone());
            let sub_off = r.subobject_offset.unwrap_or(0);
            let key = (class_name.clone(), sub_off, vid);
            let entry = class_contracts_map.entry(key.clone()).or_insert_with(|| ClassContract {
                class_name: class_name.clone(),
                vtable_id: Some(vid),
                vtable_rva: None,
                subobject_offset: sub_off,
                min_slots: r.min_slots.unwrap_or(0),
                expected_bases: Vec::new(),
                expected_pure_slots: Vec::new(),
                expected_ctor_ids: Vec::new(),
                slot_checks: Vec::new(),
            });
            if let Some(ms) = r.min_slots {
                entry.min_slots = entry.min_slots.max(ms);
            }
            if sub_off == 0 {
                let short = class_name
                    .rsplit("::")
                    .next()
                    .unwrap_or(&class_name)
                    .to_string();
                primary_class_by_short_name
                    .entry(short)
                    .or_insert_with(|| key.clone());
                primary_class_by_short_name
                    .entry(class_name.clone())
                    .or_insert(key);
            }
        }
    }

    // 2. Deduplicate FunctionContracts by Address Library ID (or explicit RVA) and wire slot
    // expectations onto matching ClassContracts when explicitly annotated.
    let mut func_by_id: BTreeMap<u64, (FunctionContract, BTreeSet<String>, ScannedRefKind)> =
        BTreeMap::new();
    let mut func_by_rva: BTreeMap<u32, (FunctionContract, BTreeSet<String>)> = BTreeMap::new();

    for r in references {
        if r.kind == ScannedRefKind::VtableId {
            continue;
        }
        if let Some(id) = r.id {
            let require_fn = matches!(
                r.kind,
                ScannedRefKind::FunctionId | ScannedRefKind::ConstructorId
            );
            let resolved_vtable_class = r.expected_slot_index.and_then(|_| {
                r.rtti_class.as_ref().and_then(|c| {
                    primary_class_by_short_name
                        .get(c)
                        .or_else(|| {
                            c.rsplit("::")
                                .next()
                                .and_then(|s| primary_class_by_short_name.get(s))
                        })
                        .map(|(full, _, _)| full.clone())
                })
            });

            let entry = func_by_id.entry(id).or_insert_with(|| {
                (
                    FunctionContract {
                        label: r.label.clone(),
                        id: Some(id),
                        rva: None,
                        require_function_entry: require_fn,
                        require_hook_strategy: r.hook_strategy,
                        require_unique_sig: false,
                        expected_vtable_class: resolved_vtable_class.clone(),
                        expected_slot_index: if resolved_vtable_class.is_some() {
                            r.expected_slot_index
                        } else {
                            None
                        },
                    },
                    BTreeSet::new(),
                    r.kind,
                )
            });
            // Prefer more descriptive labels over fallback `id_<N>` names.
            if entry.0.label.starts_with("id_") && !r.label.starts_with("id_") {
                entry.0.label = r.label.clone();
            }
            if entry.0.require_hook_strategy.is_none() && r.hook_strategy.is_some() {
                entry.0.require_hook_strategy = r.hook_strategy;
            }
            if entry.0.expected_slot_index.is_none()
                && resolved_vtable_class.is_some()
                && r.expected_slot_index.is_some()
            {
                entry.0.expected_vtable_class = resolved_vtable_class.clone();
                entry.0.expected_slot_index = r.expected_slot_index;
            }
            entry.1.insert(r.plugin.clone());

            // Also add explicit slot check to the owning ClassContract when both class & slot match.
            if let (Some(slot_idx), Some(cls_key_name)) =
                (r.expected_slot_index, r.rtti_class.as_ref())
            {
                let matching_key = primary_class_by_short_name
                    .get(cls_key_name.as_str())
                    .or_else(|| {
                        cls_key_name
                            .rsplit("::")
                            .next()
                            .and_then(|s| primary_class_by_short_name.get(s))
                    })
                    .cloned();
                if let Some(key) = matching_key {
                    if let Some(cc) = class_contracts_map.get_mut(&key) {
                        if !cc.slot_checks.iter().any(|s| s.slot_index == slot_idx) {
                            cc.slot_checks.push(SlotExpectation {
                                slot_index: slot_idx,
                                label: r.label.clone(),
                                expected_id: Some(id),
                                expect_pure_stub: Some(false),
                                expect_adjustor_delta: None,
                                require_function_entry: true,
                                expect_same_target_as_primary_slot: None,
                                require_hook_strategy: r.hook_strategy,
                            });
                            cc.min_slots = cc.min_slots.max(slot_idx + 1);
                        }
                    }
                }
            }
        } else if options.include_explicit_offsets {
            if let Some(rva) = r.explicit_rva {
                let entry = func_by_rva.entry(rva).or_insert_with(|| {
                    (
                        FunctionContract {
                            label: r.label.clone(),
                            id: None,
                            rva: Some(rva),
                            require_function_entry: true,
                            require_hook_strategy: r.hook_strategy,
                            require_unique_sig: false,
                            expected_vtable_class: None,
                            expected_slot_index: None,
                        },
                        BTreeSet::new(),
                    )
                });
                entry.1.insert(r.plugin.clone());
            }
        }
    }

    // Sort slot_checks deterministically on each ClassContract.
    let mut classes: Vec<ClassContract> = class_contracts_map.into_values().collect();
    for cc in &mut classes {
        cc.slot_checks.sort_by_key(|s| s.slot_index);
    }

    let mut functions: Vec<FunctionContract> = Vec::with_capacity(func_by_id.len() + func_by_rva.len());
    let mut hooks: Vec<ScannedHookEntry> = Vec::new();

    for (fc, plugins_set, kind) in func_by_id.into_values() {
        let include_in_hooks = matches!(
            kind,
            ScannedRefKind::FunctionId | ScannedRefKind::ConstructorId
        ) && (fc.require_hook_strategy.is_some()
            || fc.expected_slot_index.is_some());
        if include_in_hooks {
            hooks.push(ScannedHookEntry {
                name: fc.label.clone(),
                id: fc.id,
                rva: fc.rva,
                strategy: fc.require_hook_strategy,
                expected_vtable_class: fc.expected_vtable_class.clone(),
                expected_slot_index: fc.expected_slot_index,
                plugins: plugins_set.into_iter().collect(),
            });
        }
        functions.push(fc);
    }
    for (fc, plugins_set) in func_by_rva.into_values() {
        if fc.require_hook_strategy.is_some() {
            hooks.push(ScannedHookEntry {
                name: fc.label.clone(),
                id: None,
                rva: fc.rva,
                strategy: fc.require_hook_strategy,
                expected_vtable_class: None,
                expected_slot_index: None,
                plugins: plugins_set.into_iter().collect(),
            });
        }
        functions.push(fc);
    }

    functions.sort_by(|a, b| a.label.cmp(&b.label).then_with(|| a.id.cmp(&b.id)));
    hooks.sort_by(|a, b| a.name.cmp(&b.name).then_with(|| a.id.cmp(&b.id)));

    // 3. Per-plugin rollups.
    let mut all_unique_ids: BTreeSet<u64> = BTreeSet::new();
    let mut plugin_names: BTreeSet<String> = files_per_plugin.keys().cloned().collect();
    for r in references {
        if let Some(id) = r.id {
            all_unique_ids.insert(id);
        }
        plugin_names.insert(r.plugin.clone());
    }

    let mut plugins = Vec::with_capacity(plugin_names.len());
    for pname in plugin_names {
        let mut p_ids: BTreeSet<u64> = BTreeSet::new();
        let mut p_labels: BTreeSet<String> = BTreeSet::new();
        let mut fn_cnt = 0usize;
        let mut vt_cnt = 0usize;
        let mut rtti_cnt = 0usize;
        let mut data_cnt = 0usize;
        let mut off_cnt = 0usize;
        let mut seen_kind_id: BTreeSet<(ScannedRefKind, u64)> = BTreeSet::new();

        for r in references.iter().filter(|r| r.plugin == pname) {
            p_labels.insert(r.label.clone());
            if let Some(id) = r.id {
                p_ids.insert(id);
                if seen_kind_id.insert((r.kind, id)) {
                    match r.kind {
                        ScannedRefKind::FunctionId | ScannedRefKind::ConstructorId => fn_cnt += 1,
                        ScannedRefKind::VtableId => vt_cnt += 1,
                        ScannedRefKind::RttiTypeId => rtti_cnt += 1,
                        ScannedRefKind::DataId => data_cnt += 1,
                        ScannedRefKind::ExplicitOffset => off_cnt += 1,
                    }
                }
            } else if r.kind == ScannedRefKind::ExplicitOffset {
                off_cnt += 1;
            }
        }

        let p_versions: Vec<String> = version_pins
            .iter()
            .filter(|v| v.plugin == pname)
            .map(|v| v.version_string.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();

        let p_hooks = hook_sites.iter().filter(|h| h.plugin == pname).count();

        plugins.push(PluginComponentSummary {
            plugin: pname.clone(),
            files_scanned: files_per_plugin.get(&pname).copied().unwrap_or(0),
            runtime_versions: p_versions,
            unique_id_count: p_ids.len(),
            function_count: fn_cnt,
            vtable_count: vt_cnt,
            rtti_count: rtti_cnt,
            data_count: data_cnt,
            explicit_offset_count: off_cnt,
            hook_site_count: p_hooks,
            contract_labels: p_labels.into_iter().collect(),
        });
    }

    let manifest = ContractManifest {
        schema: CONTRACT_MANIFEST_SCHEMA.to_string(),
        name: manifest_name.to_string(),
        module_name: options.module_name.clone(),
        functions,
        classes,
    };

    let hook_portfolio = ScannedHookPortfolio {
        schema: SCANNED_HOOK_PORTFOLIO_SCHEMA.to_string(),
        hooks,
    };

    (manifest, hook_portfolio, plugins, all_unique_ids.len())
}

fn build_scan_plain_english(
    files_scanned: usize,
    plugin_count: usize,
    unique_id_count: usize,
    version_pins: &[ScannedVersionPin],
    manifest: &ContractManifest,
    hook_sites: &[ScannedHookSite],
) -> String {
    let unique_versions: Vec<String> = version_pins
        .iter()
        .map(|v| v.version_string.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let version_clause = if unique_versions.is_empty() {
        "No hardcoded runtime version pin was found.".to_string()
    } else if unique_versions.len() == 1 {
        format!("Runtime version pin detected: {}.", unique_versions[0])
    } else {
        format!(
            "Multiple runtime version pins detected ({}) — check if plugins target different game builds.",
            unique_versions.join(", ")
        )
    };

    let slot_checks: usize = manifest.classes.iter().map(|c| c.slot_checks.len()).sum();

    format!(
        "Scanned {files_scanned} C/C++ source file(s) across {plugin_count} plugin(s) and found {unique_id_count} unique Address Library ID(s) \
         ({} function/data contract(s), {} RTTI vtable contract(s) with {slot_checks} pinned virtual slot(s), and {} hook/vtable override site(s)). {version_clause}",
        manifest.functions.len(),
        manifest.classes.len(),
        hook_sites.len(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(label: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "callscope_scanner_test_{label}_{}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn slot_overrides_need_a_vtable_or_a_function_address() {
        let root = std::env::temp_dir().join(format!("callscope_slots_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        fs::write(
            root.join("slots.cpp"),
            r#"
struct Foo { int slots[4]; };
void copy(Foo& dst, const Foo& src) { dst.slots[0] = src.slots[0]; }
void ordinary(Foo& f, int n) {
    f.slots[1] = 5;
    f.slots[2] = n & 3;
    if (g_vtbl.slots[3] == 0) return;
}
void install() {
    g_vtbl.slots[10] = original;
    table->slots[11] = &MyFunction;
    table.slots[12] = reinterpret_cast<std::uintptr_t>(MyFunction);
    table.slots[13] = MyHook;
    table.slots[14] =
        &MyFunction;
    state.vtable->slots[0x0F] = saved;
}
"#,
        )
        .unwrap();
        let report = scan_plugin_sources(&[root.as_path()], &ScanOptions::default()).unwrap();
        let slots: Vec<Option<usize>> = report.hook_sites.iter().map(|h| h.slot_index).collect();
        let _ = fs::remove_dir_all(&root);
        assert_eq!(slots, (10..16).map(Some).collect::<Vec<_>>());
    }

    #[test]
    fn scans_commonlib_and_sfse_patterns_without_form_id_false_positives() {
        let root = temp_dir("patterns");
        let plugin_a = root.join("PluginAlpha").join("src");
        let plugin_b = root.join("PluginBeta").join("src");
        fs::create_dir_all(&plugin_a).unwrap();
        fs::create_dir_all(&plugin_b).unwrap();

        fs::write(
            plugin_a.join("main.cpp"),
            r#"
// Commented-out placeholder REL::ID{ 0 } and REL::ID(999999) must be ignored!
/* Block comment REL::ID(888888) must also be ignored! */
constexpr REL::Version kRuntime{ 1, 16, 244, 0 };
constexpr std::uint32_t kLookupByEditorId = 47403; // libxse ID::TESForm::LookupByEditorID
constexpr std::uint32_t kEquipManagerRttiId = 860014; // RTTI::ActorEquipManager
constexpr std::uint32_t kUnequipObjectId = 101951; // ID::ActorEquipManager::UnequipObject
constexpr std::uint32_t kCreditsFormId = 0x0000000F; // MyGame.esm MISC Credits (not an addrlib ID)

struct Id { const char* name; std::uint32_t id; const char* note; };
constexpr std::array<Id, 5> kIds{ {
    { "GameVM.Singleton", 937585, "libxse" },
    { "IMenu.vtable.primary", 475515, "libxse VTABLE_IMenu, checked by RTTI" },
    { "IMenu.vtable.BSInputEventUser", 475517, "libxse VTABLE_IMenu[1], checked by RTTI" }, // +0x10, 10 slots
    { "IMenu.RTTI", 844868, "libxse RTTI_IMenu" },
    { "IMenu.LoadMovie", 130618, "libxse, checked as vtable slot 0x06" },
} };

void init() {
    auto fn = REL::ID(kUnequipObjectId).offset();
    auto direct = REL::ID{ 130475 }.offset();
    auto zero = REL::ID{ 0 };
    g_vtbl.slots[0x06] = reinterpret_cast<std::uintptr_t>(&MyHook);
}
"#,
        )
        .unwrap();

        fs::write(
            plugin_b.join("hooks.cpp"),
            r#"
constexpr std::uint32_t kRuntime_1_16_244 = (1u << 24) | (16u << 16) | (244u << 4);
struct QuestMarker { const char* esm; std::uint32_t formId; std::uint32_t stage; const char* name; };
constexpr std::array<QuestMarker, 2> kMarkers{ {
    { "ExampleMission.esm", 0x000816u, 10u, "Start" },
    { "ExampleQuest.esp", 2048, 20u, "Next" },
} };
void install() {
    REL::Relocation<std::uintptr_t> target{ REL::RelocationID(11111, 22222) };
    trampoline.write_call<5>(target.address(), &HookFn);
    REL::Offset pinned{ 0x1234 };
}
"#,
        )
        .unwrap();

        let report = scan_plugin_sources(&[root.as_path()], &ScanOptions::default()).unwrap();
        assert_eq!(report.files_scanned, 2);
        assert_eq!(report.plugin_count, 2);
        // Commented-out IDs (999999, 888888), zero ID, form ID (0xF), and .esm/.esp FormID rows must NOT appear!
        let all_ids: BTreeSet<u64> = report.references.iter().filter_map(|r| r.id).collect();
        assert!(!all_ids.contains(&999999));
        assert!(!all_ids.contains(&888888));
        assert!(!all_ids.contains(&0));
        assert!(!all_ids.contains(&0xF));
        assert!(!all_ids.contains(&0x816));
        assert!(!all_ids.contains(&2048));

        // Expected real IDs must all be discovered.
        for expected in [
            937585u64, 475515, 475517, 844868, 130618, 101951, 130475, 47403, 860014, 22222,
        ] {
            assert!(
                all_ids.contains(&expected),
                "missing expected ID {expected} in scanned set: {all_ids:?}"
            );
        }

        // Verify vtable ClassContracts got subobject_offset, min_slots, and slot_checks!
        assert_eq!(report.manifest.classes.len(), 2);
        let primary_imenu = report
            .manifest
            .classes
            .iter()
            .find(|c| c.class_name == "IMenu" && c.subobject_offset == 0)
            .expect("primary IMenu class contract");
        assert_eq!(primary_imenu.vtable_id, Some(475515));
        assert_eq!(primary_imenu.slot_checks.len(), 1);
        assert_eq!(primary_imenu.slot_checks[0].slot_index, 6);
        assert_eq!(primary_imenu.slot_checks[0].expected_id, Some(130618));

        let sec_imenu = report
            .manifest
            .classes
            .iter()
            .find(|c| c.class_name == "IMenu" && c.subobject_offset == 0x10)
            .expect("secondary IMenu class contract at +0x10");
        assert_eq!(sec_imenu.vtable_id, Some(475517));
        assert_eq!(sec_imenu.min_slots, 10);

        // Verify data/RTTI contracts do not require function entry, while function contracts do.
        let vm_singleton = report
            .manifest
            .functions
            .iter()
            .find(|f| f.id == Some(937585))
            .unwrap();
        assert!(!vm_singleton.require_function_entry);
        let imenu_rtti = report
            .manifest
            .functions
            .iter()
            .find(|f| f.id == Some(844868))
            .unwrap();
        assert!(!imenu_rtti.require_function_entry);
        let load_movie = report
            .manifest
            .functions
            .iter()
            .find(|f| f.id == Some(130618))
            .unwrap();
        assert!(load_movie.require_function_entry);
        assert_eq!(load_movie.expected_vtable_class.as_deref(), Some("IMenu"));
        assert_eq!(load_movie.expected_slot_index, Some(6));

        // Verify `write_call<5>` bound `CallsitePatch` onto `RelocationID(11111, 22222)` (AE=22222).
        let hook_fn = report
            .manifest
            .functions
            .iter()
            .find(|f| f.id == Some(22222))
            .unwrap();
        assert_eq!(hook_fn.require_hook_strategy, Some(StrategyKind::CallsitePatch));
        assert!(report
            .hook_portfolio
            .hooks
            .iter()
            .any(|h| h.id == Some(22222) && h.strategy == Some(StrategyKind::CallsitePatch)));

        // Both plugins pinned runtime 1.16.244.0.
        assert!(report
            .version_pins
            .iter()
            .all(|v| v.version == [1, 16, 244, 0]));
        assert!(report.plain_english_summary.contains("1.16.244.0"));

        // Verify `--variant se` selects 11111 instead of 22222.
        let se_report = scan_plugin_sources(
            &[root.as_path()],
            &ScanOptions {
                variant: RelocVariant::Se,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        assert!(se_report
            .manifest
            .functions
            .iter()
            .any(|f| f.id == Some(11111)));

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn relocation_id_zero_vr_variant_and_same_line_offset_rules() {
        let root = temp_dir("reloc_variants");
        let src = root.join("PluginV").join("src");
        fs::create_dir_all(&src).unwrap();
        fs::write(
            src.join("variants.cpp"),
            r#"
void f() {
    auto a = REL::RelocationID(12345, 0);
    auto b = REL::RelocationID(0, 67890);
    auto c = REL::RelocationID(11111, 22222);
    auto d = REL::VariantID(33333, 44444, 0x1A0);
    auto e = REL::ID(55555).address() + REL::Offset(0x3A).offset();
}
"#,
        )
        .unwrap();

        let ae = scan_plugin_sources(
            &[root.as_path()],
            &ScanOptions {
                variant: RelocVariant::Ae,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        let ae_ids: BTreeSet<u64> = ae.references.iter().filter_map(|r| r.id).collect();
        assert!(!ae_ids.contains(&12345), "AE must not fall back to SE ID when ae=0: {ae_ids:?}");
        assert!(ae_ids.contains(&67890));
        assert!(ae_ids.contains(&22222));
        assert!(ae_ids.contains(&55555));
        assert!(
            !ae.references
                .iter()
                .any(|r| r.kind == ScannedRefKind::ExplicitOffset && r.explicit_rva == Some(0x3A)),
            "same-line REL::Offset(0x3A) with REL::ID(55555) must not emit standalone ExplicitOffset: {:?}",
            ae.references
        );

        let se = scan_plugin_sources(
            &[root.as_path()],
            &ScanOptions {
                variant: RelocVariant::Se,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        let se_ids: BTreeSet<u64> = se.references.iter().filter_map(|r| r.id).collect();
        assert!(se_ids.contains(&12345));
        assert!(!se_ids.contains(&67890), "SE must not fall back to AE ID when se=0: {se_ids:?}");
        assert!(se_ids.contains(&11111));

        let vr = scan_plugin_sources(
            &[root.as_path()],
            &ScanOptions {
                variant: RelocVariant::Vr,
                ..ScanOptions::default()
            },
        )
        .unwrap();
        let vr_ids: BTreeSet<u64> = vr.references.iter().filter_map(|r| r.id).collect();
        assert!(vr_ids.contains(&11111), "2-arg RelocationID under VR must select SE ID: {vr_ids:?}");
        assert!(!vr_ids.contains(&33333) && !vr_ids.contains(&44444));
        assert!(
            vr.references
                .iter()
                .any(|r| r.kind == ScannedRefKind::ExplicitOffset && r.explicit_rva == Some(0x1A0)),
            "3-arg VariantID under VR must emit ExplicitOffset(0x1A0): {:?}",
            vr.references
        );

        let _ = fs::remove_dir_all(&root);
    }
}
