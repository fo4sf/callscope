//! x86-64 instruction decoding, non-`.pdata` leaf discovery & bounding,
//! transparent/IAT/`this`-adjustor thunk detection, indirect-call classification,
//! RIP-relative xref & nearby-store tracking, and RIP-displacement masking.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use iced_x86::{Code, Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use pe64::{AddrRange, Pe64};
use rayon::prelude::*;

use crate::{
    CallEdge, CallKind, DataXref, FunctionProvenance, IndirectCallSite, IndirectKind, IntraBranch,
    ResolvedImport, StoreTarget, ThunkTarget, XrefKind,
};

/// Upper bound on bytes decoded when bounding a single non-`.pdata` inferred leaf function.
const MAX_INFERRED_LEAF_BYTES: usize = 8192;

/// Maximum number of lookahead instructions after a RIP-relative load (`lea`/`mov reg, [rip+...]`)
/// when scanning for a nearby store (`mov [base+off], reg`) into an object field.
const STORE_LOOKAHEAD_INSNS: usize = 8;

/// Maximum transparent thunk hop depth before aborting to prevent cycles.
const MAX_THUNK_HOPS: usize = 16;

/// Intermediate function descriptor before full instruction analysis.
#[derive(Debug, Clone)]
pub(crate) struct RawFuncSpec {
    pub primary_rva: u32,
    pub chunks: Vec<AddrRange>,
    pub is_leaf_inferred: bool,
    pub provenance: FunctionProvenance,
}

impl RawFuncSpec {
    #[inline]
    pub fn contains_rva(&self, rva: u32) -> bool {
        self.chunks.iter().any(|c| c.contains(rva))
    }
}

/// Immediate (single-hop) thunk classification for a function.
#[derive(Debug, Clone)]
pub(crate) enum ImmediateThunk {
    /// Unconditional `jmp rel32`/`jmp rel8` directly to another executable RVA.
    DirectJump(u32),
    /// Unconditional `jmp qword ptr [rip+disp32]` targeting a known IAT import slot.
    IatJump(ResolvedImport),
    /// MSVC multiple-inheritance `this`-adjustor thunk (`add/sub/lea rcx, disp; jmp target`).
    ThisAdjustor { target_rva: u32, displacement: i64 },
}

/// Raw call/tail-call candidate emitted during per-function parallel decode,
/// prior to transparent thunk unwrapping.
#[derive(Debug, Clone)]
pub(crate) struct RawCallSite {
    pub caller_rva: u32,
    pub site_rva: u32,
    pub raw_target_rva: u32,
    pub is_tail: bool,
    pub direct_import: Option<Box<ResolvedImport>>,
}

/// Per-function parallel decode artifact.
#[derive(Debug, Clone)]
pub(crate) struct DecodedFunction {
    pub primary_rva: u32,
    pub chunks: Vec<AddrRange>,
    pub is_leaf_inferred: bool,
    pub provenance: FunctionProvenance,
    pub size_bytes: u32,
    pub insn_count: u32,
    pub raw_thunk: Option<ImmediateThunk>,
    pub raw_calls: Vec<RawCallSite>,
    pub indirect_calls: Vec<IndirectCallSite>,
    pub data_xrefs: Vec<DataXref>,
    pub intra_branches: Vec<IntraBranch>,
}

/// Canonical lowercase register name (e.g. `"rax"`, `"rcx"`, `"r10"`).
pub(crate) fn register_name(reg: Register) -> String {
    format!("{reg:?}").to_ascii_lowercase()
}

/// Build a [`ResolvedImport`] from a [`pe64::ImportEntry`].
pub(crate) fn resolved_import_from(entry: &pe64::ImportEntry) -> ResolvedImport {
    ResolvedImport {
        iat_rva: entry.iat_rva,
        dll: entry.dll.clone(),
        name: entry.name.clone(),
        ordinal: entry.ordinal,
    }
}

/// Extract a signed 64-bit immediate from operand `op_idx`, if it is an immediate operand.
fn signed_immediate(insn: &Instruction, op_idx: u32) -> Option<i64> {
    match insn.op_kind(op_idx) {
        OpKind::Immediate8 => Some(insn.immediate8() as i64),
        OpKind::Immediate8_2nd => Some(insn.immediate8_2nd() as i64),
        OpKind::Immediate16 => Some(insn.immediate16() as i64),
        OpKind::Immediate32 => Some(insn.immediate32() as i64),
        OpKind::Immediate64 => Some(insn.immediate64() as i64),
        OpKind::Immediate8to16 => Some(insn.immediate8to16() as i64),
        OpKind::Immediate8to32 => Some(insn.immediate8to32() as i64),
        OpKind::Immediate8to64 => Some(insn.immediate8to64()),
        OpKind::Immediate32to64 => Some(insn.immediate32to64()),
        _ => None,
    }
}

/// Check if an executable RVA looks like a plausible instruction start
/// (file-backed, not `0xCC` `int3` padding, not invalid, not zero-fill `00 00`).
fn is_plausible_code_start(pe: &Pe64, rva: u32) -> bool {
    if !pe.is_exec_rva(rva) {
        return false;
    }
    let Some(first_byte) = pe.read_u8(rva) else {
        return false;
    };
    if first_byte == 0xCC {
        return false;
    }
    if first_byte == 0x00 && pe.read_u8(rva.saturating_add(1)) == Some(0x00) {
        return false;
    }
    let len = pe
        .section_of_rva(rva)
        .map(|s| {
            let backed_end = s.virtual_address.saturating_add(s.file_backed_size());
            (backed_end.saturating_sub(rva) as usize).min(15)
        })
        .unwrap_or(0);
    if len == 0 {
        return false;
    }
    let Some(bytes) = pe.slice_rva(rva, len) else {
        return false;
    };
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(rva), DecoderOptions::NONE);
    let insn = decoder.decode();
    !insn.is_invalid() && insn.code() != Code::Int3
}

/// Decode a single chunk to harvest direct `call rel32`, external `jmp rel32`, and
/// executable `lea reg, [rip+disp]` target RVAs not already covered by `.pdata`.
fn scan_chunk_for_leaf_targets(pe: &Pe64, chunks: &[AddrRange], chunk: AddrRange) -> Vec<u32> {
    let mut targets = Vec::new();
    let Some(bytes) = pe.slice_rva(chunk.start, chunk.len() as usize) else {
        return targets;
    };
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
    let mut insn = Instruction::default();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            continue;
        }
        let next_rva = pe.va_to_rva(insn.next_ip());
        match insn.flow_control() {
            FlowControl::Call => {
                if let Some(target_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    // Ignore PIC `call $+5` idioms targeting the very next instruction inside self.
                    let is_pic_next = next_rva == Some(target_rva)
                        && chunks.iter().any(|c| c.contains(target_rva));
                    if !is_pic_next
                        && pe.is_exec_rva(target_rva)
                        && pe.func_containing(target_rva).is_none()
                    {
                        targets.push(target_rva);
                    }
                }
            }
            FlowControl::UnconditionalBranch => {
                if let Some(target_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    let is_internal = chunks.iter().any(|c| c.contains(target_rva));
                    if !is_internal
                        && pe.is_exec_rva(target_rva)
                        && pe.func_containing(target_rva).is_none()
                    {
                        targets.push(target_rva);
                    }
                }
            }
            _ => {
                if insn.mnemonic() == Mnemonic::Lea && insn.is_ip_rel_memory_operand() {
                    if let Some(target_rva) = pe.va_to_rva(insn.ip_rel_memory_address()) {
                        let is_internal = chunks.iter().any(|c| c.contains(target_rva));
                        if !is_internal
                            && pe.is_exec_rva(target_rva)
                            && pe.func_containing(target_rva).is_none()
                        {
                            targets.push(target_rva);
                        }
                    }
                }
            }
        }
    }

    targets
}

/// Bound an inferred non-`.pdata` leaf function starting at `start_rva` by decoding forward
/// until `ret` / external `jmp` / `int3` / invalid / next known function start / section end,
/// while tracking forward intra-function branches so early returns inside `if/else` blocks
/// do not truncate the function prematurely.
fn bound_inferred_leaf(
    pe: &Pe64,
    start_rva: u32,
    known_starts: &BTreeSet<u32>,
    pdata_starts: &[u32],
) -> Option<AddrRange> {
    let sec = pe.section_of_rva(start_rva)?;
    if !sec.is_exec() {
        return None;
    }
    let sec_backed_end = sec.virtual_address.saturating_add(sec.file_backed_size());
    if start_rva >= sec_backed_end {
        return None;
    }

    let mut hard_limit = sec_backed_end.min(start_rva.saturating_add(MAX_INFERRED_LEAF_BYTES as u32));

    // Clamp by the nearest `.pdata` chunk start strictly after `start_rva`.
    let p_idx = pdata_starts.partition_point(|&s| s <= start_rva);
    if let Some(&next_pdata) = pdata_starts.get(p_idx) {
        hard_limit = hard_limit.min(next_pdata);
    }

    // Clamp by the nearest other known function start strictly after `start_rva`.
    if let Some(&next_known) = known_starts.range((start_rva.saturating_add(1))..).next() {
        hard_limit = hard_limit.min(next_known);
    }

    let max_len = hard_limit.saturating_sub(start_rva) as usize;
    if max_len == 0 {
        return None;
    }
    let bytes = pe.slice_rva(start_rva, max_len)?;

    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(start_rva), DecoderOptions::NONE);
    let mut insn = Instruction::default();

    let mut end_rva = start_rva;
    let mut last_non_pad_end = start_rva;
    let mut max_internal_target = start_rva;
    let mut decoded_any = false;

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        let insn_rva = pe.va_to_rva(insn.ip())?;
        let next_rva = insn_rva.saturating_add(insn.len() as u32);

        if insn.is_invalid() || insn.code() == Code::Int3 {
            break;
        }
        // Zero-fill (`00 00` = `add byte ptr [rax], al`) after decoding real instructions is padding.
        if decoded_any
            && insn.len() == 2
            && pe.slice_rva(insn_rva, 2) == Some(&[0x00, 0x00])
            && insn_rva >= max_internal_target
        {
            break;
        }

        decoded_any = true;
        end_rva = next_rva;
        if insn.mnemonic() != Mnemonic::Nop {
            last_non_pad_end = next_rva;
        }

        match insn.flow_control() {
            FlowControl::Return | FlowControl::IndirectBranch => {
                if next_rva > max_internal_target {
                    break;
                }
            }
            FlowControl::Exception => {
                // `ud2` and similar traps end execution unless a forward branch skips over them.
                if next_rva > max_internal_target {
                    break;
                }
            }
            FlowControl::ConditionalBranch => {
                if let Some(target_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    if target_rva > start_rva
                        && target_rva < hard_limit
                        && !known_starts.contains(&target_rva)
                    {
                        max_internal_target = max_internal_target.max(target_rva);
                    }
                }
            }
            FlowControl::UnconditionalBranch => {
                if let Some(target_rva) = pe.va_to_rva(insn.near_branch_target()) {
                    let is_short_internal = insn.code() == Code::Jmp_rel8_64
                        && target_rva >= start_rva
                        && target_rva < hard_limit
                        && !known_starts.contains(&target_rva);
                    let is_known_internal = target_rva > start_rva
                        && target_rva <= max_internal_target
                        && !known_starts.contains(&target_rva);

                    if is_short_internal {
                        max_internal_target = max_internal_target.max(target_rva);
                    }

                    if !(is_short_internal || is_known_internal) && next_rva > max_internal_target {
                        break;
                    }
                } else if next_rva > max_internal_target {
                    break;
                }
            }
            _ => {}
        }
    }

    let final_end = if last_non_pad_end > start_rva {
        last_non_pad_end
    } else {
        end_rva
    };
    if final_end > start_rva {
        Some(AddrRange::new(start_rva, final_end))
    } else {
        None
    }
}

fn provenance_rank(p: FunctionProvenance) -> u8 {
    match p {
        FunctionProvenance::Pdata => 6,
        FunctionProvenance::Export => 5,
        FunctionProvenance::EntryPoint => 4,
        FunctionProvenance::EhHandler => 3,
        FunctionProvenance::ReferencedLeaf => 2,
        FunctionProvenance::Gfids => 1,
        FunctionProvenance::UnreferencedGap => 0,
    }
}

fn record_provenance(
    prov_map: &mut HashMap<u32, FunctionProvenance>,
    rva: u32,
    prov: FunctionProvenance,
) {
    match prov_map.get_mut(&rva) {
        Some(existing) => {
            if provenance_rank(prov) > provenance_rank(*existing) {
                *existing = prov;
            }
        }
        None => {
            prov_map.insert(rva, prov);
        }
    }
}

/// Discover all functions: every `.pdata` function (preserving primary + chained cold chunks)
/// plus all inferred non-`.pdata` leaf functions seeded from `.pdata` direct calls/jumps,
/// entry point, exports, unwind handlers, executable `DIR64` data pointers, `GFIDS`, and
/// transitive calls/jumps from discovered leaves. When `include_unreferenced` is true, also
/// scans uncovered executable-section gaps for unreferenced non-`.pdata` leaf functions.
pub(crate) fn discover_all_functions_with_options(
    pe: &Pe64,
    sequential: bool,
    include_unreferenced: bool,
) -> Vec<RawFuncSpec> {
    let mut specs: Vec<RawFuncSpec> = pe
        .functions
        .iter()
        .map(|f| RawFuncSpec {
            primary_rva: f.primary_rva,
            chunks: f.chunks.clone(),
            is_leaf_inferred: f.is_leaf_inferred,
            provenance: if f.is_leaf_inferred {
                FunctionProvenance::ReferencedLeaf
            } else {
                FunctionProvenance::Pdata
            },
        })
        .collect();

    // Sorted list of all `.pdata` chunk starts (primary + cold) for leaf clamping.
    let mut pdata_starts: Vec<u32> = pe
        .functions
        .iter()
        .flat_map(|f| f.chunks.iter().map(|c| c.start))
        .collect();
    pdata_starts.sort_unstable();
    pdata_starts.dedup();

    // Known function starts (starts with all `.pdata` primaries & chunks, grows with inferred leaves).
    let mut known_starts: BTreeSet<u32> = pdata_starts.iter().copied().collect();

    // Initial non-`.pdata` leaf candidates and their strongest discovery provenance.
    let mut candidate_set: BTreeSet<u32> = BTreeSet::new();
    let mut prov_map: HashMap<u32, FunctionProvenance> = HashMap::new();

    let mut consider_candidate = |rva: u32, prov: FunctionProvenance, out: &mut BTreeSet<u32>| {
        if pe.func_containing(rva).is_none() && is_plausible_code_start(pe, rva) {
            record_provenance(&mut prov_map, rva, prov);
            out.insert(rva);
        }
    };

    // Seed 1: PE entry point.
    if pe.entry_point_rva != 0 {
        consider_candidate(
            pe.entry_point_rva,
            FunctionProvenance::EntryPoint,
            &mut candidate_set,
        );
    }

    // Seed 2: Non-forwarder exports in executable sections (e.g., DllMain, tail_caller, register_callback).
    for exp in &pe.exports {
        if exp.forwarder.is_none() && exp.rva != 0 {
            consider_candidate(exp.rva, FunctionProvenance::Export, &mut candidate_set);
        }
    }

    // Seed 3: Exception handler RVAs from `.xdata`.
    for f in &pe.functions {
        if let Some(uw) = &f.unwind {
            if let Some(h) = uw.handler_rva {
                consider_candidate(h, FunctionProvenance::EhHandler, &mut candidate_set);
            }
        }
    }

    // Seed 4: DIR64 relocations in readable non-exec data sections pointing into executable code
    // (covers pure-leaf vtable methods, adjustor thunks, and callback table entries).
    for &ptr_rva in &pe.relocs_dir64 {
        let Some(sec) = pe.section_of_rva(ptr_rva) else {
            continue;
        };
        if !sec.is_read() || sec.is_exec() || sec.is_discardable() {
            continue;
        }
        if let Some(va) = pe.read_u64(ptr_rva) {
            if let Some(target_rva) = pe.va_to_rva(va) {
                consider_candidate(
                    target_rva,
                    FunctionProvenance::ReferencedLeaf,
                    &mut candidate_set,
                );
            }
        }
    }

    // Seed 5: Scan all `.pdata` function chunks for direct `call rel32`, external `jmp rel32`,
    // and `lea reg, [rip+exec]` targets (sequential in low-RAM mode to avoid accumulating one giant
    // intermediate vector across all threads).
    if sequential {
        for f in &pe.functions {
            for &chunk in &f.chunks {
                for target_rva in scan_chunk_for_leaf_targets(pe, &f.chunks, chunk) {
                    consider_candidate(
                        target_rva,
                        FunctionProvenance::ReferencedLeaf,
                        &mut candidate_set,
                    );
                }
            }
        }
    } else {
        let pdata_targets: Vec<u32> = pe
            .functions
            .par_iter()
            .flat_map_iter(|f| {
                f.chunks
                    .iter()
                    .flat_map(|&chunk| scan_chunk_for_leaf_targets(pe, &f.chunks, chunk))
                    .collect::<Vec<_>>()
            })
            .collect();
        for target_rva in pdata_targets {
            consider_candidate(
                target_rva,
                FunctionProvenance::ReferencedLeaf,
                &mut candidate_set,
            );
        }
    }

    // Seed 6: GuardCFFunctionTable (`GFIDS`) entries from `IMAGE_LOAD_CONFIG_DIRECTORY64`.
    for &rva in &pe.guard_cf_function_rvas {
        consider_candidate(rva, FunctionProvenance::Gfids, &mut candidate_set);
    }

    // Add initial candidates to `known_starts` BEFORE bounding so adjacent leaves clamp each other accurately.
    for &rva in &candidate_set {
        known_starts.insert(rva);
    }

    // Fixed-point worklist: bound each candidate leaf, scan it for transitive targets,
    // and re-bound any previously bounded leaf if a newly discovered start splits it.
    let mut inferred_ranges: BTreeMap<u32, AddrRange> = BTreeMap::new();
    let mut worklist: Vec<u32> = candidate_set.into_iter().collect();

    while let Some(rva) = worklist.pop() {
        if inferred_ranges.contains_key(&rva) || pe.func_containing(rva).is_some() {
            continue;
        }
        let Some(range) = bound_inferred_leaf(pe, rva, &known_starts, &pdata_starts) else {
            known_starts.remove(&rva);
            continue;
        };
        inferred_ranges.insert(rva, range);

        let chunk_slice = [range];
        let newly_found = scan_chunk_for_leaf_targets(pe, &chunk_slice, range);
        for target_rva in newly_found {
            if pe.func_containing(target_rva).is_some() || !is_plausible_code_start(pe, target_rva)
            {
                continue;
            }
            record_provenance(&mut prov_map, target_rva, FunctionProvenance::ReferencedLeaf);
            if known_starts.contains(&target_rva) {
                continue;
            }
            known_starts.insert(target_rva);
            // If `target_rva` lands strictly inside an already-bounded inferred leaf, re-bound that leaf.
            // Bounded leaves never extend past the next known start, so only the nearest
            // preceding leaf can contain it.
            let split_owner = inferred_ranges
                .range(..target_rva)
                .next_back()
                .filter(|(_, r)| target_rva < r.end)
                .map(|(&start, _)| start);
            if let Some(owner_start) = split_owner {
                if let Some(rebounded) =
                    bound_inferred_leaf(pe, owner_start, &known_starts, &pdata_starts)
                {
                    inferred_ranges.insert(owner_start, rebounded);
                }
            }
            worklist.push(target_rva);
        }
    }

    // Seed 7: Scan uncovered executable-section gaps for unreferenced non-`.pdata` leaf functions
    // (pure getters/setters/tail-thunks omitted from `.pdata` and stripped of exports).
    // Skipped by default because on large binaries most gap hits are unreferenced/duplicated stubs.
    if include_unreferenced {
        scan_exec_gaps_for_leaves(pe, &pdata_starts, &mut known_starts, &mut inferred_ranges);
    }

    for (primary_rva, range) in inferred_ranges {
        let provenance = prov_map
            .get(&primary_rva)
            .copied()
            .unwrap_or(FunctionProvenance::UnreferencedGap);
        specs.push(RawFuncSpec {
            primary_rva,
            chunks: vec![range],
            is_leaf_inferred: true,
            provenance,
        });
    }

    specs.sort_unstable_by_key(|f| f.primary_rva);
    specs
}

fn is_known_packer_exec_section(name: &str) -> bool {
    let lower = name.trim_matches('\0').to_ascii_lowercase();
    matches!(
        lower.as_str(),
        ".bind"
            | "upx0"
            | "upx1"
            | "upx2"
            | ".upx0"
            | ".upx1"
            | ".vmp0"
            | ".vmp1"
            | ".vmp2"
            | ".themida"
            | ".winlice"
            | ".enigma1"
            | ".enigma2"
            | ".aspack"
            | ".adata"
            | ".petite"
            | ".mpress1"
            | ".mpress2"
    )
}

fn is_suspect_gap_mnemonic(m: Mnemonic) -> bool {
    matches!(
        m,
        Mnemonic::Hlt
            | Mnemonic::Cli
            | Mnemonic::Sti
            | Mnemonic::In
            | Mnemonic::Insb
            | Mnemonic::Insw
            | Mnemonic::Insd
            | Mnemonic::Out
            | Mnemonic::Outsb
            | Mnemonic::Outsw
            | Mnemonic::Outsd
            | Mnemonic::Iret
            | Mnemonic::Iretd
            | Mnemonic::Iretq
            | Mnemonic::Sysret
            | Mnemonic::Sysretq
            | Mnemonic::Syscall
            | Mnemonic::Sysenter
            | Mnemonic::Sysexit
            | Mnemonic::Lgdt
            | Mnemonic::Lidt
            | Mnemonic::Lldt
            | Mnemonic::Ltr
            | Mnemonic::Sgdt
            | Mnemonic::Sidt
            | Mnemonic::Sldt
            | Mnemonic::Str
            | Mnemonic::Invd
            | Mnemonic::Wbinvd
            | Mnemonic::Invlpg
            | Mnemonic::Lmsw
            | Mnemonic::Smsw
            | Mnemonic::Clts
            | Mnemonic::Arpl
            | Mnemonic::Int
            | Mnemonic::Int1
            | Mnemonic::Into
            | Mnemonic::Bound
            | Mnemonic::Aam
            | Mnemonic::Aad
            | Mnemonic::Salc
            | Mnemonic::Xlatb
            | Mnemonic::Ud0
            | Mnemonic::Ud1
            | Mnemonic::Swapgs
            | Mnemonic::Rdmsr
            | Mnemonic::Wrmsr
            | Mnemonic::Rdpmc
            | Mnemonic::Vmcall
            | Mnemonic::Vmlaunch
            | Mnemonic::Vmresume
            | Mnemonic::Vmxoff
            | Mnemonic::Vmxon
            | Mnemonic::Vmrun
            | Mnemonic::Vmmcall
            | Mnemonic::Vmload
            | Mnemonic::Vmsave
            | Mnemonic::Stgi
            | Mnemonic::Clgi
            | Mnemonic::Skinit
            | Mnemonic::Invlpga
            | Mnemonic::Monitor
            | Mnemonic::Mwait
            | Mnemonic::Rsm
    )
}

fn has_valid_gap_trailing_framing(pe: &Pe64, final_end: u32, gap_end: u32) -> bool {
    if final_end >= gap_end || final_end.is_multiple_of(16) {
        return true;
    }
    let Some(b) = pe.read_u8(final_end) else {
        return true;
    };
    if b == 0xCC || b == 0x00 {
        return true;
    }
    let avail = (gap_end.saturating_sub(final_end) as usize).min(15);
    let Some(bytes) = pe.slice_rva(final_end, avail) else {
        return true;
    };
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(final_end), DecoderOptions::NONE);
    let insn = decoder.decode();
    !insn.is_invalid() && insn.mnemonic() == Mnemonic::Nop
}

fn advance_to_next_pad_boundary(pe: &Pe64, from: u32, gap_end: u32) -> Option<u32> {
    let len = gap_end.saturating_sub(from) as usize;
    let bytes = pe.slice_rva(from, len)?;
    let mut idx = 0usize;
    while idx < bytes.len() && bytes[idx] != 0xCC && bytes[idx] != 0x90 {
        idx += 1;
    }
    if idx >= bytes.len() {
        return None;
    }
    while idx < bytes.len() && (bytes[idx] == 0xCC || bytes[idx] == 0x90) {
        idx += 1;
    }
    let next = from.saturating_add(idx as u32);
    (next < gap_end).then_some(next)
}

/// Strictly validate and bound an unreferenced gap-discovered non-`.pdata` leaf function.
/// Returns `(range, optional_tail_jmp_target)` when the bytes form a clean Win64 leaf function.
fn validate_and_bound_gap_leaf(
    pe: &Pe64,
    start_rva: u32,
    gap_end: u32,
    known_starts: &BTreeSet<u32>,
) -> Option<(AddrRange, Option<u32>)> {
    if !is_plausible_code_start(pe, start_rva) {
        return None;
    }
    let hard_limit = gap_end.min(start_rva.saturating_add(MAX_INFERRED_LEAF_BYTES as u32));
    let max_len = hard_limit.saturating_sub(start_rva) as usize;
    if max_len == 0 {
        return None;
    }
    let bytes = pe.slice_rva(start_rva, max_len)?;
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(start_rva), DecoderOptions::NONE);
    let mut insn = Instruction::default();

    let mut insn_starts: Vec<u32> = Vec::new();
    let mut internal_targets: Vec<u32> = Vec::new();
    let mut max_internal_target = start_rva;
    let mut end_rva = start_rva;
    let mut terminated = false;
    let mut tail_target: Option<u32> = None;

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        let insn_rva = pe.va_to_rva(insn.ip())?;
        let next_rva = insn_rva.saturating_add(insn.len() as u32);

        if insn.is_invalid() || insn.code() == Code::Int3 {
            return None;
        }
        if insn.len() == 2 && pe.slice_rva(insn_rva, 2) == Some(&[0x00, 0x00]) {
            return None;
        }
        if is_suspect_gap_mnemonic(insn.mnemonic()) {
            return None;
        }
        if insn.is_ip_rel_memory_operand()
            && pe
                .va_to_rva(insn.ip_rel_memory_address())
                .and_then(|r| pe.section_of_rva(r))
                .is_none()
        {
            return None;
        }

        insn_starts.push(insn_rva);
        end_rva = next_rva;

        match insn.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => {
                // Win64 ABI requires `.pdata` for non-leaf functions making calls; rejecting
                // unreferenced gap candidates with calls suppresses jump-table/data false hits.
                return None;
            }
            FlowControl::Return => {
                if next_rva > max_internal_target {
                    terminated = true;
                    break;
                }
            }
            FlowControl::IndirectBranch => {
                if insn.op_count() >= 1 && insn.op_kind(0) == OpKind::Memory {
                    if insn.is_ip_rel_memory_operand() {
                        if insn_starts.len() == 1
                            && pe
                                .va_to_rva(insn.ip_rel_memory_address())
                                .is_some_and(|r| pe.import_at_iat(r).is_some())
                        {
                            // Skip unreferenced linker `jmp [rip+iat]` boilerplate; referenced
                            // IAT thunks are already covered by Seeds 2-6.
                            return None;
                        }
                    } else {
                        let base = insn.memory_base();
                        let index = insn.memory_index();
                        if base == Register::RSP
                            || base == Register::ESP
                            || (base == Register::None && index == Register::None)
                        {
                            return None;
                        }
                    }
                } else if insn.op_count() >= 1 && insn.op_kind(0) == OpKind::Register {
                    let r = insn.op_register(0);
                    if !r.is_gpr() || r.size() != 8 || matches!(r, Register::RSP) {
                        return None;
                    }
                } else {
                    return None;
                }
                if next_rva > max_internal_target {
                    terminated = true;
                    break;
                }
            }
            FlowControl::Exception => {
                if insn.mnemonic() != Mnemonic::Ud2 {
                    return None;
                }
                if next_rva > max_internal_target {
                    terminated = true;
                    break;
                }
            }
            FlowControl::ConditionalBranch => {
                let target_rva = pe.va_to_rva(insn.near_branch_target())?;
                if target_rva >= start_rva && target_rva < hard_limit {
                    if target_rva > start_rva && known_starts.contains(&target_rva) {
                        return None;
                    }
                    internal_targets.push(target_rva);
                    max_internal_target = max_internal_target.max(target_rva);
                } else if !pe.is_exec_rva(target_rva) {
                    return None;
                }
            }
            FlowControl::UnconditionalBranch => {
                let target_rva = pe.va_to_rva(insn.near_branch_target())?;
                let is_internal = target_rva >= start_rva
                    && target_rva < hard_limit
                    && (insn.code() == Code::Jmp_rel8_64 || target_rva <= max_internal_target)
                    && !(target_rva > start_rva && known_starts.contains(&target_rva));
                if is_internal {
                    internal_targets.push(target_rva);
                    max_internal_target = max_internal_target.max(target_rva);
                } else {
                    if !pe.is_exec_rva(target_rva) {
                        return None;
                    }
                    if next_rva > max_internal_target {
                        tail_target = Some(target_rva);
                        terminated = true;
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    if !terminated || end_rva <= start_rva {
        return None;
    }
    if internal_targets
        .iter()
        .any(|t| insn_starts.binary_search(t).is_err())
    {
        return None;
    }
    if !has_valid_gap_trailing_framing(pe, end_rva, gap_end) {
        return None;
    }

    Some((AddrRange::new(start_rva, end_rva), tail_target))
}

fn scan_exec_gaps_for_leaves(
    pe: &Pe64,
    pdata_starts: &[u32],
    known_starts: &mut BTreeSet<u32>,
    inferred_ranges: &mut BTreeMap<u32, AddrRange>,
) {
    let mut covered: Vec<AddrRange> = pe
        .functions
        .iter()
        .flat_map(|f| f.chunks.iter().copied())
        .chain(inferred_ranges.values().copied())
        .collect();
    covered.sort_unstable_by_key(|r| (r.start, r.end));
    let mut merged: Vec<AddrRange> = Vec::with_capacity(covered.len());
    for r in covered {
        if r.end <= r.start {
            continue;
        }
        match merged.last_mut() {
            Some(prev) if r.start <= prev.end => prev.end = prev.end.max(r.end),
            _ => merged.push(r),
        }
    }

    let mut follow_up: Vec<u32> = Vec::new();
    for sec in pe.exec_sections() {
        if is_known_packer_exec_section(&sec.name) {
            continue;
        }
        let sec_bytes = pe.section_bytes(sec);
        if sec_bytes.len() >= pe64::MIN_ENTROPY_WARN_BYTES
            && pe64::shannon_entropy(sec_bytes) > pe64::HIGH_ENTROPY_THRESHOLD
        {
            continue;
        }
        let sec_start = sec.virtual_address;
        let sec_end = sec.virtual_address.saturating_add(sec.file_backed_size());
        if sec_start >= sec_end {
            continue;
        }

        // Compute uncovered `[gap_start, gap_end)` sub-ranges inside this executable section.
        let mut gaps: Vec<(u32, u32)> = Vec::new();
        let mut pos = sec_start;
        let start_idx = merged.partition_point(|r| r.end <= sec_start);
        for r in &merged[start_idx..] {
            if r.start >= sec_end {
                break;
            }
            if r.start > pos {
                gaps.push((pos, r.start.min(sec_end)));
            }
            pos = pos.max(r.end);
            if pos >= sec_end {
                break;
            }
        }
        if pos < sec_end {
            gaps.push((pos, sec_end));
        }

        for (gap_start, gap_end) in gaps {
            let mut cur = gap_start;
            let mut clean_boundary = true;
            let mut blocked_by_zeros = false;
            while cur < gap_end {
                // Skip raw padding bytes (`0xCC`, `0x90`, `0x00`).
                let mut skipped_cc_or_nop = false;
                let mut zero_run = 0u32;
                while cur < gap_end {
                    match pe.read_u8(cur) {
                        Some(0xCC | 0x90) => {
                            skipped_cc_or_nop = true;
                            zero_run = 0;
                            blocked_by_zeros = false;
                            cur = cur.saturating_add(1);
                        }
                        Some(0x00) => {
                            zero_run = zero_run.saturating_add(1);
                            if zero_run >= 2 {
                                blocked_by_zeros = true;
                                clean_boundary = false;
                                skipped_cc_or_nop = false;
                            }
                            cur = cur.saturating_add(1);
                        }
                        _ => break,
                    }
                }
                if skipped_cc_or_nop {
                    clean_boundary = true;
                }
                if cur >= gap_end {
                    break;
                }
                // Skip multi-byte NOP sleds (`0F 1F ...`, `66 90`, etc.).
                let avail = (gap_end.saturating_sub(cur) as usize).min(15);
                if let Some(bytes) = pe.slice_rva(cur, avail) {
                    let mut dec = Decoder::with_ip(64, bytes, pe.rva_to_va(cur), DecoderOptions::NONE);
                    let insn = dec.decode();
                    if !insn.is_invalid() && insn.mnemonic() == Mnemonic::Nop && insn.len() > 0 {
                        cur = cur.saturating_add(insn.len() as u32);
                        clean_boundary = true;
                        blocked_by_zeros = false;
                        continue;
                    }
                }

                if blocked_by_zeros || (!clean_boundary && !cur.is_multiple_of(16)) {
                    match advance_to_next_pad_boundary(pe, cur, gap_end) {
                        Some(next) => {
                            cur = next;
                            clean_boundary = true;
                            blocked_by_zeros = false;
                            continue;
                        }
                        None => break,
                    }
                }

                if let Some((range, tail_target)) =
                    validate_and_bound_gap_leaf(pe, cur, gap_end, known_starts)
                {
                    known_starts.insert(cur);
                    inferred_ranges.insert(cur, range);
                    if let Some(tgt) = tail_target {
                        if !known_starts.contains(&tgt)
                            && pe.func_containing(tgt).is_none()
                            && is_plausible_code_start(pe, tgt)
                        {
                            follow_up.push(tgt);
                        }
                    }
                    cur = range.end;
                    clean_boundary = true;
                    blocked_by_zeros = false;
                } else {
                    match advance_to_next_pad_boundary(pe, cur, gap_end) {
                        Some(next) => {
                            cur = next;
                            clean_boundary = true;
                            blocked_by_zeros = false;
                        }
                        None => break,
                    }
                }
            }
        }
    }

    // Bound any newly discovered tail-jump targets from accepted gap leaves.
    for &tgt in &follow_up {
        if !known_starts.contains(&tgt) && pe.func_containing(tgt).is_none() {
            known_starts.insert(tgt);
        }
    }
    let mut worklist = follow_up;
    while let Some(rva) = worklist.pop() {
        if inferred_ranges.contains_key(&rva) || pe.func_containing(rva).is_some() {
            continue;
        }
        let Some(range) = bound_inferred_leaf(pe, rva, known_starts, pdata_starts) else {
            known_starts.remove(&rva);
            continue;
        };
        inferred_ranges.insert(rva, range);
        let chunk_slice = [range];
        for target_rva in scan_chunk_for_leaf_targets(pe, &chunk_slice, range) {
            if known_starts.contains(&target_rva)
                || pe.func_containing(target_rva).is_some()
                || !is_plausible_code_start(pe, target_rva)
            {
                continue;
            }
            known_starts.insert(target_rva);
            worklist.push(target_rva);
        }
    }
}

/// Detect whether the decoded instructions of a function's primary chunk form a
/// transparent JMP thunk, an IAT JMP thunk, or an MSVC `this`-adjustor thunk.
fn classify_immediate_thunk(
    pe: &Pe64,
    spec: &RawFuncSpec,
    primary_insns: &[Instruction],
) -> Option<ImmediateThunk> {
    let first = primary_insns.first()?;

    // Case 1: Single-entry transparent JMP (`jmp rel32` / `jmp rel8` outside self).
    if first.flow_control() == FlowControl::UnconditionalBranch {
        if let Some(target_rva) = pe.va_to_rva(first.near_branch_target()) {
            if pe.is_exec_rva(target_rva) && !spec.contains_rva(target_rva) {
                return Some(ImmediateThunk::DirectJump(target_rva));
            }
        }
    }

    // Case 2: IAT import thunk (`jmp qword ptr [rip+disp32]` targeting a known IAT entry).
    if first.flow_control() == FlowControl::IndirectBranch && first.is_ip_rel_memory_operand() {
        if let Some(iat_rva) = pe.va_to_rva(first.ip_rel_memory_address()) {
            if let Some(imp) = pe.import_at_iat(iat_rva) {
                return Some(ImmediateThunk::IatJump(resolved_import_from(imp)));
            }
        }
    }

    // Case 3: MSVC multiple-inheritance `this`-adjustor thunk:
    //   `add rcx, -imm` / `sub rcx, imm` / `lea rcx, [rcx + disp]` followed by `jmp rel32`/`jmp rel8`.
    if primary_insns.len() >= 2 {
        let second = &primary_insns[1];
        if second.flow_control() == FlowControl::UnconditionalBranch {
            let disp_opt = match first.mnemonic() {
                Mnemonic::Add
                    if first.op_count() == 2 && first.op_register(0) == Register::RCX =>
                {
                    signed_immediate(first, 1)
                }
                Mnemonic::Sub
                    if first.op_count() == 2 && first.op_register(0) == Register::RCX =>
                {
                    signed_immediate(first, 1).and_then(i64::checked_neg)
                }
                Mnemonic::Lea
                    if first.op_count() == 2
                        && first.op_register(0) == Register::RCX
                        && first.memory_base() == Register::RCX
                        && first.memory_index() == Register::None =>
                {
                    Some(first.memory_displacement64() as i64)
                }
                _ => None,
            };

            if let Some(displacement) = disp_opt {
                if let Some(target_rva) = pe.va_to_rva(second.near_branch_target()) {
                    if pe.is_exec_rva(target_rva) && !spec.contains_rva(target_rva) {
                        return Some(ImmediateThunk::ThisAdjustor {
                            target_rva,
                            displacement,
                        });
                    }
                }
            }
        }
    }

    None
}

/// Scan up to [`STORE_LOOKAHEAD_INSNS`] following instructions in the same chunk for a store
/// `mov [base_reg + offset], src_reg` that writes the register loaded by a RIP-relative instruction.
fn find_nearby_store(
    pe: &Pe64,
    insns: &[Instruction],
    start_idx: usize,
    initial_reg: Register,
) -> Option<StoreTarget> {
    let mut tracked_regs: Vec<Register> = vec![initial_reg.full_register()];
    let limit = (start_idx + 1 + STORE_LOOKAHEAD_INSNS).min(insns.len());

    for insn in &insns[(start_idx + 1)..limit] {
        // Check for a store of any currently tracked register into `[base + offset]`.
        if insn.mnemonic() == Mnemonic::Mov
            && insn.op_count() == 2
            && insn.op_kind(0) == OpKind::Memory
            && insn.op_kind(1) == OpKind::Register
        {
            let src_full = insn.op_register(1).full_register();
            if tracked_regs.contains(&src_full) {
                let base = insn.memory_base();
                let index = insn.memory_index();
                if base != Register::None
                    && base != Register::RIP
                    && base != Register::EIP
                    && index == Register::None
                {
                    if let Some(store_rva) = pe.va_to_rva(insn.ip()) {
                        return Some(StoreTarget {
                            store_rva,
                            base_reg: register_name(base),
                            offset: insn.memory_displacement64() as i64,
                        });
                    }
                }
            }
        }

        // Stop at control-flow transfer instructions.
        if !matches!(insn.flow_control(), FlowControl::Next) {
            break;
        }

        // Follow simple register-to-register copy (`mov dst, tracked`) or drop overwritten registers.
        if insn.op_count() >= 1 && insn.op_kind(0) == OpKind::Register {
            let dst_full = insn.op_register(0).full_register();
            if insn.mnemonic() == Mnemonic::Mov
                && insn.op_count() == 2
                && insn.op_kind(1) == OpKind::Register
            {
                let src_full = insn.op_register(1).full_register();
                if tracked_regs.contains(&src_full) {
                    if !tracked_regs.contains(&dst_full) {
                        tracked_regs.push(dst_full);
                    }
                    continue;
                }
            }
            // Any other write to a tracked register invalidates it (except read-only ops like cmp/test).
            if !matches!(insn.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
                tracked_regs.retain(|&r| r != dst_full);
                if tracked_regs.is_empty() {
                    break;
                }
            }
        }
    }

    None
}

/// Canonical 64-bit GPR parent when `reg` itself is a full 64-bit register.
fn cfg_gpr64(reg: Register) -> Option<Register> {
    (reg.is_gpr() && reg.size() == 8).then_some(reg)
}

fn is_callee_saved_gpr64(reg: Register) -> bool {
    matches!(
        reg,
        Register::RBX
            | Register::RBP
            | Register::RSI
            | Register::RDI
            | Register::R12
            | Register::R13
            | Register::R14
            | Register::R15
    )
}

fn is_param_or_volatile_gpr64(reg: Register) -> bool {
    matches!(
        reg,
        Register::RAX
            | Register::RCX
            | Register::RDX
            | Register::R8
            | Register::R9
            | Register::R10
            | Register::R11
    )
}

/// Check whether `vtable_reg` at `load_idx` originates from a 64-bit vtable load
/// (`mov vtable_reg, [obj + obj_off]` with `obj_off == 0` or positive 8-byte-aligned offset,
/// or `lea vtable_reg, [rip + ...]`), preventing ordinary stored function pointers
/// (`mov rax, [rdx+0x10]; jmp rax`) from being misclassified as virtual calls.
fn has_prior_vtable_load(insns: &[Instruction], load_idx: usize, vtable_reg: Register) -> bool {
    let mut tracked = match cfg_gpr64(vtable_reg) {
        Some(r) => r,
        None => return false,
    };
    let mut hit_block_boundary = false;

    for prev in insns[..load_idx].iter().rev() {
        match prev.flow_control() {
            FlowControl::Next => {}
            FlowControl::Call | FlowControl::IndirectCall => {
                // Volatile registers are clobbered by calls; callee-saved ones may survive.
                if is_param_or_volatile_gpr64(tracked) {
                    return false;
                }
                continue;
            }
            _ => {
                hit_block_boundary = true;
                break;
            }
        }

        if prev.mnemonic() == Mnemonic::Lea
            && prev.op_count() >= 2
            && prev.op_kind(0) == OpKind::Register
            && cfg_gpr64(prev.op_register(0)) == Some(tracked)
        {
            return prev.is_ip_rel_memory_operand();
        }

        if prev.mnemonic() == Mnemonic::Mov
            && prev.op_count() >= 2
            && prev.op_kind(0) == OpKind::Register
            && cfg_gpr64(prev.op_register(0)) == Some(tracked)
        {
            match prev.op_kind(1) {
                OpKind::Register => {
                    let Some(src) = cfg_gpr64(prev.op_register(1)) else {
                        return false;
                    };
                    tracked = src;
                    continue;
                }
                OpKind::Memory => {
                    if prev.is_ip_rel_memory_operand() {
                        return false;
                    }
                    let base = prev.memory_base();
                    let index = prev.memory_index();
                    let disp = prev.memory_displacement64() as i64;
                    return base != Register::None
                        && base != Register::RSP
                        && base != Register::ESP
                        && index == Register::None
                        && (disp == 0 || (disp > 0 && disp % 8 == 0));
                }
                _ => return false,
            }
        }

        // Stop if another instruction overwrites `tracked`.
        if prev.op_count() >= 1
            && prev.op_kind(0) == OpKind::Register
            && prev.op_register(0).is_gpr()
            && prev.op_register(0).full_register() == tracked
            && !matches!(prev.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
        {
            return false;
        }
    }

    // Preserve loop-hoisted / multi-vcall-per-function CFG vcalls when a callee-saved register
    // reaches block start without being defined from a parameter/volatile register.
    if hit_block_boundary && is_callee_saved_gpr64(tracked) {
        let mut saw_mem_load = false;
        for prev in insns[..load_idx].iter().rev() {
            if prev.mnemonic() == Mnemonic::Mov
                && prev.op_count() >= 2
                && prev.op_kind(0) == OpKind::Register
                && cfg_gpr64(prev.op_register(0)) == Some(tracked)
            {
                match prev.op_kind(1) {
                    OpKind::Memory => {
                        if !prev.is_ip_rel_memory_operand()
                            && prev.memory_base() != Register::None
                            && prev.memory_base() != Register::RSP
                            && prev.memory_base() != Register::ESP
                            && prev.memory_index() == Register::None
                        {
                            let disp = prev.memory_displacement64() as i64;
                            if disp == 0 || (disp > 0 && disp % 8 == 0) {
                                saw_mem_load = true;
                            }
                        }
                    }
                    OpKind::Register => {
                        if let Some(src) = cfg_gpr64(prev.op_register(1)) {
                            if is_param_or_volatile_gpr64(src) && !saw_mem_load {
                                return false;
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        return saw_mem_load;
    }

    false
}

/// Trace `target_reg` backwards within the current basic block (up to 24 instructions) to
/// recover a preceding 64-bit `mov target_reg, [vtable_reg + slot_offset]` load backed by a
/// verified prior vtable load into `vtable_reg`.
///
/// Handles both standard register-loaded virtual calls and MSVC/LLVM `/guard:cf` dispatch forms:
/// 1. `mov vtbl, [obj]; mov fn, [vtbl + off]; call/jmp fn`
/// 2. `mov rax, [vtable + off]; call/jmp [rip + __guard_dispatch_icall_fptr]`
/// 3. `mov r11, [rip + __guard_dispatch_icall_fptr]; call/jmp r11` (target in `RAX`)
/// 4. `mov rbx, [vtable + off]; mov rcx, rbx; call [rip + __guard_check_icall_fptr]; call rbx`
fn recover_cfg_vtable_slot(
    pe: &Pe64,
    insns: &[Instruction],
    call_idx: usize,
    initial_reg: Register,
    require_guard_check: bool,
) -> Option<(Register, i64)> {
    let mut tracked = cfg_gpr64(initial_reg)?;
    let mut saw_guard_check = false;
    let start = call_idx.saturating_sub(24);
    for rev_offset in 0..(call_idx - start) {
        let prev_idx = call_idx - 1 - rev_offset;
        let prev = &insns[prev_idx];
        match prev.flow_control() {
            FlowControl::Next => {}
            FlowControl::IndirectCall => {
                // `__guard_check_icall_fptr` preserves non-volatile & target registers except R10/R11.
                if prev.op_kind(0) == OpKind::Memory && prev.is_ip_rel_memory_operand() {
                    let target = pe.va_to_rva(prev.ip_rel_memory_address());
                    if target.is_some() && target == pe.guard_cf_check_fptr_rva {
                        if matches!(tracked, Register::R10 | Register::R11) {
                            return None;
                        }
                        saw_guard_check = true;
                        continue;
                    }
                }
                break;
            }
            _ => break,
        }

        if prev.mnemonic() == Mnemonic::Mov
            && prev.op_count() >= 2
            && prev.op_kind(0) == OpKind::Register
        {
            let Some(dst) = cfg_gpr64(prev.op_register(0)) else {
                // Overwriting a narrower sub-register destroys the 64-bit pointer value.
                if prev.op_register(0).is_gpr() && prev.op_register(0).full_register() == tracked {
                    return None;
                }
                continue;
            };
            if dst != tracked {
                continue;
            }
            match prev.op_kind(1) {
                OpKind::Register => {
                    tracked = cfg_gpr64(prev.op_register(1))?;
                    continue;
                }
                OpKind::Memory => {
                    if require_guard_check && !saw_guard_check {
                        return None;
                    }
                    if prev.is_ip_rel_memory_operand() {
                        return None;
                    }
                    let base = prev.memory_base();
                    let index = prev.memory_index();
                    let disp = prev.memory_displacement64() as i64;
                    if base != Register::None
                        && base != Register::RSP
                        && base != Register::ESP
                        && index == Register::None
                        && disp >= 0
                        && disp % 8 == 0
                        && has_prior_vtable_load(insns, prev_idx, base)
                    {
                        return Some((base, disp));
                    }
                    return None;
                }
                _ => return None,
            }
        }

        // Stop if another instruction overwrites `tracked`.
        if prev.op_count() >= 1
            && prev.op_kind(0) == OpKind::Register
            && prev.op_register(0).is_gpr()
            && prev.op_register(0).full_register() == tracked
            && !matches!(prev.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
        {
            return None;
        }
    }
    None
}

/// Detect LLVM/clang-cl indirect CFG dispatch: `mov reg, [rip + __guard_dispatch_icall_fptr]; call/jmp reg`.
fn is_loaded_guard_cf_dispatch_reg(
    pe: &Pe64,
    insns: &[Instruction],
    call_idx: usize,
    reg: Register,
) -> Option<u32> {
    let dispatch_rva = pe.guard_cf_dispatch_fptr_rva?;
    let tracked = cfg_gpr64(reg)?;
    let start = call_idx.saturating_sub(8);
    for prev in insns[start..call_idx].iter().rev() {
        if prev.flow_control() != FlowControl::Next {
            break;
        }
        if prev.mnemonic() == Mnemonic::Mov
            && prev.op_count() >= 2
            && prev.op_kind(0) == OpKind::Register
            && prev.op_kind(1) == OpKind::Memory
            && cfg_gpr64(prev.op_register(0)) == Some(tracked)
        {
            if prev.is_ip_rel_memory_operand()
                && pe.va_to_rva(prev.ip_rel_memory_address()) == Some(dispatch_rva)
            {
                return Some(dispatch_rva);
            }
            return None;
        }
        if prev.op_count() >= 1
            && prev.op_kind(0) == OpKind::Register
            && prev.op_register(0).is_gpr()
            && prev.op_register(0).full_register() == tracked
            && !matches!(prev.mnemonic(), Mnemonic::Cmp | Mnemonic::Test)
        {
            return None;
        }
    }
    None
}

/// Classify an indirect call or indirect jump instruction (excluding IAT calls/jumps,
/// which are already emitted as resolved [`CallEdge`] entries).
fn classify_indirect_site(
    pe: &Pe64,
    caller_rva: u32,
    site_rva: u32,
    insns: &[Instruction],
    insn_idx: usize,
    insn: &Instruction,
    is_tail: bool,
) -> IndirectCallSite {
    match insn.op_kind(0) {
        OpKind::Register => {
            let reg = insn.op_register(0);
            if pe.guard_cf_dispatch_fptr_rva.is_some() {
                if let Some(dispatch_rva) = is_loaded_guard_cf_dispatch_reg(pe, insns, insn_idx, reg)
                {
                    if let Some((vtable_reg, slot_off)) =
                        recover_cfg_vtable_slot(pe, insns, insn_idx, Register::RAX, false)
                    {
                        return IndirectCallSite {
                            caller_rva,
                            site_rva,
                            kind: IndirectKind::VtableSlot,
                            base_reg: Some(register_name(vtable_reg)),
                            slot_offset: Some(slot_off),
                            rip_target: Some(dispatch_rva),
                            is_tail,
                        };
                    }
                }
            }
            if let Some((vtable_reg, slot_off)) =
                recover_cfg_vtable_slot(pe, insns, insn_idx, reg, false)
            {
                return IndirectCallSite {
                    caller_rva,
                    site_rva,
                    kind: IndirectKind::VtableSlot,
                    base_reg: Some(register_name(vtable_reg)),
                    slot_offset: Some(slot_off),
                    rip_target: None,
                    is_tail,
                };
            }
            IndirectCallSite {
                caller_rva,
                site_rva,
                kind: IndirectKind::RegDirect,
                base_reg: Some(register_name(reg)),
                slot_offset: None,
                rip_target: None,
                is_tail,
            }
        }
        OpKind::Memory => {
            if insn.is_ip_rel_memory_operand() {
                let rip_target = pe.va_to_rva(insn.ip_rel_memory_address());
                if rip_target.is_some() && rip_target == pe.guard_cf_dispatch_fptr_rva {
                    if let Some((vtable_reg, slot_off)) =
                        recover_cfg_vtable_slot(pe, insns, insn_idx, Register::RAX, false)
                    {
                        return IndirectCallSite {
                            caller_rva,
                            site_rva,
                            kind: IndirectKind::VtableSlot,
                            base_reg: Some(register_name(vtable_reg)),
                            slot_offset: Some(slot_off),
                            rip_target,
                            is_tail,
                        };
                    }
                }
                IndirectCallSite {
                    caller_rva,
                    site_rva,
                    kind: IndirectKind::RipMem,
                    base_reg: Some("rip".to_string()),
                    slot_offset: None,
                    rip_target,
                    is_tail,
                }
            } else {
                let base = insn.memory_base();
                let index = insn.memory_index();
                let disp = insn.memory_displacement64() as i64;
                let base_reg = if base != Register::None {
                    Some(register_name(base))
                } else {
                    None
                };

                // Vtable slot dispatch: `call/jmp [reg + disp]` where `reg` is a non-RSP base,
                // no index register, and `disp >= 0 && disp % 8 == 0` (covers `[rax]`, `[rax+0x10]`, etc.).
                let is_vtable_slot = base != Register::None
                    && base != Register::RSP
                    && base != Register::ESP
                    && index == Register::None
                    && disp >= 0
                    && disp % 8 == 0;

                if is_vtable_slot {
                    IndirectCallSite {
                        caller_rva,
                        site_rva,
                        kind: IndirectKind::VtableSlot,
                        base_reg,
                        slot_offset: Some(disp),
                        rip_target: None,
                        is_tail,
                    }
                } else {
                    IndirectCallSite {
                        caller_rva,
                        site_rva,
                        kind: IndirectKind::OtherMem,
                        base_reg,
                        slot_offset: None,
                        rip_target: None,
                        is_tail,
                    }
                }
            }
        }
        _ => IndirectCallSite {
            caller_rva,
            site_rva,
            kind: IndirectKind::OtherMem,
            base_reg: None,
            slot_offset: None,
            rip_target: None,
            is_tail,
        },
    }
}

/// Decode all chunks of a single function in parallel, collecting calls, indirect calls,
/// RIP-relative xrefs (with nearby store detection), intra-function branches, and thunk metadata.
pub(crate) fn decode_function(
    pe: &Pe64,
    spec: &RawFuncSpec,
    all_func_entries: &HashSet<u32>,
) -> DecodedFunction {
    let caller_rva = spec.primary_rva;
    let size_bytes: u32 = spec.chunks.iter().map(AddrRange::len).sum();
    let mut insn_count: u32 = 0;
    let mut raw_thunk: Option<ImmediateThunk> = None;
    let mut raw_calls = Vec::new();
    let mut indirect_calls = Vec::new();
    let mut data_xrefs = Vec::new();
    let mut intra_branches = Vec::new();

    for (chunk_idx, &chunk) in spec.chunks.iter().enumerate() {
        let Some(bytes) = pe.slice_rva(chunk.start, chunk.len() as usize) else {
            continue;
        };

        let mut decoder =
            Decoder::with_ip(64, bytes, pe.rva_to_va(chunk.start), DecoderOptions::NONE);
        let mut insns = Vec::with_capacity((bytes.len() / 3).max(4));
        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);
            if insn.is_invalid() {
                continue;
            }
            insns.push(insn);
        }

        insn_count = insn_count.saturating_add(insns.len() as u32);
        if chunk_idx == 0 {
            raw_thunk = classify_immediate_thunk(pe, spec, &insns);
        }

        for (idx, insn) in insns.iter().enumerate() {
            let Some(site_rva) = pe.va_to_rva(insn.ip()) else {
                continue;
            };
            let next_rva = pe.va_to_rva(insn.next_ip());

            match insn.flow_control() {
                FlowControl::Call => {
                    if let Some(target_rva) = pe.va_to_rva(insn.near_branch_target()) {
                        // Skip PIC `call $+5` idioms targeting the very next instruction inside self.
                        let is_pic_next = next_rva == Some(target_rva) && spec.contains_rva(target_rva);
                        if !is_pic_next && pe.is_exec_rva(target_rva) {
                            raw_calls.push(RawCallSite {
                                caller_rva,
                                site_rva,
                                raw_target_rva: target_rva,
                                is_tail: false,
                                direct_import: None,
                            });
                        }
                    }
                }
                FlowControl::UnconditionalBranch => {
                    if let Some(target_rva) = pe.va_to_rva(insn.near_branch_target()) {
                        if spec.contains_rva(target_rva) {
                            intra_branches.push(IntraBranch {
                                func_rva: caller_rva,
                                site_rva,
                                target_rva,
                                is_conditional: false,
                            });
                        } else if all_func_entries.contains(&target_rva) {
                            raw_calls.push(RawCallSite {
                                caller_rva,
                                site_rva,
                                raw_target_rva: target_rva,
                                is_tail: true,
                                direct_import: None,
                            });
                        }
                    }
                }
                FlowControl::ConditionalBranch => {
                    if let Some(target_rva) = pe.va_to_rva(insn.near_branch_target()) {
                        if spec.contains_rva(target_rva) {
                            intra_branches.push(IntraBranch {
                                func_rva: caller_rva,
                                site_rva,
                                target_rva,
                                is_conditional: true,
                            });
                        }
                    }
                }
                FlowControl::IndirectCall | FlowControl::IndirectBranch => {
                    let is_tail = insn.flow_control() == FlowControl::IndirectBranch;
                    if insn.op_kind(0) == OpKind::Memory && insn.is_ip_rel_memory_operand() {
                        if let Some(target_rva) = pe.va_to_rva(insn.ip_rel_memory_address()) {
                            if let Some(imp) = pe.import_at_iat(target_rva) {
                                raw_calls.push(RawCallSite {
                                    caller_rva,
                                    site_rva,
                                    raw_target_rva: target_rva,
                                    is_tail,
                                    direct_import: Some(Box::new(resolved_import_from(imp))),
                                });
                                continue;
                            }
                            // Non-IAT RIP-relative indirect call/jump: record as RipMem or CFG
                            // VtableSlot indirect site AND emit a DataRef xref to the pointer slot.
                            indirect_calls.push(classify_indirect_site(
                                pe, caller_rva, site_rva, &insns, idx, insn, is_tail,
                            ));
                            data_xrefs.push(DataXref {
                                func_rva: caller_rva,
                                site_rva,
                                target_rva,
                                kind: XrefKind::DataRef,
                                is_lea: false,
                                is_write: false,
                                dest_reg: None,
                                stored_to: None,
                            });
                            continue;
                        }
                    }
                    indirect_calls.push(classify_indirect_site(
                        pe, caller_rva, site_rva, &insns, idx, insn, is_tail,
                    ));
                }
                _ => {
                    // RIP-relative data/string/code-address-taken xrefs (excluding NOPs).
                    if insn.is_ip_rel_memory_operand() && insn.mnemonic() != Mnemonic::Nop {
                        if let Some(target_rva) = pe.va_to_rva(insn.ip_rel_memory_address()) {
                            let is_lea = insn.mnemonic() == Mnemonic::Lea;
                            let is_write = insn.op_count() >= 1
                                && insn.op_kind(0) == OpKind::Memory
                                && !matches!(insn.mnemonic(), Mnemonic::Cmp | Mnemonic::Test);

                            let (dest_reg, stored_to) = if insn.op_count() >= 2
                                && insn.op_kind(0) == OpKind::Register
                                && insn.op_kind(1) == OpKind::Memory
                            {
                                let reg = insn.op_register(0);
                                let store = find_nearby_store(pe, &insns, idx, reg);
                                (Some(register_name(reg)), store)
                            } else {
                                (None, None)
                            };

                            let kind = if pe.string_at(target_rva).is_some() {
                                XrefKind::StringRef
                            } else if all_func_entries.contains(&target_rva)
                                || (is_lea && pe.is_exec_rva(target_rva))
                            {
                                XrefKind::CodeAddrTaken
                            } else {
                                XrefKind::DataRef
                            };

                            data_xrefs.push(DataXref {
                                func_rva: caller_rva,
                                site_rva,
                                target_rva,
                                kind,
                                is_lea,
                                is_write,
                                dest_reg,
                                stored_to: stored_to.map(Box::new),
                            });
                        }
                    }
                }
            }
        }
    }

    DecodedFunction {
        primary_rva: caller_rva,
        chunks: spec.chunks.clone(),
        is_leaf_inferred: spec.is_leaf_inferred,
        provenance: spec.provenance,
        size_bytes,
        insn_count,
        raw_thunk,
        raw_calls,
        indirect_calls,
        data_xrefs,
        intra_branches,
    }
}

/// Resolve transitive chains of transparent JMP/IAT thunks with cycle protection
/// from a sparse map of immediate thunks (allowing decoded function batches to be dropped
/// before thunk resolution).
pub(crate) fn resolve_thunks_map(
    raw_map: &HashMap<u32, ImmediateThunk>,
) -> HashMap<u32, ThunkTarget> {
    let ref_map: HashMap<u32, &ImmediateThunk> =
        raw_map.iter().map(|(&rva, t)| (rva, t)).collect();
    resolve_thunks_ref_map(&ref_map)
}

fn resolve_thunks_ref_map(
    raw_map: &HashMap<u32, &ImmediateThunk>,
) -> HashMap<u32, ThunkTarget> {
    let mut resolved = HashMap::with_capacity(raw_map.len());

    for (&start_rva, &imm) in raw_map {
        match imm {
            ImmediateThunk::IatJump(imp) => {
                resolved.insert(start_rva, ThunkTarget::Import(imp.clone()));
            }
            ImmediateThunk::ThisAdjustor {
                target_rva,
                displacement,
            } => {
                // Unwrap if the adjustor's target is itself a transparent direct JMP thunk.
                let final_target = unwrap_direct_target(*target_rva, raw_map);
                resolved.insert(
                    start_rva,
                    ThunkTarget::ThisAdjustor {
                        target_rva: final_target,
                        displacement: *displacement,
                    },
                );
            }
            ImmediateThunk::DirectJump(first_target) => {
                let mut cur = *first_target;
                let mut visited = HashSet::new();
                visited.insert(start_rva);

                let mut final_kind = ThunkTarget::Function(cur);
                for _ in 0..MAX_THUNK_HOPS {
                    if !visited.insert(cur) {
                        break;
                    }
                    match raw_map.get(&cur).copied() {
                        Some(ImmediateThunk::DirectJump(next)) => {
                            cur = *next;
                            final_kind = ThunkTarget::Function(cur);
                        }
                        Some(ImmediateThunk::IatJump(imp)) => {
                            final_kind = ThunkTarget::Import(imp.clone());
                            break;
                        }
                        _ => {
                            final_kind = ThunkTarget::Function(cur);
                            break;
                        }
                    }
                }
                resolved.insert(start_rva, final_kind);
            }
        }
    }

    resolved
}

fn unwrap_direct_target(start: u32, raw_map: &HashMap<u32, &ImmediateThunk>) -> u32 {
    let mut cur = start;
    let mut visited = HashSet::new();
    for _ in 0..MAX_THUNK_HOPS {
        if !visited.insert(cur) {
            break;
        }
        if let Some(ImmediateThunk::DirectJump(next)) = raw_map.get(&cur).copied() {
            cur = *next;
        } else {
            break;
        }
    }
    cur
}

/// Inspect raw bytes at an arbitrary executable RVA for a standalone IAT thunk
/// `jmp qword ptr [rip+disp32]` (fallback when a call targets an unindexed import stub).
fn check_inline_iat_stub(pe: &Pe64, rva: u32) -> Option<ResolvedImport> {
    let sec = pe.section_of_rva(rva)?;
    if !sec.is_exec() {
        return None;
    }
    let backed_end = sec.virtual_address.saturating_add(sec.file_backed_size());
    let avail = (backed_end.saturating_sub(rva) as usize).min(15);
    if avail < 6 {
        return None;
    }
    let bytes = pe.slice_rva(rva, avail)?;
    let mut decoder = Decoder::with_ip(64, bytes, pe.rva_to_va(rva), DecoderOptions::NONE);
    let insn = decoder.decode();
    if insn.flow_control() == FlowControl::IndirectBranch && insn.is_ip_rel_memory_operand() {
        let iat_rva = pe.va_to_rva(insn.ip_rel_memory_address())?;
        return pe.import_at_iat(iat_rva).map(resolved_import_from);
    }
    None
}

/// Convert a [`RawCallSite`] into a final [`CallEdge`], unwrapping transparent JMP and IAT thunks.
pub(crate) fn finalize_call_edge(
    pe: &Pe64,
    raw: &RawCallSite,
    thunks: &HashMap<u32, ThunkTarget>,
) -> CallEdge {
    // Direct IAT call/tail (`call/jmp qword ptr [rip+iat]`).
    if let Some(imp) = &raw.direct_import {
        return CallEdge {
            caller_rva: raw.caller_rva,
            site_rva: raw.site_rva,
            raw_target_rva: raw.raw_target_rva,
            callee_rva: imp.iat_rva,
            kind: if raw.is_tail {
                CallKind::ImportTail
            } else {
                CallKind::ImportCall
            },
            via_thunk: false,
            import: Some(imp.clone()),
        };
    }

    // Check if raw target is a transparent JMP or IAT thunk (do NOT bypass `ThisAdjustor`).
    match thunks.get(&raw.raw_target_rva) {
        Some(ThunkTarget::Function(resolved_rva)) => CallEdge {
            caller_rva: raw.caller_rva,
            site_rva: raw.site_rva,
            raw_target_rva: raw.raw_target_rva,
            callee_rva: *resolved_rva,
            kind: if raw.is_tail {
                CallKind::TailCall
            } else {
                CallKind::DirectCall
            },
            via_thunk: true,
            import: None,
        },
        Some(ThunkTarget::Import(imp)) => CallEdge {
            caller_rva: raw.caller_rva,
            site_rva: raw.site_rva,
            raw_target_rva: raw.raw_target_rva,
            callee_rva: imp.iat_rva,
            kind: if raw.is_tail {
                CallKind::ImportTail
            } else {
                CallKind::ImportCall
            },
            via_thunk: true,
            import: Some(Box::new(imp.clone())),
        },
        _ => {
            if let Some(imp) = check_inline_iat_stub(pe, raw.raw_target_rva) {
                return CallEdge {
                    caller_rva: raw.caller_rva,
                    site_rva: raw.site_rva,
                    raw_target_rva: raw.raw_target_rva,
                    callee_rva: imp.iat_rva,
                    kind: if raw.is_tail {
                        CallKind::ImportTail
                    } else {
                        CallKind::ImportCall
                    },
                    via_thunk: true,
                    import: Some(Box::new(imp)),
                };
            }
            CallEdge {
                caller_rva: raw.caller_rva,
                site_rva: raw.site_rva,
                raw_target_rva: raw.raw_target_rva,
                callee_rva: raw.raw_target_rva,
                kind: if raw.is_tail {
                    CallKind::TailCall
                } else {
                    CallKind::DirectCall
                },
                via_thunk: false,
                import: None,
            }
        }
    }
}

/// Mask RIP-relative memory displacements (`[rip+disp32]`) and inter-function relative
/// call/jump offsets (`call rel32`, external `jmp rel32`) to zero bytes while preserving
/// opcodes, immediate constants, and intra-function branch offsets.
///
/// Useful for both RIP-masked ICF clustering and cross-version function fingerprinting.
pub fn mask_chunk_rip_bytes(
    bytes: &[u8],
    chunk_va: u64,
    image_base: u64,
    func_chunks: &[AddrRange],
) -> Vec<u8> {
    let mut masked = bytes.to_vec();
    let mut decoder = Decoder::with_ip(64, bytes, chunk_va, DecoderOptions::NONE);
    let mut insn = Instruction::default();

    while decoder.can_decode() {
        decoder.decode_out(&mut insn);
        if insn.is_invalid() {
            continue;
        }
        let co = decoder.get_constant_offsets(&insn);
        let insn_off = (insn.ip().saturating_sub(chunk_va)) as usize;

        if insn.is_ip_rel_memory_operand() && co.has_displacement() {
            let start = insn_off.saturating_add(co.displacement_offset());
            let end = start.saturating_add(co.displacement_size()).min(masked.len());
            if start < end {
                masked[start..end].fill(0);
            }
        }

        if matches!(
            insn.flow_control(),
            FlowControl::Call | FlowControl::UnconditionalBranch
        ) && co.has_immediate()
            && co.immediate_size() == 4
        {
            let target_va = insn.near_branch_target();
            let is_internal = target_va
                .checked_sub(image_base)
                .and_then(|d| u32::try_from(d).ok())
                .is_some_and(|rva| func_chunks.iter().any(|c| c.contains(rva)));
            if !is_internal {
                let start = insn_off.saturating_add(co.immediate_offset());
                let end = start.saturating_add(co.immediate_size()).min(masked.len());
                if start < end {
                    masked[start..end].fill(0);
                }
            }
        }
    }

    masked
}
