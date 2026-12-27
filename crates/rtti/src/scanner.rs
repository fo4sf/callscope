//! MSVC x64 RTTI binary scanner, vtable slot walker, inheritance DAG reconstructor,
//! and constructor/destructor vtable-store mapper.

use std::collections::{HashMap, HashSet};

use graph::CallGraph;
use indexmap::IndexMap;
use pe64::Pe64;
use rayon::prelude::*;

use crate::demangle::demangle_rtti_name;
use crate::{dtor, thunk};
use crate::{BaseClassInfo, ClassInfo, Pmd, VtableInfo, VtableSlot};

/// Maximum length of an MSVC RTTI `TypeDescriptor::name` C-string.
const MAX_TYPE_NAME_LEN: usize = 2048;
/// Maximum number of base classes allowed in a single `RTTIClassHierarchyDescriptor`.
const MAX_BASE_CLASSES: u32 = 2048;
/// Maximum plausible subobject displacement in an `RTTICompleteObjectLocator` (16 MiB).
const MAX_SUBOBJECT_OFFSET: u32 = 0x0100_0000;
/// Maximum number of slots walked in a single vtable.
const MAX_VTABLE_SLOTS: usize = 4096;

/// `RTTIBaseClassDescriptor::attributes` bit indicating `pClassDescriptor` is present at `+0x18`.
const BCD_HAS_CLASS_DESCRIPTOR: u32 = 0x40;

#[derive(Debug, Clone)]
struct ParsedCol {
    subobject_offset: u32,
    cd_offset: u32,
    type_descriptor_rva: u32,
    hierarchy_rva: u32,
    mangled_name: String,
    demangled_name: String,
    hierarchy_attributes: u32,
    bases: Vec<BaseClassInfo>,
}

/// Validate and read an MSVC x64 `TypeDescriptor` at `td_rva`, returning its NUL-stripped
/// mangled name (which must begin with `".?"` and contain printable ASCII).
fn read_type_descriptor(pe: &Pe64, td_rva: u32) -> Option<String> {
    if td_rva == 0 || !pe.is_read_rva(td_rva) || pe.is_exec_rva(td_rva) {
        return None;
    }
    // TypeDescriptor header is 16 bytes on x64 (`pVFTable: u64`, `spare: u64`).
    pe.slice_rva(td_rva, 16)?;
    let name_rva = td_rva.checked_add(16)?;
    let name = pe.read_cstr(name_rva, MAX_TYPE_NAME_LEN)?;
    if name.len() < 4 || !name.starts_with(".?") {
        return None;
    }
    if !name.bytes().all(|b| (0x20..=0x7E).contains(&b)) {
        return None;
    }
    Some(name)
}

/// Validate and parse an `RTTIClassHierarchyDescriptor` + `RTTIBaseClassArray` +
/// `RTTIBaseClassDescriptor` entries at `chd_rva`.
fn parse_hierarchy(
    pe: &Pe64,
    chd_rva: u32,
    expected_self_name: Option<&str>,
) -> Option<(u32, Vec<BaseClassInfo>)> {
    if chd_rva == 0 || !pe.is_read_rva(chd_rva) || pe.is_exec_rva(chd_rva) {
        return None;
    }
    let chd_bytes = pe.slice_rva(chd_rva, 16)?;
    let sig = u32::from_le_bytes(chd_bytes[0..4].try_into().ok()?);
    if sig != 0 {
        return None;
    }
    let attributes = u32::from_le_bytes(chd_bytes[4..8].try_into().ok()?);
    if attributes > 0xFF {
        return None;
    }
    let num_base_classes = u32::from_le_bytes(chd_bytes[8..12].try_into().ok()?);
    if num_base_classes == 0 || num_base_classes > MAX_BASE_CLASSES {
        return None;
    }
    let base_array_rva = u32::from_le_bytes(chd_bytes[12..16].try_into().ok()?);
    if base_array_rva == 0 || !pe.is_read_rva(base_array_rva) || pe.is_exec_rva(base_array_rva) {
        return None;
    }

    let array_byte_len = (num_base_classes as usize).checked_mul(4)?;
    let array_bytes = pe.slice_rva(base_array_rva, array_byte_len)?;

    let mut bases = Vec::with_capacity(num_base_classes as usize);
    for i in 0..(num_base_classes as usize) {
        let off = i * 4;
        let bcd_rva = u32::from_le_bytes(array_bytes[off..off + 4].try_into().ok()?);
        if bcd_rva == 0 || !pe.is_read_rva(bcd_rva) || pe.is_exec_rva(bcd_rva) {
            return None;
        }
        let bcd_bytes = pe.slice_rva(bcd_rva, 24)?;
        let p_td = u32::from_le_bytes(bcd_bytes[0..4].try_into().ok()?);
        let num_contained_bases = u32::from_le_bytes(bcd_bytes[4..8].try_into().ok()?);
        let mdisp = i32::from_le_bytes(bcd_bytes[8..12].try_into().ok()?);
        let pdisp = i32::from_le_bytes(bcd_bytes[12..16].try_into().ok()?);
        let vdisp = i32::from_le_bytes(bcd_bytes[16..20].try_into().ok()?);
        let bcd_attrs = u32::from_le_bytes(bcd_bytes[20..24].try_into().ok()?);

        if num_contained_bases >= num_base_classes {
            return None;
        }
        let mangled_name = read_type_descriptor(pe, p_td)?;
        if i == 0 {
            if let Some(expected) = expected_self_name {
                if mangled_name != expected {
                    return None;
                }
            }
        }

        let hierarchy_rva = if (bcd_attrs & BCD_HAS_CLASS_DESCRIPTOR) != 0 {
            pe.read_u32(bcd_rva.saturating_add(24))
                .filter(|&r| r != 0 && pe.is_read_rva(r) && !pe.is_exec_rva(r))
        } else {
            None
        };

        let demangled_name = demangle_rtti_name(&mangled_name);
        bases.push(BaseClassInfo {
            mangled_name,
            demangled_name,
            type_descriptor_rva: p_td,
            num_contained_bases,
            pmd: Pmd {
                mdisp,
                pdisp,
                vdisp,
            },
            attributes: bcd_attrs,
            hierarchy_rva,
        });
    }

    Some((attributes, bases))
}

/// Scan all readable non-executable data sections for valid x64 `RTTICompleteObjectLocator` records
/// (`signature == 1`, `pSelf == col_rva`, valid `TypeDescriptor`, valid `RTTIClassHierarchyDescriptor`).
fn scan_complete_object_locators(pe: &Pe64) -> IndexMap<u32, ParsedCol> {
    let mut cols: IndexMap<u32, ParsedCol> = IndexMap::new();
    let mut chd_cache: HashMap<u32, Option<(u32, Vec<BaseClassInfo>)>> = HashMap::new();

    for sec in pe.data_sections() {
        let bytes = pe.section_bytes(sec);
        if bytes.len() < 24 {
            continue;
        }
        let limit = bytes.len() - 24;
        let mut rel = 0usize;
        while rel <= limit {
            let col_rva = sec.virtual_address.wrapping_add(rel as u32);
            let sig = u32::from_le_bytes([
                bytes[rel],
                bytes[rel + 1],
                bytes[rel + 2],
                bytes[rel + 3],
            ]);
            if sig == 1 {
                let p_self = u32::from_le_bytes([
                    bytes[rel + 20],
                    bytes[rel + 21],
                    bytes[rel + 22],
                    bytes[rel + 23],
                ]);
                if p_self == col_rva {
                    let subobject_offset = u32::from_le_bytes([
                        bytes[rel + 4],
                        bytes[rel + 5],
                        bytes[rel + 6],
                        bytes[rel + 7],
                    ]);
                    let cd_offset = u32::from_le_bytes([
                        bytes[rel + 8],
                        bytes[rel + 9],
                        bytes[rel + 10],
                        bytes[rel + 11],
                    ]);
                    let p_td = u32::from_le_bytes([
                        bytes[rel + 12],
                        bytes[rel + 13],
                        bytes[rel + 14],
                        bytes[rel + 15],
                    ]);
                    let p_chd = u32::from_le_bytes([
                        bytes[rel + 16],
                        bytes[rel + 17],
                        bytes[rel + 18],
                        bytes[rel + 19],
                    ]);

                    if subobject_offset <= MAX_SUBOBJECT_OFFSET {
                        if let Some(mangled_name) = read_type_descriptor(pe, p_td) {
                            let parsed_chd = chd_cache
                                .entry(p_chd)
                                .or_insert_with(|| parse_hierarchy(pe, p_chd, None))
                                .clone();

                            if let Some((hierarchy_attributes, bases)) = parsed_chd {
                                // Verify base[0] matches the COL's own TypeDescriptor name.
                                if bases
                                    .first()
                                    .is_some_and(|b| b.mangled_name == mangled_name)
                                {
                                    let demangled_name = demangle_rtti_name(&mangled_name);
                                    cols.insert(
                                        col_rva,
                                        ParsedCol {
                                            subobject_offset,
                                            cd_offset,
                                            type_descriptor_rva: p_td,
                                            hierarchy_rva: p_chd,
                                            mangled_name,
                                            demangled_name,
                                            hierarchy_attributes,
                                            bases,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            rel += 4;
        }
    }

    cols
}

/// Extract direct (immediate) base class demangled names from MSVC's preorder DFS
/// `RTTIBaseClassArray` using each descriptor's `num_contained_bases` subtree count.
fn extract_direct_bases(bases: &[BaseClassInfo]) -> Vec<String> {
    let mut direct = Vec::new();
    let mut seen: HashSet<&str> = HashSet::new();
    if bases.len() <= 1 {
        return direct;
    }

    let limit = (1usize.saturating_add(bases[0].num_contained_bases as usize)).min(bases.len());
    let mut idx = 1usize;
    while idx < limit {
        let b = &bases[idx];
        if seen.insert(b.mangled_name.as_str()) {
            direct.push(b.demangled_name.clone());
        }
        let skip = 1usize.saturating_add(b.num_contained_bases as usize);
        idx = idx.saturating_add(skip);
    }

    direct
}

/// Identify the base subobject name for a secondary vtable (`subobject_offset > 0`).
fn find_secondary_subobject_base(bases: &[BaseClassInfo], subobject_offset: u32) -> Option<String> {
    if subobject_offset == 0 {
        return None;
    }
    let target = i32::try_from(subobject_offset).ok()?;
    // Prefer a non-virtual base (`pdisp < 0`) with exact matching `mdisp`.
    if let Some(b) = bases
        .iter()
        .skip(1)
        .find(|b| b.pmd.pdisp < 0 && b.pmd.mdisp == target)
    {
        return Some(b.demangled_name.clone());
    }
    // Fallback to any base matching `mdisp`.
    bases
        .iter()
        .skip(1)
        .find(|b| b.pmd.mdisp == target)
        .map(|b| b.demangled_name.clone())
}

/// Scan `.rdata`/`.data` for `vtable[-1] -> COL` pointers and walk consecutive executable slot
/// pointers for every discovered vtable.
fn scan_vtables(
    pe: &Pe64,
    graph: &CallGraph,
    cols: &IndexMap<u32, ParsedCol>,
) -> Vec<VtableInfo> {
    if cols.is_empty() {
        return Vec::new();
    }

    // Pass 1: locate all `col_ptr_rva` where `*(u64*)col_ptr_rva == image_base + col_rva`
    // and `vtable[0] = *(u64*)(col_ptr_rva + 8)` points into an executable section.
    let check_col_ptr = |ptr_rva: u32| -> Option<(u32, u32, u32)> {
        let col_rva = pe.va_to_rva(pe.read_u64(ptr_rva)?)?;
        if !cols.contains_key(&col_rva) {
            return None;
        }
        let vtable_rva = ptr_rva.checked_add(8)?;
        let slot0_rva = pe.va_to_rva(pe.read_u64(vtable_rva)?)?;
        (pe.is_exec_rva(slot0_rva) && pe.read_u8(slot0_rva).is_some())
            .then_some((ptr_rva, vtable_rva, col_rva))
    };
    let mut candidate_ptrs: Vec<(u32, u32, u32)> = Vec::new();

    for sec in pe.data_sections() {
        let backed = pe.section_bytes(sec).len();
        if backed < 16 {
            continue;
        }
        candidate_ptrs.par_extend(
            (0..(backed - 8) / 8)
                .into_par_iter()
                .with_min_len(4096)
                .filter_map(|i| check_col_ptr(sec.virtual_address.wrapping_add((i * 8) as u32))),
        );
    }
    // Also inspect any 4-byte aligned DIR64 relocation in data sections in case a vtable
    // is not 8-byte aligned relative to its section start.
    candidate_ptrs.par_extend(
        pe.relocs_dir64
            .par_iter()
            .with_min_len(4096)
            .filter_map(|&ptr_rva| {
                let sec = pe.section_of_rva(ptr_rva)?;
                if sec.is_read() && !sec.is_exec() && !sec.is_discardable() {
                    check_col_ptr(ptr_rva)
                } else {
                    None
                }
            }),
    );

    candidate_ptrs.sort_unstable();
    candidate_ptrs.dedup();
    let all_col_ptr_rvas: HashSet<u32> = candidate_ptrs.iter().map(|&(p, _, _)| p).collect();

    // Pass 2: walk slots `vtable[0..N]` for each discovered vtable.
    let walk_vtable = |&(col_ptr_rva, vtable_rva, col_rva): &(u32, u32, u32)| {
        let col = &cols[&col_rva];
        let require_dir64 = pe.is_dir64_reloc(col_ptr_rva) && pe.is_dir64_reloc(vtable_rva);

        let mut slots = Vec::new();
        for index in 0..MAX_VTABLE_SLOTS {
            let byte_offset = (index as u32).saturating_mul(8);
            let Some(slot_ptr_rva) = vtable_rva.checked_add(byte_offset) else {
                break;
            };
            if index > 0 {
                if all_col_ptr_rvas.contains(&slot_ptr_rva) || cols.contains_key(&slot_ptr_rva) {
                    break;
                }
                if require_dir64 && !pe.is_dir64_reloc(slot_ptr_rva) {
                    break;
                }
            }

            let Some(slot_va) = pe.read_u64(slot_ptr_rva) else {
                break;
            };
            let Some(func_rva) = pe.va_to_rva(slot_va) else {
                break;
            };
            if !pe.is_exec_rva(func_rva) || pe.read_u8(func_rva).is_none() {
                break;
            }

            let (adjustor_delta, resolved_target_rva) =
                thunk::resolve_slot_target(pe, graph, func_rva);
            let is_pure_stub = thunk::is_definitive_purecall_stub(pe, graph, func_rva)
                || (resolved_target_rva != func_rva
                    && thunk::is_definitive_purecall_stub(pe, graph, resolved_target_rva));

            slots.push(VtableSlot {
                index,
                byte_offset,
                func_rva,
                is_pure_stub,
                adjustor_delta,
                resolved_target_rva,
            });
        }

        if slots.is_empty() {
            return None;
        }

        let base_subobject = find_secondary_subobject_base(&col.bases, col.subobject_offset);
        Some(VtableInfo {
            class_name: col.demangled_name.clone(),
            mangled_class_name: col.mangled_name.clone(),
            vtable_rva,
            col_rva,
            subobject_offset: col.subobject_offset,
            cd_offset: col.cd_offset,
            is_primary: col.subobject_offset == 0,
            base_subobject,
            slots,
        })
    };
    let mut vtables: Vec<VtableInfo> = candidate_ptrs
        .par_iter()
        .with_min_len(64)
        .filter_map(walk_vtable)
        .collect();

    vtables.sort_unstable_by_key(|v| v.vtable_rva);
    vtables
}

/// Second-pass heuristic for custom (non-trap, non-exported) shared `_purecall` stubs:
/// if the exact same function pointer occupies `>= 2` distinct slot indices in a base class
/// vtable, never returns, and a derived class overrides those slots to distinct targets, flag it
/// as `is_pure_stub`. Functions that return are ordinary methods with identical code, which the
/// linker merged (`/OPT:ICF`).
fn refine_shared_purecall_stubs(
    pe: &Pe64,
    graph: &CallGraph,
    classes: &mut [ClassInfo],
    vtables: &mut [VtableInfo],
) {
    let mut derived_by_mangled: HashMap<&str, Vec<usize>> = HashMap::with_capacity(classes.len());
    for (idx, other) in classes.iter().enumerate() {
        for base in other.bases.iter().skip(1) {
            if base.mangled_name != other.mangled_name {
                derived_by_mangled
                    .entry(base.mangled_name.as_str())
                    .or_default()
                    .push(idx);
            }
        }
    }
    for list in derived_by_mangled.values_mut() {
        list.sort_unstable();
        list.dedup();
    }

    let mut suspected_pure_rvas: HashSet<u32> = HashSet::new();

    for cls in classes.iter() {
        if cls.derived_classes.is_empty() {
            continue;
        }
        let Some(derived_indices) = derived_by_mangled.get(cls.mangled_name.as_str()) else {
            continue;
        };
        if derived_indices.is_empty() {
            continue;
        }

        for vt in &cls.vtables {
            let mut slots_by_func: HashMap<u32, Vec<usize>> = HashMap::new();
            for slot in &vt.slots {
                if !slot.is_pure_stub && slot.adjustor_delta.is_none() {
                    slots_by_func
                        .entry(slot.func_rva)
                        .or_default()
                        .push(slot.index);
                }
            }

            for (func_rva, indices) in slots_by_func {
                if indices.len() < 2 || thunk::can_return(pe, graph, func_rva) {
                    continue;
                }
                // Check if any derived class overrides these slots to distinct implementations.
                let overridden_distinctly = derived_indices.iter().any(|&d_idx| {
                    let derived = &classes[d_idx];
                    let base_mdisp = derived
                        .bases
                        .iter()
                        .skip(1)
                        .find(|b| b.mangled_name == cls.mangled_name && b.pmd.pdisp < 0)
                        .map(|b| b.pmd.mdisp)
                        .unwrap_or(0);
                    let Some(target_off) = u32::try_from(base_mdisp)
                        .ok()
                        .and_then(|m| m.checked_add(vt.subobject_offset))
                    else {
                        return false;
                    };
                    let Some(d_vt) = derived
                        .vtables
                        .iter()
                        .find(|v| v.subobject_offset == target_off)
                    else {
                        return false;
                    };
                    let mut distinct_targets = HashSet::new();
                    for &slot_idx in &indices {
                        if let Some(d_slot) = d_vt.slots.get(slot_idx) {
                            if d_slot.resolved_target_rva != func_rva {
                                distinct_targets.insert(d_slot.resolved_target_rva);
                            }
                        }
                    }
                    distinct_targets.len() >= 2
                });

                if overridden_distinctly {
                    suspected_pure_rvas.insert(func_rva);
                }
            }
        }
    }

    if suspected_pure_rvas.is_empty() {
        return;
    }

    for vt in vtables.iter_mut() {
        for slot in &mut vt.slots {
            if suspected_pure_rvas.contains(&slot.func_rva)
                || suspected_pure_rvas.contains(&slot.resolved_target_rva)
            {
                slot.is_pure_stub = true;
            }
        }
    }
    for cls in classes.iter_mut() {
        for vt in &mut cls.vtables {
            for slot in &mut vt.slots {
                if suspected_pure_rvas.contains(&slot.func_rva)
                    || suspected_pure_rvas.contains(&slot.resolved_target_rva)
                {
                    slot.is_pure_stub = true;
                }
            }
        }
    }
}

#[inline]
fn is_deallocator_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "free"
        || lower == "_free"
        || lower == "heapfree"
        || lower == "localfree"
        || lower == "globalfree"
        || lower.starts_with("??3@")
        || lower.starts_with("??_v@")
}

#[inline]
fn is_dtor_export_name(name: &str) -> bool {
    name.starts_with("??1")
        || name.starts_with("??_G")
        || name.starts_with("??_E")
        || name.contains('~')
}

/// Map constructors (`ctors`) and destructors (`dtors`) for each class by inspecting
/// `graph.xrefs_to(vtable_rva)` (`is_lea && stored_to.is_some()` or `is_lea` `DataRef`).
fn map_ctors_and_dtors(pe: &Pe64, graph: &CallGraph, classes: &mut [ClassInfo]) {
    // Build fast lookups:
    // - class_index_by_mangled
    // - set of all vtable slot RVAs per class (a virtual dtor appears in its own class's vtable!)
    // - base-class relationship lookup: `is_strict_base(derived_idx, base_idx)`
    let class_by_mangled: HashMap<String, usize> = classes
        .iter()
        .enumerate()
        .map(|(i, c)| (c.mangled_name.clone(), i))
        .collect();

    let mut all_vtable_slot_funcs: HashSet<u32> = HashSet::new();
    for cls in classes.iter() {
        for vt in &cls.vtables {
            for slot in &vt.slots {
                all_vtable_slot_funcs.insert(slot.func_rva);
                all_vtable_slot_funcs.insert(slot.resolved_target_rva);
            }
        }
    }

    let vtable_rvas: HashSet<u32> = classes
        .iter()
        .flat_map(|c| c.vtables.iter().map(|vt| vt.vtable_rva))
        .collect();
    let destructors = dtor::find_destructors(pe, graph, &all_vtable_slot_funcs, |rva| {
        vtable_rvas.contains(&rva)
    });

    // Per-function vtable reference records: `(class_idx, site_rva, has_store)`.
    let mut refs_by_func: HashMap<u32, Vec<(usize, u32, bool)>> = HashMap::new();
    for (cls_idx, cls) in classes.iter().enumerate() {
        for vt in &cls.vtables {
            for xref in graph.xrefs_to(vt.vtable_rva) {
                if xref.is_lea {
                    // Reject stack-local temporaries (`[rsp+off]`) and embedded member fields
                    // whose store offset does not match this vtable's `subobject_offset`.
                    let is_valid_obj_store = xref.stored_to.as_deref().is_some_and(|st| {
                        st.base_reg != "rsp" && st.offset == vt.subobject_offset as i64
                    });
                    if xref.stored_to.is_some() && !is_valid_obj_store {
                        continue;
                    }
                    refs_by_func.entry(xref.func_rva).or_default().push((
                        cls_idx,
                        xref.site_rva,
                        is_valid_obj_store,
                    ));
                }
            }
        }
    }

    let is_strict_base = |derived_idx: usize, base_idx: usize, classes: &[ClassInfo]| -> bool {
        if derived_idx == base_idx {
            return false;
        }
        let base_mangled = &classes[base_idx].mangled_name;
        classes[derived_idx]
            .bases
            .iter()
            .skip(1)
            .any(|b| b.mangled_name == *base_mangled)
    };

    for (func_rva, records) in refs_by_func {
        // Its class is known from the vtable it is in. The vtable stores left in it may all belong
        // to base classes.
        if destructors.deleting.contains(&func_rva) {
            continue;
        }
        // If this function has explicit `stored_to.is_some()` stores to vtables, prefer those.
        let any_explicit_store = records.iter().any(|&(_, _, has_store)| has_store);
        let active: Vec<(usize, u32)> = records
            .iter()
            .filter(|&&(_, _, has_store)| !any_explicit_store || has_store)
            .map(|&(cls_idx, site_rva, _)| (cls_idx, site_rva))
            .collect();

        // Summarize `(min_site_rva, max_site_rva)` per class referenced in this function.
        let mut class_spans: HashMap<usize, (u32, u32)> = HashMap::new();
        for &(cls_idx, site_rva) in &active {
            class_spans
                .entry(cls_idx)
                .and_modify(|(lo, hi)| {
                    *lo = (*lo).min(site_rva);
                    *hi = (*hi).max(site_rva);
                })
                .or_insert((site_rva, site_rva));
        }

        // Suppress base classes whose vtable store is paired with a derived class's vtable store
        // inside the same function (inlined base ctor or base dtor), and detect ctor vs dtor order.
        let present_classes: Vec<usize> = class_spans.keys().copied().collect();
        let mut suppressed_bases: HashSet<usize> = HashSet::new();
        let mut ordered_as_dtor: HashSet<usize> = HashSet::new();
        let mut ordered_as_ctor: HashSet<usize> = HashSet::new();

        for &d_idx in &present_classes {
            let (d_min, d_max) = class_spans[&d_idx];
            for &b_idx in &present_classes {
                if is_strict_base(d_idx, b_idx, classes) {
                    let (b_min, b_max) = class_spans[&b_idx];
                    suppressed_bases.insert(b_idx);
                    if d_min < b_max && d_max < b_max {
                        // Derived vtable installed BEFORE base vtable -> destructor!
                        ordered_as_dtor.insert(d_idx);
                    } else if b_max < d_min {
                        // Base vtable installed BEFORE derived vtable -> constructor!
                        ordered_as_ctor.insert(d_idx);
                    }
                    let _ = b_min;
                }
            }
        }

        // Additional function-level destructor heuristics:
        // - function is a deleting destructor, is called by one on a part of the same object, or is
        //   a virtual method that changes its own object's vtable
        // - function export name indicates a destructor
        // - function calls a deallocator import (`free` / `operator delete` / `HeapFree`),
        //   unless explicit base->derived vtable ordering proves it is a constructor.
        let destroys_this = destructors.called.contains(&func_rva)
            || destructors.virtual_installers.contains(&func_rva);
        let export_is_dtor = pe
            .export_names_at(func_rva)
            .into_iter()
            .any(is_dtor_export_name);
        let calls_deallocator = graph.calls_from(func_rva).into_iter().any(|edge| {
            edge.import
                .as_deref()
                .and_then(|imp| imp.name.as_deref())
                .is_some_and(is_deallocator_name)
        });

        for &cls_idx in &present_classes {
            if suppressed_bases.contains(&cls_idx) {
                continue;
            }
            let is_dtor = ordered_as_dtor.contains(&cls_idx)
                || destroys_this
                || export_is_dtor
                || (calls_deallocator && !ordered_as_ctor.contains(&cls_idx));
            if is_dtor {
                classes[cls_idx].dtors.push(func_rva);
            } else {
                classes[cls_idx].ctors.push(func_rva);
            }
        }
    }

    // A class with a virtual destructor always gets its own deleting destructor, so the one in its
    // vtables is its own, or shares its code with it (`/OPT:ICF`).
    for cls in classes.iter_mut() {
        let slots = cls.vtables.iter().flat_map(|vt| &vt.slots);
        let own: Vec<u32> = slots
            .map(|slot| slot.resolved_target_rva)
            .filter(|rva| destructors.deleting.contains(rva))
            .collect();
        cls.dtors.extend(own);
    }

    let _ = class_by_mangled;
    for cls in classes.iter_mut() {
        cls.ctors.sort_unstable();
        cls.ctors.dedup();
        cls.dtors.sort_unstable();
        cls.dtors.dedup();
    }
}

/// Complete RTTI scan pipeline returning sorted `(classes, vtables)`.
pub(crate) fn scan_rtti(pe: &Pe64, graph: &CallGraph) -> (Vec<ClassInfo>, Vec<VtableInfo>) {
    let cols = scan_complete_object_locators(pe);
    let mut vtables = scan_vtables(pe, graph, &cols);

    // Group COLs into ClassInfo keyed by mangled class name.
    let mut class_map: IndexMap<String, ClassInfo> = IndexMap::new();
    for col in cols.values() {
        class_map
            .entry(col.mangled_name.clone())
            .or_insert_with(|| ClassInfo {
                mangled_name: col.mangled_name.clone(),
                demangled_name: col.demangled_name.clone(),
                type_descriptor_rva: col.type_descriptor_rva,
                hierarchy_rva: col.hierarchy_rva,
                attributes: col.hierarchy_attributes,
                bases: col.bases.clone(),
                direct_bases: extract_direct_bases(&col.bases),
                derived_classes: Vec::new(),
                vtables: Vec::new(),
                ctors: Vec::new(),
                dtors: Vec::new(),
            });
    }

    // Synthesize ClassInfo for any abstract/inlined base class referenced inside a validated
    // `RTTIBaseClassArray` that did not have its own `RTTICompleteObjectLocator`.
    let base_candidates: Vec<BaseClassInfo> = class_map
        .values()
        .flat_map(|c| c.bases.iter().skip(1).cloned())
        .collect();
    for b in base_candidates {
        if class_map.contains_key(&b.mangled_name) {
            continue;
        }
        let (hierarchy_rva, attributes, bases) = if let Some(chd_rva) = b.hierarchy_rva {
            if let Some((attrs, parsed_bases)) = parse_hierarchy(pe, chd_rva, Some(&b.mangled_name))
            {
                (chd_rva, attrs, parsed_bases)
            } else {
                (
                    chd_rva,
                    0,
                    vec![BaseClassInfo {
                        mangled_name: b.mangled_name.clone(),
                        demangled_name: b.demangled_name.clone(),
                        type_descriptor_rva: b.type_descriptor_rva,
                        num_contained_bases: 0,
                        pmd: Pmd {
                            mdisp: 0,
                            pdisp: -1,
                            vdisp: 0,
                        },
                        attributes: b.attributes,
                        hierarchy_rva: b.hierarchy_rva,
                    }],
                )
            }
        } else {
            (
                0,
                0,
                vec![BaseClassInfo {
                    mangled_name: b.mangled_name.clone(),
                    demangled_name: b.demangled_name.clone(),
                    type_descriptor_rva: b.type_descriptor_rva,
                    num_contained_bases: 0,
                    pmd: Pmd {
                        mdisp: 0,
                        pdisp: -1,
                        vdisp: 0,
                    },
                    attributes: b.attributes,
                    hierarchy_rva: None,
                }],
            )
        };

        let direct_bases = extract_direct_bases(&bases);
        class_map.insert(
            b.mangled_name.clone(),
            ClassInfo {
                mangled_name: b.mangled_name,
                demangled_name: b.demangled_name,
                type_descriptor_rva: b.type_descriptor_rva,
                hierarchy_rva,
                attributes,
                bases,
                direct_bases,
                derived_classes: Vec::new(),
                vtables: Vec::new(),
                ctors: Vec::new(),
                dtors: Vec::new(),
            },
        );
    }

    // Attach vtables to their owning ClassInfo (sorted by `(subobject_offset, vtable_rva)`).
    for vt in &vtables {
        if let Some(cls) = class_map.get_mut(&vt.mangled_class_name) {
            cls.vtables.push(vt.clone());
        }
    }
    for cls in class_map.values_mut() {
        cls.vtables
            .sort_unstable_by_key(|v| (v.subobject_offset, v.vtable_rva));
    }

    // Populate `derived_classes` (all transitive derived classes, sorted deterministically).
    let all_base_edges: Vec<(String, String)> = class_map
        .values()
        .flat_map(|cls| {
            cls.bases
                .iter()
                .skip(1)
                .filter(|b| b.mangled_name != cls.mangled_name)
                .map(|b| (b.mangled_name.clone(), cls.demangled_name.clone()))
                .collect::<Vec<_>>()
        })
        .collect();

    for (base_mangled, derived_demangled) in all_base_edges {
        if let Some(base_cls) = class_map.get_mut(&base_mangled) {
            base_cls.derived_classes.push(derived_demangled);
        }
    }
    for cls in class_map.values_mut() {
        cls.derived_classes.sort_unstable();
        cls.derived_classes.dedup();
    }

    let mut classes: Vec<ClassInfo> = class_map.into_values().collect();
    classes.sort_unstable_by(|a, b| {
        a.demangled_name
            .cmp(&b.demangled_name)
            .then_with(|| a.mangled_name.cmp(&b.mangled_name))
    });

    // Refine custom shared pure-virtual stubs once derived hierarchies are known.
    refine_shared_purecall_stubs(pe, graph, &mut classes, &mut vtables);

    // Map constructors & destructors via vtable-store cross-references.
    map_ctors_and_dtors(pe, graph, &mut classes);

    (classes, vtables)
}
