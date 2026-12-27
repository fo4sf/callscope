//! Lazy per-function C struct / vtable declaration generation from MSVC RTTI.

use std::collections::HashSet;
use std::fmt::Write as _;

use pe64::SymbolTable;
use rtti::RttiIndex;

/// Minimal C type declarations emitted lazily for a single function's RTTI context.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RttiTypeContext {
    pub c_decls: String,
    pub type_names: Vec<String>,
    pub prototype: Option<String>,
}

const MAX_VTABLE_SLOTS_PER_STRUCT: usize = 256;

fn is_c_keyword(ident: &str) -> bool {
    matches!(
        ident,
        "auto"
            | "break"
            | "case"
            | "char"
            | "const"
            | "continue"
            | "default"
            | "do"
            | "double"
            | "else"
            | "enum"
            | "extern"
            | "float"
            | "for"
            | "goto"
            | "if"
            | "inline"
            | "int"
            | "long"
            | "register"
            | "restrict"
            | "return"
            | "short"
            | "signed"
            | "sizeof"
            | "static"
            | "struct"
            | "switch"
            | "typedef"
            | "union"
            | "unsigned"
            | "void"
            | "volatile"
            | "while"
    )
}

/// Convert a C++ demangled name or symbol into a valid C identifier suitable for Ghidra `parse_C`.
pub fn sanitize_c_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    let mut prev_underscore = false;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_underscore = false;
        } else if ch == '_' {
            if !prev_underscore {
                out.push('_');
                prev_underscore = true;
            }
        } else if !prev_underscore && !out.is_empty() {
            out.push('_');
            prev_underscore = true;
        }
    }
    while out.ends_with('_') && out.len() > 1 {
        out.pop();
    }
    if out.is_empty() {
        return "_unnamed".to_string();
    }
    if out.as_bytes()[0].is_ascii_digit() {
        out.insert(0, '_');
    }
    if is_c_keyword(&out) {
        out.push('_');
    }
    out
}

/// Build minimal deduplicated C struct + vtable definitions for classes directly referenced by
/// `func_rva` (its primary vtable slot ownership and narrowed virtual call sites).
pub fn build_rtti_context_for_func(
    rtti: &RttiIndex,
    symbols: &SymbolTable,
    func_rva: u32,
    sent_types: &mut HashSet<String>,
) -> RttiTypeContext {
    let mut candidate_classes = Vec::new();
    let mut seen_local = HashSet::new();

    for sr in rtti.vtables_containing_func(func_rva) {
        if sr.subobject_offset == 0 && seen_local.insert(sr.class_name.clone()) {
            candidate_classes.push(sr.class_name);
        }
    }
    for vc in rtti.vcalls_in_func(func_rva) {
        if !vc.narrowed_classes.is_empty() {
            for nc in &vc.narrowed_classes {
                if seen_local.insert(nc.clone()) {
                    candidate_classes.push(nc.clone());
                }
            }
        } else if let Some(nc) = &vc.narrowed_class {
            if seen_local.insert(nc.clone()) {
                candidate_classes.push(nc.clone());
            }
        }
    }

    let mut ctx = RttiTypeContext::default();
    for class_name in candidate_classes {
        let Some(cls) = rtti.class_by_name(&class_name) else {
            continue;
        };
        let Some(vt) = cls.vtable_at_offset(0) else {
            continue;
        };
        if vt.slots.is_empty() {
            continue;
        }
        let c_name = sanitize_c_ident(&cls.demangled_name);
        if !sent_types.insert(c_name.clone()) {
            continue;
        }

        let vt_struct_name = format!("{c_name}_vftable");
        let _ = writeln!(ctx.c_decls, "struct {vt_struct_name} {{");
        for (idx, slot) in vt.slots.iter().take(MAX_VTABLE_SLOTS_PER_STRUCT).enumerate() {
            let field_suffix = symbols
                .name_at(slot.resolved_target_rva)
                .map(sanitize_c_ident)
                .unwrap_or_else(|| "fn".to_string());
            let _ = writeln!(ctx.c_decls, "    void *slot_{idx}_{field_suffix};");
        }
        let _ = writeln!(ctx.c_decls, "}};");
        let _ = writeln!(ctx.c_decls, "struct {c_name} {{");
        let _ = writeln!(ctx.c_decls, "    struct {vt_struct_name} *__vftable;");
        let _ = writeln!(ctx.c_decls, "}};");
        ctx.type_names.push(c_name);
    }
    ctx
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_c_ident_handles_templates_namespaces_and_keywords() {
        assert_eq!(sanitize_c_ident("ns::Foo<Bar, int>"), "ns_Foo_Bar_int");
        assert_eq!(sanitize_c_ident("123Bad"), "_123Bad");
        assert_eq!(sanitize_c_ident("switch"), "switch_");
        assert_eq!(sanitize_c_ident("!!!"), "_unnamed");
    }
}
