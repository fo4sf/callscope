//! Zero-token deterministic and guided C/C++ source rewrite engine.
//!
//! Generates bounded, conservative source perturbations in a single fixed rule
//! order so sharding (`--shard INDEX/COUNT`) produces disjoint, reproducible
//! candidate streams. Never promotes a non-exact candidate to `exact`.
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use db::DbError;
use decomp::distance::{compute_x64_distance, DistanceTuple};
use pe64::sha256_hex;
use serde::Serialize;
use serde_json::{json, Value};

use super::invalid;

/// Ordered list of deterministic source rewrite rule names.
pub const RULE_ORDER: &[&str] = &[
    "reorder-decls",
    "swap-commutative",
    "inc-form",
    "mirror-cmp",
    "swap-stmts",
    "name-base-ptr",
];

/// A single deterministically generated source candidate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SearchCandidate {
    /// Global zero-based index across the unsharded deduplicated stream.
    pub index: usize,
    /// Rule name from [`RULE_ORDER`].
    pub rule: &'static str,
    /// 1-based line number where the rewrite begins.
    pub line: usize,
    /// Human-readable description of the rewrite.
    pub description: String,
    /// Full rewritten source text.
    pub source: String,
    /// Lowercase SHA-256 hex digest of `source`.
    pub source_sha256: String,
}

/// Evaluation result returned by a guided search evaluator callback.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EvaluatedCandidate {
    pub candidate: SearchCandidate,
    /// Strict status: `"exact"`, `"mismatch"`, or `"unverified"`.
    pub status: String,
    /// Computed x64 distance when candidate code bytes are available.
    pub distance: Option<DistanceTuple>,
    /// Formatted `DISTANCE order=...` line when `distance` is `Some`.
    pub distance_line: Option<String>,
    /// Optional reason string when not exact.
    pub reason: Option<String>,
}

/// Summary of a guided search run, strictly ranked by `DISTANCE`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GuidedSearchReport {
    pub total_candidates: usize,
    pub evaluated: usize,
    pub exact_found: bool,
    pub best_status: String,
    pub best_index: Option<usize>,
    pub best_distance: Option<DistanceTuple>,
    pub best_distance_line: Option<String>,
    pub ranked: Vec<EvaluatedCandidate>,
}

/// Parse a shard specification of the form `INDEX/COUNT`.
pub fn parse_shard(raw: &str) -> Result<(usize, usize), DbError> {
    let (idx_s, cnt_s) = raw
        .split_once('/')
        .ok_or_else(|| invalid("--shard must be formatted as INDEX/COUNT"))?;
    let index = idx_s
        .parse::<usize>()
        .map_err(|_| invalid("invalid shard index"))?;
    let count = cnt_s
        .parse::<usize>()
        .map_err(|_| invalid("invalid shard count"))?;
    if count == 0 || index >= count {
        return Err(invalid("require 0 <= INDEX < COUNT for --shard"));
    }
    Ok((index, count))
}

fn is_ident_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_'
}

fn is_ident_cont(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_simple_ident(s: &str) -> bool {
    let bytes = s.as_bytes();
    !bytes.is_empty() && is_ident_start(bytes[0]) && bytes.iter().all(|&b| is_ident_cont(b))
}

fn is_keyword(s: &str) -> bool {
    matches!(
        s,
        "if" | "else"
            | "for"
            | "while"
            | "do"
            | "switch"
            | "case"
            | "default"
            | "return"
            | "break"
            | "continue"
            | "goto"
            | "sizeof"
            | "alignof"
            | "decltype"
            | "typeof"
            | "struct"
            | "class"
            | "union"
            | "enum"
            | "typedef"
            | "using"
            | "namespace"
            | "template"
            | "typename"
            | "public"
            | "private"
            | "protected"
            | "virtual"
            | "override"
            | "final"
            | "new"
            | "delete"
            | "throw"
            | "try"
            | "catch"
            | "volatile"
            | "static"
            | "extern"
            | "thread_local"
            | "register"
            | "inline"
            | "constexpr"
            | "consteval"
            | "constinit"
            | "true"
            | "false"
            | "nullptr"
            | "NULL"
            | "this"
    )
}

fn is_simple_atom(raw: &str) -> bool {
    let s = raw.trim();
    if s.is_empty() || s.len() > 64 {
        return false;
    }
    if s.contains('(')
        || s.contains(')')
        || s.contains('"')
        || s.contains('\'')
        || s.contains(',')
        || s.contains('?')
        || s.contains(':')
        || s.contains("++")
        || s.contains("--")
        || s.contains('=')
        || s.contains("<<")
        || s.contains(">>")
        || s.contains("&&")
        || s.contains("||")
        || s.contains(' ')
        || s.contains('\t')
    {
        return false;
    }
    // Numeric literal (decimal or hex, optional integer suffixes).
    if s.as_bytes()[0].is_ascii_digit() {
        let trimmed = s.trim_end_matches(|c| matches!(c, 'u' | 'U' | 'l' | 'L'));
        if let Some(hex) = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")) {
            return !hex.is_empty() && hex.bytes().all(|b| b.is_ascii_hexdigit());
        }
        return !trimmed.is_empty() && trimmed.bytes().all(|b| b.is_ascii_digit());
    }
    // Simple identifier, member chain (`a.b`, `a->b`), or single subscript (`a[i]`).
    if let Some((base, rest)) = s.split_once('[') {
        let Some(inner) = rest.strip_suffix(']') else {
            return false;
        };
        if inner.contains('[') || inner.contains(']') {
            return false;
        }
        return is_simple_ident_or_member(base) && is_simple_atom(inner);
    }
    is_simple_ident_or_member(s)
}

fn is_simple_ident_or_member(s: &str) -> bool {
    let mut parts = Vec::new();
    let mut cur = s;
    loop {
        if let Some((left, right)) = cur.split_once("->") {
            parts.push(left);
            cur = right;
        } else if let Some((left, right)) = cur.split_once('.') {
            parts.push(left);
            cur = right;
        } else {
            parts.push(cur);
            break;
        }
    }
    parts
        .iter()
        .all(|p| is_simple_ident(p) && !is_keyword(p))
}

fn contains_ident(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = name.as_bytes();
    if needle.is_empty() || needle.len() > bytes.len() {
        return false;
    }
    let mut i = 0;
    while i + needle.len() <= bytes.len() {
        if &bytes[i..i + needle.len()] == needle {
            let left_ok = i == 0 || !is_ident_cont(bytes[i - 1]);
            let right_ok =
                i + needle.len() == bytes.len() || !is_ident_cont(bytes[i + needle.len()]);
            if left_ok && right_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn split_leading_ws(line: &str) -> (&str, &str) {
    let idx = line
        .bytes()
        .position(|b| b != b' ' && b != b'\t')
        .unwrap_or(line.len());
    (&line[..idx], &line[idx..])
}

fn is_skippable_line(trimmed: &str) -> bool {
    trimmed.is_empty()
        || trimmed.starts_with('#')
        || trimmed.starts_with("//")
        || trimmed.starts_with("/*")
        || trimmed.starts_with('*')
        || trimmed.contains("//")
        || trimmed.contains("/*")
        || trimmed.contains("*/")
        || trimmed.contains('"')
        || trimmed.contains('\'')
}

fn join_lines_preserving_ending(lines: &[String], trailing_newline: bool, crlf: bool) -> String {
    let sep = if crlf { "\r\n" } else { "\n" };
    let mut out = lines.join(sep);
    if trailing_newline {
        out.push_str(sep);
    }
    out
}

#[derive(Debug)]
struct ParsedDecl<'a> {
    name: &'a str,
    rhs: Option<&'a str>,
}

fn parse_simple_decl(trimmed: &str) -> Option<ParsedDecl<'_>> {
    if is_skippable_line(trimmed) || !trimmed.ends_with(';') {
        return None;
    }
    let body = trimmed.strip_suffix(';')?.trim();
    if body.contains(',')
        || body.contains('{')
        || body.contains('}')
        || body.contains('[')
        || body.contains(']')
        || body.contains('(')
        || body.contains(')')
        || body.contains(':')
        || body.contains('?')
        || body.contains("++")
        || body.contains("--")
    {
        return None;
    }
    let (lhs, rhs) = match body.split_once('=') {
        Some((l, r)) => {
            if r.starts_with('=') {
                return None;
            }
            (l.trim(), Some(r.trim()))
        }
        None => (body, None),
    };
    let tokens: Vec<&str> = lhs.split_whitespace().collect();
    if tokens.len() < 2 {
        return None;
    }
    for &tok in &tokens[..tokens.len() - 1] {
        let bare = tok.trim_end_matches(|c| c == '*' || c == '&');
        if matches!(
            bare,
            "return"
                | "if"
                | "for"
                | "while"
                | "switch"
                | "case"
                | "else"
                | "do"
                | "goto"
                | "break"
                | "continue"
                | "typedef"
                | "using"
                | "struct"
                | "class"
                | "enum"
                | "union"
                | "static"
                | "extern"
                | "volatile"
                | "register"
                | "thread_local"
                | "throw"
                | "delete"
                | "namespace"
                | "template"
        ) {
            return None;
        }
        if bare.is_empty() && !tok.chars().all(|c| c == '*' || c == '&') {
            return None;
        }
    }
    let last = *tokens.last()?;
    let name = last.trim_start_matches(|c| c == '*' || c == '&');
    if !is_simple_ident(name) || is_keyword(name) {
        return None;
    }
    // Require the type prefix to contain at least one alphabetic identifier token.
    if !tokens[..tokens.len() - 1]
        .iter()
        .any(|t| t.bytes().any(|b| b.is_ascii_alphabetic()))
    {
        return None;
    }
    Some(ParsedDecl { name, rhs })
}

fn rule_reorder_decls(lines: &[String]) -> Vec<(usize, String, Vec<String>)> {
    let mut out = Vec::new();
    if lines.len() < 2 {
        return out;
    }
    for i in 0..lines.len() - 1 {
        let (ws1, t1) = split_leading_ws(&lines[i]);
        let (ws2, t2) = split_leading_ws(&lines[i + 1]);
        if ws1.is_empty() || ws1 != ws2 {
            continue;
        }
        let (Some(d1), Some(d2)) = (parse_simple_decl(t1), parse_simple_decl(t2)) else {
            continue;
        };
        if d1.name == d2.name {
            continue;
        }
        if d2.rhs.is_some_and(|r| contains_ident(r, d1.name)) {
            continue;
        }
        if d1.rhs.is_some_and(|r| contains_ident(r, d2.name)) {
            continue;
        }
        let mut modified = lines.to_vec();
        modified.swap(i, i + 1);
        out.push((
            i + 1,
            format!("swap adjacent declarations `{}` and `{}`", d1.name, d2.name),
            modified,
        ));
    }
    out
}

fn find_safe_binop_regions(trimmed: &str) -> Vec<(usize, usize)> {
    // Only rewrite expressions cleanly bounded by `= <expr>;`, `return <expr>;`,
    // or a single innermost parenthesized span `(<expr>)`.
    let mut regions = Vec::new();
    if let Some(body) = trimmed.strip_suffix(';') {
        if let Some(rest) = body.strip_prefix("return ") {
            let start = "return ".len();
            regions.push((start, start + rest.len()));
        } else if let Some(eq) = find_single_assign(body) {
            let start = eq + 1;
            regions.push((start, body.len()));
        }
    }
    let bytes = trimmed.as_bytes();
    let mut open_stack = Vec::new();
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b'(' {
            open_stack.push(idx);
        } else if b == b')' {
            if let Some(open) = open_stack.pop() {
                if open + 1 < idx {
                    let inner = &trimmed[open + 1..idx];
                    if !inner.contains('(') && !inner.contains(')') && !inner.contains(',') {
                        regions.push((open + 1, idx));
                    }
                }
            }
        }
    }
    regions
}

fn find_single_assign(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    for i in 0..bytes.len() {
        if bytes[i] == b'=' {
            let prev = i.checked_sub(1).map(|p| bytes[p]);
            let next = bytes.get(i + 1).copied();
            if next == Some(b'=') {
                continue;
            }
            if matches!(
                prev,
                Some(b'=' | b'!' | b'<' | b'>' | b'+' | b'-' | b'*' | b'/' | b'%' | b'&' | b'|' | b'^')
            ) {
                continue;
            }
            return Some(i);
        }
    }
    None
}

fn rule_swap_commutative(lines: &[String]) -> Vec<(usize, String, Vec<String>)> {
    const OPS: &[&str] = &[" + ", " * ", " & ", " | ", " ^ "];
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let (ws, trimmed) = split_leading_ws(line);
        if is_skippable_line(trimmed) {
            continue;
        }
        for (start, end) in find_safe_binop_regions(trimmed) {
            let slice = &trimmed[start..end];
            let expr = slice.trim();
            let lead_pad = slice.len() - slice.trim_start().len();
            let trail_pad = slice.len() - slice.trim_end().len();
            for &op in OPS {
                let mut parts = expr.splitn(3, op);
                let (Some(lhs), Some(rhs), None) = (parts.next(), parts.next(), parts.next()) else {
                    continue;
                };
                if lhs == rhs || !is_simple_atom(lhs) || !is_simple_atom(rhs) {
                    continue;
                }
                let swapped = format!("{rhs}{op}{lhs}");
                let mut new_trimmed = String::with_capacity(trimmed.len() + 8);
                new_trimmed.push_str(&trimmed[..start + lead_pad]);
                new_trimmed.push_str(&swapped);
                new_trimmed.push_str(&trimmed[end - trail_pad..]);
                let mut modified = lines.to_vec();
                modified[i] = format!("{ws}{new_trimmed}");
                out.push((
                    i + 1,
                    format!("swap `{op}` operands: `{expr}` -> `{swapped}`"),
                    modified,
                ));
            }
        }
    }
    out
}

fn rule_inc_form(lines: &[String]) -> Vec<(usize, String, Vec<String>)> {
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let (ws, trimmed) = split_leading_ws(line);
        if is_skippable_line(trimmed) || !trimmed.ends_with(';') {
            continue;
        }
        let stmt = trimmed.trim_end_matches(';').trim();
        if let Some(ident) = stmt.strip_suffix("++") {
            let ident = ident.trim();
            if is_simple_ident(ident) && !is_keyword(ident) {
                let mut modified = lines.to_vec();
                modified[i] = format!("{ws}{ident} += 1;");
                out.push((i + 1, format!("rewrite `{ident}++` -> `{ident} += 1`"), modified));
            }
        } else if let Some(ident) = stmt.strip_prefix("++") {
            let ident = ident.trim();
            if is_simple_ident(ident) && !is_keyword(ident) {
                let mut modified = lines.to_vec();
                modified[i] = format!("{ws}{ident} += 1;");
                out.push((i + 1, format!("rewrite `++{ident}` -> `{ident} += 1`"), modified));
            }
        } else if let Some((lhs, rhs)) = stmt.split_once("+=") {
            let ident = lhs.trim();
            let val = rhs.trim();
            if val == "1" && is_simple_ident(ident) && !is_keyword(ident) {
                let mut m_post = lines.to_vec();
                m_post[i] = format!("{ws}{ident}++;");
                out.push((i + 1, format!("rewrite `{ident} += 1` -> `{ident}++`"), m_post));
                let mut m_pre = lines.to_vec();
                m_pre[i] = format!("{ws}++{ident};");
                out.push((i + 1, format!("rewrite `{ident} += 1` -> `++{ident}`"), m_pre));
            }
        }
    }
    out
}

fn rule_mirror_cmp(lines: &[String]) -> Vec<(usize, String, Vec<String>)> {
    const CMPS: &[(&str, &str)] = &[
        (" <= ", " >= "),
        (" >= ", " <= "),
        (" == ", " == "),
        (" != ", " != "),
        (" < ", " > "),
        (" > ", " < "),
    ];
    let mut out = Vec::new();
    for (i, line) in lines.iter().enumerate() {
        let (ws, trimmed) = split_leading_ws(line);
        if is_skippable_line(trimmed) || trimmed.contains("::") || trimmed.starts_with("template") {
            continue;
        }
        for (start, end) in find_safe_binop_regions(trimmed) {
            let slice = &trimmed[start..end];
            let expr = slice.trim();
            let lead_pad = slice.len() - slice.trim_start().len();
            let trail_pad = slice.len() - slice.trim_end().len();
            for &(op, flipped) in CMPS {
                let mut parts = expr.splitn(3, op);
                let (Some(lhs), Some(rhs), None) = (parts.next(), parts.next(), parts.next()) else {
                    continue;
                };
                if lhs == rhs || !is_simple_atom(lhs) || !is_simple_atom(rhs) {
                    continue;
                }
                let mirrored = format!("{rhs}{flipped}{lhs}");
                let mut new_trimmed = String::with_capacity(trimmed.len() + 8);
                new_trimmed.push_str(&trimmed[..start + lead_pad]);
                new_trimmed.push_str(&mirrored);
                new_trimmed.push_str(&trimmed[end - trail_pad..]);
                let mut modified = lines.to_vec();
                modified[i] = format!("{ws}{new_trimmed}");
                out.push((
                    i + 1,
                    format!("mirror comparison `{expr}` -> `{mirrored}`"),
                    modified,
                ));
                break;
            }
        }
    }
    out
}

#[derive(Debug)]
struct SimpleAssign<'a> {
    lhs: &'a str,
    root: &'a str,
    rhs: &'a str,
}

fn parse_simple_assign(trimmed: &str) -> Option<SimpleAssign<'_>> {
    if is_skippable_line(trimmed) || !trimmed.ends_with(';') {
        return None;
    }
    let body = trimmed.strip_suffix(';')?.trim();
    if body.contains('(')
        || body.contains(')')
        || body.contains('{')
        || body.contains('}')
        || body.contains('[')
        || body.contains(']')
        || body.contains(',')
        || body.contains("++")
        || body.contains("--")
        || body.contains(':')
    {
        return None;
    }
    let eq = find_single_assign(body)?;
    let lhs = body[..eq].trim();
    let rhs = body[eq + 1..].trim();
    if lhs.contains(' ') || lhs.contains('\t') || rhs.is_empty() {
        return None;
    }
    if !is_simple_ident_or_member(lhs) {
        return None;
    }
    let root = lhs.split(&['.', '-'][..]).next()?;
    if is_keyword(root) || rhs.contains('=') {
        return None;
    }
    Some(SimpleAssign { lhs, root, rhs })
}

fn rule_swap_stmts(lines: &[String]) -> Vec<(usize, String, Vec<String>)> {
    let mut out = Vec::new();
    if lines.len() < 2 {
        return out;
    }
    for i in 0..lines.len() - 1 {
        let (ws1, t1) = split_leading_ws(&lines[i]);
        let (ws2, t2) = split_leading_ws(&lines[i + 1]);
        if ws1.is_empty() || ws1 != ws2 {
            continue;
        }
        let (Some(a1), Some(a2)) = (parse_simple_assign(t1), parse_simple_assign(t2)) else {
            continue;
        };
        if a1.lhs == a2.lhs || a1.root == a2.root {
            continue;
        }
        if contains_ident(a2.rhs, a1.root) || contains_ident(a1.rhs, a2.root) {
            continue;
        }
        let mut modified = lines.to_vec();
        modified.swap(i, i + 1);
        out.push((
            i + 1,
            format!("swap adjacent assignments to `{}` and `{}`", a1.lhs, a2.lhs),
            modified,
        ));
    }
    out
}

fn pick_fresh_ptr_name(full_src: &str) -> String {
    let base = "_cs_base_ptr";
    if !contains_ident(full_src, base) {
        return base.to_owned();
    }
    let mut n = 1usize;
    loop {
        let candidate = format!("{base}_{n}");
        if !contains_ident(full_src, &candidate) {
            return candidate;
        }
        n += 1;
    }
}

fn find_base_ptr_pattern(trimmed: &str) -> Option<(usize, usize, String, String)> {
    // Pattern A: `(buf + idx)[offset]`
    let bytes = trimmed.as_bytes();
    let mut pos = 0;
    while pos < bytes.len() {
        if bytes[pos] == b'(' {
            if let Some(close_rel) = trimmed[pos + 1..].find(')') {
                let close = pos + 1 + close_rel;
                let inside = trimmed[pos + 1..close].trim();
                let after = &trimmed[close + 1..];
                if let Some(rest) = after.strip_prefix('[') {
                    if let Some(rb) = rest.find(']') {
                        let offset = rest[..rb].trim();
                        if let Some((buf, idx)) = inside.split_once(" + ") {
                            let buf = buf.trim();
                            let idx = idx.trim();
                            if is_simple_ident(buf)
                                && !is_keyword(buf)
                                && is_simple_ident(idx)
                                && !is_keyword(idx)
                                && is_signed_int_literal(offset)
                            {
                                let end = close + 1 + 1 + rb + 1;
                                return Some((
                                    pos,
                                    end,
                                    format!("{buf} + {idx}"),
                                    format!("[{offset}]"),
                                ));
                            }
                        }
                    }
                }
            }
        }
        pos += 1;
    }

    // Pattern B: `buf[idx - N]` or `buf[idx + N]`
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'[' {
            let mut bstart = i;
            while bstart > 0 && is_ident_cont(bytes[bstart - 1]) {
                bstart -= 1;
            }
            let buf = &trimmed[bstart..i];
            if is_simple_ident(buf) && !is_keyword(buf) {
                if let Some(rb_rel) = trimmed[i + 1..].find(']') {
                    let inner = trimmed[i + 1..i + 1 + rb_rel].trim();
                    let parsed = inner
                        .split_once(" - ")
                        .map(|(a, b)| (a.trim(), format!("-{}", b.trim())))
                        .or_else(|| inner.split_once(" + ").map(|(a, b)| (a.trim(), b.trim().to_owned())));
                    if let Some((idx, signed_off)) = parsed {
                        if is_simple_ident(idx)
                            && !is_keyword(idx)
                            && is_signed_int_literal(&signed_off)
                        {
                            let end = i + 1 + rb_rel + 1;
                            return Some((
                                bstart,
                                end,
                                format!("{buf} + {idx}"),
                                format!("[{signed_off}]"),
                            ));
                        }
                    }
                }
            }
        }
        i += 1;
    }
    None
}

fn is_signed_int_literal(s: &str) -> bool {
    let body = s.strip_prefix('-').or_else(|| s.strip_prefix('+')).unwrap_or(s);
    !body.is_empty() && body.bytes().all(|b| b.is_ascii_digit())
}

fn rule_name_base_ptr(lines: &[String], full_src: &str) -> Vec<(usize, String, Vec<String>)> {
    let mut out = Vec::new();
    let ptr_name = pick_fresh_ptr_name(full_src);
    for (i, line) in lines.iter().enumerate() {
        let (ws, trimmed) = split_leading_ws(line);
        if ws.is_empty() || is_skippable_line(trimmed) || !trimmed.ends_with(';') {
            continue;
        }
        // Avoid hoisting above conditional/loop headers where evaluation might be guarded.
        if trimmed.starts_with("if ")
            || trimmed.starts_with("if(")
            || trimmed.starts_with("else")
            || trimmed.starts_with("for ")
            || trimmed.starts_with("for(")
            || trimmed.starts_with("while ")
            || trimmed.starts_with("while(")
            || trimmed.starts_with("switch ")
            || trimmed.starts_with("switch(")
        {
            continue;
        }
        if let Some((start, end, base_expr, subscript)) = find_base_ptr_pattern(trimmed) {
            let mut new_trimmed = String::with_capacity(trimmed.len() + ptr_name.len() + 4);
            new_trimmed.push_str(&trimmed[..start]);
            new_trimmed.push_str(&ptr_name);
            new_trimmed.push_str(&subscript);
            new_trimmed.push_str(&trimmed[end..]);
            let mut modified = Vec::with_capacity(lines.len() + 1);
            modified.extend_from_slice(&lines[..i]);
            modified.push(format!("{ws}auto* {ptr_name} = {base_expr};"));
            modified.push(format!("{ws}{new_trimmed}"));
            modified.extend_from_slice(&lines[i + 1..]);
            out.push((
                i + 1,
                format!("hoist `{base_expr}` into named local pointer `{ptr_name}`"),
                modified,
            ));
        }
    }
    out
}

/// Pure, deterministic candidate generator with rule-ordered deduplication and sharding.
pub fn generate_candidates(
    src: &str,
    shard_index: usize,
    shard_count: usize,
    max_candidates: usize,
) -> Vec<SearchCandidate> {
    if shard_count == 0 || shard_index >= shard_count {
        return Vec::new();
    }
    let crlf = src.contains("\r\n");
    let trailing_newline = src.ends_with('\n');
    let lines: Vec<String> = src.lines().map(str::to_owned).collect();
    let orig_sha = sha256_hex(src.as_bytes());

    let mut seen_sha = BTreeSet::new();
    seen_sha.insert(orig_sha);

    let mut all_unique = Vec::new();
    let mut push_batch = |rule: &'static str, batch: Vec<(usize, String, Vec<String>)>| {
        for (line, description, modified) in batch {
            let source = join_lines_preserving_ending(&modified, trailing_newline, crlf);
            let source_sha256 = sha256_hex(source.as_bytes());
            if seen_sha.insert(source_sha256.clone()) {
                let index = all_unique.len();
                all_unique.push(SearchCandidate {
                    index,
                    rule,
                    line,
                    description,
                    source,
                    source_sha256,
                });
            }
        }
    };

    push_batch("reorder-decls", rule_reorder_decls(&lines));
    push_batch("swap-commutative", rule_swap_commutative(&lines));
    push_batch("inc-form", rule_inc_form(&lines));
    push_batch("mirror-cmp", rule_mirror_cmp(&lines));
    push_batch("swap-stmts", rule_swap_stmts(&lines));
    push_batch("name-base-ptr", rule_name_base_ptr(&lines, src));

    let mut out: Vec<SearchCandidate> = all_unique
        .into_iter()
        .filter(|c| shard_count == 1 || c.index % shard_count == shard_index)
        .collect();
    if max_candidates > 0 && out.len() > max_candidates {
        out.truncate(max_candidates);
    }
    out
}

/// Evaluate candidates with a caller-supplied evaluator and strictly rank by `DISTANCE`.
///
/// Never promotes a non-exact candidate to `exact`: `exact_found` is true only
/// when an evaluator explicitly returns `status == "exact"`.
pub fn run_guided_search<F>(
    candidates: Vec<SearchCandidate>,
    mut eval_fn: F,
) -> GuidedSearchReport
where
    F: FnMut(&SearchCandidate) -> (String, Option<DistanceTuple>, Option<String>),
{
    let total_candidates = candidates.len();
    let mut ranked = Vec::with_capacity(total_candidates);
    let mut exact_found = false;

    for candidate in candidates {
        let (raw_status, distance, reason) = eval_fn(&candidate);
        // Never allow a nonzero distance to claim exact status.
        let status = match (raw_status.as_str(), &distance) {
            ("exact", Some(d)) if !d.is_exact() => "mismatch".to_owned(),
            ("exact", _) => "exact".to_owned(),
            ("mismatch", _) => "mismatch".to_owned(),
            _ => "unverified".to_owned(),
        };
        if status == "exact" {
            exact_found = true;
        }
        let distance_line = distance.as_ref().map(DistanceTuple::display_line);
        ranked.push(EvaluatedCandidate {
            candidate,
            status,
            distance,
            distance_line,
            reason,
        });
        if exact_found {
            break;
        }
    }

    ranked.sort_by(|a, b| {
        let rank_status = |s: &str| match s {
            "exact" => 0u8,
            "mismatch" => 1u8,
            _ => 2u8,
        };
        rank_status(&a.status)
            .cmp(&rank_status(&b.status))
            .then_with(|| (a.distance.is_none(), a.distance).cmp(&(b.distance.is_none(), b.distance)))
            .then_with(|| a.candidate.index.cmp(&b.candidate.index))
    });

    let best = ranked.first();
    GuidedSearchReport {
        total_candidates,
        evaluated: ranked.len(),
        exact_found,
        best_status: best
            .map(|e| e.status.clone())
            .unwrap_or_else(|| "unverified".to_owned()),
        best_index: best.map(|e| e.candidate.index),
        best_distance: best.and_then(|e| e.distance),
        best_distance_line: best.and_then(|e| e.distance_line.clone()),
        ranked,
    }
}

/// Score a compiled candidate byte slice against target bytes.
pub fn score_bytes(
    target_bytes: &[u8],
    cand_bytes: &[u8],
    reloc_mask: &[usize],
) -> DistanceTuple {
    compute_x64_distance(target_bytes, cand_bytes, reloc_mask).distance
}

fn parse_search_args(args: &[String]) -> Result<(Option<String>, BTreeMap<&str, &str>, bool), DbError> {
    let mut source_pos: Option<String> = None;
    let mut opts = BTreeMap::new();
    let mut list_mode = false;
    let mut iter = args.iter().map(String::as_str);
    while let Some(arg) = iter.next() {
        if arg == "--list" || arg == "--dry-run" {
            list_mode = true;
            continue;
        }
        if arg == "--json" {
            continue;
        }
        if !arg.starts_with("--") && source_pos.is_none() {
            source_pos = Some(arg.to_owned());
            continue;
        }
        let (key, value) = match arg.split_once('=') {
            Some(pair) => pair,
            None => (
                arg,
                iter.next()
                    .filter(|v| !v.starts_with("--"))
                    .ok_or_else(|| invalid("missing search option value"))?,
            ),
        };
        if value.trim().is_empty() || opts.insert(key, value).is_some() {
            return Err(invalid("blank or repeated search option"));
        }
    }
    Ok((source_pos, opts, list_mode))
}

/// Entry point for `callscope work search`.
pub(super) fn run(args: &[String]) -> Result<Value, DbError> {
    let (source_pos, mut opts, list_mode) = parse_search_args(args)?;
    let source_raw = opts
        .remove("--source")
        .map(str::to_owned)
        .or(source_pos)
        .ok_or_else(|| invalid("search requires a <source.cpp> path"))?;
    let source_path = Path::new(&source_raw);
    let src = fs::read_to_string(source_path)
        .map_err(|_| invalid("cannot read search source file"))?;

    let (shard_index, shard_count) = match opts.remove("--shard") {
        Some(raw) => parse_shard(raw)?,
        None => (0, 1),
    };
    let max_candidates = match opts.remove("--max") {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| invalid("invalid --max value"))?,
        None => 0,
    };
    let out_dir = opts.remove("--out-dir").map(Path::new);
    let task = opts.remove("--task").map(str::to_owned);
    let target_bin = opts.remove("--target-bin").map(Path::new);
    let cand_bytes_dir = opts.remove("--cand-bytes-dir").map(Path::new);

    if !opts.is_empty() {
        return Err(invalid("unexpected search option, see 'callscope work --help'"));
    }

    let candidates = generate_candidates(&src, shard_index, shard_count, max_candidates);

    if let Some(dir) = out_dir {
        fs::create_dir_all(dir).map_err(|_| invalid("cannot create --out-dir"))?;
        for c in &candidates {
            let fname = format!("cand_{:04}_{}.cpp", c.index, c.rule);
            let out_path = dir.join(fname);
            fs::write(&out_path, c.source.as_bytes())
                .map_err(|_| invalid("cannot write candidate file"))?;
        }
    }

    if list_mode || target_bin.is_none() {
        let items: Vec<Value> = candidates
            .iter()
            .map(|c| {
                json!({
                    "index": c.index,
                    "rule": c.rule,
                    "line": c.line,
                    "description": c.description,
                    "source_sha256": c.source_sha256,
                })
            })
            .collect();
        return Ok(json!({
            "op": "search",
            "mode": "list",
            "task": task,
            "rules": RULE_ORDER,
            "shard": format!("{shard_index}/{shard_count}"),
            "count": items.len(),
            "candidates": items,
        }));
    }

    // Guided offline byte-scoring mode against precompiled candidate bytes (never executes any binary).
    let target_path = target_bin.unwrap();
    let target_bytes = fs::read(target_path)
        .map_err(|_| invalid("cannot read --target-bin"))?;
    let bytes_dir = cand_bytes_dir
        .ok_or_else(|| invalid("guided byte-scoring requires --cand-bytes-dir or use --list"))?;
    let report = run_guided_search(candidates, |c| {
        let obj_path = bytes_dir.join(format!("cand_{:04}_{}.obj", c.index, c.rule));
        let bin_path = bytes_dir.join(format!("cand_{:04}_{}.bin", c.index, c.rule));
        let loaded = if obj_path.is_file() {
            fs::read(&obj_path)
                .ok()
                .and_then(|b| super::suggest::extract_coff_code_and_relocs(&b))
                .map(|s| (s.code, s.reloc_mask))
        } else if bin_path.is_file() {
            fs::read(&bin_path).ok().map(|b| (b, Vec::new()))
        } else {
            None
        };
        match loaded {
            Some((cand_bytes, reloc_mask)) => {
                let dist = score_bytes(&target_bytes, &cand_bytes, &reloc_mask);
                let status = if dist.is_exact() { "exact" } else { "mismatch" };
                let reason = if dist.is_exact() {
                    None
                } else {
                    Some("bytes_differ".to_owned())
                };
                (status.to_owned(), Some(dist), reason)
            }
            None => (
                "unverified".to_owned(),
                None,
                Some("missing_candidate_bytes".to_owned()),
            ),
        }
    });

    Ok(json!({
        "op": "search",
        "mode": "guided",
        "task": task,
        "shard": format!("{shard_index}/{shard_count}"),
        "report": report,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = "\
int example(int* buf, int idx, int a, int b) {
    int x = a;
    int y = b;
    x = a + b;
    if (x < y) {
        y++;
    }
    int v = buf[idx - 1];
    x = v;
    y = a;
    return x;
}
";

    #[test]
    fn rule_table_hits_all_six_rules_deterministically() {
        let c1 = generate_candidates(SAMPLE, 0, 1, 0);
        let c2 = generate_candidates(SAMPLE, 0, 1, 0);
        assert_eq!(c1, c2, "candidate generation must be deterministic");

        let rules_seen: BTreeSet<&str> = c1.iter().map(|c| c.rule).collect();
        for rule in RULE_ORDER {
            assert!(rules_seen.contains(rule), "missing rule: {rule}");
        }
        // Strictly ordered by RULE_ORDER.
        let pos = |r: &str| RULE_ORDER.iter().position(|&x| x == r).unwrap();
        for pair in c1.windows(2) {
            assert!(pos(pair[0].rule) <= pos(pair[1].rule));
            assert!(pair[0].index < pair[1].index);
        }
    }

    #[test]
    fn sharding_is_disjoint_and_covers_all_candidates() {
        let full = generate_candidates(SAMPLE, 0, 1, 0);
        assert!(full.len() >= 6);
        let mut combined = Vec::new();
        for idx in 0..3 {
            let shard = generate_candidates(SAMPLE, idx, 3, 0);
            for c in &shard {
                assert_eq!(c.index % 3, idx);
            }
            combined.extend(shard);
        }
        combined.sort_by_key(|c| c.index);
        assert_eq!(combined, full);
        assert_eq!(generate_candidates(SAMPLE, 0, 1, 2).len(), 2);
        assert!(parse_shard("1/3").is_ok());
        assert!(parse_shard("3/3").is_err());
        assert!(parse_shard("0/0").is_err());
    }

    #[test]
    fn name_base_ptr_handles_both_forms() {
        let s1 = "int f(int* buf, int idx) {\n    return buf[idx - 1];\n}\n";
        let c1 = generate_candidates(s1, 0, 1, 0);
        let hit1 = c1.iter().find(|c| c.rule == "name-base-ptr").unwrap();
        assert!(hit1.source.contains("auto* _cs_base_ptr = buf + idx;"));
        assert!(hit1.source.contains("_cs_base_ptr[-1]"));

        let s2 = "int f(int* buf, int idx) {\n    return (buf + idx)[-1];\n}\n";
        let c2 = generate_candidates(s2, 0, 1, 0);
        let hit2 = c2.iter().find(|c| c.rule == "name-base-ptr").unwrap();
        assert!(hit2.source.contains("auto* _cs_base_ptr = buf + idx;"));
        assert!(hit2.source.contains("_cs_base_ptr[-1]"));
    }

    #[test]
    fn inc_form_rewrites_all_three_forms() {
        let s = "void f(int i) {\n    i++;\n    ++i;\n    i += 1;\n}\n";
        let c = generate_candidates(s, 0, 1, 0);
        assert!(c.iter().any(|x| x.rule == "inc-form" && x.description.contains("`i++` -> `i += 1`")));
        assert!(c.iter().any(|x| x.rule == "inc-form" && x.description.contains("`++i` -> `i += 1`")));
        assert!(c.iter().any(|x| x.rule == "inc-form" && x.description.contains("`i += 1` -> `i++`")));
        assert!(c.iter().any(|x| x.rule == "inc-form" && x.description.contains("`i += 1` -> `++i`")));
    }

    #[test]
    fn guided_search_never_promotes_nonzero_distance_to_exact() {
        let cands = generate_candidates(SAMPLE, 0, 1, 2);
        let report = run_guided_search(cands, |c| {
            let d = if c.index == 0 {
                DistanceTuple {
                    order: 1,
                    size: 0,
                    slots: 0,
                    regs_local: 0,
                    regs_eval: 0,
                    bytes: 2,
                }
            } else {
                DistanceTuple {
                    order: 0,
                    size: 0,
                    slots: 0,
                    regs_local: 0,
                    regs_eval: 1,
                    bytes: 1,
                }
            };
            // Deliberately lie and claim "exact" with nonzero distance.
            ("exact".to_owned(), Some(d), Some("fake".to_owned()))
        });
        assert!(!report.exact_found);
        assert_eq!(report.best_status, "mismatch");
        assert_eq!(report.best_index, Some(1));
        assert!(report.best_distance_line.unwrap().starts_with("DISTANCE order=0 "));
    }

    #[test]
    fn reorder_and_swap_stmts_respect_dependencies() {
        let dep_decls = "void f(int a) {\n    int x = a;\n    int y = x;\n}\n";
        let c1 = generate_candidates(dep_decls, 0, 1, 0);
        assert!(!c1.iter().any(|c| c.rule == "reorder-decls"));

        let dep_stmts = "void f(int a) {\n    int x;\n    int y;\n    x = a;\n    y = x;\n}\n";
        let c2 = generate_candidates(dep_stmts, 0, 1, 0);
        assert!(!c2.iter().any(|c| c.rule == "swap-stmts"));
    }
}
