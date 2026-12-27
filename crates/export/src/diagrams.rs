//! Graphviz DOT and Mermaid (`flowchart LR` and `classDiagram`) exporters for
//! [`CallMapBundle`] call graphs and [`rtti::RttiIndex`] class hierarchies.

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt::Write as _;

use graph::CallKind;
use hashbrown::{HashMap as FastMap, HashSet as FastSet};
use indexmap::{IndexMap, IndexSet};
use rtti::{ClassInfo, RttiIndex};
use serde::{Deserialize, Serialize};
use trace::EdgeProvenance;

use crate::bundle::CallMapBundle;

/// Configuration options shared by [`export_dot`] and [`export_mermaid_calls`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagramOptions {
    /// Optional root function primary RVA for bounded neighborhood extraction (`None` = full graph).
    pub root_rva: Option<u32>,
    /// Maximum BFS hop depth from `root_rva` when `root_rva` is `Some` (default: `3`).
    pub max_depth: usize,
    /// When `root_rva` is `Some`, also traverse incoming callers up to `max_depth` (default: `true`).
    pub include_callers: bool,
    /// Include PE import nodes and IAT edges (`ImportCall` / `ImportTail`) (default: `true`).
    pub include_imports: bool,
    /// Include resolved RTTI virtual-call edges (`VtableSlot`) (default: `true`).
    pub include_vcalls: bool,
    /// Include `DynamicOnly` edges and dynamic hit annotations from `bundle.merged_trace` (default: `true`).
    pub include_dynamic_edges: bool,
    /// Highlight crash-stack frames and edges from `bundle.unwind` when attached (default: `true`).
    pub highlight_unwind_stack: bool,
    /// Optional upper bound on total rendered nodes (`None` = unlimited).
    pub max_nodes: Option<usize>,
    /// Optional diagram title label.
    pub title: Option<String>,
}

impl Default for DiagramOptions {
    fn default() -> Self {
        Self {
            root_rva: None,
            max_depth: 3,
            include_callers: true,
            include_imports: true,
            include_vcalls: true,
            include_dynamic_edges: true,
            highlight_unwind_stack: true,
            max_nodes: None,
            title: None,
        }
    }
}

impl DiagramOptions {
    /// Default options rendering the complete call graph.
    pub fn full() -> Self {
        Self::default()
    }

    /// Options configured for a bounded BFS neighborhood around `root_rva`.
    pub fn neighborhood(root_rva: u32, max_depth: usize) -> Self {
        Self {
            root_rva: Some(root_rva),
            max_depth,
            ..Self::default()
        }
    }

    /// Set an optional title on this options value.
    pub fn with_title(mut self, title: impl Into<String>) -> Self {
        self.title = Some(title.into());
        self
    }

    /// Limit total rendered nodes.
    pub fn with_max_nodes(mut self, max_nodes: usize) -> Self {
        self.max_nodes = Some(max_nodes);
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum NodeKey {
    Function(u32),
    Import(u32),
    VcallOmitted(u32, u32, usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
enum DiagramEdgeKind {
    DirectCall,
    TailCall,
    ImportCall,
    ImportTail,
    VtableSlot(usize),
    DynamicOnly,
}

#[derive(Debug, Clone)]
struct DiagramEdge {
    from: NodeKey,
    to: NodeKey,
    kind: DiagramEdgeKind,
    dynamic_count: u64,
    on_crash_stack: bool,
}

struct PreparedDiagram {
    nodes: IndexMap<NodeKey, String>,
    edges: Vec<DiagramEdge>,
    crash_frames: FastMap<u32, Vec<usize>, RandomState>,
}

fn collect_diagram_graph(bundle: &CallMapBundle, opts: &DiagramOptions) -> PreparedDiagram {
    let mut crash_frames: FastMap<u32, Vec<usize>, RandomState> =
        FastMap::with_hasher(RandomState::new());
    let mut crash_edges: FastSet<(u32, u32), RandomState> =
        FastSet::with_hasher(RandomState::new());

    if opts.highlight_unwind_stack {
        if let Some(unwind) = &bundle.unwind {
            for frame in &unwind.frames {
                if let Some(rva) = frame.func_primary_rva {
                    crash_frames.entry(rva).or_default().push(frame.index);
                }
            }
            for pair in unwind.frames.windows(2) {
                // Frame 0 is crashing/innermost; frame i+1 calls frame i.
                if let (Some(callee), Some(caller)) =
                    (pair[0].func_primary_rva, pair[1].func_primary_rva)
                {
                    crash_edges.insert((caller, callee));
                }
            }
            for edge_chk in &unwind.frame_edges {
                if let (Some(caller), Some(callee)) = (edge_chk.caller_rva, edge_chk.callee_rva) {
                    crash_edges.insert((caller, callee));
                }
            }
        }
    }

    let mut import_labels: FastMap<u32, String, RandomState> =
        FastMap::with_hasher(RandomState::new());
    let mut vcall_omitted_labels: FastMap<(u32, u32, usize), String, RandomState> =
        FastMap::with_hasher(RandomState::new());
    let mut edge_map: IndexMap<(NodeKey, NodeKey, DiagramEdgeKind), DiagramEdge> = IndexMap::new();

    // 1. Static call edges (DirectCall, TailCall, ImportCall, ImportTail).
    for edge in &bundle.call_edges {
        let (to, kind) = match edge.kind {
            CallKind::DirectCall => (NodeKey::Function(edge.callee_rva), DiagramEdgeKind::DirectCall),
            CallKind::TailCall => (NodeKey::Function(edge.callee_rva), DiagramEdgeKind::TailCall),
            CallKind::ImportCall => {
                if !opts.include_imports {
                    continue;
                }
                if let Some(imp) = &edge.import {
                    import_labels
                        .entry(edge.callee_rva)
                        .or_insert_with(|| imp.display_name());
                }
                (NodeKey::Import(edge.callee_rva), DiagramEdgeKind::ImportCall)
            }
            CallKind::ImportTail => {
                if !opts.include_imports {
                    continue;
                }
                if let Some(imp) = &edge.import {
                    import_labels
                        .entry(edge.callee_rva)
                        .or_insert_with(|| imp.display_name());
                }
                (NodeKey::Import(edge.callee_rva), DiagramEdgeKind::ImportTail)
            }
        };
        let from = NodeKey::Function(edge.caller_rva);
        let on_crash_stack = matches!(to, NodeKey::Function(c) if crash_edges.contains(&(edge.caller_rva, c)));
        edge_map
            .entry((from, to, kind))
            .and_modify(|existing| {
                existing.on_crash_stack |= on_crash_stack;
            })
            .or_insert(DiagramEdge {
                from,
                to,
                kind,
                dynamic_count: 0,
                on_crash_stack,
            });
    }

    // 2. Static RTTI vcall resolutions (VtableSlot).
    if opts.include_vcalls {
        for vc in &bundle.vcall_resolutions {
            let from = NodeKey::Function(vc.caller_rva);
            let kind = DiagramEdgeKind::VtableSlot(vc.slot_index);
            for cand in &vc.candidates {
                let to = NodeKey::Function(cand.resolved_target_rva);
                let on_crash_stack = crash_edges.contains(&(vc.caller_rva, cand.resolved_target_rva));
                edge_map
                    .entry((from, to, kind))
                    .and_modify(|existing| {
                        existing.on_crash_stack |= on_crash_stack;
                    })
                    .or_insert(DiagramEdge {
                        from,
                        to,
                        kind,
                        dynamic_count: 0,
                        on_crash_stack,
                    });
            }
            if vc.candidates_truncated {
                let total = vc.candidate_count();
                let omitted = total.saturating_sub(vc.candidates.len());
                if omitted > 0 {
                    let to = NodeKey::VcallOmitted(vc.caller_rva, vc.site_rva, vc.slot_index);
                    let label = if vc.candidates.is_empty() {
                        format!(
                            "vcall slot #{} @ 0x{:x}\n({total} candidates omitted)",
                            vc.slot_index, vc.site_rva
                        )
                    } else {
                        format!(
                            "vcall slot #{} @ 0x{:x}\n(+{omitted} omitted / {total} total)",
                            vc.slot_index, vc.site_rva
                        )
                    };
                    vcall_omitted_labels
                        .entry((vc.caller_rva, vc.site_rva, vc.slot_index))
                        .or_insert(label);
                    edge_map.entry((from, to, kind)).or_insert(DiagramEdge {
                        from,
                        to,
                        kind,
                        dynamic_count: 0,
                        on_crash_stack: false,
                    });
                }
            }
        }
    }

    // 3. Dynamic trace edges (DynamicOnly & StaticAndDynamic hit counts).
    if opts.include_dynamic_edges {
        if let Some(merged) = &bundle.merged_trace {
            // Edge positions per `(from, to)`, so each trace edge finds its static counterparts
            // without walking the whole graph. `edge_map` only grows, so positions stay valid.
            let mut by_endpoints: FastMap<(NodeKey, NodeKey), Vec<usize>, RandomState> =
                FastMap::with_hasher(RandomState::new());
            for (idx, &(from, to, _)) in edge_map.keys().enumerate() {
                by_endpoints.entry((from, to)).or_default().push(idx);
            }
            for me in &merged.edges {
                let from = NodeKey::Function(me.caller_rva);
                let to = if me.import.is_some() {
                    if !opts.include_imports {
                        continue;
                    }
                    if let Some(imp) = &me.import {
                        import_labels
                            .entry(me.callee_rva)
                            .or_insert_with(|| imp.display_name());
                    }
                    NodeKey::Import(me.callee_rva)
                } else {
                    NodeKey::Function(me.callee_rva)
                };

                let edge_count = edge_map.len();
                match me.provenance {
                    EdgeProvenance::DynamicOnly => {
                        let on_crash_stack = matches!(
                            to,
                            NodeKey::Function(c) if crash_edges.contains(&(me.caller_rva, c))
                        );
                        edge_map
                            .entry((from, to, DiagramEdgeKind::DynamicOnly))
                            .and_modify(|existing| {
                                existing.dynamic_count =
                                    existing.dynamic_count.saturating_add(me.dynamic_count);
                                existing.on_crash_stack |= on_crash_stack;
                            })
                            .or_insert(DiagramEdge {
                                from,
                                to,
                                kind: DiagramEdgeKind::DynamicOnly,
                                dynamic_count: me.dynamic_count,
                                on_crash_stack,
                            });
                    }
                    EdgeProvenance::StaticAndDynamic => {
                        let existing_edges = by_endpoints.get(&(from, to));
                        for &idx in existing_edges.into_iter().flatten() {
                            edge_map[idx].dynamic_count =
                                edge_map[idx].dynamic_count.saturating_add(me.dynamic_count);
                        }
                        if existing_edges.is_none() {
                            let fallback_kind = if me.static_kind
                                == Some(EdgeProvenance::StaticVtableResolved)
                            {
                                bundle
                                    .vcall_resolutions
                                    .iter()
                                    .find(|vc| vc.site_rva == me.site_rva)
                                    .map_or(DiagramEdgeKind::DynamicOnly, |vc| {
                                        DiagramEdgeKind::VtableSlot(vc.slot_index)
                                    })
                            } else {
                                DiagramEdgeKind::DynamicOnly
                            };
                            let on_crash_stack = matches!(
                                to,
                                NodeKey::Function(c) if crash_edges.contains(&(me.caller_rva, c))
                            );
                            edge_map
                                .entry((from, to, fallback_kind))
                                .and_modify(|existing| {
                                    existing.dynamic_count =
                                        existing.dynamic_count.saturating_add(me.dynamic_count);
                                    existing.on_crash_stack |= on_crash_stack;
                                })
                                .or_insert(DiagramEdge {
                                    from,
                                    to,
                                    kind: fallback_kind,
                                    dynamic_count: me.dynamic_count,
                                    on_crash_stack,
                                });
                        }
                    }
                    _ => {}
                }
                if edge_map.len() > edge_count {
                    by_endpoints.entry((from, to)).or_default().push(edge_count);
                }
            }
        }
    }

    let all_edges: Vec<DiagramEdge> = edge_map.into_values().collect();

    // Determine visible node set (either BFS neighborhood from root_rva or full graph).
    let mut selected_nodes: IndexSet<NodeKey> = IndexSet::new();
    let max_nodes = opts.max_nodes.unwrap_or(usize::MAX);

    if let Some(root_rva) = opts.root_rva {
        let mut outgoing: BTreeMap<NodeKey, Vec<NodeKey>> = BTreeMap::new();
        let mut incoming: BTreeMap<NodeKey, Vec<NodeKey>> = BTreeMap::new();
        for e in &all_edges {
            outgoing.entry(e.from).or_default().push(e.to);
            incoming.entry(e.to).or_default().push(e.from);
        }

        let is_func = bundle.functions.iter().any(|f| f.primary_rva == root_rva)
            || outgoing.contains_key(&NodeKey::Function(root_rva))
            || incoming.contains_key(&NodeKey::Function(root_rva));
        let is_import = import_labels.contains_key(&root_rva)
            || outgoing.contains_key(&NodeKey::Import(root_rva))
            || incoming.contains_key(&NodeKey::Import(root_rva));
        let root = if !is_func && is_import {
            NodeKey::Import(root_rva)
        } else {
            NodeKey::Function(root_rva)
        };
        let mut queue: VecDeque<(NodeKey, usize)> = VecDeque::new();
        if max_nodes > 0 {
            selected_nodes.insert(root);
            queue.push_back((root, 0));
        }

        while let Some((cur, depth)) = queue.pop_front() {
            if depth >= opts.max_depth || selected_nodes.len() >= max_nodes {
                continue;
            }
            if let Some(nexts) = outgoing.get(&cur) {
                for &nxt in nexts {
                    if selected_nodes.len() >= max_nodes {
                        break;
                    }
                    if selected_nodes.insert(nxt) {
                        queue.push_back((nxt, depth + 1));
                    }
                }
            }
            if opts.include_callers {
                if let Some(prevs) = incoming.get(&cur) {
                    for &prv in prevs {
                        if selected_nodes.len() >= max_nodes {
                            break;
                        }
                        if selected_nodes.insert(prv) {
                            queue.push_back((prv, depth + 1));
                        }
                    }
                }
            }
        }
    } else {
        let mut ordered: BTreeSet<NodeKey> = BTreeSet::new();
        for f in &bundle.functions {
            ordered.insert(NodeKey::Function(f.primary_rva));
        }
        for e in &all_edges {
            ordered.insert(e.from);
            ordered.insert(e.to);
        }
        for key in ordered {
            if selected_nodes.len() >= max_nodes {
                break;
            }
            selected_nodes.insert(key);
        }
    }

    let names = bundle.display_names();
    let mut nodes: IndexMap<NodeKey, String> = IndexMap::with_capacity(selected_nodes.len());
    for key in &selected_nodes {
        let label = match *key {
            NodeKey::Function(rva) => names.get(rva),
            NodeKey::Import(iat_rva) => import_labels
                .get(&iat_rva)
                .cloned()
                .unwrap_or_else(|| names.get(iat_rva)),
            NodeKey::VcallOmitted(caller_rva, site_rva, slot_index) => vcall_omitted_labels
                .get(&(caller_rva, site_rva, slot_index))
                .cloned()
                .unwrap_or_else(|| format!("vcall slot #{slot_index} @ 0x{site_rva:x} (omitted)")),
        };
        nodes.insert(*key, label);
    }

    let mut edges: Vec<DiagramEdge> = all_edges
        .into_iter()
        .filter(|e| selected_nodes.contains(&e.from) && selected_nodes.contains(&e.to))
        .collect();
    edges.sort_by_key(|e| (e.from, e.to, e.kind));

    PreparedDiagram {
        nodes,
        edges,
        crash_frames,
    }
}

fn dot_node_id(key: NodeKey) -> String {
    match key {
        NodeKey::Function(rva) => format!("fn_{rva:x}"),
        NodeKey::Import(rva) => format!("imp_{rva:x}"),
        NodeKey::VcallOmitted(_, site_rva, slot) => format!("vcall_omit_{site_rva:x}_{slot}"),
    }
}

fn mermaid_node_id(key: NodeKey) -> String {
    match key {
        NodeKey::Function(rva) => format!("n_{rva:x}"),
        NodeKey::Import(rva) => format!("imp_{rva:x}"),
        NodeKey::VcallOmitted(_, site_rva, slot) => format!("vcall_omit_{site_rva:x}_{slot}"),
    }
}

fn escape_dot(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            _ => out.push(ch),
        }
    }
    out
}

fn escape_mermaid_label(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push('\''),
            '\n' | '\r' => out.push(' '),
            '<' | '>' => out.push(' '),
            _ => out.push(ch),
        }
    }
    out
}

/// Export the bundle's call graph (static calls, tail calls, imports, resolved vcalls,
/// dynamic trace edges, and optional crash-stack highlight) as a Graphviz DOT `digraph`.
pub fn export_dot(bundle: &CallMapBundle, opts: &DiagramOptions) -> String {
    let diag = collect_diagram_graph(bundle, opts);
    let mut out = String::with_capacity(1024 + diag.nodes.len() * 64 + diag.edges.len() * 80);

    out.push_str("digraph callscope {\n");
    out.push_str("  rankdir=LR;\n");
    out.push_str("  bgcolor=\"#0f172a\";\n");
    out.push_str(
        "  node [shape=box, style=\"rounded,filled\", fontname=\"monospace\", fontsize=10, fillcolor=\"#1e293b\", color=\"#475569\", fontcolor=\"#f8fafc\"];\n",
    );
    out.push_str(
        "  edge [fontname=\"monospace\", fontsize=9, color=\"#94a3b8\", fontcolor=\"#cbd5e1\"];\n",
    );

    let title = opts
        .title
        .clone()
        .unwrap_or_else(|| format!("{} call graph", bundle.binary_name));
    let _ = writeln!(
        out,
        "  labelloc=\"t\";\n  label=\"{}\";\n  fontcolor=\"#f8fafc\";\n  fontname=\"sans-serif\";",
        escape_dot(&title)
    );

    // Emit nodes.
    for (&key, label) in &diag.nodes {
        let id = dot_node_id(key);
        match key {
            NodeKey::Import(iat_rva) => {
                let is_root = opts.root_rva == Some(iat_rva);
                if is_root {
                    let _ = writeln!(
                        out,
                        "  {id} [label=\"{}\", shape=box, style=\"filled,bold\", fillcolor=\"#0c4a6e\", color=\"#60a5fa\", penwidth=2.2, fontcolor=\"#e0f2fe\"];",
                        escape_dot(label)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {id} [label=\"{}\", shape=box, style=\"filled\", fillcolor=\"#0c4a6e\", color=\"#38bdf8\", fontcolor=\"#e0f2fe\"];",
                        escape_dot(label)
                    );
                }
            }
            NodeKey::VcallOmitted(_, _, _) => {
                let _ = writeln!(
                    out,
                    "  {id} [label=\"{}\", shape=box, style=\"dashed,filled\", fillcolor=\"#2e1065\", color=\"#a78bfa\", fontcolor=\"#ede9fe\"];",
                    escape_dot(label)
                );
            }
            NodeKey::Function(rva) => {
                let crash_idx = diag.crash_frames.get(&rva);
                let is_root = opts.root_rva == Some(rva);
                let display = match crash_idx {
                    Some(indices) => {
                        let tags: Vec<String> = indices.iter().map(|i| format!("#{i}")).collect();
                        format!("{label}\n[crash {}]", tags.join(","))
                    }
                    None => label.clone(),
                };
                if crash_idx.is_some() {
                    let _ = writeln!(
                        out,
                        "  {id} [label=\"{}\", shape=box, style=\"rounded,filled,bold\", fillcolor=\"#451a1a\", color=\"#ef4444\", penwidth=2.5, fontcolor=\"#fef2f2\"];",
                        escape_dot(&display)
                    );
                } else if is_root {
                    let _ = writeln!(
                        out,
                        "  {id} [label=\"{}\", shape=box, style=\"rounded,filled,bold\", fillcolor=\"#1e3a5f\", color=\"#60a5fa\", penwidth=2.2];",
                        escape_dot(&display)
                    );
                } else {
                    let _ = writeln!(
                        out,
                        "  {id} [label=\"{}\", shape=box, style=\"rounded,filled\"];",
                        escape_dot(&display)
                    );
                }
            }
        }
    }

    // Emit edges.
    for edge in &diag.edges {
        let src = dot_node_id(edge.from);
        let dst = dot_node_id(edge.to);
        let mut attrs: Vec<String> = Vec::new();

        match edge.kind {
            DiagramEdgeKind::DirectCall => {
                if edge.on_crash_stack {
                    attrs.push("color=\"#ef4444\"".to_string());
                    attrs.push("penwidth=2.5".to_string());
                    attrs.push("label=\"crash\"".to_string());
                } else if edge.dynamic_count > 0 {
                    attrs.push("color=\"#14b8a6\"".to_string());
                    attrs.push("penwidth=1.8".to_string());
                    attrs.push(format!("label=\"dyn ({})\"", edge.dynamic_count));
                } else {
                    attrs.push("style=solid".to_string());
                }
            }
            DiagramEdgeKind::TailCall => {
                attrs.push("style=dashed".to_string());
                attrs.push(if edge.on_crash_stack {
                    "color=\"#ef4444\"".to_string()
                } else {
                    "color=\"#f59e0b\"".to_string()
                });
                if edge.on_crash_stack {
                    attrs.push("penwidth=2.5".to_string());
                }
                attrs.push("label=\"tail\"".to_string());
            }
            DiagramEdgeKind::ImportCall => {
                attrs.push("style=solid".to_string());
                attrs.push("color=\"#38bdf8\"".to_string());
                attrs.push("label=\"iat\"".to_string());
            }
            DiagramEdgeKind::ImportTail => {
                attrs.push("style=dashed".to_string());
                attrs.push("color=\"#38bdf8\"".to_string());
                attrs.push("label=\"iat tail\"".to_string());
            }
            DiagramEdgeKind::DynamicOnly => {
                attrs.push("style=bold".to_string());
                attrs.push("color=\"#14b8a6\"".to_string());
                attrs.push("penwidth=2.5".to_string());
                if edge.dynamic_count > 0 {
                    attrs.push(format!("label=\"dynamic ({})\"", edge.dynamic_count));
                } else {
                    attrs.push("label=\"dynamic\"".to_string());
                }
            }
            DiagramEdgeKind::VtableSlot(slot_idx) => {
                attrs.push("style=dotted".to_string());
                if edge.on_crash_stack {
                    attrs.push("color=\"#ef4444\"".to_string());
                    attrs.push("penwidth=2.5".to_string());
                } else if edge.dynamic_count > 0 {
                    attrs.push("color=\"#14b8a6\"".to_string());
                    attrs.push("penwidth=2.0".to_string());
                } else {
                    attrs.push("color=\"#a78bfa\"".to_string());
                }
                if edge.dynamic_count > 0 {
                    attrs.push(format!("label=\"vcall[{slot_idx}] ({})\"", edge.dynamic_count));
                } else {
                    attrs.push(format!("label=\"vcall[{slot_idx}]\""));
                }
            }
        }

        let _ = writeln!(out, "  {src} -> {dst} [{}];", attrs.join(", "));
    }

    out.push_str("}\n");
    out
}

/// Export the bundle's call graph as a valid Mermaid `flowchart LR` diagram with quoted safe
/// node labels and edge annotations (`tail`, `iat`, `dynamic`, `vcall`).
pub fn export_mermaid_calls(bundle: &CallMapBundle, opts: &DiagramOptions) -> String {
    let diag = collect_diagram_graph(bundle, opts);
    let mut out = String::with_capacity(1024 + diag.nodes.len() * 48 + diag.edges.len() * 48);

    out.push_str("flowchart LR\n");
    if let Some(title) = &opts.title {
        let _ = writeln!(out, "    %% {}", escape_mermaid_label(title));
    }

    let mut crash_ids: Vec<String> = Vec::new();
    let mut import_ids: Vec<String> = Vec::new();
    let mut vcall_omit_ids: Vec<String> = Vec::new();
    let mut root_ids: Vec<String> = Vec::new();

    for (&key, label) in &diag.nodes {
        let id = mermaid_node_id(key);
        let safe_label = escape_mermaid_label(label);
        match key {
            NodeKey::Import(iat_rva) => {
                let _ = writeln!(out, "    {id}[\"{safe_label}\"]");
                if opts.root_rva == Some(iat_rva) {
                    root_ids.push(id);
                } else {
                    import_ids.push(id);
                }
            }
            NodeKey::VcallOmitted(_, _, _) => {
                let _ = writeln!(out, "    {id}[\"{safe_label}\"]");
                vcall_omit_ids.push(id);
            }
            NodeKey::Function(rva) => {
                if let Some(indices) = diag.crash_frames.get(&rva) {
                    let tags: Vec<String> = indices.iter().map(|i| format!("frame {i}")).collect();
                    let _ = writeln!(out, "    {id}[\"{safe_label} ({})\"]", tags.join(", "));
                    crash_ids.push(id);
                } else {
                    let _ = writeln!(out, "    {id}[\"{safe_label}\"]");
                    if opts.root_rva == Some(rva) {
                        root_ids.push(id);
                    }
                }
            }
        }
    }

    for edge in &diag.edges {
        let src = mermaid_node_id(edge.from);
        let dst = mermaid_node_id(edge.to);
        match edge.kind {
            DiagramEdgeKind::DirectCall => {
                if edge.dynamic_count > 0 {
                    let _ = writeln!(out, "    {src} ==>|dynamic| {dst}");
                } else {
                    let _ = writeln!(out, "    {src} --> {dst}");
                }
            }
            DiagramEdgeKind::TailCall => {
                let _ = writeln!(out, "    {src} -.->|tail| {dst}");
            }
            DiagramEdgeKind::ImportCall => {
                let _ = writeln!(out, "    {src} -->|iat| {dst}");
            }
            DiagramEdgeKind::ImportTail => {
                let _ = writeln!(out, "    {src} -.->|iat tail| {dst}");
            }
            DiagramEdgeKind::DynamicOnly => {
                let _ = writeln!(out, "    {src} ==>|dynamic| {dst}");
            }
            DiagramEdgeKind::VtableSlot(_) => {
                if edge.dynamic_count > 0 {
                    let _ = writeln!(out, "    {src} -.->|vcall dynamic| {dst}");
                } else {
                    let _ = writeln!(out, "    {src} -.->|vcall| {dst}");
                }
            }
        }
    }

    if !crash_ids.is_empty() {
        out.push_str(
            "    classDef crash fill:#451a1a,stroke:#ef4444,stroke-width:3px,color:#fef2f2\n",
        );
        let _ = writeln!(out, "    class {} crash", crash_ids.join(","));
    }
    if !import_ids.is_empty() {
        out.push_str(
            "    classDef imp fill:#0c4a6e,stroke:#38bdf8,stroke-width:1.5px,color:#e0f2fe\n",
        );
        let _ = writeln!(out, "    class {} imp", import_ids.join(","));
    }
    if !vcall_omit_ids.is_empty() {
        out.push_str(
            "    classDef vcall_omit fill:#2e1065,stroke:#a78bfa,stroke-dasharray: 4 2,color:#ede9fe\n",
        );
        let _ = writeln!(out, "    class {} vcall_omit", vcall_omit_ids.join(","));
    }
    if !root_ids.is_empty() {
        out.push_str(
            "    classDef root fill:#1e3a5f,stroke:#60a5fa,stroke-width:2.5px,color:#f8fafc\n",
        );
        let _ = writeln!(out, "    class {} root", root_ids.join(","));
    }

    out
}

fn is_plain_mermaid_class_id(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn assign_mermaid_class_id(
    name: &str,
    assigned: &mut IndexMap<String, String>,
    used_ids: &mut IndexSet<String>,
) -> String {
    if let Some(existing) = assigned.get(name) {
        return existing.clone();
    }
    let base_id = if is_plain_mermaid_class_id(name) {
        name.to_string()
    } else {
        let mut s = String::with_capacity(name.len() + 2);
        for ch in name.chars() {
            if ch.is_ascii_alphanumeric() || ch == '_' {
                s.push(ch);
            } else {
                s.push('_');
            }
        }
        if s.is_empty() || s.chars().next().is_some_and(|c| c.is_ascii_digit()) {
            s.insert_str(0, "C_");
        }
        s
    };

    let mut candidate = base_id.clone();
    let mut suffix = 2usize;
    while used_ids.contains(&candidate) {
        candidate = format!("{base_id}_{suffix}");
        suffix += 1;
    }
    used_ids.insert(candidate.clone());
    assigned.insert(name.to_string(), candidate.clone());
    candidate
}

fn sanitize_member_ident(name: &str) -> String {
    let mut out = String::with_capacity(name.len());
    for ch in name.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    if out.is_empty() {
        "base".to_string()
    } else {
        out
    }
}

/// Export recovered MSVC x64 RTTI class hierarchy, primary/secondary vtable subobject offsets,
/// virtual slot counts, and multiple/virtual inheritance notes as a valid Mermaid `classDiagram`.
pub fn export_mermaid_rtti(rtti: &RttiIndex, class_filter: Option<&str>) -> String {
    let mut out = String::with_capacity(512 + rtti.classes.len() * 160);
    out.push_str("classDiagram\n");

    // Determine visible classes (when class_filter is set, include matched classes plus
    // their ancestor and descendant hierarchy so inheritance edges remain intact).
    let selected: Vec<&ClassInfo> = match class_filter.map(str::trim).filter(|f| !f.is_empty()) {
        None => rtti.classes.iter().collect(),
        Some(filter) => {
            let needle = filter.to_ascii_lowercase();
            let mut keep: IndexSet<String> = IndexSet::new();
            for cls in &rtti.classes {
                if cls.demangled_name.to_ascii_lowercase().contains(&needle)
                    || cls.mangled_name.to_ascii_lowercase().contains(&needle)
                {
                    keep.insert(cls.demangled_name.clone());
                    for base in &cls.bases {
                        keep.insert(base.demangled_name.clone());
                    }
                    for derived in &cls.derived_classes {
                        keep.insert(derived.clone());
                    }
                }
            }
            rtti.classes
                .iter()
                .filter(|c| keep.contains(&c.demangled_name))
                .collect()
        }
    };

    if selected.is_empty() {
        out.push_str("    %% No RTTI classes matched\n");
        return out;
    }

    let mut id_map: IndexMap<String, String> = IndexMap::new();
    let mut used_ids: IndexSet<String> = IndexSet::new();
    for cls in &selected {
        assign_mermaid_class_id(&cls.demangled_name, &mut id_map, &mut used_ids);
        for base in &cls.direct_bases {
            assign_mermaid_class_id(base, &mut id_map, &mut used_ids);
        }
    }

    // Emit class blocks with vtable slot counts, subobject offsets, pure stubs, adjustors, and ctors.
    for cls in &selected {
        let cid = id_map
            .get(&cls.demangled_name)
            .cloned()
            .unwrap_or_else(|| cls.demangled_name.clone());
        let needs_alias = cid != cls.demangled_name;
        if needs_alias {
            let _ = writeln!(
                out,
                "    class {cid}[\"{}\"] {{",
                escape_mermaid_label(&cls.demangled_name)
            );
        } else {
            let _ = writeln!(out, "    class {cid} {{");
        }

        let mut pure_count = 0usize;
        let mut adjustor_count = 0usize;
        for vt in &cls.vtables {
            pure_count += vt.slots.iter().filter(|s| s.is_pure_stub).count();
            adjustor_count += vt.slots.iter().filter(|s| s.is_adjustor()).count();
            if vt.is_primary {
                let _ = writeln!(
                    out,
                    "        +primary_vtable : {} slots, offset +{}",
                    vt.slots.len(),
                    vt.subobject_offset
                );
            } else {
                let sub_label = vt
                    .base_subobject
                    .as_deref()
                    .map(sanitize_member_ident)
                    .unwrap_or_else(|| format!("off_{}", vt.subobject_offset));
                let _ = writeln!(
                    out,
                    "        +secondary_vtable_{sub_label} : {} slots, offset +{}",
                    vt.slots.len(),
                    vt.subobject_offset
                );
            }
        }
        if pure_count > 0 {
            let _ = writeln!(out, "        +pure_virtual_slots : {pure_count}");
        }
        if adjustor_count > 0 {
            let _ = writeln!(out, "        +adjustor_thunks : {adjustor_count}");
        }
        if !cls.ctors.is_empty() {
            let _ = writeln!(out, "        +constructors : {}", cls.ctors.len());
        }
        if !cls.dtors.is_empty() {
            let _ = writeln!(out, "        +destructors : {}", cls.dtors.len());
        }
        out.push_str("    }\n");

        if cls.has_multiple_inheritance() || cls.has_virtual_inheritance() {
            let mut tags = Vec::new();
            if cls.has_multiple_inheritance() {
                tags.push("MI");
            }
            if cls.has_virtual_inheritance() {
                tags.push("VI");
            }
            let mut base_offsets = Vec::new();
            for base in &cls.bases {
                if base.demangled_name == cls.demangled_name {
                    continue;
                }
                if base.is_virtual() {
                    base_offsets.push(format!(
                        "{} virtual mdisp +{}",
                        escape_mermaid_label(&base.demangled_name),
                        base.pmd.mdisp
                    ));
                } else {
                    base_offsets.push(format!(
                        "{} +{}",
                        escape_mermaid_label(&base.demangled_name),
                        base.pmd.mdisp
                    ));
                }
            }
            let detail = if base_offsets.is_empty() {
                tags.join("+")
            } else {
                format!("{}: {}", tags.join("+"), base_offsets.join(", "))
            };
            let _ = writeln!(out, "    note for {cid} \"{detail}\"");
        }
    }

    // Emit inheritance edges (Base <|-- Derived).
    let mut emitted_edges: IndexSet<(String, String)> = IndexSet::new();
    for cls in &selected {
        let derived_id = id_map
            .get(&cls.demangled_name)
            .cloned()
            .unwrap_or_else(|| cls.demangled_name.clone());
        for base in &cls.direct_bases {
            let base_id = id_map
                .get(base)
                .cloned()
                .unwrap_or_else(|| assign_mermaid_class_id(base, &mut id_map, &mut used_ids));
            if emitted_edges.insert((base_id.clone(), derived_id.clone())) {
                let _ = writeln!(out, "    {base_id} <|-- {derived_id}");
            }
        }
    }

    out
}
