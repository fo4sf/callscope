//! Self-contained, zero-dependency, dark-mode interactive single-file HTML5 explorer
//! for [`CallMapBundle`].

use crate::bundle::CallMapBundle;

/// Escape plain text for safe insertion into HTML text nodes and double-quoted attributes.
pub fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Escape serialized JSON so it can be embedded safely inside an HTML `<script>` element
/// without allowing `</script>`, `<!--`, `-->`, or JS line-separator breakout while remaining
/// 100% valid RFC 8259 JSON.
pub fn escape_json_for_html(json: &str) -> String {
    let mut out = String::with_capacity(json.len() + 32);
    for ch in json.chars() {
        match ch {
            '<' => out.push_str("\\u003c"),
            '>' => out.push_str("\\u003e"),
            '&' => out.push_str("\\u0026"),
            '\u{2028}' => out.push_str("\\u2028"),
            '\u{2029}' => out.push_str("\\u2029"),
            _ => out.push(ch),
        }
    }
    out
}

/// Render a complete, self-contained single-file interactive HTML5 web explorer for `bundle`.
///
/// The generated document contains zero external CDN scripts, stylesheets, or network links,
/// safely escapes all embedded JSON and HTML text, and provides interactive views for:
/// - Functions & SVG Call-Neighborhood Graph
/// - RTTI Class Hierarchy, Primary/Secondary Vtables, Slot Tables, and Vcalls
/// - Hook Safety Audits, Hazards, and Copyable Verified-Unique Signatures
/// - Cross-Build Relocation & Hook Portfolio Re-Audit (when attached)
/// - Win64 Minidump Virtual Unwind & Merged Dynamic Trace (when attached)
/// - Address Library Validation & Declarative Contract Verification (when attached)
pub fn export_html(bundle: &CallMapBundle) -> String {
    let raw_json = bundle.to_json().unwrap_or_else(|_| "{}".to_string());
    let safe_json = escape_json_for_html(&raw_json);
    let safe_title = escape_html(&bundle.binary_name);
    let safe_schema = escape_html(&bundle.schema);

    let mut out = String::with_capacity(safe_json.len() + HTML_STYLE.len() + HTML_SCRIPT.len() + 4096);
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str("<title>CallScope Explorer — ");
    out.push_str(&safe_title);
    out.push_str("</title>\n<style>\n");
    out.push_str(HTML_STYLE);
    out.push_str("\n</style>\n</head>\n<body>\n");
    out.push_str("<header class=\"topbar\">\n");
    out.push_str("  <div class=\"brand\">\n");
    out.push_str("    <div class=\"logo\">CS</div>\n");
    out.push_str("    <div>\n");
    out.push_str("      <h1>CallScope Explorer <span class=\"binary-pill\">");
    out.push_str(&safe_title);
    out.push_str("</span></h1>\n");
    out.push_str("      <div class=\"subtitle\">Schema <code>");
    out.push_str(&safe_schema);
    out.push_str("</code> &middot; ImageBase <code id=\"hdr-imagebase\"></code> &middot; Offline Single-File Bundle</div>\n");
    out.push_str("    </div>\n");
    out.push_str("  </div>\n");
    out.push_str("  <div class=\"search-wrap\">\n");
    out.push_str("    <input id=\"global-search\" type=\"search\" placeholder=\"Filter functions, classes, vtables, strings, exports, RVAs...\" autocomplete=\"off\" spellcheck=\"false\">\n");
    out.push_str("    <span id=\"search-count\" class=\"search-count\"></span>\n");
    out.push_str("  </div>\n");
    out.push_str("</header>\n\n");
    out.push_str("<section id=\"kpi-grid\" class=\"kpi-grid\"></section>\n\n");
    out.push_str("<nav class=\"tabs\" role=\"tablist\">\n");
    out.push_str("  <button class=\"tab-btn active\" data-tab=\"functions\" role=\"tab\">Functions &amp; Call Graph <span class=\"tab-badge\" id=\"badge-functions\">0</span></button>\n");
    out.push_str("  <button class=\"tab-btn\" data-tab=\"rtti\" role=\"tab\">RTTI &amp; Vtables <span class=\"tab-badge\" id=\"badge-rtti\">0</span></button>\n");
    out.push_str("  <button class=\"tab-btn\" data-tab=\"hooks\" role=\"tab\">Hook Audits <span class=\"tab-badge\" id=\"badge-hooks\">0</span></button>\n");
    out.push_str("  <button class=\"tab-btn\" data-tab=\"reloc\" role=\"tab\">Relocation <span class=\"tab-badge\" id=\"badge-reloc\">-</span></button>\n");
    out.push_str("  <button class=\"tab-btn\" data-tab=\"unwind\" role=\"tab\">Unwind &amp; Trace <span class=\"tab-badge\" id=\"badge-unwind\">-</span></button>\n");
    out.push_str("  <button class=\"tab-btn\" data-tab=\"addrlib\" role=\"tab\">AddrLib &amp; Contracts <span class=\"tab-badge\" id=\"badge-addrlib\">-</span></button>\n");
    out.push_str("</nav>\n\n");
    out.push_str("<main class=\"workspace\">\n");
    out.push_str("  <section id=\"panel-functions\" class=\"tab-panel active\"></section>\n");
    out.push_str("  <section id=\"panel-rtti\" class=\"tab-panel\"></section>\n");
    out.push_str("  <section id=\"panel-hooks\" class=\"tab-panel\"></section>\n");
    out.push_str("  <section id=\"panel-reloc\" class=\"tab-panel\"></section>\n");
    out.push_str("  <section id=\"panel-unwind\" class=\"tab-panel\"></section>\n");
    out.push_str("  <section id=\"panel-addrlib\" class=\"tab-panel\"></section>\n");
    out.push_str("</main>\n\n");
    out.push_str("<script id=\"callmap-data\" type=\"application/json\">");
    out.push_str(&safe_json);
    out.push_str("</script>\n");
    out.push_str("<script>\n");
    out.push_str(HTML_SCRIPT);
    out.push_str("\n</script>\n</body>\n</html>\n");
    out
}

const HTML_STYLE: &str = r###":root {
  --bg: #0b1120;
  --surface: #111827;
  --surface-2: #172033;
  --surface-3: #1e293b;
  --border: #273549;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --accent-dim: #0c4a6e;
  --teal: #14b8a6;
  --purple: #a78bfa;
  --amber: #f59e0b;
  --green: #22c55e;
  --red: #ef4444;
  --mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
  --sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; background: var(--bg); color: var(--text); font-family: var(--sans); font-size: 14px; line-height: 1.45; }
code, pre, .mono { font-family: var(--mono); }
.topbar { display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 16px; padding: 14px 20px; background: linear-gradient(180deg, #0f172a 0%, #0b1120 100%); border-bottom: 1px solid var(--border); position: sticky; top: 0; z-index: 20; }
.brand { display: flex; align-items: center; gap: 12px; }
.logo { width: 38px; height: 38px; border-radius: 10px; background: linear-gradient(135deg, #0284c7, #14b8a6); display: grid; place-items: center; font-weight: 800; color: #04131c; letter-spacing: -0.04em; font-size: 16px; }
.brand h1 { margin: 0; font-size: 18px; font-weight: 700; display: flex; align-items: center; gap: 8px; flex-wrap: wrap; }
.binary-pill { font-family: var(--mono); font-size: 12px; padding: 2px 8px; border-radius: 999px; background: var(--surface-3); border: 1px solid var(--border); color: var(--accent); }
.subtitle { font-size: 12px; color: var(--muted); margin-top: 2px; }
.search-wrap { display: flex; align-items: center; gap: 8px; flex: 1; max-width: 520px; min-width: 240px; }
#global-search { width: 100%; background: var(--surface); border: 1px solid var(--border); border-radius: 8px; padding: 8px 12px; color: var(--text); font-size: 13px; outline: none; }
#global-search:focus { border-color: var(--accent); box-shadow: 0 0 0 2px rgba(56, 189, 248, 0.2); }
.search-count { font-family: var(--mono); font-size: 12px; color: var(--muted); white-space: nowrap; }

.kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 10px; padding: 14px 20px 8px; }
.kpi-card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px; }
.kpi-label { font-size: 11px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); }
.kpi-value { font-family: var(--mono); font-size: 20px; font-weight: 700; color: var(--text); margin-top: 2px; }
.kpi-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }

.tabs { display: flex; flex-wrap: wrap; gap: 6px; padding: 10px 20px 0; border-bottom: 1px solid var(--border); background: var(--bg); }
.tab-btn { background: transparent; border: 1px solid transparent; border-bottom: none; border-radius: 8px 8px 0 0; padding: 9px 14px; color: var(--muted); font-size: 13px; font-weight: 600; cursor: pointer; display: inline-flex; align-items: center; gap: 7px; }
.tab-btn:hover { color: var(--text); background: var(--surface); }
.tab-btn.active { color: var(--accent); background: var(--surface); border-color: var(--border); margin-bottom: -1px; padding-bottom: 10px; }
.tab-badge { font-family: var(--mono); font-size: 11px; padding: 1px 6px; border-radius: 999px; background: var(--surface-3); color: var(--text); }

.workspace { padding: 16px 20px 40px; }
.tab-panel { display: none; }
.tab-panel.active { display: block; }

.split { display: grid; grid-template-columns: minmax(340px, 1.05fr) minmax(420px, 1.35fr); gap: 16px; align-items: start; }
@media (max-width: 1024px) { .split { grid-template-columns: 1fr; } }

.card { background: var(--surface); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; margin-bottom: 14px; }
.card-header { display: flex; align-items: center; justify-content: space-between; gap: 10px; padding: 10px 14px; background: var(--surface-2); border-bottom: 1px solid var(--border); font-weight: 600; font-size: 13px; }
.card-body { padding: 12px 14px; }

.chip-bar { display: flex; flex-wrap: wrap; gap: 6px; padding: 10px 12px; border-bottom: 1px solid var(--border); background: var(--surface-2); }
.chip { background: var(--surface); border: 1px solid var(--border); color: var(--muted); border-radius: 999px; padding: 4px 10px; font-size: 12px; cursor: pointer; }
.chip:hover { color: var(--text); border-color: #475569; }
.chip.active { background: var(--accent-dim); border-color: var(--accent); color: #e0f2fe; }

.table-scroll { max-height: 68vh; overflow: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12.5px; }
th, td { text-align: left; padding: 7px 10px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { position: sticky; top: 0; background: var(--surface-2); color: var(--muted); font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; z-index: 2; }
tr.clickable { cursor: pointer; }
tr.clickable:hover { background: rgba(56, 189, 248, 0.08); }
tr.selected { background: rgba(56, 189, 248, 0.16); }

.badge { display: inline-block; font-family: var(--mono); font-size: 11px; padding: 1px 6px; border-radius: 5px; border: 1px solid transparent; margin: 1px 3px 1px 0; white-space: nowrap; }
.b-safe { background: rgba(34, 197, 94, 0.16); color: #86efac; border-color: rgba(34, 197, 94, 0.4); }
.b-caution { background: rgba(245, 158, 11, 0.16); color: #fcd34d; border-color: rgba(245, 158, 11, 0.4); }
.b-unsafe { background: rgba(239, 68, 68, 0.18); color: #fca5a5; border-color: rgba(239, 68, 68, 0.45); }
.b-info { background: rgba(56, 189, 248, 0.15); color: #7dd3fc; border-color: rgba(56, 189, 248, 0.35); }
.b-purple { background: rgba(167, 139, 250, 0.16); color: #ddd6fe; border-color: rgba(167, 139, 250, 0.4); }
.b-teal { background: rgba(20, 184, 166, 0.16); color: #5eead4; border-color: rgba(20, 184, 166, 0.4); }
.b-muted { background: var(--surface-3); color: var(--muted); border-color: var(--border); }

.link-btn { background: none; border: none; color: var(--accent); font-family: var(--mono); font-size: 12.5px; padding: 0; cursor: pointer; text-decoration: underline; text-underline-offset: 2px; text-align: left; }
.link-btn:hover { color: #bae6fd; }

.kv-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 8px; margin-bottom: 10px; }
.kv { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; }
.kv-k { font-size: 11px; color: var(--muted); }
.kv-v { font-family: var(--mono); font-size: 13px; color: var(--text); margin-top: 2px; word-break: break-all; }

.svg-box { width: 100%; overflow: auto; background: #090f1d; border: 1px solid var(--border); border-radius: 8px; padding: 6px; }
.svg-legend { display: flex; flex-wrap: wrap; gap: 12px; font-size: 11px; color: var(--muted); margin-top: 6px; }
.leg-dot { display: inline-block; width: 10px; height: 3px; vertical-align: middle; margin-right: 4px; border-radius: 2px; }

.tree-node { padding: 4px 0; }
.tree-row { display: flex; align-items: center; gap: 6px; padding: 5px 8px; border-radius: 6px; cursor: pointer; }
.tree-row:hover { background: rgba(56, 189, 248, 0.08); }
.tree-row.selected { background: rgba(56, 189, 248, 0.18); border: 1px solid rgba(56, 189, 248, 0.4); }
.tree-children { margin-left: 18px; border-left: 1px dashed var(--border); padding-left: 10px; }

.sig-box { display: flex; align-items: center; gap: 8px; background: #090f1d; border: 1px solid var(--border); border-radius: 8px; padding: 8px 10px; margin-top: 6px; }
.sig-code { flex: 1; font-family: var(--mono); font-size: 12px; color: #7dd3fc; word-break: break-all; }
.copy-btn { background: var(--surface-3); border: 1px solid var(--border); color: var(--text); border-radius: 6px; padding: 5px 10px; font-size: 12px; cursor: pointer; white-space: nowrap; }
.copy-btn:hover { border-color: var(--accent); color: var(--accent); }

.empty-state { padding: 36px 20px; text-align: center; color: var(--muted); background: var(--surface); border: 1px dashed var(--border); border-radius: 10px; }
.list-clean { margin: 4px 0; padding-left: 18px; }
.list-clean li { margin: 3px 0; }
.section-title { font-size: 12px; text-transform: uppercase; letter-spacing: 0.06em; color: var(--muted); margin: 12px 0 6px; font-weight: 700; }
.str-pill { display: inline-block; font-family: var(--mono); font-size: 11.5px; background: #1e1b4b; color: #c7d2fe; border: 1px solid #4338ca; border-radius: 5px; padding: 2px 7px; margin: 2px 4px 2px 0; max-width: 100%; overflow-wrap: anywhere; }
"###;

const HTML_SCRIPT: &str = r###"(function () {
  "use strict";

  const DATA = JSON.parse(document.getElementById("callmap-data").textContent || "{}");
  const state = {
    tab: "functions",
    query: "",
    fnFilter: "all",
    selectedFn: (DATA.functions && DATA.functions.length) ? DATA.functions[0].primary_rva : null,
    selectedClass: (DATA.classes && DATA.classes.length) ? DATA.classes[0].demangled_name : null,
    hookFilter: "all",
    relocFilter: "all",
    addrlibFilter: "all"
  };

  function esc(v) {
    return String(v == null ? "" : v)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function hex(n) {
    if (n == null) return "-";
    return "0x" + Number(n).toString(16);
  }

  function hexVa(rva) {
    if (rva == null || DATA.image_base == null) return "-";
    try {
      return "0x" + (BigInt(DATA.image_base) + BigInt(rva)).toString(16);
    } catch (_) {
      return "0x" + (Number(DATA.image_base) + Number(rva)).toString(16);
    }
  }

  // Build fast client-side indices.
  const fnByRva = new Map();
  for (const f of (DATA.functions || [])) fnByRva.set(f.primary_rva, f);

  const importNameByIat = new Map();
  const outCallsByFn = new Map();
  const inCallsByFn = new Map();
  for (const e of (DATA.call_edges || [])) {
    if (!outCallsByFn.has(e.caller_rva)) outCallsByFn.set(e.caller_rva, []);
    outCallsByFn.get(e.caller_rva).push(e);
    if (!inCallsByFn.has(e.callee_rva)) inCallsByFn.set(e.callee_rva, []);
    inCallsByFn.get(e.callee_rva).push(e);
    if (e.import) {
      const impLabel = e.import.name
        ? (e.import.dll + "!" + e.import.name)
        : (e.import.dll + "!#" + (e.import.ordinal != null ? e.import.ordinal : "?"));
      importNameByIat.set(e.callee_rva, impLabel);
    }
  }

  const indirectByFn = new Map();
  for (const ic of (DATA.indirect_calls || [])) {
    if (!indirectByFn.has(ic.caller_rva)) indirectByFn.set(ic.caller_rva, []);
    indirectByFn.get(ic.caller_rva).push(ic);
  }

  const vcallsByFn = new Map();
  for (const vc of (DATA.vcall_resolutions || [])) {
    if (!vcallsByFn.has(vc.caller_rva)) vcallsByFn.set(vc.caller_rva, []);
    vcallsByFn.get(vc.caller_rva).push(vc);
  }

  const auditByRva = new Map();
  for (const a of (DATA.hook_audits || [])) auditByRva.set(a.target_rva, a);

  const crashFrameByRva = new Map();
  const crashEdgeSet = new Set();
  if (DATA.unwind && Array.isArray(DATA.unwind.frames)) {
    for (const fr of DATA.unwind.frames) {
      if (fr.func_primary_rva != null) {
        if (!crashFrameByRva.has(fr.func_primary_rva)) crashFrameByRva.set(fr.func_primary_rva, []);
        crashFrameByRva.get(fr.func_primary_rva).push(fr.index);
      }
    }
    for (let i = 0; i + 1 < DATA.unwind.frames.length; i++) {
      const callee = DATA.unwind.frames[i].func_primary_rva;
      const caller = DATA.unwind.frames[i + 1].func_primary_rva;
      if (caller != null && callee != null) crashEdgeSet.add(caller + "->" + callee);
    }
  }

  const dynOutByFn = new Map();
  const dynInByFn = new Map();
  if (DATA.merged_trace && Array.isArray(DATA.merged_trace.edges)) {
    for (const me of DATA.merged_trace.edges) {
      if (me.provenance === "DynamicOnly" || me.provenance === "StaticAndDynamic") {
        if (!dynOutByFn.has(me.caller_rva)) dynOutByFn.set(me.caller_rva, []);
        dynOutByFn.get(me.caller_rva).push(me);
        if (!dynInByFn.has(me.callee_rva)) dynInByFn.set(me.callee_rva, []);
        dynInByFn.get(me.callee_rva).push(me);
      }
    }
  }

  const vtableSlotLabelByRva = new Map();
  for (const vt of (DATA.vtables || [])) {
    for (const sl of (vt.slots || [])) {
      const lbl = vt.class_name + (vt.base_subobject ? ("[" + vt.base_subobject + "]") : "") + "::slot_" + sl.index;
      if (!vtableSlotLabelByRva.has(sl.resolved_target_rva)) vtableSlotLabelByRva.set(sl.resolved_target_rva, lbl);
      if (!vtableSlotLabelByRva.has(sl.func_rva)) vtableSlotLabelByRva.set(sl.func_rva, lbl);
    }
  }

  function nameOf(rva) {
    if (rva == null) return "-";
    if (DATA.symbols && DATA.symbols[String(rva)]) return DATA.symbols[String(rva)];
    const f = fnByRva.get(rva);
    if (f && f.name) return f.name;
    if (importNameByIat.has(rva)) return importNameByIat.get(rva);
    if (vtableSlotLabelByRva.has(rva)) return vtableSlotLabelByRva.get(rva);
    return "sub_" + Number(rva).toString(16);
  }

  function verdictBadge(v) {
    if (v === "Safe") return '<span class="badge b-safe">Safe</span>';
    if (v === "Caution") return '<span class="badge b-caution">Caution</span>';
    if (v === "Unsafe") return '<span class="badge b-unsafe">Unsafe</span>';
    return '<span class="badge b-muted">' + esc(v || "N/A") + '</span>';
  }

  function fnLink(rva) {
    if (rva == null) return "-";
    const exists = fnByRva.has(rva);
    const label = nameOf(rva) + " (" + hex(rva) + ")";
    if (!exists) return '<span class="mono">' + esc(label) + '</span>';
    return '<button class="link-btn" data-jump-fn="' + rva + '">' + esc(label) + '</button>';
  }

  function renderHeaderAndKpis() {
    document.getElementById("hdr-imagebase").textContent = hex(DATA.image_base);
    const gs = DATA.graph_summary || {};
    const rs = DATA.rtti_summary || {};
    const ps = DATA.pe_summary || {};
    const kpis = [
      { label: "Functions", val: gs.function_count || 0, sub: (gs.pdata_function_count || 0) + " .pdata · " + (gs.inferred_leaf_count || 0) + " leaf" },
      { label: "Call Edges", val: gs.call_edge_count || 0, sub: (gs.direct_call_count || 0) + " direct · " + (gs.tail_call_count || 0) + " tail · " + (gs.import_call_count || 0) + " IAT" },
      { label: "Cold Chunks", val: gs.cold_chunk_function_count || 0, sub: (ps.chained_chunk_count || 0) + " chained .pdata chunks" },
      { label: "Classes / Vtables", val: (rs.class_count || 0) + " / " + (rs.vtable_count || 0), sub: (rs.primary_vtable_count || 0) + " pri · " + (rs.secondary_vtable_count || 0) + " sec · " + (rs.mi_class_count || 0) + " MI" },
      { label: "Vcalls Resolved", val: rs.vcall_count || 0, sub: (rs.exact_local_vcall_count || 0) + " exact · " + (rs.hierarchy_narrowed_vcall_count || 0) + " narrowed" },
      { label: "ICF Groups", val: gs.icf_group_count || 0, sub: (gs.masked_icf_group_count || 0) + " masked · " + (ps.string_count || 0) + " strings" },
      {
        label: "Unwind Frames",
        val: DATA.unwind ? DATA.unwind.frames.length : "—",
        sub: DATA.unwind
          ? ((DATA.unwind.graph_path_verified ? "verified" : "unverified") + " · " + DATA.unwind.rejected_stale_pointers.length + " stale rejected")
          : "No minidump attached"
      },
      {
        label: "Relocation",
        val: DATA.reloc ? (DATA.reloc.summary.matched_count + "/" + DATA.reloc.summary.old_function_count) : "—",
        sub: DATA.reloc
          ? (DATA.reloc.summary.inlined_count + " inlined · " + DATA.reloc.summary.vtable_shifted_slot_count + " shifted slots")
          : "No reloc report attached"
      }
    ];
    document.getElementById("kpi-grid").innerHTML = kpis.map(k =>
      '<div class="kpi-card"><div class="kpi-label">' + esc(k.label) + '</div><div class="kpi-value">' + esc(k.val) + '</div><div class="kpi-sub">' + esc(k.sub) + '</div></div>'
    ).join("");

    document.getElementById("badge-functions").textContent = String((DATA.functions || []).length);
    document.getElementById("badge-rtti").textContent = String((DATA.classes || []).length);
    document.getElementById("badge-hooks").textContent = String((DATA.hook_audits || []).length);
    document.getElementById("badge-reloc").textContent = DATA.reloc ? String(DATA.reloc.summary.matched_count) : (DATA.hook_portfolio ? String(DATA.hook_portfolio.summary.total) : "—");
    document.getElementById("badge-unwind").textContent = DATA.unwind ? String(DATA.unwind.frames.length) : (DATA.merged_trace ? String(DATA.merged_trace.newly_discovered_edges.length) : "—");
    document.getElementById("badge-addrlib").textContent = DATA.addrlib_validation ? String(DATA.addrlib_validation.total_entries) : (DATA.contract_report ? String(DATA.contract_report.total_contracts) : "—");
  }

  function buildNeighborhoodSvg(rva) {
    const callers = [];
    const seenCallers = new Set();
    for (const e of (inCallsByFn.get(rva) || [])) {
      const k = e.caller_rva + ":" + e.kind;
      if (!seenCallers.has(k)) {
        seenCallers.add(k);
        callers.push({ rva: e.caller_rva, label: nameOf(e.caller_rva), kind: e.kind, isImport: false, crash: crashEdgeSet.has(e.caller_rva + "->" + rva) });
      }
    }
    for (const me of (dynInByFn.get(rva) || [])) {
      if (me.provenance === "DynamicOnly") {
        const k = me.caller_rva + ":DynamicOnly";
        if (!seenCallers.has(k)) {
          seenCallers.add(k);
          callers.push({ rva: me.caller_rva, label: nameOf(me.caller_rva), kind: "DynamicOnly", isImport: false, crash: crashEdgeSet.has(me.caller_rva + "->" + rva) });
        }
      }
    }

    const callees = [];
    const seenCallees = new Set();
    for (const e of (outCallsByFn.get(rva) || [])) {
      const isImp = e.kind === "ImportCall" || e.kind === "ImportTail";
      const k = (isImp ? "imp:" : "fn:") + e.callee_rva + ":" + e.kind;
      if (!seenCallees.has(k)) {
        seenCallees.add(k);
        callees.push({ rva: e.callee_rva, label: nameOf(e.callee_rva), kind: e.kind, isImport: isImp, crash: !isImp && crashEdgeSet.has(rva + "->" + e.callee_rva) });
      }
    }
    for (const vc of (vcallsByFn.get(rva) || [])) {
      for (const c of (vc.candidates || [])) {
        const k = "vcall:" + c.resolved_target_rva + ":" + vc.slot_index;
        if (!seenCallees.has(k)) {
          seenCallees.add(k);
          callees.push({ rva: c.resolved_target_rva, label: nameOf(c.resolved_target_rva), kind: "VtableSlot", slot: vc.slot_index, isImport: false, crash: crashEdgeSet.has(rva + "->" + c.resolved_target_rva) });
        }
      }
    }
    for (const me of (dynOutByFn.get(rva) || [])) {
      if (me.provenance === "DynamicOnly") {
        const k = "dyn:" + me.callee_rva;
        if (!seenCallees.has(k)) {
          seenCallees.add(k);
          callees.push({ rva: me.callee_rva, label: nameOf(me.callee_rva), kind: "DynamicOnly", isImport: false, crash: crashEdgeSet.has(rva + "->" + me.callee_rva) });
        }
      }
    }

    const leftList = callers.slice(0, 12);
    const rightList = callees.slice(0, 12);
    const rows = Math.max(1, leftList.length, rightList.length);
    const rowH = 38;
    const h = Math.max(120, rows * rowH + 34);
    const w = 700;
    const boxW = 192;
    const boxH = 28;
    const xL = 16;
    const xC = Math.floor((w - boxW) / 2);
    const xR = w - boxW - 16;
    const yC = Math.floor(h / 2 - boxH / 2);

    function trimLabel(s, max) {
      return s.length > max ? s.slice(0, max - 1) + "…" : s;
    }

    function edgeStyle(kind, crash) {
      if (crash) return { stroke: "#ef4444", dash: "", width: 2.5, lbl: "crash" };
      if (kind === "TailCall") return { stroke: "#f59e0b", dash: "5,4", width: 1.8, lbl: "tail" };
      if (kind === "ImportCall" || kind === "ImportTail") return { stroke: "#38bdf8", dash: kind === "ImportTail" ? "5,4" : "", width: 1.8, lbl: "iat" };
      if (kind === "VtableSlot") return { stroke: "#a78bfa", dash: "2,4", width: 1.8, lbl: "vcall" };
      if (kind === "DynamicOnly") return { stroke: "#14b8a6", dash: "", width: 2.5, lbl: "dyn" };
      return { stroke: "#64748b", dash: "", width: 1.6, lbl: "" };
    }

    let svg = '<svg viewBox="0 0 ' + w + ' ' + h + '" width="100%" height="' + Math.min(h, 420) + '" role="img" aria-label="Call neighborhood graph">';
    svg += '<defs><marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M 0 1 L 10 5 L 0 9 z" fill="#94a3b8"/></marker></defs>';

    const leftStart = (h - leftList.length * rowH) / 2 + 5;
    leftList.forEach((n, idx) => {
      const y = Math.round(leftStart + idx * rowH);
      const st = edgeStyle(n.kind, n.crash);
      const x1 = xL + boxW, y1 = y + boxH / 2, x2 = xC, y2 = yC + boxH / 2;
      const mx = (x1 + x2) / 2;
      svg += '<path d="M' + x1 + ' ' + y1 + ' C ' + mx + ' ' + y1 + ', ' + mx + ' ' + y2 + ', ' + x2 + ' ' + y2 + '" fill="none" stroke="' + st.stroke + '" stroke-width="' + st.width + '"' + (st.dash ? ' stroke-dasharray="' + st.dash + '"' : '') + ' marker-end="url(#arr)"/>';
      if (st.lbl) svg += '<text x="' + mx + '" y="' + Math.round((y1 + y2) / 2 - 3) + '" fill="' + st.stroke + '" font-size="9.5" text-anchor="middle" font-family="monospace">' + esc(st.lbl) + '</text>';
      const isCrash = crashFrameByRva.has(n.rva);
      svg += '<g class="svg-fn-node" data-jump-fn="' + n.rva + '" style="cursor:pointer">';
      svg += '<rect x="' + xL + '" y="' + y + '" width="' + boxW + '" height="' + boxH + '" rx="6" fill="' + (isCrash ? '#451a1a' : '#172033') + '" stroke="' + (isCrash ? '#ef4444' : '#334155') + '" stroke-width="' + (isCrash ? '2' : '1.2') + '"/>';
      svg += '<text x="' + (xL + 8) + '" y="' + (y + 18) + '" fill="#e2e8f0" font-size="11" font-family="monospace">' + esc(trimLabel(n.label, 24)) + '</text></g>';
    });

    const rightStart = (h - rightList.length * rowH) / 2 + 5;
    rightList.forEach((n, idx) => {
      const y = Math.round(rightStart + idx * rowH);
      const st = edgeStyle(n.kind, n.crash);
      const x1 = xC + boxW, y1 = yC + boxH / 2, x2 = xR, y2 = y + boxH / 2;
      const mx = (x1 + x2) / 2;
      svg += '<path d="M' + x1 + ' ' + y1 + ' C ' + mx + ' ' + y1 + ', ' + mx + ' ' + y2 + ', ' + x2 + ' ' + y2 + '" fill="none" stroke="' + st.stroke + '" stroke-width="' + st.width + '"' + (st.dash ? ' stroke-dasharray="' + st.dash + '"' : '') + ' marker-end="url(#arr)"/>';
      const lbl = n.slot != null ? ("vcall[" + n.slot + "]") : st.lbl;
      if (lbl) svg += '<text x="' + mx + '" y="' + Math.round((y1 + y2) / 2 - 3) + '" fill="' + st.stroke + '" font-size="9.5" text-anchor="middle" font-family="monospace">' + esc(lbl) + '</text>';
      const isCrash = !n.isImport && crashFrameByRva.has(n.rva);
      const jumpAttr = (!n.isImport && fnByRva.has(n.rva)) ? (' data-jump-fn="' + n.rva + '" style="cursor:pointer"') : '';
      svg += '<g' + jumpAttr + '>';
      svg += '<rect x="' + xR + '" y="' + y + '" width="' + boxW + '" height="' + boxH + '" rx="' + (n.isImport ? '2' : '6') + '" fill="' + (n.isImport ? '#0c4a6e' : (isCrash ? '#451a1a' : '#172033')) + '" stroke="' + (n.isImport ? '#38bdf8' : (isCrash ? '#ef4444' : '#334155')) + '" stroke-width="' + (isCrash ? '2' : '1.2') + '"/>';
      svg += '<text x="' + (xR + 8) + '" y="' + (y + 18) + '" fill="#e2e8f0" font-size="11" font-family="monospace">' + esc(trimLabel(n.label, 24)) + '</text></g>';
    });

    const centerCrash = crashFrameByRva.has(rva);
    svg += '<rect x="' + xC + '" y="' + yC + '" width="' + boxW + '" height="' + boxH + '" rx="7" fill="' + (centerCrash ? '#7f1d1d' : '#1e3a5f') + '" stroke="' + (centerCrash ? '#ef4444' : '#38bdf8') + '" stroke-width="2.2"/>';
    svg += '<text x="' + (xC + boxW / 2) + '" y="' + (yC + 18) + '" fill="#f8fafc" font-size="11.5" font-weight="700" text-anchor="middle" font-family="monospace">' + esc(trimLabel(nameOf(rva), 24)) + '</text>';
    svg += '</svg>';

    if (callers.length > 12 || callees.length > 12) {
      svg += '<div class="kpi-sub">Showing top 12 callers (' + callers.length + ' total) and top 12 callees (' + callees.length + ' total).</div>';
    }
    svg += '<div class="svg-legend">';
    svg += '<span><i class="leg-dot" style="background:#64748b"></i>Direct</span>';
    svg += '<span><i class="leg-dot" style="background:#f59e0b"></i>Tail (dashed)</span>';
    svg += '<span><i class="leg-dot" style="background:#38bdf8"></i>IAT Import</span>';
    svg += '<span><i class="leg-dot" style="background:#a78bfa"></i>Vcall (dotted)</span>';
    svg += '<span><i class="leg-dot" style="background:#14b8a6"></i>DynamicOnly</span>';
    svg += '<span><i class="leg-dot" style="background:#ef4444"></i>Crash Stack</span>';
    svg += '</div>';
    return svg;
  }

  function renderFunctionsTab() {
    const q = state.query.toLowerCase();
    const funcs = (DATA.functions || []).filter(f => {
      if (state.fnFilter === "named" && !f.name) return false;
      if (state.fnFilter === "cold" && !f.has_cold_chunks) return false;
      if (state.fnFilter === "leaf" && !f.is_leaf_inferred) return false;
      if (state.fnFilter === "thunk" && !f.is_thunk) return false;
      if (state.fnFilter === "icf" && f.icf_group_id == null) return false;
      if (state.fnFilter === "strings" && (!f.strings || !f.strings.length)) return false;
      if (state.fnFilter === "eh" && !f.has_ehandler) return false;
      if (state.fnFilter === "crash" && !crashFrameByRva.has(f.primary_rva)) return false;
      if (!q) return true;
      const hay = (
        (f.name || "") + " " + nameOf(f.primary_rva) + " " + hex(f.primary_rva) + " " +
        (f.strings || []).join(" ")
      ).toLowerCase();
      return hay.includes(q);
    });

    if (state.tab === "functions") {
      document.getElementById("search-count").textContent = funcs.length + " / " + (DATA.functions || []).length + " functions";
    }

    if (funcs.length && (state.selectedFn == null || !fnByRva.has(state.selectedFn))) {
      state.selectedFn = funcs[0].primary_rva;
    }

    const chips = [
      ["all", "All"], ["named", "Named"], ["cold", "Cold Chunks"], ["leaf", "Inferred Leaf"],
      ["thunk", "Thunks"], ["icf", "ICF"], ["strings", "Strings"], ["eh", "EH"], ["crash", "Crash Stack"]
    ];

    const leftRows = funcs.map(f => {
      const sel = f.primary_rva === state.selectedFn ? " selected" : "";
      let flags = "";
      if (f.has_cold_chunks) flags += '<span class="badge b-caution">cold</span>';
      if (f.is_leaf_inferred) flags += '<span class="badge b-info">leaf</span>';
      if (f.is_thunk) flags += '<span class="badge b-purple">thunk</span>';
      if (f.icf_group_id != null) flags += '<span class="badge b-teal">icf#' + f.icf_group_id + '</span>';
      if (f.has_ehandler) flags += '<span class="badge b-muted">' + esc(f.eh_kind) + '</span>';
      if (crashFrameByRva.has(f.primary_rva)) flags += '<span class="badge b-unsafe">crash</span>';
      return '<tr class="clickable' + sel + '" data-select-fn="' + f.primary_rva + '">' +
        '<td class="mono">' + hex(f.primary_rva) + '</td>' +
        '<td class="mono">' + esc(nameOf(f.primary_rva)) + '</td>' +
        '<td class="mono">' + f.size_bytes + 'B</td>' +
        '<td class="mono">' + f.callers_count + ' / ' + f.callees_count + '</td>' +
        '<td>' + flags + '</td>' +
      '</tr>';
    }).join("");

    let rightHtml = '<div class="empty-state">Select a function to inspect its call neighborhood, unwind info, vcalls, and string xrefs.</div>';
    const selFn = state.selectedFn != null ? fnByRva.get(state.selectedFn) : null;
    if (selFn) {
      const callers = inCallsByFn.get(selFn.primary_rva) || [];
      const callees = outCallsByFn.get(selFn.primary_rva) || [];
      const indirects = indirectByFn.get(selFn.primary_rva) || [];
      const vcalls = vcallsByFn.get(selFn.primary_rva) || [];
      const dynOut = (dynOutByFn.get(selFn.primary_rva) || []).filter(m => m.provenance === "DynamicOnly");
      const audit = auditByRva.get(selFn.primary_rva);

      const chunksStr = (selFn.chunks || []).map((c, i) =>
        '<span class="badge ' + (i === 0 ? 'b-info' : 'b-caution') + '">' + (i === 0 ? 'primary' : 'cold#' + i) + ' ' + hex(c.start) + '..' + hex(c.end) + ' (' + (c.end - c.start) + 'B)</span>'
      ).join("");

      const callersHtml = callers.length
        ? '<ul class="list-clean">' + callers.map(e => '<li>' + fnLink(e.caller_rva) + ' <span class="badge b-muted">' + esc(e.kind) + '</span> @ <span class="mono">' + hex(e.site_rva) + '</span></li>').join("") + '</ul>'
        : '<div class="kpi-sub">No static callers.</div>';

      const calleesHtml = (callees.length || dynOut.length)
        ? '<ul class="list-clean">' +
          callees.map(e => '<li>' + fnLink(e.callee_rva) + ' <span class="badge ' + (e.kind === 'TailCall' ? 'b-caution' : (e.import ? 'b-info' : 'b-muted')) + '">' + esc(e.kind) + '</span> @ <span class="mono">' + hex(e.site_rva) + '</span></li>').join("") +
          dynOut.map(e => '<li>' + fnLink(e.callee_rva) + ' <span class="badge b-teal">DynamicOnly (' + e.dynamic_count + 'x)</span> @ <span class="mono">' + hex(e.site_rva) + '</span></li>').join("") +
          '</ul>'
        : '<div class="kpi-sub">No outgoing calls.</div>';

      const vcallsHtml = vcalls.length
        ? '<table><thead><tr><th>Site</th><th>Slot</th><th>Confidence</th><th>Candidates</th></tr></thead><tbody>' +
          vcalls.map(vc => {
            const cands = vc.candidates || [];
            const total = Math.max(vc.total_candidate_count || 0, cands.length);
            const roots = (vc.narrowed_classes && vc.narrowed_classes.length)
              ? vc.narrowed_classes
              : (vc.narrowed_class ? [vc.narrowed_class] : []);
            let candHtml = cands.map(c => '<div>' + esc(c.class_name) + (c.adjustor_delta != null ? ' <span class="badge b-purple">this' + c.adjustor_delta + '</span>' : '') + ' &rarr; ' + fnLink(c.resolved_target_rva) + '</div>').join("");
            if (vc.candidates_truncated) {
              if (cands.length === 0) {
                candHtml = '<span class="badge b-caution">truncated</span> ' + total + ' candidates omitted';
              } else {
                candHtml += '<div><span class="badge b-caution">+' + (total - cands.length) + ' more (' + total + ' total)</span></div>';
              }
            } else if (total === 0) {
              candHtml = '<span style="color:var(--muted)">no RTTI slot match (0 candidates)</span>';
            }
            return '<tr><td class="mono">' + hex(vc.site_rva) + '</td>' +
              '<td class="mono">slot ' + vc.slot_index + ' (+' + hex(vc.slot_offset) + ')</td>' +
              '<td><span class="badge ' + (vc.confidence === 'ExactLocal' ? 'b-safe' : (vc.confidence === 'HierarchyNarrowed' ? 'b-info' : 'b-caution')) + '">' + esc(vc.confidence) + '</span>' + (roots.length ? ' <span class="mono">' + esc(roots.join(', ')) + '</span>' : '') + '</td>' +
              '<td>' + candHtml + '</td></tr>';
          }).join("") + '</tbody></table>'
        : (indirects.length
          ? '<ul class="list-clean">' + indirects.map(ic => '<li class="mono">' + hex(ic.site_rva) + ' · ' + esc(ic.kind) + (ic.base_reg ? ' (' + esc(ic.base_reg) + ')' : '') + '</li>').join("") + '</ul>'
          : '<div class="kpi-sub">No indirect or virtual call sites.</div>');

      const stringsHtml = (selFn.strings && selFn.strings.length)
        ? selFn.strings.map(s => '<span class="str-pill">' + esc(s) + '</span>').join("")
        : '<div class="kpi-sub">No string literals referenced.</div>';

      const auditBanner = audit
        ? '<div style="margin-top:8px">Hook Audit: ' + verdictBadge(audit.overall_verdict) +
          (audit.recommended_strategy ? ' <span class="badge b-info">' + esc(audit.recommended_strategy) + '</span>' : '') +
          ' <button class="link-btn" data-jump-hook="' + selFn.primary_rva + '">Inspect full hook audit &rarr;</button></div>'
        : '';

      rightHtml =
        '<div class="card">' +
          '<div class="card-header"><span class="mono">' + esc(nameOf(selFn.primary_rva)) + '</span><span class="mono" style="color:var(--muted)">RVA ' + hex(selFn.primary_rva) + ' · VA ' + hexVa(selFn.primary_rva) + '</span></div>' +
          '<div class="card-body">' +
            '<div class="kv-grid">' +
              '<div class="kv"><div class="kv-k">Size / Insns</div><div class="kv-v">' + selFn.size_bytes + ' B / ' + selFn.insn_count + ' insns</div></div>' +
              '<div class="kv"><div class="kv-k">.xdata Prolog / Stack</div><div class="kv-v">' + selFn.prolog_size + ' B / ' + selFn.stack_alloc_bytes + ' B</div></div>' +
              '<div class="kv"><div class="kv-k">EH Handler</div><div class="kv-v">' + (selFn.has_ehandler ? esc(selFn.eh_kind) : 'None') + '</div></div>' +
              '<div class="kv"><div class="kv-k">ICF Group</div><div class="kv-v">' + (selFn.icf_group_id != null ? ('Group #' + selFn.icf_group_id) : 'Unique') + '</div></div>' +
            '</div>' +
            '<div style="margin-bottom:8px">' + chunksStr + '</div>' +
            auditBanner +
            '<div class="section-title">Interactive Call Neighborhood</div>' +
            '<div class="svg-box">' + buildNeighborhoodSvg(selFn.primary_rva) + '</div>' +
            '<div class="section-title">Callers (' + callers.length + ')</div>' + callersHtml +
            '<div class="section-title">Callees (' + (callees.length + dynOut.length) + ')</div>' + calleesHtml +
            '<div class="section-title">Indirect &amp; Virtual Calls (' + Math.max(vcalls.length, indirects.length) + ')</div>' + vcallsHtml +
            '<div class="section-title">String Cross-References (' + (selFn.strings ? selFn.strings.length : 0) + ')</div>' + stringsHtml +
          '</div>' +
        '</div>';
    }

    document.getElementById("panel-functions").innerHTML =
      '<div class="split">' +
        '<div class="card">' +
          '<div class="chip-bar">' + chips.map(([k, lbl]) =>
            '<button class="chip' + (state.fnFilter === k ? ' active' : '') + '" data-fn-filter="' + k + '">' + esc(lbl) + '</button>'
          ).join("") + '</div>' +
          '<div class="table-scroll"><table><thead><tr><th>RVA</th><th>Function</th><th>Size</th><th>In/Out</th><th>Flags</th></tr></thead><tbody>' +
            (leftRows || '<tr><td colspan="5" style="color:var(--muted);text-align:center;padding:24px">No functions matched filter.</td></tr>') +
          '</tbody></table></div>' +
        '</div>' +
        '<div>' + rightHtml + '</div>' +
      '</div>';
  }

  function renderRttiTab() {
    const classes = DATA.classes || [];
    const q = state.query.toLowerCase();
    const filteredClasses = classes.filter(c => {
      if (!q) return true;
      const hay = (c.demangled_name + " " + c.mangled_name + " " + (c.direct_bases || []).join(" ") + " " + (c.derived_classes || []).join(" ")).toLowerCase();
      return hay.includes(q);
    });

    if (state.tab === "rtti") {
      document.getElementById("search-count").textContent = filteredClasses.length + " / " + classes.length + " classes";
    }

    if (!classes.length) {
      document.getElementById("panel-rtti").innerHTML = '<div class="empty-state">No MSVC x64 RTTI classes recovered in this bundle.</div>';
      return;
    }

    const clsByName = new Map();
    for (const c of classes) clsByName.set(c.demangled_name, c);
    if (!state.selectedClass || !clsByName.has(state.selectedClass)) {
      state.selectedClass = (filteredClasses[0] || classes[0]).demangled_name;
    }

    const childrenByParent = new Map();
    const roots = [];
    for (const c of classes) {
      const knownParents = (c.direct_bases || []).filter(b => clsByName.has(b));
      if (!knownParents.length) {
        roots.push(c.demangled_name);
      } else {
        for (const p of knownParents) {
          if (!childrenByParent.has(p)) childrenByParent.set(p, []);
          childrenByParent.get(p).push(c.demangled_name);
        }
      }
    }

    const visibleSet = new Set(filteredClasses.map(c => c.demangled_name));
    function renderTree(name, seen) {
      if (seen.has(name)) return "";
      const nextSeen = new Set(seen);
      nextSeen.add(name);
      const c = clsByName.get(name);
      if (!c) return "";
      const kids = childrenByParent.get(name) || [];
      const kidsHtml = kids.map(k => renderTree(k, nextSeen)).join("");
      if (q && !visibleSet.has(name) && !kidsHtml) return "";
      const isMi = (c.attributes & 1) !== 0;
      const isVi = (c.attributes & 2) !== 0;
      const priSlots = (c.vtables || []).find(v => v.is_primary);
      const sel = name === state.selectedClass ? " selected" : "";
      return '<div class="tree-node">' +
        '<div class="tree-row' + sel + '" data-select-class="' + esc(name) + '">' +
          '<span class="mono" style="font-weight:600">' + esc(name) + '</span>' +
          (priSlots ? '<span class="badge b-info">' + priSlots.slots.length + ' slots</span>' : '') +
          (c.vtables.length > 1 ? '<span class="badge b-purple">' + c.vtables.length + ' vtables</span>' : '') +
          (isMi ? '<span class="badge b-caution">MI</span>' : '') +
          (isVi ? '<span class="badge b-teal">VI</span>' : '') +
        '</div>' +
        (kidsHtml ? '<div class="tree-children">' + kidsHtml + '</div>' : '') +
      '</div>';
    }

    const treeHtml = roots.map(r => renderTree(r, new Set())).join("");
    const sel = clsByName.get(state.selectedClass);
    let detailHtml = "";
    if (sel) {
      const basesHtml = (sel.bases || []).map(b =>
        '<span class="badge b-muted">' + esc(b.demangled_name) + ' (mdisp +' + b.pmd.mdisp + ')</span>'
      ).join("") || '<span class="kpi-sub">None</span>';

      const ctorsHtml = (sel.ctors || []).length
        ? sel.ctors.map(r => fnLink(r)).join(", ")
        : '<span class="kpi-sub">None detected</span>';
      const dtorsHtml = (sel.dtors || []).length
        ? sel.dtors.map(r => fnLink(r)).join(", ")
        : '<span class="kpi-sub">None detected</span>';

      const vtablesHtml = (sel.vtables || []).map(vt => {
        const hdr = vt.is_primary
          ? 'Primary Vtable (subobject_offset +0)'
          : ('Secondary Vtable for ' + esc(vt.base_subobject || '?') + ' (subobject_offset +' + vt.subobject_offset + ')');
        const rows = (vt.slots || []).map(s => {
          let badges = "";
          if (s.is_pure_stub) badges += '<span class="badge b-unsafe">pure virtual</span>';
          if (s.adjustor_delta != null) badges += '<span class="badge b-purple">this ' + (s.adjustor_delta >= 0 ? '+' : '') + s.adjustor_delta + '</span>';
          return '<tr>' +
            '<td class="mono">[' + s.index + ']</td>' +
            '<td class="mono">+' + hex(s.byte_offset) + '</td>' +
            '<td class="mono">' + hex(s.func_rva) + '</td>' +
            '<td>' + fnLink(s.resolved_target_rva) + '</td>' +
            '<td>' + (badges || '<span class="badge b-safe">direct</span>') + '</td>' +
          '</tr>';
        }).join("");
        return '<div class="card"><div class="card-header"><span>' + hdr + '</span><span class="mono" style="color:var(--muted)">vtable ' + hex(vt.vtable_rva) + ' · COL ' + hex(vt.col_rva) + '</span></div>' +
          '<table><thead><tr><th>Slot</th><th>Offset</th><th>Raw Ptr</th><th>Resolved Target</th><th>Attributes</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
      }).join("");

      detailHtml =
        '<div class="card">' +
          '<div class="card-header"><span class="mono">' + esc(sel.demangled_name) + '</span><span class="mono" style="color:var(--muted)">' + esc(sel.mangled_name) + '</span></div>' +
          '<div class="card-body">' +
            '<div class="kv-grid">' +
              '<div class="kv"><div class="kv-k">TypeDescriptor</div><div class="kv-v">' + hex(sel.type_descriptor_rva) + '</div></div>' +
              '<div class="kv"><div class="kv-k">Hierarchy CHD</div><div class="kv-v">' + hex(sel.hierarchy_rva) + '</div></div>' +
              '<div class="kv"><div class="kv-k">Direct Bases</div><div class="kv-v">' + esc((sel.direct_bases || []).join(", ") || "None") + '</div></div>' +
              '<div class="kv"><div class="kv-k">Derived Classes</div><div class="kv-v">' + esc((sel.derived_classes || []).join(", ") || "None") + '</div></div>' +
            '</div>' +
            '<div class="section-title">MSVC Base Class Layout</div><div>' + basesHtml + '</div>' +
            '<div class="section-title">Constructors / Destructors</div><div>Ctors: ' + ctorsHtml + ' &nbsp;|&nbsp; Dtors: ' + dtorsHtml + '</div>' +
          '</div>' +
        '</div>' +
        vtablesHtml;
    }

    const vcallAll = DATA.vcall_resolutions || [];
    const vcallRows = vcallAll.filter(vc => {
      if (!q) return true;
      const roots = (vc.narrowed_classes && vc.narrowed_classes.length)
        ? vc.narrowed_classes
        : (vc.narrowed_class ? [vc.narrowed_class] : []);
      const hay = (nameOf(vc.caller_rva) + " " + hex(vc.site_rva) + " " + roots.join(" ") + " " + (vc.candidates || []).map(c => c.class_name).join(" ")).toLowerCase();
      return hay.includes(q);
    }).map(vc => {
      const cands = vc.candidates || [];
      const total = Math.max(vc.total_candidate_count || 0, cands.length);
      const roots = (vc.narrowed_classes && vc.narrowed_classes.length)
        ? vc.narrowed_classes
        : (vc.narrowed_class ? [vc.narrowed_class] : []);
      let candHtml = cands.map(c => esc(c.class_name) + ' &rarr; ' + fnLink(c.resolved_target_rva)).join('<br>');
      if (vc.candidates_truncated) {
        if (cands.length === 0) {
          candHtml = '<span class="badge b-caution">truncated</span> ' + total + ' candidates omitted';
        } else {
          candHtml += '<br><span class="badge b-caution">+' + (total - cands.length) + ' more (' + total + ' total)</span>';
        }
      } else if (total === 0) {
        candHtml = '<span style="color:var(--muted)">no RTTI slot match (0 candidates)</span>';
      }
      return '<tr><td>' + fnLink(vc.caller_rva) + '</td>' +
        '<td class="mono">' + hex(vc.site_rva) + '</td>' +
        '<td class="mono">slot ' + vc.slot_index + ' (+' + hex(vc.slot_offset) + ')</td>' +
        '<td><span class="badge ' + (vc.confidence === 'ExactLocal' ? 'b-safe' : (vc.confidence === 'HierarchyNarrowed' ? 'b-info' : 'b-caution')) + '">' + esc(vc.confidence) + '</span>' + (roots.length ? ' ' + esc(roots.join(', ')) : '') + '</td>' +
        '<td>' + candHtml + '</td></tr>';
    }).join("");

    const matchedSiteCount = vcallAll.filter(vc => Math.max(vc.total_candidate_count || 0, (vc.candidates || []).length) > 0).length;
    const truncatedSiteCount = vcallAll.filter(vc => !!vc.candidates_truncated).length;

    document.getElementById("panel-rtti").innerHTML =
      '<div class="split">' +
        '<div class="card"><div class="card-header">Class Inheritance Tree</div><div class="card-body">' + treeHtml + '</div></div>' +
        '<div>' + detailHtml + '</div>' +
      '</div>' +
      '<div class="card"><div class="card-header">Virtual Call Sites (' + vcallAll.length + ' detected, ' + matchedSiteCount + ' with RTTI targets' + (truncatedSiteCount ? ', ' + truncatedSiteCount + ' truncated' : '') + ')</div>' +
        '<div class="table-scroll"><table><thead><tr><th>Caller</th><th>Site RVA</th><th>Slot</th><th>Confidence</th><th>Candidate Targets</th></tr></thead><tbody>' +
        (vcallRows || '<tr><td colspan="5" style="color:var(--muted);text-align:center;padding:18px">No virtual calls matched.</td></tr>') +
        '</tbody></table></div></div>';
  }

  function renderHookAuditsTab() {
    const audits = DATA.hook_audits || [];
    if (!audits.length) {
      document.getElementById("panel-hooks").innerHTML = '<div class="empty-state">No hook audit reports attached to this bundle.</div>';
      return;
    }
    const q = state.query.toLowerCase();
    const filtered = audits.filter(a => {
      if (state.hookFilter !== "all" && a.overall_verdict !== state.hookFilter) return false;
      if (!q) return true;
      const hay = (nameOf(a.target_rva) + " " + hex(a.target_rva) + " " + (a.export_names || []).join(" ") + " " + (a.recommended_strategy || "") + " " + (a.signature ? a.signature.pattern : "")).toLowerCase();
      return hay.includes(q);
    });

    if (state.tab === "hooks") {
      document.getElementById("search-count").textContent = filtered.length + " / " + audits.length + " hook audits";
    }

    const counts = { all: audits.length, Safe: 0, Caution: 0, Unsafe: 0, NotApplicable: 0 };
    for (const a of audits) counts[a.overall_verdict] = (counts[a.overall_verdict] || 0) + 1;

    const filterBar = '<div class="chip-bar" style="border-radius:10px;border:1px solid var(--border);margin-bottom:14px">' +
      ["all", "Safe", "Caution", "Unsafe", "NotApplicable"].map(k =>
        '<button class="chip' + (state.hookFilter === k ? ' active' : '') + '" data-hook-filter="' + k + '">' + esc(k === "all" ? "All" : k) + ' (' + (counts[k] || 0) + ')</button>'
      ).join("") + '</div>';

    const cards = filtered.map((a, idx) => {
      const stratRows = (a.strategies || []).map(s =>
        '<tr><td class="mono">#' + s.rank + '</td><td class="mono">' + esc(s.kind) + '</td><td>' + verdictBadge(s.verdict) + '</td><td>' + esc(s.summary) + '</td></tr>'
      ).join("");

      function detourSummary(d, label) {
        if (!d) return "";
        const ripHtml = (d.reloc_patches || []).length
          ? '<ul class="list-clean">' + d.reloc_patches.map(r => '<li class="mono">+' + r.offset + ' (' + esc(r.kind) + ', ' + esc(r.complexity) + '): ' + esc(r.text) + ' &rarr; ' + hex(r.target_rva) + '</li>').join("") + '</ul>'
          : '<div class="kpi-sub">No RIP-relative or branch relocation hazards.</div>';
        const brHtml = (d.branch_hazards || []).length
          ? '<ul class="list-clean">' + d.branch_hazards.map(b => '<li class="mono" style="color:#fca5a5">FATAL ' + esc(b.kind) + ' from ' + hex(b.site_rva) + ' lands at +' + b.target_offset + ' (' + hex(b.target_rva) + ')</li>').join("") + '</ul>'
          : '<div class="kpi-sub">No branch-into-stolen-bytes hazards.</div>';
        const cfHtml = (d.control_flow_hazards || []).length
          ? '<ul class="list-clean">' + d.control_flow_hazards.map(c => '<li style="color:' + (c.fatal ? '#fca5a5' : '#fcd34d') + '">' + esc(c.kind) + ': ' + esc(c.detail) + '</li>').join("") + '</ul>'
          : '';
        const u = d.unwind || {};
        const l = d.liveness || {};
        return '<div class="kv" style="margin-top:8px">' +
          '<div style="display:flex;justify-content:space-between;align-items:center"><strong>' + esc(label) + '</strong>' + verdictBadge(d.verdict) + '</div>' +
          '<div class="kpi-sub" style="margin-top:4px">Steal: ' + d.steal_len + 'B (avail ' + d.available_bytes + 'B) · Prolog: ' + (u.prolog_size || 0) + 'B (splits: ' + (u.splits_prolog ? 'YES' : 'no') + ') · Cold chunks: ' + (u.has_cold_chunks ? 'YES' : 'no') + ' · Non-std ABI: ' + (l.has_non_standard_abi ? esc((l.non_standard_live_in_regs || []).join(", ")) : 'no') + '</div>' +
          '<div class="section-title">RIP / Branch Relocations (' + (d.reloc_patches || []).length + ')</div>' + ripHtml +
          '<div class="section-title">Branch Hazards (' + (d.branch_hazards || []).length + ')</div>' + brHtml + cfHtml +
        '</div>';
      }

      let sigHtml = "";
      if (a.signature) {
        const s = a.signature;
        const sigId = "sig-copy-" + idx;
        sigHtml = '<div class="section-title">Verified Masked Byte Signature</div>' +
          '<div>' + (s.is_unique ? '<span class="badge b-safe">UNIQUE (1 match)</span>' : '<span class="badge b-caution">NON-UNIQUE (' + s.match_count + ' matches)</span>') +
          ' <span class="badge b-muted">' + s.byte_len + 'B (' + s.solid_bytes + ' solid / ' + s.wildcard_bytes + ' wild)</span></div>' +
          '<div class="sig-box"><code class="sig-code" id="' + sigId + '">' + esc(s.pattern) + '</code><button class="copy-btn" data-copy-target="' + sigId + '">Copy</button></div>';
        if (!s.is_unique && s.anchor_suggestions && s.anchor_suggestions.length) {
          sigHtml += '<ul class="list-clean">' + s.anchor_suggestions.map(an =>
            '<li><span class="badge b-info">' + esc(an.kind) + '</span> ' + esc(an.description) + '</li>'
          ).join("") + '</ul>';
        }
      }

      return '<div class="card" id="hook-card-' + a.target_rva + '">' +
        '<div class="card-header">' +
          '<span>' + fnLink(a.target_rva) + ' ' + verdictBadge(a.overall_verdict) +
          (a.recommended_strategy ? ' <span class="badge b-info">Recommended: ' + esc(a.recommended_strategy) + '</span>' : ' <span class="badge b-unsafe">No Safe Strategy</span>') +
          '</span><span class="mono" style="color:var(--muted)">VA ' + hex(a.target_va) + '</span>' +
        '</div>' +
        '<div class="card-body">' +
          '<table><thead><tr><th>Rank</th><th>Strategy</th><th>Verdict</th><th>Summary</th></tr></thead><tbody>' + stratRows + '</tbody></table>' +
          '<div class="split" style="margin-top:8px">' +
            '<div>' + detourSummary(a.detour_5b, "5-Byte Inline Detour (E9 rel32)") + '</div>' +
            '<div>' + detourSummary(a.detour_14b, "14-Byte Inline Detour (FF 25 abs64)") + '</div>' +
          '</div>' +
          sigHtml +
        '</div>' +
      '</div>';
    }).join("");

    document.getElementById("panel-hooks").innerHTML = filterBar + (cards || '<div class="empty-state">No hook audits matched filter.</div>');
  }

  function relocStatusInfo(st) {
    if (st === "Unmatched") return { kind: "Unmatched", badge: '<span class="badge b-unsafe">Unmatched</span>', detail: "" };
    if (st && st.Matched) return { kind: "Matched", badge: '<span class="badge b-safe">Matched</span>', detail: st.Matched.wave + (st.Matched.anchor ? (" · " + st.Matched.anchor) : "") };
    if (st && st.InlinedIntoCallers) return { kind: "Inlined", badge: '<span class="badge b-caution">InlinedIntoCallers</span>', detail: "callers: " + (st.InlinedIntoCallers.callers_in_new || []).map(hex).join(", ") };
    if (st && st.Ambiguous) return { kind: "Ambiguous", badge: '<span class="badge b-purple">Ambiguous</span>', detail: (st.Ambiguous.candidates || []).length + " candidates" };
    return { kind: "Other", badge: '<span class="badge b-muted">Unknown</span>', detail: "" };
  }

  function hookRelocBadge(v) {
    if (v === "Safe") return '<span class="badge b-safe">Safe</span>';
    if (v === "PrologueChanged") return '<span class="badge b-caution">PrologueChanged</span>';
    if (v === "Unmatched") return '<span class="badge b-unsafe">Unmatched</span>';
    if (v && v.VtableSlotShifted) return '<span class="badge b-purple">SlotShifted ' + esc(v.VtableSlotShifted.class_name) + ' ' + v.VtableSlotShifted.old_slot + '&rarr;' + v.VtableSlotShifted.new_slot + '</span>';
    if (v && v.InlinedIntoCallers) return '<span class="badge b-caution">InlinedIntoCallers</span>';
    if (v && v.Ambiguous) return '<span class="badge b-purple">Ambiguous</span>';
    if (v && v.UnsafeOnNewBuild) return '<span class="badge b-unsafe">UnsafeOnNewBuild</span>';
    return '<span class="badge b-muted">' + esc(JSON.stringify(v)) + '</span>';
  }

  function renderRelocTab() {
    if (!DATA.reloc && !DATA.hook_portfolio) {
      document.getElementById("panel-reloc").innerHTML = '<div class="empty-state">No cross-build relocation or hook portfolio report attached.</div>';
      return;
    }
    const q = state.query.toLowerCase();
    let html = "";

    if (DATA.reloc) {
      const r = DATA.reloc;
      const s = r.summary;
      const filteredMatches = (r.matches || []).filter(m => {
        const info = relocStatusInfo(m.status);
        if (state.relocFilter !== "all" && info.kind !== state.relocFilter) return false;
        if (!q) return true;
        const hay = (nameOf(m.old_rva) + " " + hex(m.old_rva) + " " + hex(m.new_rva) + " " + info.kind + " " + (m.evidence || []).join(" ")).toLowerCase();
        return hay.includes(q);
      });
      if (state.tab === "reloc") {
        document.getElementById("search-count").textContent = filteredMatches.length + " / " + (r.matches || []).length + " relocated functions";
      }

      html += '<div class="card"><div class="card-header"><span>Cross-Build Function Relocation</span><span class="mono" style="color:var(--muted)">W1:' + s.wave1_exact_count + ' · W2:' + s.wave2_structural_count + ' · W3:' + s.wave3_propagation_count + ' · Inlined:' + s.inlined_count + ' · Ambig:' + s.ambiguous_count + '</span></div>' +
        '<div class="chip-bar">' + ["all", "Matched", "Inlined", "Ambiguous", "Unmatched"].map(k =>
          '<button class="chip' + (state.relocFilter === k ? ' active' : '') + '" data-reloc-filter="' + k + '">' + esc(k === "all" ? "All" : k) + '</button>'
        ).join("") + '</div>' +
        '<div class="table-scroll"><table><thead><tr><th>Old RVA</th><th>Symbol</th><th>New RVA</th><th>Status</th><th>Confidence</th><th>Details</th></tr></thead><tbody>' +
        filteredMatches.map(m => {
          const info = relocStatusInfo(m.status);
          return '<tr><td class="mono">' + hex(m.old_rva) + '</td><td class="mono">' + esc(nameOf(m.old_rva)) + '</td><td class="mono">' + hex(m.new_rva) + '</td><td>' + info.badge + '</td><td class="mono">' + Math.round((m.confidence || 0) * 100) + '%</td><td>' + esc(info.detail || (m.evidence || [])[0] || '') + '</td></tr>';
        }).join("") +
        '</tbody></table></div></div>';

      if (r.vtable_diffs && r.vtable_diffs.length) {
        html += '<div class="card"><div class="card-header">RTTI Vtable Diffs (' + r.vtable_diffs.length + ')</div><div class="card-body">' +
          r.vtable_diffs.map(vd => {
            const rows = (vd.slots || []).map(sl => {
              let stBadge = '<span class="badge b-safe">Unchanged</span>';
              if (sl.status === "Inserted") stBadge = '<span class="badge b-info">Inserted</span>';
              else if (sl.status === "Removed") stBadge = '<span class="badge b-unsafe">Removed</span>';
              else if (sl.status === "TargetChanged") stBadge = '<span class="badge b-caution">TargetChanged</span>';
              else if (sl.status && sl.status.SlotShifted) stBadge = '<span class="badge b-purple">Shifted ' + sl.status.SlotShifted.old_index + '&rarr;' + sl.status.SlotShifted.new_index + '</span>';
              return '<tr><td class="mono">' + (sl.old_index != null ? sl.old_index : '-') + '</td><td class="mono">' + (sl.new_index != null ? sl.new_index : '-') + '</td><td class="mono">' + hex(sl.old_resolved_target_rva) + '</td><td class="mono">' + hex(sl.new_resolved_target_rva) + '</td><td>' + stBadge + '</td></tr>';
            }).join("");
            return '<div style="margin-bottom:12px"><div class="section-title">' + esc(vd.class_name) + (vd.is_primary ? ' [Primary]' : (' [Secondary ' + esc(vd.base_subobject || '') + ' +' + vd.subobject_offset + ']')) + ' — ' + vd.old_slot_count + ' &rarr; ' + vd.new_slot_count + ' slots</div>' +
              '<table><thead><tr><th>Old Slot</th><th>New Slot</th><th>Old Target</th><th>New Target</th><th>Status</th></tr></thead><tbody>' + rows + '</tbody></table></div>';
          }).join("") + '</div></div>';
      }
    }

    if (DATA.hook_portfolio) {
      const hp = DATA.hook_portfolio;
      html += '<div class="card"><div class="card-header"><span>Hook Portfolio Re-Audit (' + hp.summary.total + ' hooks)</span><span class="mono" style="color:var(--muted)">Safe:' + hp.summary.safe_count + ' · PrologueChanged:' + hp.summary.prologue_changed_count + ' · Shifted:' + hp.summary.vtable_slot_shifted_count + ' · Inlined:' + hp.summary.inlined_count + ' · Unsafe:' + hp.summary.unsafe_count + '</span></div>' +
        '<div class="table-scroll"><table><thead><tr><th>Hook</th><th>Old &rarr; New RVA</th><th>Strategy</th><th>Verdict</th><th>Reasons</th></tr></thead><tbody>' +
        (hp.entries || []).map(e =>
          '<tr><td class="mono">' + esc(e.name) + '</td><td class="mono">' + hex(e.old_rva) + ' &rarr; ' + hex(e.new_rva) + '</td><td class="mono">' + esc(e.effective_strategy || '-') + '</td><td>' + hookRelocBadge(e.verdict) + '</td><td>' + esc((e.reasons || []).join("; ")) + '</td></tr>'
        ).join("") + '</tbody></table></div></div>';
    }

    document.getElementById("panel-reloc").innerHTML = html;
  }

  function renderUnwindTraceTab() {
    if (!DATA.unwind && !DATA.merged_trace) {
      document.getElementById("panel-unwind").innerHTML = '<div class="empty-state">No minidump unwind report or merged dynamic trace attached.</div>';
      return;
    }
    let html = "";

    if (DATA.unwind) {
      const u = DATA.unwind;
      const edgeByCaller = new Map();
      for (const ec of (u.frame_edges || [])) edgeByCaller.set(ec.caller_frame_index, ec);
      html += '<div class="card"><div class="card-header"><span>Win64 Virtual Stack Unwind (Thread ' + u.thread_id + ')</span><span>' +
        (u.graph_path_verified ? '<span class="badge b-safe">CallGraph Verified</span>' : '<span class="badge b-caution">Partial Graph Match</span>') +
        ' <span class="badge b-muted">Stop: ' + esc(u.stop_reason) + '</span></span></div>' +
        '<table><thead><tr><th>#</th><th>RIP VA</th><th>RVA</th><th>Function / RTTI Slot</th><th>Method</th><th>RSP</th><th>Edge Check</th></tr></thead><tbody>' +
        (u.frames || []).map(fr => {
          const ec = edgeByCaller.get(fr.index);
          const rttiNote = fr.rtti_class_slot ? (' <span class="badge b-purple">' + esc(fr.rtti_class_slot.class_name) + '::slot_' + fr.rtti_class_slot.slot_index + '</span>') : '';
          return '<tr><td class="mono">#' + fr.index + '</td><td class="mono">' + hex(fr.rip_va) + '</td><td class="mono">' + hex(fr.rva) + '</td><td>' +
            (fr.func_primary_rva != null ? fnLink(fr.func_primary_rva) : esc(fr.symbol_name || fr.module_name || '-')) + rttiNote +
            '</td><td><span class="badge b-info">' + esc(fr.unwind_method) + '</span></td><td class="mono">' + hex(fr.rsp) + '</td><td>' +
            (ec ? ('<span class="badge ' + (ec.verified ? 'b-safe' : 'b-unsafe') + '">' + esc(ec.match_kind) + '</span>') : '—') + '</td></tr>';
        }).join("") + '</tbody></table></div>';

      html += '<div class="card"><div class="card-header">Rejected Stale Stack Pointers (' + (u.rejected_stale_pointers || []).length + ' rejected of ' + (u.raw_stack_scan_candidates || []).length + ' raw stack candidates)</div>' +
        '<table><thead><tr><th>Stack VA</th><th>Target VA / RVA</th><th>Function</th><th>Preceded By Call</th></tr></thead><tbody>' +
        ((u.rejected_stale_pointers || []).length
          ? u.rejected_stale_pointers.map(sp =>
              '<tr><td class="mono">' + hex(sp.stack_va) + '</td><td class="mono">' + hex(sp.target_va) + ' (' + hex(sp.target_rva) + ')</td><td>' +
              (sp.func_primary_rva != null ? fnLink(sp.func_primary_rva) : esc(sp.symbol_name || '-')) + '</td><td>' + (sp.preceded_by_call ? 'Yes' : 'No') + '</td></tr>'
            ).join("")
          : '<tr><td colspan="4" style="color:var(--muted);text-align:center;padding:16px">No stale return pointers on stack.</td></tr>') +
        '</tbody></table></div>';
    }

    if (DATA.merged_trace) {
      const mt = DATA.merged_trace;
      html += '<div class="card"><div class="card-header"><span>Merged Dynamic Trace — Newly Discovered Edges (' + (mt.newly_discovered_edges || []).length + ')</span><span class="mono" style="color:var(--muted)">Total fused edges: ' + (mt.edges || []).length + ' · Resolved indirect sites: ' + (mt.resolved_indirect_sites || []).length + '</span></div>' +
        '<table><thead><tr><th>Caller</th><th>Site RVA</th><th>Callee</th><th>Hits</th><th>Runtime RTTI Classes</th><th>Notes</th></tr></thead><tbody>' +
        ((mt.newly_discovered_edges || []).length
          ? mt.newly_discovered_edges.map(e =>
              '<tr><td>' + fnLink(e.caller_rva) + '</td><td class="mono">' + hex(e.site_rva) + '</td><td>' + fnLink(e.callee_rva) + '</td><td class="mono">' + e.dynamic_count + '</td><td>' +
              ((e.runtime_rtti_classes || []).map(rc => '<span class="badge b-purple">' + esc(rc.class_name) + (rc.is_primary ? '' : (' +' + rc.subobject_offset)) + '</span>').join("") || '—') +
              '</td><td>' + esc((e.notes || []).join("; ")) + '</td></tr>'
            ).join("")
          : '<tr><td colspan="6" style="color:var(--muted);text-align:center;padding:16px">No DynamicOnly edges recorded.</td></tr>') +
        '</tbody></table></div>';

      if (mt.resolved_indirect_sites && mt.resolved_indirect_sites.length) {
        html += '<div class="card"><div class="card-header">Dynamically Resolved Indirect Call Sites (' + mt.resolved_indirect_sites.length + ')</div>' +
          '<table><thead><tr><th>Caller</th><th>Site RVA</th><th>Static Kind</th><th>Observed Targets &amp; Runtime RTTI</th></tr></thead><tbody>' +
          mt.resolved_indirect_sites.map(site =>
            '<tr><td>' + fnLink(site.caller_rva) + '</td><td class="mono">' + hex(site.site_rva) + '</td><td><span class="badge b-info">' + esc(site.static_indirect_kind || 'Unknown') + '</span></td><td>' +
            (site.observed_targets || []).map(t =>
              '<div>' + fnLink(t.callee_rva) + ' <span class="badge b-teal">' + t.count + 'x ' + esc(t.provenance) + '</span> ' +
              (t.runtime_rtti_classes || []).map(rc => '<span class="badge b-purple">' + esc(rc.class_name) + (rc.base_subobject ? (' [' + esc(rc.base_subobject) + ']') : '') + '</span>').join("") + '</div>'
            ).join("") + '</td></tr>'
          ).join("") + '</tbody></table></div>';
      }
    }

    document.getElementById("panel-unwind").innerHTML = html;
  }

  function renderAddrLibTab() {
    if (!DATA.addrlib_validation && !DATA.contract_report) {
      document.getElementById("panel-addrlib").innerHTML = '<div class="empty-state">No Address Library validation or declarative contract report attached.</div>';
      return;
    }
    const q = state.query.toLowerCase();
    let html = "";

    if (DATA.addrlib_validation) {
      const av = DATA.addrlib_validation;
      const ver = (av.game_version || []).join(".");
      const kindPills = Object.entries(av.kind_counts || {}).map(([k, v]) => '<span class="badge b-info">' + esc(k) + ': ' + v + '</span>').join("");
      const entries = (av.entries || []).filter(e => {
        if (!q) return true;
        const hay = (e.id + " " + hex(e.rva) + " " + e.kind + " " + (e.symbol_name || "") + " " + (e.vtable_class || "")).toLowerCase();
        return hay.includes(q);
      });
      if (state.tab === "addrlib") {
        document.getElementById("search-count").textContent = entries.length + " / " + (av.entries || []).length + " IDs";
      }

      html += '<div class="card"><div class="card-header"><span>Address Library Validation (' + esc(av.format) + ' · ' + esc(av.module_name) + ' v' + esc(ver) + ')</span><span>' +
        (av.error_count === 0 ? '<span class="badge b-safe">VALID (0 errors)</span>' : '<span class="badge b-unsafe">' + av.error_count + ' Errors</span>') +
        ' <span class="badge b-caution">' + av.warning_count + ' Warnings</span> <span class="badge b-muted">' + av.info_count + ' Info</span></span></div>' +
        '<div class="card-body">' + kindPills + '</div>' +
        '<div class="table-scroll"><table><thead><tr><th>ID</th><th>RVA</th><th>Kind</th><th>Section</th><th>Symbol / Class</th></tr></thead><tbody>' +
        entries.map(e =>
          '<tr><td class="mono">' + e.id + '</td><td class="mono">' + hex(e.rva) + '</td><td><span class="badge ' + ((e.kind === 'MidFunction' || e.kind === 'OutOfImage' || e.kind === 'InvalidSection') ? 'b-unsafe' : 'b-safe') + '">' + esc(e.kind) + '</span></td><td class="mono">' + esc(e.section || '-') + '</td><td class="mono">' + esc(e.symbol_name || e.vtable_class || '-') + '</td></tr>'
        ).join("") + '</tbody></table></div></div>';

      if (av.issues && av.issues.length) {
        html += '<div class="card"><div class="card-header">Address Library Issues (' + av.issues.length + ')</div>' +
          '<table><thead><tr><th>Kind</th><th>Detail</th></tr></thead><tbody>' +
          av.issues.map(iss => '<tr><td><span class="badge b-caution">' + esc(iss.kind) + '</span></td><td class="mono">' + esc(JSON.stringify(iss)) + '</td></tr>').join("") +
          '</tbody></table></div>';
      }
    }

    if (DATA.contract_report) {
      const cr = DATA.contract_report;
      html += '<div class="card"><div class="card-header"><span>Declarative Contract Report: ' + esc(cr.manifest_name) + '</span><span>' +
        (cr.passed ? '<span class="badge b-safe">ALL PASSED</span>' : '<span class="badge b-unsafe">REFUSED (' + cr.failed_contracts + ' failed)</span>') +
        ' <span class="badge b-muted">' + cr.passed_checks + '/' + cr.total_checks + ' checks</span></span></div>' +
        '<div class="card-body">' +
        '<div class="section-title">Function Contracts (' + (cr.function_results || []).length + ')</div>' +
        '<table><thead><tr><th>Label</th><th>ID</th><th>Resolved RVA</th><th>Status</th><th>First Refusal</th><th>Checks</th></tr></thead><tbody>' +
        (cr.function_results || []).map(fr =>
          '<tr><td class="mono">' + esc(fr.label) + '</td><td class="mono">' + (fr.id != null ? fr.id : '-') + '</td><td class="mono">' + hex(fr.resolved_rva) + '</td><td>' +
          (fr.passed ? '<span class="badge b-safe">PASS</span>' : '<span class="badge b-unsafe">REFUSED</span>') +
          '</td><td class="mono">' + esc(fr.first_refusal || 'Ok') + '</td><td>' + (fr.checks || []).filter(c => c.passed).length + '/' + (fr.checks || []).length + '</td></tr>'
        ).join("") + '</tbody></table>' +
        '<div class="section-title">Class Contracts (' + (cr.class_results || []).length + ')</div>' +
        '<table><thead><tr><th>Class</th><th>Subobject</th><th>Vtable ID</th><th>Slots</th><th>Status</th><th>First Refusal</th></tr></thead><tbody>' +
        (cr.class_results || []).map(c =>
          '<tr><td class="mono">' + esc(c.class_name) + '</td><td class="mono">+' + c.subobject_offset + '</td><td class="mono">' + (c.vtable_id != null ? c.vtable_id : '-') + '</td><td class="mono">' + (c.slot_count != null ? c.slot_count : '-') + '</td><td>' +
          (c.passed ? '<span class="badge b-safe">PASS</span>' : '<span class="badge b-unsafe">REFUSED</span>') +
          '</td><td class="mono">' + esc(c.first_refusal || 'Ok') + '</td></tr>'
        ).join("") + '</tbody></table></div></div>';
    }

    document.getElementById("panel-addrlib").innerHTML = html;
  }

  function renderActiveTab() {
    document.getElementById("search-count").textContent = "";
    if (state.tab === "functions") renderFunctionsTab();
    else if (state.tab === "rtti") renderRttiTab();
    else if (state.tab === "hooks") renderHookAuditsTab();
    else if (state.tab === "reloc") renderRelocTab();
    else if (state.tab === "unwind") renderUnwindTraceTab();
    else if (state.tab === "addrlib") renderAddrLibTab();
  }

  function switchTab(tab) {
    state.tab = tab;
    document.querySelectorAll(".tab-btn").forEach(btn => {
      btn.classList.toggle("active", btn.getAttribute("data-tab") === tab);
    });
    document.querySelectorAll(".tab-panel").forEach(panel => {
      panel.classList.toggle("active", panel.id === "panel-" + tab);
    });
    renderActiveTab();
  }

  function copyText(text, btn) {
    const done = () => {
      const old = btn.textContent;
      btn.textContent = "Copied!";
      setTimeout(() => { btn.textContent = old; }, 1200);
    };
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done).catch(() => fallbackCopy(text, done));
    } else {
      fallbackCopy(text, done);
    }
  }

  function fallbackCopy(text, cb) {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); } catch (_) {}
    document.body.removeChild(ta);
    cb();
  }

  document.addEventListener("click", ev => {
    const tabBtn = ev.target.closest("[data-tab]");
    if (tabBtn) { switchTab(tabBtn.getAttribute("data-tab")); return; }

    const fnFilter = ev.target.closest("[data-fn-filter]");
    if (fnFilter) { state.fnFilter = fnFilter.getAttribute("data-fn-filter"); renderFunctionsTab(); return; }

    const hookFilter = ev.target.closest("[data-hook-filter]");
    if (hookFilter) { state.hookFilter = hookFilter.getAttribute("data-hook-filter"); renderHookAuditsTab(); return; }

    const relocFilter = ev.target.closest("[data-reloc-filter]");
    if (relocFilter) { state.relocFilter = relocFilter.getAttribute("data-reloc-filter"); renderRelocTab(); return; }

    const selFn = ev.target.closest("[data-select-fn]");
    if (selFn) { state.selectedFn = Number(selFn.getAttribute("data-select-fn")); renderFunctionsTab(); return; }

    const jumpFn = ev.target.closest("[data-jump-fn]");
    if (jumpFn) {
      state.selectedFn = Number(jumpFn.getAttribute("data-jump-fn"));
      switchTab("functions");
      return;
    }

    const jumpHook = ev.target.closest("[data-jump-hook]");
    if (jumpHook) {
      const rva = jumpHook.getAttribute("data-jump-hook");
      state.hookFilter = "all";
      switchTab("hooks");
      const el = document.getElementById("hook-card-" + rva);
      if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
      return;
    }

    const selClass = ev.target.closest("[data-select-class]");
    if (selClass) { state.selectedClass = selClass.getAttribute("data-select-class"); renderRttiTab(); return; }

    const copyBtn = ev.target.closest("[data-copy-target]");
    if (copyBtn) {
      const el = document.getElementById(copyBtn.getAttribute("data-copy-target"));
      if (el) copyText(el.textContent || "", copyBtn);
    }
  });

  document.getElementById("global-search").addEventListener("input", ev => {
    state.query = ev.target.value || "";
    renderActiveTab();
  });

  renderHeaderAndKpis();
  renderActiveTab();
})();
"###;
