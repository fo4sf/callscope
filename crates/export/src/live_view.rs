//! Self-contained, zero-dependency interactive HTML5 live progress dashboard
//! for CallScope mapping, decompilation, and byte-for-byte verification.
//!
//! Operates in two modes:
//! - Live Server Mode (`initial_snapshot_json == None`): fetches `/api/overview`,
//!   `/api/functions`, `/api/feed`, opens `EventSource('/api/events')` with automatic
//!   reconnect + fallback polling, Page Visibility pause/resume, and loads
//!   `/api/function/<rva>` on demand.
//! - Snapshot Mode (`initial_snapshot_json == Some(json)`): embeds sanitized JSON via
//!   [`escape_json_for_html`] for standalone offline viewing without a running server.

use crate::html::{escape_html, escape_json_for_html};

/// Render the self-contained CallScope Live View HTML document.
///
/// Uses `[OFFLINE SNAPSHOT]` when `initial_snapshot_json` is `Some(_)` and
/// `[LOCAL-ONLY]` in live server mode. Contains zero external CDN requests,
/// scripts, stylesheets, or network links.
pub fn render_live_view_html(initial_snapshot_json: Option<&str>, title: &str) -> String {
    let default_badge = if initial_snapshot_json.is_some() {
        "OFFLINE SNAPSHOT"
    } else {
        "LOCAL-ONLY"
    };
    render_live_view_html_with_badge(initial_snapshot_json, title, default_badge)
}

/// Same as [`render_live_view_html`], with a header label that says where the page is served.
pub fn render_live_view_html_with_badge(
    initial_snapshot_json: Option<&str>,
    title: &str,
    badge: &str,
) -> String {
    let safe_title = escape_html(title);
    let is_snapshot = initial_snapshot_json.is_some();
    let (mode_attr, embedded_json) = match initial_snapshot_json {
        Some(raw) => {
            let payload = if raw.trim().is_empty() { "{}" } else { raw };
            ("snapshot", escape_json_for_html(payload))
        }
        None => ("live", String::new()),
    };
    let trimmed_badge = badge.trim();
    let (effective_badge, badge_class) = if is_snapshot {
        let label = if trimmed_badge.is_empty()
            || trimmed_badge == "LOCAL-ONLY"
            || trimmed_badge == "OFFLINE SNAPSHOT"
        {
            "OFFLINE SNAPSHOT"
        } else {
            trimmed_badge
        };
        (label, "badge-snapshot")
    } else if trimmed_badge.starts_with("NETWORK") {
        (trimmed_badge, "badge-network")
    } else {
        let label = if trimmed_badge.is_empty() {
            "LOCAL-ONLY"
        } else {
            trimmed_badge
        };
        (label, "badge-local")
    };

    let body_end = LIVE_BODY_END
        .replacen("{{BADGE_CLASS}}", badge_class, 1)
        .replacen("{{BADGE}}", &escape_html(effective_badge), 1);

    let mut out = String::with_capacity(
        LIVE_STYLE.len() + LIVE_SCRIPT.len() + embedded_json.len() + body_end.len() + 4096,
    );
    out.push_str("<!DOCTYPE html>\n<html lang=\"en\" data-theme=\"dark\">\n<head>\n");
    out.push_str("<meta charset=\"utf-8\">\n");
    out.push_str("<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    out.push_str(
        "<meta http-equiv=\"Content-Security-Policy\" content=\"default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src 'self' data:\">\n",
    );
    out.push_str("<title>CallScope Live View — ");
    out.push_str(&safe_title);
    out.push_str("</title>\n<style>\n");
    out.push_str(LIVE_STYLE);
    out.push_str("\n</style>\n</head>\n<body data-mode=\"");
    out.push_str(mode_attr);
    out.push_str("\">\n");
    out.push_str(LIVE_BODY_START);
    out.push_str(&safe_title);
    out.push_str(&body_end);
    if is_snapshot {
        out.push_str("<script id=\"callscope-snapshot\" type=\"application/json\">");
        out.push_str(&embedded_json);
        out.push_str("</script>\n");
    }
    out.push_str("<script>\n");
    out.push_str(LIVE_SCRIPT);
    out.push_str("\n</script>\n</body>\n</html>\n");
    out
}

const LIVE_BODY_START: &str = r###"<header class="topbar">
  <div class="brand">
    <div class="logo">CS</div>
    <div class="brand-text">
      <div class="title-row">
        <h1 id="hdr-title">"###;

const LIVE_BODY_END: &str = r###"</h1>
        <span class="{{BADGE_CLASS}}">[{{BADGE}}]</span>
        <span class="live-pill" id="conn-pill"><span class="dot"></span><span id="conn-label">Connecting</span></span>
      </div>
      <div class="subtitle" id="hdr-subtitle">Mapping &amp; decompilation progress &middot; Byte-for-byte tracker</div>
    </div>
  </div>
  <div class="header-actions">
    <div class="seg-toggle" role="group" aria-label="Metric toggle">
      <button type="button" class="active" data-metric="count">Functions</button>
      <button type="button" data-metric="bytes">Code Bytes</button>
    </div>
    <button type="button" class="btn" id="btn-safe-summary">Copy Safe Summary</button>
    <button type="button" class="btn" id="btn-theme" title="Toggle light/dark theme">Theme</button>
  </div>
</header>

<section class="status-banners" id="status-banners" aria-live="polite"></section>

<section class="kpi-grid" id="kpi-grid"></section>

<section class="progress-panel">
  <div class="progress-block">
    <div class="progress-head">
      <span class="progress-title">Current status</span>
      <span class="progress-meta" id="meta-decomp-bar"></span>
    </div>
    <div class="seg-bar" id="bar-decomp"></div>
    <div class="legend" id="legend-decomp"></div>
  </div>
  <div class="progress-block">
    <div class="progress-head">
      <span class="progress-title">Mapping Confidence</span>
      <span class="progress-meta" id="meta-map-bar"></span>
    </div>
    <div class="seg-bar" id="bar-map"></div>
    <div class="legend" id="legend-map"></div>
  </div>
</section>

<section class="controls">
  <div class="search-wrap">
    <input id="search-input" type="search" placeholder="Search function name, class, RVA (0x...), cause, or agent..." autocomplete="off" spellcheck="false">
    <button type="button" class="btn btn-sm search-clear" id="btn-clear-search" title="Clear search" hidden>&times;</button>
  </div>
  <div class="pill-row" id="filter-pills">
    <button type="button" class="pill active" data-filter="all">All</button>
    <button type="button" class="pill pill-exact" data-filter="byte_exact_any">Byte-Exact</button>
    <button type="button" class="pill pill-nonexact" data-filter="not_byte_exact">Not Byte-Exact</button>
    <button type="button" class="pill" data-filter="near_miss">Near Miss</button>
    <button type="button" class="pill" data-filter="equiv_nonmatching">Equiv</button>
    <button type="button" class="pill" data-filter="decompiled">Draft</button>
    <button type="button" class="pill" data-filter="asm_output" title="Assembly output logged since reset">ASM output</button>
    <button type="button" class="pill" data-filter="c_output" title="C output logged since reset">C output</button>
    <button type="button" class="pill" data-filter="in_progress">In Progress</button>
    <button type="button" class="pill pill-build" data-filter="st_build_error">Build Error</button>
    <button type="button" class="pill pill-fail" data-filter="st_failed">Tool Failed</button>
    <button type="button" class="pill" data-filter="mapped">Mapped</button>
  </div>
  <div class="active-filters" id="active-filters"></div>
</section>

<main class="layout">
  <section class="main-col">
    <div class="tabs-bar">
      <div class="tabs" role="tablist">
        <button type="button" class="tab active" data-tab="functions">Functions <span class="tab-badge" id="badge-functions">0</span></button>
        <button type="button" class="tab" data-tab="classes">By Class <span class="tab-badge" id="badge-classes">0</span></button>
        <button type="button" class="tab" data-tab="causes">Miss Causes <span class="tab-badge" id="badge-causes">0</span></button>
      </div>
      <div class="pager" id="pager">
        <button type="button" class="btn btn-sm" id="btn-prev">Prev</button>
        <span id="page-info" class="mono">1 / 1</span>
        <button type="button" class="btn btn-sm" id="btn-next">Next</button>
      </div>
    </div>

    <div class="panel active" id="panel-functions">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th data-sort="rva">RVA<span class="sort-ind" aria-hidden="true"></span></th>
              <th data-sort="name">Function<span class="sort-ind" aria-hidden="true"></span></th>
              <th data-sort="class">Class<span class="sort-ind" aria-hidden="true"></span></th>
              <th data-sort="map">Map<span class="sort-ind" aria-hidden="true"></span></th>
              <th data-sort="status">Status<span class="sort-ind" aria-hidden="true"></span></th>
              <th title="Outputs logged since reset">Output</th>
              <th data-sort="byte_match">Byte-Exact?<span class="sort-ind" aria-hidden="true"></span></th>
              <th data-sort="size" class="num">Size<span class="sort-ind" aria-hidden="true"></span></th>
              <th data-sort="diff" class="num">Diff<span class="sort-ind" aria-hidden="true"></span></th>
              <th data-sort="cause">Cause / Agent<span class="sort-ind" aria-hidden="true"></span></th>
            </tr>
          </thead>
          <tbody id="tbody-functions"></tbody>
        </table>
      </div>
    </div>

    <div class="panel" id="panel-classes">
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>Class</th>
              <th class="num">Total</th>
              <th class="num">Byte-Exact</th>
              <th class="num">Not Exact</th>
              <th class="num">Draft</th>
              <th class="num">Disassembled</th>
              <th class="num" title="Assembly output logged since reset">ASM output</th>
              <th class="num" title="C output logged since reset">C output</th>
              <th class="num">Tool Failed</th>
              <th class="num">Mapped</th>
              <th>Completion</th>
            </tr>
          </thead>
          <tbody id="tbody-classes"></tbody>
        </table>
      </div>
    </div>

    <div class="panel" id="panel-causes">
      <div id="causes-list" class="causes-list"></div>
    </div>
  </section>

  <aside class="feed-col">
    <div class="feed-head">
      <h2>Live Finishing Feed</h2>
      <span class="mono muted" id="feed-count">0 events</span>
    </div>
    <div class="feed-list" id="feed-list"></div>
  </aside>
</main>

<div class="drawer-backdrop" id="drawer-backdrop"></div>
<aside class="drawer" id="drawer" aria-hidden="true">
  <div class="drawer-head">
    <div>
      <div class="mono muted" id="drw-rva">0x0</div>
      <h2 id="drw-name">Function</h2>
    </div>
    <button type="button" class="btn btn-sm" id="drw-close">Close</button>
  </div>
  <div class="drawer-body" id="drw-body"></div>
</aside>

<div class="toast" id="toast"></div>
"###;

const LIVE_STYLE: &str = r###":root {
  --bg: #0b1120;
  --surface: #111827;
  --surface-2: #172033;
  --surface-3: #1e293b;
  --border: #273549;
  --text: #e2e8f0;
  --muted: #94a3b8;
  --accent: #38bdf8;
  --exact: #22c55e;
  --exact-asm: #14b8a6;
  --near: #f59e0b;
  --equiv: #a78bfa;
  --decomp: #38bdf8;
  --asm: #e879f9;
  --working: #eab308;
  --fail: #ef4444;
  --build: #f97316;
  --unstarted: #475569;
  --conf-ok: #22c55e;
  --conf-carry: #38bdf8;
  --conf-ai: #f59e0b;
}
html[data-theme="light"] {
  --bg: #f1f5f9;
  --surface: #ffffff;
  --surface-2: #f8fafc;
  --surface-3: #e2e8f0;
  --border: #cbd5e1;
  --text: #0f172a;
  --muted: #475569;
  --accent: #0284c7;
  --exact: #16a34a;
  --exact-asm: #0d9488;
  --near: #d97706;
  --equiv: #7c3aed;
  --decomp: #0284c7;
  --asm: #a21caf;
  --working: #ca8a04;
  --fail: #dc2626;
  --build: #ea580c;
  --unstarted: #94a3b8;
}
* { box-sizing: border-box; }
body {
  margin: 0;
  background: var(--bg);
  color: var(--text);
  font: 13px/1.45 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
}
.mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-variant-numeric: tabular-nums; }
.muted { color: var(--muted); }
.num { text-align: right; font-variant-numeric: tabular-nums; }
.topbar {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
  gap: 12px; padding: 12px 18px;
  background: var(--surface); border-bottom: 1px solid var(--border);
  position: sticky; top: 0; z-index: 20;
}
.brand { display: flex; align-items: center; gap: 12px; min-width: 0; }
.logo {
  width: 34px; height: 34px; border-radius: 8px;
  display: grid; place-items: center; font-weight: 800; font-size: 13px;
  background: linear-gradient(135deg, var(--accent), var(--exact-asm)); color: #fff; flex: none;
}
.brand-text { min-width: 0; }
.title-row { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
h1 { margin: 0; font-size: 15px; font-weight: 700; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
h2 { margin: 0; font-size: 13px; font-weight: 700; }
.subtitle { font-size: 12px; color: var(--muted); margin-top: 2px; }
.badge-local {
  font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 999px;
  background: rgba(245,158,11,0.14); color: var(--near); border: 1px solid rgba(245,158,11,0.35);
}
.badge-snapshot {
  font-size: 11px; font-weight: 600; padding: 2px 7px; border-radius: 999px;
  background: rgba(56,189,248,0.14); color: var(--accent); border: 1px solid rgba(56,189,248,0.4);
}
.badge-network {
  font-size: 11px; font-weight: 700; padding: 2px 8px; border-radius: 999px;
  background: rgba(239,68,68,0.18); color: var(--fail); border: 1px solid rgba(239,68,68,0.55);
}
.live-pill {
  display: inline-flex; align-items: center; gap: 6px;
  font-size: 11px; font-weight: 600; padding: 2px 8px; border-radius: 999px;
  background: var(--surface-3); color: var(--muted); border: 1px solid var(--border);
}
.live-pill.connected { color: var(--exact); border-color: rgba(34,197,94,0.4); }
.live-pill.snapshot { color: var(--accent); border-color: rgba(56,189,248,0.4); }
.live-pill .dot { width: 7px; height: 7px; border-radius: 50%; background: currentColor; }
.live-pill.connected .dot { animation: pulse 1.8s infinite; }
@keyframes pulse { 0%, 100% { opacity: 1; } 50% { opacity: 0.35; } }
.header-actions { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; }
.seg-toggle { display: inline-flex; border: 1px solid var(--border); border-radius: 7px; overflow: hidden; }
.seg-toggle button {
  background: var(--surface-2); color: var(--muted); border: 0; padding: 5px 10px;
  font-size: 12px; cursor: pointer;
}
.seg-toggle button.active { background: var(--accent); color: #fff; font-weight: 600; }
.btn {
  background: var(--surface-2); color: var(--text); border: 1px solid var(--border);
  border-radius: 7px; padding: 5px 10px; font-size: 12px; cursor: pointer;
}
.btn:hover { background: var(--surface-3); }
.btn:disabled { opacity: 0.45; cursor: not-allowed; }
.btn-sm { padding: 3px 8px; font-size: 11px; }
.status-banners {
  display: flex; flex-direction: column; gap: 6px; padding: 10px 18px 0;
}
.status-banners:empty { display: none; padding: 0; }
.banner {
  border-radius: 8px; padding: 7px 12px; font-size: 12px; border: 1px solid var(--border);
  background: var(--surface-2); color: var(--text);
}
.banner-info { border-color: rgba(56,189,248,0.4); background: rgba(56,189,248,0.1); }
.banner-warn { border-color: rgba(245,158,11,0.45); background: rgba(245,158,11,0.12); color: var(--near); }
.banner-error { border-color: rgba(239,68,68,0.5); background: rgba(239,68,68,0.14); color: var(--fail); }
.kpi-grid {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
  gap: 10px; padding: 14px 18px 8px;
}
.kpi {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px;
  padding: 10px 12px; min-width: 0;
}
.kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
.kpi-val { font-size: 20px; font-weight: 700; margin-top: 2px; font-variant-numeric: tabular-nums; }
.kpi-sub { font-size: 11px; color: var(--muted); margin-top: 2px; }
.progress-panel {
  display: grid; grid-template-columns: repeat(auto-fit, minmax(300px, 1fr));
  gap: 12px; padding: 6px 18px 10px;
}
.progress-block {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px; padding: 10px 12px;
}
.progress-head { display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 6px; gap: 8px; }
.progress-title { font-weight: 600; font-size: 12px; }
.progress-meta { font-size: 11px; color: var(--muted); font-variant-numeric: tabular-nums; }
.seg-bar { display: flex; height: 14px; border-radius: 7px; overflow: hidden; background: var(--surface-3); gap: 1px; }
.seg-bar button { border: 0; padding: 0; cursor: pointer; height: 100%; min-width: 3px; }
.seg-bar button:hover { filter: brightness(1.15); }
.legend { display: flex; flex-wrap: wrap; gap: 8px 12px; margin-top: 7px; font-size: 11px; color: var(--muted); }
.legend-item { display: inline-flex; align-items: center; gap: 5px; cursor: pointer; }
.legend-item:hover { color: var(--text); }
.swatch { width: 8px; height: 8px; border-radius: 2px; display: inline-block; }
.controls {
  display: flex; flex-wrap: wrap; align-items: center; gap: 10px;
  padding: 6px 18px 12px;
}
.search-wrap {
  display: flex; align-items: center; gap: 6px; flex: 1 1 240px; min-width: 180px;
}
#search-input {
  flex: 1 1 auto; min-width: 0; background: var(--surface); color: var(--text);
  border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; font-size: 12px;
}
.search-clear[hidden] { display: none; }
.pill-row { display: flex; flex-wrap: wrap; gap: 6px; }
.pill {
  background: var(--surface); color: var(--muted); border: 1px solid var(--border);
  border-radius: 999px; padding: 4px 10px; font-size: 11px; cursor: pointer; font-weight: 600;
}
.pill:hover { color: var(--text); }
.pill.active { background: var(--accent); color: #fff; border-color: var(--accent); }
.pill-exact.active { background: var(--exact); border-color: var(--exact); }
.pill-nonexact.active { background: var(--near); border-color: var(--near); }
.pill-build.active { background: var(--build); border-color: var(--build); }
.pill-fail.active { background: var(--fail); border-color: var(--fail); }
.active-filters {
  display: flex; flex-wrap: wrap; align-items: center; gap: 6px; width: 100%;
}
.active-filters:empty { display: none; }
.filter-chip {
  display: inline-flex; align-items: center; gap: 6px;
  font-size: 11px; font-weight: 600; padding: 3px 8px; border-radius: 999px;
  background: rgba(56,189,248,0.14); color: var(--accent); border: 1px solid rgba(56,189,248,0.4);
}
.filter-chip button {
  border: 0; background: transparent; color: inherit; cursor: pointer;
  padding: 0 2px; font-size: 13px; line-height: 1; font-weight: 700;
}
.filter-chip button:hover { opacity: 0.75; }
.layout {
  display: grid; grid-template-columns: minmax(0, 1fr) 330px;
  gap: 12px; padding: 0 18px 20px; align-items: start;
}
@media (max-width: 980px) {
  .layout { grid-template-columns: 1fr; }
}
.main-col, .feed-col {
  background: var(--surface); border: 1px solid var(--border); border-radius: 10px; overflow: hidden; min-width: 0;
}
.tabs-bar {
  display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center;
  gap: 8px; padding: 8px 10px; border-bottom: 1px solid var(--border); background: var(--surface-2);
}
.tabs { display: flex; gap: 4px; overflow-x: auto; }
.tab {
  background: transparent; color: var(--muted); border: 1px solid transparent; border-radius: 7px;
  padding: 5px 10px; font-size: 12px; font-weight: 600; cursor: pointer; white-space: nowrap;
}
.tab.active { background: var(--surface); color: var(--text); border-color: var(--border); }
.tab-badge { font-size: 11px; padding: 1px 6px; border-radius: 999px; background: var(--surface-3); margin-left: 4px; }
.pager { display: flex; align-items: center; gap: 6px; font-size: 12px; }
.panel { display: none; }
.panel.active { display: block; }
.table-wrap { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-size: 12px; }
thead th {
  text-align: left; padding: 8px 10px; font-size: 11px; color: var(--muted);
  border-bottom: 1px solid var(--border); background: var(--surface-2);
  cursor: pointer; user-select: none; white-space: nowrap;
}
thead th:hover { color: var(--text); }
thead th.sorted { color: var(--accent); }
.sort-ind { margin-left: 4px; font-size: 10px; }
tbody tr { border-bottom: 1px solid var(--border); cursor: pointer; }
tbody tr:hover { background: var(--surface-2); }
tbody tr.row-selected, .cause-row.row-selected { background: rgba(56,189,248,0.12); }
tbody tr.flash { animation: rowflash 1.6s ease-out; }
@keyframes rowflash { 0% { background: rgba(34,197,94,0.28); } 100% { background: transparent; } }
tbody td { padding: 7px 10px; vertical-align: middle; max-width: 280px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.tag {
  display: inline-block; font-size: 11px; font-weight: 600; padding: 1px 7px; border-radius: 999px;
  border: 1px solid transparent; white-space: nowrap;
}
.st-byte_exact { color: var(--exact); background: rgba(34,197,94,0.14); border-color: rgba(34,197,94,0.35); }
.st-byte_exact_asm { color: var(--exact-asm); background: rgba(20,184,166,0.14); border-color: rgba(20,184,166,0.35); }
.st-near_miss { color: var(--near); background: rgba(245,158,11,0.14); border-color: rgba(245,158,11,0.35); }
.st-equiv_nonmatching { color: var(--equiv); background: rgba(167,139,250,0.14); border-color: rgba(167,139,250,0.35); }
.st-decompiled { color: var(--decomp); background: rgba(56,189,248,0.14); border-color: rgba(56,189,248,0.35); }
.st-disassembled { color: var(--asm); background: rgba(217,70,239,0.14); border-color: rgba(217,70,239,0.35); }
.st-in_progress { color: var(--working); background: rgba(234,179,8,0.14); border-color: rgba(234,179,8,0.35); }
.st-build_error { color: var(--build); background: rgba(249,115,22,0.14); border-color: rgba(249,115,22,0.35); }
.st-failed { color: var(--fail); background: rgba(239,68,68,0.14); border-color: rgba(239,68,68,0.35); }
.st-unstarted { color: var(--muted); background: var(--surface-3); border-color: var(--border); }
.bm-yes { color: var(--exact); font-weight: 700; }
.bm-no { color: var(--fail); font-weight: 700; }
.bm-na { color: var(--muted); }
.conf-confirmed { color: var(--conf-ok); }
.conf-carried_over { color: var(--conf-carry); }
.conf-ai_guess { color: var(--conf-ai); }
.mini-bar { display: flex; width: 110px; height: 8px; border-radius: 4px; overflow: hidden; background: var(--surface-3); }
.causes-list { padding: 12px; display: flex; flex-direction: column; gap: 8px; }
.cause-row { display: grid; grid-template-columns: 150px minmax(0, 1fr) 56px; gap: 10px; align-items: center; padding: 3px 6px; border-radius: 6px; }
.cause-track { height: 10px; border-radius: 5px; background: var(--surface-3); overflow: hidden; }
.cause-fill { height: 100%; background: var(--near); border-radius: 5px; }
.feed-head {
  display: flex; justify-content: space-between; align-items: center;
  padding: 10px 12px; border-bottom: 1px solid var(--border); background: var(--surface-2);
}
.feed-list { max-height: 640px; overflow-y: auto; }
.feed-item {
  padding: 9px 12px; border-bottom: 1px solid var(--border); cursor: pointer;
}
.feed-item:hover { background: var(--surface-2); }
.feed-item.flash { animation: rowflash 1.6s ease-out; }
.feed-top { display: flex; justify-content: space-between; gap: 6px; align-items: center; }
.feed-name { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.feed-meta { font-size: 11px; color: var(--muted); margin-top: 3px; display: flex; flex-wrap: wrap; gap: 6px; }
.empty { padding: 24px; text-align: center; color: var(--muted); }
.drawer-backdrop {
  position: fixed; inset: 0; background: rgba(0,0,0,0.45); display: none; z-index: 40;
}
.drawer-backdrop.open { display: block; }
.drawer {
  position: fixed; top: 0; right: 0; width: min(500px, 100vw); height: 100vh;
  background: var(--surface); border-left: 1px solid var(--border);
  transform: translateX(100%); transition: transform 0.18s ease;
  z-index: 50; display: flex; flex-direction: column;
}
.drawer.open { transform: translateX(0); }
.drawer-head {
  display: flex; justify-content: space-between; align-items: flex-start; gap: 10px;
  padding: 14px 16px; border-bottom: 1px solid var(--border); background: var(--surface-2);
}
.drawer-body { padding: 14px 16px; overflow-y: auto; display: flex; flex-direction: column; gap: 14px; }
.drawer-notice {
  background: rgba(56,189,248,0.1); border: 1px solid rgba(56,189,248,0.35);
  color: var(--text); border-radius: 8px; padding: 8px 10px; font-size: 12px;
}
.kv-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: 8px; }
.kv { background: var(--surface-2); border: 1px solid var(--border); border-radius: 8px; padding: 7px 10px; }
.kv .k { font-size: 11px; color: var(--muted); }
.kv .v { font-weight: 600; margin-top: 2px; word-break: break-word; }
.section-box { border: 1px solid var(--border); border-radius: 8px; overflow: hidden; }
.section-box h3 {
  margin: 0; padding: 7px 10px; font-size: 12px; background: var(--surface-2);
  border-bottom: 1px solid var(--border);
}
.timeline-item, .edge-item, .note-item {
  padding: 7px 10px; border-bottom: 1px solid var(--border); font-size: 12px;
}
.timeline-item:last-child, .edge-item:last-child, .note-item:last-child { border-bottom: 0; }
.edge-item { display: flex; justify-content: space-between; gap: 8px; cursor: pointer; }
.edge-item:hover { background: var(--surface-2); }
.toast {
  position: fixed; bottom: 16px; right: 16px; padding: 8px 14px; border-radius: 8px;
  background: var(--surface-3); color: var(--text); border: 1px solid var(--border);
  font-size: 12px; opacity: 0; pointer-events: none; transition: opacity 0.2s; z-index: 60;
}
.toast.show { opacity: 1; }
"###;

const LIVE_SCRIPT: &str = r###"(function () {
  const MODE = document.body.dataset.mode || "live";
  const STATUS_META = [
    ["byte_exact", "Byte-Exact", "var(--exact)"],
    ["byte_exact_asm", "Byte-Exact (asm/goto)", "var(--exact-asm)"],
    ["equiv_nonmatching", "Equiv (diff bytes)", "var(--equiv)"],
    ["near_miss", "Near Miss", "var(--near)"],
    ["decompiled", "Draft", "var(--decomp)"],
    ["disassembled", "Disassembled", "var(--asm)"],
    ["in_progress", "In Progress", "var(--working)"],
    ["build_error", "Build Error", "var(--build)"],
    ["failed", "Failed", "var(--fail)"],
    ["unstarted", "Unstarted", "var(--unstarted)"]
  ];
  const MAP_META = [
    ["confirmed", "Confirmed", "var(--conf-ok)"],
    ["carried_over", "Carried Over", "var(--conf-carry)"],
    ["ai_guess", "AI Guess", "var(--conf-ai)"],
    ["unmapped", "Unmapped", "var(--unstarted)"]
  ];
  const STATUS_LABEL = Object.create(null);
  for (const [k, l] of STATUS_META) STATUS_LABEL[k] = l;
  const MAP_LABEL = Object.create(null);
  for (const [k, l] of MAP_META) MAP_LABEL[k] = l;

  const SEG_TO_PILL = Object.assign(Object.create(null), {
    st_near_miss: "near_miss",
    st_equiv_nonmatching: "equiv_nonmatching",
    st_decompiled: "decompiled",
    st_in_progress: "in_progress",
    st_build_error: "st_build_error",
    st_failed: "st_failed"
  });
  const PILL_FILTERS = new Set([
    "all", "byte_exact_any", "not_byte_exact", "near_miss", "equiv_nonmatching",
    "decompiled", "asm_output", "c_output", "in_progress", "st_build_error", "st_failed", "mapped"
  ]);

  const state = {
    metric: "count",
    filter: "all",
    search: "",
    classFilter: "",
    causeFilter: "",
    tab: "functions",
    sortKey: "rva",
    sortDir: "asc",
    page: 1,
    pageSize: 50,
    overview: null,
    functions: [],
    totalRows: 0,
    feed: [],
    flashed: new Set(),
    snapshot: null,
    snapshotByRva: new Map(),
    revision: -1,
    sse: null,
    pollTimer: null,
    pollInFlight: false,
    fnReqSeq: 0,
    fnAbort: null,
    drawerReqSeq: 0,
    drawerAbort: null,
    drawerOpen: false,
    ovReqSeq: 0,
    ovAbort: null,
    feedReqSeq: 0,
    feedAbort: null
  };

  function el(id) { return document.getElementById(id); }
  function own(obj, key) { return Object.prototype.hasOwnProperty.call(obj, key); }
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, c => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", "\"": "&quot;", "'": "&#39;"
    }[c]));
  }
  function safeToken(s) {
    return String(s == null ? "" : s).replace(/[^a-zA-Z0-9_-]/g, "");
  }
  function fmtNum(n) { return Number(n || 0).toLocaleString(); }
  function fmtSafeInt(v) {
    const n = Number(v);
    return Number.isFinite(n) ? esc(n.toLocaleString()) : esc(v);
  }
  function fmtBytes(b) {
    const n = Number(b || 0);
    if (n >= 1048576) return (n / 1048576).toFixed(2) + " MiB";
    if (n >= 1024) return (n / 1024).toFixed(1) + " KiB";
    return n + " B";
  }
  function isByteExactStatus(st) {
    return st === "byte_exact" || st === "byte_exact_asm";
  }
  function isNotByteExactStatus(st) {
    return st === "near_miss" || st === "equiv_nonmatching" || st === "build_error";
  }
  function outputLabel(row) {
    return [row.has_disassembly && "ASM", row.has_c_output && "C"].filter(Boolean).join(" + ") || "—";
  }
  function byteMatchRank(row) {
    if (isByteExactStatus(row.status)) return 2;
    if (isNotByteExactStatus(row.status)) return 1;
    return 0;
  }
  function toast(msg) {
    const t = el("toast");
    t.textContent = msg;
    t.classList.add("show");
    clearTimeout(toast._tm);
    toast._tm = setTimeout(() => t.classList.remove("show"), 2600);
  }
  async function copyText(text) {
    if (navigator.clipboard && typeof navigator.clipboard.writeText === "function") {
      try {
        await navigator.clipboard.writeText(text);
        return;
      } catch (_) {}
    }
    const box = document.createElement("textarea");
    box.value = text;
    box.setAttribute("readonly", "");
    box.style.position = "fixed";
    box.style.top = "0";
    box.style.left = "-9999px";
    box.style.opacity = "0";
    document.body.appendChild(box);
    box.select();
    let ok = false;
    try {
      ok = document.execCommand("copy");
    } finally {
      box.remove();
    }
    if (!ok) throw new Error("the browser refused");
  }
  function setConn(kind, text) {
    const pill = el("conn-pill");
    pill.className = "live-pill" + (kind ? " " + kind : "");
    el("conn-label").textContent = text;
  }
  function byteMatchCell(st) {
    if (isByteExactStatus(st)) return '<span class="bm-yes">YES</span>';
    if (isNotByteExactStatus(st)) return '<span class="bm-no">NO</span>';
    return '<span class="bm-na">—</span>';
  }
  function statusTag(st) {
    const key = String(st == null ? "" : st);
    const lbl = own(STATUS_LABEL, key) ? STATUS_LABEL[key] : key;
    return `<span class="tag st-${safeToken(key)}">${esc(lbl)}</span>`;
  }
  function filterDisplayName(f) {
    if (f.startsWith("st_")) {
      const k = f.slice(3);
      return own(STATUS_LABEL, k) ? STATUS_LABEL[k] : k;
    }
    if (f.startsWith("conf_")) {
      const k = f.slice(5);
      return "Map: " + (own(MAP_LABEL, k) ? MAP_LABEL[k] : k);
    }
    if (f === "failed_any") return "Failed / Build";
    return f;
  }
  function makeAbort(slot) {
    if (state[slot]) {
      try { state[slot].abort(); } catch (_) {}
      state[slot] = null;
    }
    if (typeof AbortController === "undefined") return undefined;
    const ctrl = new AbortController();
    state[slot] = ctrl;
    return ctrl.signal;
  }
  function isAbortErr(e) {
    return Boolean(e && e.name === "AbortError");
  }
  // Match handle_api_functions, including Rust's ASCII-only case conversion.
  function asciiLower(s) {
    return s.replace(/[A-Z]/g, c => c.toLowerCase());
  }
  function matchesFilter(row) {
    const f = state.filter;
    if (f === "byte_exact_any" && !isByteExactStatus(row.status)) return false;
    if (f === "not_byte_exact" && !isNotByteExactStatus(row.status)) return false;
    if (f === "near_miss" && row.status !== "near_miss") return false;
    if (f === "equiv_nonmatching" && row.status !== "equiv_nonmatching") return false;
    if (f === "decompiled" && row.status !== "decompiled") return false;
    if (f === "disassembled" && row.status !== "disassembled") return false;
    if (f === "asm_output" && !row.has_disassembly) return false;
    if (f === "c_output" && !row.has_c_output) return false;
    if (f === "in_progress" && row.status !== "in_progress") return false;
    if (f === "build_error" && row.status !== "build_error") return false;
    if (f === "failed" && row.status !== "failed") return false;
    if (f === "failed_any" && row.status !== "failed" && row.status !== "build_error") return false;
    if (f === "mapped" && !row.map_confidence) return false;
    if (f === "conf_confirmed" && row.map_confidence !== "confirmed") return false;
    if (f === "conf_carried_over" && row.map_confidence !== "carried_over") return false;
    if (f === "conf_ai_guess" && row.map_confidence !== "ai_guess") return false;
    if (f === "conf_unmapped" && row.map_confidence) return false;
    if (f.startsWith("st_") && row.status !== f.slice(3)) return false;
    const cls = state.classFilter.trim();
    if (cls && (row.class_name ?? "(no class)") !== cls) return false;
    const cause = state.causeFilter.trim();
    if (cause && (row.diff_cause !== cause ||
                  !(isNotByteExactStatus(row.status) || row.status === "failed"))) return false;
    if (state.search) {
      const q = asciiLower(state.search.trim());
      const fields = [row.rva_hex, row.name, row.class_name, row.diff_cause, row.agent, row.status];
      if (!fields.some(s => s != null && asciiLower(s).includes(q))) return false;
    }
    return true;
  }

  function cmpStr(a, b) {
    // Rust strings sort by UTF-8 bytes, which order Unicode scalar values.
    if (a === b) return 0;
    for (let i = 0; i < a.length && i < b.length; i++) {
      const diff = a.codePointAt(i) - b.codePointAt(i);
      if (diff) return diff;
    }
    return a.length - b.length;
  }
  function cmpOptStr(a, b) {
    const ha = a != null;
    const hb = b != null;
    if (!ha && !hb) return 0;
    if (!ha) return -1;
    if (!hb) return 1;
    return cmpStr(a, b);
  }
  function compareSnapshotRows(a, b) {
    const dir = state.sortDir === "desc" ? -1 : 1;
    const k = state.sortKey;
    let ord = 0;
    if (k === "rva") ord = (a.rva || 0) - (b.rva || 0);
    else if (k === "name") ord = cmpStr(asciiLower(a.name), asciiLower(b.name));
    else if (k === "class") ord = cmpOptStr(a.class_name, b.class_name);
    else if (k === "map") ord = cmpOptStr(a.map_confidence, b.map_confidence);
    else if (k === "status") ord = cmpStr(a.status, b.status);
    else if (k === "byte_match") ord = byteMatchRank(a) - byteMatchRank(b);
    else if (k === "size") ord = (a.size_bytes || 0) - (b.size_bytes || 0);
    else if (k === "diff") ord = (a.diff_insns ?? a.diff_bytes ?? 0) - (b.diff_insns ?? b.diff_bytes ?? 0);
    else if (k === "cause") ord = cmpOptStr(a.diff_cause, b.diff_cause);
    else ord = (a.rva || 0) - (b.rva || 0);
    if (ord !== 0) return ord * dir;
    return (a.rva || 0) - (b.rva || 0);
  }

  function syncSortHeaders() {
    document.querySelectorAll("thead th[data-sort]").forEach(th => {
      const active = th.dataset.sort === state.sortKey;
      th.classList.toggle("sorted", active);
      const ind = th.querySelector(".sort-ind");
      if (ind) ind.textContent = active ? (state.sortDir === "desc" ? "▼" : "▲") : "";
    });
  }

  function syncFilterPills() {
    document.querySelectorAll("#filter-pills .pill").forEach(b => {
      b.classList.toggle("active", b.dataset.filter === state.filter);
    });
  }

  function renderActiveFilters() {
    const box = el("active-filters");
    if (!box) return;
    const chips = [];
    if (state.filter !== "all" && !PILL_FILTERS.has(state.filter)) {
      chips.push(`<span class="filter-chip" data-chip="filter">Filter: ${esc(filterDisplayName(state.filter))} <button type="button" data-clear-filter="filter" aria-label="Remove status filter">&times;</button></span>`);
    }
    if (state.classFilter) {
      chips.push(`<span class="filter-chip" data-chip="class">Class: ${esc(state.classFilter)} <button type="button" data-clear-filter="class" aria-label="Remove class filter">&times;</button></span>`);
    }
    if (state.causeFilter) {
      chips.push(`<span class="filter-chip" data-chip="cause">Cause: ${esc(state.causeFilter)} <button type="button" data-clear-filter="cause" aria-label="Remove cause filter">&times;</button></span>`);
    }
    box.innerHTML = chips.join("");
    box.querySelectorAll("[data-clear-filter]").forEach(btn => {
      btn.onclick = () => {
        const kind = btn.dataset.clearFilter;
        if (kind === "filter") {
          state.filter = "all";
          syncFilterPills();
        } else if (kind === "class") {
          state.classFilter = "";
        } else if (kind === "cause") {
          state.causeFilter = "";
        }
        state.page = 1;
        renderActiveFilters();
        if (state.overview) renderOverview();
        loadFunctions();
      };
    });
  }

  function renderBanners() {
    const box = el("status-banners");
    if (!box) return;
    const ov = state.overview || {};
    const items = [];
    if (Array.isArray(ov.source_errors) && ov.source_errors.length) {
      for (const err of ov.source_errors) {
        items.push(`<div class="banner banner-error">${esc(err)}</div>`);
      }
    }
    if (Array.isArray(ov.waiting_for) && ov.waiting_for.length) {
      items.push(`<div class="banner banner-warn">Waiting for: ${esc(ov.waiting_for.join(", "))}</div>`);
    }
    if (MODE === "snapshot" && state.snapshot && Number(state.snapshot.omitted_unstarted) > 0) {
      const n = Number(state.snapshot.omitted_unstarted);
      items.push(`<div class="banner banner-info">Snapshot omits ${esc(fmtNum(n))} unstarted functions from the table (totals above include all functions). Re-run with --snapshot-include-unstarted to embed every row.</div>`);
    }
    box.innerHTML = items.join("");
  }

  function renderOverview() {
    renderBanners();
    const ov = state.overview;
    if (!ov) return;
    const isBytes = state.metric === "bytes";
    const sc = ov.status_counts || {};
    const sb = ov.status_bytes || {};
    const mc = ov.map_counts || {};
    const mb = ov.map_bytes || {};
    const dSrc = isBytes ? sb : sc;
    const mSrc = isBytes ? mb : mc;

    const total = isBytes ? (ov.total_bytes || 0) : (ov.total_functions || 0);
    const exact = (dSrc.byte_exact || 0) + (dSrc.byte_exact_asm || 0);
    const nonexact = (dSrc.near_miss || 0) + (dSrc.equiv_nonmatching || 0) + (dSrc.build_error || 0);
    const failed = dSrc.failed || 0;
    const decomp = dSrc.decompiled || 0;
    const working = dSrc.in_progress || 0;
    const checked = exact + nonexact;
    const withSource = isBytes ? (ov.with_source_bytes || 0) : (ov.with_source || 0);
    const asmOutput = isBytes ? ov.with_disassembly_bytes : ov.with_disassembly;
    const cOutput = isBytes ? ov.with_c_output_bytes : ov.with_c_output;
    const exactPct = checked > 0 ? ((exact / checked) * 100).toFixed(1) + "%" : "—";
    const nonexactPct = checked > 0 ? ((nonexact / checked) * 100).toFixed(1) + "%" : "—";
    const mapped = (mSrc.confirmed || 0) + (mSrc.carried_over || 0) + (mSrc.ai_guess || 0);
    const pctOf = (v) => total > 0 ? ((v / total) * 100).toFixed(1) + "% of total" : "0%";
    const valFmt = isBytes ? fmtBytes : fmtNum;

    const noMapLoaded = ov.map_loaded === false && !ov.map_configured;
    const mapWaiting = ov.map_loaded === false && Boolean(ov.map_configured);
    const mapKpiVal = noMapLoaded ? "—" : valFmt(mapped);
    const mapKpiSub = noMapLoaded
      ? "no map loaded"
      : (mapWaiting
          ? "waiting for map"
          : pctOf(mapped) + ` (${valFmt(mSrc.confirmed || 0)} confirmed)`);

    el("hdr-subtitle").textContent = [
      ov.binary_name || "Live Progress",
      ov.image_base_hex ? ("ImageBase " + ov.image_base_hex) : "",
      "rev " + (ov.revision || 0),
      ov.total_events ? (fmtNum(ov.total_events) + " events") : "no events yet"
    ].filter(Boolean).join(" · ");

    el("kpi-grid").innerHTML = [
      ["Total", valFmt(total), isBytes ? fmtNum(ov.total_functions) + " funcs" : fmtBytes(ov.total_bytes), ""],
      ["ASM output", asmOutput == null ? "—" : valFmt(asmOutput), asmOutput == null ? "unavailable" : pctOf(asmOutput), "color:var(--asm)"],
      ["C output", cOutput == null ? "—" : valFmt(cOutput), cOutput == null ? "unavailable" : pctOf(cOutput), "color:var(--decomp)"],
      ["Compared", valFmt(checked), pctOf(checked), "color:var(--accent)"],
      ["Byte-Exact", valFmt(exact), checked > 0 ? exactPct + " of compared" : "—", "color:var(--exact)"],
      ["Not Byte-Exact", valFmt(nonexact), checked > 0 ? nonexactPct + " of compared" : "—", "color:var(--near)"],
      ["Drafts Not Compared", valFmt(decomp), pctOf(decomp), "color:var(--decomp)"],
      ["Tool Failed", valFmt(failed), pctOf(failed), "color:var(--fail)"],
      ["In Progress", valFmt(working), pctOf(working), "color:var(--working)"],
      ["Mapped Names", mapKpiVal, mapKpiSub, "color:var(--accent)"]
    ].map(([l, v, s, st]) => `<div class="kpi"><div class="kpi-label">${esc(l)}</div><div class="kpi-val" style="${st}">${esc(v)}</div><div class="kpi-sub">${esc(s)}</div></div>`).join("");

    el("meta-decomp-bar").textContent = `${valFmt(withSource)} with source · ASM and C outputs since reset can overlap`;
    el("bar-decomp").innerHTML = STATUS_META.map(([k, l, c]) => {
      const v = dSrc[k] || 0;
      if (!v || !total) return "";
      const w = (v / total) * 100;
      return `<button type="button" style="width:${w.toFixed(3)}%;background:${c}" title="${esc(l)}: ${esc(valFmt(v))}" data-seg="st_${k}"></button>`;
    }).join("");
    el("legend-decomp").innerHTML = STATUS_META.map(([k, l, c]) => {
      const v = dSrc[k] || 0;
      if (!v && k !== "byte_exact" && k !== "near_miss") return "";
      return `<span class="legend-item" data-seg="st_${k}"><span class="swatch" style="background:${c}"></span>${esc(l)}: <strong class="mono">${esc(valFmt(v))}</strong></span>`;
    }).join("");

    el("meta-map-bar").textContent = noMapLoaded
      ? "no map loaded"
      : (mapWaiting ? "waiting for map" : `${valFmt(mapped)} mapped of ${valFmt(total)}`);
    el("bar-map").innerHTML = MAP_META.map(([k, l, c]) => {
      const v = mSrc[k] || 0;
      if (!v || !total) return "";
      const w = (v / total) * 100;
      return `<button type="button" style="width:${w.toFixed(3)}%;background:${c}" title="${esc(l)}: ${esc(valFmt(v))}" data-seg="conf_${k}"></button>`;
    }).join("");
    el("legend-map").innerHTML = MAP_META.map(([k, l, c]) => {
      const v = mSrc[k] || 0;
      return `<span class="legend-item" data-seg="conf_${k}"><span class="swatch" style="background:${c}"></span>${esc(l)}: <strong class="mono">${esc(valFmt(v))}</strong></span>`;
    }).join("");

    document.querySelectorAll("[data-seg]").forEach(n => {
      n.onclick = () => {
        const raw = n.dataset.seg;
        const mappedFilter = own(SEG_TO_PILL, raw) ? SEG_TO_PILL[raw] : raw;
        state.tab = "functions";
        syncTabs();
        setFilter(mappedFilter);
      };
    });

    const classes = ov.classes || [];
    el("badge-classes").textContent = fmtNum(classes.length);
    el("tbody-classes").innerHTML = classes.length ? classes.map(c => {
      const t = c.total || 1;
      const ex = (c.byte_exact || 0) + (c.byte_exact_asm || 0);
      const ne = c.not_byte_exact || 0;
      const dc = c.decompiled || 0;
      const asm = c.disassembled || 0;
      const fl = c.failed || 0;
      const sel = state.classFilter === c.class_name ? " row-selected" : "";
      return `<tr data-cls="${esc(c.class_name)}" class="${sel}">
        <td class="mono">${esc(c.class_name)}</td>
        <td class="num">${fmtNum(c.total)}</td>
        <td class="num bm-yes">${fmtNum(ex)}</td>
        <td class="num bm-no">${fmtNum(ne)}</td>
        <td class="num">${fmtNum(dc)}</td>
        <td class="num">${fmtNum(asm)}</td>
        <td class="num">${c.with_disassembly == null ? "—" : fmtNum(c.with_disassembly)}</td>
        <td class="num">${c.with_c_output == null ? "—" : fmtNum(c.with_c_output)}</td>
        <td class="num">${fmtNum(fl)}</td>
        <td class="num">${fmtNum(c.mapped || 0)}</td>
        <td><div class="mini-bar">
          <div style="width:${(ex/t*100).toFixed(1)}%;background:var(--exact)"></div>
          <div style="width:${(ne/t*100).toFixed(1)}%;background:var(--near)"></div>
          <div style="width:${(dc/t*100).toFixed(1)}%;background:var(--decomp)"></div>
          <div style="width:${(asm/t*100).toFixed(1)}%;background:var(--asm)"></div>
          <div style="width:${(fl/t*100).toFixed(1)}%;background:var(--fail)"></div>
        </div></td>
      </tr>`;
    }).join("") : '<tr><td colspan="11" class="empty">No class metadata yet.</td></tr>';
    el("tbody-classes").querySelectorAll("tr[data-cls]").forEach(tr => {
      tr.onclick = () => {
        state.classFilter = state.classFilter === tr.dataset.cls ? "" : tr.dataset.cls;
        state.tab = "functions";
        state.page = 1;
        syncTabs();
        renderActiveFilters();
        renderOverview();
        loadFunctions();
      };
    });

    const causes = Object.entries(ov.by_cause || {}).sort((a, b) => b[1] - a[1]);
    const maxC = causes.length ? causes[0][1] : 1;
    el("badge-causes").textContent = fmtNum(causes.length);
    el("causes-list").innerHTML = causes.length ? causes.map(([k, v]) => {
      const sel = state.causeFilter === k ? " row-selected" : "";
      return `
      <div class="cause-row${sel}" style="cursor:pointer" data-cause="${esc(k)}">
        <span class="mono">${esc(k)}</span>
        <div class="cause-track"><div class="cause-fill" style="width:${(v/maxC*100).toFixed(1)}%"></div></div>
        <span class="num mono">${fmtNum(v)}</span>
      </div>`;
    }).join("") : '<div class="empty">No non-matching or failure causes recorded yet.</div>';
    el("causes-list").querySelectorAll("[data-cause]").forEach(n => {
      n.onclick = () => {
        state.causeFilter = state.causeFilter === n.dataset.cause ? "" : n.dataset.cause;
        state.tab = "functions";
        state.page = 1;
        syncTabs();
        renderActiveFilters();
        renderOverview();
        loadFunctions();
      };
    });
  }

  function renderFunctions() {
    el("badge-functions").textContent = fmtNum(state.totalRows);
    const totalPages = Math.max(1, Math.ceil(state.totalRows / state.pageSize));
    if (state.page > totalPages) state.page = totalPages;
    if (state.page < 1) state.page = 1;
    el("page-info").textContent = `${state.page} / ${totalPages}`;
    el("btn-prev").disabled = state.page <= 1;
    el("btn-next").disabled = state.page >= totalPages;

    el("tbody-functions").innerHTML = state.functions.length ? state.functions.map(r => {
      const diffTxt = r.diff_insns != null ? `${r.diff_insns} insn`
        : (r.diff_bytes != null ? `${r.diff_bytes} B` : "—");
      const mapTxt = r.map_confidence
        ? `<span class="conf-${safeToken(r.map_confidence)}">${esc(r.map_confidence)}</span>`
        : '<span class="muted">—</span>';
      const flash = state.flashed.has(r.rva_hex) ? " flash" : "";
      const causeAgent = [r.diff_cause, r.agent || r.tool].filter(Boolean).join(" · ") || "—";
      return `<tr data-rva="${esc(r.rva_hex)}" class="${flash}">
        <td class="mono">${esc(r.rva_hex)}</td>
        <td class="mono" title="${esc(r.name)}">${esc(r.name)}</td>
        <td class="muted" title="${esc(r.class_name || "")}">${esc(r.class_name || "—")}</td>
        <td>${mapTxt}</td>
        <td>${statusTag(r.status)}</td>
        <td>${outputLabel(r)}</td>
        <td>${byteMatchCell(r.status)}</td>
        <td class="num mono">${r.size_bytes ? fmtBytes(r.size_bytes) : "—"}</td>
        <td class="num mono">${esc(diffTxt)}</td>
        <td class="muted" title="${esc(causeAgent)}">${esc(causeAgent)}</td>
      </tr>`;
    }).join("") : '<tr><td colspan="10" class="empty">No functions match the current filter.</td></tr>';

    el("tbody-functions").querySelectorAll("tr[data-rva]").forEach(tr => {
      tr.onclick = () => openDrawer(tr.dataset.rva);
    });
  }

  function renderFeed() {
    el("feed-count").textContent = fmtNum(state.feed.length) + " recent";
    el("feed-list").innerHTML = state.feed.length ? state.feed.map(ev => {
      const flash = state.flashed.has(ev.rva_hex) ? " flash" : "";
      const diffPart = ev.diff_insns != null ? `${ev.diff_insns} diff insns`
        : (ev.diff_bytes != null ? `${ev.diff_bytes} diff B` : "");
      const matchBadge = isByteExactStatus(ev.status)
        ? "exact"
        : (isNotByteExactStatus(ev.status) ? "not exact" : "");
      const meta = [
        ev.rva_hex,
        matchBadge,
        diffPart,
        ev.diff_cause,
        ev.elapsed_ms != null ? ev.elapsed_ms + "ms" : "",
        ev.agent || ev.tool
      ].filter(Boolean);
      return `<div class="feed-item${flash}" data-rva="${esc(ev.rva_hex)}">
        <div class="feed-top">
          <span class="feed-name mono">${esc(ev.name || ev.rva_hex)}</span>
          ${statusTag(ev.status)}
        </div>
        <div class="feed-meta">${meta.map(m => `<span>${esc(m)}</span>`).join("")}</div>
      </div>`;
    }).join("") : `<div class="empty">${MODE === "snapshot" ? "No recent events in this snapshot." : "Waiting for functions to finish..."}</div>`;
    el("feed-list").querySelectorAll(".feed-item[data-rva]").forEach(n => {
      n.onclick = () => openDrawer(n.dataset.rva);
    });
  }

  function renderDrawer(detail) {
    el("drw-rva").textContent = (detail.rva_hex || "") + (detail.va_hex ? " · VA " + detail.va_hex : "");
    el("drw-name").textContent = detail.name || detail.rva_hex || "Function";
    const kv = [
      ["Status", statusTag(detail.status)],
      ["Logged output", outputLabel(detail)],
      ["Byte-for-Byte?", byteMatchCell(detail.status)],
      ["Class", esc(detail.class_name || "—")],
      ["Map Confidence", esc(detail.map_confidence || "unmapped")],
      ["Size", detail.size_bytes ? fmtBytes(detail.size_bytes) : "—"],
      ["Instructions", detail.insn_count ? fmtNum(detail.insn_count) : "—"],
      ["Diff Cause", esc(detail.diff_cause || "—")],
      ["Agent / Tool", esc([detail.agent, detail.tool].filter(Boolean).join(" / ") || "—")]
    ];
    let html = `<div class="kv-grid">${kv.map(([k, v]) => `<div class="kv"><div class="k">${esc(k)}</div><div class="v">${v}</div></div>`).join("")}</div>`;

    if (MODE === "snapshot" || detail._snapshot) {
      html += '<div class="drawer-notice">Older history, callers and map notes are not included in this snapshot.</div>';
    }

    if (detail.vtable_slots && detail.vtable_slots.length) {
      html += `<div class="section-box"><h3>Vtable Slots</h3>${detail.vtable_slots.map(s => `<div class="note-item mono">${esc(s)}</div>`).join("")}</div>`;
    }

    const tl = detail.timeline || [];
    const emptyTimelineMsg = (MODE === "snapshot" || detail._snapshot)
      ? "Not in the recent snapshot feed."
      : "No progress events yet.";
    html += `<div class="section-box"><h3>Finish History (${tl.length})</h3>${
      tl.length ? tl.map(ev => `<div class="timeline-item">
        <div class="feed-top">${statusTag(ev.status)}<span class="mono muted">${esc((ev.timestamp_utc || "").replace("T", " ").replace("Z", ""))}</span></div>
        <div class="feed-meta">
          ${ev.diff_insns != null ? `<span>${fmtSafeInt(ev.diff_insns)} diff insns</span>` : ""}
          ${ev.diff_bytes != null ? `<span>${fmtSafeInt(ev.diff_bytes)} diff B</span>` : ""}
          ${ev.diff_cause ? `<span>${esc(ev.diff_cause)}</span>` : ""}
          ${ev.elapsed_ms != null ? `<span>${fmtSafeInt(ev.elapsed_ms)}ms</span>` : ""}
          ${ev.compiler ? `<span>c2 ${esc(ev.compiler)}</span>` : ""}
          ${ev.agent ? `<span>${esc(ev.agent)}</span>` : ""}
        </div>
        ${ev.note ? `<div class="muted" style="margin-top:3px">${esc(ev.note)}</div>` : ""}
      </div>`).join("") : `<div class="empty">${esc(emptyTimelineMsg)}</div>`
    }</div>`;

    if (detail.notes && detail.notes.length) {
      html += `<div class="section-box"><h3>Map Notes (${detail.notes.length})</h3>${
        detail.notes.map(n => `<div class="note-item"><strong>${esc(n.confidence)}</strong> · ${esc(n.agent_id)}<div>${esc(n.body)}</div></div>`).join("")
      }</div>`;
    }

    const edges = (label, arr) => arr && arr.length ? `<div class="section-box"><h3>${esc(label)} (${arr.length})</h3>${
      arr.map(e => `<div class="edge-item" data-rva="${esc(e.rva_hex)}"><span class="mono">${esc(e.display_name)}</span><span class="mono muted">${esc(e.rva_hex)}</span></div>`).join("")
    }</div>` : "";
    html += edges("Callers", detail.callers) + edges("Callees", detail.callees);

    el("drw-body").innerHTML = html;
    el("drw-body").querySelectorAll(".edge-item[data-rva]").forEach(n => {
      n.onclick = () => openDrawer(n.dataset.rva);
    });
    el("drawer").classList.add("open");
    el("drawer-backdrop").classList.add("open");
    el("drawer").setAttribute("aria-hidden", "false");
  }

  function closeDrawer() {
    state.drawerOpen = false;
    state.drawerReqSeq++;
    if (state.drawerAbort) {
      try { state.drawerAbort.abort(); } catch (_) {}
      state.drawerAbort = null;
    }
    el("drawer").classList.remove("open");
    el("drawer-backdrop").classList.remove("open");
    el("drawer").setAttribute("aria-hidden", "true");
  }

  async function openDrawer(rvaHex) {
    state.drawerOpen = true;
    const seq = ++state.drawerReqSeq;
    if (MODE === "snapshot" && state.snapshot) {
      const row = state.snapshotByRva.get(rvaHex)
        || (state.snapshot.functions || []).find(f => f.rva_hex === rvaHex);
      if (row) {
        const tl = (state.snapshot.feed || []).filter(ev => ev.rva_hex === rvaHex);
        renderDrawer(Object.assign({}, row, {
          timeline: tl,
          callers: [],
          callees: [],
          notes: [],
          vtable_slots: [],
          _snapshot: true
        }));
      } else {
        state.drawerOpen = false;
        toast("Function not included in this snapshot");
      }
      return;
    }
    const signal = makeAbort("drawerAbort");
    try {
      const r = await fetch("/api/function/" + encodeURIComponent(rvaHex), signal ? { signal } : undefined);
      if (!r.ok) throw new Error("HTTP " + r.status);
      const detail = await r.json();
      if (!state.drawerOpen || seq !== state.drawerReqSeq) return;
      renderDrawer(detail);
    } catch (e) {
      if (isAbortErr(e) || !state.drawerOpen || seq !== state.drawerReqSeq) return;
      toast("Failed to load function details: " + e.message);
    }
  }

  function setFilter(f) {
    state.filter = f;
    if (f === "all") {
      state.classFilter = "";
      state.causeFilter = "";
    }
    state.page = 1;
    syncFilterPills();
    renderActiveFilters();
    if (state.overview) renderOverview();
    loadFunctions();
  }
  function syncTabs() {
    document.querySelectorAll(".tab").forEach(b => b.classList.toggle("active", b.dataset.tab === state.tab));
    document.querySelectorAll(".panel").forEach(p => p.classList.toggle("active", p.id === "panel-" + state.tab));
    el("pager").style.display = state.tab === "functions" ? "flex" : "none";
  }

  function loadSnapshot() {
    setConn("snapshot", "Offline Snapshot");
    const tag = el("callscope-snapshot");
    if (!tag) {
      renderFunctions();
      renderFeed();
      return;
    }
    let snap = {};
    try {
      snap = JSON.parse(tag.textContent || "{}") || {};
    } catch (e) {
      toast("Snapshot JSON could not be parsed: " + e.message);
      renderFunctions();
      renderFeed();
      return;
    }
    state.snapshot = snap;
    state.snapshotByRva = new Map();
    for (const f of (snap.functions || [])) {
      if (f && f.rva_hex) state.snapshotByRva.set(f.rva_hex, f);
    }
    state.overview = snap.overview || null;
    state.feed = snap.feed || [];
    renderOverview();
    renderActiveFilters();
    loadFunctions();
    renderFeed();
  }

  async function loadOverview() {
    if (MODE === "snapshot") { renderOverview(); return; }
    const seq = ++state.ovReqSeq;
    const signal = makeAbort("ovAbort");
    try {
      const r = await fetch("/api/overview", signal ? { signal } : undefined);
      if (!r.ok) return;
      const ov = await r.json();
      if (seq !== state.ovReqSeq) return;
      if (typeof ov.revision === "number" && ov.revision < state.revision) return;
      if (typeof ov.revision === "number") state.revision = ov.revision;
      state.overview = ov;
      renderOverview();
    } catch (e) {
      if (!isAbortErr(e)) return;
    }
  }

  async function loadFunctions(clampRetry) {
    const seq = ++state.fnReqSeq;
    if (MODE === "snapshot" && state.snapshot) {
      const rows = (state.snapshot.functions || []).filter(matchesFilter);
      rows.sort(compareSnapshotRows);
      state.totalRows = rows.length;
      const totalPages = Math.max(1, Math.ceil(state.totalRows / state.pageSize));
      if (state.page > totalPages) state.page = totalPages;
      if (state.page < 1) state.page = 1;
      const start = (state.page - 1) * state.pageSize;
      state.functions = rows.slice(start, start + state.pageSize);
      renderFunctions();
      return;
    }
    const signal = makeAbort("fnAbort");
    const qs = new URLSearchParams({
      filter: state.filter,
      q: state.search,
      class: state.classFilter,
      cause: state.causeFilter,
      sort: state.sortKey,
      dir: state.sortDir,
      offset: String((state.page - 1) * state.pageSize),
      limit: String(state.pageSize)
    });
    try {
      const r = await fetch("/api/functions?" + qs.toString(), signal ? { signal } : undefined);
      if (!r.ok) return;
      const data = await r.json();
      if (seq !== state.fnReqSeq) return;
      const total = Number(data.total || 0);
      const totalPages = Math.max(1, Math.ceil(total / state.pageSize));
      if (state.page > totalPages) {
        state.page = totalPages;
        if (!clampRetry) {
          return loadFunctions(true);
        }
      }
      state.totalRows = total;
      state.functions = data.rows || [];
      renderFunctions();
    } catch (e) {
      if (!isAbortErr(e)) return;
    }
  }

  async function loadFeed() {
    if (MODE === "snapshot") { renderFeed(); return; }
    const seq = ++state.feedReqSeq;
    const signal = makeAbort("feedAbort");
    try {
      const r = await fetch("/api/feed?limit=80", signal ? { signal } : undefined);
      if (!r.ok) return;
      const data = await r.json();
      if (seq !== state.feedReqSeq) return;
      state.feed = data.events || [];
      renderFeed();
    } catch (e) {
      if (!isAbortErr(e)) return;
    }
  }

  async function refreshAll() {
    await Promise.all([
      loadOverview().catch(() => {}),
      loadFunctions().catch(() => {}),
      loadFeed().catch(() => {})
    ]);
  }

  function flashRvas(rvas) {
    for (const rva of rvas) state.flashed.add(rva);
    setTimeout(() => {
      for (const rva of rvas) state.flashed.delete(rva);
    }, 1800);
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  // A server restarted on this port may reuse the same revision or start at 1.
  // Retire requests from the previous connection, including any pending drawer.
  function resetLiveRequests() {
    state.revision = -1;
    state.ovReqSeq++;
    state.fnReqSeq++;
    state.feedReqSeq++;
    if (state.drawerOpen) closeDrawer();
  }

  function disconnectSSE() {
    if (state.sse) {
      resetLiveRequests();
      try { state.sse.close(); } catch (_) {}
      state.sse = null;
    }
    stopPolling();
  }

  function connectSSE() {
    if (MODE !== "live" || document.hidden) return;
    disconnectSSE();
    const es = new EventSource("/api/events");
    state.sse = es;
    let opened = false;
    es.onopen = () => {
      if (state.sse !== es) return;
      // Reset on every reconnect, even if the error never started fallback polling.
      if (opened || state.pollTimer) resetLiveRequests();
      opened = true;
      stopPolling();
      setConn("connected", "Live");
    };
    es.addEventListener("update", async (evt) => {
      if (state.sse !== es || document.hidden) return;
      try {
        const msg = JSON.parse(evt.data || "{}");
        if (typeof msg.revision === "number" && msg.revision <= state.revision) {
          return;
        }
        if (Array.isArray(msg.recent_rvas) && msg.recent_rvas.length) {
          flashRvas(msg.recent_rvas);
        }
      } catch (_) {}
      await refreshAll();
    });
    es.onerror = () => {
      if (state.sse !== es || document.hidden) return;
      setConn("", "Reconnecting...");
      if (!state.pollTimer) {
        resetLiveRequests();
        state.pollTimer = setInterval(async () => {
          if (document.hidden || state.pollInFlight) return;
          state.pollInFlight = true;
          try {
            const seq = ++state.ovReqSeq;
            const signal = makeAbort("ovAbort");
            const r = await fetch("/api/overview", signal ? { signal } : undefined);
            if (!r.ok) return;
            const ov = await r.json();
            if (seq !== state.ovReqSeq) return;
            if (typeof ov.revision === "number" && ov.revision > state.revision) {
              state.revision = ov.revision;
              state.overview = ov;
              renderOverview();
              await Promise.all([
                loadFunctions().catch(() => {}),
                loadFeed().catch(() => {})
              ]);
            }
          } catch (_) {
          } finally {
            state.pollInFlight = false;
          }
        }, 2000);
      }
    };
  }

  document.querySelectorAll("[data-metric]").forEach(b => {
    b.onclick = () => {
      state.metric = b.dataset.metric;
      document.querySelectorAll("[data-metric]").forEach(x => x.classList.toggle("active", x === b));
      renderOverview();
    };
  });
  document.querySelectorAll("#filter-pills .pill").forEach(b => {
    b.onclick = () => setFilter(b.dataset.filter);
  });
  document.querySelectorAll(".tab").forEach(b => {
    b.onclick = () => { state.tab = b.dataset.tab; syncTabs(); };
  });
  document.querySelectorAll("thead th[data-sort]").forEach(th => {
    th.onclick = () => {
      const k = th.dataset.sort;
      if (state.sortKey === k) state.sortDir = state.sortDir === "asc" ? "desc" : "asc";
      else { state.sortKey = k; state.sortDir = "asc"; }
      state.page = 1;
      syncSortHeaders();
      loadFunctions();
    };
  });
  let searchTm = null;
  function syncClearSearchBtn() {
    const btn = el("btn-clear-search");
    if (btn) btn.hidden = !state.search;
  }
  el("search-input").oninput = (e) => {
    state.search = e.target.value.trim();
    state.page = 1;
    syncClearSearchBtn();
    clearTimeout(searchTm);
    searchTm = setTimeout(loadFunctions, 120);
  };
  const clearSearchBtn = el("btn-clear-search");
  if (clearSearchBtn) {
    clearSearchBtn.onclick = () => {
      el("search-input").value = "";
      state.search = "";
      state.page = 1;
      syncClearSearchBtn();
      clearTimeout(searchTm);
      loadFunctions();
    };
  }
  el("btn-prev").onclick = () => {
    if (state.page > 1) { state.page--; loadFunctions(); }
  };
  el("btn-next").onclick = () => {
    const totalPages = Math.max(1, Math.ceil(state.totalRows / state.pageSize));
    if (state.page < totalPages) { state.page++; loadFunctions(); }
  };
  el("drw-close").onclick = closeDrawer;
  el("drawer-backdrop").onclick = closeDrawer;
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape" && state.drawerOpen) closeDrawer();
  });
  el("btn-theme").onclick = () => {
    const h = document.documentElement;
    h.dataset.theme = h.dataset.theme === "light" ? "dark" : "light";
  };
  el("btn-safe-summary").onclick = async () => {
    try {
      let text = "";
      if (MODE === "snapshot") {
        if (state.snapshot && typeof state.snapshot.safe_summary_md === "string" && state.snapshot.safe_summary_md.trim()) {
          text = state.snapshot.safe_summary_md;
        } else if (state.overview) {
          const ov = state.overview;
          const sc = ov.status_counts || {};
          const count = v => Number.isSafeInteger(v) && v >= 0 ? v : 0;
          const n = k => count(sc[k]);
          const total = count(ov.total_functions);
          const source = count(ov.with_source);
          const codeBytes = v => v == null ? "" : " (" + count(v).toLocaleString("en-US") + " code bytes)";
          const exact = n("byte_exact") + n("byte_exact_asm");
          const compared = exact + n("near_miss") + n("equiv_nonmatching") + n("build_error");
          const pct = (a, b) => (b ? ((a / b) * 100).toFixed(1) + "%" : "—");
          text = [
            "# CallScope Clean-Room Progress Summary",
            `- Functions: ${total}`,
            `- With source: ${source} (${pct(source, total)} of functions)`,
            ov.with_disassembly != null && `- With assembly output: ${count(ov.with_disassembly)}${codeBytes(ov.with_disassembly_bytes)}`,
            ov.with_c_output != null && `- With C output: ${count(ov.with_c_output)}${codeBytes(ov.with_c_output_bytes)}`,
            `- Compared: ${compared} (${pct(compared, total)} of functions)`,
            `- Byte-exact: ${exact} (${pct(exact, compared)} of compared)`,
            `- Not byte-exact: ${compared - exact} (near miss: ${n("near_miss")}, equiv non-matching: ${n("equiv_nonmatching")}, build error: ${n("build_error")})`,
            `- Drafts not compared: ${n("decompiled")}`,
            ov.with_disassembly != null && `- Current assembly results: ${n("disassembled")}`,
            `- Tool failed: ${n("failed")}`
          ].filter(Boolean).join("\n");
        }
      } else {
        const r = await fetch("/api/safe-summary");
        if (!r.ok) throw new Error("HTTP " + r.status);
        const data = await r.json();
        text = data.markdown || JSON.stringify(data, null, 2);
      }
      await copyText(text);
      toast("Clean-room summary copied");
    } catch (e) {
      toast("Copy failed: " + e.message);
    }
  };

  syncSortHeaders();
  if (MODE === "snapshot") {
    loadSnapshot();
  } else {
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) {
        disconnectSSE();
        setConn("", "Paused (background tab)");
      } else {
        refreshAll().then(connectSSE);
      }
    });
    window.addEventListener("pagehide", disconnectSSE);
    window.addEventListener("beforeunload", disconnectSSE);
    if (document.hidden) {
      setConn("", "Paused (background tab)");
    } else {
      refreshAll().then(connectSSE);
    }
  }
})();
"###;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::safe_summary::check_clean_room_leaks;

    #[test]
    fn live_view_html_has_no_external_urls_and_escapes_snapshot_json() {
        let live = render_live_view_html(None, "Test<Bin>");
        assert!(live.contains("data-mode=\"live\""));
        assert!(live.contains("Test&lt;Bin&gt;"));
        assert!(!live.contains("https://"));
        assert!(!live.contains("http://"));
        assert!(!live.contains("<script id=\"callscope-snapshot\""));
        assert!(live.contains("LOCAL-ONLY"));
        assert!(live.contains("/api/events"));

        let snap_json = r#"{"binary":"a</script><b>x</b>","overview":{"total_functions":1}}"#;
        let snap = render_live_view_html(Some(snap_json), "Snap");
        assert!(snap.contains("data-mode=\"snapshot\""));
        assert!(snap.contains("<script id=\"callscope-snapshot\""));
        assert!(!snap.contains("</script><b>x</b>"));
        assert!(snap.contains("\\u003c/script\\u003e"));
    }

    #[test]
    fn live_view_badges_and_csp_distinguish_local_network_and_snapshot() {
        let live_local = render_live_view_html(None, "Game.exe");
        assert!(live_local.contains("<span class=\"badge-local\">[LOCAL-ONLY]</span>"));
        assert!(live_local.contains("http-equiv=\"Content-Security-Policy\""));
        assert!(live_local.contains("default-src 'none'"));
        assert!(live_local.contains("connect-src 'self'"));
        assert!(!live_local.contains("http://"));
        assert!(!live_local.contains("https://"));

        let live_lan =
            render_live_view_html_with_badge(None, "Game.exe", "NETWORK · 0.0.0.0:7842");
        assert!(
            live_lan.contains("<span class=\"badge-network\">[NETWORK · 0.0.0.0:7842]</span>")
        );
        assert!(!live_lan.contains("badge-local\">["));

        let snap_default = render_live_view_html(Some("{}"), "Game.exe");
        assert!(
            snap_default.contains("<span class=\"badge-snapshot\">[OFFLINE SNAPSHOT]</span>")
        );

        let snap_local_override =
            render_live_view_html_with_badge(Some("{}"), "Game.exe", "LOCAL-ONLY");
        assert!(
            snap_local_override.contains("<span class=\"badge-snapshot\">[OFFLINE SNAPSHOT]</span>")
        );

        let escaped_badge = render_live_view_html_with_badge(None, "Game.exe", "<b>bad</b>");
        assert!(escaped_badge.contains("<span class=\"badge-local\">[&lt;b&gt;bad&lt;/b&gt;]</span>"));
    }

    #[test]
    fn live_view_empty_snapshot_emits_valid_json_tag() {
        let snap = render_live_view_html(Some(""), "Empty");
        assert!(snap.contains("data-mode=\"snapshot\""));
        assert!(snap.contains("<span class=\"badge-snapshot\">[OFFLINE SNAPSHOT]</span>"));
        assert!(
            snap.contains("<script id=\"callscope-snapshot\" type=\"application/json\">{}</script>")
        );
    }

    #[test]
    fn live_view_snapshot_fallback_summary_is_clean_room() {
        assert!(!LIVE_SCRIPT.contains("- Decompiled:"));
        assert!(LIVE_SCRIPT.contains("safe_summary_md"));
        assert!(LIVE_SCRIPT.contains("Drafts not compared:"));
        assert!(LIVE_SCRIPT.contains("With source:"));
        assert!(LIVE_SCRIPT.contains("With assembly output:"));
        assert!(LIVE_SCRIPT.contains("With C output:"));

        let sample_fallback = [
            "# CallScope Clean-Room Progress Summary",
            "- Functions: 100",
            "- With source: 50 (50.0% of functions)",
            "- With assembly output: 30 (1,000 code bytes)",
            "- With C output: 20 (800 code bytes)",
            "- Compared: 40 (40.0% of functions)",
            "- Byte-exact: 30 (75.0% of compared)",
            "- Not byte-exact: 10 (near miss: 5, equiv non-matching: 3, build error: 2)",
            "- Drafts not compared: 10",
            "- Current assembly results: 5",
            "- Tool failed: 4",
        ]
        .join("\n");
        assert_eq!(check_clean_room_leaks(&sample_fallback), Vec::<String>::new());
    }
}
