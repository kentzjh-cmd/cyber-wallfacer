"""Zero-dependency read-only progress visualization dashboard HTML."""

from __future__ import annotations

DASHBOARD_HTML = """<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Cyber Wallfacer · Progress Dashboard</title>
  <style>
    :root {
      color-scheme: dark;
      --bg: #080d1a;
      --bg-elev: #0f172a;
      --panel: #111c33;
      --panel-2: #0c1427;
      --text: #e6eefc;
      --muted: #8fa3c8;
      --accent: #38bdf8;
      --accent-soft: rgba(56, 189, 248, 0.16);
      --danger: #fb7185;
      --danger-soft: rgba(251, 113, 133, 0.16);
      --ok: #34d399;
      --ok-soft: rgba(52, 211, 153, 0.16);
      --warn: #fbbf24;
      --warn-soft: rgba(251, 191, 36, 0.16);
      --border: #1f2e4d;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif;
      background: var(--bg);
      color: var(--text);
      min-height: 100vh;
      display: flex;
      flex-direction: column;
    }
    header {
      position: sticky;
      top: 0;
      z-index: 20;
      padding: 12px 22px;
      background: rgba(8, 13, 26, 0.92);
      backdrop-filter: blur(8px);
      border-bottom: 1px solid var(--border);
      display: flex;
      justify-content: space-between;
      align-items: center;
      gap: 14px;
      flex-wrap: wrap;
    }
    .brand { display: flex; align-items: center; gap: 10px; }
    .brand-title { font-weight: 700; font-size: 16px; letter-spacing: 0.2px; }
    .pill {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      padding: 3px 10px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      border: 1px solid var(--border);
      background: var(--panel);
      color: var(--muted);
    }
    .pill.readonly { border-color: rgba(56, 189, 248, 0.4); color: var(--accent); background: var(--accent-soft); }
    .pill.live { border-color: rgba(52, 211, 153, 0.4); color: var(--ok); background: var(--ok-soft); }
    .dot { width: 7px; height: 7px; border-radius: 50%; background: var(--muted); display: inline-block; }
    .dot.live { background: var(--ok); box-shadow: 0 0 8px var(--ok); }
    .dot.running { background: var(--accent); animation: pulse 1.2s infinite; }
    .dot.completed { background: var(--ok); }
    .dot.failed { background: var(--danger); }
    @keyframes pulse {
      0%, 100% { opacity: 1; transform: scale(1); }
      50% { opacity: 0.45; transform: scale(0.82); }
    }
    .controls { display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }
    select, button {
      background: var(--panel);
      color: var(--text);
      border: 1px solid var(--border);
      border-radius: 7px;
      padding: 7px 12px;
      font-size: 13px;
    }
    button { cursor: pointer; font-weight: 600; transition: border-color 0.15s, background 0.15s; }
    button:hover:not(:disabled) { border-color: var(--accent); background: #162442; }
    button:disabled { opacity: 0.45; cursor: not-allowed; }
    .layout {
      flex: 1;
      display: grid;
      grid-template-columns: 310px minmax(0, 1fr);
      min-height: 0;
    }
    @media (max-width: 960px) {
      .layout { grid-template-columns: 1fr; }
      aside { border-right: 0; border-bottom: 1px solid var(--border); max-height: 300px; }
    }
    aside {
      border-right: 1px solid var(--border);
      background: var(--panel-2);
      padding: 16px 14px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 10px;
    }
    .sidebar-header {
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.8px;
      color: var(--muted);
      padding: 0 4px 6px;
      border-bottom: 1px solid var(--border);
    }
    .run-item {
      border: 1px solid var(--border);
      background: var(--panel);
      border-radius: 9px;
      padding: 10px 12px;
      cursor: pointer;
      display: flex;
      flex-direction: column;
      gap: 6px;
      transition: border-color 0.15s, background 0.15s;
    }
    .run-item:hover { border-color: #365080; }
    .run-item.active { border-color: var(--accent); background: #132240; box-shadow: inset 3px 0 0 var(--accent); }
    .run-item-top { display: flex; justify-content: space-between; align-items: center; gap: 6px; }
    .run-id { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
    .run-meta { font-size: 11px; color: var(--muted); display: flex; justify-content: space-between; gap: 8px; }
    main {
      padding: 20px 24px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 16px;
    }
    .card {
      background: var(--panel);
      border: 1px solid var(--border);
      border-radius: 11px;
      padding: 16px 18px;
    }
    .card-title {
      margin: 0 0 12px;
      font-size: 13px;
      text-transform: uppercase;
      letter-spacing: 0.7px;
      color: var(--muted);
      display: flex;
      justify-content: space-between;
      align-items: center;
    }
    .row { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; }
    .badge {
      padding: 2px 8px;
      border-radius: 999px;
      font-size: 11px;
      font-weight: 600;
      background: #1b2847;
      color: var(--text);
    }
    .badge.running { background: var(--accent-soft); color: var(--accent); }
    .badge.completed, .badge.closed, .badge.mitigated, .badge.synced, .badge.connected, .badge.low { background: var(--ok-soft); color: var(--ok); }
    .badge.failed, .badge.exploitable, .badge.critical { background: var(--danger-soft); color: var(--danger); }
    .badge.needs_sandbox_check, .badge.medium, .badge.high, .badge.unconfigured { background: var(--warn-soft); color: var(--warn); }
    .badge.skipped, .badge.pending { background: rgba(143, 163, 200, 0.14); color: var(--muted); }
    .progress-bar-wrap {
      width: 100%;
      height: 8px;
      border-radius: 999px;
      background: #0a1020;
      overflow: hidden;
      border: 1px solid var(--border);
      margin-top: 10px;
    }
    .progress-bar-fill {
      height: 100%;
      background: linear-gradient(90deg, #0ea5e9, #34d399);
      transition: width 0.25s ease;
    }
    .progress-bar-fill.failed { background: var(--danger); }
    .stepper {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
      gap: 10px;
      margin-top: 12px;
    }
    .step-box {
      border: 1px solid var(--border);
      background: var(--panel-2);
      border-radius: 8px;
      padding: 10px 12px;
      display: flex;
      flex-direction: column;
      gap: 4px;
    }
    .step-box.running { border-color: var(--accent); background: rgba(56, 189, 248, 0.08); }
    .step-box.completed { border-color: rgba(52, 211, 153, 0.45); }
    .step-box.failed { border-color: rgba(251, 113, 133, 0.65); background: rgba(251, 113, 133, 0.08); }
    .step-box.skipped { opacity: 0.55; }
    .step-head { display: flex; justify-content: space-between; align-items: center; gap: 6px; font-size: 12px; font-weight: 600; }
    .step-detail { font-size: 11px; color: var(--muted); word-break: break-word; }
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(155px, 1fr));
      gap: 12px;
    }
    .kpi {
      background: var(--panel-2);
      border: 1px solid var(--border);
      border-radius: 9px;
      padding: 12px 14px;
    }
    .kpi-label { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.5px; }
    .kpi-value { font-size: 22px; font-weight: 700; margin-top: 4px; }
    .kpi-sub { font-size: 11px; color: var(--muted); margin-top: 3px; }
    .timeline {
      max-height: 240px;
      overflow-y: auto;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }
    .event-row {
      display: grid;
      grid-template-columns: 78px 86px minmax(0, 1fr);
      gap: 10px;
      align-items: baseline;
      font-size: 12px;
      padding: 6px 8px;
      border-radius: 6px;
      background: var(--panel-2);
      border: 1px solid rgba(31, 46, 77, 0.6);
    }
    .event-ts { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: var(--muted); }
    .chain-card {
      border: 1px solid var(--border);
      background: var(--panel-2);
      border-radius: 9px;
      padding: 14px;
      margin-bottom: 12px;
    }
    .chain-svg-wrap {
      margin: 10px 0;
      padding: 8px;
      border-radius: 7px;
      background: #070c18;
      border: 1px solid rgba(31, 46, 77, 0.7);
      overflow-x: auto;
    }
    details { margin-top: 8px; }
    summary { cursor: pointer; font-size: 12px; color: var(--accent); font-weight: 600; }
    pre {
      background: #060a14;
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 10px;
      overflow-x: auto;
      font-size: 12px;
      color: #cfe0ff;
      margin: 6px 0 0;
    }
    .muted { color: var(--muted); font-size: 12px; }
    .empty-state {
      text-align: center;
      padding: 36px 20px;
      color: var(--muted);
    }
    code {
      font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
      font-size: 12px;
      background: #0a1224;
      padding: 2px 6px;
      border-radius: 4px;
      color: #cfe0ff;
    }
  </style>
</head>
<body>
  <header>
    <div class="brand">
      <span class="brand-title">Cyber Wallfacer（面壁者）</span>
      <span id="modeBadge" class="pill readonly">READ-ONLY</span>
      <span id="liveBadge" class="pill"><span id="liveDot" class="dot"></span><span id="liveText">Connecting</span></span>
    </div>
    <div class="controls">
      <select id="wsSelect" aria-label="Workspace"></select>
      <button id="exportSarifBtn" disabled>Export SARIF</button>
    </div>
  </header>
  <div class="layout">
    <aside>
      <div class="sidebar-header">
        <span>Run History</span>
        <span id="runCount">0</span>
      </div>
      <div id="runsList" class="muted">Loading runs...</div>
    </aside>
    <main id="mainContent">
      <section class="card empty-state">
        <div>Loading workspace telemetry...</div>
      </section>
    </main>
  </div>

  <script>
    let currentProject = null;
    let currentRunId = null;
    let runsCache = [];
    let eventSource = null;
    let pollTimer = null;

    function safeToken(val) {
      const text = String(val || '');
      return /^[a-z0-9_-]+$/i.test(text) ? text : '';
    }

    function el(tag, attrs, ...children) {
      const node = document.createElement(tag);
      if (attrs) {
        Object.entries(attrs).forEach(([k, v]) => {
          if (k === 'className') node.className = v;
          else if (k === 'onclick' && typeof v === 'function') node.addEventListener('click', v);
          else if (v !== null && v !== undefined) node.setAttribute(k, String(v));
        });
      }
      children.forEach(child => {
        if (child === null || child === undefined) return;
        if (typeof child === 'string' || typeof child === 'number') {
          node.appendChild(document.createTextNode(String(child)));
        } else {
          node.appendChild(child);
        }
      });
      return node;
    }

    function fmtDuration(ms) {
      const num = Number(ms || 0);
      if (!Number.isFinite(num) || num <= 0) return '0 ms';
      if (num < 1000) return `${Math.round(num)} ms`;
      return `${(num / 1000).toFixed(2)} s`;
    }

    function fmtTime(iso) {
      if (!iso) return '-';
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      return d.toLocaleTimeString([], { hour12: false });
    }

    function fmtDateTime(iso) {
      if (!iso) return '-';
      const d = new Date(iso);
      if (Number.isNaN(d.getTime())) return String(iso);
      return d.toLocaleString([], { hour12: false });
    }

    async function apiGet(path) {
      const res = await fetch(path, { method: 'GET', headers: { 'Accept': 'application/json' } });
      if (!res.ok) throw new Error(`HTTP ${res.status}`);
      return await res.json();
    }

    function setLiveIndicator(live, label) {
      const badge = document.getElementById('liveBadge');
      const dot = document.getElementById('liveDot');
      const text = document.getElementById('liveText');
      badge.className = live ? 'pill live' : 'pill';
      dot.className = live ? 'dot live' : 'dot';
      text.textContent = label;
    }

    function buildChainSvg(chain) {
      const ns = 'http://www.w3.org/2000/svg';
      const nodes = (chain.path_node_ids && chain.path_node_ids.length)
        ? chain.path_node_ids
        : [chain.anchor_node_id || 'anchor', chain.target_node_id || 'target'];
      const gates = chain.gates || [];
      const colW = 172;
      const padX = 18;
      const boxW = 140;
      const boxH = 34;
      const width = Math.max(380, padX * 2 + Math.max(nodes.length, gates.length) * colW);
      const height = gates.length ? 112 : 56;
      const svg = document.createElementNS(ns, 'svg');
      svg.setAttribute('width', String(width));
      svg.setAttribute('height', String(height));
      svg.setAttribute('viewBox', `0 0 ${width} ${height}`);

      nodes.forEach((nid, idx) => {
        const x = padX + idx * colW;
        const y = 10;
        const rect = document.createElementNS(ns, 'rect');
        rect.setAttribute('x', String(x));
        rect.setAttribute('y', String(y));
        rect.setAttribute('width', String(boxW));
        rect.setAttribute('height', String(boxH));
        rect.setAttribute('rx', '6');
        rect.setAttribute('fill', '#111c33');
        rect.setAttribute('stroke', idx === nodes.length - 1 ? '#fb7185' : '#38bdf8');
        rect.setAttribute('stroke-width', '1.2');
        svg.appendChild(rect);

        const label = document.createElementNS(ns, 'text');
        label.setAttribute('x', String(x + boxW / 2));
        label.setAttribute('y', String(y + 21));
        label.setAttribute('text-anchor', 'middle');
        label.setAttribute('fill', '#e6eefc');
        label.setAttribute('font-size', '11');
        label.setAttribute('font-family', 'ui-monospace, monospace');
        const shortId = String(nid).length > 18 ? String(nid).slice(0, 16) + '…' : String(nid);
        label.textContent = shortId;
        svg.appendChild(label);

        if (idx < nodes.length - 1) {
          const line = document.createElementNS(ns, 'line');
          line.setAttribute('x1', String(x + boxW));
          line.setAttribute('y1', String(y + boxH / 2));
          line.setAttribute('x2', String(x + colW - 4));
          line.setAttribute('y2', String(y + boxH / 2));
          line.setAttribute('stroke', '#506a99');
          line.setAttribute('stroke-width', '1.5');
          svg.appendChild(line);
        }
      });

      gates.forEach((g, idx) => {
        const x = padX + idx * colW;
        const y = 62;
        const verdict = String(g.verdict || '');
        const stroke = verdict === 'blocked' ? '#34d399' : (verdict === 'bypassed' ? '#fb7185' : '#fbbf24');
        const fill = verdict === 'blocked' ? 'rgba(52,211,153,0.12)' : (verdict === 'bypassed' ? 'rgba(251,113,133,0.12)' : 'rgba(251,191,36,0.12)');
        const rect = document.createElementNS(ns, 'rect');
        rect.setAttribute('x', String(x));
        rect.setAttribute('y', String(y));
        rect.setAttribute('width', String(boxW));
        rect.setAttribute('height', '36');
        rect.setAttribute('rx', '6');
        rect.setAttribute('fill', fill);
        rect.setAttribute('stroke', stroke);
        rect.setAttribute('stroke-width', '1.2');
        svg.appendChild(rect);

        const t1 = document.createElementNS(ns, 'text');
        t1.setAttribute('x', String(x + boxW / 2));
        t1.setAttribute('y', String(y + 15));
        t1.setAttribute('text-anchor', 'middle');
        t1.setAttribute('fill', '#e6eefc');
        t1.setAttribute('font-size', '10');
        t1.setAttribute('font-weight', '600');
        t1.textContent = `P${g.priority} · ${g.layer || ''}`;
        svg.appendChild(t1);

        const t2 = document.createElementNS(ns, 'text');
        t2.setAttribute('x', String(x + boxW / 2));
        t2.setAttribute('y', String(y + 29));
        t2.setAttribute('text-anchor', 'middle');
        t2.setAttribute('fill', stroke);
        t2.setAttribute('font-size', '10');
        t2.textContent = verdict || 'unknown';
        svg.appendChild(t2);
      });

      return svg;
    }

    function renderRunsSidebar(runs) {
      const list = document.getElementById('runsList');
      document.getElementById('runCount').textContent = String(runs.length);
      if (!runs.length) {
        list.replaceChildren(
          el('div', { className: 'muted', style: 'padding: 12px 4px;' }, 'No recorded runs yet.')
        );
        return;
      }
      const items = runs.map(r => {
        const statusCls = safeToken(r.status);
        const counts = (r.workspace && r.workspace.chain_counts_by_status) || {};
        const totalChains = Object.values(counts).reduce((a, b) => a + Number(b || 0), 0);
        const card = el(
          'div',
          {
            className: `run-item${r.run_id === currentRunId ? ' active' : ''}`,
            onclick: () => selectRun(r.run_id)
          },
          el(
            'div',
            { className: 'run-item-top' },
            el('div', { className: 'row' },
              el('span', { className: `dot ${statusCls}` }),
              el('span', { className: 'run-id', title: r.run_id }, r.run_id)
            ),
            el('span', { className: `badge ${statusCls}` }, `${r.progress_pct ?? 0}%`)
          ),
          el(
            'div',
            { className: 'run-meta' },
            el('span', null, `${r.command || 'run'} · ${r.source || 'cli'}`),
            el('span', null, fmtDuration(r.elapsed_ms))
          ),
          el(
            'div',
            { className: 'run-meta' },
            el('span', null, fmtDateTime(r.started_at)),
            el('span', null, `${totalChains} chain(s)`)
          )
        );
        return card;
      });
      list.replaceChildren(...items);
    }

    function renderEmptyWorkspace(statusData) {
      const main = document.getElementById('mainContent');
      const ws = (statusData && statusData.workspace) || {};
      const srcRow = el('div', { className: 'row', style: 'justify-content:center;margin-top:12px;' });
      Object.entries(ws.source_statuses || {}).forEach(([k, v]) => {
        srcRow.appendChild(el('span', { className: `badge ${safeToken(v)}` }, `${k}: ${v}`));
      });
      main.replaceChildren(
        el(
          'section',
          { className: 'card empty-state' },
          el('h3', { style: 'margin-top:0;color:var(--text);' }, `Workspace: ${ws.workspace_name || currentProject || '-'}`),
          el('p', null, 'No run history recorded yet. Trigger a pipeline from CLI and this dashboard will update automatically:'),
          el('pre', { style: 'display:inline-block;text-align:left;' }, `wallfacer run --workspace <workspace-dir> --verify --close`),
          srcRow
        )
      );
      document.getElementById('exportSarifBtn').disabled = true;
    }

    function renderRunDetail(run) {
      const main = document.getElementById('mainContent');
      const statusCls = safeToken(run.status);
      const ws = run.workspace || (run.result && run.result.workspace) || {};
      const tel = run.telemetry || (run.result && run.result.telemetry) || {};
      const chains = run.chains || (run.result && run.result.chains) || [];
      const stages = run.stages || [];
      const events = run.events || [];
      const pct = Number(run.progress_pct ?? (run.status === 'completed' ? 100 : 0));

      document.getElementById('exportSarifBtn').disabled = !run.has_sarif;

      // 1. Run Progress & Pipeline Stepper Card
      const headerRow = el(
        'div',
        { className: 'row', style: 'justify-content:space-between;' },
        el(
          'div',
          { className: 'row' },
          el('span', { className: `dot ${statusCls}` }),
          el('strong', { style: 'font-size:15px;' }, run.run_id || ''),
          el('span', { className: `badge ${statusCls}` }, run.status || 'unknown'),
          el('span', { className: 'badge' }, `cmd: ${run.command || 'run'}`),
          el('span', { className: 'badge' }, `source: ${run.source || 'cli'}`)
        ),
        el(
          'div',
          { className: 'muted' },
          `Started ${fmtDateTime(run.started_at)} · Elapsed ${fmtDuration(run.elapsed_ms)} · ${pct}%`
        )
      );

      const barWrap = el(
        'div',
        { className: 'progress-bar-wrap' },
        el('div', {
          className: `progress-bar-fill${run.status === 'failed' ? ' failed' : ''}`,
          style: `width:${Math.max(0, Math.min(100, pct))}%`
        })
      );

      const stepper = el(
        'div',
        { className: 'stepper' },
        ...stages.map(s => {
          const sCls = safeToken(s.status);
          return el(
            'div',
            { className: `step-box ${sCls}` },
            el(
              'div',
              { className: 'step-head' },
              el('span', null, s.label || s.id),
              el('span', { className: `badge ${sCls}` }, s.status || 'pending')
            ),
            el('div', { className: 'step-detail' }, s.detail || (s.status === 'skipped' ? 'Not requested' : '-')),
            el('div', { className: 'step-detail' }, s.elapsed_ms ? fmtDuration(s.elapsed_ms) : '')
          );
        })
      );

      const progressCardChildren = [
        el('h3', { className: 'card-title' }, el('span', null, 'Pipeline Progress'), el('span', null, run.current_stage ? `Active: ${run.current_stage}` : 'Idle')),
        headerRow,
        barWrap,
        stepper
      ];
      if (run.error) {
        progressCardChildren.push(el('pre', { style: 'color:var(--danger);border-color:rgba(251,113,133,0.45);' }, `Error: ${run.error}`));
      }
      const progressCard = el('section', { className: 'card' }, ...progressCardChildren);

      // 2. KPI Overview Card
      const counts = ws.chain_counts_by_status || {};
      let exploitable = 0;
      let needsCheck = 0;
      let mitigated = 0;
      let closed = 0;
      if (chains.length > 0) {
        chains.forEach((c) => {
          const st = String(c.status || '').toLowerCase();
          if (st === 'exploitable') exploitable += 1;
          else if (st === 'needs_sandbox_check') needsCheck += 1;
          else if (st === 'mitigated') mitigated += 1;
          else if (st === 'closed') closed += 1;
        });
      } else {
        exploitable = Number(counts.exploitable || 0);
        needsCheck = Number(counts.needs_sandbox_check || 0);
        mitigated = Number(counts.mitigated || 0);
        closed = Number(counts.closed || 0);
      }
      const totalChains = chains.length || (exploitable + needsCheck + mitigated + closed);
      const closedOrMitigated = mitigated + closed;
      const closureRate = totalChains ? Math.round((closedOrMitigated / totalChains) * 100) : 0;

      const srcRow = el('div', { className: 'row', style: 'margin-top:12px;' });
      Object.entries(ws.source_statuses || {}).forEach(([k, v]) => {
        srcRow.appendChild(el('span', { className: `badge ${safeToken(v)}` }, `${k}: ${v}`));
      });

      const kpiCard = el(
        'section',
        { className: 'card' },
        el('h3', { className: 'card-title' }, el('span', null, 'Workspace & Risk Overview'), el('span', null, tel.sandbox_backend ? `Sandbox: ${tel.sandbox_backend}` : '')),
        el(
          'div',
          { className: 'kpi-grid' },
          el('div', { className: 'kpi' },
            el('div', { className: 'kpi-label' }, 'Security Graph'),
            el('div', { className: 'kpi-value' }, `${ws.node_count ?? 0} / ${ws.edge_count ?? 0}`),
            el('div', { className: 'kpi-sub' }, `Nodes / Edges · Unaligned: ${(ws.unaligned_node_ids || []).length}`)
          ),
          el('div', { className: 'kpi' },
            el('div', { className: 'kpi-label' }, 'Attack Chains'),
            el('div', { className: 'kpi-value' }, String(totalChains)),
            el('div', { className: 'kpi-sub' }, `Exploitable: ${exploitable} · Check: ${needsCheck}`)
          ),
          el('div', { className: 'kpi' },
            el('div', { className: 'kpi-label' }, 'Closure / Mitigated'),
            el('div', { className: 'kpi-value', style: 'color:var(--ok);' }, `${closureRate}%`),
            el('div', { className: 'kpi-sub' }, `Closed: ${closed} · Mitigated: ${mitigated}`)
          ),
          el('div', { className: 'kpi' },
            el('div', { className: 'kpi-label' }, 'Telemetry'),
            el('div', { className: 'kpi-value' }, fmtDuration(run.elapsed_ms)),
            el('div', { className: 'kpi-sub' }, `Tokens: ${tel.total_tokens ?? 0}`)
          )
        ),
        srcRow
      );

      // 3. Timeline Card
      const timelineBox = el(
        'div',
        { className: 'timeline' },
        ...(events.length
          ? events.slice().reverse().map(ev =>
              el(
                'div',
                { className: 'event-row' },
                el('span', { className: 'event-ts' }, fmtTime(ev.ts)),
                el('span', { className: 'badge' }, ev.stage || 'info'),
                el('span', null, ev.message || '')
              )
            )
          : [el('div', { className: 'muted' }, 'No stage events recorded for this run.')])
      );
      const timelineCard = el(
        'section',
        { className: 'card' },
        el('h3', { className: 'card-title' }, el('span', null, 'Execution Timeline'), el('span', null, `${events.length} event(s)`)),
        timelineBox
      );

      // 4. Attack Chains Card
      const chainNodes = chains.length
        ? chains.map(c => {
            const cStatus = safeToken(c.status);
            const cImpact = safeToken(c.impact_level || 'low');
            const svgWrap = el('div', { className: 'chain-svg-wrap' }, buildChainSvg(c));
            const gateItems = (c.gates || []).map(g =>
              el(
                'li',
                { style: 'margin-bottom:4px;font-size:12px;' },
                el('code', null, `P${g.priority} ${g.stage}`),
                ` (${g.layer}): `,
                el('b', null, g.verdict || ''),
                ` — ${g.description || ''}`
              )
            );
            const remNodes = (c.remediations || []).map(r =>
              el(
                'div',
                { style: 'margin-top:8px;' },
                el('span', { className: 'badge' }, r.estimated_cost || 'cost'),
                ` ${r.title || ''}`,
                r.patch_preview ? el('pre', null, r.patch_preview) : null
              )
            );
            const details = el(
              'details',
              null,
              el('summary', null, `Details: ${(c.gates || []).length} gate(s), ${(c.remediations || []).length} remediation(s), ${(c.closure_evidences || []).length} closure proof(s)`),
              el('ul', { style: 'padding-left:18px;margin:8px 0;' }, ...gateItems),
              ...remNodes
            );
            return el(
              'div',
              { className: 'chain-card' },
              el(
                'div',
                { className: 'row', style: 'justify-content:space-between;' },
                el(
                  'div',
                  { className: 'row' },
                  el('strong', null, c.chain_id || ''),
                  el('span', { className: `badge ${cStatus}` }, c.status || ''),
                  el('span', { className: `badge ${cImpact}` }, `impact=${c.impact_level || 'low'}`),
                  c.broken_stage ? el('span', { className: 'badge completed' }, `broken@${c.broken_stage}`) : null
                ),
                el('span', { className: 'muted' }, `verification=${c.verification_level || '-'}`)
              ),
              svgWrap,
              details
            );
          })
        : [el('div', { className: 'muted' }, 'No attack chains recorded in this run.')];

      const chainsCard = el(
        'section',
        { className: 'card' },
        el('h3', { className: 'card-title' }, el('span', null, 'Attack Chains & Kill Chain Gates'), el('span', null, `${chains.length} chain(s)`)),
        ...chainNodes
      );

      main.replaceChildren(progressCard, kpiCard, timelineCard, chainsCard);
    }

    async function selectRun(runId) {
      currentRunId = runId;
      renderRunsSidebar(runsCache);
      if (!currentProject || !runId) return;
      try {
        const detail = await apiGet(`/api/workspaces/${encodeURIComponent(currentProject)}/runs/${encodeURIComponent(runId)}`);
        renderRunDetail(detail);
      } catch (err) {
        console.error('Failed to load run detail', err);
      }
    }

    async function refreshWorkspaceRuns(preserveSelection = true) {
      if (!currentProject) return;
      const data = await apiGet(`/api/workspaces/${encodeURIComponent(currentProject)}/runs`);
      runsCache = data.runs || [];
      if (!runsCache.length) {
        currentRunId = null;
        renderRunsSidebar([]);
        const statusData = await apiGet(`/api/workspaces/${encodeURIComponent(currentProject)}/status`);
        renderEmptyWorkspace(statusData);
        return;
      }
      if (!preserveSelection || !currentRunId || !runsCache.some(r => r.run_id === currentRunId)) {
        currentRunId = runsCache[0].run_id;
      }
      renderRunsSidebar(runsCache);
      await selectRun(currentRunId);
    }

    function connectEventStream() {
      if (eventSource) { eventSource.close(); eventSource = null; }
      if (pollTimer) { clearInterval(pollTimer); pollTimer = null; }
      if (!currentProject) return;

      if (typeof EventSource !== 'undefined') {
        const url = `/api/workspaces/${encodeURIComponent(currentProject)}/events`;
        eventSource = new EventSource(url);
        eventSource.onopen = () => setLiveIndicator(true, 'SSE Live');
        eventSource.addEventListener('snapshot', async (ev) => {
          try {
            const payload = JSON.parse(ev.data);
            runsCache = payload.runs || [];
            if (!runsCache.length) {
              currentRunId = null;
              renderRunsSidebar([]);
              const statusData = await apiGet(`/api/workspaces/${encodeURIComponent(currentProject)}/status`);
              renderEmptyWorkspace(statusData);
              return;
            }
            const activeStillExists = currentRunId && runsCache.some(r => r.run_id === currentRunId);
            if (!activeStillExists) {
              currentRunId = runsCache[0].run_id;
            }
            renderRunsSidebar(runsCache);
            await selectRun(currentRunId);
          } catch (err) {
            console.error('SSE snapshot error', err);
          }
        });
        eventSource.onerror = () => {
          setLiveIndicator(false, 'Reconnecting');
        };
      } else {
        setLiveIndicator(true, 'Polling');
        pollTimer = setInterval(() => refreshWorkspaceRuns(true), 2000);
      }
    }

    async function exportCurrentSarif() {
      if (!currentProject || !currentRunId) return;
      const sarif = await apiGet(`/api/workspaces/${encodeURIComponent(currentProject)}/runs/${encodeURIComponent(currentRunId)}/sarif`);
      const blob = new Blob([JSON.stringify(sarif, null, 2)], { type: 'application/json' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `${currentProject}-${currentRunId}.sarif.json`;
      a.click();
      URL.revokeObjectURL(url);
    }

    async function init() {
      document.getElementById('exportSarifBtn').addEventListener('click', exportCurrentSarif);
      const data = await apiGet('/api/workspaces');
      const modeBadge = document.getElementById('modeBadge');
      modeBadge.textContent = data.read_only ? 'READ-ONLY' : 'DISPLAY MODE';
      const sel = document.getElementById('wsSelect');
      sel.replaceChildren();
      (data.workspaces || []).forEach(w => {
        const opt = document.createElement('option');
        opt.value = w.project_id;
        opt.textContent = `${w.name} (${w.project_id})`;
        sel.appendChild(opt);
      });
      if (data.workspaces && data.workspaces.length) {
        currentProject = data.workspaces[0].project_id;
        sel.addEventListener('change', async () => {
          currentProject = sel.value;
          currentRunId = null;
          await refreshWorkspaceRuns(false);
          connectEventStream();
        });
        await refreshWorkspaceRuns(false);
        connectEventStream();
      } else {
        setLiveIndicator(false, 'No Workspace');
        document.getElementById('runsList').replaceChildren(el('div', { className: 'muted' }, 'No workspaces loaded.'));
      }
    }

    init().catch(err => {
      setLiveIndicator(false, 'Offline');
      console.error('Dashboard init failed', err);
    });
  </script>
</body>
</html>
"""

__all__ = ["DASHBOARD_HTML"]
