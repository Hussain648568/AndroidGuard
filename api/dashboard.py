"""Simple, zero-dependency HTML dashboard served at `/` for the AndroidGuard Analysis API."""

DASHBOARD_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>AndroidGuard Server</title>
<style>
  :root {
    --bg: #0b1120;
    --card: #111827;
    --border: #1f2937;
    --text: #e5e7eb;
    --muted: #9ca3af;
    --accent: #38bdf8;
    --ok: #22c55e;
    --warn: #f59e0b;
    --err: #ef4444;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
    background: var(--bg);
    color: var(--text);
    line-height: 1.5;
  }
  .wrap { max-width: 1120px; margin: 0 auto; padding: 24px 20px 48px; }
  header {
    display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between;
    gap: 12px; padding-bottom: 18px; border-bottom: 1px solid var(--border);
  }
  .brand { display: flex; align-items: center; gap: 10px; }
  .dot { width: 10px; height: 10px; border-radius: 50%; background: var(--ok); box-shadow: 0 0 8px var(--ok); }
  .dot.busy { background: var(--warn); box-shadow: 0 0 8px var(--warn); }
  h1 { font-size: 18px; font-weight: 600; margin: 0; letter-spacing: -0.01em; }
  .meta { display: flex; flex-wrap: wrap; align-items: center; gap: 8px; font-size: 12px; color: var(--muted); }
  .pill {
    background: var(--card); border: 1px solid var(--border); border-radius: 999px;
    padding: 4px 10px; color: var(--text); font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px;
  }
  .btn {
    background: var(--card); border: 1px solid var(--border); color: var(--text);
    border-radius: 8px; padding: 6px 12px; font-size: 12px; cursor: pointer; text-decoration: none;
  }
  .btn:hover { border-color: var(--accent); color: var(--accent); }
  .btn.danger:hover { border-color: var(--err); color: var(--err); }
  .grid {
    display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
    gap: 14px; margin: 20px 0 26px;
  }
  .card {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px;
  }
  .card .label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; }
  .card .val { font-size: 26px; font-weight: 600; margin-top: 4px; }
  .card .sub { font-size: 12px; color: var(--muted); margin-top: 2px; }
  h2 { font-size: 14px; font-weight: 600; color: var(--muted); text-transform: uppercase; letter-spacing: 0.05em; margin: 24px 0 10px; }
  .table-box {
    background: var(--card); border: 1px solid var(--border); border-radius: 12px; overflow-x: auto;
  }
  table { width: 100%; border-collapse: collapse; font-size: 13px; text-align: left; }
  th, td { padding: 11px 14px; border-bottom: 1px solid var(--border); white-space: nowrap; }
  th { font-size: 11px; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em; font-weight: 600; }
  tr:last-child td { border-bottom: none; }
  td.wrap-cell { white-space: normal; max-width: 340px; color: var(--muted); font-size: 12px; }
  .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; }
  .badge {
    display: inline-block; padding: 2px 8px; border-radius: 999px; font-size: 11px; font-weight: 600;
    background: #1f2937; color: var(--text);
  }
  .badge.ok { background: rgba(34,197,94,0.14); color: #4ade80; }
  .badge.warn { background: rgba(245,158,11,0.14); color: #fbbf24; }
  .badge.err { background: rgba(239,68,68,0.14); color: #f87171; }
  .badge.info { background: rgba(56,189,248,0.14); color: #7dd3fc; }
  .empty { padding: 22px; text-align: center; color: var(--muted); font-size: 13px; }
  dialog {
    background: var(--card); color: var(--text); border: 1px solid var(--border);
    border-radius: 12px; max-width: 780px; width: 92vw; padding: 0;
  }
  dialog::backdrop { background: rgba(0, 0, 0, 0.72); }
  .dlg-head {
    display: flex; justify-content: space-between; align-items: center;
    padding: 12px 16px; border-bottom: 1px solid var(--border); font-size: 13px; font-weight: 600;
  }
  pre {
    margin: 0; padding: 16px; max-height: 68vh; overflow: auto;
    font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 12px; color: #cbd5e1;
  }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div class="brand">
      <span id="statusDot" class="dot"></span>
      <h1>AndroidGuard Static Analysis Server</h1>
    </div>
    <div class="meta">
      <span id="rulesPill" class="pill">Rules: ...</span>
      <span id="timeoutPill" class="pill">Tier-1: ...</span>
      <button class="btn" onclick="refresh()">Refresh</button>
      <a class="btn" href="/docs" target="_blank">API Docs</a>
    </div>
  </header>

  <div class="grid">
    <div class="card">
      <div class="label">Active Queue</div>
      <div id="kpiQueue" class="val">0</div>
      <div id="kpiQueueSub" class="sub">Idle</div>
    </div>
    <div class="card">
      <div class="label">Cached Reports</div>
      <div id="kpiCache" class="val">0</div>
      <div id="kpiCacheSub" class="sub">FlowDroid: 0 &bull; Fallback: 0</div>
    </div>
    <div class="card">
      <div class="label">Indexed Code Paths</div>
      <div id="kpiPaths" class="val">0</div>
      <div id="kpiLast" class="sub">Updated just now</div>
    </div>
  </div>

  <h2>Recent Jobs</h2>
  <div class="table-box">
    <table>
      <thead>
        <tr>
          <th>Run ID</th>
          <th>SHA-256</th>
          <th>Status</th>
          <th>Engine</th>
          <th>Stage</th>
          <th>Action</th>
        </tr>
      </thead>
      <tbody id="jobsBody">
        <tr><td colspan="6" class="empty">No jobs queued in this server session.</td></tr>
      </tbody>
    </table>
  </div>

  <h2>Cached Static Reports</h2>
  <div class="table-box">
    <table>
      <thead>
        <tr>
          <th>SHA-256</th>
          <th>APK</th>
          <th>Engine</th>
          <th>Tier-1 Outcome</th>
          <th>Coverage</th>
          <th>Sensitive Sources</th>
          <th>Findings</th>
          <th>Rules</th>
          <th></th>
        </tr>
      </thead>
      <tbody id="cacheBody">
        <tr><td colspan="9" class="empty">No cached reports yet.</td></tr>
      </tbody>
    </table>
  </div>
</div>

<dialog id="jsonModal">
  <div class="dlg-head">
    <span id="modalTitle">Report JSON</span>
    <button class="btn" onclick="document.getElementById('jsonModal').close()">Close</button>
  </div>
  <pre id="modalPre"></pre>
</dialog>

<script>
function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
}
function statusBadge(st) {
  if (st === 'success' || st === 'full') return 'ok';
  if (st === 'running' || st === 'queued' || st === 'limited' || st === 'tier2_heuristic') return 'warn';
  if (st === 'failed' || st === 'cancelled') return 'err';
  return 'info';
}
async function cancelJob(id) {
  await fetch('/api/v1/cancel/' + encodeURIComponent(id), { method: 'POST' });
  refresh();
}
async function inspectCache(sha) {
  const res = await fetch('/api/v1/cache/check/' + encodeURIComponent(sha));
  const data = await res.json();
  document.getElementById('modalTitle').textContent = 'Cached Report • ' + sha.slice(0, 12);
  document.getElementById('modalPre').textContent = JSON.stringify(data.report || data, null, 2);
  document.getElementById('jsonModal').showModal();
}
async function inspectRun(id) {
  const res = await fetch('/api/v1/report/' + encodeURIComponent(id));
  const data = await res.json();
  document.getElementById('modalTitle').textContent = 'Run Report • ' + id.slice(0, 8);
  document.getElementById('modalPre').textContent = JSON.stringify(data, null, 2);
  document.getElementById('jsonModal').showModal();
}
async function refresh() {
  try {
    const res = await fetch('/api/v1/dashboard/summary');
    const d = await res.json();
    document.getElementById('rulesPill').textContent = 'Rules: ' + d.rules_version;
    document.getElementById('timeoutPill').textContent = 'Tier-1: ' + d.configured_timeout_seconds + 's';

    const busy = d.active_jobs_count > 0;
    document.getElementById('statusDot').className = busy ? 'dot busy' : 'dot';
    document.getElementById('kpiQueue').textContent = d.active_jobs_count;
    document.getElementById('kpiQueueSub').textContent = busy ? 'Scan in progress' : 'Idle & ready';

    document.getElementById('kpiCache').textContent = d.cached_count;
    document.getElementById('kpiCacheSub').textContent = 'FlowDroid: ' + d.flowdroid_count + ' • Fallback: ' + d.fallback_count;
    document.getElementById('kpiPaths').textContent = d.total_findings_count;
    document.getElementById('kpiLast').textContent = 'Updated ' + new Date().toLocaleTimeString();

    const jb = document.getElementById('jobsBody');
    if (!d.jobs.length) {
      jb.innerHTML = '<tr><td colspan="6" class="empty">No jobs queued in this server session.</td></tr>';
    } else {
      jb.innerHTML = d.jobs.map(j => `
        <tr>
          <td class="mono">${esc(j.run_id.slice(0, 8))}</td>
          <td class="mono">${esc((j.sha256 || '').slice(0, 12))}</td>
          <td><span class="badge ${statusBadge(j.status)}">${esc(j.status)}</span></td>
          <td>${esc(j.engine || '-')}</td>
          <td class="wrap-cell">${esc(j.stage || '')}</td>
          <td>${
            (j.status === 'running' || j.status === 'queued')
              ? `<button class="btn danger" onclick="cancelJob('${esc(j.run_id)}')">Cancel</button>`
              : (j.status === 'success'
                  ? `<button class="btn" onclick="inspectRun('${esc(j.run_id)}')">JSON</button>`
                  : '-')
          }</td>
        </tr>
      `).join('');
    }

    const cb = document.getElementById('cacheBody');
    if (!d.cached_reports.length) {
      cb.innerHTML = '<tr><td colspan="9" class="empty">No cached reports yet.</td></tr>';
    } else {
      cb.innerHTML = d.cached_reports.map(r => `
        <tr>
          <td class="mono">${esc(r.sha256.slice(0, 12))}</td>
          <td class="mono">${esc(r.apk_name)}</td>
          <td><span class="badge ${r.engine === 'FlowDroid' ? 'ok' : 'info'}">${esc(r.engine)}</span></td>
          <td class="mono">${esc(r.tier1_outcome)}</td>
          <td><span class="badge ${statusBadge(r.static_coverage)}">${esc(r.static_coverage)}</span></td>
          <td class="mono">${r.identified_sources} / ${r.network_sink_paths}</td>
          <td class="mono">${r.findings_count}</td>
          <td class="mono">${esc(r.rules_version || 'pre-v1.3.1')}</td>
          <td><button class="btn" onclick="inspectCache('${esc(r.sha256)}')">JSON</button></td>
        </tr>
      `).join('');
    }
  } catch (e) {
    document.getElementById('kpiLast').textContent = 'Connection lost';
  }
}
refresh();
setInterval(refresh, 4000);
</script>
</body>
</html>
"""
