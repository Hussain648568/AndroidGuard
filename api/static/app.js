const $ = (s) => document.querySelector(s);

let scansData = [];
let activeReportRow = null;
let activeReportFull = null;
let showAllFindings = false;
let currentUploadPoll = null;
let currentRunId = null;
let trackingExternalRun = false;
let currentRunPollErrors = 0;

function esc(s) {
  return String(s ?? "").replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
  }[c]));
}

function formatBytes(bytes) {
  const b = Number(bytes || 0);
  if (b < 1024) return `${b} B`;
  const kb = b / 1024;
  if (kb < 1024) return `${kb.toFixed(1)} KB`;
  const mb = kb / 1024;
  if (mb < 1024) return `${mb.toFixed(1)} MB`;
  return `${(mb / 1024).toFixed(2)} GB`;
}

function formatRulesPill(raw) {
  const txt = String(raw || "unknown");
  const parts = txt.split("/").map((x) => x.trim());
  if (parts.length === 2) {
    const tagShort = parts[0].replace("-rules-frozen", "");
    return `Rules <b>${esc(tagShort)}</b> (${esc(parts[1])})`;
  }
  return `Rules <b>${esc(txt)}</b>`;
}

function formatRelativeDayAndTime(isoStr) {
  if (!isoStr) return { day: "–", time: "No scans yet", combined: "–" };
  const dt = new Date(isoStr);
  if (Number.isNaN(dt.getTime())) return { day: "–", time: "Unknown", combined: "–" };
  const now = new Date();
  const startOfToday = new Date(now.getFullYear(), now.getMonth(), now.getDate());
  const startOfDt = new Date(dt.getFullYear(), dt.getMonth(), dt.getDate());
  const diffDays = Math.round((startOfToday - startOfDt) / 86400000);
  const timeStr = dt.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

  let dayStr;
  if (diffDays === 0) dayStr = "Today";
  else if (diffDays === 1) dayStr = "Yesterday";
  else if (diffDays > 1 && diffDays < 7) dayStr = `${diffDays} days ago`;
  else dayStr = dt.toLocaleDateString([], { month: "short", day: "numeric" });

  const combined = diffDays <= 1 ? `${dayStr} ${timeStr}` : dayStr;
  return { day: dayStr, time: timeStr, combined };
}

function formatMethod(engine) {
  return String(engine || "").toLowerCase() === "flowdroid" ? "Tier 1" : "Tier 2 fallback";
}

function formatTier1Outcome(raw) {
  const s = String(raw || "").trim();
  const low = s.toLowerCase();
  if (!s || low === "pre-v1.2 cache" || low === "unknown") {
    return { text: "Older scan, not recorded", old: true };
  }
  if (low === "success") return { text: "Finished", old: false };
  const tm = low.match(/^timeout\s+(\d+)s$/);
  if (tm) return { text: `Timed out after ${tm[1]} s`, old: false };
  if (low === "oom") return { text: "Ran out of memory", old: false };
  if (low.startsWith("crash")) {
    const inner = s.replace(/^crash\s*/i, "").trim();
    return { text: inner ? `Crashed ${inner}` : "Crashed", old: false };
  }
  return { text: s, old: false };
}

function formatCoverage(cov) {
  const low = String(cov || "").toLowerCase();
  if (low === "full") return { label: "Full", cls: "b-ok" };
  if (low === "limited") return { label: "Limited", cls: "b-warn" };
  return { label: "Heuristic", cls: "b-info" };
}

function formatCoverageReason(row) {
  const raw = String(row.static_coverage_reason || "");
  const cov = formatCoverage(row.static_coverage).label;
  if (cov === "Full") {
    return "Full. Tier 1 (FlowDroid) completed, so data-flow paths are exact.";
  }
  const reasons = [];
  if (raw.includes("Flutter native bundle")) {
    reasons.push("Flutter apps keep most logic in a native bundle that static analysis cannot read.");
  }
  if (raw.includes("React Native / Hermes")) {
    reasons.push("React Native apps keep their logic in Hermes bytecode that static analysis cannot read, so 0 findings does not mean clean.");
  }
  if (raw.includes("heavy native/reflection blind spots")) {
    reasons.push("Heavy native code and reflection hide parts of the app from static analysis.");
  }
  if (!reasons.length) {
    if (cov === "Limited") reasons.push("Parts of the app could not be inspected statically.");
    else reasons.push("Tier 2 scanned bytecode structures heuristically without full FlowDroid pointer tracking.");
  }
  const detail = raw.includes("limited:") ? ` (${raw.split("limited:")[1].trim()})` : "";
  return `${cov}. ${reasons.join(" ")}${detail}`;
}

function renderRows() {
  const q = ($("#q").value || "").trim().toLowerCase();
  const filtered = scansData.filter((r) => {
    const hay = `${r.app_label || ""} ${r.package_name || ""} ${r.sha256 || ""}`.toLowerCase();
    return !q || hay.includes(q);
  });

  if (!filtered.length) {
    $("#rows").innerHTML = `<tr><td colspan="7" class="empty">${
      scansData.length ? "No matching scans for your search." : "No saved scans yet. Drop or choose an APK above."
    }</td></tr>`;
    return;
  }

  $("#rows").innerHTML = filtered.map((r) => {
    const method = formatMethod(r.engine);
    const t1 = formatTier1Outcome(r.tier1_outcome);
    const cov = formatCoverage(r.static_coverage);
    const when = formatRelativeDayAndTime(r.scanned_at);
    const pkgText = r.package_name ? r.package_name : `package not recorded · ${r.sha256.slice(0, 12)}`;
    const netPaths = Number(r.network_sink_paths || 0);
    const idPaths = Number(r.identified_sources || 0);
    const pct = netPaths > 0 ? Math.min(100, Math.round((100 * idPaths) / netPaths)) : 0;
    const findingsText = (method === "Tier 1" && r.findings_count == null) ? "n/a" : String(r.findings_count ?? 0);

    return `<tr data-sha="${esc(r.sha256)}">
      <td>
        <div class="app">${esc(r.app_label || "Unnamed scan")}</div>
        <div class="pkg">${esc(pkgText)}</div>
      </td>
      <td class="hide-s small">${esc(when.combined)}</td>
      <td><span class="badge ${method === "Tier 1" ? "b-ok" : "b-info"}">${esc(method)}</span></td>
      <td>${t1.old ? `<span class="badge b-old">${esc(t1.text)}</span>` : esc(t1.text)}</td>
      <td><span class="badge ${cov.cls}">${esc(cov.label)}</span></td>
      <td class="num">${idPaths} of ${netPaths}<div class="bar"><i style="width:${pct}%"></i></div></td>
      <td class="hide-s num">${esc(findingsText)}</td>
    </tr>`;
  }).join("");

  document.querySelectorAll("#rows tr[data-sha]").forEach((tr) => {
    tr.onclick = () => {
      const row = scansData.find((x) => x.sha256 === tr.dataset.sha);
      if (row) openPanel(row);
    };
  });
}

function renderFindingsList() {
  const listEl = $("#p-findings");
  const btn = $("#showAllFindingsBtn");
  if (!activeReportFull) {
    listEl.innerHTML = `<div class="small">Loading findings...</div>`;
    btn.hidden = true;
    return;
  }
  const findings = Array.isArray(activeReportFull.findings) ? activeReportFull.findings : [];
  $("#p-findings-lbl").textContent = `Findings (${findings.length}) · source → sink`;

  if (!findings.length) {
    listEl.innerHTML = `<div class="small">No definitive static source-to-sink findings recorded in this report.</div>`;
    btn.hidden = true;
    return;
  }

  const limit = showAllFindings ? findings.length : Math.min(15, findings.length);
  listEl.innerHTML = findings.slice(0, limit).map((f) => {
    const src = f.source || {};
    const snk = f.sink || {};
    const srcText = src.target_signature || `${src.class || ""} ${src.method || ""}`.trim() || "Unknown source";
    const snkText = snk.target_signature || `${snk.class || ""} ${snk.method || ""}`.trim() || "Unknown sink";
    const conf = String(f.confidence || "HIGH").toUpperCase();
    const link = f.link_level ? `${f.link_level}` : "";
    const badgeCls = conf === "HIGH" ? "b-err" : (conf === "MEDIUM" ? "b-warn" : "b-old");
    return `<div class="finding-item">
      <div class="finding-top">
        <span class="badge ${badgeCls}">${esc(conf)}${link ? ` · ${esc(link)}` : ""}</span>
        <span class="small">${esc(src.category || "")}</span>
      </div>
      <div class="finding-flow">${esc(srcText)}</div>
      <div class="finding-arrow">&rarr;</div>
      <div class="finding-flow">${esc(snkText)}</div>
    </div>`;
  }).join("");

  if (findings.length > 15 && !showAllFindings) {
    btn.textContent = `Show all ${findings.length} findings`;
    btn.hidden = false;
  } else {
    btn.hidden = true;
  }
}

async function openPanel(row) {
  activeReportRow = row;
  activeReportFull = null;
  showAllFindings = false;

  const pkgText = row.package_name ? row.package_name : `package not recorded · ${row.sha256.slice(0, 12)}`;
  const method = formatMethod(row.engine);
  const t1 = formatTier1Outcome(row.tier1_outcome);

  $("#p-name").textContent = row.app_label || "Unnamed scan";
  $("#p-pkg").textContent = pkgText;
  if (method === "Tier 1") {
    $("#p-what").textContent = "Tier 1 (FlowDroid) finished within the time limit and produced this report.";
  } else if (t1.old) {
    $("#p-what").textContent = "Tier 2 fallback produced the report. This scan is from before Tier 1 outcome tracking, so how Tier 1 ended was not recorded.";
  } else {
    $("#p-what").textContent = `Tier 1 ${t1.text.toLowerCase()}, so Tier 2 fallback produced the report.`;
  }

  $("#p-cov").textContent = formatCoverageReason(row);
  $("#p-src").textContent = `${row.identified_sources} of ${row.network_sink_paths} network-sink code paths start from an identified sensitive source (location, contacts, device ID, database). The rest use generic APIs.`;
  $("#p-cats").innerHTML = "";
  const rulesText = row.rules_version || "before v1.3.1";
  $("#p-id").textContent = `${row.sha256.slice(0, 12)} · rules ${rulesText}`;

  renderFindingsList();
  $("#backdrop").hidden = false;
  $("#panel").classList.add("open");
  $("#panel").setAttribute("aria-hidden", "false");

  try {
    const res = await fetch(`/api/v1/scans/${encodeURIComponent(row.sha256)}`);
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const full = await res.json();
    if (activeReportRow && activeReportRow.sha256 === row.sha256) {
      activeReportFull = full;
      const cats = (full.static_sources_by_category && full.static_sources_by_category.categories) || {};
      const entries = Object.entries(cats);
      $("#p-cats").innerHTML = entries.map(([k, v]) => `<span class="badge b-old">${esc(k)}: ${v}</span>`).join("");
      renderFindingsList();
    }
  } catch (err) {
    $("#p-findings").innerHTML = `<div class="small">Could not load detailed findings (${esc(err.message)}).</div>`;
  }
}

function closePanel() {
  $("#panel").classList.remove("open");
  $("#panel").setAttribute("aria-hidden", "true");
  $("#backdrop").hidden = true;
  activeReportRow = null;
  activeReportFull = null;
}

function showScanCard({ title, sub, badgeText, badgeClass, stage, indeterminate, pct, canCancel, openRow }) {
  $("#scanCard").hidden = false;
  $("#scanTitle").textContent = title;
  $("#scanSub").textContent = sub || "";
  const badge = $("#scanTierBadge");
  badge.textContent = badgeText;
  badge.className = `badge ${badgeClass}`;
  const bar = $("#scanBar");
  if (indeterminate) {
    bar.classList.add("indeterminate");
    bar.style.width = "42%";
  } else {
    bar.classList.remove("indeterminate");
    bar.style.width = `${pct ?? 100}%`;
  }
  $("#scanStage").textContent = stage || "";
  $("#scanCancelBtn").hidden = !canCancel;
  $("#scanOpenBtn").hidden = !openRow;
  $("#scanDismissBtn").hidden = canCancel;
  if (openRow) {
    $("#scanOpenBtn").onclick = () => openPanel(openRow);
  }
}

function applyCompletedJobToCard(job, fallbackLabel) {
  const title = job.app_label || fallbackLabel || $("#scanTitle").textContent || "Scan";
  const sub = job.package_name || (job.sha256 ? `sha256 ${job.sha256.slice(0, 12)}` : $("#scanSub").textContent);

  if (job.status === "success") {
    const t1 = formatTier1Outcome(job.tier1_outcome || (job.engine === "FlowDroid" ? "success" : null));
    const method = formatMethod(job.engine);
    const foundRow = scansData.find((x) => x.sha256 === job.sha256);
    showScanCard({
      title,
      sub,
      badgeText: job.cached ? "Cache hit" : method,
      badgeClass: "b-ok",
      stage: job.cached ? "Loaded saved report instantly from SHA-256 cache." : `Scan complete (${method}; Tier 1: ${t1.text}).`,
      indeterminate: false,
      pct: 100,
      canCancel: false,
      openRow: foundRow || null,
    });
  } else {
    showScanCard({
      title,
      sub,
      badgeText: job.status === "cancelled" ? "Cancelled" : "Failed",
      badgeClass: job.status === "cancelled" ? "b-old" : "b-err",
      stage: job.error || job.stage || "Scan stopped.",
      indeterminate: false,
      pct: 100,
      canCancel: false,
    });
  }
}

function getSelectedTimeoutSeconds() {
  const sel = $("#t1TimeoutSelect");
  if (!sel || !sel.value) return null;
  if (sel.value === "custom") {
    const num = Number($("#t1TimeoutCustom")?.value);
    if (!Number.isFinite(num)) return NaN;
    return Math.round(num);
  }
  const parsed = Number(sel.value);
  return Number.isFinite(parsed) ? Math.round(parsed) : null;
}

function startPollingRun(runId, fallbackName) {
  currentRunId = runId;
  trackingExternalRun = false;
  currentRunPollErrors = 0;
  if (currentUploadPoll) clearInterval(currentUploadPoll);

  const pollOnce = async () => {
    try {
      const res = await fetch(`/api/v1/status/${encodeURIComponent(runId)}`);
      if (!res.ok) throw new Error(`Status HTTP ${res.status}`);
      currentRunPollErrors = 0;
      const st = await res.json();
      const label = st.app_label || fallbackName;
      const pkg = st.package_name || (st.sha256 ? `sha256 ${st.sha256.slice(0, 12)}` : "Scanning APK");

      if (st.status === "queued" || st.status === "running") {
        const tier = String(st.tier || "").toLowerCase();
        const isT2 = tier === "tier2" || String(st.stage || "").toLowerCase().includes("tier 2") || String(st.stage || "").toLowerCase().includes("fallback");
        showScanCard({
          title: label,
          sub: pkg,
          badgeText: st.status === "queued" ? "Queued" : (isT2 ? "Tier 2 fallback" : "Tier 1 running"),
          badgeClass: isT2 ? "b-warn" : "b-info",
          stage: st.stage || "Analyzing...",
          indeterminate: true,
          canCancel: true,
        });
        return;
      }

      clearInterval(currentUploadPoll);
      currentUploadPoll = null;
      await refresh();
      applyCompletedJobToCard(st, label);
    } catch (e) {
      currentRunPollErrors += 1;
      if (currentRunPollErrors >= 5) {
        clearInterval(currentUploadPoll);
        currentUploadPoll = null;
      }
    }
  };

  pollOnce();
  currentUploadPoll = setInterval(pollOnce, 900);
}

function uploadApkFile(file) {
  if (!file) return;
  if (!file.name.toLowerCase().endsWith(".apk")) {
    showScanCard({
      title: file.name,
      sub: "Invalid file type",
      badgeText: "Rejected",
      badgeClass: "b-err",
      stage: "Please select a valid .apk file.",
      indeterminate: false,
      pct: 100,
      canCancel: false,
    });
    return;
  }

  const customTimeout = getSelectedTimeoutSeconds();
  if (customTimeout !== null && (Number.isNaN(customTimeout) || customTimeout < 10 || customTimeout > 7200)) {
    showScanCard({
      title: file.name,
      sub: "Invalid Tier 1 timeout",
      badgeText: "Invalid limit",
      badgeClass: "b-err",
      stage: "Custom Tier 1 time limit must be between 10 and 7200 seconds.",
      indeterminate: false,
      pct: 100,
      canCancel: false,
    });
    return;
  }

  const fd = new FormData();
  fd.append("file", file);
  if (customTimeout !== null) {
    fd.append("flowdroid_timeout_seconds", String(customTimeout));
  }
  const xhr = new XMLHttpRequest();
  xhr.open("POST", "/api/v1/analyze");

  showScanCard({
    title: file.name,
    sub: `${formatBytes(file.size)}`,
    badgeText: "Uploading",
    badgeClass: "b-info",
    stage: "Uploading APK to local server...",
    indeterminate: false,
    pct: 10,
    canCancel: false,
  });

  xhr.upload.onprogress = (ev) => {
    if (ev.lengthComputable) {
      const pct = Math.max(5, Math.round((100 * ev.loaded) / ev.total));
      showScanCard({
        title: file.name,
        sub: `${formatBytes(file.size)}`,
        badgeText: "Uploading",
        badgeClass: "b-info",
        stage: `Uploading APK (${pct}%)...`,
        indeterminate: false,
        pct,
        canCancel: false,
      });
    }
  };

  xhr.onload = async () => {
    try {
      const data = JSON.parse(xhr.responseText || "{}");
      if (xhr.status >= 400) {
        showScanCard({
          title: file.name,
          sub: "Upload failed",
          badgeText: `HTTP ${xhr.status}`,
          badgeClass: "b-err",
          stage: data.detail || "Server rejected the file.",
          indeterminate: false,
          pct: 100,
          canCancel: false,
        });
        return;
      }
      if (data.cached) {
        await refresh();
        const foundRow = scansData.find((x) => x.sha256 === data.sha256);
        showScanCard({
          title: data.app_label || file.name,
          sub: data.package_name || "SHA-256 cache match",
          badgeText: "Cache hit",
          badgeClass: "b-ok",
          stage: "Already scanned before — loaded saved report instantly.",
          indeterminate: false,
          pct: 100,
          canCancel: false,
          openRow: foundRow || null,
        });
      } else if (data.run_id) {
        startPollingRun(data.run_id, file.name);
      }
    } catch (err) {
      showScanCard({
        title: file.name,
        sub: "Error",
        badgeText: "Error",
        badgeClass: "b-err",
        stage: err.message,
        indeterminate: false,
        pct: 100,
        canCancel: false,
      });
    }
  };

  xhr.onerror = () => {
    showScanCard({
      title: file.name,
      sub: "Network error",
      badgeText: "Offline",
      badgeClass: "b-err",
      stage: "Could not reach server during upload.",
      indeterminate: false,
      pct: 100,
      canCancel: false,
    });
  };

  xhr.send(fd);
}

async function refresh() {
  try {
    const res = await fetch("/api/v1/dashboard/summary");
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const d = await res.json();

    $("#rulesPill").innerHTML = formatRulesPill(d.rules_version);
    $("#timeoutPill").innerHTML = `Tier 1 time limit <b>${d.configured_timeout_seconds} s</b>`;
    $("#dropDesc").textContent = `Drop an .apk here or choose a file. Tier 1 runs first; if it takes longer than ${d.configured_timeout_seconds} s (or your selected limit), Tier 2 takes over so you always get a report.`;
    const defOpt = $("#t1DefaultOpt");
    if (defOpt) {
      const mins = Math.round(Number(d.configured_timeout_seconds || 1800) / 60);
      defOpt.textContent = mins >= 1
        ? `Server default (${d.configured_timeout_seconds} s / ${mins} min)`
        : `Server default (${d.configured_timeout_seconds} s)`;
    }

    const activeJobs = (d.jobs || []).filter((j) => j.status === "queued" || j.status === "running");
    const busy = d.active_jobs_count > 0;
    $("#statusDot").className = busy ? "dot busy" : "dot";
    $("#kServer").textContent = busy ? "Scanning" : "Running";
    $("#kServerSub").textContent = busy
      ? `${activeJobs[0]?.tier === "tier2" ? "Tier 2 fallback" : "Tier 1"} active`
      : "Idle, no scan in progress";

    $("#kSaved").textContent = String(d.cached_count ?? 0);
    $("#kSavedSub").textContent = `Tier 1: ${d.flowdroid_count ?? 0} · Tier 2: ${d.fallback_count ?? 0}`;

    const last = formatRelativeDayAndTime(d.last_scan_at);
    $("#kLastDay").textContent = last.day;
    $("#kLastTime").textContent = last.time;

    $("#kDisk").textContent = formatBytes(d.disk_used_bytes || 0);
    $("#kDiskSub").textContent = "runs/ folder";

    const pyLabel = d.python_found ? `Python ${d.python_version}` : "Python missing";
    const javaLabel = d.java_found ? "Java available" : "Java not found";
    $("#envLine").textContent = `${pyLabel} · ${javaLabel} · Data path: ${d.runs_dir || "runs/"}`;

    scansData = Array.isArray(d.cached_reports) ? d.cached_reports : [];
    renderRows();

    // Sync active or recently completed runs (handles external phone scans & throttled tabs so card never freezes on Tier 1)
    if (activeJobs.length && !currentUploadPoll) {
      const aj = activeJobs[0];
      const isT2 = aj.tier === "tier2" || String(aj.stage || "").toLowerCase().includes("fallback");
      trackingExternalRun = true;
      currentRunId = aj.run_id;
      showScanCard({
        title: aj.app_label || `Active scan (${aj.run_id.slice(0, 8)})`,
        sub: aj.package_name || (aj.sha256 ? `sha256 ${aj.sha256.slice(0, 12)}` : ""),
        badgeText: aj.status === "queued" ? "Queued" : (isT2 ? "Tier 2 fallback" : "Tier 1 running"),
        badgeClass: isT2 ? "b-warn" : "b-info",
        stage: aj.stage || "Analyzing...",
        indeterminate: true,
        canCancel: true,
      });
    } else if (!activeJobs.length && (trackingExternalRun || (!$("#scanCard").hidden && !$("#scanCancelBtn").hidden))) {
      const finished = currentRunId ? (d.jobs || []).find((j) => j.run_id === currentRunId) : null;
      trackingExternalRun = false;
      if (currentUploadPoll) {
        clearInterval(currentUploadPoll);
        currentUploadPoll = null;
      }
      if (finished && finished.status && finished.status !== "queued" && finished.status !== "running") {
        applyCompletedJobToCard(finished);
      } else {
        $("#scanCard").hidden = true;
      }
    }
  } catch (e) {
    $("#statusDot").className = "dot off";
    $("#kServer").textContent = "Offline";
    $("#kServerSub").textContent = "Could not reach backend";
  }
}

$("#close").onclick = closePanel;
$("#backdrop").onclick = closePanel;
$("#showAllFindingsBtn").onclick = () => {
  showAllFindings = true;
  renderFindingsList();
};

$("#downloadBtn").onclick = () => {
  if (!activeReportRow) return;
  window.location.href = `/api/v1/scans/${encodeURIComponent(activeReportRow.sha256)}?download=1`;
};

$("#del").onclick = async () => {
  if (!activeReportRow) return;
  const ok = confirm("Delete this saved result? The next upload of this APK will be scanned again.");
  if (!ok) return;
  const res = await fetch(`/api/v1/cache/${encodeURIComponent(activeReportRow.sha256)}`, { method: "DELETE" });
  if (res.ok) {
    closePanel();
    await refresh();
  }
};

$("#scanCancelBtn").onclick = async () => {
  if (!currentRunId) return;
  await fetch(`/api/v1/cancel/${encodeURIComponent(currentRunId)}`, { method: "POST" });
  if (currentUploadPoll) {
    clearInterval(currentUploadPoll);
    currentUploadPoll = null;
  }
  await refresh();
  showScanCard({
    title: $("#scanTitle").textContent,
    sub: $("#scanSub").textContent,
    badgeText: "Cancelled",
    badgeClass: "b-old",
    stage: "Scan cancelled by user.",
    indeterminate: false,
    pct: 100,
    canCancel: false,
  });
};

$("#scanDismissBtn").onclick = () => {
  $("#scanCard").hidden = true;
};

$("#t1TimeoutSelect").onchange = () => {
  const isCustom = $("#t1TimeoutSelect").value === "custom";
  $("#t1TimeoutCustom").hidden = !isCustom;
  if (isCustom) $("#t1TimeoutCustom").focus();
};

$("#chooseBtn").onclick = () => $("#apkInput").click();
$("#apkInput").onchange = (ev) => {
  const f = ev.target.files && ev.target.files[0];
  if (f) uploadApkFile(f);
  ev.target.value = "";
};

const dz = $("#dropZone");
dz.ondragover = (e) => { e.preventDefault(); dz.classList.add("dragover"); };
dz.ondragleave = () => dz.classList.remove("dragover");
dz.ondrop = (e) => {
  e.preventDefault();
  dz.classList.remove("dragover");
  const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
  if (f) uploadApkFile(f);
};

$("#q").oninput = renderRows;

const savedTheme = localStorage.getItem("ag_theme");
document.documentElement.dataset.theme = savedTheme === "dark" ? "dark" : "light";

$("#theme").onclick = () => {
  const r = document.documentElement;
  const next = r.dataset.theme === "dark" ? "light" : "dark";
  r.dataset.theme = next;
  localStorage.setItem("ag_theme", next);
};

refresh();
setInterval(refresh, 4000);
