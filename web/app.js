/* Sentinel AI Dashboard Controller — clean, readable, zero external dependencies */

const state = {
  token: localStorage.getItem("sentinel_token") || "",
  user: null,
  needsSetup: false,
  authMode: "login",
  latestReport: null,
  issueFilter: "all",
  pendingApproval: null,
};

const $ = (id) => document.getElementById(id);

function escapeHtml(text) {
  const div = document.createElement("div");
  div.textContent = String(text ?? "");
  return div.innerHTML;
}

function toast(message, type = "info") {
  const el = document.createElement("div");
  el.className = `toast ${type === "ok" ? "toast-ok" : type === "err" ? "toast-err" : ""}`;
  el.textContent = message;
  $("toast-container").appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

async function api(path, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (state.token) headers.Authorization = `Bearer ${state.token}`;
  const res = await fetch(path, { ...options, headers });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    throw new Error(data.detail || data.message || `Request failed (${res.status})`);
  }
  return data;
}

// ── Auth Flow ─────────────────────────────────────────────────────────────────

function setAuthMode(mode) {
  state.authMode = mode;
  const isReg = mode === "register";
  $("tab-login").classList.toggle("active", !isReg);
  $("tab-register").classList.toggle("active", isReg);
  $("auth-submit").textContent = isReg
    ? (state.needsSetup ? "Create Admin Account" : "Create Account")
    : "Sign In";
  $("auth-heading").textContent = state.needsSetup
    ? "Welcome — Create your Admin account"
    : (isReg ? "Create a Sentinel AI account" : "Sign in to your dashboard");
  $("role-field").classList.toggle("hidden", !isReg || state.needsSetup);
  $("auth-error").classList.add("hidden");
}

function showApp(user) {
  state.user = user;
  $("auth-screen").classList.add("hidden");
  $("app-shell").classList.remove("hidden");
  $("user-name").textContent = user.username;
  $("user-role").textContent = user.role;
  $("user-avatar").textContent = user.username.charAt(0).toUpperCase();

  const canLearn = user.role === "admin" || user.role === "technician";
  $("kb-learn-card").classList.toggle("hidden", !canLearn);

  loadDeviceInfo();
  loadReports();
  loadKnowledgeBase("");
  if (canLearn) loadAudit();
}

function showAuth() {
  state.user = null;
  state.token = "";
  localStorage.removeItem("sentinel_token");
  $("app-shell").classList.add("hidden");
  $("auth-screen").classList.remove("hidden");
}

async function init() {
  try {
    const health = await api("/api/health");
    state.needsSetup = Boolean(health.needs_setup);
    $("ai-mode-pill").textContent = health.ai_mode === "groq_ai" ? "Groq AI Live" : "Offline KB";
    if (state.needsSetup) {
      $("auth-tabs").classList.add("hidden");
      setAuthMode("register");
    } else {
      $("auth-tabs").classList.remove("hidden");
      setAuthMode("login");
    }
  } catch {
    toast("Could not reach the Sentinel AI backend.", "err");
  }

  if (state.token && !state.needsSetup) {
    try {
      const { user } = await api("/api/auth/me");
      showApp(user);
      return;
    } catch {
      localStorage.removeItem("sentinel_token");
      state.token = "";
    }
  }
  showAuth();
}

// ── Navigation ────────────────────────────────────────────────────────────────

const VIEW_META = {
  overview: ["Device Overview", "Check system health, security status, and safe repairs in one click."],
  issues: ["Detected Issues", "Plain-English explanations with Level 1 / 2 / 3 safety controls."],
  reports: ["Health Reports", "Review encrypted scan history and export or print diagnostic reports."],
  security: ["Security & Audit", "Verify role permissions and your tamper-evident SHA-256 audit chain."],
  kb: ["Knowledge Base", "Browse verified troubleshooting guides stored offline in SQLite FTS5."],
};

function switchView(name) {
  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.classList.toggle("active", btn.dataset.view === name);
  });
  document.querySelectorAll(".view").forEach((view) => {
    view.classList.toggle("active", view.id === `view-${name}`);
  });
  const [title, sub] = VIEW_META[name] || VIEW_META.overview;
  $("page-title").textContent = title;
  $("page-subtitle").textContent = sub;

  if (name === "reports") loadReports();
  if (name === "security") loadAudit();
  if (name === "kb") loadKnowledgeBase($("kb-search").value.trim());
}

// ── Rendering Helpers ─────────────────────────────────────────────────────────

function setGauge(circleId, score) {
  const circle = $(circleId);
  const clamped = Math.max(0, Math.min(100, Number(score) || 0));
  const circumference = 314;
  circle.style.strokeDashoffset = String(circumference - (clamped / 100) * circumference);
  if (clamped >= 85) circle.style.stroke = "var(--emerald)";
  else if (clamped >= 60) circle.style.stroke = "var(--amber)";
  else circle.style.stroke = "var(--rose)";
}

function renderDeviceSpecs(d) {
  if (!d) return;
  $("device-type-badge").textContent = d.device_type.toUpperCase();
  $("spec-os").textContent = `${d.os_name} ${d.os_version} (${d.architecture})`;
  $("spec-cpu").textContent = d.cpu_cores_physical
    ? `${d.cpu_cores_physical} physical / ${d.cpu_cores_logical} logical cores`
    : `${d.cpu_cores_logical} logical cores`;
  $("spec-ram").textContent = `${d.ram_total_gb} GB`;
  $("spec-disk").textContent = `${d.disk_free_gb} GB of ${d.disk_total_gb} GB`;
  $("spec-battery").textContent = d.has_battery && d.battery_percent !== null
    ? `${d.battery_percent}% (${d.battery_plugged ? "charging" : "on battery"})`
    : "No battery detected";
  $("spec-scope").textContent = d.permission_scope.replace(/_/g, " ");
}

function renderReport(report) {
  state.latestReport = report;
  renderDeviceSpecs(report.device);

  $("health-score-val").textContent = report.health_score;
  $("security-score-val").textContent = report.security_score;
  setGauge("health-ring", report.health_score);
  setGauge("security-ring", report.security_score);

  const hLabel = $("health-status-label");
  if (report.status === "healthy") {
    hLabel.className = "status-chip chip-ok";
    hLabel.textContent = "Healthy";
  } else if (report.status === "critical") {
    hLabel.className = "status-chip chip-bad";
    hLabel.textContent = "Critical Attention";
  } else {
    hLabel.className = "status-chip chip-warn";
    hLabel.textContent = "Attention Needed";
  }

  const sLabel = $("security-status-label");
  if (report.security_score >= 95) {
    sLabel.className = "status-chip chip-ok";
    sLabel.textContent = "Protected";
  } else if (report.security_score >= 70) {
    sLabel.className = "status-chip chip-warn";
    sLabel.textContent = "Review Recommended";
  } else {
    sLabel.className = "status-chip chip-bad";
    sLabel.textContent = "Action Required";
  }

  const ai = report.ai_summary || {};
  $("ai-headline").textContent = ai.headline || "Scan complete";
  $("ai-overview").textContent = ai.overview || "";

  const lv = report.summary_by_repair_level || {};
  const l1 = lv.level_1_auto || 0;
  $("count-l1").textContent = l1;
  $("count-l2").textContent = lv.level_2_approval || 0;
  $("count-l3").textContent = lv.level_3_professional || 0;

  const total = report.total_findings || 0;
  const badge = $("nav-issue-count");
  badge.textContent = total;
  badge.classList.toggle("hidden", total === 0);

  const canRepair = state.user && state.user.role !== "viewer";
  $("autofix-btn").disabled = !canRepair || l1 === 0;
  $("issues-autofix-btn").disabled = !canRepair || l1 === 0;
  $("export-json-btn").disabled = false;
  $("print-report-btn").disabled = false;

  renderIssues();
}

function levelBadge(level) {
  if (level === "level_1_auto") return '<span class="pill pill-emerald">Level 1 · Safe Auto</span>';
  if (level === "level_3_professional") return '<span class="pill pill-rose">Level 3 · Expert Repair</span>';
  return '<span class="pill pill-amber">Level 2 · Approval Required</span>';
}

function sevBadge(sev) {
  const cls = sev === "critical" ? "pill-rose" : sev === "high" ? "pill-amber" : sev === "low" ? "pill-emerald" : "pill-cyan";
  return `<span class="pill ${cls}">${escapeHtml(sev)}</span>`;
}

function renderIssues() {
  const box = $("issues-container");
  if (!state.latestReport) return;

  const all = state.latestReport.findings || [];
  const filtered = state.issueFilter === "all"
    ? all
    : all.filter((f) => f.repair_level === state.issueFilter);

  if (!filtered.length) {
    box.innerHTML = `
      <div class="card empty-state">
        <h3>${all.length ? "No issues in this category" : "All clear — zero issues detected!"}</h3>
        <p class="muted">${all.length ? "Try switching the filter above." : "Your device passed every diagnostic check."}</p>
      </div>`;
    return;
  }

  const canRepair = state.user && state.user.role !== "viewer";
  box.innerHTML = filtered.map((f) => {
    const exp = f.ai_explanation || {};
    const title = exp.title || f.anomaly_type.replace(/_/g, " ");
    let actionBtn = "";
    if (f.repair_level === "level_1_auto" && canRepair) {
      actionBtn = `
        <button class="btn btn-ghost btn-sm" data-dry="${escapeHtml(f.anomaly_id)}">Preview (Dry Run)</button>
        <button class="btn btn-emerald btn-sm" data-fix="${escapeHtml(f.anomaly_id)}">Auto-Fix Now</button>`;
    } else if (f.repair_level === "level_2_approval" && canRepair) {
      actionBtn = `<button class="btn btn-amber btn-sm" data-approve="${escapeHtml(f.anomaly_id)}">Review &amp; Approve</button>`;
    } else {
      actionBtn = `<span class="muted tiny">Manual / professional action recommended</span>`;
    }

    return `
      <article class="card issue-card sev-${escapeHtml(f.severity)}">
        <div class="issue-head">
          <div>
            <h3>${escapeHtml(title)}</h3>
            <p class="small">${escapeHtml(f.description)}</p>
          </div>
          <div class="issue-tags">${sevBadge(f.severity)} ${levelBadge(f.repair_level)}</div>
        </div>
        <div class="issue-explain">
          <strong>In plain English:</strong> ${escapeHtml(exp.summary || f.recommendation)}
          <div class="issue-steps">${escapeHtml(exp.steps || f.guidance || "")}</div>
        </div>
        <div class="issue-foot">
          <span class="muted tiny">Category: ${escapeHtml(f.category)} · ID: <span class="mono">${escapeHtml(f.anomaly_id)}</span></span>
          <div class="btn-row">${actionBtn}</div>
        </div>
      </article>`;
  }).join("");

  box.querySelectorAll("[data-fix]").forEach((b) => b.addEventListener("click", () => runSingleRepair(b.dataset.fix, false)));
  box.querySelectorAll("[data-dry]").forEach((b) => b.addEventListener("click", () => runSingleRepair(b.dataset.dry, true)));
  box.querySelectorAll("[data-approve]").forEach((b) => b.addEventListener("click", () => openApprovalModal(b.dataset.approve)));
}

// ── API Actions ───────────────────────────────────────────────────────────────

async function loadDeviceInfo() {
  try {
    const { device } = await api("/api/device");
    renderDeviceSpecs(device);
  } catch (e) {
    toast(e.message, "err");
  }
}

function startLiveScan() {
  if (!state.token) return;
  const bar = $("scan-progress");
  const fill = $("scan-progress-fill");
  const stepEl = $("scan-step-label");
  const pctEl = $("scan-pct-label");

  $("scan-btn").disabled = true;
  bar.classList.remove("hidden");
  fill.style.width = "5%";
  pctEl.textContent = "5%";
  stepEl.textContent = "Starting privacy-first device scan...";

  const stream = new EventSource(`/api/scan/stream?token=${encodeURIComponent(state.token)}`);
  stream.onmessage = (event) => {
    const msg = JSON.parse(event.data);
    if (msg.type === "progress") {
      fill.style.width = `${msg.percent}%`;
      pctEl.textContent = `${msg.percent}%`;
      stepEl.textContent = msg.step;
    } else if (msg.type === "complete") {
      stream.close();
      fill.style.width = "100%";
      pctEl.textContent = "100%";
      stepEl.textContent = "Scan complete!";
      renderReport(msg.report);
      loadReports();
      toast(`Scan finished — Health ${msg.report.health_score}/100`, "ok");
      setTimeout(() => {
        bar.classList.add("hidden");
        $("scan-btn").disabled = false;
      }, 900);
    } else if (msg.type === "error") {
      stream.close();
      bar.classList.add("hidden");
      $("scan-btn").disabled = false;
      toast(msg.message || "Scan failed.", "err");
    }
  };
  stream.onerror = async () => {
    stream.close();
    // Graceful fallback to standard POST scan if streaming drops.
    try {
      const report = await api("/api/scan", { method: "POST" });
      renderReport(report);
      loadReports();
      toast(`Scan finished — Health ${report.health_score}/100`, "ok");
    } catch (e) {
      toast(e.message, "err");
    } finally {
      bar.classList.add("hidden");
      $("scan-btn").disabled = false;
    }
  };
}

async function runSingleRepair(findingId, dryRun) {
  if (!state.latestReport) return;
  try {
    const res = await api("/api/repair/apply", {
      method: "POST",
      body: JSON.stringify({ scan_id: state.latestReport.scan_id, finding_id: findingId, dry_run: dryRun }),
    });
    toast(res.message, res.status === "repaired" ? "ok" : "info");
  } catch (e) {
    toast(e.message, "err");
  }
}

async function runAutoFixAll(dryRun = false) {
  if (!state.latestReport) return;
  try {
    const { results } = await api("/api/repair/auto-fix", {
      method: "POST",
      body: JSON.stringify({ scan_id: state.latestReport.scan_id, dry_run: dryRun }),
    });
    if (!results.length) {
      toast("No Level 1 safe auto-fixes available.", "info");
      return;
    }
    toast(results[0].message, "ok");
    if (!dryRun) loadAudit();
  } catch (e) {
    toast(e.message, "err");
  }
}

function openApprovalModal(findingId) {
  const f = (state.latestReport?.findings || []).find((item) => item.anomaly_id === findingId);
  if (!f) return;
  state.pendingApproval = f;
  $("modal-title").textContent = `Approve action for: ${f.ai_explanation?.title || f.anomaly_type}`;
  $("modal-desc").textContent = f.description;
  $("modal-action").textContent = f.recommendation || "Sentinel AI will record your explicit consent and guide safe remediation.";
  $("approval-modal").classList.remove("hidden");
}

async function confirmLevel2Approval() {
  const f = state.pendingApproval;
  if (!f || !state.latestReport) return;
  $("approval-modal").classList.add("hidden");
  try {
    const approved = await api("/api/repair/approve", {
      method: "POST",
      body: JSON.stringify({ scan_id: state.latestReport.scan_id, finding_id: f.anomaly_id }),
    });
    const res = await api("/api/repair/apply", {
      method: "POST",
      body: JSON.stringify({
        scan_id: state.latestReport.scan_id,
        finding_id: f.anomaly_id,
        approval_token: approved.approval_token,
      }),
    });
    toast(res.message, "ok");
  } catch (e) {
    toast(e.message, "err");
  } finally {
    state.pendingApproval = null;
  }
}

async function loadReports() {
  try {
    const { scans } = await api("/api/scans");
    const tbody = $("reports-tbody");
    if (!scans.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="muted center">No saved reports yet.</td></tr>';
      return;
    }
    tbody.innerHTML = scans.map((s) => `
      <tr>
        <td class="mono tiny">${escapeHtml(s.scan_id)}</td>
        <td class="tiny">${escapeHtml(s.scanned_at.slice(0, 19).replace("T", " "))}</td>
        <td>${escapeHtml(s.device_type)} · ${escapeHtml(s.os_name)}</td>
        <td><strong>${s.health_score}</strong>/100</td>
        <td>${s.security_score}/100</td>
        <td>${s.total_findings}</td>
        <td><button class="btn btn-ghost btn-sm" data-open-scan="${escapeHtml(s.scan_id)}">Open</button></td>
      </tr>`).join("");
    tbody.querySelectorAll("[data-open-scan]").forEach((btn) => {
      btn.addEventListener("click", async () => {
        try {
          const full = await api(`/api/scans/${encodeURIComponent(btn.dataset.openScan)}`);
          renderReport(full);
          switchView("overview");
          toast(`Loaded report ${full.scan_id}`, "info");
        } catch (e) {
          toast(e.message, "err");
        }
      });
    });
  } catch {
    // Ignore silently when signed out.
  }
}

async function loadAudit() {
  try {
    const data = await api("/api/audit?limit=40");
    const badge = $("audit-chain-badge");
    if (data.chain_valid) {
      badge.className = "status-chip chip-ok";
      badge.textContent = "Integrity Verified (SHA-256 Chain Intact)";
      $("audit-integrity-status").textContent = `Checked ${data.events.length} recent record(s) — zero tampering detected.`;
    } else {
      badge.className = "status-chip chip-bad";
      badge.textContent = `Tamper Warning at #${data.first_bad_id}`;
    }
    const tbody = $("audit-tbody");
    tbody.innerHTML = data.events.map((ev) => `
      <tr>
        <td>${ev.id}</td>
        <td class="tiny">${escapeHtml(ev.timestamp.slice(0, 19).replace("T", " "))}</td>
        <td>${escapeHtml(ev.actor)}</td>
        <td><span class="mono tiny">${escapeHtml(ev.event_type)}</span></td>
        <td>${escapeHtml(ev.outcome)}</td>
        <td class="mono tiny muted">${escapeHtml(ev.entry_hash.slice(0, 12))}…</td>
      </tr>`).join("") || '<tr><td colspan="6" class="muted center">No audit events recorded yet.</td></tr>';
  } catch (e) {
    $("audit-chain-badge").className = "status-chip chip-idle";
    $("audit-chain-badge").textContent = "Restricted";
    $("audit-integrity-status").textContent = e.message;
  }
}

async function loadKnowledgeBase(query) {
  try {
    const qs = query ? `?q=${encodeURIComponent(query)}` : "";
    const { patterns } = await api(`/api/kb${qs}`);
    const box = $("kb-results");
    if (!patterns.length) {
      box.innerHTML = '<p class="muted small">No matching patterns found.</p>';
      return;
    }
    box.innerHTML = patterns.map((p) => `
      <div class="kb-item">
        <div class="kb-item-head">
          <strong>${escapeHtml(p.title)}</strong>
          <div>${levelBadge(p.repair_level)} <span class="pill pill-subtle">${escapeHtml(p.category)}</span></div>
        </div>
        <p class="muted small"><strong>Likely cause:</strong> ${escapeHtml(p.root_cause)}</p>
        <div class="issue-steps">${escapeHtml(p.steps)}</div>
      </div>`).join("");
  } catch (e) {
    toast(e.message, "err");
  }
}

// ── Event Wiring ──────────────────────────────────────────────────────────────

$("tab-login").addEventListener("click", () => setAuthMode("login"));
$("tab-register").addEventListener("click", () => setAuthMode("register"));

$("auth-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  $("auth-error").classList.add("hidden");
  const username = $("auth-username").value.trim();
  const password = $("auth-password").value;
  const role = $("auth-role").value;
  const path = state.authMode === "register" ? "/api/auth/register" : "/api/auth/login";
  const body = state.authMode === "register"
    ? { username, password, role: state.needsSetup ? "admin" : role }
    : { username, password };

  try {
    const data = await api(path, { method: "POST", body: JSON.stringify(body) });
    state.token = data.token;
    state.needsSetup = false;
    localStorage.setItem("sentinel_token", data.token);
    showApp(data.user);
    toast(`Welcome, ${data.user.username}!`, "ok");
  } catch (err) {
    $("auth-error").textContent = err.message;
    $("auth-error").classList.remove("hidden");
  }
});

$("logout-btn").addEventListener("click", () => {
  showAuth();
  toast("Signed out securely.", "info");
});

document.querySelectorAll(".nav-item").forEach((btn) => {
  btn.addEventListener("click", () => switchView(btn.dataset.view));
});

$("scan-btn").addEventListener("click", startLiveScan);
$("autofix-btn").addEventListener("click", () => runAutoFixAll(false));
$("issues-autofix-btn").addEventListener("click", () => runAutoFixAll(false));
$("view-issues-btn").addEventListener("click", () => switchView("issues"));

document.querySelectorAll("#issue-filters .seg-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll("#issue-filters .seg-btn").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    state.issueFilter = btn.dataset.filter;
    renderIssues();
  });
});

$("modal-cancel").addEventListener("click", () => {
  state.pendingApproval = null;
  $("approval-modal").classList.add("hidden");
});
$("modal-confirm").addEventListener("click", confirmLevel2Approval);

$("export-json-btn").addEventListener("click", () => {
  if (!state.latestReport) return;
  const blob = new Blob([JSON.stringify(state.latestReport, null, 2)], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = `${state.latestReport.scan_id}.json`;
  a.click();
  URL.revokeObjectURL(url);
  toast("Health report exported as JSON.", "ok");
});

$("print-report-btn").addEventListener("click", () => window.print());
$("verify-audit-btn").addEventListener("click", loadAudit);
$("kb-search-btn").addEventListener("click", () => loadKnowledgeBase($("kb-search").value.trim()));
$("kb-search").addEventListener("keydown", (e) => {
  if (e.key === "Enter") loadKnowledgeBase($("kb-search").value.trim());
});

$("kb-learn-form").addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    await api("/api/kb/learn", {
      method: "POST",
      body: JSON.stringify({
        pattern_key: $("learn-key").value.trim(),
        title: $("learn-title").value.trim(),
        category: $("learn-category").value,
        repair_level: $("learn-level").value,
        root_cause: $("learn-cause").value.trim(),
        steps: $("learn-steps").value.trim(),
      }),
    });
    e.target.reset();
    toast("Verified pattern saved to offline KB!", "ok");
    loadKnowledgeBase("");
  } catch (err) {
    toast(err.message, "err");
  }
});

init();
