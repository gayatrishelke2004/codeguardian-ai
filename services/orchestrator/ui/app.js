/* CodeGuardian AI web console: plain JavaScript, talks to the orchestrator API on the same origin. */
"use strict";

const SEVERITIES = ["critical", "major", "minor", "info"];
const SEV_LABEL = { critical: "Critical", major: "Major", minor: "Minor", info: "Info" };
const CAT_LABEL = { vulnerability: "Vulnerability", bug: "Bug", error: "Error", code_smell: "Code smell" };
const TERMINAL = new Set(["completed", "blocked", "failed", "approved_by_override"]);
const STEPS = [
  ["prepare_repo", "Fetch code"],
  ["scan", "Scan"],
  ["validate_findings", "Validate findings"],
  ["build_report", "Write report"],
  ["validate_report", "Check report"],
  ["decide_pr", "Gate decision"],
  ["publish", "Publish"],
];

const main = document.getElementById("main");
let pollTimer = null;
const session = { reviewerToken: "", user: "" };

/* ---------- helpers ---------- */
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function api(path, options = {}) {
  const { headers = {}, ...rest } = options;
  const res = await fetch(path, { ...rest, headers: { "Content-Type": "application/json", ...headers } });
  const text = await res.text();
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = text; }
  if (!res.ok) {
    const detail = body && body.detail ? (typeof body.detail === "string" ? body.detail : JSON.stringify(body.detail)) : res.statusText;
    throw new Error(`${res.status}: ${detail}`);
  }
  return body;
}

function toast(message) {
  const el = document.getElementById("toast");
  el.textContent = message;
  el.hidden = false;
  clearTimeout(toast.t);
  toast.t = setTimeout(() => { el.hidden = true; }, 4200);
}

function when(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  const mins = Math.round((Date.now() - d.getTime()) / 60000);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins} min ago`;
  if (mins < 60 * 24) return `${Math.round(mins / 60)} h ago`;
  return d.toLocaleString();
}

function target(run) {
  const r = run.request || {};
  const name = r.repo_full_name || (r.repo || "").replace(/\\/g, "/").split("/").filter(Boolean).slice(-2).join("/") || "unknown";
  const what = r.mode === "pr" ? `Pull request${r.pr_number ? " #" + r.pr_number : ""}` : `Full scan of ${r.ref || "main"}`;
  return { name, what };
}

function state(run) {
  const s = run.status || "queued";
  if (s.startsWith("running")) return { cls: "running", text: "Running" };
  if (s === "queued") return { cls: "running", text: "Queued" };
  if (s === "failed") return { cls: "failed", text: "Failed, blocked" };
  if (s === "blocked") return { cls: "block", text: "Blocked" };
  if (s === "approved_by_override") return { cls: "approve", text: "Approved by override" };
  if (run.decision === "approve") return { cls: "approve", text: "Approved" };
  if (run.decision === "approve_with_warnings") return { cls: "approve", text: "Approved with warnings" };
  return { cls: "done", text: "Completed" };
}

function strip(counts, large = false) {
  const c = counts || {};
  const total = SEVERITIES.reduce((n, s) => n + (c[s] || 0), 0);
  if (!total) return `<div class="strip${large ? " large" : ""}" role="img" aria-label="No findings"></div>`;
  const parts = SEVERITIES.filter((s) => c[s]).map((s) => `<i class="${s}" style="width:${(100 * c[s]) / total}%"></i>`).join("");
  const label = SEVERITIES.filter((s) => c[s]).map((s) => `${c[s]} ${s}`).join(", ");
  return `<div class="strip${large ? " large" : ""}" role="img" aria-label="${esc(label)}">${parts}</div>`;
}

function legend(counts) {
  const c = counts || {};
  return `<div class="legend">${SEVERITIES.map((s) => `<span style="--c:var(--${s})">${c[s] || 0} ${s}</span>`).join("")}</div>`;
}

function setNav(name) {
  document.querySelectorAll("[data-nav]").forEach((a) => {
    if (a.dataset.nav === name) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current");
  });
}

/* ---------- views ---------- */
async function viewOverview() {
  setNav("overview");
  main.innerHTML = `<p class="muted">Loading scans</p>`;
  let runs;
  try { runs = await api("/scans?limit=50"); } catch (e) { return showError(e); }
  if (!runs.length) {
    main.innerHTML = "";
    main.appendChild(document.getElementById("tpl-empty").content.cloneNode(true));
    return;
  }
  const latest = runs[0];
  const t = target(latest);
  const st = state(latest);
  const blocked = runs.filter((r) => ["blocked", "failed"].includes(r.status)).length;
  const approved = runs.filter((r) => r.decision && r.decision.startsWith("approve")).length;
  const findings = runs.reduce((n, r) => n + SEVERITIES.reduce((m, s) => m + ((r.counts || {})[s] || 0), 0), 0);

  const c = latest.counts || {};
  const blocking = (c.critical || 0) + (c.major || 0);
  let line;
  if (st.cls === "running") line = `Scanning ${t.name} now`;
  else if (st.cls === "block" || st.cls === "failed") line = latest.status === "failed" ? `${t.what} in ${t.name} was blocked because the scan failed` : `${t.what} in ${t.name} was blocked`;
  else if (latest.status === "approved_by_override") line = `${t.what} in ${t.name} was approved by a reviewer override`;
  else if (latest.request && latest.request.mode === "pr") line = `${t.what} in ${t.name} was approved`;
  else line = `${t.name} has ${blocking} critical or major ${blocking === 1 ? "issue" : "issues"}`;
  const lineCls = st.cls === "block" || st.cls === "failed" ? "block" : st.cls === "approve" ? "approve" : "";

  main.innerHTML = `
    <section class="verdict" aria-labelledby="latest">
      <h1 id="latest" class="small muted" style="font-size:15px;font-weight:500;letter-spacing:0">Latest result</h1>
      <p class="line ${lineCls}">${esc(line)}</p>
      ${strip(latest.counts, true)}
      ${legend(latest.counts)}
      <p class="meta" style="margin-top:14px">${esc(when(latest.updated))}. <a href="#/scan/${esc(latest.id)}">Open this scan</a></p>
    </section>
    <div class="totals" role="list">
      <div role="listitem"><b class="num">${runs.length}</b><span>Scans</span></div>
      <div role="listitem"><b class="num">${blocked}</b><span>Blocked</span></div>
      <div role="listitem"><b class="num">${approved}</b><span>Approved PRs</span></div>
      <div role="listitem"><b class="num">${findings}</b><span>Findings reported</span></div>
    </div>
    <section aria-labelledby="recent">
      <div style="display:flex;justify-content:space-between;align-items:baseline;gap:16px;flex-wrap:wrap">
        <h2 id="recent">Recent scans</h2>
        <a class="btn small" href="#/new">New scan</a>
      </div>
      <table>
        <thead><tr><th>Target</th><th>Result</th><th class="strip-cell">Findings by severity</th><th class="num">Critical + major</th><th class="hide-sm">When</th></tr></thead>
        <tbody>${runs.map(rowHtml).join("")}</tbody>
      </table>
    </section>`;
  main.querySelectorAll("tr.row").forEach((tr) => {
    tr.addEventListener("click", () => { location.hash = `#/scan/${tr.dataset.id}`; });
  });
  if (runs.some((r) => !TERMINAL.has(r.status))) schedule(viewOverview, 4000);
}

function rowHtml(run) {
  const t = target(run);
  const st = state(run);
  const c = run.counts || {};
  return `<tr class="row" data-id="${esc(run.id)}">
    <td class="target"><b><a href="#/scan/${esc(run.id)}">${esc(t.name)}</a></b><span>${esc(t.what)}</span></td>
    <td><span class="status ${st.cls}">${esc(st.text)}</span></td>
    <td class="strip-cell">${run.counts ? strip(run.counts) : '<span class="muted small">No report</span>'}</td>
    <td class="num">${run.counts ? (c.critical || 0) + (c.major || 0) : ""}</td>
    <td class="hide-sm muted small">${esc(when(run.updated))}</td>
  </tr>`;
}

function viewNew() {
  setNav("new");
  main.innerHTML = `
    <h1>New scan</h1>
    <p class="muted">Scan a whole repository, or check only the files a pull request changes and see the gate decision.</p>
    <form class="panel" id="scan-form" novalidate style="margin-top:22px">
      <div class="field">
        <label for="repo">Repository</label>
        <input type="text" id="repo" name="repo" placeholder="evaluation/seeded_repo or https://github.com/owner/repo" autocomplete="off">
        <p class="hint">A folder on the server, or a public GitHub link.</p>
        <div class="presets">
          <button type="button" class="btn small" data-preset="evaluation/seeded_repo">Seeded test project</button>
          <button type="button" class="btn small" data-preset="evaluation/clean_repo">Clean sample</button>
        </div>
        <p class="error" id="repo-error" hidden></p>
      </div>
      <div class="field">
        <label for="ref">Branch or commit</label>
        <input type="text" id="ref" name="ref" value="main" autocomplete="off">
      </div>
      <fieldset class="field">
        <legend>What to scan</legend>
        <div class="choices">
          <label class="choice"><input type="radio" name="mode" value="full" checked><div><b>Whole repository</b><span>Full report of every issue</span></div></label>
          <label class="choice"><input type="radio" name="mode" value="pr"><div><b>Pull request check</b><span>Only changed files, with approve or block</span></div></label>
        </div>
      </fieldset>
      <div class="field" id="files-field" hidden>
        <label for="files">Changed files</label>
        <input type="text" id="files" name="files" placeholder="app/db/users.py, README.md" autocomplete="off">
        <p class="hint">Comma separated, relative to the repository root.</p>
      </div>
      <button class="btn primary" type="submit" id="start">Start scan</button>
      <p class="error" id="form-error" hidden></p>
    </form>`;
  const form = document.getElementById("scan-form");
  const repo = document.getElementById("repo");
  form.querySelectorAll("[data-preset]").forEach((b) => b.addEventListener("click", () => {
    repo.value = b.dataset.preset; document.getElementById("repo-error").hidden = true; repo.focus();
  }));
  form.querySelectorAll('input[name="mode"]').forEach((r) => r.addEventListener("change", () => {
    document.getElementById("files-field").hidden = form.mode.value !== "pr";
  }));
  repo.addEventListener("input", () => { document.getElementById("repo-error").hidden = true; });
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const err = document.getElementById("repo-error");
    if (!repo.value.trim()) { err.textContent = "Enter a repository folder or GitHub link."; err.hidden = false; repo.focus(); return; }
    const body = { repo: repo.value.trim(), ref: form.ref.value.trim() || "main", mode: form.mode.value };
    if (body.mode === "pr") {
      const files = form.files.value.split(",").map((f) => f.trim()).filter(Boolean);
      if (!files.length) { const fe = document.getElementById("form-error"); fe.textContent = "List at least one changed file for a pull request check."; fe.hidden = false; return; }
      body.files = files;
      body.pr_number = 0;
    }
    const btn = document.getElementById("start");
    btn.disabled = true; btn.textContent = "Starting scan";
    try {
      const res = await api("/scans", { method: "POST", body: JSON.stringify(body) });
      toast("Scan started");
      location.hash = `#/scan/${res.scan_id}`;
    } catch (e) {
      const fe = document.getElementById("form-error");
      fe.textContent = `The scan could not start. ${e.message}`; fe.hidden = false;
      btn.disabled = false; btn.textContent = "Start scan";
    }
  });
  repo.focus();
}

async function viewScan(id) {
  setNav("");
  let run;
  try { run = await api(`/scans/${encodeURIComponent(id)}`); } catch (e) { return showError(e); }
  const done = TERMINAL.has(run.status);
  let report = null;
  if (done && run.status !== "failed") {
    try { report = await api(`/scans/${encodeURIComponent(id)}/report.json`); } catch { report = null; }
  }
  renderScan(id, run, report);
  if (!done) schedule(() => viewScan(id), 2000);
}

function renderScan(id, run, report) {
  const t = target(run);
  const st = state(run);
  const req = run.request || {};
  const isPr = req.mode === "pr";
  const links = report ? `
    <a class="btn small" href="/scans/${esc(id)}/report.html" target="_blank" rel="noopener">Open HTML report</a>
    <a class="btn small" href="/scans/${esc(id)}/report.pdf" target="_blank" rel="noopener">PDF</a>
    <a class="btn small" href="/scans/${esc(id)}/report.json" target="_blank" rel="noopener">JSON</a>` : "";

  main.innerHTML = `
    <div class="scan-head">
      <div>
        <p class="muted small" style="margin:0"><a href="#/">Overview</a></p>
        <h1>${esc(t.name)}</h1>
        <p class="muted" style="margin:0">${esc(t.what)}. <span class="status ${st.cls}">${esc(st.text)}</span></p>
      </div>
      <div class="links">${links}</div>
    </div>
    <dl class="facts">
      <div><dt>Scan id</dt><dd>${esc(id)}</dd></div>
      <div><dt>Started</dt><dd>${esc(run.created ? new Date(run.created).toLocaleString() : "")}</dd></div>
      <div><dt>Files scanned</dt><dd class="num">${esc(run.files ?? "")}</dd></div>
      <div><dt>Candidates, then validated</dt><dd class="num">${run.candidates != null ? `${esc(run.candidates)}, then ${esc(run.validated)}` : ""}</dd></div>
      ${report ? `<div><dt>Model</dt><dd>${esc(report.executive_summary.model)}</dd></div>` : ""}
    </dl>
    <section aria-labelledby="pipe-h" style="margin-top:26px">
      <h2 id="pipe-h" class="small" style="font-size:15px;color:var(--ink-2)">Workflow</h2>
      ${pipeline(run, isPr)}
    </section>
    ${decisionHtml(run, report, isPr)}
    ${run.waiting_for_human ? overrideHtml() : ""}
    ${run.status === "failed" ? `<div class="notice danger"><h2>The scan did not finish</h2><p>CodeGuardian blocks rather than approves when something fails.</p><p class="small muted">${esc((run.errors || []).join("; "))}</p></div>` : ""}
    ${report ? findingsHtml(report) : ""}`;

  if (run.waiting_for_human) bindOverride(id);
  if (report) bindFindings(report);
}

function pipeline(run, isPr) {
  const steps = STEPS.filter(([k]) => isPr || k !== "decide_pr");
  const s = run.status || "queued";
  const current = s.startsWith("running:") ? s.split(":")[1] : null;
  const finished = TERMINAL.has(s);
  const idx = current ? steps.findIndex(([k]) => k === current) : -1;
  return `<ol class="pipeline">${steps.map(([k, label], i) => {
    let cls = "";
    if (finished) cls = s === "failed" ? "" : "done";
    else if (idx >= 0) cls = i < idx ? "done" : i === idx ? "current" : "";
    return `<li class="${cls}"${cls === "current" ? ' aria-current="step"' : ""}>${esc(label)}</li>`;
  }).join("")}</ol>`;
}

function decisionHtml(run, report, isPr) {
  if (!TERMINAL.has(run.status)) return `<div class="decision"><h2>Working</h2><p class="muted">This page updates by itself.</p></div>`;
  if (run.status === "failed") return "";
  const c = run.counts || (report && report.executive_summary.counts_by_severity) || {};
  const blocking = (c.critical || 0) + (c.major || 0);
  if (isPr) {
    if (run.status === "approved_by_override") {
      const o = run.override || {};
      return `<div class="decision approve"><h2>Approved by a reviewer override</h2><p>${esc(o.user || "")}: ${esc(o.reason || "")}</p></div>`;
    }
    if (run.decision === "block") return `<div class="decision block"><h2>Blocked: ${blocking} critical or major ${blocking === 1 ? "finding" : "findings"}</h2><p class="muted">The pull request cannot merge until these are fixed or a reviewer approves an override.</p></div>`;
    return `<div class="decision approve"><h2>${run.decision === "approve_with_warnings" ? "Approved with warnings" : "Approved"}</h2><p class="muted">No critical or major findings in the changed files.</p></div>`;
  }
  return `<div class="decision ${blocking ? "block" : "approve"}"><h2>Overall risk: ${esc(run.risk || (report && report.executive_summary.overall_risk) || "")}</h2>${strip(c, true)}${legend(c)}</div>`;
}

function overrideHtml() {
  return `<form class="notice" id="override-form" novalidate>
    <h2>Waiting for a reviewer</h2>
    <p class="muted">An authorised reviewer can approve this blocked pull request. The name and reason are recorded.</p>
    <div class="row2" style="display:grid;grid-template-columns:1fr 1fr;gap:12px">
      <div class="field"><label for="ov-user">Reviewer name</label><input type="text" id="ov-user" value="${esc(session.user)}" autocomplete="name"></div>
      <div class="field"><label for="ov-token">Reviewer token</label><input type="password" id="ov-token" value="${esc(session.reviewerToken)}" autocomplete="off"></div>
    </div>
    <div class="field"><label for="ov-reason">Reason</label><textarea id="ov-reason" placeholder="At least 10 characters, for the audit log"></textarea></div>
    <button class="btn primary" type="submit">Approve with override</button>
    <p class="error" id="ov-error" hidden></p>
  </form>`;
}

function bindOverride(id) {
  const form = document.getElementById("override-form");
  form.addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const user = form.querySelector("#ov-user").value.trim();
    const token = form.querySelector("#ov-token").value;
    const reason = form.querySelector("#ov-reason").value.trim();
    const err = form.querySelector("#ov-error");
    if (!user || !token || reason.length < 10) { err.textContent = "Enter your name, the reviewer token and a reason of at least 10 characters."; err.hidden = false; return; }
    session.user = user; session.reviewerToken = token;
    const btn = form.querySelector("button"); btn.disabled = true; btn.textContent = "Approving";
    try {
      await api(`/scans/${encodeURIComponent(id)}/override`, { method: "POST", headers: { "X-Reviewer-Token": token }, body: JSON.stringify({ user, reason, approve: true }) });
      toast("Approved with override");
      viewScan(id);
    } catch (e) {
      err.textContent = e.message.startsWith("403") ? "That reviewer token is not valid." : `Override failed. ${e.message}`;
      err.hidden = false; btn.disabled = false; btn.textContent = "Approve with override";
    }
  });
  form.querySelectorAll("input, textarea").forEach((i) => i.addEventListener("input", () => { form.querySelector("#ov-error").hidden = true; }));
}

function findingsHtml(report) {
  const f = report.findings || [];
  const cats = [...new Set(f.map((x) => x.category))];
  return `<section aria-labelledby="find-h">
    <h2 id="find-h">Findings <span class="muted num" style="font-weight:400">${f.length}</span></h2>
    <div class="filters" role="group" aria-label="Filter findings">
      <button type="button" data-filter="all" aria-pressed="true">All</button>
      ${SEVERITIES.filter((s) => f.some((x) => x.severity === s)).map((s) => `<button type="button" data-filter="sev:${s}" aria-pressed="false">${SEV_LABEL[s]}</button>`).join("")}
      ${cats.map((c) => `<button type="button" data-filter="cat:${c}" aria-pressed="false">${CAT_LABEL[c] || c}</button>`).join("")}
    </div>
    <div id="finding-list">${f.length ? f.map(findingHtml).join("") : '<p class="muted">No findings. Nothing to fix.</p>'}</div>
  </section>
  ${(report.suppressed || []).length ? `<section aria-labelledby="sup-h"><h2 id="sup-h">Suppressed by your team</h2><table><thead><tr><th>Finding</th><th>Location</th><th>Decision</th><th class="hide-sm">By</th></tr></thead><tbody>${report.suppressed.map((s) => `<tr><td>${esc(s.title)}</td><td>${esc(s.file_path)}:${esc(s.start_line)}</td><td>${esc((s.suppression || {}).decision || "").replace("_", " ")}</td><td class="hide-sm">${esc((s.suppression || {}).user || "")}</td></tr>`).join("")}</tbody></table></section>` : ""}`;
}

function findingHtml(x) {
  const sources = (x.citations || []).map((c) => c.url ? `<a href="${esc(c.url)}" target="_blank" rel="noopener">${esc(c.title)}</a>` : esc(c.title)).join("; ");
  const refs = [x.cwe, x.owasp].filter(Boolean).join(", ");
  return `<article class="finding" data-sev="${esc(x.severity)}" data-cat="${esc(x.category)}" id="f-${esc(x.id)}">
    <div class="side">
      <div class="sev ${esc(x.severity)}">${esc(SEV_LABEL[x.severity] || x.severity)}</div>
      <div>${esc(CAT_LABEL[x.category] || x.category)}</div>
      <div>${esc(x.id)}</div>
      <div>Confidence ${esc(x.confidence)}</div>
    </div>
    <div>
      <h3>${esc(x.title)}</h3>
      <p class="loc">${esc(x.file_path)}, ${x.start_line === x.end_line ? `line ${esc(x.start_line)}` : `lines ${esc(x.start_line)} to ${esc(x.end_line)}`}${refs ? `. ${esc(refs)}` : ""}. Found by ${esc(x.tool)}${x.status === "existing" ? ". Seen in an earlier scan" : ""}</p>
      <pre><code>${esc(x.evidence)}</code></pre>
      <p>${esc(x.explanation)}</p>
      <p class="fix"><b>Fix.</b> ${esc(x.suggested_fix)}</p>
      ${sources ? `<p class="sources">Sources: ${sources}</p>` : ""}
      ${x.fingerprint ? `<div class="actions"><button type="button" class="btn small" data-fp="${esc(x.id)}">Mark as false positive</button></div>` : ""}
    </div>
  </article>`;
}

function bindFindings(report) {
  const list = document.getElementById("finding-list");
  document.querySelectorAll("[data-filter]").forEach((b) => b.addEventListener("click", () => {
    document.querySelectorAll("[data-filter]").forEach((o) => o.setAttribute("aria-pressed", String(o === b)));
    const [kind, val] = b.dataset.filter.split(":");
    list.querySelectorAll(".finding").forEach((el) => {
      el.hidden = kind === "sev" ? el.dataset.sev !== val : kind === "cat" ? el.dataset.cat !== val : false;
    });
  }));
  list.querySelectorAll("[data-fp]").forEach((btn) => btn.addEventListener("click", () => {
    const finding = (report.findings || []).find((f) => f.id === btn.dataset.fp);
    const holder = btn.parentElement;
    if (holder.querySelector(".inline-form")) return;
    const form = document.createElement("form");
    form.className = "inline-form";
    form.noValidate = true;
    form.innerHTML = `<div class="row2">
        <div class="field"><label for="fp-user-${esc(finding.id)}">Your name</label><input type="text" id="fp-user-${esc(finding.id)}" value="${esc(session.user)}"></div>
        <div class="field"><label for="fp-dec-${esc(finding.id)}">Decision</label><select id="fp-dec-${esc(finding.id)}"><option value="false_positive">False positive</option><option value="accepted_risk">Accepted risk</option></select></div>
      </div>
      <div class="field"><label for="fp-why-${esc(finding.id)}">Reason</label><input type="text" id="fp-why-${esc(finding.id)}" placeholder="Why this should not be reported again"></div>
      <button class="btn primary small" type="submit">Save decision</button>
      <button class="btn small" type="button" data-cancel>Cancel</button>
      <p class="error" hidden></p>`;
    holder.appendChild(form);
    form.querySelector("input").focus();
    form.querySelector("[data-cancel]").addEventListener("click", () => form.remove());
    form.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const user = form.querySelector(`#fp-user-${CSS.escape(finding.id)}`).value.trim();
      const decision = form.querySelector("select").value;
      const reason = form.querySelector(`#fp-why-${CSS.escape(finding.id)}`).value.trim();
      const err = form.querySelector(".error");
      if (!user || !reason) { err.textContent = "Enter your name and a reason."; err.hidden = false; return; }
      session.user = user;
      try {
        await api("/feedback", { method: "POST", body: JSON.stringify({ repo: report.executive_summary.repository, fingerprint: finding.fingerprint, decision, reason, user }) });
        form.outerHTML = `<p class="small muted">Saved. The next scan of this repository lists it under suppressed findings.</p>`;
        btn.remove();
        toast("Decision saved");
      } catch (e) { err.textContent = `Could not save. ${e.message}`; err.hidden = false; }
    });
  }));
}

function showError(e) {
  main.innerHTML = `<div class="notice danger"><h2>Could not load this page</h2><p>${esc(e.message)}</p><p class="muted">Check that the orchestrator is running, then reload.</p></div>`;
}

/* ---------- router ---------- */
function schedule(fn, ms) { clearTimeout(pollTimer); pollTimer = setTimeout(fn, ms); }

function route() {
  clearTimeout(pollTimer);
  const h = location.hash || "#/";
  const m = h.match(/^#\/scan\/([\w-]+)/);
  if (m) viewScan(m[1]);
  else if (h.startsWith("#/new")) viewNew();
  else viewOverview();
  main.focus({ preventScroll: true });
  window.scrollTo(0, 0);
}

async function health() {
  const el = document.getElementById("health");
  try { await api("/health"); el.textContent = "Server online"; el.className = "health ok"; }
  catch { el.textContent = "Server offline"; el.className = "health down"; }
}

window.addEventListener("hashchange", route);
route();
health();
setInterval(health, 15000);
