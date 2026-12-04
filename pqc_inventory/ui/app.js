"use strict";
const $ = (id) => document.getElementById(id);
const names = {overview: "Overview", assets: "Assets & evidence", tasks: "Remediation", advisories: "Advisories", scans: "Scan history"};
const labels = {
  migration_needed: "Migration needed", pqc_observed: "PQC observed", review_required: "Review required",
  needs_context: "Needs context", in_progress: "In progress", not_applicable: "Not applicable",
  unassessed: "Unassessed", high: "High", urgent: "Urgent", planned: "Planned", complete: "Complete",
  running: "Running", cancelled: "Cancelled", interrupted: "Interrupted", failed: "Failed",
  partial: "Partial coverage",
};
const taskStates = ["open", "in_progress", "blocked", "done"];
const levels = ["urgent", "high", "planned"];
const advisoryStates = ["tracking", "reviewed", "closed"];
const verification = {0: "Verification passed", 10: "Expired certificate", 21: "Unable to verify leaf certificate", 64: "IP address mismatch"};
let state = {token: "", scope: [], advisories: [], runs: [], tasks: []};
let report = null;
let runId = "";
let view = "overview";
let editing = null;
let busy = false;
let updating = false;
let followLatest = true;

function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, c => ({"&":"&amp;", "<":"&lt;", ">":"&gt;", '"':"&quot;", "'":"&#39;"}[c]));
}
function name(value) {
  return labels[value] ?? String(value ?? "").replaceAll("_", " ").replace(/^./, c => c.toUpperCase());
}
function badge(value) {
  return `<span class="badge ${esc(value)}">${esc(name(value))}</span>`;
}
function time(value) {
  if (!value) return "—";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? "—" : date.toLocaleString([], {dateStyle: "medium", timeStyle: "short"});
}
function date(value) {
  return value ? esc(value) : "Undated";
}
function safeLink(value) {
  try {
    const link = new URL(value);
    return link.protocol === "https:" && !link.username && !link.password ? esc(link.href) : "";
  } catch {
    return "";
  }
}
function notice(message) {
  $("notice").hidden = !message;
  $("notice").textContent = message || "";
}
async function request(path, method = "GET", payload = null) {
  const config = {method, headers: {}};
  if (method !== "GET") config.headers["X-Workbench-Token"] = state.token;
  if (payload) {
    config.headers["Content-Type"] = "application/json";
    config.body = JSON.stringify(payload);
  }
  const response = await fetch(path, config);
  const value = await response.json();
  if (!response.ok) throw new Error(value.error || "The request failed.");
  return value;
}
async function refresh(polling = false) {
  if (updating) return;
  updating = true;
  try {
    const previousRun = runId;
    const previousRuns = JSON.stringify(state.runs);
    state = await request("/api/state");
    const complete = state.runs.filter(run => run.status === "complete");
    const selectedExists = complete.some(run => run.id === runId);
    const preserveAssetView = polling && view === "assets" && selectedExists;
    if (!selectedExists || (followLatest && !preserveAssetView)) runId = complete[0]?.id || "";
    const active = state.runs.find(run => run.status === "running");
    $("start").disabled = busy || Boolean(active) || Boolean(state.scope_error);
    $("start").textContent = active ? "Scan running" : state.demo ? "Run simulated scan" : "Run scoped scan";
    $("run-state").textContent = active ? "Collecting evidence" : state.demo ? "Demo · simulated data" : "Local workspace";
    $("mode-label").textContent = state.demo ? "Simulated data" : "Local workbench";
    if (!report || report.runId !== runId) {
      const inventory = runId ? await request(`/api/runs/${encodeURIComponent(runId)}/inventory.json`) : null;
      report = inventory ? {...inventory, runId} : null;
    }
    if (preserveAssetView && followLatest && complete[0]?.id !== runId && previousRuns !== JSON.stringify(state.runs)) {
      notice("A new scan finished. Open its results from Scan history.");
    }
    if (!polling || (view === "scans" && previousRuns !== JSON.stringify(state.runs))
        || ((view === "overview" || view === "assets") && previousRun !== runId)) render();
  } finally {
    updating = false;
  }
}
function heading(title, description, actions = "") {
  return `<div class="page-header"><div><h1>${title}</h1><p>${description}</p></div>${actions ? `<div class="actions">${actions}</div>` : ""}</div>`;
}
function action(label, operation, id = "", extra = "") {
  return `<button type="button" class="secondary" data-action="${operation}" data-id="${esc(id)}" ${extra}>${label}</button>`;
}
function download(filename, title) {
  return runId ? `<a class="button secondary" href="/api/runs/${encodeURIComponent(runId)}/${filename}" download>${title}</a>` : "";
}
function taskRow(task, overview = false) {
  const note = overview ? "" : `<p class="row-sub">${esc(task.notes)}</p>`;
  const annotation = state.advisories.find(item => item.id === task.advisory)?.title;
  return `<div class="row"><div><h3>${esc(task.title)}</h3><p class="row-sub">${esc(task.asset || "Unassigned asset")}${annotation && !overview ? ` · ${esc(annotation)}` : ""}</p>${note}</div>
    <div class="badges">${badge(task.priority)}${overview ? "" : badge(task.status)}${action(overview ? "View" : "Edit", "task", task.id)}</div></div>`;
}
function sortedTasks() {
  return [...state.tasks].sort((left, right) => levels.indexOf(left.priority) - levels.indexOf(right.priority));
}
function endpointRows(asset) {
  const rows = [];
  for (const endpoint of asset.endpoints) {
    const target = endpoint.target;
    const label = `${target.protocol.toUpperCase()} ${target.host}:${target.port}`;
    for (const address of endpoint.addresses || []) {
      for (const [probe, result] of Object.entries(address.probes)) {
        const status = result.outcome === "negotiated" ? "Negotiated" : name(result.outcome);
        const certificate = result.certificates?.[0];
        const authentication = [result.signature, certificate ? `${certificate.key}${certificate.bits ? `-${certificate.bits}` : ""}` : "", result.host_keys?.join(", ")].filter(Boolean).join(" · ");
        const detail = result.verification_code === undefined ? "" : verification[result.verification_code] || `Verification code ${result.verification_code}`;
        rows.push(`<tr><td>${esc(label)}</td><td>${esc(address.address)}</td><td>${esc(probe === "default" ? "Default" : probe)}</td><td>${esc(status)}</td><td>${esc([result.protocol, result.group, result.kex?.join(", ")].filter(Boolean).join(" · "))}</td><td>${esc(authentication)}</td><td>${esc(detail)}</td></tr>`);
      }
    }
    if (!endpoint.addresses?.length) rows.push(`<tr><td>${esc(label)}</td><td colspan="6">${esc(name(endpoint.resolution || "not_run"))}</td></tr>`);
  }
  return rows.join("");
}
function sourceIncomplete(root) {
  return root.truncated || root.unreadable || root.unscanned_files;
}
function assetGaps(asset) {
  const gaps = new Set(Object.entries(asset.coverage)
    .filter(([, status]) => ["unassessed", "review_pending", "partial"].includes(status))
    .map(([domain]) => domain));
  if ((asset.source_scans || []).some(sourceIncomplete)) gaps.add("application_crypto");
  for (const endpoint of asset.endpoints || []) {
    const addresses = endpoint.addresses || [];
    if (!addresses.length || addresses.length !== endpoint.resolved_count || addresses.some(address =>
      !["negotiated", "advertised"].includes((address.probes.default || address.probes.advertisement || {}).outcome)
    )) {
      gaps.add("network_transport");
      if (endpoint.target.protocol !== "ssh") gaps.add("pki");
    }
  }
  if (asset.findings.some(finding => finding.use === "certificate_verification")) gaps.add("pki");
  return [...gaps];
}
function coverageCounts() {
  const totals = new Map();
  for (const asset of report?.assets || []) {
    for (const domain of assetGaps(asset)) totals.set(domain, (totals.get(domain) || 0) + 1);
  }
  return [...totals].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]));
}
function overview() {
  const counts = coverageCounts();
  const open = sortedTasks().filter(task => task.status !== "done");
  const tasks = open.slice(0, 4).map(task => taskRow(task, true)).join("");
  const latest = state.runs.find(run => run.id === runId);
  const observations = report?.assets.flatMap(asset => asset.endpoints) || [];
  const reachable = observations.filter(item => item.addresses.some(address => Object.values(address.probes)
    .some(probe => ["negotiated", "advertised"].includes(probe.outcome)))).length;
  const migrations = report?.summary.findings_by_status.migration_needed || 0;
  const stats = [
    [report?.summary.assets ?? state.scope.length, "Assets in scope"],
    [observations.length ? `${reachable} / ${observations.length}` : "—", "Endpoints with evidence"],
    [migrations, "Migration findings", migrations ? "alert" : ""],
    [counts.length, "Domains with coverage gaps"],
  ];
  const gaps = counts.slice(0, 4).map(([domain, count]) => `<div class="row"><div><h3>${esc(name(domain))}</h3></div><span class="mono">${count} ${count === 1 ? "asset" : "assets"}</span></div>`).join("");
  const more = counts.length > 4 ? `<div class="row"><a href="#assets">${counts.length - 4} more domains to review</a></div>` : "";
  return `<section class="hero"><div><span class="eyebrow">Post-quantum cryptography</span><h1>Migration workbench</h1>
    <p>${latest ? `Evidence collected ${esc(time(latest.finished))}` : "Select a completed scan to review evidence."}</p></div>${state.demo ? '<span class="badge demo">Simulated data</span>' : ""}</section>
    <div class="stats">${stats.map(([value, label, css = ""]) => `<div class="stat ${css}"><strong>${esc(value)}</strong><span>${label}</span></div>`).join("")}</div>
    <div class="split"><section class="panel"><div class="panel-head"><h2>Remediation queue</h2><a href="#tasks">View all tasks</a></div>${tasks || '<p class="empty">No open remediation tasks.</p>'}</section>
    <div class="stack"><section class="panel"><div class="panel-head"><h2>Coverage gaps</h2><a href="#assets">Review evidence</a></div>${gaps || '<p class="empty">No coverage gaps recorded for this scan.</p>'}${more}</section>
    <section class="panel"><div class="panel-head"><h2>Selected run</h2><div class="actions">${download("findings.csv", "Export CSV")}</div></div>${latest ? `<div class="row"><span class="mono">${esc(latest.id)}</span>${badge(latest.status)}</div>` : '<p class="empty">No completed scan selected.</p>'}</section></div></div>`;
}
function renderAssetRows() {
  const text = $("asset-search").value.trim().toLowerCase();
  const status = $("status-filter").value;
  const list = (report?.assets || []).filter(asset => [asset.id, asset.model, asset.owner].some(value => (value || "").toLowerCase().includes(text)));
  $("asset-results").innerHTML = list.map(asset => {
    const visible = asset.findings.filter(item => !status || item.status === status);
    if (status && !visible.length) return "";
    const gaps = assetGaps(asset).map(domain => {
      const status = asset.coverage[domain];
      return `${name(domain)} (${name(status === "observed" ? "partial" : status)})`;
    });
    const sourceScans = (asset.source_scans || []).map(root => `<tr><td>${esc(root.root)}</td><td>${esc(root.entries)}</td><td>${esc(root.files)}</td><td>${esc(root.skipped)}</td><td>${esc(root.unreadable)}</td><td>${esc(root.unscanned_files ?? "—")}</td><td>${root.truncated ? "Yes" : "No"}</td><td>${badge(sourceIncomplete(root) ? "review_required" : "complete")}</td></tr>`).join("");
    const evidence = visible.filter(item => item.method !== "coverage" || item.location !== asset.id)
      .map(item => `<tr><td>${badge(item.status)}</td><td>${esc(name(item.domain))}</td><td>${esc(name(item.use))}</td><td>${esc(item.algorithm || "—")}</td><td>${esc([item.location, item.details?.line].filter(Boolean).join(":"))}</td><td>${esc([name(item.method), item.details?.probe, item.note].filter(Boolean).join(" · "))}</td></tr>`).join("");
    return `<details class="panel"><summary class="asset-summary"><span>${esc(asset.id)} <small class="mono">${esc(asset.model)}</small></span>${badge(asset.priority)}</summary>
      <div class="asset-body"><h3>Coverage gaps</h3><p class="row-sub">${esc(gaps.join(", ") || "No gaps recorded.")}</p>
      ${sourceScans ? `<h3>Source collection</h3><div class="table"><table><thead><tr><th>Root</th><th>Entries</th><th>Scanned files</th><th>Skipped entries</th><th>Unreadable</th><th>Unscanned files</th><th>Truncated</th><th>Status</th></tr></thead><tbody>${sourceScans}</tbody></table></div>` : ""}
      <h3>Endpoint probes</h3><div class="table"><table><thead><tr><th>Endpoint</th><th>Address</th><th>Probe</th><th>Outcome</th><th>Key establishment</th><th>Authentication</th><th>Certificate check</th></tr></thead><tbody>${endpointRows(asset) || '<tr><td colspan="7">No endpoints sampled.</td></tr>'}</tbody></table></div>
      <h3>Findings</h3><div class="table"><table><thead><tr><th>Finding</th><th>Domain</th><th>Use</th><th>Algorithm</th><th>Location</th><th>Evidence</th></tr></thead><tbody>${evidence || '<tr><td colspan="6">No findings match this filter.</td></tr>'}</tbody></table></div>
      <div class="actions">${action("Add remediation task", "task-asset", asset.id)}</div></div></details>`;
  }).join("") || '<p class="panel empty">No assets match this view.</p>';
}
function tasks() {
  return heading("Remediation", "Track owners’ next actions and outstanding migration work.", action("New task", "task")) +
    `<div class="filters"><label for="task-filter">Status</label><select id="task-filter"><option value="">All statuses</option>${options(taskStates)}</select></div>
    <section id="task-results" class="panel"></section>`;
}
function renderTaskRows() {
  const filter = $("task-filter").value;
  $("task-results").innerHTML = sortedTasks().filter(task => !filter || task.status === filter).map(task => taskRow(task)).join("") ||
    '<p class="empty">No tasks match this status.</p>';
}
function advisories() {
  return heading("Advisories", "Track the guidance behind the migration work.", action("Add advisory", "advisory")) +
    `<section class="panel">${state.advisories.map(item => {
      const url = safeLink(item.url);
      return `<div class="row"><div><h3>${esc(item.title)}</h3><p class="row-sub">${date(item.issued)} · ${esc(item.notes)}</p></div><div class="badges">${badge(item.status)}${url ? `<a class="button secondary" href="${url}" target="_blank" rel="noopener noreferrer">Source</a>` : ""}${action("Edit", "advisory", item.id)}</div></div>`;
    }).join("") || '<p class="empty">No advisories tracked.</p>'}</section>`;
}
function scans() {
  const history = state.runs.map(run => `<div class="row"><div><h3>${esc(run.id)}</h3><p class="row-sub">${esc(time(run.started))}${run.detail ? ` · ${esc(run.detail)}` : ""}</p></div><div class="badges">${badge(run.status)}${run.status === "running" ? action("Cancel scan", "cancel", run.id) : ""}${run.status === "complete" ? action("View results", "select-run", run.id) : ""}</div></div>`).join("");
  const scope = state.scope.map(asset => `<div class="row"><div><h3>${esc(asset.id)}</h3><p class="row-sub">${esc(asset.endpoints.map(endpoint => `${endpoint.protocol.toUpperCase()} ${endpoint.host}:${endpoint.port}`).join(" · ") || "Evidence only")}</p></div>${badge(asset.profile)}</div>`).join("");
  return heading("Scan history", "Review previous runs and the current scan scope.") +
    `<div class="split"><section class="panel"><div class="panel-head"><h2>Runs</h2></div>${history || '<p class="empty">No scans run yet.</p>'}</section>
    <section class="panel"><div class="panel-head"><h2>Scoped assets</h2></div>${scope || `<p class="empty">${esc(state.scope_error || "Scan scope is empty.")}</p>`}</section></div>`;
}
function render() {
  document.querySelectorAll("nav a").forEach(link => {
    if (link.dataset.view === view) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
  });
  $("path-label").textContent = `Workbench / ${names[view]}`;
  if (view === "assets") {
    $("page").innerHTML = heading("Assets &amp; evidence", "Inspect the negotiated algorithms, certificate checks, and evidence gaps.",
      download("findings.csv", "Export CSV") + download("inventory.json", "Export JSON")) +
      '<div class="filters"><label for="asset-search">Find asset</label><input id="asset-search" type="search" placeholder="Name or model"><label for="status-filter">Finding</label><select id="status-filter"><option value="">All findings</option>' +
      options(["migration_needed", "pqc_observed", "review_required", "unknown"]) + '</select></div><div class="asset-list" id="asset-results"></div>';
    $("asset-search").oninput = renderAssetRows;
    $("status-filter").onchange = renderAssetRows;
    renderAssetRows();
  } else if (view === "tasks") {
    $("page").innerHTML = tasks();
    $("task-filter").onchange = renderTaskRows;
    renderTaskRows();
  } else {
    $("page").innerHTML = ({overview, advisories, scans})[view]();
  }
}
function options(values, current = "") {
  return values.map(value => `<option value="${esc(value)}" ${value === current ? "selected" : ""}>${esc(name(value))}</option>`).join("");
}
function control(key, title, input) {
  return `<div class="form-field"><label for="editor-${key}">${title}</label>${input}</div>`;
}
function openEditor(collection, id, asset = "") {
  const isTask = collection === "tasks";
  const row = state[collection].find(item => item.id === id) || {};
  const input = (key, type = "text", required = false) =>
    `<input id="editor-${key}" type="${type}" name="${key}" value="${esc(row[key] || (key === "asset" ? asset : ""))}" ${required ? "required" : ""}>`;
  const choices = (key, values, fallback) => `<select id="editor-${key}" name="${key}">${options(values, row[key] || fallback)}</select>`;
  const title = isTask ? "task" : "advisory";
  editing = {collection, id};
  $("dialog-title").textContent = `${id ? "Edit" : "Add"} ${title}`;
  $("form-error").hidden = true;
  $("dialog-fields").innerHTML = control("title", "Title", input("title", "text", true)) +
    (isTask ? (
      control("asset", "Asset", input("asset")) + control("priority", "Priority", choices("priority", levels, "high")) +
      control("status", "Status", choices("status", taskStates, "open")) +
      control("advisory", "Advisory", `<select id="editor-advisory" name="advisory"><option value="">None</option>${state.advisories.map(item => `<option value="${esc(item.id)}" ${item.id === row.advisory ? "selected" : ""}>${esc(item.title)}</option>`).join("")}</select>`)
    ) : control("url", "Source URL", input("url", "url", true)) + control("issued", "Issued", input("issued", "date")) +
      control("status", "Status", choices("status", advisoryStates, "tracking"))) +
    control("notes", "Notes", `<textarea id="editor-notes" name="notes" maxlength="2000">${esc(row.notes)}</textarea>`);
  $("editor").showModal();
}
$("record-form").addEventListener("submit", async event => {
  event.preventDefault();
  const {collection, id} = editing;
  const body = Object.fromEntries(new FormData(event.currentTarget));
  $("save-record").disabled = true;
  try {
    await request(`/api/${collection}${id ? `/${encodeURIComponent(id)}` : ""}`, id ? "PATCH" : "POST", body);
    $("editor").close();
    await refresh();
    notice("Saved.");
  } catch (error) {
    $("form-error").hidden = false;
    $("form-error").textContent = error.message;
  } finally {
    $("save-record").disabled = false;
  }
});
$("close-editor").onclick = $("cancel-editor").onclick = () => $("editor").close();
$("page").addEventListener("click", async event => {
  const button = event.target.closest("[data-action]");
  if (!button) return;
  const {action: operation, id} = button.dataset;
  if (operation === "task") openEditor("tasks", id);
  if (operation === "task-asset") openEditor("tasks", "", id);
  if (operation === "advisory") openEditor("advisories", id);
  if (operation === "select-run") {
    followLatest = false;
    runId = id;
    location.hash = "assets";
    try { await refresh(); } catch (error) { notice(error.message); }
  }
  if (operation === "cancel") {
    button.disabled = true;
    try {
      await request(`/api/runs/${encodeURIComponent(id)}/cancel`, "POST");
      await refresh();
    } catch (error) { notice(error.message); }
    finally { button.disabled = false; }
  }
});
$("start").onclick = async () => {
  busy = true;
  $("start").disabled = true;
  try {
    await request("/api/runs", "POST");
    followLatest = true;
    location.hash = "scans";
    notice(state.demo ? "Simulated scan started." : "Scan started for the configured scope.");
  } catch (error) { notice(error.message); }
  finally {
    busy = false;
    try { await refresh(); } catch (error) { notice(error.message); }
  }
};
function changeView() {
  const requested = location.hash.slice(1);
  view = Object.hasOwn(names, requested) ? requested : "overview";
  if (state.token) render();
}
window.addEventListener("hashchange", changeView);
changeView();
refresh().catch(error => notice(error.message));
setInterval(() => {
  if (state.runs.some(run => run.status === "running")) refresh(true).catch(error => notice(error.message));
}, 1600);
