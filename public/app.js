const content = document.querySelector("#content");
const nav = document.querySelector("#navigation");
const state = { view: "overview", dashboard: null, metrics: null, incidents: [], services: null, docker: null, recovery: null, recoveries: [], analytics: null, settings: null, rootCause: null, auth: null, selectedIncident: "", architectures: [], architecture: null, graph: null, impact: null, diagnostics: null, alerts: [], events: [], responsibility: null, connectors: [], graphMode: "architecture", selectedResource: "", busy: false };
const titles = {
  overview: "Overview", architectures: "Architecture Management", inventory: "Infrastructure Inventory", topology: "Dependency Topology", "resource-health": "Resource Health", responsibility: "Team Impact Alerts", impact: "Impact Analysis", connectors: "Connectors", infrastructure: "Infrastructure", services: "Services", incidents: "Incident Response",
  "root-cause": "Root cause", recovery: "Recovery Center", "recovery-audit": "Recovery Audit", "event-history": "Event History", "incident-history": "Incident History", analytics: "Telemetry Analytics", settings: "Settings"
};
const escapeHtml = value => String(value ?? "").replace(/[&<>"']/g, char => ({
  "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
})[char]);
const date = value => value ? new Date(value).toLocaleString([], { dateStyle: "medium", timeStyle: "short" }) : "—";
const bytes = value => {
  if (!Number.isFinite(Number(value))) return "—";
  const units = ["B", "KB", "MB", "GB", "TB"];
  let number = Number(value), index = 0;
  while (number >= 1024 && index < units.length - 1) { number /= 1024; index++; }
  return `${number.toFixed(index ? 1 : 0)} ${units[index]}`;
};
const uptime = seconds => {
  if (!Number.isFinite(Number(seconds))) return "—";
  const days = Math.floor(seconds / 86400), hours = Math.floor(seconds % 86400 / 3600), minutes = Math.floor(seconds % 3600 / 60);
  return `${days ? `${days}d ` : ""}${hours}h ${minutes}m`;
};
const badge = value => `<span class="status ${escapeHtml(value || "checking")}">${escapeHtml((value || "checking").replaceAll("_", " "))}</span>`;

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers }
  });
  let result;
  try { result = await response.json(); } catch { throw new Error(`API returned an unreadable response (HTTP ${response.status})`); }
  if (!response.ok) throw new Error(result.error || `Request failed with HTTP ${response.status}`);
  return result;
}
const json = value => JSON.stringify(value);

function metricCard(label, value, detail, glyph) {
  return `<article class="metric-card"><div class="metric-top"><span>${label}</span><span class="metric-glyph">${glyph}</span></div><div class="metric-value">${value}</div><div class="metric-foot">${detail}</div></article>`;
}
function architectureResourceCount(id) {
  if (state.architecture?.id === id) return state.graph?.resources?.length ?? "—";
  return "—";
}
function topologyColor(resource) {
  if (resource.id === state.selectedResource) return "#80afff";
  if (state.graphMode === "impact" && state.impact) {
    if (resource.id === state.impact.failedResourceId) return "#fa7687";
    if (state.impact.direct.some(item => item.resourceId === resource.id)) return "#f2bd70";
    if (state.impact.indirect.some(item => item.resourceId === resource.id)) return "#d56d91";
  }
  if (resource.health === "failed") return "#fa7687";
  if (resource.health === "potential") return "#f2bd70";
  if (resource.health === "healthy") return "#66d5bd";
  return "#777b89";
}
function renderTopology(graph) {
  if (!graph.resources.length) return `<div class="empty-row">Import or create an architecture to render a topology.</div>`;
  const width = 760, height = 520;
  let visibleResources = graph.resources;
  if (state.graphMode === "impact" && state.impact) {
    const ids = new Set([
      state.impact.failedResourceId,
      ...state.impact.direct.map(item => item.resourceId),
      ...state.impact.indirect.map(item => item.resourceId)
    ]);
    visibleResources = graph.resources.filter(resource => ids.has(resource.id));
  }
  const nodes = visibleResources.map((resource, index) => ({
    resource,
    x: 90 + (index % 4) * 190,
    y: 75 + Math.floor(index / 4) * 120
  }));
  const positions = new Map(nodes.map(item => [item.resource.id, item]));
  const visibleIds = new Set(nodes.map(item => item.resource.id));
  const edges = graph.relationships.filter(relationship =>
    visibleIds.has(relationship.source_id) && visibleIds.has(relationship.target_id)
  ).map(relationship => {
    const source = positions.get(relationship.source_id);
    const target = positions.get(relationship.target_id);
    if (!source || !target) return "";
    const dx = target.x - source.x, dy = target.y - source.y;
    const length = Math.sqrt(dx * dx + dy * dy) || 1;
    const tx = target.x - dx / length * 24, ty = target.y - dy / length * 24;
    return `<line x1="${source.x}" y1="${source.y}" x2="${tx}" y2="${ty}" class="topology-edge"/><text x="${(source.x + target.x) / 2}" y="${(source.y + target.y) / 2 - 5}" class="topology-edge-label">${escapeHtml(relationship.type)}</text>`;
  }).join("");
  return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Infrastructure dependency topology">${edges}${nodes.map(item =>
    `<g class="topology-node" data-resource-id="${escapeHtml(item.resource.id)}" tabindex="0" role="button"><circle cx="${item.x}" cy="${item.y}" r="24" fill="${topologyColor(item.resource)}" stroke="${item.resource.id === state.selectedResource ? "#80afff" : "#30323d"}" stroke-width="${item.resource.id === state.selectedResource ? 5 : 2}"/><text x="${item.x}" y="${item.y + 43}" text-anchor="middle" class="topology-node-label">${escapeHtml(item.resource.name)}</text><text x="${item.x}" y="${item.y + 55}" text-anchor="middle" class="topology-node-type">${escapeHtml(item.resource.type)}</text></g>`
  ).join("")}</svg>`;
}
function renderResponsibilityMode(responsibility) {
  if (!responsibility?.teams?.length) return `<div class="empty-row">No team ownership or resources are available.</div>`;
  const width = 760, height = 520;
  return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="Responsibility mapping">${responsibility.teams.map((team, teamIndex) => {
    const x = 100 + teamIndex * 210;
    const y = 90;
    const resources = team.resources;
    return `<g class="team-group"><rect x="${x - 72}" y="${y - 42}" width="144" height="390" rx="12" fill="#171920" stroke="#343640"/><text x="${x}" y="${y - 18}" text-anchor="middle" class="topology-node-label">${escapeHtml(team.team)}</text><text x="${x}" y="${y}" text-anchor="middle" class="topology-node-type">${team.resourceCount} resources · ${team.failedCount} failed · ${team.affectedCount} affected</text>${resources.map((resource, index) => {
      const nodeY = y + 58 + index * 82;
      return `<g class="topology-node" data-resource-id="${escapeHtml(resource.id)}"><circle cx="${x}" cy="${nodeY}" r="20" fill="${topologyColor(resource)}"/><text x="${x}" y="${nodeY + 38}" text-anchor="middle" class="topology-node-label">${escapeHtml(resource.name)}</text></g>`;
    }).join("")}</g>`;
  }).join("")}</svg>`;
}
function heading(title, description, actions = "") {
  return `<div class="page-heading"><div><div class="eyebrow">RESH WORKSPACE</div><h1>${title}</h1><p>${description}</p></div>${actions ? `<div class="actions">${actions}</div>` : ""}</div>`;
}
function panel(title, subtitle, body, extra = "") {
  return `<section class="panel"><div class="panel-header"><div><div class="panel-title">${title}</div>${subtitle ? `<div class="panel-subtitle">${subtitle}</div>` : ""}</div>${extra}</div>${body}</section>`;
}
function integrationsPanel(integrations = {}) {
  const entries = [
    ["Local host", integrations.localHost],
    ["Docker Engine", integrations.docker],
    ["Prometheus", integrations.prometheus]
  ];
  return panel("Integrations", "Connection status verified by the backend", `<div class="health-list">${entries.map(([name, item]) =>
    `<div class="integration-row"><div><div class="integration-name">${name}</div><div class="integration-detail">${escapeHtml(item?.detail || "Checking connection")}</div></div>${badge(item?.status)}</div>`
  ).join("")}</div>`);
}
function alertingPanel(alerting = {}) {
  const policy = alerting.enabled
    ? `Create one high-severity incident after CPU reaches ${alerting.cpuThresholdPercent}% or memory reaches ${alerting.memoryThresholdPercent}% for ${alerting.consecutiveSamples} consecutive ${alerting.sampleIntervalSeconds}-second samples.`
    : "Automatic telemetry alerting is disabled by server configuration.";
  return panel(
    "Telemetry alert policy",
    "Rules evaluated against persisted operating-system samples",
    `<div class="notice">${escapeHtml(policy)}</div><div class="integration-detail">Alerts are not auto-resolved. An operator must investigate and use the monitored recovery workflow.</div>`,
    badge(alerting.enabled ? "enabled" : "disabled")
  );
}
function prometheusPanel(prometheus = {}) {
  const metrics = prometheus.metrics || [];
  const rows = metrics.map(metric => {
    const values = metric.results || [];
    const value = values.slice(0, 3).map(item =>
      `${escapeHtml(item.metric?.instance || Object.values(item.metric || {}).join(" "))}: ${escapeHtml(item.value?.[1] ?? item.values?.at(-1)?.[1] ?? "—")}`
    ).join("<br>");
    return `<tr><td>${escapeHtml(metric.name)}</td><td class="service-detail">${escapeHtml(metric.query)}</td><td>${metric.error ? escapeHtml(metric.error) : values.length ? value : "No matching time series returned"}</td></tr>`;
  }).join("");
  return panel(
    "Prometheus metrics",
    prometheus.checkedAt ? `HTTP API checked ${date(prometheus.checkedAt)}` : "Actual Prometheus HTTP API query results",
    `<div class="notice">${escapeHtml(prometheus.detail || "Prometheus is not configured.")}</div>
      ${rows ? `<div class="table-wrap"><table><thead><tr><th>QUERY</th><th>PROMQL</th><th>ACTUAL RESULT</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-row">No Prometheus metric data. Configure PROMETHEUS_URL to enable live HTTP API queries.</div>`}`,
    badge(prometheus.status || "not_configured")
  );
}
function dockerPanel(result = {}) {
  const containers = result.containers || [];
  const info = result.info;
  const summary = info
    ? `<div class="detail-grid"><div class="detail-box"><small>ENGINE</small><strong>${escapeHtml(info.serverVersion || "—")}</strong></div><div class="detail-box"><small>HOST</small><strong>${escapeHtml(info.name || "—")}</strong></div><div class="detail-box"><small>CONTAINERS</small><strong>${escapeHtml(info.containers ?? containers.length)}</strong></div><div class="detail-box"><small>RUNNING</small><strong>${escapeHtml(info.containersRunning ?? "—")}</strong></div></div>`
    : "";
  const rows = containers.length
    ? `<div class="table-wrap"><table><thead><tr><th>CONTAINER</th><th>IMAGE</th><th>STATE</th><th>STATUS</th><th>PORTS</th></tr></thead><tbody>${containers.map(item => `<tr><td>${escapeHtml(item.name || item.id || "—")}</td><td>${escapeHtml(item.image || "—")}</td><td>${escapeHtml(item.state || "—")}</td><td>${escapeHtml(item.status || "—")}</td><td>${escapeHtml(item.ports || "—")}</td></tr>`).join("")}</tbody></table></div>`
    : `<div class="empty-row">${result.integration?.status === "connected" ? "The Docker Engine returned no containers." : "No container data is available because the Docker Engine is not connected."}</div>`;
  return panel(
    "Docker Engine & containers",
    result.checkedAt ? `Actual Docker CLI response · ${date(result.checkedAt)}` : "Actual Docker Engine info and container listing",
    `<div class="notice">${escapeHtml(result.integration?.detail || "Docker Engine status is unavailable.")}</div>${result.containersError ? `<div class="notice warning">${escapeHtml(result.containersError)}</div>` : ""}${summary}${rows}`,
    badge(result.integration?.status || "checking")
  );
}
function renderChart(samples, key, color = "") {
  const values = (samples || []).map(item => Number(item[key])).filter(Number.isFinite);
  if (values.length < 2) return `<div class="chart-empty">Collecting telemetry history.<br>Metrics are sampled every 15 seconds.</div>`;
  const width = 620, height = 152, left = 38, right = 8, top = 12, bottom = 23;
  const min = Math.min(0, ...values), max = Math.max(...values), spread = max - min || 1;
  const coords = values.map((value, index) => {
    const x = left + index / (values.length - 1) * (width - left - right);
    const y = top + (max - value) / spread * (height - top - bottom);
    return [x, y];
  });
  const line = coords.map(([x, y], i) => `${i ? "L" : "M"}${x.toFixed(1)},${y.toFixed(1)}`).join(" ");
  const fill = `${line} L${coords[coords.length - 1][0].toFixed(1)},${height - bottom} L${coords[0][0].toFixed(1)},${height - bottom} Z`;
  const label = key === "cpu_percent" ? "CPU %" : "Memory %";
  const last = values[values.length - 1];
  return `<svg viewBox="0 0 ${width} ${height}" role="img" aria-label="${label} telemetry from ${values.length} operating-system samples">
    <defs><linearGradient id="chartGradient" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#9b82f4" stop-opacity=".24"/><stop offset="100%" stop-color="#9b82f4" stop-opacity="0"/></linearGradient><linearGradient id="chartGradient2" x1="0" x2="0" y1="0" y2="1"><stop offset="0%" stop-color="#61d3b9" stop-opacity=".22"/><stop offset="100%" stop-color="#61d3b9" stop-opacity="0"/></linearGradient></defs>
    ${[0, 0.5, 1].map(f => `<line class="chart-grid" x1="${left}" x2="${width - right}" y1="${top + f * (height - top - bottom)}" y2="${top + f * (height - top - bottom)}"/>`).join("")}
    <text class="chart-label" x="0" y="${top + 4}">${max.toFixed(0)}${key === "cpu_percent" ? "%" : ""}</text><text class="chart-label" x="0" y="${height - bottom}">${min.toFixed(0)}${key === "cpu_percent" ? "%" : ""}</text>
    <path class="chart-area ${color}" d="${fill}"/><path class="chart-line ${color}" d="${line}"/><circle class="chart-dot" cx="${coords.at(-1)[0]}" cy="${coords.at(-1)[1]}" r="4"/>
    <text class="chart-label" x="${left}" y="${height - 4}">${values.length} samples · 15 sec interval</text><text class="chart-label" x="${width - 51}" y="${height - 4}">${last.toFixed(1)}${key === "cpu_percent" ? "%" : "%"}</text>
  </svg>`;
}
function incidentRows(incidents, controls = false) {
  if (!incidents.length) return `<tr><td class="empty-row" colspan="${controls ? 5 : 4}">No incidents recorded. Report one when attention is needed.</td></tr>`;
  return incidents.map(item => `<tr>
    <td><span class="incident-title">${escapeHtml(item.title)}</span><span class="incident-meta">${escapeHtml(item.id)} · ${date(item.created_at)} · ${escapeHtml(item.source || "operator")}${item.service_name ? ` · target: ${escapeHtml(item.service_name)}` : ""}</span></td>
    <td><span class="severity ${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td>
    <td>${badge(item.status)}${item.recoveryCheck ? `<span class="incident-meta">Check: ${escapeHtml(item.recoveryCheck.status)}${item.recoveryCheck.httpStatus ? ` · HTTP ${item.recoveryCheck.httpStatus}` : ""}</span>` : ""}</td>
    <td>${escapeHtml(item.timeline?.length || 0)} events</td>
    ${controls ? `<td><button class="button ghost" data-action="select-incident" data-id="${escapeHtml(item.id)}">Evidence / RCA</button> <button class="button ghost" data-action="collect-host-evidence" data-id="${escapeHtml(item.id)}">Capture OS</button> ${nextAction(item)}</td>` : ""}
  </tr>`).join("");
}
function nextAction(item) {
  if (item.status === "open") return `<button class="button" data-action="transition" data-id="${escapeHtml(item.id)}" data-next="acknowledged">Acknowledge</button>`;
  if (item.status === "acknowledged") return `<button class="button" data-action="transition" data-id="${escapeHtml(item.id)}" data-next="investigating">Start investigation</button>`;
  if (item.status === "investigating") return `<button class="button" data-action="start-recovery" data-id="${escapeHtml(item.id)}">Begin recovery</button>`;
  if (item.status === "recovery") return `<button class="button" data-action="resolve" data-id="${escapeHtml(item.id)}">Verify & resolve</button>`;
  return "";
}
function incidentsTable(incidents, controls = false) {
  return `<div class="table-wrap"><table><thead><tr><th>INCIDENT</th><th>SEVERITY</th><th>STATUS / CHECK</th><th>ACTIVITY</th>${controls ? "<th>ACTIONS</th>" : ""}</tr></thead><tbody>${incidentRows(incidents, controls)}</tbody></table></div>`;
}
function servicesTable(services) {
  if (!services?.length) return `<div class="notice">No services returned. Configure optional HTTP checks with RESH_SERVICES.</div>`;
  return `<div class="table-wrap"><table><thead><tr><th>SERVICE</th><th>ENDPOINT</th><th>STATUS</th><th>RESPONSE</th><th>LAST CHECK</th></tr></thead><tbody>${services.map(item => `<tr><td class="incident-title">${escapeHtml(item.name)}</td><td class="service-detail">${escapeHtml(item.url)}</td><td>${badge(item.status)}</td><td>${item.responseTimeMs == null ? escapeHtml(item.error || "—") : `${item.responseTimeMs} ms${item.httpStatus ? ` · HTTP ${item.httpStatus}` : ""}`}</td><td>${date(item.checkedAt)}</td></tr>`).join("")}</tbody></table></div>`;
}
function currentMetrics() { return state.metrics?.current || state.dashboard?.metrics || {}; }

function render() {
  const metrics = currentMetrics();
  const samples = state.metrics?.samples || [];
  const dashboard = state.dashboard || {};
  const description = "Live system telemetry, service health, and active incidents.";
  if (state.view === "overview") {
    content.innerHTML = `${heading("System overview", description, `<button class="button primary" data-action="new-incident">＋ Report incident</button>`)}
      <div class="grid metrics-grid">${metricCard("CPU UTILIZATION", metrics.cpuPercent == null ? "Warming up" : `${metrics.cpuPercent}%`, `Measured across ${metrics.cpuCount || "—"} cores`, "⌁")}
      ${metricCard("MEMORY IN USE", metrics.memoryTotalBytes ? `${(metrics.memoryUsedBytes / metrics.memoryTotalBytes * 100).toFixed(1)}%` : "—", `${bytes(metrics.memoryUsedBytes)} of ${bytes(metrics.memoryTotalBytes)}`, "▤")}
      ${metricCard("ACTIVE INCIDENTS", dashboard.incidents?.open ?? "—", `${dashboard.incidents?.critical ?? 0} critical · persisted records`, "◉")}
      ${metricCard("HOST UPTIME", uptime(osUptime(metrics)), `${escapeHtml(metrics.host || "—")} · live OS reading`, "◷")}</div>
      ${panel("Infrastructure topology", "Selected architecture · architecture-derived ontology", state.graph?.resources?.length ? `<div class="topology-canvas overview-topology">${renderTopology(state.graph)}</div>` : `<div class="empty-row">No architecture selected. Import one in Architecture Management.</div>`)}
      <div class="grid grid-two">${panel("CPU utilization", "Direct operating-system measurements · 15 second samples", `<div class="chart-wrap">${renderChart(samples, "cpu_percent")}</div>`, `<span class="range-label">LAST ${samples.length ? samples.length * 15 : 0} SEC</span>`)}
      ${integrationsPanel(dashboard.integrations)}</div>
      <div class="grid grid-two">${panel("Memory utilization", "Host memory used · collected from the operating system", `<div class="chart-wrap">${renderChart(samples.map(item => ({ ...item, memory_percent: item.memory_total_bytes ? item.memory_used_bytes / item.memory_total_bytes * 100 : null })), "memory_percent", "secondary")}</div>`)}
      ${panel("Service health", "Live HTTP checks · not synthetic availability data", servicesTable(dashboard.services || []))}</div>
      ${alertingPanel(dashboard.alerting)}
      ${panel("Recent incidents", "Operator-reported and telemetry-triggered records stored in SQLite", incidentsTable(dashboard.incidents?.recent || []))}`;
  } else if (state.view === "architectures") {
    const architectures = state.architectures || [];
    const graph = state.graph || { resources: [], relationships: [] };
    content.innerHTML = `${heading("Architecture Management", "Import, create, edit, switch, and monitor independently persisted architectures.", `<label class="button primary" for="architecture-file">＋ Import JSON</label><input id="architecture-file" type="file" accept=".json,application/json" hidden><button class="button ghost" data-action="manual-resource">＋ Resource</button>`)}
      ${panel("Saved architectures", "Only the selected architecture is loaded into operational views",
        architectures.length ? `<div class="table-wrap"><table><thead><tr><th>ARCHITECTURE</th><th>RESOURCES</th><th>UPDATED</th><th>STATUS</th><th>ACTIONS</th></tr></thead><tbody>${architectures.map(item => `<tr><td><strong>${escapeHtml(item.name)}</strong><div class="incident-meta">${escapeHtml(item.description || "")}</div></td><td>${architectureResourceCount(item.id)}</td><td>${date(item.updated_at)}</td><td>${badge(item.selected ? "healthy" : "unknown")}</td><td><button class="button ghost" data-action="select-architecture" data-id="${escapeHtml(item.id)}">${item.selected ? "Selected" : "Switch"}</button> <button class="button danger" data-action="delete-architecture" data-id="${escapeHtml(item.id)}">Delete</button></td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-row">No architectures saved. Import JSON or create a resource.</div>`)}
      ${panel("Selected architecture inventory", `${escapeHtml(state.architecture?.name || "No architecture selected")} · ${graph.resources.length} resources`,
        graph.resources.length ? `<div class="table-wrap"><table><thead><tr><th>RESOURCE</th><th>TYPE</th><th>TEAM</th><th>HEALTH</th><th>CRITICALITY</th><th>ACTIONS</th></tr></thead><tbody>${graph.resources.map(item => `<tr><td><strong>${escapeHtml(item.name)}</strong><div class="incident-meta">${escapeHtml(item.id)}</div></td><td>${escapeHtml(item.type)}</td><td>${escapeHtml(item.team || "Unassigned")}</td><td>${badge(item.health)}</td><td>${escapeHtml(item.criticality)}</td><td><button class="button ghost" data-action="edit-resource" data-id="${escapeHtml(item.id)}">Edit</button> <button class="button ghost" data-action="delete-resource" data-id="${escapeHtml(item.id)}">Delete</button></td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-row">No resources in the selected architecture.</div>`)}
      ${panel("Relationships", `${graph.relationships.length} semantic relationships`,
        graph.relationships.length ? `<div class="table-wrap"><table><thead><tr><th>SOURCE</th><th>RELATIONSHIP</th><th>TARGET</th><th>DIRECTION</th><th>ACTION</th></tr></thead><tbody>${graph.relationships.map(item => `<tr><td>${escapeHtml(item.source_id)}</td><td>${escapeHtml(item.type)}</td><td>${escapeHtml(item.target_id)}</td><td>${escapeHtml(item.direction)}</td><td><button class="button ghost" data-action="delete-relationship" data-id="${escapeHtml(item.id)}">Delete</button></td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-row">No relationships defined.</div>`)}`
      + `<div class="grid grid-equal architecture-admin-grid">${panel("Add relationship", "Define a semantic dependency from source to target", `<div class="form-grid"><div class="field"><label for="rel-source">Source</label><select id="rel-source">${graph.resources.map(item => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.name)}</option>`).join("")}</select></div><div class="field"><label for="rel-target">Target</label><select id="rel-target">${graph.resources.map(item => `<option value="${escapeHtml(item.id)}">${escapeHtml(item.name)}</option>`).join("")}</select></div><div class="field full"><label for="rel-type">Relationship</label><select id="rel-type">${["dependsOn","communicatesWith","hostedOn","connectsTo","storesDataIn","providesServiceTo","managedBy","ownedBy","partOf"].map(item => `<option>${item}</option>`).join("")}</select></div></div><div class="actions relationship-actions"><button class="button primary" data-action="add-relationship">Add relationship</button></div>`)}
      ${panel("Upload format", "Use resources/nodes and relationships/edges arrays", `<pre class="json-example">${escapeHtml(JSON.stringify({name:"Example",resources:[{id:"api",name:"API",type:"Service",team:"Platform"}],relationships:[{source:"api",target:"db",type:"dependsOn"}]},null,2))}</pre>`)}</div>`;
  } else if (state.view === "topology") {
    const graph = state.graph || { resources: [], relationships: [] };
    const selected = graph.resources.find(item => item.id === state.selectedResource);
    content.innerHTML = `${heading("Dependency Intelligence", "Architecture, impact, and responsibility views use the selected architecture ontology.", `<div class="graph-mode-switch" aria-label="Graph mode"><button class="button ${state.graphMode === "architecture" ? "primary" : "ghost"}" data-action="graph-mode" data-mode="architecture">Architecture</button><button class="button ${state.graphMode === "impact" ? "primary" : "ghost"}" data-action="graph-mode" data-mode="impact">Impact</button><button class="button ${state.graphMode === "responsibility" ? "primary" : "ghost"}" data-action="graph-mode" data-mode="responsibility">Responsibility</button></div><button class="button ghost" data-action="zoom-reset">Reset view</button><button class="button primary" data-action="simulate-selected" ${selected ? "" : "disabled"}>Simulate failure</button>`)}
      <div class="topology-layout"><section class="panel topology-panel"><div class="topology-toolbar"><select id="topology-filter" class="range-label"><option value="">All types</option>${[...new Set(graph.resources.map(item => item.type))].map(type => `<option>${escapeHtml(type)}</option>`).join("")}</select><button class="button ghost" data-action="analyze-impact" ${selected ? "" : "disabled"}>Run impact BFS</button></div><div id="topology-canvas" class="topology-canvas">${state.graphMode === "responsibility" ? renderResponsibilityMode(state.responsibility) : renderTopology(graph)}</div></section>
      <aside>${panel("Resource detail", selected ? escapeHtml(selected.name) : "Select a node", selected ? `<div class="detail-grid"><div class="detail-box"><small>ID</small><strong>${escapeHtml(selected.id)}</strong></div><div class="detail-box"><small>TYPE</small><strong>${escapeHtml(selected.type)}</strong></div><div class="detail-box"><small>HEALTH</small><strong>${escapeHtml(selected.health)}</strong></div><div class="detail-box"><small>TEAM</small><strong>${escapeHtml(selected.team || "Unassigned")}</strong></div></div><div class="notice resource-description">${escapeHtml(selected.description || "No description.")}</div><button class="button" data-action="check-resource" ${selected.monitoring_source ? "" : "disabled"}>Check HTTP source</button>` : `<div class="empty-row">No resource selected.</div>`)}
      ${panel("Impact analysis", "Direct and indirect dependents", state.impact ? `<div class="notice">${escapeHtml(state.impact.explanation)}</div><div class="health-list"><div class="integration-row"><div><strong>Direct</strong></div><span>${state.impact.direct.length}</span></div><div class="integration-row"><div><strong>Indirect</strong></div><span>${state.impact.indirect.length}</span></div></div>${[...state.impact.direct,...state.impact.indirect].map(item => `<div class="integration-row"><div><div class="integration-name">${escapeHtml(item.resource?.name || item.resourceId)}</div><div class="integration-detail">${escapeHtml(item.path.join(" -> "))}</div><div class="integration-detail">${escapeHtml(item.reason)}</div></div>${badge(item.resource?.health)}</div>`).join("")}` : `<div class="empty-row">Run impact analysis from a selected resource.</div>`)}
      ${panel("Team alerts", "Affected responsibility groups", state.alerts.length ? state.alerts.map(item => `<div class="integration-row"><div><div class="integration-name">${escapeHtml(item.resource_id)}</div><div class="integration-detail">${escapeHtml(item.message)}</div></div>${badge(item.notification_status)}</div>`).join("") : `<div class="empty-row">No architecture alerts yet.</div>`)}
      </aside></div>`;
  } else if (state.view === "inventory") {
    const graph = state.graph || { resources: [], relationships: [] };
    content.innerHTML = `${heading("Infrastructure Inventory", "All resources in the selected persisted architecture.")}
      ${panel("Resource inventory", `${graph.resources.length} ontology resources`, graph.resources.length
        ? `<div class="table-wrap"><table><thead><tr><th>RESOURCE</th><th>TYPE</th><th>HEALTH</th><th>CRITICALITY</th><th>TEAM</th><th>MONITORING SOURCE</th></tr></thead><tbody>${graph.resources.map(resource =>
          `<tr><td><strong>${escapeHtml(resource.name)}</strong><div class="incident-meta">${escapeHtml(resource.id)}</div></td><td>${escapeHtml(resource.type)}</td><td>${badge(resource.health)}</td><td>${escapeHtml(resource.criticality)}</td><td>${escapeHtml(resource.team || "Unassigned")}</td><td class="service-detail">${escapeHtml(resource.monitoring_source || "Not configured")}</td></tr>`
        ).join("")}</tbody></table></div>`
        : `<div class="empty-row">No resources exist in the selected architecture.</div>`)}
      ${panel("Relationships", "Semantic dependency and ownership connections", graph.relationships.length
        ? `<div class="table-wrap"><table><thead><tr><th>SOURCE</th><th>RELATIONSHIP</th><th>TARGET</th><th>DIRECTION</th></tr></thead><tbody>${graph.relationships.map(rel =>
          `<tr><td>${escapeHtml(rel.source_id)}</td><td>${escapeHtml(rel.type)}</td><td>${escapeHtml(rel.target_id)}</td><td>${escapeHtml(rel.direction)}</td></tr>`
        ).join("")}</tbody></table></div>`
        : `<div class="empty-row">No relationships exist in the selected architecture.</div>`)}`;
  } else if (state.view === "resource-health") {
    const graph = state.graph || { resources: [] };
    content.innerHTML = `${heading("Resource Health", "Current persisted health state for selected-architecture resources.")}
      ${panel("Health register", "Unknown and stale states are not presented as healthy", graph.resources.length
        ? `<div class="table-wrap"><table><thead><tr><th>RESOURCE</th><th>TYPE</th><th>HEALTH</th><th>CRITICALITY</th><th>TEAM</th><th>LAST UPDATED</th></tr></thead><tbody>${graph.resources.map(resource =>
          `<tr><td><strong>${escapeHtml(resource.name)}</strong><div class="incident-meta">${escapeHtml(resource.id)}</div></td><td>${escapeHtml(resource.type)}</td><td>${badge(resource.health)}</td><td>${escapeHtml(resource.criticality)}</td><td>${escapeHtml(resource.team || "Unassigned")}</td><td>${date(resource.updated_at)}</td></tr>`
        ).join("")}</tbody></table></div>`
        : `<div class="empty-row">No resources exist in the selected architecture.</div>`)}`;
  } else if (state.view === "impact") {
    const impact = state.impact || null;
    content.innerHTML = `${heading("Impact Analysis", "BFS-based potential impact from the selected failed or simulated resource.")}
      ${impact
        ? `<div class="grid metrics-grid">${metricCard("FAILED RESOURCE", escapeHtml(impact.failedResource?.name || impact.failedResourceId), "Confirmed or simulated origin", "◎")}
          ${metricCard("DIRECT IMPACT", impact.direct.length, "Immediate dependents", "↯")}
          ${metricCard("INDIRECT IMPACT", impact.indirect.length, "Transitive dependents", "↯")}
          ${metricCard("AFFECTED TEAMS", impact.affectedTeams.length, "Responsibility groups", "◉")}</div>
          ${panel("Impact explanation", "Downstream classification only", `<div class="notice">${escapeHtml(impact.explanation)}</div><div class="health-list">${impact.affected.map(item =>
            `<div class="integration-row"><div><div class="integration-name">${escapeHtml(item.resource?.name || item.resourceId)}</div><div class="integration-detail">${escapeHtml(item.path.join(" -> "))}</div><div class="integration-detail">${escapeHtml(item.reason)}</div></div>${badge(item.status === "confirmed_failure" ? "failed" : "potential")}</div>`
          ).join("") || `<div class="empty-row">No downstream impact found.</div>`}</div>`)}
          ${panel("Affected teams", "Ownership is based on persisted team fields", impact.affectedTeams.length
            ? `<div class="health-list">${impact.affectedTeams.map(team => `<div class="integration-row"><div class="integration-name">${escapeHtml(team)}</div><span>${impact.affected.filter(item => item.resource?.team === team).length} resources</span></div>`).join("")}</div>`
            : `<div class="empty-row">No affected teams identified.</div>`)}
          ${panel("Upstream dependencies", "Resources upstream of the failed origin", impact.upstream?.length
            ? `<div class="health-list">${impact.upstream.map(item => `<div class="integration-row"><div><div class="integration-name">${escapeHtml(item.resource?.name || item.resourceId)}</div><div class="integration-detail">${escapeHtml(item.path.join(" -> "))}</div></div>${badge(item.resource?.health)}</div>`).join("")}</div>`
            : `<div class="empty-row">No upstream dependencies found.</div>`)}`
        : `<div class="panel"><div class="empty-row">Select a resource in Dependency Topology and run impact analysis.</div></div>`}`;
  } else if (state.view === "event-history") {
    content.innerHTML = `${heading("Event History", "Persisted architecture, health, impact, alert, and recovery events.")}
      ${panel("Chronological events", "Newest architecture events first", state.events.length
        ? `<div class="timeline">${state.events.map(event => `<div class="timeline-item"><div class="timeline-message">${escapeHtml(event.event_type)} · ${escapeHtml(event.message)}</div><div class="timeline-time">${date(event.created_at)}</div></div>`).join("")}</div>`
        : `<div class="empty-row">No ontology events have been recorded.</div>`)}`;
  } else if (state.view === "incident-history") {
    content.innerHTML = `${heading("Incident History", "All persisted incidents for the selected architecture.")}
      ${panel("Incident register", "Historical status and timeline data", incidentsTable(state.incidents, false))}`;
  } else if (state.view === "recovery-audit") {
    content.innerHTML = `${heading("Recovery Audit", "Approval, execution, verification, and graph reconciliation records.")}
      ${panel("Recovery records", "Only approved and supported recovery actions are recorded", state.recoveries.length
        ? `<div class="table-wrap"><table><thead><tr><th>RESOURCE</th><th>ACTION</th><th>STATUS</th><th>APPROVER</th><th>RESULT</th><th>UPDATED</th></tr></thead><tbody>${state.recoveries.map(record =>
          `<tr><td>${escapeHtml(record.resource_id)}</td><td>${escapeHtml(record.action)}</td><td>${badge(record.status)}</td><td>${escapeHtml(record.approved_by || "—")}</td><td>${escapeHtml(record.result)}</td><td>${date(record.updated_at)}</td></tr>`
        ).join("")}</tbody></table></div>`
        : `<div class="empty-row">No recovery records have been persisted.</div>`)}`;
  } else if (state.view === "responsibility") {
    const responsibility = state.responsibility || { teams: [] };
    content.innerHTML = `${heading("Responsibility Mapping", "Resources and impact grouped only by persisted ownership and management relationships.")}
      ${responsibility.teams.length ? `<div class="grid responsibility-grid">${responsibility.teams.map(team =>
        panel(
          team.team,
          `${team.resourceCount} resources · ${team.failedCount} failed · ${team.affectedCount} affected`,
          team.resources.length
            ? `<div class="health-list">${team.resources.map(resource => `<div class="integration-row"><div><div class="integration-name">${escapeHtml(resource.name)}</div><div class="integration-detail">${escapeHtml(resource.type)} · ${escapeHtml(resource.criticality)} · ${escapeHtml(resource.description || "No description")}</div></div>${badge(resource.health)}</div>`).join("")}</div>`
            : `<div class="empty-row">No resources assigned.</div>`
        )
      ).join("")}</div>` : `<div class="panel"><div class="empty-row">No ownership data exists. Resources without team assignments remain unassigned.</div></div>`}
      ${panel("Team notification summary", "Based on resource team fields and affected resources", responsibility.teams.length ? `<div class="table-wrap"><table><thead><tr><th>TEAM</th><th>OWNED</th><th>FAILED</th><th>AFFECTED</th></tr></thead><tbody>${responsibility.teams.map(team => `<tr><td>${escapeHtml(team.team)}</td><td>${team.resourceCount}</td><td>${team.failedCount}</td><td>${team.affectedCount}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-row">No teams to report.</div>`)}`;
  } else if (state.view === "connectors") {
    const connectors = state.connectors || [];
    content.innerHTML = `${heading("Connector Status", "Actual local, HTTP, Prometheus, and Docker collection readiness.")}
      ${panel("Monitoring connectors", "Status is sourced from real probes or explicit configuration", connectors.length ? `<div class="table-wrap"><table><thead><tr><th>CONNECTOR</th><th>TYPE</th><th>STATUS</th><th>POLLING</th><th>LAST SUCCESS / ERROR</th></tr></thead><tbody>${connectors.map(item => `<tr><td><strong>${escapeHtml(item.name)}</strong></td><td>${escapeHtml(item.type)}</td><td>${badge(item.status)}</td><td>${item.pollingIntervalSeconds} sec · ${item.enabled ? "enabled" : "disabled"}</td><td><span class="incident-meta">${escapeHtml(item.lastSuccessAt ? date(item.lastSuccessAt) : "Never")}</span>${item.lastError ? escapeHtml(item.lastError) : escapeHtml(item.detail)}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-row">No connectors returned.</div>`)}
      ${panel("External integration requirements", "Credentials and infrastructure must be supplied outside the browser", `<div class="notice">Prometheus, Docker, and external HTTP connectors cannot report connected until the backend verifies them. Configure PROMETHEUS_URL, Docker Engine access, or resource monitoringSource values. Cloud integrations remain not configured.</div>`)}`;
  } else if (state.view === "infrastructure") {
    content.innerHTML = `${heading("Infrastructure", "Live host-level telemetry reported by this operating system.")}
      <div class="grid metrics-grid">${metricCard("CPU UTILIZATION", metrics.cpuPercent == null ? "Warming up" : `${metrics.cpuPercent}%`, `Across ${metrics.cpuCount || "—"} logical cores`, "⌁")}
      ${metricCard("MEMORY USED", bytes(metrics.memoryUsedBytes), `${((metrics.memoryUsedBytes / metrics.memoryTotalBytes) * 100 || 0).toFixed(1)}% of ${bytes(metrics.memoryTotalBytes)}`, "▤")}
      ${metricCard("PROCESS RSS", bytes(metrics.processMemoryBytes), "Reshh API process resident memory", "◈")}
      ${metricCard("SYSTEM UPTIME", uptime(osUptime(metrics)), escapeHtml(metrics.platform || "—"), "◷")}</div>
      <div class="grid grid-equal">${panel("CPU history", "Real operating-system CPU counter deltas", `<div class="chart-wrap">${renderChart(samples, "cpu_percent")}</div>`)}
      ${panel("Memory history", "Real OS used / total physical memory", `<div class="chart-wrap">${renderChart(samples.map(item => ({ ...item, memory_percent: item.memory_total_bytes ? item.memory_used_bytes / item.memory_total_bytes * 100 : null })), "memory_percent", "secondary")}</div>`)}</div>
      ${panel("Host details", "Collected locally · no cloud data configured", `<div class="detail-grid"><div class="detail-box"><small>HOSTNAME</small><strong>${escapeHtml(metrics.host || "—")}</strong></div><div class="detail-box"><small>PLATFORM</small><strong>${escapeHtml(metrics.platform || "—")}</strong></div><div class="detail-box"><small>CPU CORES</small><strong>${escapeHtml(metrics.cpuCount || "—")}</strong></div><div class="detail-box"><small>LAST SAMPLE</small><strong>${date(metrics.sampledAt)}</strong></div><div class="detail-box"><small>LOAD AVERAGE</small><strong>${(metrics.loadAverage || []).map(value => value.toFixed(2)).join(" / ") || "Not reported by OS"}</strong></div><div class="detail-box"><small>DATA SOURCE</small><strong>node:os / node:process</strong></div></div>`)}
      ${dockerPanel(state.docker || {})}
      ${prometheusPanel(state.metrics?.prometheus || {})}`;
  } else if (state.view === "services") {
    content.innerHTML = `${heading("Service health", "Actual HTTP checks against this API and explicitly configured endpoints.")}<div class="notice">Only endpoints the backend actually checks appear below. Add optional HTTP(S) services with the RESH_SERVICES environment variable; services are not invented.</div>${panel("Monitored endpoints", "HTTP checks are performed when this view loads and on refresh", servicesTable(state.services?.services || []))}${integrationsPanel(state.services?.integrations || {})}`;
  } else if (state.view === "incidents") {
    content.innerHTML = `${heading("Incident management", "Persistent incident workflow · open → acknowledged → investigating → recovery → resolved.", `<button class="button primary" data-action="new-incident">＋ Report incident</button>`)}
      ${panel("Incident register", "All records are stored in the local SQLite database.", incidentsTable(state.incidents, true))}`;
  } else if (state.view === "root-cause") {
    const found = state.rootCause;
    const incidentOptions = state.incidents.map(item => `<option value="${escapeHtml(item.id)}" ${item.id === state.selectedIncident ? "selected" : ""}>${escapeHtml(item.title)} · ${escapeHtml(item.id)}</option>`).join("");
    const serviceOptions = (state.dashboard?.services || []).map(service =>
      `<option value="${escapeHtml(service.name)}">${escapeHtml(service.name)} · ${escapeHtml(service.status)}</option>`
    ).join("");
    const evidence = found?.evidence || [];
    const evidenceActions = state.selectedIncident
      ? `<div class="actions"><button class="button" data-action="collect-host-evidence" data-id="${escapeHtml(state.selectedIncident)}">Capture OS snapshot</button><select class="range-label" id="evidence-service" aria-label="Monitored service">${serviceOptions}</select><button class="button ghost" data-action="collect-service-evidence" data-id="${escapeHtml(state.selectedIncident)}">Check service</button></div>`
      : "";
    const ontologyDiagnosis = state.diagnostics?.diagnosis;
    const diagnosisBody = ontologyDiagnosis
      ? `<div class="notice">${escapeHtml(ontologyDiagnosis.conclusion)}</div>` +
        (ontologyDiagnosis.hypotheses?.length
          ? `<div class="table-wrap"><table><thead><tr><th>RANK</th><th>HYPOTHESIS</th><th>SCORE</th><th>EVIDENCE / EXPLANATION</th></tr></thead><tbody>${ontologyDiagnosis.hypotheses.map(h =>
              `<tr><td>${h.rank}</td><td>${escapeHtml(h.cause)}</td><td>${h.score}</td><td>${escapeHtml(h.explanation)}</td></tr>`
            ).join("")}</tbody></table></div>`
          : `<div class="empty-row">Inconclusive: no ranked evidence hypothesis is available.</div>`)
      : `<div class="empty-row">Select a graph resource to run ontology diagnostics.</div>`;
    content.innerHTML = `${heading("Root-cause investigation", "Review measured evidence without treating an unverified hypothesis as fact.", evidenceActions)}
      <section class="panel"><div class="panel-header"><div><div class="panel-title">Investigation target</div><div class="panel-subtitle">Select an incident to include its operator-reported evidence</div></div></div>
      <div class="form-grid"><div class="field full"><label for="rc-incident">Incident</label><select id="rc-incident"><option value="">Host telemetry only · no incident selected</option>${incidentOptions}</select></div></div></section>
      ${panel("Ontology diagnostic ranking", "Evidence-aware resource diagnosis; no machine-learning or BFS-only cause claim", diagnosisBody)}
      ${panel("Collected evidence", "Every measurement is sourced; operator notes remain explicitly unverified", evidence.length ? `<div class="health-list">${evidence.map(item => `<div class="integration-row"><div><div class="integration-name">${escapeHtml((item.source || "unknown_source").replaceAll("_", " "))}</div><div class="integration-detail">${escapeHtml(item.classification || "unclassified")}</div><div class="integration-detail">${escapeHtml(JSON.stringify(item.data || {}))}</div></div><span class="timeline-time">${date(item.observedAt)}</span></div>`).join("")}</div>` : `<div class="empty-row">No incident evidence has been collected.</div>`)}
      ${panel("Conclusion", "", `<div class="notice">${escapeHtml(found?.conclusion || "Select an incident to load evidence.")}</div><div class="panel-title">Hypotheses</div><div class="panel-subtitle">${found?.hypotheses?.length ? escapeHtml(JSON.stringify(found.hypotheses)) : "No hypotheses have been generated or verified."}</div>`)}
      ${panel("Recent host telemetry", "Correlate actual local samples; correlation alone does not establish cause", `<div class="table-wrap"><table><thead><tr><th>SAMPLED AT</th><th>CPU</th><th>MEMORY USED</th></tr></thead><tbody>${(found?.metrics || []).slice().reverse().map(item => `<tr><td>${date(item.sampled_at)}</td><td>${item.cpu_percent == null ? "Sampling" : `${Number(item.cpu_percent).toFixed(1)}%`}</td><td>${bytes(item.memory_used_bytes)} / ${bytes(item.memory_total_bytes)}</td></tr>`).join("") || `<tr><td colspan="3" class="empty-row">No telemetry samples returned.</td></tr>`}</tbody></table></div>`)}`;
  } else if (state.view === "recovery") {
    const active = state.recovery?.active || [];
    content.innerHTML = `${heading("Recovery Center", "Operator-approved recovery recommendations, execution, HTTP verification, and audit history.")}
      <div class="grid metrics-grid">${metricCard("IN RECOVERY", active.length, "Persisted incident records", "↗")}
      ${metricCard("HOST CPU", metrics.cpuPercent == null ? "Warming up" : `${metrics.cpuPercent}%`, "Current local OS measurement", "⌁")}
      ${metricCard("HOST MEMORY", `${((metrics.memoryUsedBytes / metrics.memoryTotalBytes) * 100 || 0).toFixed(1)}%`, "Current local OS measurement", "▤")}
      ${metricCard("LAST CHECK", date(state.recovery?.checkedAt), "Recovery endpoint refresh", "◷")}</div>
      ${active.length ? panel("Active recovery", "Progress and verification are recorded in each incident's timeline", incidentsTable(active, true)) : `<div class="panel"><div class="empty-row">No incidents are in recovery. Move an investigated incident into recovery to monitor its return to normal.</div></div>`}
      ${panel("Ontology recovery records", "Approval and execution are recorded separately", state.recoveries?.length
        ? `<div class="table-wrap"><table><thead><tr><th>RESOURCE</th><th>ACTION</th><th>STATUS</th><th>APPROVER</th><th>RESULT</th><th>ACTIONS</th></tr></thead><tbody>${state.recoveries.map(record =>
          `<tr><td>${escapeHtml(record.resource_id)}</td><td>${escapeHtml(record.action)}</td><td>${badge(record.status)}</td><td>${escapeHtml(record.approved_by || "—")}</td><td>${escapeHtml(record.result)}</td><td>${record.status === "approved" ? `<button class="button primary" data-action="execute-ontology-recovery" data-id="${escapeHtml(record.id)}">Execute</button>` : "Completed"}</td></tr>`
        ).join("")}</tbody></table></div>`
        : `<div class="empty-row">No ontology recovery record exists. Approve a controlled action for a selected resource.</div>`)}
      ${panel("Controlled recovery approval", "No arbitrary shell commands are executed", `<button class="button primary" data-action="approve-ontology-recovery" ${state.selectedResource ? "" : "disabled"}>Create approved recovery</button>`)}
      ${panel("Recovery verification", "Actual service status and response time are recorded in SQLite", `<div class="notice">The selected service's latest health check is shown for each incident. Resolution is refused if the service is unavailable, degraded, or no longer configured; an operator verification note is also required.</div>`)}`;
  } else if (state.view === "analytics") {
    const analytics = state.analytics || {};
    const counts = analytics.incidentsBySeverityAndStatus || [];
    content.innerHTML = `${heading("Analytics & reporting", "Historical incident records and actual persisted host-telemetry samples.")}
      <div class="grid metrics-grid">${metricCard("TOTAL INCIDENTS", analytics.totalIncidents ?? "—", "Persisted SQLite records", "◉")}
      ${metricCard("TELEMETRY SAMPLES", analytics.telemetry?.length ?? 0, "Samples retained in local SQLite", "⌁")}
      ${metricCard("SAMPLE INTERVAL", "15 sec", "Measured operating-system counters", "◷")}
      ${metricCard("GENERATED", date(analytics.generatedAt), "Backend response timestamp", "▤")}</div>
      <div class="grid grid-equal">${panel("Historical CPU", "Persistent local OS measurement samples", `<div class="chart-wrap">${renderChart(analytics.telemetry || [], "cpu_percent")}</div>`)}
      ${panel("Incident records by severity and status", "Counts grouped from persisted incident rows", counts.length ? `<div class="table-wrap"><table><thead><tr><th>SEVERITY</th><th>STATUS</th><th>RECORDS</th></tr></thead><tbody>${counts.map(item => `<tr><td><span class="severity ${escapeHtml(item.severity)}">${escapeHtml(item.severity)}</span></td><td>${badge(item.status)}</td><td>${item.count}</td></tr>`).join("")}</tbody></table></div>` : `<div class="empty-row">No incidents have been recorded.</div>`)}</div>
      <div class="notice">Source: ${escapeHtml(analytics.source || "Persisted API data")}. No historical data is generated before samples and incidents exist.</div>`;
  } else if (state.view === "settings") {
    const settings = state.settings || {};
    content.innerHTML = `${heading("Workspace settings", "Runtime configuration and integration readiness reported by the backend.")}
      <div class="grid grid-equal">${panel("Runtime", "", `<div class="detail-grid"><div class="detail-box"><small>API HOST</small><strong>${escapeHtml(settings.host || "—")}</strong></div><div class="detail-box"><small>API PORT</small><strong>${escapeHtml(settings.port || "—")}</strong></div><div class="detail-box"><small>DATABASE</small><strong>${escapeHtml(settings.dataStore || "—")}</strong></div><div class="detail-box"><small>SAMPLE INTERVAL</small><strong>${settings.telemetryIntervalSeconds || "—"} seconds</strong></div></div>`)}
      ${integrationsPanel(settings.integrations || {})}</div>
      ${panel("Configured HTTP service checks", "Configured from RESH_SERVICES at server startup", settings.configuredServices?.length ? servicesTable((state.services?.services || []).filter(item => item.name !== "Reshh API")) : `<div class="notice">No external service checks configured. Set RESH_SERVICES to a JSON array of { "name", "url" } values before starting the server.</div>`)}
      ${alertingPanel(settings.alerting)}
      ${panel("Runtime access", "", `<div class="notice">${escapeHtml(settings.runtimeScope || "Runtime scope unavailable")}. ${settings.authenticationRequired ? "Sign-in is required for application APIs." : "This process is limited to loopback access unless explicitly reconfigured."}</div><div class="integration-detail">Persistent data directory is selected with RESH_DATA_DIR. Public deployment requires persistent storage, HTTPS termination, and a single application instance for in-memory sessions.</div>`)}
      ${panel("Integration requirements", "", `<div class="health-list"><div class="integration-row"><div><div class="integration-name">Prometheus</div><div class="integration-detail">Set PROMETHEUS_URL. Reshh checks the real health endpoint and queries the Prometheus HTTP API.</div></div>${badge(settings.integrations?.prometheus?.status)}</div><div class="integration-row"><div><div class="integration-name">Docker Engine</div><div class="integration-detail">The server invokes docker info and docker ps; daemon errors are surfaced as unavailable.</div></div>${badge(settings.integrations?.docker?.status)}</div><div class="integration-row"><div><div class="integration-name">Cloud metrics & log ingestion</div><div class="integration-detail">No credentials or ingestion connector configured.</div></div>${badge("not_configured")}</div></div>`)}`;
  }
  document.querySelector("#breadcrumb").textContent = titles[state.view];
  document.querySelectorAll(".nav-item").forEach(button => {
    button.classList.toggle("active", button.dataset.view === state.view);
    button.disabled = false;
  });
  document.querySelector("#incident-count").textContent = String(dashboard.incidents?.open ?? state.incidents.filter(item => item.status !== "resolved").length);
  if (document.querySelector("#service-count")) {
    document.querySelector("#service-count").textContent = String(dashboard.services?.filter(item => item.status === "healthy").length ?? "—");
  }
  const remote = dashboard.runtimeScope?.startsWith("Network-bound");
  document.querySelector("#workspace-name").textContent = remote ? "Protected server" : "Local machine";
  document.querySelector("#breadcrumb-workspace").textContent = remote ? "Protected server" : "Local machine";
  document.querySelector("#connection-label").textContent = remote ? "API connected · authenticated" : "API connected · local telemetry";
  document.querySelector("#live-label").textContent = "LIVE";
  document.querySelector("#live-indicator").classList.remove("offline");
  document.querySelector("#last-updated").textContent = state.dashboard?.generatedAt ? `Updated ${new Date(state.dashboard.generatedAt).toLocaleTimeString()}` : "Connected";
  document.querySelector("#footer-host").textContent = metrics.host ? `${metrics.host} · OS telemetry · every 15 seconds` : "Waiting for telemetry";
  document.querySelector("#user-name").textContent = state.auth?.username || "Operator";
  document.querySelector("#user-context").textContent = state.auth?.required ? "Authenticated session" : "Local access";
  document.querySelector("#logout-button").hidden = !state.auth?.required;
  document.querySelectorAll(".nav-item").forEach(button => { button.disabled = false; });
  document.querySelector("#refresh-button").disabled = false;
}

function renderLogin() {
  content.innerHTML = `${heading("Sign in", "This Reshh instance requires an authenticated session before operational data can be viewed.")}<section class="panel auth-panel"><div class="panel-title">Protected access</div><div class="panel-subtitle">Use the credentials configured by the server operator.</div><form id="login-form" class="login-form"><div class="field"><label for="login-username">Username</label><input id="login-username" name="username" autocomplete="username" maxlength="128" required></div><div class="field"><label for="login-password">Password</label><input id="login-password" name="password" type="password" autocomplete="current-password" maxlength="1024" required></div><button class="button primary" type="submit">Sign in</button></form></section>`;
  document.querySelector("#workspace-name").textContent = "Protected server";
  document.querySelector("#breadcrumb-workspace").textContent = "Protected server";
  document.querySelector("#breadcrumb").textContent = "Sign in";
  document.querySelector("#connection-label").textContent = "Authentication required";
  document.querySelector("#live-label").textContent = "LOCKED";
  document.querySelector("#live-indicator").classList.add("offline");
  document.querySelector("#last-updated").textContent = "Sign in to load current telemetry";
  document.querySelector("#footer-host").textContent = "Protected application · sign-in required";
  document.querySelector("#user-name").textContent = "Signed out";
  document.querySelector("#user-context").textContent = "Authentication required";
  document.querySelector("#logout-button").hidden = true;
  document.querySelectorAll(".nav-item").forEach(button => { button.disabled = true; });
  document.querySelector("#refresh-button").disabled = true;
}

async function loadView() {
  if (state.busy) return;
  state.busy = true;
  try {
    state.auth = await api("/api/auth/session");
    if (state.auth.required && !state.auth.authenticated) {
      renderLogin();
      return;
    }
    const [dashboard, metrics, incidentResult] = await Promise.all([
      api("/api/dashboard"), api("/api/metrics?limit=60"), api("/api/incidents")
    ]);
    state.dashboard = dashboard;
    state.metrics = metrics;
    state.incidents = incidentResult.incidents;
    if (state.view === "services") state.services = await api("/api/services");
    if (state.view === "infrastructure") state.docker = await api("/api/containers");
    if (state.view === "recovery") {
      [state.recovery, state.recoveries] = await Promise.all([
        api("/api/recovery"),
        api("/api/ontology/recoveries")
      ]);
    }
    if (state.view === "analytics") state.analytics = await api("/api/analytics");
    if (state.view === "settings") {
      [state.settings, state.services] = await Promise.all([api("/api/settings"), api("/api/services")]);
    }
    if (["overview","architectures","inventory","resource-health","topology","responsibility","impact","recovery"].includes(state.view)) {
      const [architectureResult, graphResult] = await Promise.all([
        api("/api/architectures"),
        api("/api/ontology/graph")
      ]);
      state.architectures = architectureResult.architectures;
      state.architecture = graphResult.architecture;
      state.graph = graphResult;
      if (!state.selectedResource || !graphResult.resources?.some(item => item.id === state.selectedResource)) {
        state.selectedResource = graphResult.resources?.[0]?.id || "";
      }
      if (state.view === "topology") {
        const [alertResult, impactResult, responsibilityResult] = await Promise.all([
          api("/api/ontology/alerts"),
          api("/api/ontology/impact"),
          api(`/api/ontology/responsibility${state.selectedResource ? `?resourceId=${encodeURIComponent(state.selectedResource)}` : ""}`)
        ]);
        state.alerts = alertResult.alerts;
        state.impact = impactResult.results?.[0]?.result || null;
        state.responsibility = responsibilityResult;
      }
      if (["impact","responsibility"].includes(state.view)) {
        const [impactResult, responsibilityResult] = await Promise.all([
          api("/api/ontology/impact"),
          api(`/api/ontology/responsibility${state.selectedResource ? `?resourceId=${encodeURIComponent(state.selectedResource)}` : ""}`)
        ]);
        state.impact = impactResult.results?.[0]?.result || null;
        state.responsibility = responsibilityResult;
      }
      if (state.view === "responsibility") {
        state.responsibility = await api("/api/ontology/responsibility");
      }
    }
    if (state.view === "connectors") {
      state.connectors = (await api("/api/connectors")).connectors;
    }
    if (["event-history","recovery-audit"].includes(state.view)) {
      const [eventsResult, recoveriesResult] = await Promise.all([
        api("/api/ontology/events"),
        api("/api/ontology/recoveries")
      ]);
      state.events = eventsResult.events;
      state.recoveries = recoveriesResult.recoveries;
    }
    if (state.view === "root-cause") {
      const suffix = state.selectedIncident ? `?incidentId=${encodeURIComponent(state.selectedIncident)}` : "";
      state.rootCause = await api(`/api/root-cause${suffix}`);
      if (state.selectedResource) {
        state.diagnostics = await api(`/api/ontology/diagnostics?resourceId=${encodeURIComponent(state.selectedResource)}`);
      }
      if (state.selectedIncident) {
        const saved = await api(`/api/incidents/${encodeURIComponent(state.selectedIncident)}/evidence`);
        state.rootCause.evidence = [
          ...state.rootCause.evidence.filter(item => item.source === "operator_incident_description"),
          ...saved.evidence
        ];
      }
    }
    render();
  } catch (error) {
    document.querySelector("#connection-label").textContent = "API connection error";
    document.querySelector("#live-label").textContent = "OFFLINE";
    document.querySelector("#live-indicator").classList.add("offline");
    content.innerHTML = `<div class="error-state"><strong>Could not load live data.</strong><p>${escapeHtml(error.message)}</p><button class="button" data-action="refresh">Retry request</button></div>`;
    showToast(error.message, true);
  } finally { state.busy = false; }
}

function showToast(message, error = false) {
  let toast = document.querySelector(".toast");
  if (!toast) {
    toast = document.createElement("div");
    toast.className = "toast";
    toast.setAttribute("role", "status");
    document.body.append(toast);
  }
  toast.textContent = message;
  toast.classList.toggle("error", error);
  toast.hidden = false;
  clearTimeout(showToast.timer);
  showToast.timer = setTimeout(() => { toast.hidden = true; }, 3800);
}
function openOntologyRecoveryModal() {
  const resource = state.graph?.resources?.find(item => item.id === state.selectedResource);
  if (!resource) {
    showToast("Select a resource in the topology first.", true);
    return;
  }
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  backdrop.innerHTML = `<form class="modal" id="ontology-recovery-form"><div class="modal-head"><h2>Approve controlled recovery</h2><button class="modal-close" type="button" data-action="close-modal">×</button></div>
    <p class="eyebrow">Resource: ${escapeHtml(resource.name)} (${escapeHtml(resource.id)})</p>
    <div class="form-grid"><div class="field"><label for="recovery-approver">Approver</label><input id="recovery-approver" name="approver" maxlength="200" required></div><div class="field"><label for="ontology-recovery-action">Action</label><select id="ontology-recovery-action" name="action">${resource.monitoring_source ? `<option>Health check verification</option>` : ""}<option>Simulated recovery - local ontology state only</option></select></div></div>
    <div class="modal-actions"><button class="button ghost" type="button" data-action="close-modal">Cancel</button><button class="button primary" type="submit">Approve recovery</button></div></form>`;
  document.body.append(backdrop);
  backdrop.querySelector("input").focus();
}
function openOntologyResourceModal(resourceId = "") {
  const existing = state.graph?.resources?.find(resource => resource.id === resourceId);
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  backdrop.innerHTML = `<form class="modal" id="ontology-resource-form" data-id="${escapeHtml(resourceId)}"><div class="modal-head"><h2>${existing ? "Edit resource" : "Create resource"}</h2><button class="modal-close" type="button" data-action="close-modal">×</button></div>
    <div class="form-grid"><div class="field"><label for="resource-id">Resource ID</label><input id="resource-id" name="id" maxlength="128" ${existing ? "disabled" : ""} value="${escapeHtml(existing?.id || "")}" required></div><div class="field"><label for="resource-name">Name</label><input id="resource-name" name="name" maxlength="200" value="${escapeHtml(existing?.name || "")}" required></div><div class="field"><label for="resource-type">Type</label><input id="resource-type" name="type" maxlength="100" value="${escapeHtml(existing?.type || "Service")}" required></div><div class="field"><label for="resource-team">Team</label><input id="resource-team" name="team" maxlength="200" value="${escapeHtml(existing?.team || "")}"></div><div class="field"><label for="resource-ownership">Ownership</label><input id="resource-ownership" name="ownership" maxlength="200" value="${escapeHtml(existing?.ownership || "")}"></div><div class="field"><label for="resource-responsibility">Responsibility</label><input id="resource-responsibility" name="responsibility" maxlength="200" value="${escapeHtml(existing?.responsibility || "")}"></div><div class="field"><label for="resource-notification">Notification destination</label><input id="resource-notification" name="notificationDestination" maxlength="500" value="${escapeHtml(existing?.notification_destination || "")}" placeholder="Webhook URL or external destination"></div><div class="field"><label for="resource-escalation">Escalation level</label><input id="resource-escalation" name="escalationLevel" maxlength="50" value="${escapeHtml(existing?.escalation_level || "standard")}"></div><div class="field"><label for="resource-health">Health</label><select id="resource-health" name="health"><option value="unknown">Unknown</option>${["healthy","failed","potential","stale"].map(value => `<option value="${value}" ${existing?.health === value ? "selected" : ""}>${value}</option>`).join("")}</select></div><div class="field"><label for="resource-criticality">Criticality</label><select id="resource-criticality" name="criticality">${["low","medium","high","critical"].map(value => `<option ${existing?.criticality === value ? "selected" : ""}>${value}</option>`).join("")}</select></div><div class="field full"><label for="resource-monitoring">Monitoring HTTP(S) source</label><input id="resource-monitoring" name="monitoringSource" maxlength="500" value="${escapeHtml(existing?.monitoring_source || "")}" placeholder="http://127.0.0.1:8000/api/health"></div><div class="field full"><label for="resource-description">Description</label><textarea id="resource-description" name="description" maxlength="4000">${escapeHtml(existing?.description || "")}</textarea></div></div><div class="modal-actions"><button class="button ghost" type="button" data-action="close-modal">Cancel</button><button class="button primary" type="submit">${existing ? "Save resource" : "Create resource"}</button></div></form>`;
  document.body.append(backdrop);
  backdrop.addEventListener("click", event => { if (event.target === backdrop) backdrop.remove(); });
  backdrop.querySelector("input:not([disabled])")?.focus();
}
function openIncidentModal() {
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  backdrop.innerHTML = `<form class="modal" id="incident-form"><div class="modal-head"><h2>Report an incident</h2><button class="modal-close" type="button" data-action="close-modal" aria-label="Close">×</button></div>
    <p class="eyebrow">Creates a persistent incident record; no sample incidents are generated.</p>
    <div class="form-grid"><div class="field full"><label for="incident-title">Title</label><input id="incident-title" name="title" maxlength="160" required placeholder="Describe the observed issue"></div>
    <div class="field"><label for="incident-severity">Severity</label><select id="incident-severity" name="severity"><option value="medium">Medium</option><option value="low">Low</option><option value="high">High</option><option value="critical">Critical</option></select></div>
    <div class="field full"><label for="incident-description">Observed details <span class="panel-subtitle">(reported evidence, not a confirmed cause)</span></label><textarea id="incident-description" name="description" maxlength="4000" placeholder="What did you observe?"></textarea></div></div>
    <div class="modal-actions"><button class="button ghost" type="button" data-action="close-modal">Cancel</button><button class="button primary" type="submit">Create incident</button></div></form>`;
  document.body.append(backdrop);
  backdrop.addEventListener("click", event => { if (event.target === backdrop) backdrop.remove(); });
  backdrop.querySelector("input").focus();
}
function openRecoveryModal(incidentId) {
  const services = state.dashboard?.services || [];
  if (!services.length) {
    showToast("No monitored service endpoint is available; configure one before starting recovery.", true);
    return;
  }
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  backdrop.innerHTML = `<form class="modal" id="recovery-form" data-id="${escapeHtml(incidentId)}">
    <div class="modal-head"><h2>Start recovery monitoring</h2><button class="modal-close" type="button" data-action="close-modal" aria-label="Close">×</button></div>
    <p class="eyebrow">Choose an actual monitored endpoint. Resolution will require its HTTP health check to pass.</p>
    <div class="field"><label for="recovery-service">Affected monitored service</label><select id="recovery-service" name="serviceName" required>${services.map(service =>
      `<option value="${escapeHtml(service.name)}">${escapeHtml(service.name)} · ${escapeHtml(service.status)}${service.httpStatus ? ` · HTTP ${service.httpStatus}` : ""}</option>`
    ).join("")}</select></div>
    <div class="modal-actions"><button class="button ghost" type="button" data-action="close-modal">Cancel</button><button class="button primary" type="submit">Begin monitored recovery</button></div>
  </form>`;
  document.body.append(backdrop);
  backdrop.addEventListener("click", event => { if (event.target === backdrop) backdrop.remove(); });
  backdrop.querySelector("select").focus();
}
function openResolutionModal(incidentId) {
  const backdrop = document.createElement("div");
  backdrop.className = "modal-backdrop";
  backdrop.innerHTML = `<form class="modal" id="resolution-form" data-id="${escapeHtml(incidentId)}">
    <div class="modal-head"><h2>Verify incident recovery</h2><button class="modal-close" type="button" data-action="close-modal" aria-label="Close">×</button></div>
    <p class="eyebrow">The backend will run a real HTTP health check against this incident's monitored service before resolving it.</p>
    <div class="field"><label for="recovery-verification">Verification note</label><textarea id="recovery-verification" name="verification" maxlength="1000" required placeholder="Describe the recovery evidence you reviewed"></textarea></div>
    <div class="modal-actions"><button class="button ghost" type="button" data-action="close-modal">Cancel</button><button class="button primary" type="submit">Run check & resolve</button></div>
  </form>`;
  document.body.append(backdrop);
  backdrop.addEventListener("click", event => { if (event.target === backdrop) backdrop.remove(); });
  backdrop.querySelector("textarea").focus();
}
async function progressIncident(id, next) {
  await api(`/api/incidents/${encodeURIComponent(id)}`, { method: "PATCH", body: json({ status: next }) });
  showToast(next === "acknowledged" ? "Incident acknowledged and persisted." :
    "Investigation started and persisted.");
  await loadView();
}

content.addEventListener("wheel", event => {
  const canvas = event.target.closest(".topology-canvas");
  if (!canvas) return;
  event.preventDefault();
  const svg = canvas.querySelector("svg");
  if (!svg) return;
  const parts = (svg.getAttribute("viewBox") || "0 0 760 520").split(/\s+/).map(Number);
  const [x, y, width, height] = parts;
  const scale = event.deltaY < 0 ? 0.9 : 1.1;
  const nextWidth = Math.max(260, Math.min(760, width * scale));
  const nextHeight = nextWidth * height / width;
  svg.setAttribute("viewBox", `${(x + (width - nextWidth) / 2).toFixed(1)} ${(y + (height - nextHeight) / 2).toFixed(1)} ${nextWidth.toFixed(1)} ${nextHeight.toFixed(1)}`);
}, { passive: false });

let topologyDrag = null;
let topologyNodeDrag = null;
content.addEventListener("pointerdown", event => {
  const node = event.target.closest(".topology-node");
  if (node) {
    topologyNodeDrag = { node, svg: node.closest("svg"), x: event.clientX, y: event.clientY };
    event.preventDefault();
    node.setPointerCapture?.(event.pointerId);
    return;
  }
  const svg = event.target.closest(".topology-canvas svg");
  if (!svg) return;
  const parts = svg.getAttribute("viewBox").split(/\s+/).map(Number);
  topologyDrag = { svg, x: event.clientX, y: event.clientY, parts };
  svg.setPointerCapture?.(event.pointerId);
});
content.addEventListener("pointermove", event => {
  if (topologyNodeDrag) {
    const scaleX = 760 / topologyNodeDrag.svg.clientWidth;
    const scaleY = 520 / topologyNodeDrag.svg.clientHeight;
    const dx = (event.clientX - topologyNodeDrag.x) * scaleX;
    const dy = (event.clientY - topologyNodeDrag.y) * scaleY;
    topologyNodeDrag.node.setAttribute("transform", `translate(${dx} ${dy})`);
    return;
  }
  if (!topologyDrag) return;
  const scaleX = topologyDrag.parts[2] / topologyDrag.svg.clientWidth;
  const scaleY = topologyDrag.parts[3] / topologyDrag.svg.clientHeight;
  const dx = (event.clientX - topologyDrag.x) * scaleX;
  const dy = (event.clientY - topologyDrag.y) * scaleY;
  const [x, y, width, height] = topologyDrag.parts;
  topologyDrag.svg.setAttribute("viewBox", `${x - dx} ${y - dy} ${width} ${height}`);
});
content.addEventListener("pointerup", () => { topologyDrag = null; topologyNodeDrag = null; });

nav.addEventListener("click", event => {
  const button = event.target.closest("[data-view]");
  if (!button) return;
  state.view = button.dataset.view;
  loadView();
});
document.querySelector("#refresh-button").addEventListener("click", loadView);
content.addEventListener("change", event => {
  if (event.target.id === "rc-incident") {
    state.selectedIncident = event.target.value;
    loadView();
  } else if (event.target.id === "topology-filter") {
    const filter = event.target.value;
    document.querySelectorAll(".topology-node").forEach(node => {
      const id = node.dataset.resourceId;
      const resource = state.graph?.resources?.find(item => item.id === id);
      node.classList.toggle("filtered", Boolean(filter) && resource?.type !== filter);
    });
  } else if (event.target.id === "architecture-file") {
    const file = event.target.files?.[0];
    if (!file) return;
    file.text().then(async text => {
      try {
        const parsed = JSON.parse(text);
        const result = await api("/api/architectures", { method: "POST", body: json(parsed) });
        showToast(`Imported '${result.architecture.name}' with ${result.graph.resources.length} resources.`);
        await loadView();
      } catch (error) {
        showToast(error.message, true);
      }
    });
  }
});
content.addEventListener("click", event => {
  const node = event.target.closest(".topology-node");
  if (!node) return;
  state.selectedResource = node.dataset.resourceId;
  loadView();
});
document.body.addEventListener("click", async event => {
  const button = event.target.closest("[data-action]");
  if (!button) return;
  try {
    if (button.dataset.action === "new-incident") openIncidentModal();
    else if (button.dataset.action === "close-modal") button.closest(".modal-backdrop")?.remove();
    else if (button.dataset.action === "refresh") await loadView();
    else if (button.dataset.action === "zoom-reset") {
      document.querySelectorAll(".topology-canvas svg").forEach(svg => svg.setAttribute("viewBox", "0 0 760 520"));
    }
    else if (button.dataset.action === "graph-mode") {
      state.graphMode = button.dataset.mode;
      await loadView();
    }
    else if (button.dataset.action === "logout") {
      await api("/api/auth/logout", { method: "POST" });
      state.auth = null;
      await loadView();
    }
    else if (button.dataset.action === "select-incident") {
      state.selectedIncident = button.dataset.id;
      state.view = "root-cause";
      await loadView();
    } else if (button.dataset.action === "collect-host-evidence") {
      const id = button.dataset.id;
      const result = await api(`/api/incidents/${encodeURIComponent(id)}/evidence`, {
        method: "POST", body: json({ type: "host_telemetry" })
      });
      showToast(`Host snapshot captured from ${result.evidence.data.host} and persisted.`);
      state.selectedIncident = id;
      state.view = "root-cause";
      await loadView();
    } else if (button.dataset.action === "collect-service-evidence") {
      const serviceName = document.querySelector("#evidence-service")?.value;
      if (!serviceName) return showToast("Select a monitored service first.", true);
      const id = button.dataset.id;
      const result = await api(`/api/incidents/${encodeURIComponent(id)}/evidence`, {
        method: "POST", body: json({ type: "service_check", serviceName })
      });
      showToast(`${serviceName} returned ${result.evidence.data.status}${result.evidence.data.httpStatus ? ` (HTTP ${result.evidence.data.httpStatus})` : ""}; result persisted.`);
      state.selectedIncident = id;
      state.view = "root-cause";
      await loadView();
    } else if (button.dataset.action === "start-recovery") {
      openRecoveryModal(button.dataset.id);
    } else if (button.dataset.action === "resolve") {
      openResolutionModal(button.dataset.id);
    } else if (button.dataset.action === "transition") {
      await progressIncident(button.dataset.id, button.dataset.next);
    } else if (button.dataset.action === "select-architecture") {
      await api(`/api/architectures/${encodeURIComponent(button.dataset.id)}`, { method: "PATCH", body: json({ selected: true }) });
      showToast("Architecture switched and loaded.");
      await loadView();
    } else if (button.dataset.action === "delete-architecture") {
      if (!confirm("Delete this architecture and all of its resources, relationships, observations, and alerts?")) return;
      await api(`/api/architectures/${encodeURIComponent(button.dataset.id)}`, { method: "DELETE" });
      showToast("Architecture deleted.");
      await loadView();
    } else if (button.dataset.action === "manual-resource") {
      openOntologyResourceModal();
    } else if (button.dataset.action === "approve-ontology-recovery") {
      openOntologyRecoveryModal();
    } else if (button.dataset.action === "execute-ontology-recovery") {
      const result = await api("/api/ontology/recovery/execute", {
        method: "POST",
        body: json({ recoveryId: button.dataset.id, verification: "Operator initiated controlled recovery verification." })
      });
      showToast(`Recovery ${result.recovery.status}: ${result.recovery.result}`);
      await loadView();
    } else if (button.dataset.action === "edit-resource") {
      openOntologyResourceModal(button.dataset.id);
    } else if (button.dataset.action === "delete-resource") {
      if (!confirm("Delete this resource and its relationships?")) return;
      await api(`/api/ontology/resources/${encodeURIComponent(button.dataset.id)}`, { method: "DELETE" });
      showToast("Resource deleted.");
      await loadView();
    } else if (button.dataset.action === "add-relationship") {
      const source = document.querySelector("#rel-source")?.value;
      const target = document.querySelector("#rel-target")?.value;
      const type = document.querySelector("#rel-type")?.value;
      if (!source || !target) return showToast("Select both relationship endpoints.", true);
      await api("/api/ontology/relationships", { method: "POST", body: json({ source, target, type }) });
      showToast("Relationship added.");
      await loadView();
    } else if (button.dataset.action === "delete-relationship") {
      if (!confirm("Delete this relationship?")) return;
      await api(`/api/ontology/relationships/${encodeURIComponent(button.dataset.id)}`, { method: "DELETE" });
      showToast("Relationship deleted.");
      await loadView();
    } else if (button.dataset.action === "analyze-impact") {
      if (!state.selectedResource) return;
      const result = await api("/api/ontology/impact", { method: "POST", body: json({ resourceId: state.selectedResource }) });
      state.impact = result.impact;
      showToast(`Impact analysis found ${result.impact.direct.length} direct and ${result.impact.indirect.length} indirect dependents.`);
      await loadView();
    } else if (button.dataset.action === "simulate-selected") {
      if (!state.selectedResource) return;
      const result = await api("/api/ontology/simulate", { method: "POST", body: json({ resourceId: state.selectedResource }) });
      state.impact = result.impact;
      showToast("Failure simulation applied; graph state updated.", false);
      await loadView();
    } else if (button.dataset.action === "check-resource") {
      if (!state.selectedResource) return;
      const result = await api("/api/ontology/check", { method: "POST", body: json({ resourceId: state.selectedResource }) });
      showToast(`HTTP check: ${result.result.status}${result.result.httpStatus ? ` (HTTP ${result.result.httpStatus})` : ""}.`);
      await loadView();
    }
  } catch (error) { showToast(error.message, true); }
});
document.body.addEventListener("submit", async event => {
  if (!["login-form", "incident-form", "recovery-form", "resolution-form", "ontology-resource-form", "ontology-recovery-form"].includes(event.target.id)) return;
  event.preventDefault();
  const form = event.target;
  const button = form.querySelector('button[type="submit"]');
  button.disabled = true;
  try {
    if (form.id === "ontology-recovery-form") {
      const values = Object.fromEntries(new FormData(form));
      await api("/api/ontology/recovery/approve", {
        method: "POST",
        body: json({
          resourceId: state.selectedResource,
          approver: values.approver,
          action: values.action
        })
      });
      form.closest(".modal-backdrop").remove();
      showToast("Controlled recovery approved. Execute it after review.");
      await loadView();
      return;
    }
    if (form.id === "ontology-resource-form") {
      const values = Object.fromEntries(new FormData(form));
      if (form.dataset.id) {
        await api(`/api/ontology/resources/${encodeURIComponent(form.dataset.id)}`, { method: "PATCH", body: json(values) });
        showToast("Resource updated.");
      } else {
        await api("/api/ontology/resources", { method: "POST", body: json(values) });
        showToast("Resource created.");
      }
      form.closest(".modal-backdrop").remove();
      await loadView();
      return;
    }
    if (form.id === "login-form") {
      const values = Object.fromEntries(new FormData(form));
      await api("/api/auth/login", { method: "POST", body: json(values) });
      state.auth = null;
      await loadView();
      return;
    }
    if (form.id === "recovery-form") {
      const values = Object.fromEntries(new FormData(form));
      const result = await api("/api/recovery", {
        method: "POST",
        body: json({ incidentId: form.dataset.id, serviceName: values.serviceName })
      });
      form.closest(".modal-backdrop").remove();
      const check = result.recoveryCheck;
      showToast(`Recovery monitoring started for ${values.serviceName}; current check: ${check.status}${check.httpStatus ? ` (HTTP ${check.httpStatus})` : ""}.`);
      state.view = "recovery";
      await loadView();
      return;
    }
    if (form.id === "resolution-form") {
      const values = Object.fromEntries(new FormData(form));
      const result = await api(`/api/incidents/${encodeURIComponent(form.dataset.id)}`, {
        method: "PATCH",
        body: json({ status: "resolved", verification: values.verification })
      });
      form.closest(".modal-backdrop").remove();
      const check = result.verificationCheck;
      showToast(`Recovery verified by ${result.incident.service_name}: ${check.status}${check.httpStatus ? ` (HTTP ${check.httpStatus})` : ""}. Incident resolved.`);
      await loadView();
      return;
    }
    const values = Object.fromEntries(new FormData(form));
    const result = await api("/api/incidents", { method: "POST", body: json(values) });
    form.closest(".modal-backdrop").remove();
    showToast(`Incident ${result.incident.id} created and stored in SQLite.`);
    state.view = "incidents";
    await loadView();
  } catch (error) {
    button.disabled = false;
    showToast(error.message, true);
  }
});
function osUptime(metrics) {
  return Number.isFinite(metrics.systemUptimeSeconds) ? metrics.systemUptimeSeconds : metrics.uptimeSeconds;
}
loadView();
try {
  const ontologyEvents = new EventSource("/api/ontology/events/stream");
  ontologyEvents.onmessage = () => {
    if (document.visibilityState === "visible") loadView();
  };
} catch {
  // SSE is optional; the 15-second polling interval remains the fallback.
}
setInterval(() => {
  if (document.visibilityState === "visible" && !(state.auth?.required && !state.auth.authenticated)) loadView();
}, 15000);
