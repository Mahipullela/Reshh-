import React from "react";
import { createRoot } from "react-dom/client";
import "./styles.css";

const navItems = [
  ["Overview", "overview"],
  ["Infrastructure", "infrastructure"],
  ["Services", "services"],
  ["Dependency Topology", "topology"],
  ["Incidents", "incidents"],
  ["Root Cause Analysis", "root-cause"],
  ["Recovery", "recovery"],
  ["Pipeline Inventory", "pipelines"],
  ["Event History", "events"],
  ["Settings", "settings"]
];

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { ...(options.body ? { "Content-Type": "application/json" } : {}), ...options.headers }
  });
  const data = await response.json().catch(() => ({ error: "Unreadable API response" }));
  if (!response.ok) throw new Error(data.error || `Request failed (${response.status})`);
  return data;
}

function date(value) {
  return value ? new Date(value).toLocaleString() : "—";
}

function Status({ value }) {
  return <span className={`status ${String(value || "unknown").toLowerCase()}`}>{value || "unknown"}</span>;
}

function PageHeading({ title, action }) {
  return <div className="page-heading"><div><p className="eyebrow">RESH WORKSPACE</p><h1>{title}</h1></div>{action}</div>;
}

function Panel({ title, children, subtitle }) {
  return <section className="panel"><div className="panel-header"><h2>{title}</h2>{subtitle && <span>{subtitle}</span>}</div>{children}</section>;
}

function App() {
  const [view, setView] = React.useState("overview");
  const [reload, setReload] = React.useState(0);
  const [data, setData] = React.useState({});
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(true);
  const [connection, setConnection] = React.useState("Synchronizing");
  const [lastUpdated, setLastUpdated] = React.useState(null);
  const refreshInFlight = React.useRef(false);

  React.useEffect(() => {
    let active = true;
    if (refreshInFlight.current) return () => { active = false; };
    setLoading(true);
    setError("");
    setConnection("Synchronizing");
    refreshInFlight.current = true;
    (async () => {
      try {
        if (view === "overview") {
          const [dashboard, graph] = await Promise.all([api("/api/dashboard"), api("/api/ontology/graph")]);
          setData({ ...dashboard, resourceCount: graph.resources.length });
        }
        if (view === "infrastructure") setData(await api("/api/metrics"));
        if (view === "services") setData(await api("/api/services"));
        if (view === "topology") setData(await api("/api/ontology/graph"));
        if (view === "incidents") {
          const [incidents, services] = await Promise.all([api("/api/incidents"), api("/api/services")]);
          setData({ incidents: incidents.incidents, services: services.services });
        }
        if (view === "root-cause") setData(await api("/api/incidents"));
        if (view === "recovery") setData(await api("/api/recovery"));
        if (view === "pipelines") {
          const [pipelines, github] = await Promise.all([
            api("/api/pipelines"),
            api("/api/pipelines/github/status")
          ]);
          setData({ ...pipelines, github });
        }
        if (view === "events") setData(await api("/api/events"));
        if (view === "settings") setData(await api("/api/settings"));
      } catch (err) {
        if (active) {
          setError(err.message);
          setConnection("Connection unavailable");
        }
      } finally {
        if (active) {
          setLoading(false);
          setConnection("Connected");
          setLastUpdated(new Date());
        }
        refreshInFlight.current = false;
      }
    })();
    return () => { active = false; };
  }, [view, reload]);

  React.useEffect(() => {
    const timer = window.setInterval(() => setReload(value => value + 1), 15000);
    return () => window.clearInterval(timer);
  }, []);

  function refresh() {
    setReload(value => value + 1);
  }

  return <div className="shell">
    <aside className="sidebar">
      <div className="brand"><span className="brand-mark">R</span><span>reshh</span></div>
      <nav>{navItems.map(([label, key]) => <button key={key} title={label} aria-label={label} className={view === key ? "nav-item active" : "nav-item"} onClick={() => setView(key)}>{label}</button>)}</nav>
    </aside>
    <main>
      <header className="topbar">
        <span>RESH WORKSPACE</span>
        <div className="live-status">
          <Status value={connection === "Connected" ? "connected" : connection === "Synchronizing" ? "checking" : "unavailable"} />
          <span>{lastUpdated ? `Updated ${lastUpdated.toLocaleTimeString()}` : "Waiting for first update"}</span>
          <button className="button ghost" onClick={refresh}>Refresh</button>
        </div>
      </header>
      <section className="content">
        {loading ? <div className="loading">Loading live data…</div> : error ? <div className="error-state">{error}</div> :
          <Content view={view} data={data} refresh={refresh} />}
      </section>
    </main>
  </div>;
}

function Content({ view, data, refresh }) {
  if (view === "overview") return <Overview data={data} />;
  if (view === "infrastructure") return <Infrastructure data={data} />;
  if (view === "services") return <Services data={data} />;
  if (view === "topology") return <Topology data={data} />;
  if (view === "incidents") return <Incidents data={data} refresh={refresh} />;
  if (view === "root-cause") return <RootCause data={data} />;
  if (view === "recovery") return <Recovery data={data} refresh={refresh} />;
  if (view === "pipelines") return <Pipelines data={data} refresh={refresh} />;
  if (view === "events") return <Events data={data} />;
  return <Settings data={data} />;
}

function Overview({ data }) {
  const metrics = data.metrics || {};
  return <>
    <PageHeading title="System Overview" />
    <div className="metrics">
      <div className="metric"><span>CPU</span><strong>{metrics.cpuPercent == null ? "—" : `${metrics.cpuPercent}%`}</strong></div>
      <div className="metric"><span>Memory</span><strong>{metrics.memoryUsedBytes != null && metrics.memoryTotalBytes ? `${(metrics.memoryUsedBytes / metrics.memoryTotalBytes * 100).toFixed(1)}%` : "—"}</strong></div>
      <div className="metric"><span>Active incidents</span><strong>{data.incidents?.open ?? 0}</strong></div>
      <div className="metric"><span>Monitored resources</span><strong>{data.resourceCount ?? 0}</strong></div>
      <div className="metric"><span>GitHub runs</span><strong>{data.pipelineSummary?.totalRuns ?? 0}</strong></div>
    </div>
    <Panel title="Recent incidents"><IncidentTable incidents={data.incidents?.recent || []} /></Panel>
  </>;
}

function Infrastructure({ data }) {
  const current = data.current || {};
  return <>
    <PageHeading title="Infrastructure" />
    <div className="metrics">
      <div className="metric"><span>CPU utilization</span><strong>{current.cpuPercent == null ? "—" : `${current.cpuPercent}%`}</strong></div>
      <div className="metric"><span>Memory in use</span><strong>{current.memoryUsedBytes != null && current.memoryTotalBytes ? `${(current.memoryUsedBytes / current.memoryTotalBytes * 100).toFixed(1)}%` : "—"}</strong></div>
      <div className="metric"><span>CPU cores</span><strong>{current.cpuCount ?? "—"}</strong></div>
      <div className="metric"><span>Last sample</span><strong>{date(current.sampledAt)}</strong></div>
    </div>
  </>;
}

function Services({ data }) {
  return <><PageHeading title="Services" /><Panel title="Monitored endpoints">
    {data.services?.length ? <Table headers={["Service", "Endpoint", "Status", "Response", "Checked"]} rows={data.services.map(s => [s.name, s.url, <Status value={s.status}/>, s.responseTimeMs == null ? "Unavailable" : `${s.responseTimeMs} ms`, date(s.checkedAt)])} /> : <div className="empty">No monitored services are configured.</div>}
  </Panel></>;
}

function Topology({ data }) {
  const resources = data.resources || [];
  const relationships = data.relationships || [];
  const [resourceId, setResourceId] = React.useState("");
  const [impact, setImpact] = React.useState(null);
  const [error, setError] = React.useState("");
  async function analyze(event) {
    event.preventDefault();
    setError("");
    try {
      const result = await api("/api/ontology/impact", {
        method: "POST",
        body: JSON.stringify({ resourceId })
      });
      setImpact(result.impact);
    } catch (err) { setError(err.message); }
  }
  return <><PageHeading title="Dependency Topology" />
    <Panel title="Stored graph" subtitle={`${resources.length} resources · ${relationships.length} relationships`}>
      {resources.length ? <Table headers={["Resource", "Type", "Health", "Team"]} rows={resources.map(r => [r.name, r.type, <Status value={r.health}/>, r.team || "Unassigned"])} /> : <div className="empty">No resources exist in the selected architecture.</div>}
      {relationships.length > 0 && <Table headers={["Source", "Relationship", "Target", "Direction"]} rows={relationships.map(r => [r.source_id, r.type, r.target_id, r.direction])} />}
    </Panel>
    <Panel title="Dependency impact analysis">
      {resources.length ? <form className="form-grid" onSubmit={analyze}>
        <label className="full">Resource to analyze<select required value={resourceId} onChange={event => setResourceId(event.target.value)}><option value="">Select a resource</option>{resources.map(resource => <option key={resource.id} value={resource.id}>{resource.name} ({resource.id})</option>)}</select></label>
        <button className="button primary" type="submit" disabled={!resourceId}>Analyze dependencies</button>
      </form> : <div className="empty">An architecture with resources is required for impact analysis.</div>}
      {error && <p className="error-state">{error}</p>}
      {impact && <><p className="notice">{impact.explanation}</p><Table headers={["Affected resource", "Depth", "Path", "Status"]} rows={[...impact.direct, ...impact.indirect].map(item => [item.resource?.name || item.resourceId, item.depth, item.path.join(" → "), item.status])}/></>}
    </Panel>
  </>;
}

function Incidents({ data, refresh }) {
  const [title, setTitle] = React.useState("");
  const [severity, setSeverity] = React.useState("medium");
  const [description, setDescription] = React.useState("");
  const [message, setMessage] = React.useState("");
  const [selectedServices, setSelectedServices] = React.useState({});
  const [busyIncident, setBusyIncident] = React.useState("");
  async function createIncident(event) {
    event.preventDefault();
    try {
      await api("/api/incidents", { method: "POST", body: JSON.stringify({ title, severity, description }) });
      setTitle(""); setDescription(""); setMessage("Incident created.");
      refresh();
    } catch (err) { setMessage(err.message); }
  }
  async function transition(incident, status) {
    setBusyIncident(incident.id);
    try {
      await api(`/api/incidents/${encodeURIComponent(incident.id)}`, { method: "PATCH", body: JSON.stringify({ status }) });
      setMessage(`Incident moved to ${status}.`);
      refresh();
    } catch (err) { setMessage(err.message); }
    finally { setBusyIncident(""); }
  }
  async function startRecovery(incident) {
    setBusyIncident(incident.id);
    try {
      await api("/api/recovery", { method: "POST", body: JSON.stringify({ incidentId: incident.id, serviceName: selectedServices[incident.id] }) });
      setMessage("Recovery monitoring started and checked against the selected service.");
      refresh();
    } catch (err) { setMessage(err.message); }
    finally { setBusyIncident(""); }
  }
  async function checkRecovery() {
    try {
      const result = await api("/api/recovery");
      setMessage(`Checked ${result.active.length} active recovery workflow(s).`);
      refresh();
    } catch (err) { setMessage(err.message); }
  }
  return <><PageHeading title="Incidents" /><Panel title="Create incident"><form className="form-grid" onSubmit={createIncident}>
    <label>Title<input value={title} onChange={e => setTitle(e.target.value)} required maxLength={160}/></label>
    <label>Severity<select value={severity} onChange={e => setSeverity(e.target.value)}><option>low</option><option>medium</option><option>high</option><option>critical</option></select></label>
    <label className="full">Observed details<textarea value={description} onChange={e => setDescription(e.target.value)} maxLength={4000}/></label>
    <button className="button primary" type="submit">Create incident</button>
  </form></Panel><Panel title="Incident register">
    {message && <p className="notice" role="status">{message}</p>}
    {(data.incidents || []).length ? <Table headers={["Incident", "Severity", "Status", "Created", "Next action"]} rows={data.incidents.map(incident => {
      let action = null;
      if (incident.status === "open") action = <button className="button" disabled={busyIncident === incident.id} onClick={() => transition(incident, "acknowledged")}>Acknowledge</button>;
      else if (incident.status === "acknowledged") action = <button className="button" disabled={busyIncident === incident.id} onClick={() => transition(incident, "investigating")}>Start investigation</button>;
      else if (incident.status === "investigating") action = <div className="row-actions">
        <select aria-label={`Recovery target for ${incident.title}`} value={selectedServices[incident.id] || ""} onChange={event => setSelectedServices(current => ({ ...current, [incident.id]: event.target.value }))}>
          <option value="">Select monitored service</option>{(data.services || []).map(service => <option key={service.name} value={service.name}>{service.name} · {service.status}</option>)}
        </select>
        <button className="button" disabled={busyIncident === incident.id || !selectedServices[incident.id]} onClick={() => startRecovery(incident)}>Begin recovery</button>
      </div>;
      else if (incident.status === "recovery") action = <button className="button" onClick={checkRecovery}>Check recovery status</button>;
      else action = <span>Complete</span>;
      return [`${incident.title} · ${incident.id}`, incident.severity, <Status value={incident.status}/>, date(incident.created_at), action];
    })}/> : <div className="empty">No incidents recorded.</div>}
  </Panel></>;
}

function IncidentTable({ incidents }) {
  return incidents.length ? <Table headers={["Incident", "Severity", "Status", "Created"]} rows={incidents.map(i => [`${i.title} · ${i.id}`, i.severity, <Status value={i.status}/>, date(i.created_at)])}/> : <div className="empty">No incidents recorded.</div>;
}

function RootCause({ data }) {
  const [selected, setSelected] = React.useState("");
  const [result, setResult] = React.useState(null);
  const [error, setError] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  async function analyze(event) {
    event.preventDefault();
    if (!selected) return;
    setLoading(true);
    setError("");
    try { setResult(await api(`/api/root-cause?incidentId=${encodeURIComponent(selected)}`)); }
    catch (err) { setError(err.message); }
    finally { setLoading(false); }
  }
  return <><PageHeading title="Root Cause Analysis" /><Panel title="Evidence-based analysis"><form className="form-grid" onSubmit={analyze}>
    <label className="full">Incident<select value={selected} onChange={e => setSelected(e.target.value)}><option value="">Select an incident</option>{(data.incidents || []).map(i => <option key={i.id} value={i.id}>{i.title}</option>)}</select></label>
    <button className="button primary" type="submit" disabled={!selected || loading}>{loading ? "Analyzing…" : "Analyze persisted evidence"}</button>
  </form>{error && <p className="error-state">{error}</p>}{result && <><div className="notice">{result.conclusion}</div>
    {result.evidence.length ? <Table headers={["Evidence source", "Classification", "Observed", "Details"]} rows={result.evidence.map(item => [item.source, item.classification, date(item.observedAt), JSON.stringify(item.data)])}/> : <div className="empty">No evidence is recorded for this incident.</div>}
  </>}</Panel></>;
}

function Recovery({ data, refresh }) {
  const [verification, setVerification] = React.useState({});
  const [message, setMessage] = React.useState("");
  const [busy, setBusy] = React.useState("");
  async function resolve(incident) {
    setBusy(incident.id);
    setMessage("");
    try {
      const result = await api(`/api/incidents/${encodeURIComponent(incident.id)}`, {
        method: "PATCH",
        body: JSON.stringify({ status: "resolved", verification: verification[incident.id] })
      });
      setMessage(`Recovery verified for ${incident.title} (HTTP ${result.verificationCheck.httpStatus}).`);
      refresh();
    } catch (err) { setMessage(err.message); }
    finally { setBusy(""); }
  }
  return <><PageHeading title="Recovery" /><Panel title="Active recovery checks">
    {message && <p className="notice" role="status">{message}</p>}
    {data.active?.length ? <Table headers={["Incident", "Target", "Status", "HTTP", "Verification", "Action"]} rows={data.active.map(incident => [
      incident.title,
      incident.service_name || "—",
      <Status value={incident.recoveryCheck?.status}/>,
      incident.recoveryCheck?.httpStatus || incident.recoveryCheck?.error || "—",
      <input aria-label={`Verification note for ${incident.title}`} required maxLength={1000} value={verification[incident.id] || ""} onChange={event => setVerification(current => ({ ...current, [incident.id]: event.target.value }))}/>,
      <button className="button primary" disabled={busy === incident.id || !verification[incident.id]?.trim()} onClick={() => resolve(incident)}>Verify & resolve</button>
    ])}/> : <div className="empty">No incidents are currently in recovery.</div>}
  </Panel></>;
}

function Pipelines({ data, refresh }) {
  const [filter, setFilter] = React.useState("");
  const [lifecycle, setLifecycle] = React.useState("");
  const [provider, setProvider] = React.useState("");
  const [form, setForm] = React.useState({ name: "", provider: "GitHub Actions", repository: "", project: "", lifecycleStatus: "in_use", createdDate: "", lastUsedDate: "", expiryDate: "" });
  const [message, setMessage] = React.useState("");
  const [editingId, setEditingId] = React.useState("");
  const [rows, setRows] = React.useState(data.pipelines || []);
  const github = data.github || {};
  const [githubOwner, setGithubOwner] = React.useState(github.owner || "");
  const [githubRepository, setGithubRepository] = React.useState(github.repository || "");
  const [githubBusy, setGithubBusy] = React.useState(false);
  React.useEffect(() => { setRows(data.pipelines || []); }, [data.pipelines]);
  async function load() {
    const params = new URLSearchParams();
    if (filter) params.set("search", filter);
    if (lifecycle) params.set("lifecycle", lifecycle);
    if (provider) params.set("provider", provider);
    try { setRows((await api(`/api/pipelines?${params}`)).pipelines); }
    catch (err) { setMessage(err.message); }
  }
  async function configureGitHub(event) {
    event.preventDefault();
    setGithubBusy(true);
    try {
      await api("/api/pipelines/github/config", { method: "POST", body: JSON.stringify({ owner: githubOwner, repository: githubRepository }) });
      setMessage("GitHub repository configuration saved.");
      refresh();
    } catch (err) { setMessage(err.message); }
    finally { setGithubBusy(false); }
  }
  async function syncGitHub() {
    setGithubBusy(true);
    try {
      const result = await api("/api/pipelines/github/sync", { method: "POST" });
      setMessage(result.synchronized ? `GitHub synchronized: ${result.runCount} workflow runs.` : `GitHub synchronization unavailable: ${result.reason}.`);
      refresh();
    } catch (err) { setMessage(err.message); }
    finally { setGithubBusy(false); }
  }
  async function save(event) {
    event.preventDefault();
    try {
      if (editingId) await api(`/api/pipelines/${encodeURIComponent(editingId)}`, { method: "PATCH", body: JSON.stringify(form) });
      else await api("/api/pipelines", { method: "POST", body: JSON.stringify(form) });
      setMessage(editingId ? "Pipeline updated." : "Pipeline saved.");
      setEditingId("");
      setForm({ name: "", provider: "GitHub Actions", repository: "", project: "", lifecycleStatus: "in_use", createdDate: "", lastUsedDate: "", expiryDate: "" });
      refresh();
    } catch (err) { setMessage(err.message); }
  }
  function edit(pipeline) {
    setEditingId(pipeline.id);
    setForm({
      name: pipeline.name,
      provider: pipeline.provider,
      repository: pipeline.repository || "",
      project: pipeline.project || "",
      lifecycleStatus: pipeline.lifecycle_status,
      createdDate: pipeline.created_date || "",
      lastUsedDate: pipeline.last_used_date || "",
      expiryDate: pipeline.expiry_date || ""
    });
  }
  async function remove(id) {
    if (!window.confirm("Delete this pipeline record?")) return;
    try {
      await api(`/api/pipelines/${encodeURIComponent(id)}`, { method: "DELETE" });
      setMessage("Pipeline deleted.");
      refresh();
    } catch (err) { setMessage(err.message); }
  }
  return <><PageHeading title="Pipeline Inventory" />
  <Panel title="GitHub Actions" subtitle={github.configured ? "Connected" : github.tokenConfigured ? "Repository not configured" : "Token not configured"}>
    <form className="form-grid" onSubmit={configureGitHub}>
      <label>Repository owner<input value={githubOwner} onChange={e => setGithubOwner(e.target.value)} required maxLength={100}/></label>
      <label>Repository name<input value={githubRepository} onChange={e => setGithubRepository(e.target.value)} required maxLength={100}/></label>
      <button className="button primary" type="submit" disabled={githubBusy}>Save GitHub repository</button>
      <button className="button" type="button" disabled={githubBusy || !github.owner || !github.repository || !github.tokenConfigured} onClick={syncGitHub}>Sync workflows</button>
    </form>
    <p className="notice">
      {github.configured
        ? `Repository: ${github.owner}/${github.repository} · Last sync: ${github.lastSync ? date(github.lastSync) : "Never"}`
        : "Set GITHUB_TOKEN in the backend environment. Repository values are stored in SQLite; tokens are never exposed to React."}
    </p>
    {github.runs?.length ? <Table headers={["Workflow","Run","Branch","Status","Conclusion","Started","Duration","Action"]} rows={github.runs.map(run => [
      run.workflow_name,
      `#${run.run_number || "—"}`,
      run.branch || "—",
      run.status,
      run.conclusion || "—",
      date(run.started_at),
      run.duration_seconds == null ? "Running" : `${run.duration_seconds}s`,
      run.html_url ? <a className="button" href={run.html_url} target="_blank" rel="noreferrer">Open run</a> : "—"
    ])}/> : <div className="empty">No GitHub workflow runs have been synchronized.</div>}
  </Panel>
  <Panel title={editingId ? "Edit pipeline" : "Add pipeline"}><form className="form-grid" onSubmit={save}>
    <label>Name<input value={form.name} onChange={e => setForm({...form,name:e.target.value})} required maxLength={200}/></label>
    <label>Provider<select value={form.provider} onChange={e => setForm({...form,provider:e.target.value})}>{["GitHub Actions","Jenkins","GitLab CI/CD","Azure DevOps","CircleCI","Bitbucket Pipelines","Other"].map(v => <option key={v}>{v}</option>)}</select></label>
    <label>Repository<input value={form.repository} onChange={e => setForm({...form,repository:e.target.value})}/></label>
    <label>Project<input value={form.project} onChange={e => setForm({...form,project:e.target.value})}/></label>
    <label>Lifecycle<select value={form.lifecycleStatus} onChange={e => setForm({...form,lifecycleStatus:e.target.value})}><option value="in_use">In Use</option><option value="used">Used</option></select></label>
    <label>Created date<input type="date" value={form.createdDate} onChange={e => setForm({...form,createdDate:e.target.value})}/></label>
    <label>Last used date<input type="date" value={form.lastUsedDate} onChange={e => setForm({...form,lastUsedDate:e.target.value})}/></label>
    <label>Expiry date<input type="date" value={form.expiryDate} onChange={e => setForm({...form,expiryDate:e.target.value})}/></label>
    <button className="button primary" type="submit">{editingId ? "Update pipeline" : "Save pipeline"}</button>
    {editingId && <button className="button" type="button" onClick={() => { setEditingId(""); setForm({ name: "", provider: "GitHub Actions", repository: "", project: "", lifecycleStatus: "in_use", createdDate: "", lastUsedDate: "", expiryDate: "" }); }}>Cancel edit</button>}
  </form>{message && <p className="notice" role="status">{message}</p>}</Panel>
  <Panel title="Pipeline records"><div className="filters"><input placeholder="Search" value={filter} onChange={e => setFilter(e.target.value)} /><select value={lifecycle} onChange={e => setLifecycle(e.target.value)}><option value="">All Pipelines</option><option value="in_use">In Use</option><option value="used">Used</option><option value="expired">Expired</option></select><select value={provider} onChange={e => setProvider(e.target.value)}><option value="">All providers</option>{["GitHub Actions","Jenkins","GitLab CI/CD","Azure DevOps","CircleCI","Bitbucket Pipelines","Other"].map(v => <option key={v}>{v}</option>)}</select><button className="button" onClick={load}>Apply</button></div>
  {rows.length ? <Table headers={["Name","Provider","Repository","Project","Lifecycle","Expiry","Actions"]} rows={rows.map(p => [p.name,p.provider,p.repository||"—",p.project||"—",<Status value={p.lifecycle}/>,p.expiry_date||"—",<><button className="button" onClick={() => edit(p)}>Edit</button> <button className="button danger" onClick={() => remove(p.id)}>Delete</button></>])}/> : <div className="empty">No pipeline records match.</div>}</Panel></>;
}

function Events({ data }) {
  const [events, setEvents] = React.useState(data.events || []);
  const [search, setSearch] = React.useState("");
  const [error, setError] = React.useState("");
  async function searchEvents(event) {
    event.preventDefault();
    setError("");
    try {
      const params = new URLSearchParams();
      if (search.trim()) params.set("search", search.trim());
      setEvents((await api(`/api/events?${params}`)).events);
    } catch (err) { setError(err.message); }
  }
  React.useEffect(() => { setEvents(data.events || []); }, [data.events]);
  const rows = events.map(e => [date(e.created_at), e.event_type, e.severity, e.source, e.message]);
  return <><PageHeading title="Event History" /><Panel title="Stored events">
    <form className="filters" onSubmit={searchEvents}><input aria-label="Search events" placeholder="Search events" value={search} onChange={event => setSearch(event.target.value)}/><button className="button" type="submit">Search</button></form>
    {error && <p className="error-state">{error}</p>}
    {rows.length ? <Table headers={["Time","Event","Severity","Source","Message"]} rows={rows}/> : <div className="empty">No events match this search.</div>}
  </Panel></>;
}

function Settings({ data }) {
  const [cpu, setCpu] = React.useState(data.cpuThresholdPercent);
  const [memory, setMemory] = React.useState(data.memoryThresholdPercent);
  const [retention, setRetention] = React.useState(data.retentionDays);
  const [monitoringInterval, setMonitoringInterval] = React.useState(data.monitoringIntervalSeconds || 15);
  const [message, setMessage] = React.useState("");
  async function save(event) {
    event.preventDefault();
    try {
      await api("/api/settings", { method:"PATCH", body: JSON.stringify({ cpuThresholdPercent:Number(cpu), memoryThresholdPercent:Number(memory), retentionDays:Number(retention), monitoringIntervalSeconds:Number(monitoringInterval) }) });
      setMessage("Settings saved.");
    } catch (err) { setMessage(err.message); }
  }
  return <><PageHeading title="Settings" /><Panel title="Monitoring configuration"><form className="form-grid" onSubmit={save}>
    <label>CPU threshold %<input type="number" min="1" max="100" value={cpu} onChange={e => setCpu(e.target.value)}/></label>
    <label>Memory threshold %<input type="number" min="1" max="100" value={memory} onChange={e => setMemory(e.target.value)}/></label>
    <label>Retention days<input type="number" min="1" max="3650" value={retention} onChange={e => setRetention(e.target.value)}/></label>
    <label>Monitoring interval seconds<input type="number" min="5" max="3600" value={monitoringInterval} onChange={e => setMonitoringInterval(e.target.value)}/></label>
    <button className="button primary" type="submit">Save settings</button>
  </form>{message && <p className="notice">{message}</p>}</Panel></>;
}

function Table({ headers, rows }) {
  return <div className="table-wrap"><table><thead><tr>{headers.map((h,i) => <th key={i}>{h}</th>)}</tr></thead><tbody>{rows.map((row,i) => <tr key={i}>{row.map((cell,j) => <td key={j}>{cell}</td>)}</tr>)}</tbody></table></div>;
}

createRoot(document.getElementById("root")).render(<React.StrictMode><App /></React.StrictMode>);
