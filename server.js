const http = require("node:http");
const os = require("node:os");
const path = require("node:path");
const fs = require("node:fs");
const { spawn } = require("node:child_process");
const { DatabaseSync } = require("node:sqlite");
const crypto = require("node:crypto");
const net = require("node:net");

const root = __dirname;
const port = Number(process.env.PORT || 8000);
const host = process.env.HOST || "127.0.0.1";
const loopbackHosts = new Set(["127.0.0.1", "::1", "localhost"]);
const remoteBind = !loopbackHosts.has(host.toLowerCase());
if (process.env.RESH_AUTH_ENABLED && !["true", "false"].includes(process.env.RESH_AUTH_ENABLED.toLowerCase())) {
  throw new Error("RESH_AUTH_ENABLED must be 'true' or 'false'");
}
const authenticationEnabled = remoteBind || process.env.RESH_AUTH_ENABLED?.toLowerCase() === "true";
const authUsername = process.env.RESH_AUTH_USERNAME || "";
const authPassword = process.env.RESH_AUTH_PASSWORD || "";
if (authenticationEnabled && (!authUsername || authUsername.length > 128 || authPassword.length < 16)) {
  throw new Error("Authentication is required for network binds. Set RESH_AUTH_USERNAME and a RESH_AUTH_PASSWORD of at least 16 characters.");
}
if (process.env.RESH_TRUST_PROXY && !["true", "false"].includes(process.env.RESH_TRUST_PROXY.toLowerCase())) {
  throw new Error("RESH_TRUST_PROXY must be 'true' or 'false'");
}
const trustProxy = process.env.RESH_TRUST_PROXY?.toLowerCase() === "true";
const corsUrl = process.env.CORS_ORIGIN ? new URL(process.env.CORS_ORIGIN) : null;
if (corsUrl && (!["http:", "https:"].includes(corsUrl.protocol) || corsUrl.username || corsUrl.password ||
    corsUrl.pathname !== "/" || corsUrl.search || corsUrl.hash)) {
  throw new Error("CORS_ORIGIN must be an HTTP(S) origin without a path, query, or credentials");
}
const corsOrigin = corsUrl?.origin || "";
if (!Number.isInteger(port) || port < 1 || port > 65535) {
  throw new Error("PORT must be an integer from 1 to 65535");
}
const dataDirectory = process.env.RESH_DATA_DIR
  ? path.resolve(root, process.env.RESH_DATA_DIR)
  : path.join(root, "data");
const autoDetectionEnabled = process.env.RESH_AUTO_DETECTION?.toLowerCase() !== "false";
function percentSetting(name, fallback) {
  const value = Number(process.env[name] || fallback);
  if (!Number.isFinite(value) || value <= 0 || value > 100) {
    throw new Error(`${name} must be a number greater than 0 and at most 100`);
  }
  return value;
}
let cpuAlertThreshold = percentSetting("RESH_CPU_ALERT_THRESHOLD", 90);
let memoryAlertThreshold = percentSetting("RESH_MEMORY_ALERT_THRESHOLD", 95);
const alertConsecutiveSamples = Number(process.env.RESH_ALERT_CONSECUTIVE_SAMPLES || 3);
if (!Number.isInteger(alertConsecutiveSamples) || alertConsecutiveSamples < 1 || alertConsecutiveSamples > 100) {
  throw new Error("RESH_ALERT_CONSECUTIVE_SAMPLES must be an integer from 1 to 100");
}
fs.mkdirSync(dataDirectory, { recursive: true });
const database = new DatabaseSync(path.join(dataDirectory, "reshh.sqlite"));
database.exec(`
  PRAGMA journal_mode = WAL;
  CREATE TABLE IF NOT EXISTS incidents (
    id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
    description TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, timeline TEXT NOT NULL, service_name TEXT,
    source TEXT NOT NULL DEFAULT 'operator', detection_key TEXT,
    architecture_id TEXT NOT NULL DEFAULT ''
  );
  CREATE TABLE IF NOT EXISTS samples (
    id INTEGER PRIMARY KEY AUTOINCREMENT, sampled_at TEXT NOT NULL,
    cpu_percent REAL, memory_used_bytes INTEGER NOT NULL,
    memory_total_bytes INTEGER NOT NULL, uptime_seconds REAL NOT NULL
  );
  CREATE TABLE IF NOT EXISTS incident_evidence (
    id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, source TEXT NOT NULL,
    observed_at TEXT NOT NULL, classification TEXT NOT NULL, payload TEXT NOT NULL,
    FOREIGN KEY(incident_id) REFERENCES incidents(id)
  );
  CREATE TABLE IF NOT EXISTS recovery_checks (
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL,
    service_name TEXT NOT NULL, checked_at TEXT NOT NULL, status TEXT NOT NULL,
    http_status INTEGER, response_time_ms INTEGER, error TEXT,
    FOREIGN KEY(incident_id) REFERENCES incidents(id)
  );
  CREATE TABLE IF NOT EXISTS alert_state (
    alert_key TEXT PRIMARY KEY, consecutive_count INTEGER NOT NULL DEFAULT 0,
    active_incident_id TEXT, last_value REAL, updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS architectures (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
    definition TEXT NOT NULL, selected INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS ontology_resources (
    id TEXT NOT NULL, architecture_id TEXT NOT NULL, name TEXT NOT NULL,
    type TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', health TEXT NOT NULL DEFAULT 'unknown',
    criticality TEXT NOT NULL DEFAULT 'medium', properties TEXT NOT NULL DEFAULT '{}',
    monitoring_source TEXT NOT NULL DEFAULT '', team TEXT NOT NULL DEFAULT '',
    ownership TEXT NOT NULL DEFAULT '', responsibility TEXT NOT NULL DEFAULT '',
    notification_destination TEXT NOT NULL DEFAULT '', escalation_level TEXT NOT NULL DEFAULT 'standard',
    updated_at TEXT NOT NULL,
    PRIMARY KEY (architecture_id, id),
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS ontology_relationships (
    id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, source_id TEXT NOT NULL,
    target_id TEXT NOT NULL, type TEXT NOT NULL, direction TEXT NOT NULL DEFAULT 'directed',
    description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE,
    FOREIGN KEY(architecture_id,source_id) REFERENCES ontology_resources(architecture_id,id) ON DELETE CASCADE,
    FOREIGN KEY(architecture_id,target_id) REFERENCES ontology_resources(architecture_id,id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS resource_observations (
    id INTEGER PRIMARY KEY AUTOINCREMENT, architecture_id TEXT NOT NULL, resource_id TEXT NOT NULL,
    value TEXT NOT NULL, observed_at TEXT NOT NULL, source TEXT NOT NULL,
    status TEXT NOT NULL, http_status INTEGER, response_time_ms INTEGER,
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE,
    FOREIGN KEY(architecture_id,resource_id) REFERENCES ontology_resources(architecture_id,id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS ontology_impacts (
    id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, failed_resource_id TEXT NOT NULL,
    incident_id TEXT, result TEXT NOT NULL, created_at TEXT NOT NULL,
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS ontology_diagnostics (
    id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, failed_resource_id TEXT NOT NULL,
    result TEXT NOT NULL, created_at TEXT NOT NULL,
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS ontology_alerts (
    id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, resource_id TEXT NOT NULL,
    incident_id TEXT, status TEXT NOT NULL DEFAULT 'open', message TEXT NOT NULL,
    notification_destination TEXT NOT NULL DEFAULT '', notification_status TEXT NOT NULL DEFAULT 'not_configured',
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS ontology_recoveries (
    id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, resource_id TEXT NOT NULL,
    incident_id TEXT, action TEXT NOT NULL, status TEXT NOT NULL,
    approved_by TEXT, verification TEXT NOT NULL DEFAULT '', result TEXT NOT NULL,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS ontology_events (
    id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, resource_id TEXT,
    event_type TEXT NOT NULL, message TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL,
    FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
  );
  CREATE TABLE IF NOT EXISTS connector_configs (
    id TEXT PRIMARY KEY, name TEXT NOT NULL, type TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 0, polling_interval_seconds INTEGER NOT NULL DEFAULT 30,
    configuration TEXT NOT NULL DEFAULT '{}', last_success_at TEXT,
    last_error TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS pipelines (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    provider TEXT NOT NULL,
    repository TEXT NOT NULL DEFAULT '',
    project TEXT NOT NULL DEFAULT '',
    lifecycle_status TEXT NOT NULL DEFAULT 'in_use',
    created_date TEXT,
    last_used_date TEXT,
    expiry_date TEXT,
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS app_settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS github_workflow_runs (
    id INTEGER PRIMARY KEY,
    workflow_id INTEGER NOT NULL,
    workflow_name TEXT NOT NULL,
    repository TEXT NOT NULL,
    run_number INTEGER,
    status TEXT NOT NULL,
    conclusion TEXT,
    branch TEXT,
    commit_sha TEXT,
    commit_message TEXT,
    event TEXT,
    started_at TEXT,
    completed_at TEXT,
    duration_seconds INTEGER,
    html_url TEXT,
    synchronized_at TEXT NOT NULL
  );
  CREATE TABLE IF NOT EXISTS event_history (
    id TEXT PRIMARY KEY,
    event_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'info',
    message TEXT NOT NULL,
    source TEXT NOT NULL,
    payload TEXT NOT NULL DEFAULT '{}',
    created_at TEXT NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_pipelines_provider ON pipelines(provider);
  CREATE INDEX IF NOT EXISTS idx_pipelines_lifecycle ON pipelines(lifecycle_status);
  CREATE INDEX IF NOT EXISTS idx_event_history_created ON event_history(created_at);
  CREATE INDEX IF NOT EXISTS idx_ontology_events_created ON ontology_events(created_at);
  CREATE INDEX IF NOT EXISTS idx_github_runs_status ON github_workflow_runs(status);
  CREATE INDEX IF NOT EXISTS idx_github_runs_started ON github_workflow_runs(started_at);
`);
database.exec("PRAGMA foreign_keys = ON");
const resourceColumns = database.prepare("PRAGMA table_info(ontology_resources)").all();
const compositeResourceKey = resourceColumns.length > 0 &&
  resourceColumns.filter(column => column.pk > 0).sort((a, b) => a.pk - b.pk).map(column => column.name).join(",") === "architecture_id,id";
function hasScopedResourceForeignKey(foreignKeys, resourceColumn) {
  const groups = new Map();
  for (const foreignKey of foreignKeys) {
    if (!groups.has(foreignKey.id)) groups.set(foreignKey.id, []);
    groups.get(foreignKey.id).push(foreignKey);
  }
  return [...groups.values()].some(group => {
    const architectureKey = group.find(item => item.seq === 0);
    const resourceKey = group.find(item => item.seq === 1);
    return architectureKey?.table === "ontology_resources" &&
      architectureKey.from === "architecture_id" &&
      architectureKey.to === "architecture_id" &&
      resourceKey?.table === "ontology_resources" &&
      resourceKey.from === resourceColumn &&
      resourceKey.to === "id";
  });
}
const relationshipForeignKeys = database.prepare("PRAGMA foreign_key_list(ontology_relationships)").all();
const compositeRelationshipKeys =
  hasScopedResourceForeignKey(relationshipForeignKeys, "source_id") &&
  hasScopedResourceForeignKey(relationshipForeignKeys, "target_id");
if ((!compositeResourceKey || !compositeRelationshipKeys) && resourceColumns.length > 0) {
  database.exec("PRAGMA foreign_keys = OFF");
  database.exec("BEGIN IMMEDIATE");
  try {
    database.exec("ALTER TABLE ontology_relationships RENAME TO ontology_relationships_migration");
    database.exec("ALTER TABLE ontology_resources RENAME TO ontology_resources_migration");
    database.exec(`
      CREATE TABLE ontology_resources (
        id TEXT NOT NULL, architecture_id TEXT NOT NULL, name TEXT NOT NULL,
        type TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', health TEXT NOT NULL DEFAULT 'unknown',
        criticality TEXT NOT NULL DEFAULT 'medium', properties TEXT NOT NULL DEFAULT '{}',
        monitoring_source TEXT NOT NULL DEFAULT '', team TEXT NOT NULL DEFAULT '',
        ownership TEXT NOT NULL DEFAULT '', responsibility TEXT NOT NULL DEFAULT '',
        notification_destination TEXT NOT NULL DEFAULT '', escalation_level TEXT NOT NULL DEFAULT 'standard',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (architecture_id, id),
        FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
      );
      INSERT INTO ontology_resources(id,architecture_id,name,type,description,health,criticality,properties,monitoring_source,team,ownership,responsibility,notification_destination,escalation_level,updated_at)
      SELECT id,architecture_id,name,type,description,health,criticality,properties,monitoring_source,team,ownership,responsibility,notification_destination,escalation_level,updated_at
      FROM ontology_resources_migration;
      CREATE TABLE ontology_relationships (
        id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, source_id TEXT NOT NULL,
        target_id TEXT NOT NULL, type TEXT NOT NULL, direction TEXT NOT NULL DEFAULT 'directed',
        description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
        FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE,
        FOREIGN KEY(architecture_id,source_id) REFERENCES ontology_resources(architecture_id,id) ON DELETE CASCADE,
        FOREIGN KEY(architecture_id,target_id) REFERENCES ontology_resources(architecture_id,id) ON DELETE CASCADE
      );
    `);
    const migratedRelationships = database.prepare("SELECT * FROM ontology_relationships_migration").all();
    for (const relationship of migratedRelationships) {
      database.prepare(
        "INSERT INTO ontology_relationships(id,architecture_id,source_id,target_id,type,direction,description,created_at) VALUES(?,?,?,?,?,?,?,?)"
      ).run(relationship.id, relationship.architecture_id, relationship.source_id, relationship.target_id,
        relationship.type, relationship.direction, relationship.description, relationship.created_at);
    }
    database.exec("DROP TABLE ontology_relationships_migration;");
    database.exec("DROP TABLE ontology_resources_migration;");
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  } finally {
    database.exec("PRAGMA foreign_keys = ON");
  }
}
const observationForeignKeys = database.prepare("PRAGMA foreign_key_list(resource_observations)").all();
if (!hasScopedResourceForeignKey(observationForeignKeys, "resource_id")) {
  database.exec("PRAGMA foreign_keys = OFF");
  database.exec("BEGIN IMMEDIATE");
  try {
    database.exec("ALTER TABLE resource_observations RENAME TO resource_observations_migration");
    database.exec(`
      CREATE TABLE resource_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, architecture_id TEXT NOT NULL, resource_id TEXT NOT NULL,
        value TEXT NOT NULL, observed_at TEXT NOT NULL, source TEXT NOT NULL,
        status TEXT NOT NULL, http_status INTEGER, response_time_ms INTEGER,
        FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE,
        FOREIGN KEY(architecture_id,resource_id) REFERENCES ontology_resources(architecture_id,id) ON DELETE CASCADE
      );
    `);
    const observations = database.prepare("SELECT * FROM resource_observations_migration").all();
    for (const observation of observations) {
      database.prepare(
        "INSERT INTO resource_observations(id,architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES(?,?,?,?,?,?,?,?,?)"
      ).run(observation.id, observation.architecture_id, observation.resource_id, observation.value,
        observation.observed_at, observation.source, observation.status,
        observation.http_status, observation.response_time_ms);
    }
    database.exec("DROP TABLE resource_observations_migration;");
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  } finally {
    database.exec("PRAGMA foreign_keys = ON");
  }
}
const incidentColumns = new Set(database.prepare("PRAGMA table_info(incidents)").all().map(column => column.name));
if (!incidentColumns.has("service_name")) {
  database.exec("ALTER TABLE incidents ADD COLUMN service_name TEXT");
}
if (!incidentColumns.has("source")) {
  database.exec("ALTER TABLE incidents ADD COLUMN source TEXT NOT NULL DEFAULT 'operator'");
}
if (!incidentColumns.has("detection_key")) {
  database.exec("ALTER TABLE incidents ADD COLUMN detection_key TEXT");
}
if (!incidentColumns.has("architecture_id")) {
  database.exec("ALTER TABLE incidents ADD COLUMN architecture_id TEXT NOT NULL DEFAULT ''");
}

const connectorNow = new Date().toISOString();
const defaultConnectors = [
  ["local_host", "Local host", "local_os", 15, "{}"],
  ["http_services", "HTTP/HTTPS services", "http", 30, "{}"],
  ["prometheus", "Prometheus", "prometheus", 30, "{}"],
  ["docker", "Docker Engine", "docker", 30, "{}"]
];
for (const [id, name, type, interval, configuration] of defaultConnectors) {
  const exists = database.prepare("SELECT 1 FROM connector_configs WHERE id=?").get(id);
  if (!exists) {
    database.prepare(
      "INSERT INTO connector_configs(id,name,type,enabled,polling_interval_seconds,configuration,last_success_at,last_error,updated_at) VALUES(?,?,?,?,?,?,?,?,?)"
    ).run(id, name, type, type === "local_os" ? 1 : type === "http" ? 1 : 0, interval, configuration, null, "", connectorNow);
  }
}

const ontologyTypes = new Set([
  "Application","Service","Server","Virtual Machine","Container","Database","Storage",
  "Network","Load Balancer","Cache","Security Component","External Dependency","Business Service"
]);
const ontologyRelationshipTypes = new Set([
  "dependsOn","communicatesWith","hostedOn","connectsTo","storesDataIn",
  "providesServiceTo","managedBy","ownedBy","partOf"
]);
function selectedArchitectureRow() {
  return database.prepare("SELECT * FROM architectures WHERE selected=1 ORDER BY updated_at DESC LIMIT 1").get()
    || database.prepare("SELECT * FROM architectures ORDER BY created_at DESC LIMIT 1").get();
}
function architectureById(id) {
  return database.prepare("SELECT * FROM architectures WHERE id=?").get(id);
}
function architectureResources(id) {
  return database.prepare("SELECT * FROM ontology_resources WHERE architecture_id=? ORDER BY name").all(id).map(row => ({
    ...row,
    properties: JSON.parse(row.properties || "{}")
  }));
}
function architectureRelationships(id) {
  return database.prepare("SELECT * FROM ontology_relationships WHERE architecture_id=? ORDER BY created_at").all(id);
}
function architectureGraph(id) {
  return { resources: architectureResources(id), relationships: architectureRelationships(id) };
}
function safeArchitectureId(name) {
  return `arch_${crypto.createHash("sha1").update(name + Date.now()).digest("hex").slice(0,16)}`;
}
function normalizeArchitecturePayload(body) {
  const root = body.architecture || body;
  const name = typeof body.name === "string" ? body.name.trim()
    : typeof root.name === "string" ? root.name.trim()
    : typeof root.title === "string" ? root.title.trim() : "";
  if (!name || name.length > 160) throw Object.assign(new Error("Architecture name is required and must be at most 160 characters"), { status: 400 });
  const rawResources = Array.isArray(root.resources) ? root.resources
    : Array.isArray(root.nodes) ? root.nodes : null;
  if (!rawResources) throw Object.assign(new Error("Architecture JSON requires a resources or nodes array"), { status: 400 });
  if (rawResources.length > 1000) throw Object.assign(new Error("Architecture cannot contain more than 1000 resources"), { status: 400 });
  const resources = [];
  const seen = new Set();
  for (const raw of rawResources) {
    const id = typeof raw.id === "string" ? raw.id.trim() : typeof raw.key === "string" ? raw.key.trim() : "";
    const resourceName = typeof raw.name === "string" ? raw.name.trim() : "";
    if (!id || !resourceName) throw Object.assign(new Error("Each resource requires string id and name fields"), { status: 400 });
    if (id.length > 128 || seen.has(id)) throw Object.assign(new Error(seen.has(id) ? `Duplicate resource id: ${id}` : `Resource id is too long: ${id}`), { status: 400 });
    seen.add(id);
    const type = typeof raw.type === "string" && raw.type.trim() ? raw.type.trim() : "Service";
    const health = ["healthy","failed","potential","unknown","stale"].includes(raw.health) ? raw.health : "unknown";
    resources.push({
      id, name: resourceName, type,
      description: typeof raw.description === "string" ? raw.description.slice(0,4000) : "",
      health, criticality: ["low","medium","high","critical"].includes(raw.criticality) ? raw.criticality : "medium",
      properties: raw.properties && typeof raw.properties === "object" && !Array.isArray(raw.properties) ? raw.properties : {},
      monitoring_source: typeof raw.monitoringSource === "string" ? raw.monitoringSource
        : typeof raw.monitoring_source === "string" ? raw.monitoring_source : "",
      team: typeof raw.team === "string" ? raw.team.slice(0,200)
        : typeof raw.teamName === "string" ? raw.teamName.slice(0,200) : "",
      ownership: typeof raw.ownership === "string" ? raw.ownership.slice(0,200) : "",
      responsibility: typeof raw.responsibility === "string" ? raw.responsibility.slice(0,200) : "",
      notification_destination: typeof raw.notificationDestination === "string" ? raw.notificationDestination.slice(0,500)
        : typeof raw.notification_destination === "string" ? raw.notification_destination.slice(0,500) : "",
      escalation_level: typeof raw.escalationLevel === "string" ? raw.escalationLevel.slice(0,50)
        : typeof raw.escalation_level === "string" ? raw.escalation_level.slice(0,50) : "standard"
    });
  }
  const rawRelationships = Array.isArray(root.relationships) ? root.relationships
    : Array.isArray(root.edges) ? root.edges : [];
  if (rawRelationships.length > 5000) throw Object.assign(new Error("Architecture cannot contain more than 5000 relationships"), { status: 400 });
  const relationships = [];
  for (const raw of rawRelationships) {
    const source = typeof raw.source === "string" ? raw.source
      : typeof raw.from === "string" ? raw.from : "";
    const target = typeof raw.target === "string" ? raw.target
      : typeof raw.to === "string" ? raw.to : "";
    if (!seen.has(source) || !seen.has(target)) throw Object.assign(new Error(`Relationship references unknown resource: ${source} -> ${target}`), { status: 400 });
    const type = typeof raw.type === "string" && raw.type.trim() ? raw.type.trim() : "dependsOn";
    if (!ontologyRelationshipTypes.has(type)) throw Object.assign(new Error(`Unsupported relationship type: ${type}`), { status: 400 });
    const key = `${source}|${target}|${type}`;
    if (relationships.some(item => `${item.source}|${item.target}|${item.type}` === key)) continue;
    relationships.push({
      id: `rel_${crypto.randomBytes(8).toString("hex")}`,
      source, target, type,
      direction: raw.direction === "undirected" ? "undirected" : "directed",
      description: typeof raw.description === "string" ? raw.description.slice(0,1000) : ""
    });
  }
  return {
    name,
    description: typeof body.description === "string" ? body.description.slice(0,4000)
      : typeof root.description === "string" ? root.description.slice(0,4000) : "",
    resources, relationships
  };
}

const startedAt = Date.now();
let previousCpu = os.cpus().map(cpu => ({ ...cpu.times }));
let cpuSamplingReady = false;
let latestMetrics;
let closing = false;
let telemetrySamplesSinceStart = 0;
const sessions = new Map();
const loginFailures = new Map();
database.prepare("UPDATE alert_state SET consecutive_count=0,updated_at=?").run(new Date(startedAt).toISOString());
const authCleanupTimer = setInterval(() => {
  const now = Date.now();
  for (const [token, session] of sessions) {
    if (session.expiresAt <= now) sessions.delete(token);
  }
  for (const [address, failure] of loginFailures) {
    if (failure.resetAt <= now) loginFailures.delete(address);
  }
}, 60000).unref();

function cpuUsage() {
  const current = os.cpus().map(cpu => cpu.times);
  if (!cpuSamplingReady) {
    previousCpu = current.map(times => ({ ...times }));
    cpuSamplingReady = true;
    return null;
  }
  let idle = 0;
  let total = 0;
  for (let i = 0; i < current.length; i++) {
    const before = previousCpu[i];
    if (!before) continue;
    for (const key of Object.keys(current[i])) {
      const difference = current[i][key] - (before[key] || 0);
      total += difference;
      if (key === "idle") idle += difference;
    }
  }
  previousCpu = current.map(times => ({ ...times }));
  return total > 0 ? Math.round((1 - idle / total) * 1000) / 10 : null;
}

function sampleMetrics() {
  const memory = process.platform === "win32" ? os.totalmem() : os.totalmem();
  const free = os.freemem();
  latestMetrics = {
    sampledAt: new Date().toISOString(),
    cpuPercent: cpuUsage(),
    memoryUsedBytes: memory - free,
    memoryTotalBytes: memory,
    uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
    systemUptimeSeconds: os.uptime(),
    host: os.hostname(),
    platform: `${os.platform()} ${os.release()}`,
    processMemoryBytes: process.memoryUsage().rss,
    loadAverage: os.platform() === "win32" ? null : os.loadavg(),
    cpuCount: os.cpus().length
  };
  database.prepare(
    "INSERT INTO samples(sampled_at,cpu_percent,memory_used_bytes,memory_total_bytes,uptime_seconds) VALUES(?,?,?,?,?)"
  ).run(latestMetrics.sampledAt, latestMetrics.cpuPercent, latestMetrics.memoryUsedBytes, memory, latestMetrics.uptimeSeconds);
  database.prepare("DELETE FROM samples WHERE id NOT IN (SELECT id FROM samples ORDER BY id DESC LIMIT 1000)").run();
  if (telemetrySamplesSinceStart > 0) evaluateTelemetryAlerts(latestMetrics);
  telemetrySamplesSinceStart++;
  return latestMetrics;
}

const incidentSelect = database.prepare("SELECT * FROM incidents ORDER BY created_at DESC");
function incidentFromRow(row) {
  if (!row) return null;
  return { ...row, timeline: JSON.parse(row.timeline) };
}
function allIncidents(architectureId = "") {
  const rows = architectureId
    ? database.prepare("SELECT * FROM incidents WHERE architecture_id=? ORDER BY created_at DESC").all(architectureId)
    : incidentSelect.all();
  return rows.map(incidentFromRow);
}

function evidenceForIncident(id) {
  return database.prepare(
    "SELECT id,source,observed_at,classification,payload FROM incident_evidence WHERE incident_id=? ORDER BY observed_at"
  ).all(id).map(row => ({
    id: row.id,
    source: row.source,
    observedAt: row.observed_at,
    classification: row.classification,
    data: JSON.parse(row.payload)
  }));
}

function saveEvidence(incidentId, source, observedAt, classification, payload) {
  const record = {
    id: `evidence_${Date.now().toString(36)}_${require("node:crypto").randomBytes(4).toString("hex")}`,
    incidentId,
    source,
    observedAt,
    classification,
    data: payload
  };
  database.prepare(
    "INSERT INTO incident_evidence(id,incident_id,source,observed_at,classification,payload) VALUES(?,?,?,?,?,?)"
  ).run(record.id, incidentId, source, observedAt, classification, JSON.stringify(payload));
  return record;
}

function serviceTargets() {
  return [
    { name: "Reshh API", url: `http://127.0.0.1:${port}/api/health` },
    ...configuredServices
  ];
}

function serviceTarget(name) {
  return serviceTargets().find(service => service.name === name);
}

function saveRecoveryCheck(incidentId, serviceName, result) {
  database.prepare(
    "INSERT INTO recovery_checks(incident_id,service_name,checked_at,status,http_status,response_time_ms,error) VALUES(?,?,?,?,?,?,?)"
  ).run(
    incidentId, serviceName, result.checkedAt, result.status,
    result.httpStatus ?? null, result.responseTimeMs ?? null, result.error ?? null
  );
  return saveEvidence(
    incidentId,
    "service_health_check",
    result.checkedAt,
    "measured_backend_http_check",
    { serviceName, ...result }
  );
}

function persistIncident(incident) {
  database.prepare("UPDATE incidents SET status=?,updated_at=?,timeline=?,service_name=? WHERE id=?")
    .run(incident.status, incident.updated_at, JSON.stringify(incident.timeline), incident.service_name || null, incident.id);
}

function createIncidentRecord({ title, severity, description, source = "operator", detectionKey = null, architectureId = "" }) {
  const now = new Date().toISOString();
  const incident = {
    id: `inc_${Date.now().toString(36)}_${crypto.randomBytes(3).toString("hex")}`,
    title,
    severity,
    description,
    status: "open",
    created_at: now,
    updated_at: now,
    service_name: null,
    source,
    detection_key: detectionKey,
    architecture_id: architectureId,
    timeline: [{
      at: now,
      type: source === "automatic" ? "automatic_alert" : "created",
      message: source === "automatic"
        ? "Automatically detected from persisted operating-system telemetry."
        : "Incident reported by an operator."
    }]
  };
  database.prepare(
    "INSERT INTO incidents(id,title,severity,description,status,created_at,updated_at,timeline,service_name,source,detection_key,architecture_id) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)"
  ).run(
    incident.id, incident.title, incident.severity, incident.description,
    incident.status, now, now, JSON.stringify(incident.timeline), null, source, detectionKey, architectureId
  );
  recordEvent("incident.created", severity === "critical" ? "critical" : severity, `Incident '${title}' created`, "incident", {
    incidentId: incident.id,
    source
  });
  console.info(JSON.stringify({ event: "incident.created", incidentId: incident.id, severity, source }));
  return incident;
}

function updateAlertState(alertKey, metricName, value, threshold) {
  const existing = database.prepare("SELECT * FROM alert_state WHERE alert_key=?").get(alertKey);
  let consecutiveCount = existing?.consecutive_count || 0;
  let activeIncidentId = existing?.active_incident_id || null;

  if (activeIncidentId && !database.prepare("SELECT 1 FROM incidents WHERE id=?").get(activeIncidentId)) {
    activeIncidentId = null;
  }
  if (Number.isFinite(value) && value >= threshold) {
    consecutiveCount++;
    if (autoDetectionEnabled && consecutiveCount >= alertConsecutiveSamples && !activeIncidentId) {
      const incident = createIncidentRecord({
        title: `Sustained ${metricName} threshold breach`,
        severity: "high",
        description: `${metricName} measured ${value}% in ${alertConsecutiveSamples} consecutive ${configuredMonitoringInterval()}-second samples, meeting or exceeding the configured ${threshold}% threshold.`,
        source: "automatic",
        detectionKey: alertKey,
        architectureId: selectedArchitectureRow()?.id || ""
      });
      activeIncidentId = incident.id;
      saveEvidence(
        incident.id,
        "local_host_telemetry",
        latestMetrics.sampledAt,
        "measured_threshold_breach",
        { metric: metricName, valuePercent: value, thresholdPercent: threshold, consecutiveSamples: consecutiveCount, sampleIntervalSeconds: configuredMonitoringInterval() }
      );
    }
  } else {
    consecutiveCount = 0;
    if (activeIncidentId) {
      const active = database.prepare("SELECT status FROM incidents WHERE id=?").get(activeIncidentId);
      if (!active || active.status === "resolved") activeIncidentId = null;
    }
  }

  database.prepare(
    "INSERT INTO alert_state(alert_key,consecutive_count,active_incident_id,last_value,updated_at) VALUES(?,?,?,?,?) " +
    "ON CONFLICT(alert_key) DO UPDATE SET consecutive_count=excluded.consecutive_count,active_incident_id=excluded.active_incident_id,last_value=excluded.last_value,updated_at=excluded.updated_at"
  ).run(alertKey, consecutiveCount, activeIncidentId, Number.isFinite(value) ? value : null, latestMetrics.sampledAt);
}

function evaluateTelemetryAlerts(metrics) {
  const cpuSetting = database.prepare("SELECT value FROM app_settings WHERE key=?").get("cpuThresholdPercent");
  const memorySetting = database.prepare("SELECT value FROM app_settings WHERE key=?").get("memoryThresholdPercent");
  cpuAlertThreshold = cpuSetting ? Number(cpuSetting.value) : cpuAlertThreshold;
  memoryAlertThreshold = memorySetting ? Number(memorySetting.value) : memoryAlertThreshold;
  updateAlertState("host_cpu_percent", "CPU utilization", metrics.cpuPercent, cpuAlertThreshold);
  const memoryPercent = metrics.memoryTotalBytes
    ? metrics.memoryUsedBytes / metrics.memoryTotalBytes * 100
    : null;
  updateAlertState("host_memory_percent", "Memory utilization", memoryPercent, memoryAlertThreshold);
}

function alertingConfiguration() {
  const cpuSetting = database.prepare("SELECT value FROM app_settings WHERE key=?").get("cpuThresholdPercent");
  const memorySetting = database.prepare("SELECT value FROM app_settings WHERE key=?").get("memoryThresholdPercent");
  const interval = configuredMonitoringInterval();
  return {
    enabled: autoDetectionEnabled,
    cpuThresholdPercent: cpuSetting ? Number(cpuSetting.value) : cpuAlertThreshold,
    memoryThresholdPercent: memorySetting ? Number(memorySetting.value) : memoryAlertThreshold,
    consecutiveSamples: alertConsecutiveSamples,
    sampleIntervalSeconds: interval,
    incidentSeverity: "high",
    automaticResolution: false
  };
}

const configuredServices = (() => {
  try {
    const value = JSON.parse(process.env.RESH_SERVICES || "[]");
    if (!Array.isArray(value)) throw new Error("RESH_SERVICES must be a JSON array");
    return value.map(service => {
      if (!service || typeof service.name !== "string" || typeof service.url !== "string") {
        throw new Error("Each configured service requires string name and url fields");
      }
      const url = new URL(service.url);
      if (!["http:", "https:"].includes(url.protocol)) throw new Error("Service URLs must use HTTP or HTTPS");
      return { name: service.name, url: url.toString() };
    });
  } catch (error) {
    console.error("Invalid RESH_SERVICES configuration:", error.message);
    process.exit(1);
  }
})();

const dockerCommand = process.platform === "win32" ? "docker.exe" : "docker";
let dockerStatus = { status: "checking", detail: "Checking Docker Engine and containers" };
let prometheusStatus = {
  status: "not_configured",
  detail: "Set PROMETHEUS_URL to query a Prometheus server."
};

function runCommand(command, args, timeoutMs) {
  return new Promise(resolve => {
    let settled = false;
    let stdout = "";
    let stderr = "";
    const finish = value => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(value);
    };
    const child = spawn(command, args, { windowsHide: true, stdio: ["ignore", "pipe", "pipe"] });
    child.stdout.on("data", chunk => { stdout += chunk.toString(); });
    child.stderr.on("data", chunk => { stderr += chunk.toString(); });
    child.on("error", error => finish({ ok: false, error: error.message, code: error.code, stdout, stderr }));
    child.on("close", code => finish({ ok: code === 0, code, stdout: stdout.trim(), stderr: stderr.trim() }));
    const timer = setTimeout(() => {
      child.kill();
      finish({ ok: false, error: `Command timed out after ${timeoutMs} ms`, stdout: stdout.trim(), stderr: stderr.trim() });
    }, timeoutMs);
    timer.unref();
  });
}

function dockerError(result, command) {
  if (result.code === "ENOENT") return "Docker CLI is not installed or is not on PATH.";
  if (result.error) return result.error;
  return result.stderr || `${command} exited with code ${result.code}.`;
}

async function checkDocker() {
  const [infoResult, containersResult] = await Promise.all([
    runCommand(dockerCommand, ["info", "--format", "{{json .}}"], 3500),
    runCommand(dockerCommand, ["ps", "--all", "--no-trunc", "--format", "{{json .}}"], 3500)
  ]);
  if (!infoResult.ok) {
    return {
      status: "unavailable",
      checkedAt: new Date().toISOString(),
      detail: dockerError(infoResult, "docker info"),
      containers: []
    };
  }
  let info;
  try {
    const raw = JSON.parse(infoResult.stdout);
    info = {
      serverVersion: raw.ServerVersion,
      name: raw.Name,
      operatingSystem: raw.OperatingSystem,
      architecture: raw.Architecture,
      cpuCount: raw.NCPU,
      memoryBytes: raw.MemTotal,
      containers: raw.Containers,
      containersRunning: raw.ContainersRunning,
      containersPaused: raw.ContainersPaused,
      containersStopped: raw.ContainersStopped
    };
  } catch (error) {
    return {
      status: "unavailable",
      checkedAt: new Date().toISOString(),
      detail: `Docker Engine responded, but its info output could not be parsed: ${error.message}`,
      containers: []
    };
  }
  if (!containersResult.ok) {
    return {
      status: "connected",
      checkedAt: new Date().toISOString(),
      detail: `Docker Engine ${info.serverVersion} on ${info.name}; container listing failed: ${dockerError(containersResult, "docker ps")}`,
      info,
      containers: [],
      containersError: dockerError(containersResult, "docker ps")
    };
  }
  try {
    const containers = containersResult.stdout
      ? containersResult.stdout.split(/\r?\n/).filter(Boolean).map(line => {
        const container = JSON.parse(line);
        return {
          id: container.ID,
          name: container.Names,
          image: container.Image,
          state: container.State,
          status: container.Status,
          ports: container.Ports
        };
      })
      : [];
    return {
      status: "connected",
      checkedAt: new Date().toISOString(),
      detail: `Docker Engine ${info.serverVersion} on ${info.name}; ${containers.length} containers returned by the Engine.`,
      info,
      containers
    };
  } catch (error) {
    return {
      status: "connected",
      checkedAt: new Date().toISOString(),
      detail: `Docker Engine ${info.serverVersion} is available, but container output could not be parsed: ${error.message}`,
      info,
      containers: [],
      containersError: error.message
    };
  }
}

const prometheusQueries = [
  { name: "Scraped targets", query: "up" },
  { name: "Node CPU utilization", query: '100 * (1 - avg by (instance) (rate(node_cpu_seconds_total{mode="idle"}[5m])))' },
  { name: "Node memory total", query: "node_memory_MemTotal_bytes" },
  { name: "Node memory available", query: "node_memory_MemAvailable_bytes" },
  { name: "Windows CPU time", query: "windows_cpu_time_total" },
  { name: "Windows memory available", query: "windows_memory_available_bytes" }
];

async function checkPrometheus() {
  const endpoint = process.env.PROMETHEUS_URL;
  if (!endpoint) {
    return {
      status: "not_configured",
      checkedAt: new Date().toISOString(),
      detail: "Set PROMETHEUS_URL to query Prometheus; no Prometheus metrics are currently available.",
      metrics: []
    };
  }
  let base;
  try {
    base = new URL(endpoint);
    if (!["http:", "https:"].includes(base.protocol)) throw new Error("URL must use HTTP or HTTPS");
  } catch (error) {
    return {
      status: "unavailable",
      checkedAt: new Date().toISOString(),
      detail: `PROMETHEUS_URL is invalid: ${error.message}`,
      metrics: []
    };
  }
  const headers = {};
  if (process.env.PROMETHEUS_BEARER_TOKEN) {
    headers.Authorization = `Bearer ${process.env.PROMETHEUS_BEARER_TOKEN}`;
  }
  const healthUrl = new URL("-/healthy", base.toString().endsWith("/") ? base : `${base}/`);
  const queryUrl = new URL("api/v1/query", base.toString().endsWith("/") ? base : `${base}/`);
  try {
    const health = await fetch(healthUrl, { headers, signal: AbortSignal.timeout(2500) });
    if (!health.ok) {
      return {
        status: "unavailable",
        checkedAt: new Date().toISOString(),
        detail: `Prometheus health endpoint returned HTTP ${health.status}.`,
        metrics: []
      };
    }
    const results = await Promise.all(prometheusQueries.map(async item => {
      const requestUrl = new URL(queryUrl);
      requestUrl.searchParams.set("query", item.query);
      try {
        const response = await fetch(requestUrl, { headers, signal: AbortSignal.timeout(3000) });
        if (!response.ok) return { ...item, error: `Prometheus query returned HTTP ${response.status}.`, results: [] };
        const payload = await response.json();
        if (payload.status !== "success") {
          return { ...item, error: payload.error || "Prometheus returned a query error.", results: [] };
        }
        return {
          ...item,
          resultType: payload.data?.resultType || "unknown",
          results: (payload.data?.result || []).slice(0, 100)
        };
      } catch (error) {
        return { ...item, error: `Prometheus query failed: ${error.message}`, results: [] };
      }
    }));
    const failures = results.filter(result => result.error);
    const populated = results.filter(result => result.results.length > 0).length;
    return {
      status: failures.length === results.length ? "unavailable" : "connected",
      checkedAt: new Date().toISOString(),
      detail: failures.length === results.length
        ? `Prometheus health check passed, but all metric queries failed: ${failures[0].error}`
        : `${healthUrl.origin} responded to the Prometheus HTTP API; ${populated}/${results.length} metric queries returned time series${failures.length ? `; ${failures.length} query errors` : ""}.`,
      healthUrl: healthUrl.toString(),
      apiUrl: queryUrl.toString(),
      metrics: results
    };
  } catch (error) {
    return {
      status: "unavailable",
      checkedAt: new Date().toISOString(),
      detail: `Prometheus could not be reached at ${healthUrl.origin}: ${error.message}`,
      metrics: []
    };
  }
}
function refreshIntegrations() {
  checkDocker()
    .then(result => { dockerStatus = result; })
    .catch(error => {
      dockerStatus = { status: "unavailable", checkedAt: new Date().toISOString(), detail: `Docker check failed: ${error.message}` };
      console.error(JSON.stringify({ event: "integration.error", integration: "docker", error: error.message }));
    });
  checkPrometheus()
    .then(result => { prometheusStatus = result; })
    .catch(error => {
      prometheusStatus = { status: "unavailable", checkedAt: new Date().toISOString(), detail: `Prometheus check failed: ${error.message}`, metrics: [] };
      console.error(JSON.stringify({ event: "integration.error", integration: "prometheus", error: error.message }));
    });
}
refreshIntegrations();
setInterval(refreshIntegrations, 15000).unref();

async function checkUrl(url) {
  const start = performance.now();
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(3000) });
    return {
      status: response.ok ? "healthy" : "degraded",
      httpStatus: response.status,
      responseTimeMs: Math.round(performance.now() - start),
      checkedAt: new Date().toISOString()
    };
  } catch (error) {
    return { status: "unavailable", error: error.message, checkedAt: new Date().toISOString() };
  }
}
function isBlockedMonitoringHost(hostname) {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  if (host === "metadata.google.internal" || host === "metadata.azure.internal") return true;
  if (net.isIP(host) === 4) {
    const octets = host.split(".").map(Number);
    if (octets[0] === 127) return false;
    if (octets[0] === 10) return true;
    if (octets[0] === 172 && octets[1] >= 16 && octets[1] <= 31) return true;
    if (octets[0] === 192 && octets[1] === 168) return true;
    return (octets[0] === 169 && octets[1] === 254) ||
      octets[0] === 0 ||
      host === "169.254.169.254";
  }
  if (net.isIP(host) === 6) {
    return host === "::1" || host.startsWith("fe80:") || host.startsWith("fc") || host.startsWith("fd");
  }
  return false;
}
function safeMonitoringUrl(rawUrl) {
  const url = new URL(rawUrl);
  if (!["http:", "https:"].includes(url.protocol)) throw new Error("URL must use HTTP or HTTPS");
  if (url.username || url.password) throw new Error("Monitoring URLs must not contain embedded credentials");
  if (isBlockedMonitoringHost(url.hostname)) throw new Error("Link-local metadata addresses and unspecified addresses are blocked");
  return url;
}
async function getServices() {
  return Promise.all(serviceTargets().map(async service => ({
    ...service,
    ...(await checkUrl(service.url))
  })));
}
let resourcePollRunning = false;
async function pollConfiguredResourceChecks() {
  if (resourcePollRunning) return;
  resourcePollRunning = true;
  try {
    const architectures = database.prepare("SELECT id FROM architectures").all();
    for (const architecture of architectures) {
      const resources = database.prepare(
        "SELECT id,name,monitoring_source FROM ontology_resources WHERE architecture_id=? AND monitoring_source<>''"
      ).all(architecture.id);
      for (const resource of resources) {
        try {
          const target = safeMonitoringUrl(resource.monitoring_source);
          const result = await checkUrl(target.toString());
          const status = result.status === "healthy" ? "healthy" : "failed";
          const now = new Date().toISOString();
          database.prepare(
            "INSERT INTO resource_observations(architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES(?,?,?,?,?,?,?,?)"
          ).run(architecture.id, resource.id, String(result.httpStatus || ""), now, "poll_http_health_check",
            status, result.httpStatus || null, result.responseTimeMs || null);
          database.prepare(
            "UPDATE ontology_resources SET health=?,updated_at=? WHERE id=? AND architecture_id=?"
          ).run(status, now, resource.id, architecture.id);
        } catch (error) {
          const now = new Date().toISOString();
          database.prepare(
            "UPDATE ontology_resources SET health='failed',updated_at=? WHERE id=? AND architecture_id=?"
          ).run(now, resource.id, architecture.id);
          database.prepare(
            "INSERT INTO resource_observations(architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES(?,?,?,?,?,?,?,?)"
          ).run(architecture.id, resource.id, error.message, now, "poll_http_health_check",
            "failed", null, null);
        }
      }
    }
    database.prepare(
      "UPDATE ontology_resources SET health='stale',updated_at=? WHERE monitoring_source<>'' AND health<> 'stale' AND updated_at < ?"
    ).run(new Date().toISOString(), new Date(Date.now() - 5 * 60 * 1000).toISOString());
    broadcastOntology(null);
  } finally {
    resourcePollRunning = false;
  }
}
pollConfiguredResourceChecks().catch(error => console.error(JSON.stringify({ event: "ontology.poll.error", error: error.message })));
setInterval(() => {
  pollConfiguredResourceChecks().catch(error => console.error(JSON.stringify({ event: "ontology.poll.error", error: error.message })));
}, 30000).unref();
function integrationState() {
  return {
    localHost: {
      status: latestMetrics ? "connected" : "checking",
      detail: latestMetrics
        ? `Live OS telemetry from ${latestMetrics.host}; last sample ${latestMetrics.sampledAt}.`
        : "Waiting for the first operating-system sample.",
      checkedAt: latestMetrics?.sampledAt || null
    },
    docker: {
      status: dockerStatus.status,
      detail: dockerStatus.detail,
      checkedAt: dockerStatus.checkedAt,
      containerCount: dockerStatus.containers?.length ?? null,
      info: dockerStatus.info,
      containersError: dockerStatus.containersError
    },
    prometheus: prometheusStatus,
    configuredServiceChecks: configuredServices.length
  };
}

function send(response, status, value, extraHeaders = {}) {
  const headers = {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin"
  };
  if (corsOrigin) {
    headers["Access-Control-Allow-Origin"] = corsOrigin;
    headers.Vary = "Origin";
  }
  response.writeHead(status, { ...headers, ...extraHeaders });
  response.end(JSON.stringify(value));
}
function sessionForRequest(request) {
  const cookie = (request.headers.cookie || "").split(";").map(item => item.trim())
    .find(item => item.startsWith("reshh_session="));
  const token = cookie?.slice("reshh_session=".length);
  if (!token) return null;
  const session = sessions.get(token);
  if (!session) return null;
  if (session.expiresAt <= Date.now()) {
    sessions.delete(token);
    return null;
  }
  return session;
}
function requestOrigin(request) {
  const forwardedProto = trustProxy && request.headers["x-forwarded-proto"]?.split(",")[0].trim();
  const forwardedHost = trustProxy && request.headers["x-forwarded-host"]?.split(",")[0].trim();
  const protocol = forwardedProto || (request.socket.encrypted ? "https" : "http");
  const requestHost = forwardedHost || request.headers.host || "localhost";
  return `${protocol}://${requestHost}`;
}
function clientAddress(request) {
  const forwardedFor = trustProxy && request.headers["x-forwarded-for"]?.split(",")[0].trim();
  return forwardedFor || request.socket.remoteAddress || "unknown";
}
function isAllowedOrigin(request) {
  const origin = request.headers.origin;
  return !origin || origin === requestOrigin(request) || (corsOrigin && origin === corsOrigin);
}
function isLoginRateLimited(address) {
  const failure = loginFailures.get(address);
  if (!failure || failure.resetAt <= Date.now()) {
    loginFailures.delete(address);
    return false;
  }
  return failure.count >= 5;
}
function recordLoginFailure(address) {
  const now = Date.now();
  const failure = loginFailures.get(address);
  if (!failure || failure.resetAt <= now) {
    loginFailures.set(address, { count: 1, resetAt: now + 60000 });
    return;
  }
  failure.count++;
}
function secretMatches(candidate, expected) {
  const candidateHash = crypto.createHash("sha256").update(candidate).digest();
  const expectedHash = crypto.createHash("sha256").update(expected).digest();
  return crypto.timingSafeEqual(candidateHash, expectedHash);
}
async function readJson(request) {
  let body = "";
  for await (const chunk of request) {
    body += chunk;
    if (body.length > 32768) throw Object.assign(new Error("Request body exceeds 32 KB"), { status: 413 });
  }
  try {
    const value = JSON.parse(body);
    if (!value || Array.isArray(value) || typeof value !== "object") throw new Error("Expected a JSON object");
    return value;
  } catch (error) {
    throw Object.assign(new Error(`Invalid JSON body: ${error.message}`), { status: 400 });
  }
}
function persistArchitecture(normalized) {
  const now = new Date().toISOString();
  const id = safeArchitectureId(normalized.name);
  database.exec("BEGIN");
  try {
    database.prepare("UPDATE architectures SET selected=0").run();
    database.prepare(
      "INSERT INTO architectures(id,name,description,definition,selected,created_at,updated_at) VALUES(?,?,?,?,1,?,?)"
    ).run(id, normalized.name, normalized.description, JSON.stringify(normalized), now, now);
    for (const resource of normalized.resources) {
      database.prepare(
        "INSERT INTO ontology_resources(id,architecture_id,name,type,description,health,criticality,properties,monitoring_source,team,ownership,responsibility,notification_destination,escalation_level,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
      ).run(resource.id, id, resource.name, resource.type, resource.description, resource.health,
        resource.criticality, JSON.stringify(resource.properties), resource.monitoring_source,
        resource.team, resource.ownership, resource.responsibility,
        resource.notification_destination, resource.escalation_level, now);
    }
    for (const relationship of normalized.relationships) {
      database.prepare(
        "INSERT INTO ontology_relationships(id,architecture_id,source_id,target_id,type,direction,description,created_at) VALUES(?,?,?,?,?,?,?,?)"
      ).run(relationship.id, id, relationship.source, relationship.target, relationship.type,
        relationship.direction, relationship.description, now);
    }
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
  return architectureById(id);
}
function recordOntologyEvent(architectureId, resourceId, eventType, message, payload = {}) {
  const id = `oev_${crypto.randomBytes(8).toString("hex")}`;
  const now = new Date().toISOString();
  database.prepare(
    "INSERT INTO ontology_events(id,architecture_id,resource_id,event_type,message,payload,created_at) VALUES(?,?,?,?,?,?,?)"
  ).run(id, architectureId, resourceId || null, eventType, message, JSON.stringify(payload), now);
  broadcastOntology(architectureId);
  return id;
}
function impactForResource(architectureId, failedResourceId) {
  const graph = architectureGraph(architectureId);
  const resources = new Map(graph.resources.map(resource => [resource.id, resource]));
  const dependents = new Map();
  for (const relationship of graph.relationships) {
    if (!["dependsOn","hostedOn","partOf","managedBy","ownedBy","communicatesWith","connectsTo","storesDataIn","providesServiceTo"].includes(relationship.type)) continue;
    const source = relationship.source_id;
    const target = relationship.target_id;
    if (relationship.type === "dependsOn" || relationship.type === "hostedOn" || relationship.type === "partOf" ||
        relationship.type === "managedBy" || relationship.type === "ownedBy" || relationship.type === "storesDataIn") {
      if (!dependents.has(target)) dependents.set(target, []);
      dependents.get(target).push({ dependent: source, relationship });
    } else if (relationship.direction === "directed") {
      if (!dependents.has(target)) dependents.set(target, []);
      dependents.get(target).push({ dependent: source, relationship });
    } else {
      for (const [from, to] of [[source,target],[target,source]]) {
        if (!dependents.has(to)) dependents.set(to, []);
        dependents.get(to).push({ dependent: from, relationship });
      }
    }
  }
  const queue = [{ id: failedResourceId, path: [failedResourceId] }];
  const visited = new Set([failedResourceId]);
  const direct = [];
  const indirect = [];
  for (let queueIndex = 0; queueIndex < queue.length; queueIndex++) {
    const current = queue[queueIndex];
    for (const edge of dependents.get(current.id) || []) {
      if (!resources.has(edge.dependent)) continue;
      const path = [...current.path, edge.dependent];
      if (visited.has(edge.dependent)) continue;
      visited.add(edge.dependent);
      const distance = path.length - 1;
      const item = {
        resourceId: edge.dependent,
        resource: resources.get(edge.dependent),
        depth: distance,
        path,
        classification: resources.get(edge.dependent)?.health === "failed"
          ? "confirmed_failure"
          : distance === 1 ? "direct_potential_impact" : "indirect_potential_impact",
        status: resources.get(edge.dependent)?.health === "failed"
          ? "confirmed_failure"
          : "potential_impact",
        reason: `${edge.relationship.type} relationship means ${edge.dependent} depends on ${edge.relationship.target_id}; the failed resource propagated through ${edge.relationship.source_id} -> ${edge.relationship.target_id}.`
      };
      if (distance === 1) direct.push(item); else indirect.push(item);
      queue.push({ id: edge.dependent, path });
    }
  }
  const affected = [...direct, ...indirect];
  const teams = [...new Set(affected.map(item => item.resource.team).filter(Boolean))];
  const upstream = [];
  const upstreamVisited = new Set([failedResourceId]);
  const upstreamQueue = [{ id: failedResourceId, path: [failedResourceId] }];
  for (let queueIndex = 0; queueIndex < upstreamQueue.length; queueIndex++) {
    const current = upstreamQueue[queueIndex];
    for (const relationship of graph.relationships) {
      let candidate = null;
      if (relationship.target_id === current.id) candidate = relationship.source_id;
      else if (relationship.source_id === current.id && relationship.direction === "undirected") candidate = relationship.target_id;
      if (!candidate || !resources.has(candidate) || upstreamVisited.has(candidate)) continue;
      upstreamVisited.add(candidate);
      const path = [...current.path.slice().reverse(), candidate].reverse();
      upstream.push({
        resourceId: candidate,
        resource: resources.get(candidate),
        path,
        reason: `${relationship.type} relationship places ${candidate} upstream of ${failedResourceId}.`
      });
      upstreamQueue.push({ id: candidate, path: [...current.path, candidate] });
    }
  }
  return {
    failedResourceId,
    failedResource: resources.get(failedResourceId) || null,
    direct, indirect, upstream, affected,
    affectedTeams: teams,
    explanation: affected.length
      ? `BFS followed ${graph.relationships.length} semantic relationships outward from the failed resource.`
      : "No downstream dependents were found for the failed resource.",
    generatedAt: new Date().toISOString()
  };
}
function diagnoseResource(architectureId, failedResourceId) {
  const graph = architectureGraph(architectureId);
  const failed = graph.resources.find(resource => resource.id === failedResourceId);
  if (!failed) return { conclusion: "Inconclusive: the selected resource is not in this architecture.", hypotheses: [] };
  const observations = database.prepare(
    "SELECT * FROM resource_observations WHERE architecture_id=? AND resource_id=? ORDER BY observed_at DESC LIMIT 20"
  ).all(architectureId, failedResourceId);
  const impact = impactForResource(architectureId, failedResourceId);
  const hypotheses = [];
  const failedObservations = observations.filter(row => row.status === "failed" || row.status === "unavailable");
  if (failedObservations.length) {
    hypotheses.push({
      rank: 1, cause: "Measured resource unavailability",
      score: Math.min(100, 55 + failedObservations.length * 10),
      classification: "confirmed_evidence",
      evidence: failedObservations.map(row => ({
        observedAt: row.observed_at, source: row.source, status: row.status,
        httpStatus: row.http_status, responseTimeMs: row.response_time_ms
      })),
      explanation: `${failedObservations.length} recent observation(s) report failure or unavailability.`
    });
  }
  if (failed.criticality === "critical") {
    hypotheses.push({
      rank: hypotheses.length + 1, cause: "Critical resource degradation",
      score: 35,
      evidence: [{ criticality: failed.criticality }],
      explanation: "The resource is designated critical, increasing operational urgency but not proving a cause."
    });
  }
  if (impact.direct.length) {
    hypotheses.push({
      rank: hypotheses.length + 1, cause: "Upstream dependency failure",
      score: 20,
      evidence: impact.direct.map(item => ({ resourceId: item.resourceId, path: item.path, relationship: "dependency propagation" })),
      explanation: "The failed resource has direct dependent components; this identifies impact, not a confirmed upstream cause."
    });
  }
  hypotheses.sort((a, b) => b.score - a.score).forEach((item, index) => { item.rank = index + 1; });
  return {
    conclusion: hypotheses.length
      ? (failedObservations.length
        ? "Most likely confirmed evidence: recent measured failure observations support resource unavailability, while BFS impact remains a separate propagation result."
        : "Likely root-cause hypothesis only: no direct failure observation confirms the cause.")
      : "Inconclusive diagnosis: insufficient measured evidence exists for this resource.",
    classification: failedObservations.length ? "confirmed_evidence" : hypotheses.length ? "likely_hypothesis" : "inconclusive",
    hypotheses
  };
}
function responsibilityForArchitecture(architectureId, failedResourceId = "") {
  const graph = architectureGraph(architectureId);
  const teams = new Map();
  for (const resource of graph.resources) {
    const teamName = resource.team?.trim() || "Unassigned";
    if (!teams.has(teamName)) teams.set(teamName, { team: teamName, resources: [], failed: [], affected: [] });
    teams.get(teamName).resources.push(resource);
    if (resource.health === "failed") teams.get(teamName).failed.push(resource);
  }
  let impact = null;
  if (failedResourceId) {
    impact = impactForResource(architectureId, failedResourceId);
    for (const item of impact.affected) {
      const teamName = item.resource.team?.trim() || "Unassigned";
      if (!teams.has(teamName)) teams.set(teamName, { team: teamName, resources: [], failed: [], affected: [] });
      teams.get(teamName).affected.push(item);
    }
  }
  return {
    teams: [...teams.values()].map(group => ({
      ...group,
      affectedCount: group.affected.length,
      failedCount: group.failed.length,
      resourceCount: group.resources.length
    })),
    failedResourceId: failedResourceId || null,
    impact
  };
}

const ontologySseClients = new Set();
function broadcastOntology(architectureId) {
  const payload = `data: ${JSON.stringify({ architectureId, updatedAt: new Date().toISOString() })}\n\n`;
  for (const client of ontologySseClients) {
    try { client.write(payload); } catch { ontologySseClients.delete(client); }
  }
}
function addTimeline(incident, type, message) {
  return [...incident.timeline, { at: new Date().toISOString(), type, message }];
}

function pipelineLifecycle(pipeline, now = new Date()) {
  if (pipeline.expiry_date && new Date(`${pipeline.expiry_date}T23:59:59.999Z`) < now) return "expired";
  return pipeline.lifecycle_status === "used" ? "used" : "in_use";
}

function pipelineRow(row) {
  if (!row) return null;
  return { ...row, lifecycle: pipelineLifecycle(row) };
}

function githubConfiguration() {
  const ownerSetting = database.prepare("SELECT value FROM app_settings WHERE key=?").get("githubOwner");
  const repoSetting = database.prepare("SELECT value FROM app_settings WHERE key=?").get("githubRepository");
  const envRepository = (process.env.GITHUB_REPOSITORY || process.env.GITHUB_REPO || "").trim();
  const slashParts = envRepository.includes("/") ? envRepository.split("/") : [];
  const owner = (process.env.GITHUB_OWNER || (slashParts.length === 2 ? slashParts[0] : "") || ownerSetting?.value || "").trim();
  const repository = (slashParts.length === 2 ? slashParts[1] : envRepository || repoSetting?.value || "").trim();
  const tokenConfigured = Boolean(process.env.GITHUB_TOKEN || process.env.GH_TOKEN);
  return { owner, repository, tokenConfigured, configured: Boolean(owner && repository && tokenConfigured) };
}

let githubSyncRunning = false;
async function githubRequest(urlPath) {
  const config = githubConfiguration();
  if (!config.owner || !config.repository) throw new Error("GitHub owner and repository are not configured");
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (!token) throw new Error("GITHUB_TOKEN is not configured");
  const response = await fetch(`https://api.github.com${urlPath}`, {
    headers: {
      Accept: "application/vnd.github+json",
      Authorization: `Bearer ${token}`,
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "Reshh-Observability"
    },
    signal: AbortSignal.timeout(10000)
  });
  if (!response.ok) {
    const detail = await response.text().catch(() => "");
    throw new Error(`GitHub API returned HTTP ${response.status}${detail ? `: ${detail.slice(0, 300)}` : ""}`);
  }
  return response.json();
}

async function syncGitHubActions() {
  if (githubSyncRunning) return { synchronized: false, reason: "sync_already_running" };
  githubSyncRunning = true;
  try {
    const config = githubConfiguration();
    if (!config.owner || !config.repository) return { synchronized: false, reason: "not_configured" };
    if (!config.tokenConfigured) return { synchronized: false, reason: "token_missing" };
    const workflowsPayload = await githubRequest(`/repos/${encodeURIComponent(config.owner)}/${encodeURIComponent(config.repository)}/actions/workflows?per_page=100`);
    const workflows = workflowsPayload.workflows || [];
    let runCount = 0;
    const now = new Date().toISOString();
    for (const workflow of workflows) {
      const runsPayload = await githubRequest(`/repos/${encodeURIComponent(config.owner)}/${encodeURIComponent(config.repository)}/actions/workflows/${workflow.id}/runs?per_page=50`);
      for (const run of runsPayload.workflow_runs || []) {
        const started = run.run_started_at || run.created_at || null;
        const completed = run.updated_at && run.status === "completed" ? run.updated_at : null;
        let duration = null;
        if (started && completed) {
          const seconds = Math.round((Date.parse(completed) - Date.parse(started)) / 1000);
          duration = Number.isFinite(seconds) && seconds >= 0 ? seconds : null;
        }
        database.prepare(`
          INSERT INTO github_workflow_runs(
            id,workflow_id,workflow_name,repository,run_number,status,conclusion,branch,commit_sha,commit_message,
            event,started_at,completed_at,duration_seconds,html_url,synchronized_at
          ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(id) DO UPDATE SET
            workflow_id=excluded.workflow_id,workflow_name=excluded.workflow_name,repository=excluded.repository,
            run_number=excluded.run_number,status=excluded.status,conclusion=excluded.conclusion,
            branch=excluded.branch,commit_sha=excluded.commit_sha,commit_message=excluded.commit_message,
            event=excluded.event,started_at=excluded.started_at,completed_at=excluded.completed_at,
            duration_seconds=excluded.duration_seconds,html_url=excluded.html_url,synchronized_at=excluded.synchronized_at
        `).run(
          run.id, workflow.id, workflow.name, `${config.owner}/${config.repository}`, run.run_number,
          run.status, run.conclusion || null, run.head_branch || null, run.head_sha || null,
          run.head_commit?.message || null, run.event || null, started, completed, duration,
          run.html_url || null, now
        );
        runCount++;
      }
    }

    syncGitHubActions().catch(error => console.error(JSON.stringify({ event: "github.sync.error", error: error.message })));
    setInterval(() => {
      syncGitHubActions().catch(error => console.error(JSON.stringify({ event: "github.sync.error", error: error.message })));
    }, 60000).unref();
    database.prepare(
      "INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at"
    ).run("githubLastSync", now, now);
    recordEvent("github.synchronized", "info", `Synchronized ${runCount} GitHub Actions runs`, "github", {
      repository: `${config.owner}/${config.repository}`,
      workflowCount: workflows.length,
      runCount
    });
    return { synchronized: true, repository: `${config.owner}/${config.repository}`, workflowCount: workflows.length, runCount };
  } catch (error) {
    recordEvent("github.sync_failed", "critical", "GitHub Actions synchronization failed", "github", { error: error.message });
    throw error;
  } finally {
    githubSyncRunning = false;
  }
}

function recordEvent(eventType, severity, message, source, payload = {}) {
  const id = crypto.randomUUID();
  const now = new Date().toISOString();
  database.prepare(
    "INSERT INTO event_history(id,event_type,severity,message,source,payload,created_at) VALUES(?,?,?,?,?,?,?)"
  ).run(id, eventType, severity, message, source, JSON.stringify(payload), now);
  return { id, event_type: eventType, severity, message, source, payload, created_at: now };
}

function purgeExpiredHistory() {
  const setting = database.prepare("SELECT value FROM app_settings WHERE key=?").get("retentionDays");
  const retentionDays = setting ? Number(setting.value) : 30;
  if (!Number.isInteger(retentionDays) || retentionDays < 1 || retentionDays > 3650) {
    throw new Error("Stored retentionDays setting is invalid");
  }
  const cutoff = new Date(Date.now() - retentionDays * 86400000).toISOString();
  database.exec("BEGIN IMMEDIATE");
  try {
    const removed = [
      database.prepare("DELETE FROM samples WHERE sampled_at < ?").run(cutoff).changes,
      database.prepare("DELETE FROM resource_observations WHERE observed_at < ?").run(cutoff).changes,
      database.prepare("DELETE FROM event_history WHERE created_at < ?").run(cutoff).changes,
      database.prepare("DELETE FROM ontology_events WHERE created_at < ?").run(cutoff).changes
    ].reduce((sum, count) => sum + count, 0);
    database.exec("COMMIT");
    return { retentionDays, removed };
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
}

async function route(request, response) {
  if (request.method === "OPTIONS") {
    if (!isAllowedOrigin(request)) return send(response, 403, { error: "Origin is not allowed" });
    const headers = corsOrigin && request.headers.origin === corsOrigin
      ? {
        "Access-Control-Allow-Origin": corsOrigin,
        "Access-Control-Allow-Methods": "GET,POST,PATCH,DELETE,OPTIONS",
        "Access-Control-Allow-Headers": "Content-Type",
        Vary: "Origin"
      }
      : {};
    response.writeHead(204, headers);
    return response.end();
  }
  const url = new URL(request.url, `http://${request.headers.host || "localhost"}`);
  const pathname = url.pathname;
  if (request.method === "GET" && pathname === "/api/health") {
    const health = {
      status: "healthy",
      checkedAt: new Date().toISOString(),
      database: database.prepare("SELECT 1 AS ok").get().ok === 1 ? "connected" : "unavailable"
    };
    if (authenticationEnabled) health.authenticationRequired = true;
    else {
      health.uptimeSeconds = Math.floor((Date.now() - startedAt) / 1000);
      health.integrations = integrationState();
    }
    return send(response, 200, health);
  }
  if (request.method === "GET" && pathname === "/api/auth/session") {
    const session = sessionForRequest(request);
    return send(response, 200, {
      required: authenticationEnabled,
      authenticated: !authenticationEnabled || Boolean(session),
      username: session?.username || null
    });
  }
  if (request.method === "POST" && pathname === "/api/auth/login") {
    if (!authenticationEnabled) return send(response, 400, { error: "Authentication is not enabled" });
    if (!isAllowedOrigin(request)) return send(response, 403, { error: "Origin is not allowed" });
    const address = clientAddress(request);
    if (isLoginRateLimited(address)) return send(response, 429, { error: "Too many sign-in attempts. Try again in one minute." });
    const body = await readJson(request);
    const username = typeof body.username === "string" ? body.username : "";
    const password = typeof body.password === "string" ? body.password : "";
    const valid = username.length <= 128 && password.length <= 1024 &&
      secretMatches(username, authUsername) && secretMatches(password, authPassword);
    if (!valid) {
      recordLoginFailure(address);
      return send(response, 401, { error: "Invalid username or password" });
    }
    loginFailures.delete(address);
    const token = crypto.randomBytes(32).toString("base64url");
    const expiresAt = Date.now() + 8 * 60 * 60 * 1000;
    sessions.set(token, { username: authUsername, expiresAt });
    const cookie = `reshh_session=${token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800${remoteBind ? "; Secure" : ""}`;
    return send(response, 200, { authenticated: true, username: authUsername }, { "Set-Cookie": cookie });
  }
  if (request.method === "POST" && pathname === "/api/auth/logout") {
    if (!isAllowedOrigin(request)) return send(response, 403, { error: "Origin is not allowed" });
    const session = sessionForRequest(request);
    if (session) {
      for (const [token, candidate] of sessions) {
        if (candidate === session) sessions.delete(token);
      }
    }
    return send(response, 200, { authenticated: false }, {
      "Set-Cookie": "reshh_session=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0"
    });
  }
  const session = sessionForRequest(request);
  if (authenticationEnabled && !session) {
    return send(response, 401, { error: "Authentication required" });
  }
  if (["POST", "PATCH"].includes(request.method) && !isAllowedOrigin(request)) {
    return send(response, 403, { error: "Origin is not allowed" });
  }
  if (request.method === "GET" && pathname === "/api/metrics") {
    const limit = Math.max(1, Math.min(300, Number(url.searchParams.get("limit")) || 60));
    const rows = database.prepare("SELECT * FROM samples ORDER BY id DESC LIMIT ?").all(limit).reverse();
    return send(response, 200, {
      current: latestMetrics,
      samples: rows,
      source: "local operating system telemetry (Node.js os APIs; process RSS from node:process)",
      samplingIntervalSeconds: configuredMonitoringInterval(),
      alerting: alertingConfiguration(),
      prometheus: prometheusStatus
    });
  }
  if (request.method === "GET" && pathname === "/api/services") {
    return send(response, 200, { services: await getServices(), integrations: integrationState() });
  }
  if (request.method === "GET" && pathname === "/api/pipelines/github/status") {
    const config = githubConfiguration();
    const lastSync = database.prepare("SELECT value FROM app_settings WHERE key=?").get("githubLastSync")?.value || null;
    const runs = database.prepare(
      "SELECT * FROM github_workflow_runs ORDER BY started_at DESC LIMIT 100"
    ).all();
    return send(response, 200, {
      configured: config.configured,
      owner: config.owner,
      repository: config.repository,
      tokenConfigured: config.tokenConfigured,
      lastSync,
      runs
    });
  }
  if (request.method === "POST" && pathname === "/api/pipelines/github/config") {
    const body = await readJson(request);
    const owner = typeof body.owner === "string" ? body.owner.trim().replace(/^@/, "").slice(0, 100) : "";
    const repository = typeof body.repository === "string" ? body.repository.trim().replace(/\.git$/, "").split("/").pop().slice(0, 100) : "";
    if (!/^[A-Za-z0-9_.-]+$/.test(owner) || !/^[A-Za-z0-9_.-]+$/.test(repository)) {
      return send(response, 400, { error: "owner and repository must be valid GitHub identifiers" });
    }
    const now = new Date().toISOString();
    for (const [key, value] of [["githubOwner", owner], ["githubRepository", repository]]) {
      database.prepare(
        "INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at"
      ).run(key, value, now);
    }
    recordEvent("github.configured", "info", `GitHub repository configured as ${owner}/${repository}`, "github", { owner, repository });
    return send(response, 200, { owner, repository, tokenConfigured: githubConfiguration().tokenConfigured });
  }
  if (request.method === "POST" && pathname === "/api/pipelines/github/sync") {
    try {
      return send(response, 200, await syncGitHubActions());
    } catch (error) {
      return send(response, 502, { error: error.message });
    }
  }
  if (request.method === "GET" && pathname === "/api/pipelines") {
    const search = (url.searchParams.get("search") || "").trim().toLowerCase();
    const provider = (url.searchParams.get("provider") || "").trim();
    const lifecycle = (url.searchParams.get("lifecycle") || "").trim();
    let rows = database.prepare("SELECT * FROM pipelines ORDER BY updated_at DESC").all();
    rows = rows.map(row => pipelineRow(row));
    if (search) rows = rows.filter(row =>
      [row.name, row.provider, row.repository, row.project].some(value => String(value || "").toLowerCase().includes(search))
    );
    if (provider) rows = rows.filter(row => row.provider === provider);
    if (lifecycle) rows = rows.filter(row => row.lifecycle === lifecycle);
    return send(response, 200, { pipelines: rows });
  }
  if (request.method === "POST" && pathname === "/api/pipelines") {
    const body = await readJson(request);
    const name = typeof body.name === "string" ? body.name.trim() : "";
    const provider = typeof body.provider === "string" ? body.provider.trim() : "";
    const providers = ["GitHub Actions", "Jenkins", "GitLab CI/CD", "Azure DevOps", "CircleCI", "Bitbucket Pipelines", "Other"];
    if (!name || name.length > 200) return send(response, 400, { error: "name is required and must be at most 200 characters" });
    if (!providers.includes(provider)) return send(response, 400, { error: "provider is invalid" });
    const lifecycleStatus = body.lifecycleStatus === "used" ? "used" : "in_use";
    const dateFields = {};
    for (const [key, column] of [["createdDate", "created_date"], ["lastUsedDate", "last_used_date"], ["expiryDate", "expiry_date"]]) {
      const value = typeof body[key] === "string" ? body[key].trim() : "";
      if (value && !/^\d{4}-\d{2}-\d{2}$/.test(value)) return send(response, 400, { error: `${key} must use YYYY-MM-DD` });
      dateFields[column] = value || null;
    }
    const id = crypto.randomUUID();
    const now = new Date().toISOString();
    database.prepare(
      "INSERT INTO pipelines(id,name,provider,repository,project,lifecycle_status,created_date,last_used_date,expiry_date,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
    ).run(id, name, provider, typeof body.repository === "string" ? body.repository.trim().slice(0, 500) : "",
      typeof body.project === "string" ? body.project.trim().slice(0, 500) : "", lifecycleStatus,
      dateFields.created_date, dateFields.last_used_date, dateFields.expiry_date, now, now);
    const pipeline = pipelineRow(database.prepare("SELECT * FROM pipelines WHERE id=?").get(id));
    recordEvent("pipeline.created", "info", `Pipeline '${name}' created`, "pipeline_inventory", { id, provider, lifecycle: pipeline.lifecycle });
    return send(response, 201, { pipeline });
  }
  const pipelineMatch = pathname.match(/^\/api\/pipelines\/([^/]+)$/);
  if (pipelineMatch) {
    const id = decodeURIComponent(pipelineMatch[1]);
    const existing = database.prepare("SELECT * FROM pipelines WHERE id=?").get(id);
    if (!existing) return send(response, 404, { error: "Pipeline not found" });
    if (request.method === "DELETE") {
      database.prepare("DELETE FROM pipelines WHERE id=?").run(id);
      recordEvent("pipeline.deleted", "warning", `Pipeline '${existing.name}' deleted`, "pipeline_inventory", { id, provider: existing.provider });
      return send(response, 200, { deleted: true, id });
    }
    if (request.method !== "PATCH") return send(response, 405, { error: "Method not allowed" });
    const body = await readJson(request);
    const name = typeof body.name === "string" ? body.name.trim() : existing.name;
    const provider = typeof body.provider === "string" ? body.provider.trim() : existing.provider;
    const providers = ["GitHub Actions", "Jenkins", "GitLab CI/CD", "Azure DevOps", "CircleCI", "Bitbucket Pipelines", "Other"];
    if (!name || name.length > 200) return send(response, 400, { error: "name is required and must be at most 200 characters" });
    if (!providers.includes(provider)) return send(response, 400, { error: "provider is invalid" });
    const repository = typeof body.repository === "string" ? body.repository.trim().slice(0, 500) : existing.repository;
    const project = typeof body.project === "string" ? body.project.trim().slice(0, 500) : existing.project;
    const lifecycleStatus = body.lifecycleStatus === "used" ? "used" : body.lifecycleStatus === "in_use" ? "in_use" : existing.lifecycle_status;
    const dateFields = {};
    for (const [key, column] of [["createdDate", "created_date"], ["lastUsedDate", "last_used_date"], ["expiryDate", "expiry_date"]]) {
      const value = typeof body[key] === "string" ? body[key].trim() : existing[column];
      if (value && !/^\d{4}-\d{2}-\d{2}$/.test(value)) return send(response, 400, { error: `${key} must use YYYY-MM-DD` });
      dateFields[column] = value || null;
    }
    const now = new Date().toISOString();
    database.prepare(
      "UPDATE pipelines SET name=?,provider=?,repository=?,project=?,lifecycle_status=?,created_date=?,last_used_date=?,expiry_date=?,updated_at=? WHERE id=?"
    ).run(name, provider, repository, project, lifecycleStatus, dateFields.created_date, dateFields.last_used_date, dateFields.expiry_date, now, id);
    const pipeline = pipelineRow(database.prepare("SELECT * FROM pipelines WHERE id=?").get(id));
    recordEvent("pipeline.updated", "info", `Pipeline '${name}' updated`, "pipeline_inventory", { id, provider, lifecycle: pipeline.lifecycle });
    return send(response, 200, { pipeline });
  }
  if (request.method === "GET" && pathname === "/api/events") {
    const limit = Math.max(1, Math.min(500, Number(url.searchParams.get("limit")) || 100));
    const search = (url.searchParams.get("search") || "").trim().toLowerCase();
    const systemRows = search
      ? database.prepare("SELECT * FROM event_history WHERE instr(lower(event_type),?)>0 OR instr(lower(message),?)>0 OR instr(lower(source),?)>0 ORDER BY created_at DESC LIMIT ?").all(search, search, search, limit)
      : database.prepare("SELECT * FROM event_history ORDER BY created_at DESC LIMIT ?").all(limit);
    const ontologyRows = search
      ? database.prepare("SELECT id,event_type,message,payload,created_at FROM ontology_events WHERE instr(lower(event_type),?)>0 OR instr(lower(message),?)>0 ORDER BY created_at DESC LIMIT ?").all(search, search, limit)
      : database.prepare("SELECT id,event_type,message,payload,created_at FROM ontology_events ORDER BY created_at DESC LIMIT ?").all(limit);
    const events = [
      ...systemRows.map(row => ({ ...row, payload: JSON.parse(row.payload || "{}") })),
      ...ontologyRows.map(row => ({
        ...row,
        severity: "info",
        source: "ontology",
        payload: JSON.parse(row.payload || "{}")
      }))
    ].sort((a, b) => b.created_at.localeCompare(a.created_at)).slice(0, limit);
    return send(response, 200, { events });
  }
  if (request.method === "GET" && pathname === "/api/containers") {
    return send(response, 200, {
      integration: integrationState().docker,
      info: dockerStatus.info || null,
      containers: dockerStatus.containers || [],
      containersError: dockerStatus.containersError || null,
      checkedAt: dockerStatus.checkedAt || null
    });
  }
  if (request.method === "GET" && pathname === "/api/dashboard") {
    const selected = selectedArchitectureRow();
    const incidents = allIncidents(selected?.id || "");
    const metrics = latestMetrics;
    const githubRuns = database.prepare(
      "SELECT status, conclusion FROM github_workflow_runs"
    ).all();
    const pipelineSummary = {
      totalRuns: githubRuns.length,
      running: githubRuns.filter(run => run.status === "queued" || run.status === "in_progress").length,
      successful: githubRuns.filter(run => run.status === "completed" && run.conclusion === "success").length,
      failed: githubRuns.filter(run => run.status === "completed" && run.conclusion === "failure").length
    };
    return send(response, 200, {
      generatedAt: new Date().toISOString(),
      runtimeScope: remoteBind ? "Network-bound · authentication required" : "Loopback-only · local machine",
      metrics,
      services: await getServices(),
      integrations: integrationState(),
      alerting: alertingConfiguration(),
      pipelineSummary,
      incidents: {
        total: incidents.length,
        open: incidents.filter(item => item.status !== "resolved").length,
        critical: incidents.filter(item => item.severity === "critical" && item.status !== "resolved").length,
        recent: incidents.slice(0, 5)
      }
    });
  }
  if (request.method === "GET" && pathname === "/api/architectures") {
    const rows = database.prepare("SELECT id,name,description,selected,created_at,updated_at FROM architectures ORDER BY updated_at DESC").all();
    return send(response, 200, { architectures: rows, selectedId: selectedArchitectureRow()?.id || null });
  }
  if (request.method === "POST" && pathname === "/api/architectures") {
    const body = await readJson(request);
    const normalized = normalizeArchitecturePayload(body);
    const row = persistArchitecture(normalized);
    recordOntologyEvent(row.id, null, "architecture.imported",
      `Imported architecture '${normalized.name}' with ${normalized.resources.length} resources and ${normalized.relationships.length} relationships.`,
      { resourceCount: normalized.resources.length, relationshipCount: normalized.relationships.length });
    return send(response, 201, {
      architecture: row,
      graph: architectureGraph(row.id)
    });
  }
  const architectureMatch = pathname.match(/^\/api\/architectures\/([^/]+)$/);
  if (architectureMatch) {
    const id = decodeURIComponent(architectureMatch[1]);
    const architecture = architectureById(id);
    if (!architecture) return send(response, 404, { error: "Architecture not found" });
    if (request.method === "GET") {
      return send(response, 200, { architecture, graph: architectureGraph(id) });
    }
    if (request.method === "PATCH") {
      const body = await readJson(request);
      if (body.selected !== true) return send(response, 400, { error: "selected must be true" });
      database.prepare("UPDATE architectures SET selected=0").run();
      database.prepare("UPDATE architectures SET selected=1,updated_at=? WHERE id=?").run(new Date().toISOString(), id);
      recordOntologyEvent(id, null, "architecture.selected", `Selected architecture '${architecture.name}'.`);
      return send(response, 200, { architecture: architectureById(id), graph: architectureGraph(id) });
    }
    if (request.method === "DELETE") {
      database.prepare("DELETE FROM architectures WHERE id=?").run(id);
      return send(response, 200, { deleted: id });
    }
  }
  if (request.method === "GET" && pathname === "/api/ontology/graph") {
    const requestedId = url.searchParams.get("architectureId");
    const architecture = requestedId ? architectureById(requestedId) : selectedArchitectureRow();
    if (!architecture) return send(response, 200, { architecture: null, resources: [], relationships: [] });
    return send(response, 200, { architecture, ...architectureGraph(architecture.id) });
  }
  if (request.method === "GET" && pathname === "/api/ontology/responsibility") {
    const requestedId = url.searchParams.get("architectureId");
    const architecture = requestedId ? architectureById(requestedId) : selectedArchitectureRow();
    if (!architecture) return send(response, 200, { teams: [], failedResourceId: null, impact: null });
    return send(response, 200, responsibilityForArchitecture(
      architecture.id,
      typeof url.searchParams.get("resourceId") === "string" ? url.searchParams.get("resourceId") : ""
    ));
  }
  if (request.method === "GET" && pathname === "/api/connectors") {
    const rows = database.prepare("SELECT * FROM connector_configs ORDER BY name").all();
    const now = Date.now();
    const connectors = rows.map(row => {
      let status = row.enabled ? "connected" : "not_configured";
      let detail = row.enabled ? "Connector polling is enabled." : "Connector is not enabled.";
      let lastSuccessAt = row.last_success_at;
      if (row.type === "local_os") {
        status = latestMetrics ? "connected" : "checking";
        detail = latestMetrics
          ? `Local OS sample available at ${latestMetrics.sampledAt}.`
          : "Waiting for the first local OS sample.";
        lastSuccessAt = latestMetrics?.sampledAt || null;
      } else if (row.type === "prometheus") {
        status = prometheusStatus.status;
        detail = prometheusStatus.detail;
        lastSuccessAt = prometheusStatus.checkedAt || null;
      } else if (row.type === "docker") {
        status = dockerStatus.status;
        detail = dockerStatus.detail;
        lastSuccessAt = dockerStatus.checkedAt || null;
      } else if (row.type === "http") {
        const sourceCount = database.prepare(
          "SELECT COUNT(*) AS count FROM ontology_resources WHERE monitoring_source<>''"
        ).get().count;
        status = !row.enabled
          ? "not_configured"
          : sourceCount > 0
            ? "connected"
            : "not_configured";
        detail = sourceCount > 0
          ? `${sourceCount} configured resource monitoringSource endpoints are polled every 30 seconds.`
          : "No architecture resource has a monitoringSource endpoint.";
        lastSuccessAt = row.last_success_at;
      }
      const stale = lastSuccessAt && now - Date.parse(lastSuccessAt) > row.polling_interval_seconds * 5 * 1000;
      if (stale && ["connected","checking"].includes(status)) status = "stale";
      return {
        id: row.id,
        name: row.name,
        type: row.type,
        enabled: Boolean(row.enabled),
        pollingIntervalSeconds: row.polling_interval_seconds,
        status,
        detail,
        lastSuccessAt,
        lastError: row.last_error || null,
        configuration: row.configuration === "{}" ? {} : JSON.parse(row.configuration)
      };
    });
    return send(response, 200, { connectors });
  }
  if (request.method === "PATCH" && pathname === "/api/connectors") {
    const body = await readJson(request);
    if (typeof body.id !== "string") return send(response, 400, { error: "Connector id is required" });
    const row = database.prepare("SELECT * FROM connector_configs WHERE id=?").get(body.id);
    if (!row) return send(response, 404, { error: "Connector not found" });
    if (body.enabled !== undefined && typeof body.enabled !== "boolean") return send(response, 400, { error: "enabled must be boolean" });
    const interval = body.pollingIntervalSeconds === undefined
      ? row.polling_interval_seconds
      : Number(body.pollingIntervalSeconds);
    if (!Number.isInteger(interval) || interval < 5 || interval > 3600) return send(response, 400, { error: "pollingIntervalSeconds must be an integer from 5 to 3600" });
    const configuration = body.configuration && typeof body.configuration === "object"
      ? JSON.stringify(body.configuration)
      : row.configuration;
    database.prepare(
      "UPDATE connector_configs SET enabled=?,polling_interval_seconds=?,configuration=?,updated_at=? WHERE id=?"
    ).run(body.enabled === undefined ? row.enabled : body.enabled ? 1 : 0, interval, configuration, new Date().toISOString(), body.id);
    return send(response, 200, { connector: database.prepare("SELECT * FROM connector_configs WHERE id=?").get(body.id) });
  }
  if (request.method === "POST" && pathname === "/api/ontology/resources") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const id = typeof body.id === "string" ? body.id.trim() : "";
    const name = typeof body.name === "string" ? body.name.trim() : "";
    if (!id || id.length > 128 || !name || name.length > 200) return send(response, 400, { error: "id and name are required; id/name must be at most 128/200 characters" });
    const resourceCount = database.prepare("SELECT COUNT(*) AS count FROM ontology_resources WHERE architecture_id=?").get(architecture.id).count;
    if (resourceCount >= 1000) return send(response, 409, { error: "An architecture cannot contain more than 1000 resources" });
    if (database.prepare("SELECT 1 FROM ontology_resources WHERE id=? AND architecture_id=?").get(id, architecture.id)) {
      return send(response, 409, { error: "A resource with this id already exists in the architecture" });
    }
    const now = new Date().toISOString();
    database.prepare(
      "INSERT INTO ontology_resources(id,architecture_id,name,type,description,health,criticality,properties,monitoring_source,team,ownership,responsibility,notification_destination,escalation_level,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)"
    ).run(id, architecture.id, name, typeof body.type === "string" ? body.type.slice(0,100) : "Service",
      typeof body.description === "string" ? body.description.slice(0,4000) : "",
      ["healthy","failed","potential","unknown","stale"].includes(body.health) ? body.health : "unknown",
      ["low","medium","high","critical"].includes(body.criticality) ? body.criticality : "medium",
      JSON.stringify(body.properties && typeof body.properties === "object" ? body.properties : {}),
      typeof body.monitoringSource === "string" ? body.monitoringSource.slice(0,500) : "",
      typeof body.team === "string" ? body.team.slice(0,200) : "", typeof body.ownership === "string" ? body.ownership.slice(0,200) : "",
      typeof body.responsibility === "string" ? body.responsibility.slice(0,200) : "",
      typeof body.notificationDestination === "string" ? body.notificationDestination.slice(0,500) : "",
      typeof body.escalationLevel === "string" ? body.escalationLevel.slice(0,50) : "standard", now);
    recordOntologyEvent(architecture.id, id, "resource.created", `Created resource '${name}'.`, { type: body.type });
    return send(response, 201, { resource: architectureResources(architecture.id).find(resource => resource.id === id) });
  }
  const resourceMatch = pathname.match(/^\/api\/ontology\/resources\/([^/]+)$/);
  if (resourceMatch) {
    const id = decodeURIComponent(resourceMatch[1]);
    const architecture = selectedArchitectureRow();
    if (!architecture) return send(response, 404, { error: "No architecture selected" });
    const existing = database.prepare("SELECT * FROM ontology_resources WHERE id=? AND architecture_id=?").get(id, architecture.id);
    if (!existing) return send(response, 404, { error: "Resource not found in the selected architecture" });
    if (request.method === "DELETE") {
      database.prepare("DELETE FROM ontology_resources WHERE id=? AND architecture_id=?").run(id, architecture.id);
      recordOntologyEvent(architecture.id, id, "resource.deleted", `Deleted resource '${existing.name}'.`);
      return send(response, 200, { deleted: id });
    }
    if (request.method === "PATCH") {
      const body = await readJson(request);
      const name = typeof body.name === "string" ? body.name.trim() : existing.name;
      if (!name || name.length > 200) return send(response, 400, { error: "name must be 1-200 characters" });
      const now = new Date().toISOString();
      database.prepare(
        "UPDATE ontology_resources SET name=?,type=?,description=?,health=?,criticality=?,properties=?,monitoring_source=?,team=?,ownership=?,responsibility=?,notification_destination=?,escalation_level=?,updated_at=? WHERE id=? AND architecture_id=?"
      ).run(name, typeof body.type === "string" ? body.type.slice(0,100) : existing.type,
        typeof body.description === "string" ? body.description.slice(0,4000) : existing.description,
        ["healthy","failed","potential","unknown","stale"].includes(body.health) ? body.health : existing.health,
        ["low","medium","high","critical"].includes(body.criticality) ? body.criticality : existing.criticality,
        JSON.stringify(body.properties && typeof body.properties === "object" ? body.properties : JSON.parse(existing.properties || "{}")),
        typeof body.monitoringSource === "string" ? body.monitoringSource.slice(0,500) : existing.monitoring_source,
        typeof body.team === "string" ? body.team.slice(0,200) : existing.team,
        typeof body.ownership === "string" ? body.ownership.slice(0,200) : existing.ownership,
        typeof body.responsibility === "string" ? body.responsibility.slice(0,200) : existing.responsibility,
        typeof body.notificationDestination === "string" ? body.notificationDestination.slice(0,500) : existing.notification_destination,
        typeof body.escalationLevel === "string" ? body.escalationLevel.slice(0,50) : existing.escalation_level,
        now, id, architecture.id);
      recordOntologyEvent(architecture.id, id, "resource.updated", `Updated resource '${name}'.`, { health: body.health });
      return send(response, 200, { resource: architectureResources(architecture.id).find(resource => resource.id === id) });
    }
  }
  if (request.method === "POST" && pathname === "/api/ontology/relationships") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const source = typeof body.source === "string" ? body.source : "";
    const target = typeof body.target === "string" ? body.target : "";
    if (!ontologyRelationshipTypes.has(body.type) || !database.prepare("SELECT 1 FROM ontology_resources WHERE id=? AND architecture_id=?").get(source, architecture.id) ||
        !database.prepare("SELECT 1 FROM ontology_resources WHERE id=? AND architecture_id=?").get(target, architecture.id)) {
      return send(response, 400, { error: "Relationship type and both resources must belong to the selected architecture" });
    }
    const relationshipCount = database.prepare("SELECT COUNT(*) AS count FROM ontology_relationships WHERE architecture_id=?").get(architecture.id).count;
    if (relationshipCount >= 5000) return send(response, 409, { error: "An architecture cannot contain more than 5000 relationships" });
    if (database.prepare("SELECT 1 FROM ontology_relationships WHERE architecture_id=? AND source_id=? AND target_id=? AND type=?").get(architecture.id, source, target, body.type)) {
      return send(response, 409, { error: "Duplicate relationship" });
    }
    const id = `rel_${crypto.randomBytes(8).toString("hex")}`;
    const now = new Date().toISOString();
    database.prepare("INSERT INTO ontology_relationships(id,architecture_id,source_id,target_id,type,direction,description,created_at) VALUES(?,?,?,?,?,?,?,?)")
      .run(id, architecture.id, source, target, body.type, body.direction === "undirected" ? "undirected" : "directed",
        typeof body.description === "string" ? body.description.slice(0,1000) : "", now);
    recordOntologyEvent(architecture.id, source, "relationship.created", `Created ${body.type} relationship ${source} -> ${target}.`, { target, relationshipId: id });
    return send(response, 201, { relationship: database.prepare("SELECT * FROM ontology_relationships WHERE id=?").get(id) });
  }
  const relationshipMatch = pathname.match(/^\/api\/ontology\/relationships\/([^/]+)$/);
  if (relationshipMatch && request.method === "DELETE") {
    const id = decodeURIComponent(relationshipMatch[1]);
    const architecture = selectedArchitectureRow();
    if (!architecture) return send(response, 404, { error: "No architecture selected" });
    const existing = database.prepare("SELECT * FROM ontology_relationships WHERE id=? AND architecture_id=?").get(id, architecture.id);
    if (!existing) return send(response, 404, { error: "Relationship not found" });
    database.prepare("DELETE FROM ontology_relationships WHERE id=?").run(id);
    recordOntologyEvent(architecture.id, existing.source_id, "relationship.deleted", `Deleted ${existing.type} relationship ${existing.source_id} -> ${existing.target_id}.`);
    return send(response, 200, { deleted: id });
  }
  if (request.method === "POST" && pathname === "/api/ontology/rest/check") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const resource = architectureResources(architecture.id).find(item => item.id === body.resourceId);
    if (!resource) return send(response, 400, { error: "resourceId must belong to the selected architecture" });
    if (typeof body.url !== "string") return send(response, 400, { error: "url is required" });
    let target;
    try {
      target = safeMonitoringUrl(body.url);
    } catch (error) {
      return send(response, 400, { error: `Unsafe REST monitoring URL: ${error.message}` });
    }
    const headers = {};
    if (typeof body.token === "string" && body.token.trim()) {
      headers.Authorization = `Bearer ${body.token.trim()}`;
    }
    const start = performance.now();
    let result;
    try {
      const response = await fetch(target, {
        headers,
        signal: AbortSignal.timeout(Number.isFinite(body.timeoutMs) ? Math.max(500, Math.min(10000, body.timeoutMs)) : 3000)
      });
      let payload = null;
      const contentType = response.headers.get("content-type") || "";
      if (contentType.includes("application/json")) {
        payload = await response.json();
      } else {
        payload = await response.text();
      }
      result = {
        status: response.ok ? "healthy" : "degraded",
        httpStatus: response.status,
        responseTimeMs: Math.round(performance.now() - start),
        payload,
        checkedAt: new Date().toISOString()
      };
    } catch (error) {
      result = {
        status: "unavailable",
        httpStatus: null,
        responseTimeMs: Math.round(performance.now() - start),
        payload: null,
        error: error.message,
        checkedAt: new Date().toISOString()
      };
    }
    const now = new Date().toISOString();
    const health = result.status === "healthy" ? "healthy" : "failed";
    database.prepare(
      "INSERT INTO resource_observations(architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES(?,?,?,?,?,?,?,?)"
    ).run(architecture.id, resource.id, JSON.stringify(result.payload).slice(0,500), now, "rest_api",
      health, result.httpStatus, result.responseTimeMs);
    database.prepare("UPDATE ontology_resources SET health=?,updated_at=? WHERE id=? AND architecture_id=?")
      .run(health, now, resource.id, architecture.id);
    recordOntologyEvent(architecture.id, resource.id, "rest_check.completed",
      `REST check for '${resource.name}' returned ${result.status}${result.httpStatus ? ` (HTTP ${result.httpStatus})` : ""}.`,
      { url: target.toString(), status: result.status, httpStatus: result.httpStatus });
    return send(response, 200, { resourceId: resource.id, result });
  }
  if (request.method === "POST" && pathname === "/api/ontology/observations") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const resourceId = typeof body.resourceId === "string" ? body.resourceId : "";
    if (!database.prepare("SELECT 1 FROM ontology_resources WHERE id=? AND architecture_id=?").get(resourceId, architecture.id)) {
      return send(response, 400, { error: "resourceId must belong to the selected architecture" });
    }
    const status = ["healthy","failed","unavailable","degraded","unknown","stale"].includes(body.status) ? body.status : "unknown";
    const now = new Date().toISOString();
    database.prepare(
      "INSERT INTO resource_observations(architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES(?,?,?,?,?,?,?,?)"
    ).run(architecture.id, resourceId, typeof body.value === "number" || typeof body.value === "string" ? String(body.value).slice(0,500) : "",
      now, typeof body.source === "string" ? body.source.slice(0,200) : "manual",
      status, Number.isInteger(body.httpStatus) ? body.httpStatus : null,
      Number.isFinite(body.responseTimeMs) ? body.responseTimeMs : null);
    const health = status === "healthy" ? "healthy" : ["failed","unavailable","degraded"].includes(status) ? "failed" : "unknown";
    database.prepare("UPDATE ontology_resources SET health=?,updated_at=? WHERE id=? AND architecture_id=?").run(health, now, resourceId, architecture.id);
    recordOntologyEvent(architecture.id, resourceId, "observation.recorded", `Recorded ${status} observation for ${resourceId}.`, { status, source: body.source });
    return send(response, 201, { observation: database.prepare("SELECT * FROM resource_observations WHERE architecture_id=? AND resource_id=? ORDER BY id DESC LIMIT 1").get(architecture.id, resourceId) });
  }
  if (request.method === "POST" && pathname === "/api/ontology/check") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const resource = architectureResources(architecture.id).find(item => item.id === body.resourceId);
    if (!resource) return send(response, 400, { error: "resourceId must belong to the selected architecture" });
    let url;
    try {
      url = safeMonitoringUrl(resource.monitoring_source);
    } catch (error) {
      return send(response, 400, { error: `Resource monitoringSource is not a safe HTTP(S) endpoint: ${error.message}` });
    }
    const result = await checkUrl(url.toString());
    const status = result.status === "healthy" ? "healthy" : result.status;
    const now = new Date().toISOString();
    database.prepare("INSERT INTO resource_observations(architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES(?,?,?,?,?,?,?,?)")
      .run(architecture.id, resource.id, String(result.httpStatus || ""), now, "http_health_check",
        status, result.httpStatus || null, result.responseTimeMs || null);
    database.prepare("UPDATE ontology_resources SET health=?,updated_at=? WHERE id=? AND architecture_id=?")
      .run(status === "healthy" ? "healthy" : "failed", now, resource.id, architecture.id);
    recordOntologyEvent(architecture.id, resource.id, "health_check.completed",
      `HTTP health check for '${resource.name}' returned ${status}${result.httpStatus ? ` (HTTP ${result.httpStatus})` : ""}.`,
      { ...result, url: url.toString() });
    return send(response, 200, { resourceId: resource.id, result });
  }
  if (request.method === "POST" && pathname === "/api/ontology/impact") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const resource = architectureResources(architecture.id).find(item => item.id === body.resourceId);
    if (!resource) return send(response, 404, { error: "Resource not found" });
    const impact = impactForResource(architecture.id, resource.id);
    const now = new Date().toISOString();
    const impactId = `impact_${crypto.randomBytes(8).toString("hex")}`;
    database.prepare("INSERT INTO ontology_impacts(id,architecture_id,failed_resource_id,incident_id,result,created_at) VALUES(?,?,?,?,?,?)")
      .run(impactId, architecture.id, resource.id, typeof body.incidentId === "string" ? body.incidentId : null, JSON.stringify(impact), now);
    for (const item of impact.affected) {
      const affected = item.resource;
      const alertId = `alert_${crypto.randomBytes(8).toString("hex")}`;
      const destination = affected.notification_destination || "";
      const duplicate = database.prepare(
        "SELECT 1 FROM ontology_alerts WHERE architecture_id=? AND resource_id=? AND status='open'"
      ).get(architecture.id, affected.id);
      if (duplicate) continue;
      database.prepare("INSERT INTO ontology_alerts(id,architecture_id,resource_id,incident_id,status,message,notification_destination,notification_status,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)")
        .run(alertId, architecture.id, affected.id, typeof body.incidentId === "string" ? body.incidentId : null,
          "open", `Failure impact on '${affected.name}' from '${resource.name}' via ${item.path.join(" -> ")}`,
          destination, destination ? "configured_not_sent" : "not_configured", now, now);
    }
    recordOntologyEvent(architecture.id, resource.id, "impact.analyzed",
      `Analyzed impact of '${resource.name}': ${impact.direct.length} direct and ${impact.indirect.length} indirect affected resources.`,
      { direct: impact.direct.length, indirect: impact.indirect.length, teams: impact.affectedTeams });
    return send(response, 200, { id: impactId, impact });
  }
  if (request.method === "GET" && pathname === "/api/ontology/impact") {
    const architecture = url.searchParams.get("architectureId") ? architectureById(url.searchParams.get("architectureId")) : selectedArchitectureRow();
    if (!architecture) return send(response, 200, { results: [] });
    const rows = database.prepare("SELECT * FROM ontology_impacts WHERE architecture_id=? ORDER BY created_at DESC LIMIT 20").all(architecture.id);
    return send(response, 200, { results: rows.map(row => ({ ...row, result: JSON.parse(row.result) })) });
  }
  if (request.method === "POST" && pathname === "/api/ontology/simulate") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const resource = architectureResources(architecture.id).find(item => item.id === body.resourceId);
    if (!resource) return send(response, 404, { error: "Resource not found" });
    const now = new Date().toISOString();
    database.prepare("UPDATE ontology_resources SET health='failed',updated_at=? WHERE id=? AND architecture_id=?").run(now, resource.id, architecture.id);
    database.prepare("INSERT INTO resource_observations(architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES(?,?,?,?,?,?,?,?)")
      .run(architecture.id, resource.id, "simulated failure", now, "operator_simulation", "failed", null, null);
    recordOntologyEvent(architecture.id, resource.id, "failure.simulated",
      `Operator simulation marked '${resource.name}' as failed; this is not a real infrastructure check.`, { simulated: true });
    const impact = impactForResource(architecture.id, resource.id);
    return send(response, 200, { simulated: true, resourceId: resource.id, impact });
  }
  if (request.method === "GET" && pathname === "/api/ontology/diagnostics") {
    const architecture = url.searchParams.get("architectureId") ? architectureById(url.searchParams.get("architectureId")) : selectedArchitectureRow();
    const resourceId = url.searchParams.get("resourceId");
    if (!architecture || !resourceId) return send(response, 200, { diagnosis: { conclusion: "Inconclusive: select a resource.", hypotheses: [] } });
    return send(response, 200, { diagnosis: diagnoseResource(architecture.id, resourceId) });
  }
  if (request.method === "GET" && pathname === "/api/ontology/alerts") {
    const architecture = url.searchParams.get("architectureId") ? architectureById(url.searchParams.get("architectureId")) : selectedArchitectureRow();
    if (!architecture) return send(response, 200, { alerts: [] });
    const alerts = database.prepare("SELECT * FROM ontology_alerts WHERE architecture_id=? ORDER BY created_at DESC").all(architecture.id);
    return send(response, 200, { alerts });
  }
  if (request.method === "GET" && pathname === "/api/ontology/events") {
    const architecture = url.searchParams.get("architectureId") ? architectureById(url.searchParams.get("architectureId")) : selectedArchitectureRow();
    if (!architecture) return send(response, 200, { events: [] });
    const events = database.prepare("SELECT * FROM ontology_events WHERE architecture_id=? ORDER BY created_at DESC LIMIT 200").all(architecture.id)
      .map(row => ({ ...row, payload: JSON.parse(row.payload || "{}") }));
    return send(response, 200, { events });
  }
  if (request.method === "GET" && pathname === "/api/ontology/events/stream") {
    response.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      "Connection": "keep-alive",
      "X-Content-Type-Options": "nosniff"
    });
    response.write(": connected\n\n");
    ontologySseClients.add(response);
    request.on("close", () => ontologySseClients.delete(response));
    return;
  }
  if (request.method === "POST" && pathname === "/api/ontology/recovery/approve") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const resource = architectureResources(architecture.id).find(item => item.id === body.resourceId);
    if (!resource) return send(response, 404, { error: "Resource not found" });
    if (typeof body.approver !== "string" || !body.approver.trim()) return send(response, 400, { error: "approver is required" });
    if (typeof body.action !== "string" || !body.action.trim() || body.action.length > 500) return send(response, 400, { error: "A recovery action is required" });
    const now = new Date().toISOString();
    const id = `recovery_${crypto.randomBytes(8).toString("hex")}`;
    database.prepare(
      "INSERT INTO ontology_recoveries(id,architecture_id,resource_id,incident_id,action,status,approved_by,verification,result,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)"
    ).run(id, architecture.id, resource.id, typeof body.incidentId === "string" ? body.incidentId : null,
      body.action.trim(), "approved", body.approver.trim(), "", "Waiting for operator execution", now, now);
    recordOntologyEvent(architecture.id, resource.id, "recovery.approved",
      `Recovery '${body.action.trim()}' was approved for '${resource.name}' by ${body.approver.trim()}.`,
      { recoveryId: id, action: body.action.trim(), simulated: body.action.startsWith("Simulated") });
    return send(response, 201, { recovery: database.prepare("SELECT * FROM ontology_recoveries WHERE id=?").get(id) });
  }
  if (request.method === "POST" && pathname === "/api/ontology/recovery/execute") {
    const body = await readJson(request);
    const architecture = body.architectureId ? architectureById(body.architectureId) : selectedArchitectureRow();
    if (!architecture) return send(response, 400, { error: "Create or select an architecture first" });
    const recovery = database.prepare("SELECT * FROM ontology_recoveries WHERE id=? AND architecture_id=?").get(body.recoveryId, architecture.id);
    if (!recovery) return send(response, 404, { error: "Approved recovery not found" });
    if (recovery.status === "executed" || recovery.status === "verified") return send(response, 409, { error: "Recovery execution already recorded" });
    const now = new Date().toISOString();
    let result;
    let verificationStatus = "executed";
    if (recovery.action.toLowerCase().startsWith("simulated")) {
      result = "Simulated recovery changed only local ontology state.";
      database.prepare("UPDATE ontology_resources SET health='unknown',updated_at=? WHERE id=? AND architecture_id=?")
        .run(now, recovery.resource_id, architecture.id);
    } else if (recovery.action.toLowerCase().startsWith("health check")) {
      const resource = architectureResources(architecture.id).find(item => item.id === recovery.resource_id);
      if (!resource?.monitoring_source) return send(response, 409, { error: "The resource has no HTTP(S) monitoringSource to verify" });
      try {
        const target = new URL(resource.monitoring_source);
        if (!["http:","https:"].includes(target.protocol) || target.username || target.password) throw new Error("Unsafe monitoring URL");
        const check = await checkUrl(target.toString());
        result = `Measured HTTP recovery check: ${check.status}${check.httpStatus ? ` (HTTP ${check.httpStatus})` : ""}.`;
        if (check.status === "healthy") {
          verificationStatus = "verified";
          database.prepare("UPDATE ontology_resources SET health='healthy',updated_at=? WHERE id=? AND architecture_id=?")
            .run(now, recovery.resource_id, architecture.id);
        } else {
          database.prepare("UPDATE ontology_resources SET health='failed',updated_at=? WHERE id=? AND architecture_id=?")
            .run(now, recovery.resource_id, architecture.id);
        }
      } catch (error) {
        return send(response, 400, { error: `Recovery verification failed: ${error.message}` });
      }
    } else {
      return send(response, 400, { error: "Only explicitly simulated recovery or health-check verification is supported" });
    }
    database.prepare("UPDATE ontology_recoveries SET status=?,verification=?,result=?,updated_at=? WHERE id=?")
      .run(verificationStatus, typeof body.verification === "string" ? body.verification.trim().slice(0,1000) : "", result, now, recovery.id);
    recordOntologyEvent(architecture.id, recovery.resource_id, "recovery.executed",
      `${recovery.action} was executed. ${result}`, { recoveryId: recovery.id, status: verificationStatus, simulated: recovery.action.toLowerCase().startsWith("simulated") });
    return send(response, 200, { recovery: database.prepare("SELECT * FROM ontology_recoveries WHERE id=?").get(recovery.id) });
  }
  if (request.method === "GET" && pathname === "/api/ontology/recoveries") {
    const architecture = url.searchParams.get("architectureId") ? architectureById(url.searchParams.get("architectureId")) : selectedArchitectureRow();
    if (!architecture) return send(response, 200, { recoveries: [] });
    return send(response, 200, { recoveries: database.prepare("SELECT * FROM ontology_recoveries WHERE architecture_id=? ORDER BY created_at DESC").all(architecture.id) });
  }
  if (request.method === "GET" && pathname === "/api/incidents") {
    const selected = selectedArchitectureRow();
    return send(response, 200, { incidents: allIncidents(selected?.id || "") });
  }
  if (request.method === "POST" && pathname === "/api/incidents") {
    const body = await readJson(request);
    const title = typeof body.title === "string" ? body.title.trim() : "";
    const description = typeof body.description === "string" ? body.description.trim() : "";
    const severity = body.severity;
    if (!title || title.length > 160) return send(response, 400, { error: "title is required and must be at most 160 characters" });
    if (description.length > 4000) return send(response, 400, { error: "description must be at most 4000 characters" });
    if (!["critical", "high", "medium", "low"].includes(severity)) {
      return send(response, 400, { error: "severity must be critical, high, medium, or low" });
    }
    const selected = selectedArchitectureRow();
    const incident = createIncidentRecord({
      title,
      severity,
      description,
      architectureId: selected?.id || ""
    });
    return send(response, 201, { incident });
  }
  const evidenceMatch = pathname.match(/^\/api\/incidents\/([^/]+)\/evidence$/);
  if (evidenceMatch) {
    const id = decodeURIComponent(evidenceMatch[1]);
    const incident = incidentFromRow(database.prepare("SELECT * FROM incidents WHERE id=?").get(id));
    if (!incident) return send(response, 404, { error: "Incident not found" });
    if (request.method === "GET") {
      return send(response, 200, { incidentId: id, evidence: evidenceForIncident(id) });
    }
    if (request.method !== "POST") return send(response, 405, { error: "Method not allowed" });
    const body = await readJson(request);
    let source;
    let classification;
    let payload;
    let observedAt;
    if (body.type === "host_telemetry") {
      if (!latestMetrics) return send(response, 503, { error: "No operating-system telemetry sample is available yet" });
      source = "local_host_telemetry";
      classification = "measured_host_telemetry";
      observedAt = latestMetrics.sampledAt;
      payload = {
        host: latestMetrics.host,
        platform: latestMetrics.platform,
        cpuPercent: latestMetrics.cpuPercent,
        memoryUsedBytes: latestMetrics.memoryUsedBytes,
        memoryTotalBytes: latestMetrics.memoryTotalBytes,
        systemUptimeSeconds: latestMetrics.systemUptimeSeconds,
        processMemoryBytes: latestMetrics.processMemoryBytes,
        cpuCount: latestMetrics.cpuCount,
        sampledAt: latestMetrics.sampledAt,
        source: "Node.js os APIs and process.memoryUsage()"
      };
    } else if (body.type === "service_check") {
      if (typeof body.serviceName !== "string") {
        return send(response, 400, { error: "serviceName is required for a service check" });
      }
      const target = serviceTarget(body.serviceName);
      if (!target) {
        return send(response, 400, { error: "Select a service returned by GET /api/services" });
      }
      const result = await checkUrl(target.url);
      source = "http_service_check";
      classification = "measured_http_check";
      observedAt = result.checkedAt;
      payload = { serviceName: target.name, url: target.url, ...result };
    } else if (body.type === "operator_note") {
      const note = typeof body.note === "string" ? body.note.trim() : "";
      if (!note || note.length > 2000) {
        return send(response, 400, { error: "note is required and must be at most 2000 characters" });
      }
      source = "operator_note";
      classification = "operator_reported_unverified";
      observedAt = new Date().toISOString();
      payload = { note };
    } else {
      return send(response, 400, { error: "type must be host_telemetry, service_check, or operator_note" });
    }
    const now = new Date().toISOString();
    const evidence = saveEvidence(id, source, observedAt, classification, payload);
    incident.updated_at = now;
    incident.timeline = addTimeline(
      incident,
      "evidence_collected",
      `${source} collected (${classification}) at ${observedAt}.`
    );
    persistIncident(incident);
    recordEvent("incident.evidence_collected", "info", `Evidence collected for incident '${incident.title}'`, "incident", {
      incidentId: id,
      source,
      classification
    });
    console.info(JSON.stringify({ event: "incident.evidence_collected", incidentId: id, source, classification }));
    return send(response, 201, { evidence, incident });
  }
  const match = pathname.match(/^\/api\/incidents\/([^/]+)$/);
  if (request.method === "GET" && match) {
    const incident = incidentFromRow(database.prepare("SELECT * FROM incidents WHERE id=?").get(decodeURIComponent(match[1])));
    return incident ? send(response, 200, { incident }) : send(response, 404, { error: "Incident not found" });
  }
  if (request.method === "PATCH" && match) {
    const id = decodeURIComponent(match[1]);
    const incident = incidentFromRow(database.prepare("SELECT * FROM incidents WHERE id=?").get(id));
    if (!incident) return send(response, 404, { error: "Incident not found" });
    const body = await readJson(request);
    if (body.status === "recovery") {
      return send(response, 400, { error: "Use POST /api/recovery with a monitored serviceName to begin recovery" });
    }
    const transitions = { open: "acknowledged", acknowledged: "investigating", recovery: "resolved" };
    if (body.status !== transitions[incident.status]) {
      return send(response, 400, { error: `Invalid transition from ${incident.status}; expected ${transitions[incident.status] || "no further transition"}` });
    }
    if (body.status === "resolved" && (typeof body.verification !== "string" || !body.verification.trim())) {
      return send(response, 400, { error: "A recovery verification note is required before resolution" });
    }
    let verificationCheck;
    if (body.status === "resolved") {
      const target = incident.service_name && serviceTarget(incident.service_name);
      if (!target) {
        return send(response, 409, { error: "No monitored recovery target is assigned to this incident" });
      }
      verificationCheck = await checkUrl(target.url);
      saveRecoveryCheck(incident.id, target.name, verificationCheck);
      if (verificationCheck.status !== "healthy") {
        return send(response, 409, {
          error: `Recovery was not verified: ${target.name} returned ${verificationCheck.status}. Resolution was not recorded.`,
          verificationCheck
        });
      }
    }
    const now = new Date().toISOString();
    const note = typeof body.note === "string" ? body.note.trim().slice(0, 1000) : "";
    incident.status = body.status;
    incident.updated_at = now;
    incident.timeline = addTimeline(incident, body.status,
      body.status === "resolved" ? `Operator verification: ${body.verification.trim().slice(0, 1000)}. Measured ${incident.service_name} check returned HTTP ${verificationCheck.httpStatus} in ${verificationCheck.responseTimeMs} ms at ${verificationCheck.checkedAt}.` :
        note || `Incident moved to ${body.status}.`);
    persistIncident(incident);
    recordEvent("incident.updated", "info", `Incident '${incident.title}' moved to ${body.status}`, "incident", {
      incidentId: id,
      status: body.status
    });
    console.info(JSON.stringify({ event: "incident.updated", incidentId: id, status: body.status }));
    return send(response, 200, { incident, ...(verificationCheck ? { verificationCheck } : {}) });
  }
  if (request.method === "GET" && pathname === "/api/root-cause") {
    const id = url.searchParams.get("incidentId");
    const incident = id
      ? incidentFromRow(database.prepare("SELECT * FROM incidents WHERE id=?").get(id))
      : null;
    if (id && !incident) return send(response, 404, { error: "Incident not found" });
    const samples = database.prepare("SELECT * FROM samples ORDER BY id DESC LIMIT 10").all().reverse();
    const evidence = incident
      ? [
        ...(incident.description ? [{
          source: "operator_incident_description",
          observedAt: incident.created_at,
          classification: "operator_reported_unverified",
          data: { description: incident.description }
        }] : []),
        ...evidenceForIncident(id)
      ]
      : [];
    return send(response, 200, {
      incident,
      evidence,
      hypotheses: [],
      conclusion: evidence.some(item => item.classification === "measured_host_telemetry" || item.classification === "measured_http_check")
        ? "Measurements are available, but no root cause has been verified. These observations do not by themselves establish causation."
        : "No measured incident evidence has been collected. Operator reports are unverified; no root cause is asserted.",
      metrics: samples
    });
  }
  if (request.method === "POST" && pathname === "/api/recovery") {
    const body = await readJson(request);
    if (typeof body.incidentId !== "string") return send(response, 400, { error: "incidentId is required" });
    const id = body.incidentId;
    const incident = incidentFromRow(database.prepare("SELECT * FROM incidents WHERE id=?").get(id));
    if (!incident) return send(response, 404, { error: "Incident not found" });
    if (incident.status !== "investigating") {
      return send(response, 400, { error: "Only incidents under investigation can enter recovery" });
    }
    if (typeof body.serviceName !== "string" || !body.serviceName.trim()) {
      return send(response, 400, { error: "Select a monitored serviceName so recovery can be checked against a real endpoint" });
    }
    const target = serviceTarget(body.serviceName.trim());
    if (!target) {
      return send(response, 400, { error: "serviceName must match a service returned by GET /api/services" });
    }
    const initialCheck = await checkUrl(target.url);
    const now = new Date().toISOString();
    incident.status = "recovery";
    incident.updated_at = now;
    incident.service_name = target.name;
    incident.timeline = addTimeline(
      incident,
      "recovery",
      `Recovery monitoring started for ${target.name}; initial measured check: ${initialCheck.status}${initialCheck.httpStatus ? ` (HTTP ${initialCheck.httpStatus})` : ""}.`
    );
    saveRecoveryCheck(id, target.name, initialCheck);
    persistIncident(incident);
    recordEvent("recovery.started", "info", `Recovery monitoring started for incident '${incident.title}'`, "recovery", {
      incidentId: id,
      serviceName: target.name,
      checkStatus: initialCheck.status
    });
    console.info(JSON.stringify({ event: "recovery.started", incidentId: id }));
    return send(response, 200, { incident, monitoring: latestMetrics, recoveryCheck: initialCheck });
  }
  if (request.method === "GET" && pathname === "/api/recovery") {
    const active = [];
    const selected = selectedArchitectureRow();
    for (const incident of allIncidents(selected?.id || "").filter(item => item.status === "recovery")) {
      const target = incident.service_name && serviceTarget(incident.service_name);
      const recoveryCheck = target
        ? await checkUrl(target.url)
        : {
          status: "unavailable",
          error: incident.service_name
            ? `Recovery target '${incident.service_name}' is no longer configured`
            : "No monitored recovery target is assigned",
          checkedAt: new Date().toISOString()
        };
      saveRecoveryCheck(incident.id, incident.service_name || "unconfigured", recoveryCheck);
      active.push({ ...incident, recoveryCheck });
    }
    return send(response, 200, {
      active,
      currentTelemetry: latestMetrics,
      checkedAt: new Date().toISOString()
    });
  }
  if (request.method === "GET" && pathname === "/api/analytics") {
    const counts = database.prepare(
      "SELECT severity, status, COUNT(*) AS count FROM incidents GROUP BY severity,status"
    ).all();
    const samples = database.prepare("SELECT * FROM samples ORDER BY id DESC LIMIT 60").all().reverse();
    return send(response, 200, {
      generatedAt: new Date().toISOString(),
      incidentsBySeverityAndStatus: counts,
      totalIncidents: allIncidents(selectedArchitectureRow()?.id || "").length,
      telemetry: samples,
      source: "persisted incident records and local operating system measurements"
    });
  }
  if (request.method === "GET" && pathname === "/api/settings") {
    const stored = Object.fromEntries(database.prepare("SELECT key,value FROM app_settings").all().map(row => [row.key, row.value]));
    return send(response, 200, {
      host, port,
      integrations: integrationState(),
      configuredServices: configuredServices.map(({ name, url }) => ({ name, url })),
      prometheusBearerTokenConfigured: Boolean(process.env.PROMETHEUS_BEARER_TOKEN),
      dataStore: "SQLite",
      telemetryIntervalSeconds: configuredMonitoringInterval(),
      cpuThresholdPercent: stored.cpuThresholdPercent ? Number(stored.cpuThresholdPercent) : cpuAlertThreshold,
      memoryThresholdPercent: stored.memoryThresholdPercent ? Number(stored.memoryThresholdPercent) : memoryAlertThreshold,
      retentionDays: stored.retentionDays ? Number(stored.retentionDays) : 30,
      monitoringIntervalSeconds: configuredMonitoringInterval(),
      runtimeScope: remoteBind ? "Network-bound · authentication required" : "Loopback-only · local machine",
      authenticationRequired: authenticationEnabled,
      alerting: alertingConfiguration()
    });
  }
  if (request.method === "PATCH" && pathname === "/api/settings") {
    const body = await readJson(request);
    const cpu = body.cpuThresholdPercent;
    const memory = body.memoryThresholdPercent;
    const retention = body.retentionDays;
    const monitoringInterval = body.monitoringIntervalSeconds;
    if (cpu !== undefined && (!Number.isFinite(Number(cpu)) || Number(cpu) <= 0 || Number(cpu) > 100)) {
      return send(response, 400, { error: "cpuThresholdPercent must be greater than 0 and at most 100" });
    }
    if (memory !== undefined && (!Number.isFinite(Number(memory)) || Number(memory) <= 0 || Number(memory) > 100)) {
      return send(response, 400, { error: "memoryThresholdPercent must be greater than 0 and at most 100" });
    }
    if (retention !== undefined && (!Number.isInteger(Number(retention)) || Number(retention) < 1 || Number(retention) > 3650)) {
      return send(response, 400, { error: "retentionDays must be an integer from 1 to 3650" });
    }
    if (monitoringInterval !== undefined && (!Number.isInteger(Number(monitoringInterval)) || Number(monitoringInterval) < 5 || Number(monitoringInterval) > 3600)) {
      return send(response, 400, { error: "monitoringIntervalSeconds must be an integer from 5 to 3600" });
    }
    const now = new Date().toISOString();
    for (const [key, value] of [["cpuThresholdPercent", cpu], ["memoryThresholdPercent", memory], ["retentionDays", retention], ["monitoringIntervalSeconds", monitoringInterval]]) {
      if (value !== undefined) {
        const existing = database.prepare("SELECT 1 FROM app_settings WHERE key=?").get(key);
        if (existing) database.prepare("UPDATE app_settings SET value=?,updated_at=? WHERE key=?").run(String(value), now, key);
        else database.prepare("INSERT INTO app_settings(key,value,updated_at) VALUES(?,?,?)").run(key, String(value), now);
      }
    }
    if (cpu !== undefined) cpuAlertThreshold = Number(cpu);
    if (memory !== undefined) memoryAlertThreshold = Number(memory);
    if (monitoringInterval !== undefined) {
      clearInterval(sampleTimer);
      sampleTimer = setInterval(sampleMetrics, Number(monitoringInterval) * 1000);
    }
    const retentionResult = retention !== undefined ? purgeExpiredHistory() : null;
    recordEvent("settings.updated", "info", "Application settings updated", "settings", {
      cpuThresholdPercent: cpu,
      memoryThresholdPercent: memory,
      retentionDays: retentionResult?.retentionDays,
      monitoringIntervalSeconds: monitoringInterval
    });
    return send(response, 200, { saved: true, ...(retentionResult ? { expiredRecordsRemoved: retentionResult.removed } : {}) });
  }
  return send(response, 404, { error: "API route not found" });
}

function serveStatic(request, response) {
  const pathname = new URL(request.url, "http://localhost").pathname;
  const distDirectory = path.join(root, "dist");
  if (fs.existsSync(distDirectory)) {
    const safePath = path.normalize(pathname).replace(/^([\\/])+/, "");
    let filePath = safePath ? path.join(distDirectory, safePath) : path.join(distDirectory, "index.html");
    if (!filePath.startsWith(distDirectory + path.sep) && filePath !== distDirectory) {
      response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
      return response.end("Not found");
    }
    if (!fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) filePath = path.join(distDirectory, "index.html");
    const extension = path.extname(filePath).toLowerCase();
    const contentTypes = { ".html": "text/html; charset=utf-8", ".js": "text/javascript; charset=utf-8", ".css": "text/css; charset=utf-8", ".svg": "image/svg+xml", ".json": "application/json; charset=utf-8" };
    response.writeHead(200, {
      "Content-Type": contentTypes[extension] || "application/octet-stream",
      "Cache-Control": pathname.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-cache",
      "X-Content-Type-Options": "nosniff",
      "X-Frame-Options": "DENY",
      "Referrer-Policy": "same-origin",
      "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
    });
    fs.createReadStream(filePath).pipe(response);
    return;
  }
  const files = {
    "/": ["index.html", "text/html; charset=utf-8"],
    "/index.html": ["index.html", "text/html; charset=utf-8"],
    "/favicon.svg": ["favicon.svg", "image/svg+xml"],
    "/app.js": ["app.js", "text/javascript; charset=utf-8"],
    "/styles.css": ["styles.css", "text/css; charset=utf-8"]
  };
  const file = files[pathname];
  if (!file) {
    response.writeHead(404, { "Content-Type": "text/plain; charset=utf-8" });
    return response.end("Not found");
  }
  response.writeHead(200, {
    "Content-Type": file[1],
    "Cache-Control": "no-cache",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "same-origin",
    "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; form-action 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
  });
  fs.createReadStream(path.join(root, "public", file[0])).pipe(response);
}

const server = http.createServer((request, response) => {
  const requestStartedAt = performance.now();
  const pathname = new URL(request.url, `http://${request.headers.host || "localhost"}`).pathname;
  const onComplete = () => console.info(JSON.stringify({
    event: "http.request", method: request.method, path: pathname,
    status: response.statusCode, durationMs: Math.round(performance.now() - requestStartedAt)
  }));
  response.on("finish", onComplete);
  if (pathname.startsWith("/api/")) {
    route(request, response).catch(error => {
      console.error(JSON.stringify({ event: "http.error", path: pathname, error: error.message }));
      if (!response.headersSent) send(response, error.status || 500, { error: error.message || "Internal server error" });
      else response.destroy(error);
    });
  } else if (request.method === "GET") {
    serveStatic(request, response);
  } else {
    send(response, 405, { error: "Method not allowed" });
  }
});

purgeExpiredHistory();
sampleMetrics();
function configuredMonitoringInterval() {
  const stored = database.prepare("SELECT value FROM app_settings WHERE key=?").get("monitoringIntervalSeconds");
  const interval = stored ? Number(stored.value) : 15;
  return Number.isInteger(interval) && interval >= 5 && interval <= 3600 ? interval : 15;
}
let sampleTimer = setInterval(sampleMetrics, configuredMonitoringInterval() * 1000);
const retentionTimer = setInterval(() => {
  try {
    purgeExpiredHistory();
  } catch (error) {
    console.error(JSON.stringify({ event: "retention.error", error: error.message }));
  }
}, 6 * 60 * 60 * 1000).unref();
server.listen(port, host, () => {
  console.info(`Reshh listening at http://${host}:${port}`);
  console.info(`SQLite database: ${path.join(dataDirectory, "reshh.sqlite")}`);
});

function shutdown(signal) {
  if (closing) return;
  closing = true;
  clearInterval(sampleTimer);
  clearInterval(retentionTimer);
  clearInterval(authCleanupTimer);
  console.info(`${signal}: closing HTTP server and database`);
  server.close(() => {
    database.close();
    process.exit(0);
  });
  setTimeout(() => process.exit(1), 5000).unref();
}
process.on("SIGINT", () => shutdown("SIGINT"));
process.on("SIGTERM", () => shutdown("SIGTERM"));
