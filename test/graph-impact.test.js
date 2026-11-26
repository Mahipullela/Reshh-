const assert = require("node:assert/strict");
const { spawn } = require("node:child_process");
const fs = require("node:fs");
const net = require("node:net");
const os = require("node:os");
const path = require("node:path");
const { DatabaseSync } = require("node:sqlite");
const { after, before, test } = require("node:test");

const root = path.resolve(__dirname, "..");
const dataDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "reshh-graph-test-"));
let server;
let baseUrl;
let port;
let serverOutput = "";

async function availablePort() {
  const listener = net.createServer();
  await new Promise((resolve, reject) => {
    listener.once("error", reject);
    listener.listen(0, "127.0.0.1", resolve);
  });
  const { port } = listener.address();
  await new Promise((resolve, reject) => listener.close(error => error ? reject(error) : resolve()));
  return port;
}

async function waitForHealth() {
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    if (server.exitCode !== null) throw new Error(`Server exited during startup:\n${serverOutput}`);
    try {
      const response = await fetch(`${baseUrl}/api/health`, { signal: AbortSignal.timeout(500) });
      if (response.ok) return response.json();
    } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  throw new Error(`Server did not become healthy:\n${serverOutput}`);
}

async function startServer() {
  serverOutput = "";
  server = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "server.js"], {
    cwd: root,
    env: {
      ...process.env,
      HOST: "127.0.0.1",
      PORT: String(port),
      RESH_DATA_DIR: dataDirectory,
      RESH_AUTO_DETECTION: "false"
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  server.stdout.on("data", chunk => { serverOutput += chunk.toString(); });
  server.stderr.on("data", chunk => { serverOutput += chunk.toString(); });
  const health = await waitForHealth();
  assert.equal(health.status, "healthy");
  assert.equal(health.database, "connected");
  return health;
}

async function stopServer() {
  if (!server || server.exitCode !== null) return;
  const exited = new Promise(resolve => server.once("exit", resolve));
  server.kill("SIGTERM");
  await Promise.race([exited, new Promise(resolve => setTimeout(resolve, 5000))]);
  if (server.exitCode === null) server.kill();
}

async function requestJson(route, method = "GET", body) {
  const response = await fetch(`${baseUrl}${route}`, {
    method,
    headers: body === undefined ? {} : { "Content-Type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(3000)
  });
  return { status: response.status, body: await response.json() };
}

async function createArchitecture(name, resources, relationships) {
  const result = await requestJson("/api/architectures", "POST", {
    name,
    resources: resources.map(id => ({ id, name: id })),
    relationships: relationships.map(([source, target]) => ({ source, target, type: "dependsOn" }))
  });
  assert.equal(result.status, 201);
  return result.body.architecture.id;
}

async function analyze(architectureId, resourceId) {
  const result = await requestJson("/api/ontology/impact", "POST", { architectureId, resourceId });
  assert.equal(result.status, 200);
  const impact = result.body.impact;
  const affected = [...impact.direct, ...impact.indirect].map(item => item.resourceId);
  assert.equal(new Set(affected).size, affected.length, "affected resources must be unique");
  return impact;
}

before(async () => {
  port = await availablePort();
  baseUrl = `http://127.0.0.1:${port}`;
  await startServer();
});

after(async () => {
  await stopServer();
  fs.rmSync(dataDirectory, { recursive: true, force: true });
});

test("impact traversal terminates and returns unique resources for cyclic graphs", async t => {
  await t.test("self-reference", async () => {
    const architectureId = await createArchitecture("self-cycle", ["self"], [["self", "self"]]);
    const impact = await analyze(architectureId, "self");
    assert.deepEqual(impact.direct, []);
    assert.deepEqual(impact.indirect, []);
  });

  await t.test("two-node cycle", async () => {
    const architectureId = await createArchitecture("two-cycle", ["a", "b"], [["a", "b"], ["b", "a"]]);
    const impact = await analyze(architectureId, "a");
    assert.deepEqual(impact.direct.map(item => item.resourceId), ["b"]);
    assert.deepEqual(impact.indirect, []);
  });

  await t.test("larger cycle", async () => {
    const architectureId = await createArchitecture("large-cycle", ["a", "b", "c", "d"], [
      ["a", "b"], ["b", "c"], ["c", "d"], ["d", "a"]
    ]);
    const impact = await analyze(architectureId, "a");
    assert.deepEqual(impact.direct.map(item => item.resourceId), ["d"]);
    assert.deepEqual(impact.indirect.map(item => item.resourceId), ["c", "b"]);
  });

  await t.test("converging paths", async () => {
    const architectureId = await createArchitecture("converging-paths", ["root", "left", "right", "leaf"], [
      ["left", "root"], ["right", "root"], ["leaf", "left"], ["leaf", "right"]
    ]);
    const impact = await analyze(architectureId, "root");
    assert.deepEqual(impact.direct.map(item => item.resourceId), ["left", "right"]);
    assert.deepEqual(impact.indirect.map(item => item.resourceId), ["leaf"]);
  });

  await t.test("empty graph", async () => {
    const architectureId = await createArchitecture("empty-graph", [], []);
    const graph = await requestJson(`/api/ontology/graph?architectureId=${encodeURIComponent(architectureId)}`);
    assert.equal(graph.status, 200);
    assert.deepEqual(graph.body.resources, []);
    assert.deepEqual(graph.body.relationships, []);
  });

  await t.test("disconnected resource with its own cycle", async () => {
    const architectureId = await createArchitecture("disconnected-graph", ["root", "child", "island"], [
      ["child", "root"], ["island", "island"]
    ]);
    const impact = await analyze(architectureId, "root");
    assert.deepEqual(impact.direct.map(item => item.resourceId), ["child"]);
    assert.deepEqual(impact.indirect, []);
  });

  await t.test("implemented read APIs return real responses", async () => {
    for (const route of [
      "/api/auth/session",
      "/api/metrics",
      "/api/services",
      "/api/containers",
      "/api/dashboard",
      "/api/architectures",
      "/api/ontology/graph",
      "/api/ontology/responsibility",
      "/api/ontology/impact",
      "/api/ontology/diagnostics",
      "/api/ontology/alerts",
      "/api/ontology/events",
      "/api/ontology/recoveries",
      "/api/incidents",
      "/api/root-cause",
      "/api/recovery",
      "/api/analytics",
      "/api/settings",
      "/api/pipelines",
      "/api/events"
    ]) {
      const response = await requestJson(route);
      assert.equal(response.status, 200, `${route} should be available`);
    }
  });

  await t.test("incident evidence, workflow, and recovery use measured checks", async () => {
    const created = await requestJson("/api/incidents", "POST", {
      title: "Integration workflow test",
      severity: "medium",
      description: "Test-only operator report"
    });
    assert.equal(created.status, 201);
    const incidentId = created.body.incident.id;
    const invalidTransition = await requestJson(`/api/incidents/${incidentId}`, "PATCH", { status: "resolved" });
    assert.equal(invalidTransition.status, 400);

    const captured = await requestJson(`/api/incidents/${incidentId}/evidence`, "POST", { type: "host_telemetry" });
    assert.equal(captured.status, 201);
    assert.equal(captured.body.evidence.classification, "measured_host_telemetry");
    const analysis = await requestJson(`/api/root-cause?incidentId=${encodeURIComponent(incidentId)}`);
    assert.equal(analysis.status, 200);
    assert.match(analysis.body.conclusion, /no root cause has been verified/i);

    assert.equal((await requestJson(`/api/incidents/${incidentId}`, "PATCH", { status: "acknowledged" })).status, 200);
    assert.equal((await requestJson(`/api/incidents/${incidentId}`, "PATCH", { status: "investigating" })).status, 200);
    const recovery = await requestJson("/api/recovery", "POST", {
      incidentId,
      serviceName: "Reshh API"
    });
    assert.equal(recovery.status, 200);
    assert.equal(recovery.body.recoveryCheck.status, "healthy");
    const resolved = await requestJson(`/api/incidents/${incidentId}`, "PATCH", {
      status: "resolved",
      verification: "Tested the monitored health endpoint."
    });
    assert.equal(resolved.status, 200);
    assert.equal(resolved.body.incident.status, "resolved");
    assert.equal(resolved.body.verificationCheck.status, "healthy");

    const events = await requestJson("/api/events?search=incident");
    assert.equal(events.status, 200);
    assert.ok(events.body.events.some(event => event.event_type === "incident.created"));
    assert.ok(events.body.events.some(event => event.event_type === "incident.evidence_collected"));
  });

  await t.test("pipeline lifecycle, settings, and data persist across restart", async () => {
    const providers = ["GitHub Actions", "Jenkins", "GitLab CI/CD", "Azure DevOps", "CircleCI", "Bitbucket Pipelines", "Other"];
    for (const provider of providers) {
      const response = await requestJson("/api/pipelines", "POST", {
        name: `Provider test ${provider}`,
        provider,
        lifecycleStatus: "in_use"
      });
      assert.equal(response.status, 201);
      assert.equal(response.body.pipeline.provider, provider);
    }

    const persistent = await requestJson("/api/pipelines", "POST", {
      name: "Persistence check",
      provider: "GitHub Actions",
      repository: "local/test",
      lifecycleStatus: "in_use",
      createdDate: "2026-01-01",
      lastUsedDate: "2026-06-01",
      expiryDate: "2099-12-31"
    });
    assert.equal(persistent.status, 201);
    const pipelineId = persistent.body.pipeline.id;

    const expired = await requestJson("/api/pipelines", "POST", {
      name: "Expired takes precedence",
      provider: "Jenkins",
      lifecycleStatus: "in_use",
      expiryDate: "2000-01-01"
    });
    assert.equal(expired.status, 201);
    assert.equal(expired.body.pipeline.lifecycle, "expired");

    const invalid = await requestJson("/api/pipelines", "POST", { name: "Bad provider", provider: "Unknown" });
    assert.equal(invalid.status, 400);
    const search = await requestJson("/api/pipelines?search=Persistence&provider=GitHub%20Actions");
    assert.equal(search.body.pipelines.length, 1);
    const expiredFilter = await requestJson("/api/pipelines?lifecycle=expired");
    assert.ok(expiredFilter.body.pipelines.some(pipeline => pipeline.id === expired.body.pipeline.id));

    const updated = await requestJson(`/api/pipelines/${pipelineId}`, "PATCH", { lifecycleStatus: "used" });
    assert.equal(updated.status, 200);
    assert.equal(updated.body.pipeline.lifecycle, "used");
    const deleted = await requestJson(`/api/pipelines/${expired.body.pipeline.id}`, "DELETE");
    assert.equal(deleted.status, 200);
    const remainingExpired = await requestJson("/api/pipelines?lifecycle=expired");
    assert.ok(!remainingExpired.body.pipelines.some(pipeline => pipeline.id === expired.body.pipeline.id));

    const settings = await requestJson("/api/settings", "PATCH", {
      cpuThresholdPercent: 83,
      memoryThresholdPercent: 91,
      retentionDays: 45,
      monitoringIntervalSeconds: 20
    });
    assert.equal(settings.status, 200);
    assert.equal((await requestJson("/api/settings")).body.monitoringIntervalSeconds, 20);
    assert.equal((await requestJson("/api/pipelines/github/status")).status, 200);
    const invalidSettings = await requestJson("/api/settings", "PATCH", { retentionDays: 0 });
    assert.equal(invalidSettings.status, 400);
    const invalidInterval = await requestJson("/api/settings", "PATCH", { monitoringIntervalSeconds: 2 });
    assert.equal(invalidInterval.status, 400);

    await stopServer();
    const health = await startServer();
    assert.equal(health.database, "connected");
    const pipelines = await requestJson("/api/pipelines?search=Persistence");
    assert.equal(pipelines.body.pipelines.length, 1);
    assert.equal(pipelines.body.pipelines[0].lifecycle, "used");
    const persistedSettings = await requestJson("/api/settings");
    assert.equal(persistedSettings.body.cpuThresholdPercent, 83);
    assert.equal(persistedSettings.body.memoryThresholdPercent, 91);
    assert.equal(persistedSettings.body.retentionDays, 45);

    const writableDb = new DatabaseSync(path.join(dataDirectory, "reshh.sqlite"));
    writableDb.prepare("INSERT INTO samples(sampled_at,cpu_percent,memory_used_bytes,memory_total_bytes,uptime_seconds) VALUES(?,NULL,1,1,1)").run("2000-01-01T00:00:00.000Z");
    writableDb.prepare("INSERT INTO event_history(id,event_type,message,source,payload,created_at) VALUES(?,?,?,?,?,?)")
      .run("old-event", "test.old", "Expired test event", "test", "{}", "2000-01-01T00:00:00.000Z");
    writableDb.close();
    const retention = await requestJson("/api/settings", "PATCH", { retentionDays: 1 });
    assert.equal(retention.status, 200);
    assert.equal(retention.body.expiredRecordsRemoved, 2);

    const db = new DatabaseSync(path.join(dataDirectory, "reshh.sqlite"), { readOnly: true });
    try {
      assert.equal(db.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
      assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
      assert.ok(db.prepare("SELECT COUNT(*) AS count FROM pipelines").get().count >= providers.length + 1);
      assert.equal(db.prepare("SELECT COUNT(*) AS count FROM samples WHERE sampled_at < '2001-01-01'").get().count, 0);
      assert.equal(db.prepare("SELECT COUNT(*) AS count FROM event_history WHERE id='old-event'").get().count, 0);
    } finally {
      db.close();
    }
  });
});

test("legacy database migration preserves existing records and relationships", async () => {
  const migrationDirectory = fs.mkdtempSync(path.join(os.tmpdir(), "reshh-migration-test-"));
  const migrationPath = path.join(migrationDirectory, "reshh.sqlite");
  let migrationServer;
  let legacyDb;
  let migratedDb;
  let output = "";
  try {
    legacyDb = new DatabaseSync(migrationPath);
    legacyDb.exec(`
      PRAGMA foreign_keys = ON;
      CREATE TABLE architectures (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
        definition TEXT NOT NULL, selected INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE TABLE ontology_resources (
        id TEXT NOT NULL, architecture_id TEXT NOT NULL, name TEXT NOT NULL,
        type TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', health TEXT NOT NULL DEFAULT 'unknown',
        criticality TEXT NOT NULL DEFAULT 'medium', properties TEXT NOT NULL DEFAULT '{}',
        monitoring_source TEXT NOT NULL DEFAULT '', team TEXT NOT NULL DEFAULT '',
        ownership TEXT NOT NULL DEFAULT '', responsibility TEXT NOT NULL DEFAULT '',
        notification_destination TEXT NOT NULL DEFAULT '', escalation_level TEXT NOT NULL DEFAULT 'standard',
        updated_at TEXT NOT NULL,
        PRIMARY KEY (id, architecture_id),
        FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE
      );
      CREATE TABLE ontology_relationships (
        id TEXT PRIMARY KEY, architecture_id TEXT NOT NULL, source_id TEXT NOT NULL,
        target_id TEXT NOT NULL, type TEXT NOT NULL, direction TEXT NOT NULL DEFAULT 'directed',
        description TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL,
        FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE,
        FOREIGN KEY(source_id,architecture_id) REFERENCES ontology_resources(id,architecture_id) ON DELETE CASCADE,
        FOREIGN KEY(target_id,architecture_id) REFERENCES ontology_resources(id,architecture_id) ON DELETE CASCADE
      );
      CREATE TABLE resource_observations (
        id INTEGER PRIMARY KEY AUTOINCREMENT, architecture_id TEXT NOT NULL, resource_id TEXT NOT NULL,
        value TEXT NOT NULL, observed_at TEXT NOT NULL, source TEXT NOT NULL,
        status TEXT NOT NULL, http_status INTEGER, response_time_ms INTEGER,
        FOREIGN KEY(architecture_id) REFERENCES architectures(id) ON DELETE CASCADE,
        FOREIGN KEY(resource_id,architecture_id) REFERENCES ontology_resources(id,architecture_id) ON DELETE CASCADE
      );
      CREATE TABLE pipelines (
        id TEXT PRIMARY KEY, name TEXT NOT NULL, provider TEXT NOT NULL,
        repository TEXT NOT NULL DEFAULT '', project TEXT NOT NULL DEFAULT '',
        lifecycle_status TEXT NOT NULL DEFAULT 'in_use', created_date TEXT, last_used_date TEXT,
        expiry_date TEXT, created_at TEXT NOT NULL, updated_at TEXT NOT NULL
      );
      CREATE TABLE incidents (
        id TEXT PRIMARY KEY, title TEXT NOT NULL, severity TEXT NOT NULL,
        description TEXT NOT NULL, status TEXT NOT NULL, created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL, timeline TEXT NOT NULL, service_name TEXT,
        source TEXT NOT NULL DEFAULT 'operator', detection_key TEXT,
        architecture_id TEXT NOT NULL DEFAULT ''
      );
      CREATE TABLE event_history (
        id TEXT PRIMARY KEY, event_type TEXT NOT NULL, severity TEXT NOT NULL DEFAULT 'info',
        message TEXT NOT NULL, source TEXT NOT NULL, payload TEXT NOT NULL DEFAULT '{}',
        created_at TEXT NOT NULL
      );
      INSERT INTO architectures VALUES
        ('legacy-a','Legacy architecture A','','{}',1,'2026-11-26T10:00:00.000Z','2026-11-26T10:00:00.000Z'),
        ('legacy-b','Legacy architecture B','','{}',0,'2026-11-26T10:00:00.000Z','2026-11-26T10:00:00.000Z');
      INSERT INTO ontology_resources(id,architecture_id,name,type,health,properties,updated_at) VALUES
        ('shared','legacy-a','Shared A','Service','healthy','{}','2026-11-26T10:00:00.000Z'),
        ('api','legacy-a','API A','Application','unknown','{}','2026-11-26T10:00:00.000Z'),
        ('shared','legacy-b','Shared B','Service','failed','{}','2026-11-26T10:00:00.000Z');
      INSERT INTO ontology_relationships VALUES
        ('legacy-rel','legacy-a','api','shared','dependsOn','directed','legacy edge','2026-11-26T10:00:00.000Z');
      INSERT INTO resource_observations(architecture_id,resource_id,value,observed_at,source,status,http_status,response_time_ms) VALUES
        ('legacy-a','shared','200','2026-11-26T10:00:00.000Z','legacy-test','healthy',200,12);
      INSERT INTO pipelines VALUES
        ('legacy-pipeline','Legacy pipeline','Jenkins','','','in_use',NULL,NULL,NULL,'2026-11-26T10:00:00.000Z','2026-11-26T10:00:00.000Z');
      INSERT INTO incidents VALUES
        ('legacy-incident','Legacy incident','high','Preserve me','open','2026-11-26T10:00:00.000Z',
         '2026-11-26T10:00:00.000Z','[]',NULL,'operator',NULL,'legacy-a');
      INSERT INTO event_history VALUES
        ('legacy-event','legacy.test','info','Preserve this event','migration-test','{}','2026-11-26T10:00:00.000Z');
    `);
    const tableNames = ["architectures", "ontology_resources", "ontology_relationships", "resource_observations", "pipelines", "incidents", "event_history"];
    const baseline = Object.fromEntries(tableNames.map(table => [
      table,
      legacyDb.prepare(`SELECT * FROM "${table}" ORDER BY rowid`).all()
    ]));
    legacyDb.close();
    legacyDb = null;

    const migrationPort = await availablePort();
    const migrationUrl = `http://127.0.0.1:${migrationPort}`;
    migrationServer = spawn(process.execPath, ["--disable-warning=ExperimentalWarning", "server.js"], {
      cwd: root,
      env: {
        ...process.env,
        HOST: "127.0.0.1",
        PORT: String(migrationPort),
        RESH_DATA_DIR: migrationDirectory,
        RESH_AUTO_DETECTION: "false"
      },
      stdio: ["ignore", "pipe", "pipe"]
    });
    migrationServer.stdout.on("data", chunk => { output += chunk.toString(); });
    migrationServer.stderr.on("data", chunk => { output += chunk.toString(); });

    const deadline = Date.now() + 15000;
    let health;
    while (Date.now() < deadline) {
      if (migrationServer.exitCode !== null) throw new Error(`Migration server exited:\n${output}`);
      try {
        const response = await fetch(`${migrationUrl}/api/health`, { signal: AbortSignal.timeout(500) });
        if (response.ok) {
          health = await response.json();
          break;
        }
      } catch {}
      await new Promise(resolve => setTimeout(resolve, 100));
    }
    assert.equal(health?.database, "connected", `Migration server did not become healthy:\n${output}`);

    migratedDb = new DatabaseSync(migrationPath, { readOnly: true });
    for (const table of tableNames) {
      const migratedRows = migratedDb.prepare(`SELECT * FROM "${table}" ORDER BY rowid`).all();
      assert.deepEqual(migratedRows, baseline[table], `${table} records must survive migration`);
    }
    const resourceKey = migratedDb.prepare("PRAGMA table_info(ontology_resources)").all()
      .filter(column => column.pk > 0)
      .sort((left, right) => left.pk - right.pk)
      .map(column => column.name);
    assert.deepEqual(resourceKey, ["architecture_id", "id"], "resource primary key must use architecture-scoped order");
    const relationshipForeignKeys = migratedDb.prepare("PRAGMA foreign_key_list(ontology_relationships)").all();
    for (const resourceColumn of ["source_id", "target_id"]) {
      const groups = new Map();
      for (const key of relationshipForeignKeys) {
        if (!groups.has(key.id)) groups.set(key.id, []);
        groups.get(key.id).push(key);
      }
      assert.ok([...groups.values()].some(group =>
        group.some(key => key.seq === 0 && key.from === "architecture_id" && key.to === "architecture_id") &&
        group.some(key => key.seq === 1 && key.from === resourceColumn && key.to === "id")
      ), `${resourceColumn} must reference a resource within the same architecture`);
    }
    const observationForeignKeys = migratedDb.prepare("PRAGMA foreign_key_list(resource_observations)").all();
    const observationGroups = new Map();
    for (const key of observationForeignKeys) {
      if (!observationGroups.has(key.id)) observationGroups.set(key.id, []);
      observationGroups.get(key.id).push(key);
    }
    assert.ok([...observationGroups.values()].some(group =>
      group.some(key => key.seq === 0 && key.from === "architecture_id" && key.to === "architecture_id") &&
      group.some(key => key.seq === 1 && key.from === "resource_id" && key.to === "id")
    ), "observations must reference a resource within the same architecture");
    assert.equal(migratedDb.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
    assert.deepEqual(migratedDb.prepare("PRAGMA foreign_key_check").all(), []);
    const architecture = await fetch(`${migrationUrl}/api/architectures`).then(response => response.json());
    assert.equal(architecture.architectures.length, baseline.architectures.length);

    const graphResponse = await fetch(`${migrationUrl}/api/architectures`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Migration relationship write check",
        resources: [{ id: "parent", name: "Parent" }, { id: "child", name: "Child" }],
        relationships: [{ source: "child", target: "parent", type: "dependsOn" }]
      })
    });
    assert.equal(graphResponse.status, 201);
    const createdGraph = await graphResponse.json();
    assert.equal(createdGraph.graph.relationships.length, 1);
  } finally {
    if (legacyDb) legacyDb.close();
    if (migratedDb) migratedDb.close();
    if (migrationServer.exitCode === null) {
      const exited = new Promise(resolve => migrationServer.once("exit", resolve));
      migrationServer.kill("SIGTERM");
      await Promise.race([exited, new Promise(resolve => setTimeout(resolve, 5000))]);
      if (migrationServer.exitCode === null) {
        migrationServer.kill();
        await Promise.race([exited, new Promise(resolve => setTimeout(resolve, 1000))]);
      }
    }
    for (const name of fs.readdirSync(migrationDirectory)) {
      const file = path.join(migrationDirectory, name);
      if (fs.statSync(file).isFile()) fs.chmodSync(file, 0o666);
    }
    fs.chmodSync(migrationDirectory, 0o777);
    fs.rmSync(migrationDirectory, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 });
  }
});
