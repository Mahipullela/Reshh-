# Reshh

Local-first observability and incident-response dashboard. It serves the browser app and REST API from one Node.js process and persists incidents and telemetry samples in SQLite.

## Run on Windows

Requires Node.js 22.5 or newer; no npm install is needed.

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\start.ps1
```

Startup returns after a bounded HTTP health check and opens the dashboard in your default browser. It reuses an already healthy server, rejects an occupied port that is not Reshh, and logs server output under `data\`. The managed process ID, port, and script path are recorded in `data\reshh-server.json`. Stop the managed server with `powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\stop.ps1`. The dashboard is at `http://127.0.0.1:8000/`; health endpoint: `http://127.0.0.1:8000/api/health`. Change the port using `$env:PORT=8001` before starting. The server binds to loopback by default. Any non-loopback bind requires username/password authentication; startup fails closed if credentials are missing or the password is shorter than 16 characters. Public deployment additionally requires HTTPS termination, a firewall, and persistent storage.

## Verified and optional integrations

System CPU (computed from actual OS CPU counter deltas), memory, uptime, host, platform, core count, and process RSS come from Node.js operating-system/process APIs. Telemetry samples, incident lifecycle changes, evidence, and recovery checks are stored in SQLite under `RESH_DATA_DIR` (default: `data\`); the frontend refreshes every 15 seconds. Windows load average is omitted because Node.js does not provide a real Windows load-average reading.

Automatic host alerting is enabled by default. CPU at or above 90% or memory at or above 95% for three consecutive 15-second samples creates one persisted high-severity incident per metric. An alert is not automatically resolved; an operator must investigate and use the measured recovery workflow. Configure thresholds with `RESH_CPU_ALERT_THRESHOLD`, `RESH_MEMORY_ALERT_THRESHOLD`, and `RESH_ALERT_CONSECUTIVE_SAMPLES`; set `RESH_AUTO_DETECTION=false` to disable alert creation. The active policy is returned by `/api/settings` and `/api/metrics`.

Historical retention defaults to 30 days and is configurable in Settings from 1 to 3650 days. Expired telemetry samples, resource observations, and event-history records are pruned on startup, after a retention setting is saved, and every six hours. Incident records, pipeline inventory, and architecture data are not removed by this policy.

Docker integration executes `docker info` and `docker ps` and displays only daemon data those commands return. An installed CLI without a reachable daemon is shown as unavailable with the CLI's actual error.

Prometheus can be configured with its base URL and optional bearer token. Reshh calls `/-/healthy` and the Prometheus `/api/v1/query` endpoint for `up`, common node-exporter CPU/memory, and Windows-exporter CPU/memory series. Empty query results are shown as empty; exporter metrics are not synthesized.

```powershell
$env:PROMETHEUS_URL='http://127.0.0.1:9090/'
# Optional; only set this when your Prometheus endpoint requires bearer authentication.
$env:PROMETHEUS_BEARER_TOKEN='<your-token>'
```

Additional HTTP(S) health checks can be configured as a JSON array:

```powershell
$env:RESH_SERVICES='[{"name":"Orders API","url":"http://127.0.0.1:9000/health"}]'
```

Cloud integrations and log ingestion are not implemented. Root-cause evidence distinguishes operator-reported details from measured host telemetry and HTTP checks; the application does not assert an unverified cause or create sample incidents.

Incident transitions are persisted and must follow `open` → `acknowledged` → `investigating` → `recovery` → `resolved`. Evidence can be captured from actual host telemetry, actual monitored-service HTTP checks, or explicitly marked as an unverified operator note. Recovery requires selecting an actual configured monitored endpoint; a failed check prevents resolution, and a passing check plus an operator verification note are both recorded. The process writes structured HTTP and incident events to stdout.

## Ontology and architecture intelligence

Architecture definitions, ontology resources, relationships, teams, observations, impact results, diagnostics, alerts, and recovery records are persisted separately in SQLite and are isolated by architecture. Upload JSON containing `resources` or `nodes` and `relationships` or `edges`, with relationships in `dependsOn`, `communicatesWith`, `hostedOn`, `connectsTo`, `storesDataIn`, `providesServiceTo`, `managedBy`, `ownedBy`, or `partOf` form. Multiple architectures can be saved and switched without mixing graph data.

The Overview and Dependency Topology views display architecture-derived SVG graphs with node selection, drag, canvas pan/zoom, type filtering, failure simulation for operator-controlled testing, and Impact BFS highlighting. The graph offers exactly Architecture, Impact, and Responsibility modes. Responsibility Mapping is based only on persisted team/ownership fields; missing ownership is shown as Unassigned.

Resource `monitoringSource` values are real HTTP(S) health targets. Reshh polls configured sources every 30 seconds, records observations, marks stale observations/health after 5 minutes, and never labels an unavailable source as healthy. Prometheus and Docker statuses remain real probe results. Supported recovery operations are limited to operator-approved HTTP health-check verification or explicitly labeled local simulation; no arbitrary shell commands are executed.

## Protected network / public deployment

The browser UI and API are served from the same origin. To bind to a network interface, configure credentials before starting (keep the password in the hosting provider's secret store, never in source control):

```powershell
$env:HOST = '0.0.0.0'
$env:RESH_AUTH_USERNAME = 'operator'
$env:RESH_AUTH_PASSWORD = '<at-least-16-character-secret>'
$env:PORT = '8000'
$env:RESH_DATA_DIR = 'C:\reshh-data'
node .\server.js
```

Non-loopback binds always require authentication even if `RESH_AUTH_ENABLED=false`. The session is an HTTP-only, SameSite=Strict cookie with an eight-hour lifetime; network-bound cookies are marked Secure, so terminate HTTPS in front of the app. Sign-in is rate-limited. `/api/health` remains unauthenticated for platform health probes and returns only basic process/database health when authentication is required. Application APIs require sign-in. Sessions are held in process memory, so run one instance; use a shared production identity/session service and a server database before scaling beyond that.

On Render, set `HOST=0.0.0.0`, use Render's `PORT`, configure the two credential variables as secrets, and attach a persistent disk. Set `RESH_DATA_DIR` to the disk's mount path (for example `/var/data`). If the hosting proxy supplies and overwrites `X-Forwarded-For`, set `RESH_TRUST_PROXY=true` so sign-in throttling can distinguish client addresses; never trust forwarded headers when directly exposing the Node process. Without a persistent disk, SQLite records may be lost on redeploy/restart. Metrics on Render describe the Render instance, not a developer's Windows machine. SQLite plus a single process is not a high-availability deployment. This configuration improves access control and persistence but is not a production-readiness certification; review TLS/proxy configuration, backups, audit/retention requirements, and operational monitoring before making it public.
