# Shipernetes (Kubernetes Command Deck): Implementation Roadmap

Status: planning document. Put it at `docs/ROADMAP.md` in the repository.

## 1. Where the codebase stands today

| Area | What exists | Gap against the brief |
|---|---|---|
| Backend | Go binary with `--demo` only. Endpoints: `/healthz`, `/api/state`. | No Kubernetes connectivity, storage, authentication, RBAC, audit log, integrations, background jobs, metrics or tracing. |
| Mapper | Pure function turning a pod description into a game entity, with tests. | Only pods and nodes. No deployments, services, events or CRDs. |
| Rule engine | `Evidence`, `Rule`, `Evaluate`, one rule (OOM after rollout), with tests. | YAML rules and mappings are drafts the engine does not load yet. Only one rule. No correlation or incident grouping. |
| Demo data | Fake nodes and pods in `internal/demo`. | Works as the seed of the required simulation mode, but must be clearly labeled as simulation. |
| Web UI | One embedded page: cockpit, three panels, ten inspector tabs, palette, expand mode, relationship graph. | Real data: nodes, pods, namespaces, deployments derived from pod names. Browser-generated and labeled simulated: metrics, logs, events. Shown as "—": everything else. All other modules (incidents, security, repositories, GitOps, SLOs, catalog, runbooks, FinOps, copilot, audit) are absent. |
| CI | `go vet` and `go test` on push. | No integration, RBAC, API or end-to-end tests. |
| Repo | Apache-2.0, governance files, contributing guide. | None. |

Conclusion: the project is a working visual prototype plus a small, well-tested core. Every operational capability in the brief still needs its backend.

## 2. Non-negotiable rules (taken from the brief)

1. A feature counts as implemented only when backend, integration, permissions, error handling and UI all work.
2. Unconfigured integrations show a connection status and a setup workflow. They never show simulated data as real. Simulation mode is a separate, clearly marked mode.
3. RCA output labels each statement as Confirmed (observed in cluster or tool data), Correlated (happened near the failure) or Hypothesis (inferred), with confidence and links to evidence.
4. Nothing closes an incident, publishes a post-incident review (PIR), deletes an artifact, rolls back or remediates without an authorized person's explicit approval, and every such action is audited.
5. The AI can only call a predefined, permission-controlled action catalog. No arbitrary shell or unrestricted cluster operations.
6. Secret values never appear in logs, audit records, AI prompts or the generic inspector.
7. Kubernetes credentials live only on the server. Never in browser storage.
8. A failed integration degrades its own module only. The platform stays up.

## 3. Milestone overview

| Milestone | Goal | Needs a live cluster to start? |
|---|---|---|
| M1 Platform foundation | Config, storage, audit, RBAC, integration framework, Kubernetes connectivity, integration health | Only the last sub-step (M1.2) |
| M2 Observability and logs | Prometheus, OpenTelemetry, Loki, Log Explorer, traces | Yes |
| M3 Incidents and AI RCA | Correlation, incident detection, timeline, RCA, PIR | Yes |
| M4 Security operations | Trivy, Kubescape, kube-bench, Falco, posture | Yes |
| M5 Repository and GitOps hub | Registries, CI, Argo CD, traceability | Yes |
| M6 Platform intelligence | Catalog, dependency map, SLOs, capacity, FinOps, runbooks | Yes |
| M7 Enterprise hardening | Advanced access control, compliance, DR, acceptance testing | Yes |

## 4. M1: Platform foundation (full detail)

Split into four steps so work can start before a cluster exists.

| Step | Content | Cluster needed |
|---|---|---|
| M1.1 | Config loader, SQLite store, migrations, tamper-evident audit log, integration framework | No |
| M1.2 | Kubernetes connectivity with client-go informers, replacing demo data | Yes |
| M1.3 | Authentication (OIDC) and RBAC | No (a local identity provider is enough) |
| M1.4 | Integrations Hub UI and real connection status in the top bar | No |

### 4.1 Architecture changes

- **Single binary, modular packages.** Nothing talks to vendors from the UI. All vendor access goes through provider adapters on the server.
- **Storage:** SQLite through `modernc.org/sqlite` (pure Go, no C compiler needed, which matters on Windows). The store sits behind an interface so Postgres can replace it for team installs.
- **Credentials:** kubeconfig paths and secret references live in server config. Integration secrets are referenced as `env:NAME` or `file:PATH` and never stored in the database. Vault and cloud secret managers are added later as further reference types.
- **Audit:** an append-only table where each record stores the hash of the previous record, so tampering is detectable. A verify command checks the chain.
- **Integration framework:** one registry of providers, each reporting health independently, each wrapped in timeouts, retries and a circuit breaker.

Provider interface:

```go
type Provider interface {
    Kind() string
    Configure(cfg map[string]any, secrets SecretResolver) error
    Health(ctx context.Context) Health               // state, message, latency
    ValidatePermissions(ctx context.Context) []PermissionCheck
    Sync(ctx context.Context) SyncResult             // last success, items, error
    Close() error
}
// states: not_configured, connecting, healthy, degraded, failed
```

### 4.2 Updated project structure

```
cmd/shipernetes/main.go
internal/
  config/        # YAML + env loading, validation
  store/         # SQLite, migrations, Store interface
  audit/         # hash-chained records, verify
  rbac/          # roles, scopes, Allow(user, action, resource)
  auth/          # OIDC, sessions (M1.3)
  integrations/  # registry, Provider, health manager, circuit breaker
  kube/          # client-go connection, informers, impersonation (M1.2)
  mapper/ rules/ demo/ api/ web/   # existing
migrations/      # 001_init.sql
config.example.yaml
```

### 4.3 Database changes (`migrations/001_init.sql`)

```sql
CREATE TABLE users(id TEXT PRIMARY KEY, subject TEXT UNIQUE NOT NULL, email TEXT,
  display_name TEXT, created_at TEXT NOT NULL);
CREATE TABLE role_bindings(id INTEGER PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
  role TEXT NOT NULL CHECK(role IN ('viewer','responder','security_analyst','admin')),
  cluster TEXT NOT NULL DEFAULT '*', namespace TEXT NOT NULL DEFAULT '*',
  environment TEXT NOT NULL DEFAULT '*');
CREATE TABLE sessions(id TEXT PRIMARY KEY, user_id TEXT NOT NULL REFERENCES users(id),
  created_at TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE integrations(id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL,
  config_json TEXT NOT NULL, secret_ref TEXT, enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
CREATE TABLE integration_status(integration_id TEXT PRIMARY KEY REFERENCES integrations(id),
  state TEXT NOT NULL, message TEXT, last_ok_at TEXT, last_checked_at TEXT,
  consecutive_failures INTEGER NOT NULL DEFAULT 0);
CREATE TABLE audit_log(seq INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT NOT NULL,
  actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT, outcome TEXT NOT NULL,
  detail_json TEXT, prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
```

### 4.4 API contracts (all under `/api/v1`, JSON)

| Method and path | Purpose | Permission |
|---|---|---|
| `GET /healthz`, `GET /readyz` | Liveness and readiness (readiness checks the store) | none |
| `GET /api/v1/state` | Entities, as today (`/api/state` stays as an alias) | viewer |
| `GET /api/v1/mode` | `{"mode":"simulation"\|"live","clusters":[...]}` | viewer |
| `GET /api/v1/me` | Current user, roles, scopes | any signed-in user |
| `GET /api/v1/integrations` | List with status | viewer |
| `POST /api/v1/integrations` | Create (secrets by reference only) | admin |
| `POST /api/v1/integrations/{id}/test` | Run health and permission checks | admin |
| `DELETE /api/v1/integrations/{id}` | Disconnect (requires confirmation field) | admin |
| `GET /api/v1/audit?limit=&before=` | Page through audit records | admin, security_analyst |
| `GET /auth/login`, `/auth/callback`, `POST /auth/logout` | OIDC flow, HttpOnly session cookie | none |

Example integration status response:

```json
{"id":"loki-prod","kind":"loki","state":"degraded","message":"timeout after 5s",
 "lastOkAt":"2026-12-20T10:02:11Z","lastCheckedAt":"2026-12-20T10:07:11Z"}
```

### 4.5 UI implementation

- A mode banner: "Simulation mode" when running with `--demo`, otherwise the cluster name and a real connection lamp from `/api/v1/mode`.
- An Integrations Hub workspace (new expandable panel): one row per integration with state, last sync, error, and Test, Disconnect and Reconnect buttons. Unconfigured kinds show a setup form, not sample data.
- Metrics, logs and events from the browser generator stay only in simulation mode. In live mode they show "not connected" until M2.
- The user menu shows the signed-in user and role. Write buttons are hidden or disabled without permission, but the server enforces it.

### 4.6 Configuration (`config.example.yaml`)

```yaml
server: { addr: ":8080" }
store:  { driver: sqlite, path: "data/shipernetes.db" }
auth:
  mode: none            # none (local dev, shows a warning banner) | oidc
  oidc:
    issuer: "https://idp.example.com"
    clientId: "shipernetes"
    clientSecretRef: "env:OIDC_CLIENT_SECRET"
    redirectUrl: "http://localhost:8080/auth/callback"
clusters:
  - { name: dev, kubeconfig: "C:\\Users\\Henry\\.kube\\k3s.yaml", environment: development }
```

### 4.7 Commands (PowerShell, from the repo root)

```powershell
# M1.1
go get modernc.org/sqlite gopkg.in/yaml.v3
mkdir internal\config, internal\store, internal\audit, internal\rbac, internal\integrations, migrations
# M1.2
go get k8s.io/client-go@latest k8s.io/apimachinery@latest k8s.io/api@latest
mkdir internal\kube
# M1.3
go get github.com/coreos/go-oidc/v3/oidc golang.org/x/oauth2
mkdir internal\auth
# verify at every step
go vet ./...; go test ./...
```

### 4.8 Tests

- **Unit:** config validation, migrations apply cleanly and twice, audit chain (append, verify, detect a changed row), RBAC decision table (role x scope x action, including namespace and environment separation).
- **API:** every endpoint with `httptest`, including 401 and 403 cases.
- **Integration failure:** a provider that hangs or errors must not block `/readyz` or other providers, and the circuit breaker opens after repeated failures.
- **Kubernetes (M1.2):** client-go fake clientset in unit tests, plus a CI job against a `kind` cluster.
- **Security:** no secret value appears in any log line, audit record or API response (test with a known marker value).
- **Credentials:** a test asserts no kubeconfig content or token is ever returned by the API.

### 4.9 Acceptance criteria

1. With no cluster configured, the app starts, reports mode "simulation" if `--demo`, otherwise shows "not configured" with a setup message.
2. With a cluster configured, the UI shows real nodes and pods, updated by watch events within a few seconds, and the connection lamp reflects a stopped cluster within 15 seconds.
3. Every write endpoint writes an audit record, and `shipernetes audit verify` passes on an untouched database and fails after manual tampering.
4. A viewer cannot call admin endpoints (403), and a namespace-scoped user cannot see other namespaces.
5. Killing one integration's endpoint changes only that integration's state.
6. No secret, token or kubeconfig content is reachable from the browser or logs.

## 5. M2 to M7 (outline, to be expanded when each starts)

### M2 Observability and Log Intelligence
- **Adapters:** Prometheus, Loki, OpenTelemetry collector or Tempo/Jaeger, Alertmanager. Common interfaces: `MetricsProvider`, `LogsProvider`, `TracesProvider`.
- **Backend:** streaming log endpoint (server-sent events), query proxy with limits and pagination, label and time-range filters, regex and JSON parsing, export.
- **UI:** Log Explorer workspace with split view, severity highlighting, pause and resume. Metrics and Traces tabs in the inspector now read real data.
- **Tests:** query limits, large log volume, adapter timeout, log redaction of secrets.
- **Done when:** a pod's real logs and metrics render and match `kubectl logs` and Prometheus results.

### M3 Incident Management and AI RCA
- **Backend:** event bus, incident detector (rules from the existing engine, extended), grouping and deduplication by shared cause (same deployment, node or time window), timeline builder, RCA assembler, PIR generator, MTTD/MTTA/MTTR calculation.
- **DB:** `incidents`, `incident_alerts`, `incident_events`, `investigations`, `findings` (with a `kind` of confirmed, correlated or hypothesis), `pirs` (draft, approved, published), `pir_actions`.
- **AI:** an analysis service that only receives redacted evidence and must cite evidence ids. Provider is pluggable. Rule-based findings work with no AI configured.
- **UI:** Incident Command Center and an expanded investigation workspace, with PIR editor, approve and Markdown export (PDF after).
- **Tests:** replay recorded incidents from `test/fixtures`, grouping correctness, "a hypothesis is never labeled confirmed", PIR cannot be published unapproved.
- **Done when:** a simulated OOM rollout produces one incident (not several), a timeline, a labeled RCA and an editable PIR.

### M4 Security Operations
- **Adapters:** Trivy (operator reports), Kubescape, kube-bench, Falco (events), later Kyverno and commercial scanners through one `ScannerProvider` interface.
- **Backend:** findings store, image-to-workload mapping, prioritization from severity, exploitability, exposure and workload criticality, posture scores with history.
- **UI:** Security Operations and Vulnerability Management workspaces, links from image to pods, deployments and namespaces.
- **Tests:** mapping correctness, prioritization table tests, adapter failure handling.
- **Done when:** a vulnerable running image appears with its pods and is ranked above an unused one.

### M5 Repository and GitOps Hub
- **Adapters:** Harbor, Artifactory, GHCR, ECR, ACR, GAR, generic OCI; Argo CD and Flux; GitHub Actions, GitLab, Jenkins, Azure DevOps.
- **Backend:** traceability chain (commit, pipeline, build, image digest, deployment, pod), version diffs, guided rollback with a required approval and audit record, signature and SBOM status via Cosign and provenance metadata.
- **Tests:** digest comparison, rollback preview, deletion requires confirmation and permission.
- **Done when:** from a running pod you can reach the exact commit and pipeline run that produced it.

### M6 Platform Intelligence
- **Service catalog** (owners, criticality, dependencies, docs), dependency map with blast-radius highlighting, SLO definitions with error budgets and burn-rate alerts, capacity forecasts and HPA/VPA suggestions based on collected data only, FinOps via OpenCost, notifications and escalation, **runbook engine** with a fixed action catalog (read-only diagnostics, human-approved remediation, optional auto-remediation only for explicitly allowed low-risk actions).
- **Done when:** a runbook runs end to end with approval, verification and audit, and its actions are limited to the catalog.

### M7 Enterprise Hardening
- SAML where needed, finer scopes, separate production and development permissions, approval workflows, compliance and audit reporting, retention policies, backup and restore, performance tests at large cluster sizes, security review, production acceptance testing.

## 6. Decisions needed

1. **Storage:** SQLite first, Postgres later. Is that acceptable?
2. **Identity for development:** a local OIDC provider (Dex or Keycloak) in `kind`, or `auth.mode: none` with a warning banner until M1.3?
3. **AI provider for M3:** which model provider, and may incident evidence leave your network (after redaction)?
4. **Deployment target:** single binary plus Helm chart, as currently assumed?
5. **License check** on any vendor SDKs before they are added.

## 7. Recommended next step

Start M1.1 now: it needs no cluster, it is the foundation everything else relies on, and it can be fully tested on your Windows machine. M1.2 follows once the VM cluster is ready.
