# Sentinel · Advanced DevSecOps Platform

Sentinel is a security-operations workbench that orchestrates established scanning engines and consolidates their evidence. It is designed as a starting point for an enterprise DevSecOps product—not as a claim of feature parity with commercial Snyk or CodeRabbit offerings.

## Integrated security engines

| Capability | Engine | Coverage |
|---|---|---|
| SAST | Semgrep + Bandit | Multi-rule static source analysis and Python-specific security checks |
| SCA | Trivy | Dependency CVEs, license signals, and CycloneDX SBOM export |
| Secrets | Gitleaks + Trivy | Credential and secret detection; secret values are excluded from stored findings |
| IaC | Trivy | Infrastructure and configuration misconfiguration checks |
| DAST | OWASP ZAP | In-scope spidering, passive baseline checks, optional AJAX spider discovery, and operator-gated active testing |
| Code quality | Ruff + Radon | Python linting, cyclomatic complexity and maintainability index |
| Pull-request review | CodeRabbit GitHub App | Read CodeRabbit review summaries and inline PR comments |

The platform normalizes scanner output, records scan history in PostgreSQL, and generates detailed multi-section PDF assessments plus SARIF 2.1.0 exports for compatible code-scanning workflows. Scanner errors are shown as failed/partial coverage, never as a clean result.

## Architecture

- `backend/`: FastAPI control plane, scanner adapters, tenant-scoped SQLAlchemy persistence, GitHub review ingestion and PDF reporting.
- `frontend/`: React/Vite responsive security dashboard.
- `docker-compose.yml`: PostgreSQL, Redis, FastAPI, Celery worker, React frontend and OWASP ZAP.
- `workspace/`: local mount point for repositories to scan. Do not commit application source code or secrets into this folder.

## Start locally

Prerequisites: Docker Engine, Docker Compose, and network access to download the scanner images/binaries.

```bash
mkdir -p workspace
cp .env.example .env
# Edit .env and set API_ACCESS_TOKEN (32+ random characters) and a unique, long ZAP_API_KEY; set DAST_ALLOWED_HOSTS only to approved hosts.
docker compose up --build
```

- Dashboard: http://localhost:5173
- API: http://localhost:8000
- OpenAPI documentation: http://localhost:8000/docs

You can either paste an HTTPS/SSH repository URL in the dashboard for a managed clone, or place a local checkout in `workspace/` and provide its container path, for example `/workspace/my-project`. Remote Git hosts are restricted by `GIT_ALLOWED_HOSTS` (default: github.com, gitlab.com, bitbucket.org). Remote scans clone the complete history so Gitleaks can inspect historical commits; large repositories may take longer. For private GitHub repositories, set `GITHUB_TOKEN` to a fine-grained token with repository contents read access. The same token can be used to read CodeRabbit PR review comments.

The backend image installs Semgrep, Bandit, Gitleaks, Trivy, Ruff and Radon. PostgreSQL stores scan/job data, Redis brokers Celery work, and the dedicated worker executes scanners outside the FastAPI request process. OWASP ZAP runs as a separate service. The API container is not given access to the Docker socket.

## DAST authorization and network safety

Set `DAST_ALLOWED_HOSTS` to a comma-separated list of explicitly approved public hostnames. The DAST adapter rejects targets outside this list and blocks targets resolving to private, loopback or link-local addresses. The ZAP adapter creates a per-scan context scoped to the exact allowlisted hostname and target port before spidering or active testing. The default integration uses ZAP passive baseline checks. Active scans are available only when `DAST_ACTIVE_ENABLED=true` is set by the platform operator and the requester confirms written authorization and an approved test window. Active testing can affect target behavior and must be limited to approved staging assets.

Only test systems for which you have written authorization. Use staging, a defined test window, and an approved rollback plan. DNS validation in the application is not a substitute for network-level egress controls; production deployments must firewall the ZAP worker so it can reach only approved targets.

Set a non-default `ZAP_API_KEY` in the deployment environment. Do not expose the ZAP daemon API publicly.

## CodeRabbit integration

Install the official CodeRabbit GitHub App on repositories whose pull requests should be reviewed. Set `GITHUB_TOKEN` to a fine-grained token with read access to pull requests and review comments. The dashboard can then ingest CodeRabbit-authored reviews and inline comments by specifying `owner/repository/number`.

This is an integration with CodeRabbit's GitHub review output. It does not reimplement or claim equivalence with CodeRabbit's proprietary AI reviewer.

## API endpoints

- `GET /health` — service health.
- `GET /api/v1/scanners` — scanner catalogue.
- `POST /api/v1/assets` / `GET /api/v1/assets` — register and list tenant-scoped assets.
- `POST /api/v1/normalized-findings` / `GET /api/v1/normalized-findings` — ingest and list normalized findings.
- `POST /api/v1/scans/repository` — run repository scanners against a mounted workspace directory.
- `POST /api/v1/scans/dast` — run a ZAP passive baseline scan against an allowlisted URL.
- `GET /api/v1/scans` and `GET /api/v1/scans/{id}` — scan history and evidence.
- `GET /api/v1/reviews/github/{owner}/{repo}/{number}` — retrieve PR reviews and CodeRabbit comments.
- `GET /api/v1/reports/{id}.pdf` — generate a multi-section PDF assessment.\n- `GET /api/v1/reports/{id}.sarif` — export SARIF 2.1.0 for compatible code-scanning systems.
- `GET /api/v1/reports/{id}.sbom.json` — download the generated CycloneDX SBOM when Trivy completes SBOM generation.

## Tests and build

```bash
cd backend
python -m pip install -r requirements.txt
python -m pytest -q
```

```bash
cd frontend
npm install
npm run build
```

GitHub Actions validates backend tests, frontend compilation, and both container builds.

## Important production requirements

This branch is an advanced integration foundation, not yet a production-ready multi-tenant SaaS. Before exposing it to users, implement:
1. SSO/OIDC authentication and role-based authorization.
2. Tenant and project-level isolation.
3. Asynchronous scan queue, worker concurrency limits, cancellation and timeouts.
4. GitHub App/OAuth installation flow instead of shared personal tokens.
5. Managed PostgreSQL, object storage for immutable scan artifacts, and audit events.
6. Scanner image signature verification, pinned rulesets and reproducible versions.
7. Network egress policy for DAST, repository allowlisting, and SSRF defenses.
8. Finding triage, ownership, SLA, exception expiry, suppression and remediation workflows.
9. SBOM retention, license policy, reachability analysis, and SARIF export.
10. A security review and operational load test before production deployment.

Commercial products provide additional proprietary vulnerability intelligence, exploitability analysis, reachability, policy engines, and workflow features. This project uses open-source engines and should not be represented as feature-equivalent to those services.


## Runtime integration settings

Open **Settings** in the dashboard to configure a GitLab instance URL, a GitLab access token, repository host allowlists, and the default DAST server URL / DAST hostname allowlist. GitLab tokens are encrypted in the existing local settings store and are never returned by the settings API. Use a GitLab token with the minimum required repository read permissions.

Before first startup, generate a persistent Fernet encryption key and place it in `.env` as `SETTINGS_ENCRYPTION_KEY`:

```bash
python -c "import base64,secrets; print(base64.urlsafe_b64encode(secrets.token_bytes(32)).decode())"
```

Keep this key backed up securely. Losing it makes saved integration credentials unreadable. Do not commit `.env` or the key to source control.

For private GitLab repositories, use an HTTPS clone URL and allowlist the exact GitLab hostname. DAST only accepts hosts explicitly listed in Settings. Private/internal DAST targets are blocked unless the operator explicitly enables the advanced private-network option; active DAST remains disabled unless enabled in the deployment environment and requires per-scan authorization confirmation.

## Native Linux deployment (without Docker)

Docker is optional. On Ubuntu 22.04/24.04 or a compatible Linux host, install Python 3.11+ and Node.js 22+, then run:

```bash
chmod +x scripts/install-native.sh
./scripts/install-native.sh
```

The script installs the Python backend plus Semgrep, Ruff and Radon into a virtual environment. Install Gitleaks and Trivy using their official signed package repositories / release instructions, and run OWASP ZAP as a separate daemon; configure ZAP_API_URL and ZAP_API_KEY. Verify binary provenance and pin versions in production. The script creates local data/workspace directories and does not install Docker. Configure `.env` before starting the API. For production, set `APP_ENV=production` and a unique `API_ACCESS_TOKEN` with at least 32 characters. Configure a reverse proxy with TLS and restrict the API and ZAP daemon to trusted networks.

A hardened systemd unit template is available at `deploy/sentinel-api.service`. Review paths, service user, environment file, scanner access, and filesystem permissions before enabling it.

## API access control

When `API_ACCESS_TOKEN` is set, API routes and OpenAPI documentation require `Authorization: Bearer <token>` (or `X-API-Key`). The dashboard Settings page accepts the token for the current browser tab session. The API refuses requests if the token is missing or shorter than 32 characters. For local development only, `ALLOW_UNAUTHENTICATED=true` turns the check off (ignored when `APP_ENV=production`). The health endpoint remains unauthenticated for liveness probes. This single-token control is a deployment safeguard, not a replacement for OIDC/SSO, RBAC, or tenant isolation.

## Scan jobs and finding lifecycle

Repository and DAST scans are submitted as background jobs. The API returns a `job_id` immediately; query `GET /api/v1/jobs/{job_id}` for queued/running/completed/failed/interrupted state. Worker concurrency and queue capacity are controlled with `SCAN_WORKERS` and `SCAN_QUEUE_SIZE` (limits apply per API process). Celery workers are separate from API processes. Configure worker concurrency and time limits in the deployment environment. Active ZAP scans default to a 60-minute deadline (`DAST_ACTIVE_TIMEOUT_SECONDS=3600`, maximum 4200 seconds), with Celery soft/hard limits of 5200/5400 seconds. Increase these only within the configured maximum and for approved test windows and appropriately sized worker capacity. The Scan Jobs view displays current ZAP stage and active-scan percentage. Jobs and scan history are persisted in PostgreSQL. Celery retains queued tasks across API restarts; running jobs are marked failed during API startup recovery if they were not completed.

Trivy also attempts a CycloneDX SBOM export; the Reports page exposes an SBOM download when that artifact is available. License findings are normalized separately from CVE findings. Findings are available through `GET /api/v1/findings`. Use `PATCH /api/v1/findings/{finding_id}` to update status, assignee, and triage notes. Supported statuses are Open, In Progress, Resolved, False Positive, and Risk Accepted. Risk acceptance requires a current/future expiry date and a documented owner/justification from the dashboard. Triage state is keyed by project and finding ID, and survives subsequent scans.

## SAST rule configuration

Semgrep rules are configured through `SEMGREP_CONFIGS`, a comma-separated list of registry packs or local rule paths. The default is `p/default,p/security-audit,p/owasp-top-ten` (built-in Sentinel rules always run; if a registry pack is unavailable, successful packs are retained and the scan is marked partial); production teams should pin and review the rule packs used by their CI policy rather than relying indefinitely on a moving automatic ruleset. Semgrep metrics are disabled for scanner execution.

The platform also ships a small reviewed Python security ruleset at `backend/rules/semgrep/sentinel-python.yml` covering high-risk subprocess shell execution, disabled TLS verification, unverified SSL contexts, and dynamic `eval`. These are baseline patterns, not a replacement for application-specific taint rules or manual review.


## GitLab API access inventory

The Settings page includes an encrypted multi-instance GitLab credential vault. Add one entry for each GitLab instance or access token:

- **Connection name**: a descriptive label such as Production, Staging, or DR.
- **GitLab instance URL**: the HTTPS URL of the GitLab instance. Self-managed instances installed under a relative URL path are supported.
- **Access token**: personal, project, or group access token. The token is encrypted at rest with `SETTINGS_ENCRYPTION_KEY`; the API never returns the secret to the browser.
- **Token metadata**: for project/group tokens, also provide the GitLab project/group ID and access-token ID to enable remote revocation.

The inventory supports connection testing, editing, enabling/disabling, selecting the active instance, removing a credential from Sentinel, and revoking it in GitLab. **Remove locally** deletes only the encrypted Sentinel copy. **Revoke in GitLab** calls the GitLab API to invalidate the remote token and then removes its stored copy. Personal access tokens use GitLab's self-revoke endpoint; project/group access tokens use their project/group access-token revoke endpoint and therefore require the resource ID and token ID.

The GitLab dashboard's connection selector determines the credential and base URL used for project inventory and project access-token operations. Every request includes the selected credential ID; switching connections clears the previous project/token view and loads data from the newly selected GitLab instance. Repository cloning selects a stored, enabled credential matching the repository hostname.

Recommended token scopes and permissions depend on the operations you need. Use the minimum scopes required; project-token inventory and revocation require the appropriate Maintainer/Owner permissions. Never paste a token into an issue, log, or repository file.


## Phase 1 foundation: PostgreSQL and Celery

The Docker Compose deployment now provisions PostgreSQL 16, Redis 7, the FastAPI control plane, a Celery scanner worker, the React frontend, and OWASP ZAP. SQLAlchemy 2.x models and Alembic migrations define tenant-scoped scan history, jobs, assets, normalized finding records, and finding triage state. PostgreSQL row-level security is enabled and forced for these tables; application transactions set the tenant context from the authenticated bearer token.

Set `POSTGRES_PASSWORD` to a unique strong value in `.env`. The Compose API container applies Alembic migrations before starting. For native deployments, set `DATABASE_URL` and run:

```bash
cd backend
alembic upgrade head
# Optional one-time import of an existing SQLite scan history:
LEGACY_SQLITE_PATH=/data/devsecops.db python scripts/migrate_sqlite_to_postgres.py
celery -A app.celery_app:celery_app worker --loglevel=INFO --queues=repository,dast
```

Use either `API_ACCESS_TOKEN` for the default tenant or `TENANT_API_TOKENS` as a JSON object mapping tenant IDs to distinct 32+ character bearer tokens, for example `{"team-a":"<secret-a>","team-b":"<secret-b>"}`. Tenant identity is derived from the validated token, not from a caller-controlled tenant header. Scan/job APIs and storage queries are tenant scoped. PostgreSQL RLS provides a second enforcement layer.

Repository and DAST submissions are dispatched to Celery and return a `job_id` and `task_id`. Job states include `queued`, `running`, `succeeded`, `failed`, `cancelled`, and `partial`. Query `GET /api/v1/jobs/{job_id}`; request cancellation with `POST /api/v1/jobs/{job_id}/cancel`. Celery tasks have configurable hard and soft time limits. The current deployment uses separate repository and DAST queues, but does not yet provide independent concurrency pools for each individual scanner adapter.

The new SQLAlchemy finding model provides the normalized storage contract (including CVSS, CWE, package, location, ownership, SLA, JSON evidence and fingerprint fields). Existing scanner-result JSON and SARIF/PDF compatibility are retained while the scanner-to-normalized-finding ingestion path is migrated in a subsequent increment. Integration settings remain in the existing encrypted settings store and are not yet tenant-separated; do not treat this phase as complete multi-tenant SaaS isolation for GitLab credentials.


## Phase 3 — Advanced SAST (initial increment)

Bandit is integrated as an additional Python security-analysis engine alongside Semgrep. It emits normalized SAST findings with Bandit test IDs, severity, confidence context, source file and line. The platform strips repository-controlled Bandit configuration files from the isolated scan copy so a repository cannot silently suppress the platform's default checks. Bandit is installed in both the scanner image and native scanner requirements.

This increment is an initial Python-focused SAST expansion. The next Phase 3 increments are interprocedural/taint rule coverage, language-aware rule packs, framework-specific security checks, data-flow evidence, and baseline/delta analysis.

## Phase 4 — Advanced DAST (initial increment)

The DAST API now accepts an optional `ajax_spider` flag. When enabled, the ZAP worker runs its traditional in-scope spider and then the ZAP AJAX Spider before passive analysis. This improves route discovery for JavaScript-heavy applications. AJAX discovery is opt-in because it can increase scan duration and depends on the ZAP AJAX Spider add-on being available.

Active scanning remains separately operator-gated and requires explicit authorization confirmation. Host allowlisting, scope restriction, and network-level egress controls remain mandatory. The next Phase 4 increments are authenticated scan contexts, API/OpenAPI import, richer crawling profiles, request/response evidence, and DAST coverage metrics.
