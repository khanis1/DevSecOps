# DevSecOps Security Platform

A Streamlit MVP for scanning Git repositories for selected hardcoded-secret patterns, tracking finding changes across scans, persisting scan history, and exporting PDF reports.

## Capabilities

- Clone repositories over HTTPS or SSH from an allowlisted Git host.
- Scan repository files for selected AWS key, private-key header, API-token, and password-assignment patterns.
- Redact matched values in findings and reports.
- Generate deterministic finding fingerprints and classify findings as **new**, **resolved**, or **unchanged**.
- Store immutable scan snapshots and project history in SQLite.
- Export an actual PDF change report.
- Run automated tests with pytest.

## Requirements

- Python 3.10+
- Git 2.30+
- Network access and suitable credentials for private repositories (SSH key or Git credential helper).

## Install and run

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
streamlit run dashboard.py
```

Open the Streamlit URL shown in the terminal, enter a repository URL, and run a scan.

## Tests

```bash
python -m pip install -r requirements-dev.txt
python -m pytest -q
```

## Git host allowlist

By default, the scanner accepts `github.com`, `gitlab.com`, and `bitbucket.org`. To add approved self-hosted Git hosts, set `DEVSECOPS_ALLOWED_GIT_HOSTS` to a comma-separated list of hostnames before starting Streamlit, for example:

```bash
DEVSECOPS_ALLOWED_GIT_HOSTS=github.com,gitlab.com,git.internal.example streamlit run dashboard.py
```

Do not embed credentials or access tokens in repository URLs. Configure an SSH key or a Git credential helper on the machine running the dashboard.

## Data

- SQLite database: `devsecops.db` in the current working directory.
- Database files and local secrets are excluded from Git.
- Repositories are cloned into temporary directories and removed after each scan.

## Security scope and production caveats

This is a lightweight secret-pattern scanner, not a complete SAST/SCA/container/IaC security platform. Pattern matching can produce false positives and false negatives. Add and enforce dedicated tools such as Gitleaks, Semgrep, and Trivy in CI for broader coverage.

Before exposing this app to untrusted users or the public internet, add authentication and authorization, per-user project access controls, rate limits, scan concurrency/resource limits, audit logging, and a managed database/secrets solution. The Git-host allowlist is a defense-in-depth control, not a substitute for network egress restrictions. SSH scans use the host's configured SSH identity.

## Project structure

```text
dashboard.py              Streamlit user interface
scanner_engine.py         Git validation, cloning, secret detection, comparison
storage.py                SQLite scan history and snapshots
report_generator.py       PDF report generation
requirements.txt          Runtime dependencies
requirements-dev.txt      Test dependencies
tests/                    Automated tests
```
