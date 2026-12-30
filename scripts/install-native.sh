#!/usr/bin/env bash
# Native Linux installation for Sentinel (Docker is not required).
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PYTHON_BIN="${PYTHON_BIN:-python3}"
VENV_DIR="${VENV_DIR:-$ROOT_DIR/.venv}"
DATA_DIR="${SENTINEL_DATA_DIR:-$ROOT_DIR/data}"
WORKSPACE_DIR="${SENTINEL_WORKSPACE:-$ROOT_DIR/workspace}"

if ! command -v "$PYTHON_BIN" >/dev/null 2>&1; then
  echo "Python 3 is required." >&2
  exit 1
fi

"$PYTHON_BIN" - <<'PY'
import sys
if sys.version_info < (3, 11):
    raise SystemExit("Python 3.11 or newer is required.")
PY

mkdir -p "$DATA_DIR" "$WORKSPACE_DIR"
"$PYTHON_BIN" -m venv "$VENV_DIR"
"$VENV_DIR/bin/python" -m pip install --upgrade pip wheel
"$VENV_DIR/bin/pip" install -r "$ROOT_DIR/backend/requirements.txt" -r "$ROOT_DIR/backend/requirements-scanners.txt"
export PATH="$VENV_DIR/bin:$PATH"

install_scanner() {
  local name="$1"
  if ! command -v "$name" >/dev/null 2>&1; then
    echo "WARNING: $name is not installed. Install it separately to enable that scanner." >&2
  fi
}
for scanner in semgrep gitleaks trivy zap.sh redis-server; do install_scanner "$scanner"; done

if [[ ! -f "$ROOT_DIR/.env" ]]; then
  cp "$ROOT_DIR/.env.example" "$ROOT_DIR/.env"
  chmod 600 "$ROOT_DIR/.env"
  echo "Created .env. Configure secrets, API_ACCESS_TOKEN, ZAP_API_URL and allowlists before starting."
fi

echo "Native prerequisites installed."
echo "1. Start Redis (install redis-server if it is not available):"
echo "  redis-server --daemonize yes"
echo "2. Start OWASP ZAP (install zap.sh if it is not available):"
echo "  set -a; source '$ROOT_DIR/.env'; set +a"
echo "  zap.sh -daemon -host 127.0.0.1 -port 8080 -config api.key=\"\$ZAP_API_KEY\" -config api.addrs.addr.name=127.0.0.1 -config api.addrs.addr.regex=false"
echo "3. Start the API:"
echo "  set -a; source '$ROOT_DIR/.env'; set +a"
echo "  SCAN_WORKSPACE='$WORKSPACE_DIR' DATABASE_PATH='$DATA_DIR/devsecops.db' DATABASE_URL='sqlite:///$DATA_DIR/devsecops.db' REDIS_URL='redis://127.0.0.1:6379/0' ZAP_API_URL='http://127.0.0.1:8080' '$VENV_DIR/bin/uvicorn' app.main:app --app-dir '$ROOT_DIR/backend' --host 127.0.0.1 --port 8000"
echo "4. Start the Celery worker in another terminal:"
echo "  set -a; source '$ROOT_DIR/.env'; set +a"
echo "  SCAN_WORKSPACE='$WORKSPACE_DIR' DATABASE_PATH='$DATA_DIR/devsecops.db' DATABASE_URL='sqlite:///$DATA_DIR/devsecops.db' REDIS_URL='redis://127.0.0.1:6379/0' ZAP_API_URL='http://127.0.0.1:8080' '$VENV_DIR/bin/celery' -A app.celery_app:celery_app worker --loglevel=INFO --queues=repository,dast --concurrency=2 --workdir='$ROOT_DIR/backend'"
echo "5. Build the dashboard with Node.js 22: cd '$ROOT_DIR/frontend' && npm ci && npm run build"
