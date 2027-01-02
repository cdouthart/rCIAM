#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"

KEEP_STACK=0
KEEP_VOLUMES=0
NO_BUILD=0
SUITE_ARGS=()

for arg in "$@"; do
  case "$arg" in
    --keep)
      KEEP_STACK=1
      ;;
    --keep-volumes)
      KEEP_VOLUMES=1
      ;;
    --no-build)
      NO_BUILD=1
      ;;
    *)
      SUITE_ARGS+=("$arg")
      ;;
  esac
done

COMPOSE_FILES=(-f "$REPO_ROOT/docker-compose.yml" -f "$SCRIPT_DIR/docker-compose.test.yml")

cleanup() {
  local exit_code=$?
  if [[ "$KEEP_STACK" -eq 0 ]]; then
    echo "[run.sh] Tearing down Docker Compose stack..."
    docker compose "${COMPOSE_FILES[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
  else
    echo "[run.sh] Keeping Docker Compose stack running (--keep)."
  fi
  exit "$exit_code"
}
trap cleanup EXIT

if [[ ! -d "$SCRIPT_DIR/node_modules/playwright-core" ]]; then
  echo "[run.sh] Installing functional test dependencies..."
  PLAYWRIGHT_SKIP_BROWSER_DOWNLOAD=1 npm --prefix "$SCRIPT_DIR" install
fi

if [[ "$KEEP_VOLUMES" -eq 0 ]]; then
  echo "[run.sh] Resetting Docker Compose volumes..."
  docker compose "${COMPOSE_FILES[@]}" down -v --remove-orphans
fi

echo "[run.sh] Starting Docker Compose stack..."
if [[ "$NO_BUILD" -eq 1 ]]; then
  docker compose "${COMPOSE_FILES[@]}" up -d --no-build
else
  docker compose "${COMPOSE_FILES[@]}" up -d --build
fi

wait_for_url() {
  local name="$1"
  local url="$2"
  local max_attempts="${3:-90}"
  local attempt=1
  echo "[run.sh] Waiting for $name ($url)..."
  while [[ "$attempt" -le "$max_attempts" ]]; do
    if curl -fsS --max-time 3 "$url" >/dev/null 2>&1; then
      echo "[run.sh] $name is ready."
      return 0
    fi
    sleep 2
    attempt=$((attempt + 1))
  done
  echo "[run.sh] ERROR: $name did not become ready in time ($url)." >&2
  docker compose "${COMPOSE_FILES[@]}" ps >&2 || true
  docker compose "${COMPOSE_FILES[@]}" logs --tail=80 rciam bff mcp >&2 || true
  return 1
}

wait_for_url "rciam-server" "http://localhost:8080/readyz" 90
wait_for_url "rciam-bff" "http://localhost:3000/bff/me" 60
wait_for_url "rciam-mcp" "http://localhost:8090/healthz" 60
wait_for_url "mailpit" "http://localhost:8025/api/v1/messages" 60

if [[ "${#SUITE_ARGS[@]}" -eq 0 ]]; then
  SUITES=(
    "$SCRIPT_DIR/suites/01-bootstrap-smoke.test.mjs"
    "$SCRIPT_DIR/suites/02-admin-ui.test.mjs"
    "$SCRIPT_DIR/suites/03-interactive-local-and-mfa.test.mjs"
    "$SCRIPT_DIR/suites/04-interactive-federation.test.mjs"
    "$SCRIPT_DIR/suites/05-nhi-flows.test.mjs"
    "$SCRIPT_DIR/suites/06-live-session.test.mjs"
    "$SCRIPT_DIR/suites/08-oidc-single-logout.test.mjs"
    "$SCRIPT_DIR/suites/09-lockout-ratelimit-hibp.test.mjs"
    "$SCRIPT_DIR/suites/10-observability-metrics.test.mjs"
    "$SCRIPT_DIR/suites/11-webauthn-passkey.test.mjs"
    "$SCRIPT_DIR/suites/12-event-webhooks.test.mjs"
    "$SCRIPT_DIR/suites/13-organizations-hrd.test.mjs"
    "$SCRIPT_DIR/suites/14-rbac.test.mjs"
    "$SCRIPT_DIR/suites/15-federated-linking.test.mjs"
  )
else
  SUITES=("${SUITE_ARGS[@]}")
fi

echo "[run.sh] Running functional test suites sequentially..."
node --test --test-concurrency=1 "${SUITES[@]}"
