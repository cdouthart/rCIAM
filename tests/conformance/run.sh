#!/usr/bin/env bash
# Runs OpenID Foundation conformance test plans against rCIAM using the
# suite's own CI runner (scripts/run-test-plan.py).
#
# Usage: tests/conformance/run.sh [--keep] [--keep-volumes] [--verbose] [--no-parallel]
#                                 [--plans FILE] [--plan SPEC]...
#   --keep           leave rCIAM + suite containers running afterwards
#   --keep-volumes   do not reset rCIAM volumes before starting
#   --verbose        runner prints details of unexpected failures/warnings (incl. an
#                    expected-failures template) and, after the run, full suite logs for
#                    every non-passing test are collected (see failures/ below)
#   --no-parallel    disable the runner's parallel test execution
#   --plans FILE     plan list file (default: plans.txt)
#   --plan SPEC      run only this plan spec (repeatable; overrides plans file)
#
# Output: everything is tee'd to the terminal and to
#   tests/conformance/.work/logs/<timestamp>/   (also symlinked as .work/logs/latest)
#     run.log               full script + runner output
#     summary.txt           args, versions, exit code
#     rciam.log, suite-server.log, suite-httpd.log, op-tls.log   container logs
#     results/              runner export (JSON/HTML per plan)
#     failures/             (--verbose) failures-summary.{md,json} + per-test suite logs
#
# Env:
#   OIDF_SUITE_REF   git ref of conformance-suite to use (default: release-v5.1.30 -> PIN THIS)
#   OIDF_SUITE_DIR   checkout location (default: tests/conformance/.work/conformance-suite)
#
# Requires: uv (https://docs.astral.sh/uv/) for the runner's Python environment.
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/../.." && pwd)"
WORK_DIR="$SCRIPT_DIR/.work"
SUITE_DIR="${OIDF_SUITE_DIR:-$WORK_DIR/conformance-suite}"
SUITE_REF="${OIDF_SUITE_REF:-release-v5.1.30}"
SUITE_URL="https://gitlab.com/openid/conformance-suite.git"
SUITE_PROJECT="rciam-oidf-suite"
NETWORK="rciam-conformance"
OP_HOST="op.rciam.test"
CONFORMANCE_SERVER="https://localhost:8443"
VENV_DIR="$WORK_DIR/venv"
STARTED_AT="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
RUN_ID="$(date +%Y%m%d-%H%M%S)"
SCRIPT_ARGS=("$@")

KEEP_STACK=0
KEEP_VOLUMES=0
VERBOSE=0
NO_PARALLEL=0
PLANS_FILE="$SCRIPT_DIR/plans.txt"
CLI_PLANS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --keep) KEEP_STACK=1 ;;
    --keep-volumes) KEEP_VOLUMES=1 ;;
    --verbose) VERBOSE=1 ;;
    --no-parallel) NO_PARALLEL=1 ;;
    --plans) PLANS_FILE="$2"; shift ;;
    --plan) CLI_PLANS+=("$2"); shift ;;
    -h|--help) sed -n 2,28p "${BASH_SOURCE[0]}"; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

# --- Logging: tee all output to the terminal and to a per-run log directory ----
LOG_DIR="$WORK_DIR/logs/$RUN_ID"
RESULTS_DIR="$LOG_DIR/results"
mkdir -p "$LOG_DIR" "$RESULTS_DIR"
ln -sfn "$LOG_DIR" "$WORK_DIR/logs/latest"
RUN_LOG="$LOG_DIR/run.log"
exec > >(tee -a "$RUN_LOG") 2>&1
TEE_PID=$!

RCIAM_COMPOSE=(-f "$REPO_ROOT/docker-compose.yml" -f "$SCRIPT_DIR/docker-compose.conformance.yml")
SUITE_COMPOSE=(-p "$SUITE_PROJECT" -f "$SUITE_DIR/docker-compose.yml" -f "$SCRIPT_DIR/docker-compose.suite.override.yml")

log() { echo "[conformance] $*"; }

RUNNER_RC=""

collect_container_logs() {
  log "Saving container logs to $LOG_DIR"
  docker compose "${RCIAM_COMPOSE[@]}" logs --no-color --timestamps rciam >"$LOG_DIR/rciam.log" 2>&1 || true
  docker compose "${RCIAM_COMPOSE[@]}" logs --no-color --timestamps op-tls >"$LOG_DIR/op-tls.log" 2>&1 || true
  RCIAM_CONF_WORK_DIR="$WORK_DIR" docker compose "${SUITE_COMPOSE[@]}" logs --no-color --timestamps server >"$LOG_DIR/suite-server.log" 2>&1 || true
  RCIAM_CONF_WORK_DIR="$WORK_DIR" docker compose "${SUITE_COMPOSE[@]}" logs --no-color --timestamps httpd >"$LOG_DIR/suite-httpd.log" 2>&1 || true
}

cleanup() {
  local code=$?
  trap - EXIT
  set +e
  collect_container_logs
  {
    echo "started_at: $STARTED_AT"
    echo "finished_at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "args: ${SCRIPT_ARGS[*]:-<none>}"
    echo "suite_ref: $SUITE_REF"
    echo "suite_commit: $(git -C "$SUITE_DIR" rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "rciam_commit: $(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || echo unknown)"
    echo "verbose: $VERBOSE"
    echo "runner_exit_code: ${RUNNER_RC:-not-run}"
    echo "script_exit_code: $code"
  } >"$LOG_DIR/summary.txt"
  log "Logs and results: $LOG_DIR"
  if [[ "$KEEP_STACK" -eq 0 ]]; then
    log "Tearing down stacks..."
    RCIAM_CONF_WORK_DIR="$WORK_DIR" docker compose "${SUITE_COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    docker compose "${RCIAM_COMPOSE[@]}" down -v --remove-orphans >/dev/null 2>&1 || true
    docker network rm "$NETWORK" >/dev/null 2>&1 || true
  else
    log "Keeping stacks running (--keep)."
  fi
  # Flush the tee'd output before exiting so the log is complete.
  exec >&- 2>&-
  wait "$TEE_PID" 2>/dev/null
  exit "$code"
}
trap cleanup EXIT

for bin in docker git openssl curl uv; do
  command -v "$bin" >/dev/null || { echo "Missing required tool: $bin" >&2; exit 1; }
done

mkdir -p "$WORK_DIR/certs" "$WORK_DIR/truststore"

# --- 1. Fetch + build the conformance suite (pinned) ---------------------------
if [[ ! -d "$SUITE_DIR/.git" ]]; then
  log "Cloning conformance suite ($SUITE_REF)..."
  git clone --depth 1 --branch "$SUITE_REF" "$SUITE_URL" "$SUITE_DIR"
fi
# Older suite releases build the httpd image FROM debian:buster, whose apt repos
# moved to archive.debian.org (EOL). Patch the throwaway checkout so it still builds.
# Not needed (and skipped) on suite versions that use a supported base image.
HTTPD_DOCKERFILE="$SUITE_DIR/httpd/Dockerfile"
if grep -q '^FROM debian:buster' "$HTTPD_DOCKERFILE" && ! grep -q 'archive.debian.org' "$HTTPD_DOCKERFILE"; then
  log "Patching httpd Dockerfile to use archive.debian.org (buster is EOL)..."
  sed -i "/^FROM debian:buster/a RUN sed -i 's|deb.debian.org|archive.debian.org|g; s|security.debian.org|archive.debian.org|g; /buster-updates/d' /etc/apt/sources.list \\\\\n\t\&\& echo 'Acquire::Check-Valid-Until \"false\";' > /etc/apt/apt.conf.d/99archive" "$HTTPD_DOCKERFILE"
fi

if [[ ! -f "$SUITE_DIR/target/fapi-test-suite.jar" ]]; then
  log "Building suite jar via builder-compose.yml (first run is slow)..."
  # Run maven directly (rather than builder-compose.yml) so we can: pre-create the
  # cache dir with host ownership (Docker would create it root/nobody-owned and
  # unwritable under rootless/userns setups) and add :Z for SELinux hosts (Fedora/RHEL).
  mkdir -p "$WORK_DIR/m2"
  chmod a+rwx "$WORK_DIR/m2"
  chmod -R a+rwX "$SUITE_DIR"   # throwaway checkout; container user may be remapped
  docker run --rm \
    -v "$WORK_DIR/m2:/root/.m2:Z" \
    -v "$SUITE_DIR:/usr/src/mymaven:Z" \
    -w /usr/src/mymaven \
    maven:3-eclipse-temurin-17 \
    mvn -B clean package -DskipTests=true
fi

# --- 2. TLS cert for the OP front-end + JVM truststore for the suite -----------
if [[ ! -f "$WORK_DIR/certs/op.crt" ]]; then
  log "Generating self-signed cert for $OP_HOST..."
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout "$WORK_DIR/certs/op.key" -out "$WORK_DIR/certs/op.crt" \
    -subj "/CN=$OP_HOST" -addext "subjectAltName=DNS:$OP_HOST" >/dev/null 2>&1
  chmod 644 "$WORK_DIR/certs/op.key"   # test-only key; container user must read it
  rm -f "$WORK_DIR/truststore/truststore.jks"
fi
if [[ ! -f "$WORK_DIR/certs/suite-ca.crt" ]]; then
  log "Generating throwaway CA + leaf cert for OIDF suite httpd (localhost / localhost.emobix.co.uk)..."
  openssl req -x509 -newkey rsa:2048 -nodes -days 30 \
    -keyout "$WORK_DIR/certs/suite-ca.key" -out "$WORK_DIR/certs/suite-ca.crt" \
    -subj "/CN=rCIAM Conformance Suite Test CA" \
    -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign,cRLSign" >/dev/null 2>&1
  openssl req -newkey rsa:2048 -nodes \
    -keyout "$WORK_DIR/certs/suite.key" -out "$WORK_DIR/certs/suite.csr" \
    -subj "/CN=localhost.emobix.co.uk" >/dev/null 2>&1
  cat >"$WORK_DIR/certs/suite-leaf.ext" <<'EOF'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=DNS:localhost,DNS:localhost.emobix.co.uk,IP:127.0.0.1
EOF
  openssl x509 -req -days 30 \
    -in "$WORK_DIR/certs/suite.csr" \
    -CA "$WORK_DIR/certs/suite-ca.crt" -CAkey "$WORK_DIR/certs/suite-ca.key" -CAcreateserial \
    -out "$WORK_DIR/certs/suite.crt" \
    -extfile "$WORK_DIR/certs/suite-leaf.ext" >/dev/null 2>&1
  rm -f "$WORK_DIR/certs/suite.csr" "$WORK_DIR/certs/suite-leaf.ext" "$WORK_DIR/certs/suite-ca.srl"
  chmod 644 "$WORK_DIR/certs/suite-ca.key" "$WORK_DIR/certs/suite-ca.crt" \
    "$WORK_DIR/certs/suite.key" "$WORK_DIR/certs/suite.crt"
  chcon -R -t container_file_t -l s0 "$WORK_DIR/certs" 2>/dev/null || true
fi
if [[ ! -f "$WORK_DIR/truststore/truststore.jks" ]]; then
  log "Building JVM truststore (default CAs + OP cert)..."
  docker run --rm -v "$WORK_DIR:/work:Z" eclipse-temurin:17-jre bash -c '
    set -e
    cp "$JAVA_HOME/lib/security/cacerts" /work/truststore/truststore.jks
    chmod u+w /work/truststore/truststore.jks
    keytool -importcert -noprompt -alias rciam-op -file /work/certs/op.crt \
      -keystore /work/truststore/truststore.jks -storepass changeit
    chmod a+r /work/truststore/truststore.jks'
fi

# --- 3. Start rCIAM (+TLS front-end) and the suite -----------------------------
docker network inspect "$NETWORK" >/dev/null 2>&1 || docker network create "$NETWORK" >/dev/null

if [[ "$KEEP_VOLUMES" -eq 0 ]]; then
  log "Resetting rCIAM volumes..."
  docker compose "${RCIAM_COMPOSE[@]}" down -v --remove-orphans
fi

log "Starting rCIAM stack..."
docker compose "${RCIAM_COMPOSE[@]}" up -d --build postgres valkey mailpit rciam op-tls suite-proxy

wait_for() {
  local name="$1" url="$2" tries="${3:-90}" i=1
  log "Waiting for $name ($url)..."
  while [[ "$i" -le "$tries" ]]; do
    curl -fsSk --max-time 3 "$url" >/dev/null 2>&1 && { log "$name ready."; return 0; }
    sleep 2; i=$((i + 1))
  done
  echo "ERROR: $name not ready: $url" >&2
  docker compose "${RCIAM_COMPOSE[@]}" logs --tail=80 rciam op-tls >&2 || true
  return 1
}
wait_for "rciam-server" "http://localhost:8080/readyz" 90

log "Starting OIDF conformance suite..."
RCIAM_CONF_WORK_DIR="$WORK_DIR" docker compose "${SUITE_COMPOSE[@]}" up -d
wait_for "conformance suite" "$CONFORMANCE_SERVER/api/runner/available" 120

# Verify the suite container can reach and trust the OP over TLS.
log "Checking discovery from inside the suite network..."
docker run --rm --network "$NETWORK" curlimages/curl:latest \
  -fsSk "https://$OP_HOST/t/conformance/.well-known/openid-configuration" >/dev/null \
  || { echo "ERROR: discovery not reachable via TLS front-end" >&2; exit 1; }

# --- 4. Python env for the suite's runner (managed by uv) ----------------------
log "Preparing Python environment with uv ($VENV_DIR)..."
[[ -x "$VENV_DIR/bin/python" ]] || uv venv --quiet "$VENV_DIR"
uv pip install --quiet --python "$VENV_DIR/bin/python" -r "$SCRIPT_DIR/requirements.txt"

# --- 5. Run plans via the suite's CI runner ------------------------------------
PLAN_ARGS=()
add_plan() {
  local spec="${1%%|*}" cfg="rciam.json"
  spec="$(echo "$spec" | xargs)"
  [[ "$1" == *"|"* ]] && cfg="$(echo "${1#*|}" | xargs)"
  PLAN_ARGS+=("$spec" "$SCRIPT_DIR/configs/$cfg")
}
if [[ "${#CLI_PLANS[@]}" -gt 0 ]]; then
  for p in "${CLI_PLANS[@]}"; do add_plan "$p"; done
else
  while IFS= read -r line; do
    line="${line%%#*}"
    [[ -z "$(echo "$line" | xargs)" ]] && continue
    add_plan "$line"
  done < "$PLANS_FILE"
fi
[[ "${#PLAN_ARGS[@]}" -gt 0 ]] || { echo "No plans selected." >&2; exit 1; }

log "Running ${#PLAN_ARGS[@]} plan/config args via run-test-plan.py (results: $RESULTS_DIR)"
RUNNER_FLAGS=()
[[ "$VERBOSE" -eq 1 ]] && RUNNER_FLAGS+=(--verbose)
[[ "$NO_PARALLEL" -eq 1 ]] && RUNNER_FLAGS+=(--no-parallel)

cd "$SUITE_DIR"
set +e
PYTHONUNBUFFERED=1 CONFORMANCE_SERVER="$CONFORMANCE_SERVER" CONFORMANCE_DEV_MODE=1 \
  "$VENV_DIR/bin/python" scripts/run-test-plan.py \
  "${RUNNER_FLAGS[@]}" \
  --export-dir "$RESULTS_DIR" \
  --expected-failures-file "$SCRIPT_DIR/expectations/expected-failures.json" \
  --expected-skips-file "$SCRIPT_DIR/expectations/expected-skips.json" \
  "${PLAN_ARGS[@]}"
rc=$?
set -e
RUNNER_RC="$rc"
log "run-test-plan.py exited with $rc"

if [[ "$VERBOSE" -eq 1 ]]; then
  log "Collecting detailed failure information from the suite..."
  "$VENV_DIR/bin/python" "$SCRIPT_DIR/collect_failures.py" "$CONFORMANCE_SERVER" "$LOG_DIR/failures" \
    || log "WARNING: failure collection failed (see output above)"
fi
exit "$rc"
