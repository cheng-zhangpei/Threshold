#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SERVER_BIN="${MODE3_SERVER_BIN:-$ROOT/bin/server-linux}"
ADMIN_BIN="${MODE3_ADMIN_BIN:-$ROOT/bin/adminctl-linux}"
HTTP_PORT="${MODE3_HTTP_PORT:-28081}"
FIN_PORT="${MODE3_FIN_PORT:-28082}"
REDIS_PORT="${MODE3_REDIS_PORT:-26379}"
GRPC_PORT="${MODE3_GRPC_PORT:-25051}"
PROXY_PORT="${MODE3_PROXY_PORT:-29998}"
MASTER_SECRET="mode3-e2e-master-secret"
WORK="$(mktemp -d /tmp/threshold-mode3-e2e.XXXXXX)"
PIDS=()

cleanup() {
    for pid in "${PIDS[@]:-}"; do
        kill "$pid" 2>/dev/null || true
    done
    for pid in "${PIDS[@]:-}"; do
        wait "$pid" 2>/dev/null || true
    done
    rm -rf -- "$WORK"
}
trap cleanup EXIT INT TERM

pass() { printf '[PASS] %s\n' "$1"; }
die() { printf '[FAIL] %s\n' "$1" >&2; exit 1; }

for command in cmake python3 redis-server; do
    command -v "$command" >/dev/null || die "missing command: $command"
done
[[ -x "$SERVER_BIN" ]] || chmod +x "$SERVER_BIN" 2>/dev/null || true
[[ -x "$ADMIN_BIN" ]] || chmod +x "$ADMIN_BIN" 2>/dev/null || true
[[ -x "$SERVER_BIN" ]] || die "Linux server binary not found: $SERVER_BIN"
[[ -x "$ADMIN_BIN" ]] || die "Linux adminctl binary not found: $ADMIN_BIN"

mkdir -p "$WORK/data/ca" "$WORK/data/certs" "$WORK/data/wal" "$WORK/log" "$WORK/build"

# Keep this E2E test hermetic: the Server enables gRPC mTLS whenever it finds
# ./data/certs/server.crt, while adminctl expects its own client certificate at
# ./data/certs/adminctl-client.{crt,key}. Generating all material in WORK avoids
# silently depending on untracked certificates left in the repository checkout.
"$ADMIN_BIN" ca init -dir "$WORK/data/ca" >/dev/null
"$ADMIN_BIN" cert issue -type server -hosts "127.0.0.1,localhost" \
    -ca-dir "$WORK/data/ca" -out-dir "$WORK/data/certs" >/dev/null
"$ADMIN_BIN" cert issue -type client -uuid "adminctl-client" \
    -ca-dir "$WORK/data/ca" -out-dir "$WORK/data/certs" >/dev/null
"$ADMIN_BIN" cert issue -type client -uuid "test-device-001" \
    -ca-dir "$WORK/data/ca" -out-dir "$WORK/data/certs" >/dev/null

cmake -S "$ROOT/libthreshold" -B "$WORK/build" >/dev/null
cmake --build "$WORK/build" -j2 >/dev/null
SO="$WORK/build/threshold.so"
[[ -f "$SO" ]] || die "threshold.so build failed"
pass "libthreshold Linux build"

cat >"$WORK/server.yaml" <<YAML
grpc:
  listen_addr: "127.0.0.1:$GRPC_PORT"
  rate_limit: 1000
  bucket_size: 2000
router:
  enabled: false
dispatch:
  enabled: false
  min_workers: 1
  max_workers: 2
  scale_up_threshold: 10
  scale_up_step: 1
  max_queue_size: 100
  idle_timeout_sec: 5
  health_check_interval_sec: 1
fingerprint:
  db_path: "$WORK/data/fingerprint.db"
  match_mode: "standard"
portrait:
  enable: false
  db_path: "$WORK/data/portrait.db"
  history_limit: 10
output:
  max_size: 1000
  sender_enable: false
  sender_workers: 1
  sender_queue_size: 16
tls:
  enabled: false
direct_connect:
  enabled: true
  listen_addr: "127.0.0.1:$PROXY_PORT"
  cert_file: "$WORK/data/certs/server.crt"
  key_file: "$WORK/data/certs/server.key"
  max_conns: 200
  max_per_host: 200
  max_lifetime: "5m"
  max_idle: "1m"
  janitor_interval: "5s"
  dial_timeout: "2s"
  tls_handshake_timeout: "5s"
  request_read_timeout: "30s"
  write_timeout: "5s"
  read_timeout: "5s"
  max_payload_size: 1048576
  max_response_size: 10485760
  dynamic_key:
    enabled: true
    rotation_seconds: 60
    tolerance_buckets: 1
    master_secret_env: "THRESHOLD_MASTER_SECRET"
security_runtime:
  enabled: true
  upstream:
    apps:
      - id: "http-app"
        domains: ["http.local"]
        paths: ["/*"]
        backends: ["127.0.0.1:$HTTP_PORT"]
      - id: "fin-app"
        domains: ["fin.local"]
        backends: ["127.0.0.1:$FIN_PORT"]
      - id: "redis-app"
        domains: ["redis.local"]
        backends: ["127.0.0.1:$REDIS_PORT"]
  pool_manager: {}
  identity:
    header: "X-App-ID"
  cross_app:
    default_policy: "deny"
    whitelist: []
    token_secret: "mode3-e2e-token-secret"
  field_filter:
    - app: "http-app"
      strip_headers: ["X-Backend-Secret"]
wal_dir: "$WORK/data/wal"
YAML

python3 "$ROOT/scripts/mode3_e2e_backend.py" \
    --http-port "$HTTP_PORT" --fin-port "$FIN_PORT" >"$WORK/backend.log" 2>&1 &
PIDS+=("$!")
redis-server --bind 127.0.0.1 --port "$REDIS_PORT" --save '' --appendonly no \
    --daemonize no >"$WORK/redis.log" 2>&1 &
PIDS+=("$!")

wait_port() {
    python3 - "$1" <<'PY'
import socket, sys, time
port = int(sys.argv[1])
for _ in range(100):
    try:
        with socket.create_connection(("127.0.0.1", port), 0.1):
            raise SystemExit(0)
    except OSError:
        time.sleep(0.05)
raise SystemExit(1)
PY
}

wait_port "$HTTP_PORT" || die "HTTP backend did not start"
wait_port "$FIN_PORT" || die "FIN backend did not start"
wait_port "$REDIS_PORT" || die "Redis backend did not start"

(cd "$WORK" && THRESHOLD_MASTER_SECRET="$MASTER_SECRET" \
    "$SERVER_BIN" -config "$WORK/server.yaml" >"$WORK/server.log" 2>&1) &
SERVER_PID="$!"
PIDS+=("$SERVER_PID")
wait_port "$GRPC_PORT" || { cat "$WORK/server.log" >&2; die "gRPC server did not start"; }
wait_port "$PROXY_PORT" || { cat "$WORK/server.log" >&2; die "Mode3 Listener did not start"; }

for _ in $(seq 1 100); do
    [[ -s "$WORK/data/admin_passcode.txt" ]] && break
    sleep 0.05
done
[[ -s "$WORK/data/admin_passcode.txt" ]] || die "admin passcode was not generated"
PASSCODE="$(cat "$WORK/data/admin_passcode.txt")"

(cd "$WORK" && "$ADMIN_BIN" init -server "127.0.0.1:$GRPC_PORT" \
    -passcode "$PASSCODE" -user mode3-admin -pass mode3-password >/dev/null)
(cd "$WORK" && "$ADMIN_BIN" login -server "127.0.0.1:$GRPC_PORT" \
    -user mode3-admin -pass mode3-password -ttl 1h >/dev/null)
(cd "$WORK" && "$ADMIN_BIN" register -server "127.0.0.1:$GRPC_PORT" \
    -uuid test-device-001 -os linux -ip 127.0.0.1 >/dev/null)
(cd "$WORK" && "$ADMIN_BIN" register -server "127.0.0.1:$GRPC_PORT" \
    -uuid dynkey-device-001 -os linux -ip 127.0.0.1 >/dev/null)
pass "fingerprint registration through real gRPC admin path"

CLIENT="$ROOT/scripts/mode3_e2e_client.py"
COMMON=(
    "LD_PRELOAD=$SO"
    "THRESHOLD_PROXY_HOST=127.0.0.1"
    "THRESHOLD_PROXY_PORT=$PROXY_PORT"
    "THRESHOLD_CA_CERT=$WORK/data/ca/ca.crt"
)
MTLS=(
    "THRESHOLD_AUTH_MODE=mtls"
    "THRESHOLD_DEVICE_UUID=test-device-001"
    "THRESHOLD_CLIENT_CERT=$WORK/data/certs/test-device-001.crt"
    "THRESHOLD_CLIENT_KEY=$WORK/data/certs/test-device-001.key"
)
DYNKEY=(
    "THRESHOLD_AUTH_MODE=dynamic_key"
    "THRESHOLD_DEVICE_UUID=dynkey-device-001"
    "THRESHOLD_MASTER_SECRET=$MASTER_SECRET"
    "THRESHOLD_ROTATION_SECONDS=60"
)

env "${COMMON[@]}" "${MTLS[@]}" python3 "$CLIENT" http --port "$HTTP_PORT"
env "${COMMON[@]}" "${DYNKEY[@]}" python3 "$CLIENT" http --port "$HTTP_PORT"
env "${COMMON[@]}" "${DYNKEY[@]}" python3 "$CLIENT" nonblocking --port "$HTTP_PORT"
env "${COMMON[@]}" "${MTLS[@]}" python3 "$CLIENT" half-close --port "$FIN_PORT"
env "${COMMON[@]}" "${DYNKEY[@]}" python3 "$CLIENT" redis --port "$REDIS_PORT"
env "${COMMON[@]}" "${DYNKEY[@]}" python3 "$CLIENT" concurrent --port "$HTTP_PORT"
pass "Stream V1 HTTP/Redis/half-close/nonblocking/110-session matrix"

env "${COMMON[@]}" "${MTLS[@]}" THRESHOLD_PROTOCOL_MODE=legacy \
    python3 "$CLIENT" legacy-http --port "$HTTP_PORT"
env "${COMMON[@]}" "${DYNKEY[@]}" THRESHOLD_PROTOCOL_MODE=legacy \
    python3 "$CLIENT" legacy-http --port "$HTTP_PORT"
pass "Legacy v1 mTLS and v2 dynamic-key compatibility"

env "${COMMON[@]}" "${DYNKEY[@]}" THRESHOLD_MASTER_SECRET=wrong-secret \
    python3 "$CLIENT" expect-failure --port "$HTTP_PORT"
env "${COMMON[@]}" "${MTLS[@]}" THRESHOLD_DEVICE_UUID=certificate-name-mismatch \
    python3 "$CLIENT" expect-failure --port "$HTTP_PORT"
env "${COMMON[@]}" THRESHOLD_AUTH_MODE=dynamic_key \
    THRESHOLD_DEVICE_UUID=unregistered-device THRESHOLD_MASTER_SECRET="$MASTER_SECRET" \
    python3 "$CLIENT" expect-failure --port "$HTTP_PORT"
env "${COMMON[@]}" "${DYNKEY[@]}" python3 "$CLIENT" expect-failure --port 28099
env "${COMMON[@]}" "${MTLS[@]}" THRESHOLD_CA_CERT="$WORK/missing-ca.crt" \
    python3 "$CLIENT" expect-failure --port "$HTTP_PORT"
pass "auth, fingerprint, RoutePlan and local TLS initialization fail-closed"

grep -q 'stream session:' "$WORK/server.log" || die "server did not record Stream V1 sessions"
grep -q '\[node\] initialized:.*region=1.*epoch=1' "$WORK/server.log" || die "single Node/Region compatibility layer was not initialized"
grep -q 'stream session:.*region=1 epoch=1 slot=' "$WORK/server.log" || die "Stream V1 did not traverse Node and Region 1"
grep -q 'dynamic key verification failed' "$WORK/server.log" || die "wrong dynamic key was not observed"
grep -q 'FINGERPRINT REJECTED.*unregistered-device' "$WORK/server.log" || die "fingerprint rejection was not observed"
grep -q 'does not match uuid' "$WORK/server.log" || die "certificate identity rejection was not observed"
grep -q 'v3 node authorization rejected.*security runtime plan' "$WORK/server.log" || die "Node/SR RoutePlan rejection was not observed"
pass "server-side rejection evidence"

printf 'MODE3_E2E_ALL_PASS\n'
