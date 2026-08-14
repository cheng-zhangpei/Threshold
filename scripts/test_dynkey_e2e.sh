#!/bin/bash
# ============================================================
# 动态密钥端到端测试脚本
# 测试: mTLS 链路 + 动态密钥链路 + 混合模式 + 跨应用拒绝
#
# 用法:
#   1. 先构建: ./scripts/complie.sh
#   2. 运行:   ./scripts/test_dynkey_e2e.sh
#
# 前置条件:
#   - bin/server 已构建
#   - libthreshold/build/threshold.so 已构建
#   - data/ca/ca.crt + data/certs/server.crt + server.key 存在
# ============================================================
set -e

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SO_FILE="$PROJECT_DIR/libthreshold/build/threshold.so"
SERVER_BIN="$PROJECT_DIR/bin/server"
CONFIG_FILE="/tmp/test_dynkey_server.yaml"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

pass() { echo -e "${GREEN}[PASS]${NC} $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1"; }
info() { echo -e "${YELLOW}[INFO]${NC} $1"; }
step() { echo -e "${CYAN}[STEP]${NC} $1"; }

TESTS=0
PASSED=0
FAILED=0

run_test() {
    local name="$1"
    local expected="$2"
    shift 2
    TESTS=$((TESTS+1))
    local result
    result=$(LD_PRELOAD="$SO_FILE" \
        THRESHOLD_PROXY_HOST=127.0.0.1 \
        THRESHOLD_PROXY_PORT=19998 \
        THRESHOLD_CA_CERT="$PROJECT_DIR/data/ca/ca.crt" \
        THRESHOLD_CLIENT_CERT="$PROJECT_DIR/data/certs/test-device-001.crt" \
        THRESHOLD_CLIENT_KEY="$PROJECT_DIR/data/certs/test-device-001.key" \
        THRESHOLD_DEVICE_UUID=test-device-001 \
        curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null) || true
    result=${result:-000}
    if [ "$result" = "$expected" ]; then
        pass "$name (HTTP $result)"
        PASSED=$((PASSED+1))
    else
        fail "$name (expected HTTP $expected, got HTTP $result)"
        FAILED=$((FAILED+1))
    fi
}

run_test_dynkey() {
    local name="$1"
    local expected="$2"
    shift 2
    TESTS=$((TESTS+1))
    local result
    result=$(LD_PRELOAD="$SO_FILE" \
        THRESHOLD_AUTH_MODE=dynamic_key \
        THRESHOLD_MASTER_SECRET="test-e2e-master-secret-12345" \
        THRESHOLD_ROTATION_SECONDS=60 \
        THRESHOLD_PROXY_HOST=127.0.0.1 \
        THRESHOLD_PROXY_PORT=19998 \
        THRESHOLD_CA_CERT="$PROJECT_DIR/data/ca/ca.crt" \
        THRESHOLD_DEVICE_UUID="dynkey-device-001" \
        curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null) || true
    result=${result:-000}
    if [ "$result" = "$expected" ]; then
        pass "$name (HTTP $result)"
        PASSED=$((PASSED+1))
    else
        fail "$name (expected HTTP $expected, got HTTP $result)"
        FAILED=$((FAILED+1))
    fi
}

# ============================================================
# 清理
# ============================================================
cleanup() {
    info "Cleaning up..."
    kill $BACKEND_A_PID $BACKEND_B_PID $SERVER_PID 2>/dev/null || true
    wait $BACKEND_A_PID $BACKEND_B_PID $SERVER_PID 2>/dev/null || true
    rm -rf /tmp/test_dynkey_fp.db /tmp/test_dynkey_portrait.db /tmp/test_dynkey_wal 2>/dev/null
}
trap cleanup EXIT

# ============================================================
# Step 1: 检查前置文件
# ============================================================
step "Step 1: Checking prerequisites..."

if [ ! -f "$SO_FILE" ]; then
    fail "libthreshold.so not found. Run: cd libthreshold && mkdir build && cd build && cmake .. && make"
    exit 1
fi
pass "libthreshold.so found"

if [ ! -f "$SERVER_BIN" ]; then
    fail "server binary not found. Run: go build -o bin/server ./cmd/server/"
    exit 1
fi
pass "server binary found"

if [ ! -f "$PROJECT_DIR/data/ca/ca.crt" ]; then
    fail "CA cert not found. Run: go run ./cmd/adminctl/ ca init"
    exit 1
fi
pass "CA cert found"

if [ ! -f "$PROJECT_DIR/data/certs/server.crt" ]; then
    fail "Server cert not found. Run: go run ./cmd/adminctl/ cert issue --type server --hosts 127.0.0.1"
    exit 1
fi
pass "Server cert found"

# 签发测试用的 mTLS 客户端证书
if [ ! -f "$PROJECT_DIR/data/certs/test-device-001.crt" ]; then
    info "Signing test client cert for test-device-001..."
    cd "$PROJECT_DIR" && go run ./cmd/adminctl/ cert issue -type client -uuid test-device-001 2>/dev/null
    cd - > /dev/null
fi
pass "Test client cert ready"

# ============================================================
# Step 2: 启动 Mock HTTP 后端
# ============================================================
step "Step 2: Starting mock HTTP backends..."

python3 -c '
import sys, json, time
from http.server import HTTPServer, BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
    def do_GET(self): self._r("GET")
    def do_POST(self): self._r("POST")
    def _r(self, m):
        cl = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(cl) if cl else b""
        app_id = self.headers.get("X-App-ID", "none")
        resp = json.dumps({"status":"ok","method":m,"path":self.path,"backend":"app-a","x_app_id":app_id})
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("X-App-A-Internal","secret-a")
        self.send_header("Set-Cookie","session=abc; Path=/; HttpOnly")
        self.end_headers()
        self.wfile.write(resp.encode())
    def log_message(self, *a): pass
HTTPServer(("0.0.0.0", 18081), H).serve_forever()
' &
BACKEND_A_PID=$!
sleep 0.5

if ! kill -0 $BACKEND_A_PID 2>/dev/null; then
    fail "Backend A failed to start"
    exit 1
fi
pass "Backend A started on :18081 (PID=$BACKEND_A_PID)"

python3 -c '
import sys, json
from http.server import HTTPServer, BaseHTTPRequestHandler
class H(BaseHTTPRequestHandler):
    def do_GET(self): self._r("GET")
    def do_POST(self): self._r("POST")
    def _r(self, m):
        cl = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(cl) if cl else b""
        app_id = self.headers.get("X-App-ID", "none")
        resp = json.dumps({"status":"ok","method":m,"path":self.path,"backend":"app-b","x_app_id":app_id})
        self.send_response(200)
        self.send_header("Content-Type","application/json")
        self.send_header("X-App-B-Internal","secret-b")
        self.end_headers()
        self.wfile.write(resp.encode())
    def log_message(self, *a): pass
HTTPServer(("0.0.0.0", 18082), H).serve_forever()
' &
BACKEND_B_PID=$!
sleep 0.5

if ! kill -0 $BACKEND_B_PID 2>/dev/null; then
    fail "Backend B failed to start"
    exit 1
fi
pass "Backend B started on :18082 (PID=$BACKEND_B_PID)"

# ============================================================
# Step 3: 生成服务端配置（启用动态密钥）
# ============================================================
step "Step 3: Generating server config with dynamic key enabled..."

export THRESHOLD_MASTER_SECRET="test-e2e-master-secret-12345"

cat > "$CONFIG_FILE" << YAML
grpc:
  listen_addr: ":50052"
  rate_limit: 1000
  bucket_size: 2000

router:
  enabled: false

dispatch:
  enabled: false

fingerprint:
  db_path: "/tmp/test_dynkey_fp.db"
  match_mode: "standard"

portrait:
  enable: false

output:
  max_size: 10000
  sender_enable: false

tls:
  enabled: false

direct_connect:
  enabled: true
  listen_addr: ":19998"
  cert_file: "$PROJECT_DIR/data/certs/server.crt"
  key_file: "$PROJECT_DIR/data/certs/server.key"
  ca_cert_file: "$PROJECT_DIR/data/ca/ca.crt"
  max_conns: 100
  max_per_host: 10
  max_lifetime: "5m"
  max_idle: "2m"
  dial_timeout: "3s"
  tls_handshake_timeout: "5s"
  request_read_timeout: "10s"
  write_timeout: "5s"
  read_timeout: "5s"
  max_payload_size: 1048576
  max_response_size: 10485760

  dynamic_key:
    enabled: true
    rotation_seconds: 60
    tolerance_buckets: 1
    master_secret_env: "THRESHOLD_MASTER_SECRET"
    pool_max_conns: 100
    pool_max_per_host: 10
    pool_max_lifetime: "5m"
    pool_max_idle: "2m"

security_runtime:
  enabled: true
  upstream:
    apps:
      - id: "app-a"
        domains: ["app-a.example.com"]
        paths: ["/api/a/*"]
        backends: ["127.0.0.1:18081"]
        subnet: "127.0.0.0/8"
      - id: "app-b"
        domains: ["app-b.example.com"]
        paths: ["/api/b/*"]
        backends: ["127.0.0.1:18082"]
  pool_manager: {}
  identity:
    header: "X-App-ID"
  cross_app:
    default_policy: "deny"
    whitelist: []
  field_filter:
    - app: "app-a"
      strip_headers: ["X-App-A-Internal"]
    - app: "app-b"
      strip_headers: ["X-App-B-Internal"]

wal_dir: "/tmp/test_dynkey_wal"
YAML

pass "Config written to $CONFIG_FILE"

# ============================================================
# Step 4: 启动 Server
# ============================================================
step "Step 4: Starting Threshold server..."

rm -rf /tmp/test_dynkey_fp.db /tmp/test_dynkey_portrait.db /tmp/test_dynkey_wal
mkdir -p /tmp/test_dynkey_wal

THRESHOLD_MASTER_SECRET="test-e2e-master-secret-12345" \
    $SERVER_BIN -config "$CONFIG_FILE" > /tmp/test_dynkey_server.log 2>&1 &
SERVER_PID=$!
sleep 3

if ! kill -0 $SERVER_PID 2>/dev/null; then
    fail "Server failed to start"
    cat /tmp/test_dynkey_server.log
    exit 1
fi
pass "Server started (PID=$SERVER_PID)"

# 检查日志确认动态密钥启用
if grep -q "dynkey pool created" /tmp/test_dynkey_server.log 2>/dev/null; then
    pass "Dynamic key pool created"
else
    info "Checking server log for dynkey status..."
    grep -i 'dynkey\|dynamic' /tmp/test_dynkey_server.log || true
fi

# ============================================================
# Step 4.5: 注册设备指纹
# ============================================================
step "Step 4.5: Registering device fingerprints..."

# 提取 passcode
PASSCODE=$(grep 'One-time passcode' /tmp/test_dynkey_server.log | sed 's/.*passcode: //')

# 初始化管理员
cd "$PROJECT_DIR" && go run ./cmd/adminctl/ init \
    -server 127.0.0.1:50052 \
    -passcode "$PASSCODE" \
    -user admin \
    -pass testpass123 2>/dev/null || true
cd - > /dev/null

# 登录
cd "$PROJECT_DIR" && go run ./cmd/adminctl/ login \
    -server 127.0.0.1:50052 \
    -user admin \
    -pass testpass123 \
    -ttl 24h 2>/dev/null || true
cd - > /dev/null

# 注册 mTLS 设备
cd "$PROJECT_DIR" && go run ./cmd/adminctl/ register \
    -server 127.0.0.1:50052 \
    -uuid test-device-001 \
    -os linux \
    -ip 127.0.0.1 2>/dev/null || true
cd - > /dev/null
pass "Registered test-device-001 (mTLS)"

# 注册动态密钥设备
cd "$PROJECT_DIR" && go run ./cmd/adminctl/ register \
    -server 127.0.0.1:50052 \
    -uuid dynkey-device-001 \
    -os linux \
    -ip 127.0.0.1 2>/dev/null || true
cd - > /dev/null
pass "Registered dynkey-device-001 (dynamic key)"

# 注册 dynkey-device-002（用于错误密钥测试）
cd "$PROJECT_DIR" && go run ./cmd/adminctl/ register \
    -server 127.0.0.1:50052 \
    -uuid dynkey-device-002 \
    -os linux \
    -ip 127.0.0.1 2>/dev/null || true
cd - > /dev/null
pass "Registered dynkey-device-002 (dynamic key)"

# 等待指纹树加载
sleep 1

# ============================================================
# Step 5: 测试 mTLS 链路（基线）
# ============================================================
echo ""
echo "============================================"
echo "  Phase 1: mTLS Baseline Tests"
echo "============================================"
echo ""

run_test "mTLS: app-a domain match" "200" \
    -H "Host: app-a.example.com" http://app-a.example.com/api/a/vms

run_test "mTLS: app-a path match" "200" \
    http://127.0.0.1/api/a/vms

# ============================================================
# Step 6: 测试动态密钥链路
# ============================================================
echo ""
echo "============================================"
echo "  Phase 2: Dynamic Key Tests"
echo "============================================"
echo ""

run_test_dynkey "DynKey: app-a domain match" "200" \
    -H "Host: app-a.example.com" http://app-a.example.com/api/a/vms

run_test_dynkey "DynKey: app-a path match" "200" \
    http://127.0.0.1/api/a/vms

# ============================================================
# Step 7: 测试跨应用拒绝
# ============================================================
echo ""
echo "============================================"
echo "  Phase 3: Cross-App Deny Tests"
echo "============================================"
echo ""

run_test "mTLS: cross-app deny (app-a -> app-b non-whitelist)" "000" \
    -H "Host: app-b.example.com" http://app-b.example.com/api/b/secret

run_test_dynkey "DynKey: cross-app deny (app-a -> app-b non-whitelist)" "000" \
    -H "Host: app-b.example.com" http://app-b.example.com/api/b/secret

# ============================================================
# Step 8: 测试错误密钥被拒绝
# ============================================================
echo ""
echo "============================================"
echo "  Phase 4: Wrong Secret Rejection"
echo "============================================"
echo ""

TESTS=$((TESTS+1))
WRONG_RESULT=$(LD_PRELOAD="$SO_FILE" \
    THRESHOLD_AUTH_MODE=dynamic_key \
    THRESHOLD_MASTER_SECRET="wrong-secret-abc" \
    THRESHOLD_ROTATION_SECONDS=60 \
    THRESHOLD_PROXY_HOST=127.0.0.1 \
    THRESHOLD_PROXY_PORT=19998 \
    THRESHOLD_CA_CERT="$PROJECT_DIR/data/ca/ca.crt" \
    THRESHOLD_DEVICE_UUID="dynkey-device-002" \
    curl -s -o /dev/null -w '%{http_code}' \
    -H "Host: app-a.example.com" http://app-a.example.com/api/a/vms 2>/dev/null) || true
WRONG_RESULT=${WRONG_RESULT:-000}
if [ "$WRONG_RESULT" = "000" ] || [ "$WRONG_RESULT" = "004" ]; then
    pass "Wrong secret rejected (HTTP $WRONG_RESULT)"
    PASSED=$((PASSED+1))
else
    fail "Wrong secret should be rejected (got HTTP $WRONG_RESULT)"
    FAILED=$((FAILED+1))
fi

# ============================================================
# Step 9: 测试 Server 日志
# ============================================================
echo ""
echo "============================================"
echo "  Phase 5: Log Verification"
echo "============================================"
echo ""

TESTS=$((TESTS+1))
if grep -q "dynkey verified" /tmp/test_dynkey_server.log 2>/dev/null; then
    pass "Server logged dynkey verification"
    PASSED=$((PASSED+1))
else
    info "dynkey verified log not found (may need more requests)"
    FAILED=$((FAILED+1))
fi

TESTS=$((TESTS+1))
if grep -q "DYNKEY REJECTED\|auth failed\|AuthFailed" /tmp/test_dynkey_server.log 2>/dev/null; then
    pass "Server logged dynkey rejection"
    PASSED=$((PASSED+1))
else
    info "dynkey rejection log not found"
    FAILED=$((FAILED+1))
fi

TESTS=$((TESTS+1))
if grep -q "cross-app denied" /tmp/test_dynkey_server.log 2>/dev/null; then
    pass "Server logged cross-app deny"
    PASSED=$((PASSED+1))
else
    info "cross-app deny log not found"
    FAILED=$((FAILED+1))
fi

# ============================================================
# 结果
# ============================================================
echo ""
echo "============================================"
echo "  E2E Test Results"
echo "============================================"
echo ""
info "Total: $TESTS tests, $PASSED passed, $FAILED failed"

if [ $FAILED -eq 0 ]; then
    pass "All tests passed!"
    echo ""
    info "Server log: /tmp/test_dynkey_server.log"
    info "To inspect: tail -f /tmp/test_dynkey_server.log"
else
    fail "$FAILED test(s) failed"
    echo ""
    info "Server log (last 30 lines):"
    tail -30 /tmp/test_dynkey_server.log 2>/dev/null
    exit 1
fi
