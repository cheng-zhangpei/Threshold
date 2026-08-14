#!/bin/bash
# ============================================================
# Security Runtime 集成测试脚本
# 用法: ./scripts/test_security_runtime.sh
# ============================================================
set -e

PROJECT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SO_FILE="$PROJECT_DIR/libthreshold/build/threshold.so"
SERVER_BIN="$PROJECT_DIR/bin/server"
CONFIG_FILE="/tmp/test_server.yaml"

# 颜色
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

pass() { echo -e "${GREEN}[PASS]${NC} $1"; }
fail() { echo -e "${RED}[FAIL]${NC} $1"; }
info() { echo -e "${YELLOW}[INFO]${NC} $1"; }

# ============================================================
# 清理
# ============================================================
cleanup() {
    info "Cleaning up..."
    kill $BACKEND_A_PID $BACKEND_B_PID $SERVER_PID 2>/dev/null || true
    wait $BACKEND_A_PID $BACKEND_B_PID $SERVER_PID 2>/dev/null || true
    rm -rf /tmp/test_fp.db /tmp/test_portrait.db /tmp/test_wal 2>/dev/null
}
trap cleanup EXIT

# ============================================================
# Step 1: 启动 Mock HTTP 后端
# ============================================================
info "Starting mock HTTP backends..."

python3 -c '
from http.server import HTTPServer, BaseHTTPRequestHandler
import json, sys, time

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self._respond("GET")
    def do_POST(self):
        self._respond("POST")
    def _respond(self, method):
        cl = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(cl) if cl else b""
        resp = json.dumps({"status": "ok", "method": method, "path": self.path, "backend": sys.argv[1]})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        # 添加 Set-Cookie 用于测试 cookie domain 改写
        self.send_header("Set-Cookie", "session=abc123; Path=/; HttpOnly")
        # 添加敏感 header 用于测试 scrub
        self.send_header("X-App-A-Internal", "should-be-stripped")
        self.end_headers()
        self.wfile.write(resp.encode())
    def log_message(self, *a): pass

HTTPServer(("0.0.0.0", int(sys.argv[1])), Handler).serve_forever()
' 18081 &
BACKEND_A_PID=$!

python3 -c '
from http.server import HTTPServer, BaseHTTPRequestHandler
import json, sys

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        resp = json.dumps({"status": "ok", "method": "GET", "path": self.path, "backend": "app-b"})
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("X-App-B-Internal", "should-be-stripped")
        self.end_headers()
        self.wfile.write(resp.encode())
    def log_message(self, *a): pass

HTTPServer(("0.0.0.0", 18082), Handler).serve_forever()
' &
BACKEND_B_PID=$!

sleep 1
info "Backend A (app-a) on :18081, Backend B (app-b) on :18082"

# ============================================================
# Step 2: 构建并启动 Threshold Server
# ============================================================
info "Building server..."
cd "$PROJECT_DIR"
go build -o bin/server ./cmd/server/

# 生成测试配置
cat > "$CONFIG_FILE" << 'YAMLEOF'
grpc:
  listen_addr: ":15051"
  rate_limit: 1000
  bucket_size: 2000
router:
  enable: false
  r2_config: ""
dispatch:
  enable: false
fingerprint:
  db_path: "/tmp/test_fp.db"
  match_mode: "standard"
portrait:
  enable: false
  db_path: "/tmp/test_portrait.db"
output:
  max_size: 100
  sender_enable: false
tls:
  enabled: false
direct_connect:
  enabled: true
  listen_addr: "127.0.0.1:19999"
  cert_file: "./data/certs/server.crt"
  key_file: "./data/certs/server.key"
  max_conns: 100
  max_per_host: 10
  dial_timeout: "3s"
  tls_handshake_timeout: "10s"
  request_read_timeout: "30s"
  write_timeout: "5s"
  read_timeout: "5s"
  max_payload_size: 1048576
  max_response_size: 10485760
wal_dir: "/tmp/test_wal"
security_runtime:
  enabled: true
  upstream:
    apps:
      - id: "app-a"
        domains: ["app-a.example.com"]
        paths: ["/api/a/*"]
        backends: ["127.0.0.1:18081"]
      - id: "app-b"
        domains: ["app-b.example.com"]
        paths: ["/api/b/*"]
        backends: ["127.0.0.1:18082"]
  pool_manager:
    apps: []
  identity:
    header: "X-App-ID"
  cross_app:
    default_policy: "deny"
    whitelist:
      - from: "app-a"
        to: "app-b"
        paths: ["/api/b/notify"]
        method: "POST"
  field_filter:
    - app: "app-a"
      strip_headers: ["X-App-A-Internal"]
      strip_cookies: ["app_a_session"]
      cookie_domain: ".app-a.example.com"
    - app: "app-b"
      strip_headers: ["X-App-B-Internal"]
      strip_cookies: ["app_b_session"]
      cookie_domain: ".app-b.example.com"
YAMLEOF

rm -rf /tmp/test_fp.db /tmp/test_portrait.db /tmp/test_wal
mkdir -p /tmp/test_wal

info "Starting Threshold server..."
./bin/server -config "$CONFIG_FILE" > /tmp/server.log 2>&1 &
SERVER_PID=$!
sleep 2

if ! kill -0 $SERVER_PID 2>/dev/null; then
    fail "Server failed to start"
    cat /tmp/server.log
    exit 1
fi
pass "Server started (PID=$SERVER_PID)"

# ============================================================
# Step 3: 测试 .so 劫持 + 功能验证
# ============================================================
echo ""
echo "============================================"
echo "  Security Runtime Integration Tests"
echo "============================================"
echo ""

TESTS=0
PASSED=0
FAILED=0

run_test() {
    local name="$1"
    local expected="$2"
    shift 2
    TESTS=$((TESTS+1))
    
    result=$(LD_PRELOAD="$SO_FILE" \
        THRESHOLD_PROXY_HOST=127.0.0.1 \
        THRESHOLD_PROXY_PORT=19999 \
        THRESHOLD_CA_CERT="$PROJECT_DIR/data/ca/ca.crt" \
        THRESHOLD_CLIENT_CERT="$PROJECT_DIR/data/certs/test-device-001.crt" \
        THRESHOLD_CLIENT_KEY="$PROJECT_DIR/data/certs/test-device-001.key" \
        curl -s -o /dev/null -w '%{http_code}' "$@" 2>/dev/null || echo "000")
    
    if [ "$result" = "$expected" ]; then
        pass "$name (HTTP $result)"
        PASSED=$((PASSED+1))
    else
        fail "$name (expected HTTP $expected, got HTTP $result)"
        FAILED=$((FAILED+1))
    fi
}

# --- 功能测试 ---
info "=== Functional Tests ==="

# T1: HTTP 路由 - 域名匹配 app-a
run_test "HTTP route: domain match app-a" "200" \
    -H "Host: app-a.example.com" http://app-a.example.com/api/a/vms

# T2: HTTP 路由 - 路径匹配 app-a
run_test "HTTP route: path match app-a" "200" \
    http://unknown.example.com/api/a/vms

# T3: HTTP 路由 - 域名匹配 app-b
run_test "HTTP route: domain match app-b" "200" \
    -H "Host: app-b.example.com" http://app-b.example.com/api/b/data

# T4: 未知路由 - 无匹配
run_test "HTTP route: no match -> blocked" "000" \
    -H "Host: unknown.com" http://unknown.com/unknown

# --- 约束测试 ---
info "=== Constraint Tests ==="

# T5: X-App-ID 注入 (需要检查后端收到的 header)
# 这个需要后端日志验证，这里只验证请求不报错
run_test "Identity: X-App-ID injection (request succeeds)" "200" \
    -H "Host: app-a.example.com" -H "X-App-ID: evil-spoof" http://app-a.example.com/api/a/vms

# T6: Cross-app deny (default policy: deny)
# app-a 的设备请求 app-b 的非白名单路径应该被拒绝
# 注意: 这里 from/to 用的是 deviceUUID 和 target
run_test "Authz: cross-app default deny" "000" \
    -H "Host: app-b.example.com" http://app-b.example.com/api/b/secret

info ""
info "==========================================="
info "Results: $PASSED/$TESTS passed, $FAILED failed"
info "==========================================="

if [ $FAILED -eq 0 ]; then
    pass "All tests passed!"
else
    fail "$FAILED test(s) failed"
fi
