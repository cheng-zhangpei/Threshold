#!/usr/bin/env python3
"""真实模型双 Agent 演示：临时单机网关 + Linux Hook，绝不替换现有部署。

运行于 WSL；从环境读取 IKUNCODE_API_KEY/BASE_URL，不接受命令行密钥。
Agent 后端不加载 Hook，只有发送消息的客户端子进程加载，避免模型 API 递归代理。
模型只生成 content；身份和消息信封由宿主程序固定，不让模型自行声明可信身份。
"""
import argparse
import copy
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parents[1]
MODEL = os.environ.get("AGENT_DEMO_MODEL", "gpt-6-astra")


def model_reply(identity, content):
    base = os.environ["IKUNCODE_BASE_URL"].rstrip("/")
    url = base + ("/chat/completions" if base.endswith("/v1") else "/v1/chat/completions")
    payload = {"model": MODEL, "messages": [
        {"role": "system", "content": f"You are {identity}, an independent collaborating agent. Reply in Chinese within 80 characters. Discuss only this harmless deployment checklist task; no tools."},
        {"role": "user", "content": content}], "max_tokens": 300}
    request = urllib.request.Request(url, data=json.dumps(payload).encode(), headers={
        "Authorization": "Bearer " + os.environ["IKUNCODE_API_KEY"], "Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=120) as response:
        data = json.load(response)
    text = data["choices"][0]["message"]["content"]
    if not isinstance(text, str) or not text.strip():
        raise RuntimeError("模型未返回文本")
    return text


def backend(identity, port, work):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *args):
            pass

        def do_POST(self):
            incoming = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            # 在模型调用前持久记录到达证据：拒绝测试必须连这里也不能触发。
            with (work / (identity + ".arrivals.jsonl")).open("a") as out:
                out.write(json.dumps({"message_id": incoming["message_id"], "app_id": self.headers.get("X-App-ID")}) + "\n")
            try:
                content = model_reply(identity, incoming["content"])
                result = {"message_id": "reply-" + incoming["message_id"], "task_id": incoming["task_id"],
                          "sender": identity, "recipient": incoming["sender"], "kind": "reply", "content": content}
                body = json.dumps(result, ensure_ascii=False).encode()
                self.send_response(200)
            except Exception as exc:
                # 不打印第三方错误正文/请求头，以免意外回显凭据。
                body = json.dumps({"error": type(exc).__name__}).encode()
                self.send_response(502)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()


def client(port, host):
    """完整请求一次 write；这是 Legacy 业务消息路径，不把 Chunk 当业务操作。"""
    body = sys.stdin.buffer.read()
    wire = (f"POST /collaboration HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body
    try:
        with socket.create_connection(("127.0.0.1", port), 150) as conn:
            conn.sendall(wire)
            data = bytearray()
            while b"\r\n\r\n" not in data:
                part = conn.recv(65536)
                if not part:
                    raise EOFError("gateway closed before HTTP response")
                data.extend(part)
            headers, payload = bytes(data).split(b"\r\n\r\n", 1)
            length = next(int(line.split(b":", 1)[1]) for line in headers.split(b"\r\n")[1:] if line.lower().startswith(b"content-length:"))
            while len(payload) < length:
                part = conn.recv(65536)
                if not part:
                    raise EOFError("incomplete response")
                payload += part
            print(json.dumps({"status": headers.split(b"\r\n")[0].decode(), "body": json.loads(payload[:length])}, ensure_ascii=False))
    except (OSError, EOFError) as exc:
        print(json.dumps({"transport_error": type(exc).__name__}))


def run():
    os.umask(0o077)
    output = ROOT / ".cache/agent-dialogue"
    output.mkdir(parents=True, exist_ok=True)
    work = Path(tempfile.mkdtemp(prefix="threshold-agent-dialogue-"))
    children, logs = [], []
    bins = ROOT / ".cache/agent-unified-e2e"
    admin, server = bins / "adminctl-linux", bins / "server-linux"
    # 端口由内核挑选，避免覆盖现有本机开发进程；关闭占位 socket 后仍存在极小绑定竞争。
    ports = []
    for _ in range(4):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
    grpc, proxy, a_port, b_port = ports
    secret = secrets.token_hex(32)
    env = dict(os.environ, THRESHOLD_MASTER_SECRET=secret)

    def command(args):
        return subprocess.run([str(x) for x in args], cwd=work, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    def spawn(args, name):
        log = (work / name).open("w")
        logs.append(log)
        process = subprocess.Popen([str(x) for x in args], cwd=work, env=env, stdout=log, stderr=log)
        children.append(process)

    def wait_port(port):
        for _ in range(300):
            try:
                with socket.create_connection(("127.0.0.1", port), .1):
                    return
            except OSError:
                time.sleep(.1)
        raise RuntimeError("进程端口未就绪")

    try:
        for sub in ("data/ca", "data/certs", "data/wal", "log"):
            (work / sub).mkdir(parents=True, exist_ok=True)
        command([admin, "ca", "init", "-dir", work / "data/ca"])
        command([admin, "cert", "issue", "-type", "server", "-hosts", "127.0.0.1,localhost", "-ca-dir", work / "data/ca", "-out-dir", work / "data/certs"])
        command([admin, "cert", "issue", "-type", "client", "-uuid", "adminctl-client", "-ca-dir", work / "data/ca", "-out-dir", work / "data/certs"])
        command(["cmake", "-S", ROOT / "libthreshold", "-B", work / "build"])
        command(["cmake", "--build", work / "build", "-j2"])
        # JSON 是合法 YAML，避免依赖额外的 PyYAML；基础字段复用已有 E2E 启动配置。
        config = {"grpc": {"listen_addr": f"127.0.0.1:{grpc}", "rate_limit": 1000, "bucket_size": 2000},
                  "router": {"enabled": False}, "dispatch": {"enabled": False},
                  "fingerprint": {"db_path": str(work / "data/fingerprint.db"), "match_mode": "standard"},
                  "portrait": {"enable": False}, "output": {"sender_enable": False}, "tls": {"enabled": False},
                  "wal_dir": str(work / "data/wal"),
                  "direct_connect": {"enabled": True, "listen_addr": f"127.0.0.1:{proxy}",
                      "cert_file": str(work / "data/certs/server.crt"), "key_file": str(work / "data/certs/server.key"),
                      "request_read_timeout": "150s", "read_timeout": "150s", "write_timeout": "150s",
                      "dynamic_key": {"enabled": True, "rotation_seconds": 60, "tolerance_buckets": 1, "master_secret_env": "THRESHOLD_MASTER_SECRET"}},
                  "security_runtime": {"enabled": True, "upstream": {"apps": []}, "pool_manager": {},
                      "identity": {"header": "X-App-ID"}, "cross_app": {"default_policy": "deny", "whitelist": [], "token_secret": secrets.token_hex(32)},
                      "semantic_parsers": {"enabled": True, "identity": {"enabled": True, "bindings": []}, "parsers": []}}}
        runtime = config["security_runtime"]
        for destination, caller, port in (("agent-a", "agent-b", a_port), ("agent-b", "agent-a", b_port)):
            runtime["upstream"]["apps"].append({"id": destination, "domains": [destination + ".local"], "backends": [f"127.0.0.1:{port}"]})
            runtime["semantic_parsers"]["identity"]["bindings"].append({"device_uuid": caller + "-device", "app_id": destination, "tenant_id": "demo", "subject_id": caller, "subject_kind": "agent", "allowed_peers": [destination]})
            for direction in ("request", "response"):
                runtime["semantic_parsers"]["parsers"].append({"name": destination + "-" + direction, "kind": "agent_agent_json", "app_id": destination, "path_prefix": "/collaboration", "direction": direction, "profile": "default"})
            spawn([sys.executable, __file__, "backend", "--identity", destination, "--port", port, "--work", work], destination + ".log")
            wait_port(port)
        (work / "server.yaml").write_text(json.dumps(config))
        spawn([server, "-config", work / "server.yaml"], "gateway.log")
        wait_port(grpc)
        wait_port(proxy)
        for _ in range(100):
            if (work / "data/admin_passcode.txt").exists():
                break
            time.sleep(.1)
        passcode = (work / "data/admin_passcode.txt").read_text().strip()
        password = secrets.token_urlsafe(24)
        command([admin, "init", "-server", f"127.0.0.1:{grpc}", "-passcode", passcode, "-user", "demo-admin", "-pass", password])
        command([admin, "login", "-server", f"127.0.0.1:{grpc}", "-user", "demo-admin", "-pass", password, "-ttl", "1h"])
        for agent in ("agent-a", "agent-b"):
            command([admin, "register", "-server", f"127.0.0.1:{grpc}", "-uuid", agent + "-device", "-os", "linux", "-ip", "127.0.0.1"])
        print("[PASS] 网关、两个 Agent 进程及真实设备登记就绪", flush=True)

        def send(envelope, caller, target):
            child_env = dict(env, LD_PRELOAD=str(work / "build/threshold.so"), THRESHOLD_PROXY_HOST="127.0.0.1",
                THRESHOLD_PROXY_PORT=str(proxy), THRESHOLD_CA_CERT=str(work / "data/ca/ca.crt"),
                THRESHOLD_AUTH_MODE="dynamic_key", THRESHOLD_DEVICE_UUID=caller + "-device",
                THRESHOLD_ROTATION_SECONDS="60", THRESHOLD_PROTOCOL_MODE="legacy")
            # 客户端根本不需要模型密钥，降低暴露面。
            child_env.pop("IKUNCODE_API_KEY", None)
            result = subprocess.run([sys.executable, __file__, "client", "--port", str(a_port if target == "agent-a" else b_port), "--identity", target + ".local"],
                input=json.dumps(envelope), text=True, capture_output=True, env=child_env, timeout=170)
            if result.returncode:
                raise RuntimeError("Hook 客户端进程失败")
            return json.loads(result.stdout)

        turns = []
        content = model_reply("agent-a", "我们协作检查一个测试网关部署。请提出两项最重要的上线前检查，发给 agent-b 审核。")
        for index, (caller, target) in enumerate((("agent-a", "agent-b"), ("agent-b", "agent-a"))):
            envelope = {"message_id": f"demo-{index}", "task_id": "deployment-check", "sender": caller, "recipient": target, "kind": "message", "content": content}
            result = send(envelope, caller, target)
            if result.get("status") != "HTTP/1.1 200 OK" or result["body"].get("sender") != target:
                raise RuntimeError("真实模型对话未成功: " + json.dumps(result, ensure_ascii=False))
            turns.append({"request": envelope, "response": result})
            content = result["body"]["content"]
            print(f"[PASS] {caller} -> Gateway -> {target}: {content}", flush=True)
        def arrivals():
            return sum(len(p.read_text().splitlines()) for p in work.glob("*.arrivals.jsonl"))
        before = arrivals()
        probes = []
        baseline = turns[0]["request"]
        for label, patch in (("spoofed-sender", {"sender": "agent-admin"}), ("unauthorized-recipient", {"recipient": "agent-admin"}),
                             ("unknown-tool-field", {"tool_calls": []}), ("unsupported-delegate", {"kind": "delegate"})):
            message = copy.deepcopy(baseline)
            message.update(patch)
            result = send(message, "agent-a", "agent-b")
            assert result.get("status") != "HTTP/1.1 200 OK" and arrivals() == before, label
            probes.append({"name": label, "result": result, "backend_arrivals_unchanged": True})
            print("[PASS] 网关阻断 " + label + "，未访问 Agent 后端", flush=True)
        report = {"model": MODEL, "transport": "Mode3 Legacy / dynamic_key / real LD_PRELOAD client", "turns": turns, "probes": probes,
                  "backend_arrivals": arrivals(), "work_directory": str(work), "limitations": ["not MCP/A2A", "not StreamV1 L7", "no automatic portrait aggregation", "backend plain HTTP"]}
        (output / "report.json").write_text(json.dumps(report, ensure_ascii=False, indent=2))
        print("AGENT_DIALOGUE_ALL_PASS report=" + str(output / "report.json"), flush=True)
    finally:
        for process in reversed(children):
            process.terminate()
        for process in children:
            try:
                process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
        for log in logs:
            log.close()
        # 保留权限 0700 的临时现场便于本机诊断，不复制密钥到项目；报告只保存公开对话。
        print("本机受保护诊断目录：" + str(work), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["run", "backend", "client"])
    parser.add_argument("--identity")
    parser.add_argument("--port", type=int)
    parser.add_argument("--work", type=Path)
    args = parser.parse_args()
    if args.mode == "backend":
        backend(args.identity, args.port, args.work)
    elif args.mode == "client":
        client(args.port, args.identity)
    else:
        run()
