#!/usr/bin/env python3
"""Local HTTP and half-close backends for the Mode3 process E2E suite."""

import argparse
import json
import signal
import socket
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class HTTPHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        identity = self.headers.get("X-App-ID", "missing")
        if self.path == "/large":
            body = b"L" * (12 * 1024 * 1024)
        else:
            body = json.dumps({"path": self.path, "identity": identity}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Backend-Secret", "must-be-filtered-in-legacy")
        self.end_headers()
        self.wfile.write(body)
        self.wfile.flush()

    def log_message(self, _format, *_args):
        return


class FinHandler(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(b"target-banner\n")
        chunks = []
        while True:
            data = self.request.recv(4096)
            if not data:
                break
            chunks.append(data)
        self.request.sendall(b"after-fin:" + b"".join(chunks))


class ThreadingTCPServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


class StressHTTPServer(ThreadingHTTPServer):
    request_queue_size = 256


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--http-port", type=int, required=True)
    parser.add_argument("--fin-port", type=int, required=True)
    args = parser.parse_args()

    http = StressHTTPServer(("127.0.0.1", args.http_port), HTTPHandler)
    fin = ThreadingTCPServer(("127.0.0.1", args.fin_port), FinHandler)
    threads = [
        threading.Thread(target=http.serve_forever, daemon=True),
        threading.Thread(target=fin.serve_forever, daemon=True),
    ]
    for thread in threads:
        thread.start()

    stopped = threading.Event()

    def stop(_signum, _frame):
        stopped.set()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    print("MODE3_BACKENDS_READY", flush=True)
    stopped.wait()
    http.shutdown()
    fin.shutdown()


if __name__ == "__main__":
    main()
