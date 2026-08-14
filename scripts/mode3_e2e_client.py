#!/usr/bin/env python3
"""Unaware TCP application used under LD_PRELOAD for Mode3 process E2E."""

import argparse
import concurrent.futures
import errno
import json
import queue
import select
import signal
import socket
import threading
import time


def fail(message):
    raise AssertionError(message)


class BufferedSocket:
    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def read_exact(self, length):
        while len(self.buf) < length:
            chunk = self.sock.recv(max(4096, length - len(self.buf)))
            if not chunk:
                fail(f"unexpected EOF with {length - len(self.buf)} bytes missing")
            self.buf.extend(chunk)
        result = bytes(self.buf[:length])
        del self.buf[:length]
        return result

    def read_line(self):
        while True:
            end = self.buf.find(b"\r\n")
            if end >= 0:
                result = bytes(self.buf[:end])
                del self.buf[: end + 2]
                return result
            chunk = self.sock.recv(4096)
            if not chunk:
                fail("unexpected EOF before line terminator")
            self.buf.extend(chunk)

    def read_http(self):
        while b"\r\n\r\n" not in self.buf:
            chunk = self.sock.recv(4096)
            if not chunk:
                fail("unexpected EOF before HTTP headers")
            self.buf.extend(chunk)
        end = self.buf.index(b"\r\n\r\n")
        header_block = bytes(self.buf[:end])
        del self.buf[: end + 4]
        lines = header_block.split(b"\r\n")
        headers = {}
        for line in lines[1:]:
            key, value = line.split(b":", 1)
            headers[key.strip().lower()] = value.strip()
        body = self.read_exact(int(headers[b"content-length"]))
        return lines[0], headers, body

    def read_resp(self):
        prefix = self.read_exact(1)
        if prefix == b"+":
            return self.read_line().decode()
        if prefix == b"-":
            fail(f"Redis error: {self.read_line().decode()}")
        if prefix == b":":
            return int(self.read_line())
        if prefix == b"$":
            length = int(self.read_line())
            if length < 0:
                return None
            data = self.read_exact(length)
            if self.read_exact(2) != b"\r\n":
                fail("bad Redis bulk terminator")
            return data
        if prefix == b"*":
            length = int(self.read_line())
            return [self.read_resp() for _ in range(length)]
        fail(f"unknown Redis prefix {prefix!r}")


def tcp_connect(port, nonblocking=False):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if nonblocking:
        sock.setblocking(False)
        result = sock.connect_ex(("127.0.0.1", port))
        if result not in (0, errno.EINPROGRESS, errno.EWOULDBLOCK):
            fail(f"nonblocking connect_ex returned {result}")
        if result != 0:
            _, writable, _ = select.select([], [sock], [], 5)
            if not writable:
                fail("nonblocking connect timed out")
    else:
        sock.settimeout(8)
        sock.connect(("127.0.0.1", port))
    return sock


def http_keepalive(port, expect_legacy_security=False):
    sock = tcp_connect(port)
    reader = BufferedSocket(sock)
    connection = b"close" if expect_legacy_security else b"keep-alive"
    first = (
        b"GET /one HTTP/1.1\r\nHost: http.local\r\n"
        b"X-App-ID: forged\r\nConnection: " + connection + b"\r\n\r\n"
    )
    if expect_legacy_security:
        sock.sendall(first)
    else:
        for part in (first[:5], first[5:29], first[29:]):
            sock.sendall(part)
    status, headers, body = reader.read_http()
    if status != b"HTTP/1.1 200 OK":
        fail(f"first HTTP status {status!r}")
    parsed = json.loads(body)
    if parsed["path"] != "/one":
        fail(f"first HTTP body {parsed!r}")
    if expect_legacy_security:
        if parsed["identity"] != "http-app":
            fail(f"identity injection missing: {parsed!r}")
        if b"x-backend-secret" in headers:
            fail("legacy response leaked filtered header")
        sock.close()
        return

    second = b"GET /large HTTP/1.1\r\nHost: http.local\r\nConnection: close\r\n\r\n"
    sock.sendall(second)
    status, _, body = reader.read_http()
    expected_size = 12 * 1024 * 1024
    if status != b"HTTP/1.1 200 OK" or len(body) != expected_size or body != b"L" * expected_size:
        fail(f"large keepalive response corrupted: status={status!r} len={len(body)}")
    sock.close()


def half_close(port):
    sock = tcp_connect(port)
    banner = sock.recv(64)
    if banner != b"target-banner\n":
        fail(f"proactive target data mismatch: {banner!r}")
    payload = b"split-" + b"P" * 1_100_000
    sock.sendall(payload[:7])
    sock.sendall(payload[7:])
    sock.shutdown(socket.SHUT_WR)
    response = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        response.extend(chunk)
    if response != b"after-fin:" + payload:
        fail(f"half-close response mismatch: {response!r}")
    sock.close()


def nonblocking_http(port):
    sock = tcp_connect(port, nonblocking=True)
    request = b"GET /one HTTP/1.1\r\nHost: http.local\r\nConnection: close\r\n\r\n"
    while request:
        try:
            sent = sock.send(request)
            request = request[sent:]
        except BlockingIOError:
            select.select([], [sock], [], 5)
    received = bytearray()
    deadline = time.time() + 8
    while b"\r\n\r\n" not in received or b'"path": "/one"' not in received:
        if time.time() > deadline:
            fail("nonblocking HTTP response timed out")
        try:
            chunk = sock.recv(4096)
            if not chunk:
                break
            received.extend(chunk)
        except BlockingIOError:
            select.select([sock], [], [], 1)
    if b"HTTP/1.1 200 OK" not in received or b'"path": "/one"' not in received:
        fail(f"nonblocking HTTP response invalid: {received[:200]!r}")
    sock.close()


def concurrent_http(port):
    def one_session(index):
        sock = tcp_connect(port)
        reader = BufferedSocket(sock)
        request = (
            f"GET /concurrent-{index} HTTP/1.1\r\n"
            "Host: http.local\r\nConnection: close\r\n\r\n"
        ).encode()
        sock.sendall(request)
        status, _, body = reader.read_http()
        sock.close()
        if status != b"HTTP/1.1 200 OK":
            fail(f"concurrent session {index} status {status!r}")
        parsed = json.loads(body)
        if parsed["path"] != f"/concurrent-{index}":
            fail(f"concurrent session {index} body {parsed!r}")

    with concurrent.futures.ThreadPoolExecutor(max_workers=110) as executor:
        futures = [executor.submit(one_session, index) for index in range(110)]
        for future in futures:
            future.result()


def redis_stream(port):
    sock = tcp_connect(port)
    reader = BufferedSocket(sock)
    sock.sendall(
        b"*1\r\n$4\r\nPING\r\n"
        b"*3\r\n$3\r\nSET\r\n$8\r\nmode3key\r\n$5\r\nvalue\r\n"
        b"*2\r\n$3\r\nGET\r\n$8\r\nmode3key\r\n"
    )
    if reader.read_resp() != "PONG" or reader.read_resp() != "OK" or reader.read_resp() != b"value":
        fail("Redis pipeline response mismatch")
    sock.close()

    subscriber = tcp_connect(port)
    sub_reader = BufferedSocket(subscriber)
    subscriber.sendall(b"*2\r\n$9\r\nSUBSCRIBE\r\n$13\r\nmode3-channel\r\n")
    ack = sub_reader.read_resp()
    if not isinstance(ack, list) or ack[0] != b"subscribe":
        fail(f"Redis subscribe ack mismatch: {ack!r}")

    concurrent_result = queue.Queue()

    def blocked_reader():
        try:
            concurrent_result.put(sub_reader.read_resp())
        except BaseException as exc:  # reported in main thread
            concurrent_result.put(exc)

    thread = threading.Thread(target=blocked_reader, daemon=True)
    thread.start()
    time.sleep(0.15)
    subscriber.sendall(b"*1\r\n$4\r\nPING\r\n")
    try:
        pong = concurrent_result.get(timeout=4)
    except queue.Empty:
        fail("blocked reader prevented concurrent write on the same proxied socket")
    if isinstance(pong, BaseException):
        raise pong
    if not isinstance(pong, list) or pong[0] != b"pong":
        fail(f"subscribed PING mismatch: {pong!r}")

    publisher = tcp_connect(port)
    pub_reader = BufferedSocket(publisher)
    publisher.sendall(b"*3\r\n$7\r\nPUBLISH\r\n$13\r\nmode3-channel\r\n$5\r\nhello\r\n")
    if pub_reader.read_resp() != 1:
        fail("Redis publish did not reach subscriber")
    message = sub_reader.read_resp()
    if not isinstance(message, list) or message[0] != b"message" or message[2] != b"hello":
        fail(f"Redis proactive message mismatch: {message!r}")
    publisher.close()
    subscriber.close()


def expect_connect_failure(port):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(4)
    try:
        sock.connect(("127.0.0.1", port))
    except OSError:
        return
    finally:
        sock.close()
    fail("connection unexpectedly succeeded")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("mode", choices=["http", "legacy-http", "half-close", "nonblocking", "concurrent", "redis", "expect-failure"])
    parser.add_argument("--port", type=int, required=True)
    args = parser.parse_args()
    signal.alarm(60)
    if args.mode == "http":
        http_keepalive(args.port)
    elif args.mode == "legacy-http":
        http_keepalive(args.port, expect_legacy_security=True)
    elif args.mode == "half-close":
        half_close(args.port)
    elif args.mode == "nonblocking":
        nonblocking_http(args.port)
    elif args.mode == "concurrent":
        concurrent_http(args.port)
    elif args.mode == "redis":
        redis_stream(args.port)
    else:
        expect_connect_failure(args.port)
    print(f"PASS {args.mode}")


if __name__ == "__main__":
    main()
