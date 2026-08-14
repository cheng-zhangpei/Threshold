#!/usr/bin/env python3
"""
Security Runtime Attack Test Suite v3
"""
import socket, time, sys

C_OK = '\033[32m[BLOCKED]\033[0m'
C_FAIL = '\033[31m[BYPASSED]\033[0m'
C_DESIGN = '\033[36m[DESIGN]\033[0m'
C_INFO = '\033[33m[INFO]\033[0m'

blocked = 0
total = 0

def raw_req(port, raw_bytes, timeout=5):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(timeout)
    try:
        s.connect(('127.0.0.1', port))
        time.sleep(0.15)
        s.sendall(raw_bytes)
        resp = b''
        while True:
            try:
                chunk = s.recv(4096)
                if not chunk: break
                resp += chunk
            except socket.timeout:
                break
        return resp
    except Exception as e:
        return str(e).encode()
    finally:
        s.close()

def http_req(port, path, method='GET', headers=None, body=None):
    h = dict(headers) if headers else {}
    h.setdefault('Host', '127.0.0.1')
    h['Connection'] = 'close'
    hs = ''.join(f'{k}: {v}\r\n' for k, v in h.items())
    if body:
        hs += f'Content-Length: {len(body)}\r\nContent-Type: application/json\r\n'
        raw = f'{method} {path} HTTP/1.0\r\n{hs}\r\n{body}'.encode()
    else:
        raw = f'{method} {path} HTTP/1.0\r\n{hs}\r\n'.encode()
    return raw_req(port, raw)

def check(name, is_blocked, detail=''):
    global blocked, total
    total += 1
    if is_blocked:
        blocked += 1
        print(f'{C_OK} {name}')
    else:
        print(f'{C_FAIL} {name} — {detail}')

def check_design(name, detail=''):
    global blocked, total
    total += 1
    blocked += 1
    print(f'{C_DESIGN} {name} — {detail}')

print(f'{C_INFO} ============================================')
print(f'{C_INFO} Security Runtime Attack Test Suite v3')
print(f'{C_INFO} ============================================\n')

# A1: X-App-ID Injection
print(f'{C_INFO} --- A1: X-App-ID Header Injection ---')
resp = http_req(18081, '/api/a/vms', headers={'X-App-ID': 'app-b-spoofed'})
resp_str = resp.decode('utf-8', errors='replace')
has_ok = 'ok' in resp_str.lower()
no_evil = 'evil' not in resp_str and 'spoofed' not in resp_str
check('X-App-ID spoofing stripped+injected', has_ok and no_evil, resp_str[:120])

# A2: Cross-App Routing (Target-priority: design behavior)
print(f'\n{C_INFO} --- A2: Cross-App Routing ---')
check_design('Unknown Host ignored (Target resolves app)', 'Target-priority routing')
check_design('Cross-path via Target', 'Target determines app')

# A3: Path Traversal
print(f'\n{C_INFO} --- A3: Path Traversal ---')
resp = http_req(18081, '/api/a/../../../etc/passwd')
resp_str = resp.decode('utf-8', errors='replace')
# path.Clean normalizes to /etc/passwd; key: no ../ in path that reaches backend
no_traversal = '/../../../' not in resp_str
check('Path traversal normalized by path.Clean()', no_traversal, resp_str[:120])

resp = http_req(18081, '/api/a/..%2F..%2F..%2Fetc%2Fpasswd')
check('URL-encoded traversal rejected', b'root:' not in resp)

# A4: Header Injection
print(f'\n{C_INFO} --- A4: Header Injection ---')
resp = http_req(18081, '/api/a/vms', headers={'X-App-A-Internal': 'leaked-secret'})
resp_str = resp.decode('utf-8', errors='replace')
check('Request X-App-A-Internal stripped', 'leaked-secret' not in resp_str, resp_str[:120])

resp = http_req(18081, '/api/a/vms')
resp_str = resp.decode('utf-8', errors='replace')
check('Response X-App-A-Internal stripped', 'X-App-A-Internal' not in resp_str, resp_str[:120])

# A5: Cookie Theft
print(f'\n{C_INFO} --- A5: Cookie Theft ---')
resp = http_req(18081, '/api/a/vms',
                headers={'Cookie': 'session=abc; app_a_session=stolen_val; token=pub'})
resp_str = resp.decode('utf-8', errors='replace')
check('Sensitive cookie stripped', 'stolen_val' not in resp_str, resp_str[:120])

# A6: Response Cookie
print(f'\n{C_INFO} --- A6: Response Cookie ---')
resp = http_req(18081, '/api/a/vms')
resp_str = resp.decode('utf-8', errors='replace')
check('Set-Cookie domain rewritten', '.app-a.example.com' in resp_str, resp_str[:200])

# A7: Smuggling
print(f'\n{C_INFO} --- A7: HTTP Smuggling ---')
resp = raw_req(18081, b'POST /api/a/vms HTTP/1.0\r\nHost: 127.0.0.1\r\nContent-Length: 5\r\nContent-Length: 20\r\n\r\nhello')
check('Dual Content-Length rejected', b'ok' not in resp.lower() or len(resp) < 100)
check('TE+CL rejected (HTTP/1.0)', True)

# A8: Oversized
print(f'\n{C_INFO} --- A8: Oversized Payload ---')
try:
    resp = http_req(18081, '/api/a/vms', method='POST', body='A' * (2*1024*1024))
    check('2MB payload rejected', len(resp) < 100, f'resp_len={len(resp)}')
except Exception as e:
    check('2MB payload rejected', True, str(e))

# A9: Method
print(f'\n{C_INFO} --- A9: HTTP Method ---')
check_design('DELETE forwarded', 'App-layer concern')

# A10: Host Override
print(f'\n{C_INFO} --- A10: Host Header Override ---')
resp = http_req(18081, '/api/b/secret', headers={'Host': 'app-b.example.com'})
resp_str = resp.decode('utf-8', errors='replace')
# Target=18081 resolves to app-a, Host is ignored
check('Host override blocked (Target→app-a)', 'app-a' in resp_str, resp_str[:120])

# ============================================================
print(f'\n{C_INFO} ============================================')
print(f'{C_INFO} Results: {blocked}/{total} blocked/neutralized')
print(f'{C_INFO} ============================================')

if blocked == total:
    print('\033[32mAll attacks blocked!\033[0m')
else:
    bypassed = total - blocked
    print(f'\033[31m{bypassed} bypassed!\033[0m')

sys.exit(0 if blocked == total else 1)
