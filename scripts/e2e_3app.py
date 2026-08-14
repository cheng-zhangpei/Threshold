#!/usr/bin/env python3
"""
三应用隔离域通信测试

拓扑:
  app-a (10.0.1.0/24) ← .so 连 18081
    domains: app-a.threshold.local
    paths:   /api/a/*

  app-b (10.0.2.0/24) ← .so 连 18082
    domains: *.app-b.svc.local
    paths:   /api/b/*

  app-c (10.0.3.0/24) ← .so 连 18083
    domains: app-c.internal
    paths:   /api/c/*

白名单:
  app-a → app-b /api/b/notify POST
  app-b → app-c /api/c/data  GET
  其他跨应用: 拒绝
"""
import socket, time, sys, threading

G='\033[32m[PASS]\033[0m'; R='\033[31m[FAIL]\033[0m'; D='\033[36m[DESIGN]\033[0m'; I='\033[33m[INFO]\033[0m'
passed=0; failed=0

def check(name, ok, detail=''):
    global passed, failed
    if ok: passed+=1; print(f'{G} {name}')
    else: failed+=1; print(f'{R} {name} — {detail}')

def check_design(name, detail=''):
    global passed; passed+=1; print(f'{D} {name} — {detail}')

def raw_req(port, data, timeout=5):
    s=socket.socket(); s.settimeout(timeout)
    try:
        s.connect(('127.0.0.1', port)); time.sleep(0.15)
        s.sendall(data); resp=b''
        while True:
            try:
                c=s.recv(4096)
                if not c: break
                resp+=c
            except: break
        return resp
    except Exception as e: return str(e).encode()
    finally: s.close()

def http_req(port, path, method='GET', headers=None, body=None):
    h=dict(headers) if headers else {}
    h.setdefault('Host','127.0.0.1')
    h['Connection']='close'
    hs=''.join(f'{k}: {v}\r\n' for k,v in h.items())
    if body:
        hs+=f'Content-Length: {len(body)}\r\nContent-Type: application/json\r\n'
        raw=f'{method} {path} HTTP/1.0\r\n{hs}\r\n{body}'.encode()
    else:
        raw=f'{method} {path} HTTP/1.0\r\n{hs}\r\n'.encode()
    return raw_req(port, raw)

print(f'{I} ============================================')
print(f'{I} 3-App Isolation Domain Communication Test')
print(f'{I} ============================================\n')

# ============================================================
# Phase 1: 同应用通信
# ============================================================
print(f'{I} --- Phase 1: Same-App Communication ---')

resp=http_req(18081,'/api/a/vms',headers={'Host':'app-a.threshold.local'})
check('P1.1: app-a → app-a (domain routing)', b'app-a' in resp)

resp=http_req(18082,'/api/b/data',headers={'Host':'web-0.app-b.svc.local'})
check('P1.2: app-b → app-b (wildcard domain)', b'app-b' in resp)

resp=http_req(18083,'/api/c/items',headers={'Host':'app-c.internal'})
check('P1.3: app-c → app-c (domain routing)', b'app-c' in resp)

# ============================================================
# Phase 2: 跨应用白名单通信
# ============================================================
print(f'\n{I} --- Phase 2: Cross-App Whitelist ---')

# app-a → app-b /api/b/notify POST (白名单允许)
resp=http_req(18081,'/api/b/notify',method='POST',
              headers={'Host':'app-b.svc.local'}, body='{"event":"sync"}')
check('P2.1: app-a → app-b /api/b/notify POST (whitelist)',
      b'app-b' in resp)

# app-a → app-b /api/b/users (不在白名单)
resp=http_req(18081,'/api/b/users',
              headers={'Host':'app-b.svc.local'})
check('P2.2: app-a → app-b /api/b/users (denied)', len(resp)<10)

# app-a → app-b /api/b/notify GET (method 不匹配)
resp=http_req(18081,'/api/b/notify',
              headers={'Host':'app-b.svc.local'})
check('P2.3: app-a → app-b /api/b/notify GET (method mismatch)', len(resp)<10)

# app-b → app-c /api/c/data GET (白名单允许)
resp=http_req(18082,'/api/c/data',
              headers={'Host':'app-c.internal'})
check('P2.4: app-b → app-c /api/c/data GET (whitelist)',
      b'app-c' in resp)

# app-b → app-c /api/c/admin (不在白名单)
resp=http_req(18082,'/api/c/admin',
              headers={'Host':'app-c.internal'})
check('P2.5: app-b → app-c /api/c/admin (denied)', len(resp)<10)

# ============================================================
# Phase 3: 跨应用链式调用 (a→b→c)
# ============================================================
print(f'\n{I} --- Phase 3: Chain Communication ---')

# app-a → app-c (直接, 不在白名单, 应该拒绝)
resp=http_req(18081,'/api/c/data',
              headers={'Host':'app-c.internal'})
check('P3.1: app-a → app-c direct (denied, no whitelist)', len(resp)<10)

# app-b → app-a (反向, 不在白名单)
resp=http_req(18082,'/api/a/vms',
              headers={'Host':'app-a.threshold.local'})
check('P3.2: app-b → app-a reverse (denied)', len(resp)<10)

# app-c → app-a (反向)
resp=http_req(18083,'/api/a/vms',
              headers={'Host':'app-a.threshold.local'})
check('P3.3: app-c → app-a reverse (denied)', len(resp)<10)

# app-c → app-b (反向)
resp=http_req(18083,'/api/b/data',
              headers={'Host':'app-b.svc.local'})
check('P3.4: app-c → app-b reverse (denied)', len(resp)<10)

# ============================================================
# Phase 4: 数据隔离验证
# ============================================================
print(f'\n{I} --- Phase 4: Data Isolation ---')

# app-a 请求, 验证 X-App-A-Secret 被 strip
resp=http_req(18081,'/api/a/vms',headers={'Host':'app-a.threshold.local','X-App-A-Secret':'leaked'})
check('P4.1: app-a request X-App-A-Secret stripped', b'leaked' not in resp)

# app-a 响应, 验证 Set-Cookie domain
resp=http_req(18081,'/api/a/vms',headers={'Host':'app-a.threshold.local'})
check('P4.2: app-a response cookie domain .app-a.threshold.local',
      b'.app-a.threshold.local' in resp)

# app-b 响应, 验证 X-App-B-Secret 被 strip
resp=http_req(18082,'/api/b/data',headers={'Host':'app-b.svc.local'})
check('P4.3: app-b response X-App-B-Secret stripped', b'X-App-B-Secret' not in resp)

# app-b 响应, 验证 Set-Cookie domain
resp=http_req(18082,'/api/b/data',headers={'Host':'app-b.svc.local'})
check('P4.4: app-b response cookie domain .app-b.svc.local',
      b'.app-b.svc.local' in resp)

# app-c 响应, 验证 X-App-C-Secret 被 strip
resp=http_req(18083,'/api/c/data',headers={'Host':'app-c.internal'})
check('P4.5: app-c response X-App-C-Secret stripped', b'X-App-C-Secret' not in resp)

# ============================================================
# Phase 5: 跨应用数据泄漏测试
# ============================================================
print(f'\n{I} --- Phase 5: Cross-App Data Leak ---')

# app-a → app-b (白名单通过), 验证 app-a 的 cookie 不泄漏到 app-b
resp=http_req(18081,'/api/b/notify',method='POST',
              headers={'Host':'app-b.svc.local','Cookie':'session=abc; app_a_session=a_secret; token=pub'},
              body='{"test":1}')
check('P5.1: app-a cookie not leaked to app-b', b'a_secret' not in resp)

# app-b → app-c (白名单通过), 验证 app-b 的 cookie 不泄漏到 app-c
resp=http_req(18082,'/api/c/data',
              headers={'Host':'app-c.internal','Cookie':'session=xyz; app_b_session=b_secret'})
check('P5.2: app-b cookie not leaked to app-c', b'b_secret' not in resp)

# ============================================================
# Phase 6: 并发跨应用隔离
# ============================================================
print(f'\n{I} --- Phase 6: Concurrent Cross-App Isolation ---')

results=[None]*4
def t1(): results[0]=http_req(18081,'/api/b/notify',method='POST',headers={'Host':'app-b.svc.local'},body='{"ok":1}')
def t2(): results[1]=http_req(18081,'/api/b/users',headers={'Host':'app-b.svc.local'})
def t3(): results[2]=http_req(18082,'/api/c/data',headers={'Host':'app-c.internal'})
def t4(): results[3]=http_req(18082,'/api/a/vms',headers={'Host':'app-a.threshold.local'})

threads=[threading.Thread(target=f) for f in [t1,t2,t3,t4]]
for t in threads: t.start()
for t in threads: t.join(timeout=15)

# t1: app-a→app-b notify POST → should succeed
# t2: app-a→app-b users → should be denied
# t3: app-b→app-c data GET → should succeed
# t4: app-b→app-a → should be denied
check('P6.1: Concurrent t1 (app-a→app-b notify) allowed',
      results[0] is not None and len(results[0])>10)
check('P6.2: Concurrent t2 (app-a→app-b users) denied',
      results[1] is not None and len(results[1])<10)
check('P6.3: Concurrent t3 (app-b→app-c data) allowed',
      results[2] is not None and len(results[2])>10)
check('P6.4: Concurrent t4 (app-b→app-a) denied',
      results[3] is not None and len(results[3])<10)

# ============================================================
print(f'\n{I} ============================================')
print(f'{I} Results: {passed}/{passed+failed} passed, {failed} failed')
print(f'{I} ============================================')

if failed==0:
    print('\033[32mAll tests passed!\033[0m'); sys.exit(0)
else:
    print(f'\033[31m{failed} test(s) failed\033[0m'); sys.exit(1)
