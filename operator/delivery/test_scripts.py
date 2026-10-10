#!/usr/bin/env python3
"""离线检查交付脚本；kubectl 是隔离的本地替身，绝不连接真实集群。"""
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


def mock_kubectl():
    state_path = Path(os.environ['MOCK_STATE'])
    state = json.loads(state_path.read_text())
    args = sys.argv[1:]
    if 'namespace' in args:
        print('threshold-system')
        return
    name = args[args.index('secret') + 1]
    if 'generic' in args:
        name = args[args.index('generic') + 1]
    if 'get' in args:
        item = state.get(name)
        if '--ignore-not-found' in args:
            if item:
                print('secret/' + name)
            return
        if not item:
            sys.exit(1)
        output = args[args.index('-o') + 1]
        if 'resourceVersion' in output:
            print(item['metadata']['resourceVersion'], end='')
        else:
            key = output.removeprefix('jsonpath={.data.').removesuffix('}').replace('\\.', '.')
            print(item['data'].get(key, ''), end='')
        return
    if 'create' in args:
        assert name not in state
        data = {}
        for arg in args:
            if arg.startswith('--from-file='):
                key, file = arg[len('--from-file='):].split('=', 1)
                assert not key.endswith('-ca.key'), 'CA private key uploaded'
                data[key] = base64.b64encode(Path(file).read_bytes()).decode()
        state[name] = {'metadata': {'resourceVersion': '1'}, 'data': data}
    elif 'patch' in args:
        patch_file = next(a.split('=', 1)[1] for a in args if a.startswith('--patch-file='))
        patch = json.loads(Path(patch_file).read_text())
        assert patch[0] == {'op': 'test', 'path': '/metadata/resourceVersion',
                            'value': state[name]['metadata']['resourceVersion']}
        if os.environ.get('MOCK_CONFLICT'):
            sys.exit(1)
        for entry in patch[1:]:
            assert entry['op'] == 'add'
            key = entry['path'].removeprefix('/data/')
            assert key not in state[name]['data'], 'overwriting existing key'
            assert not key.endswith('-ca.key')
            state[name]['data'][key] = entry['value']
        state[name]['metadata']['resourceVersion'] = str(int(state[name]['metadata']['resourceVersion']) + 1)
    else:
        raise AssertionError(args)
    state_path.write_text(json.dumps(state))
    print('secret/' + name)


def main():
    root = Path(__file__).resolve().parent
    def run(script, *args, ok=True, env=None):
        result = subprocess.run(['bash', str(root / 'scripts' / script), *map(str, args)],
                                env=env, capture_output=True, text=True)
        assert (result.returncode == 0) == ok, (script, result.stderr)
    for script in (root / 'scripts').glob('*.sh'):
        subprocess.run(['bash', '-n', str(script)], check=True)
    with tempfile.TemporaryDirectory(prefix='threshold-delivery-test-') as temp:
        temp = Path(temp)
        materials = temp / 'private'
        run('generate-demo-materials.sh', materials, 3)
        original = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in materials.iterdir()}
        run('generate-demo-materials.sh', materials, 3, ok=False)
        state_file = temp / 'state.json'
        state_file.write_text('{}')
        bin_dir = temp / 'bin'
        bin_dir.mkdir()
        (bin_dir / 'kubectl').symlink_to(Path(__file__).resolve())
        env = dict(os.environ, PATH=str(bin_dir) + ':' + os.environ['PATH'], MOCK_STATE=str(state_file))
        run('create-demo-secrets.sh', materials, 3, env=env)
        state = json.loads(state_file.read_text())
        assert len(state['threshold-tls']['data']) == 14
        assert len(state['threshold-credentials']['data']) == 2
        run('create-demo-secrets.sh', materials, 3, ok=False, env=env)
        for count in (5, 7, 9):
            run('generate-demo-materials.sh', materials, count, 'extend')
            assert all(hashlib.sha256((materials / key).read_bytes()).hexdigest() == value
                       for key, value in original.items())
            before = json.loads(state_file.read_text())
            run('append-demo-certificates.sh', materials, count, ok=False,
                env=dict(env, MOCK_CONFLICT='1'))
            assert json.loads(state_file.read_text()) == before
            run('append-demo-certificates.sh', materials, count, env=env)
            state = json.loads(state_file.read_text())
            assert len(state['threshold-tls']['data']) == 2 + count * 4
            assert all(state['threshold-tls']['data'][key] == value
                       for key, value in before['threshold-tls']['data'].items())
            run('append-demo-certificates.sh', materials, count, env=env)
            assert json.loads(state_file.read_text()) == state
        keys = []
        for cert in materials.glob('threshold-*.crt'):
            key = cert.with_suffix('.key')
            pub = subprocess.check_output(['openssl', 'x509', '-in', str(cert), '-pubkey', '-noout'])
            assert pub == subprocess.check_output(['openssl', 'pkey', '-in', str(key), '-pubout'], stderr=subprocess.DEVNULL)
            keys.append(pub)
            text = subprocess.check_output(['openssl', 'x509', '-in', str(cert), '-text', '-noout']).decode()
            assert 'TLS Web Server Authentication' in text
            if '.peer.' in cert.name:
                assert 'TLS Web Client Authentication' in text
            else:
                assert 'DNS:localhost' in text
                assert 'DNS:threshold-client.threshold-system.svc.cluster.local' in text
        assert len(keys) == len(set(keys)) == 18
        # 旧叶子不一致、信任根不一致必须拒绝，且不修改 live Secret。
        leaf = materials / 'threshold-0.server.key'
        leaf.write_bytes(b'wrong-local-material')
        run('append-demo-certificates.sh', materials, 9, ok=False, env=env)
        assert json.loads(state_file.read_text()) == state
        (materials / 'ca.crt').write_bytes(b'wrong-ca')
        run('append-demo-certificates.sh', materials, 9, ok=False, env=env)
        assert json.loads(state_file.read_text()) == state
    print('PASS: syntax, new/extend 3/5/7/9, independent key pairs, SAN/EKU, no overwrite, mock Secret create/append/CAS/refusal; no real cluster writes')


if __name__ == '__main__':
    if Path(sys.argv[0]).name == 'kubectl':
        mock_kubectl()
    else:
        main()
