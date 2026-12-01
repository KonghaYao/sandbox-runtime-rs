"""Phase 4a 修复回归：真实 Node/TS CLI 对仓库根 Rust release CLI，无内部 API oracle。"""
import argparse
import base64
import json
import os
from pathlib import Path
import re
import shlex
import socket
import ssl
import subprocess
import tempfile
import threading
import urllib.parse

import run as protocol

ROOT = protocol.ROOT
ENV_KEYS = ['NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'CURL_CA_BUNDLE',
            'REQUESTS_CA_BUNDLE', 'PIP_CERT', 'GIT_SSL_CAINFO', 'AWS_CA_BUNDLE',
            'CARGO_HTTP_CAINFO', 'DENO_CERT', 'CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE',
            'NIX_SSL_CERT_FILE']


class Session:
    def __init__(self, argv, base, options, node_extra=None):
        settings = base / 'session.json'
        settings.write_text(json.dumps(config(options)))
        env = clean_env(base, node_extra)
        self.proc = subprocess.Popen(argv + ['-s', str(settings), '-c',
            'printf "%s\\n%s\\n" "$SSL_CERT_FILE" "$HTTPS_PROXY"; read -r stop'],
            cwd=ROOT, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, text=True)
        self.bundle = self.proc.stdout.readline().strip()
        proxy = urllib.parse.urlsplit(self.proc.stdout.readline().strip())
        if not self.bundle or not proxy.port:
            raise RuntimeError(self.proc.stderr.read())
        self.port = proxy.port
        self.auth = base64.b64encode(
            (urllib.parse.unquote(proxy.username) + ':' + proxy.password).encode()).decode()

    def tls(self, port):
        sock = socket.create_connection(('127.0.0.1', self.port), timeout=5)
        sock.sendall(f'CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\nProxy-Authorization: Basic {self.auth}\r\n\r\n'.encode())
        assert protocol.read_head(sock).startswith(b'HTTP/1.1 200')
        context = ssl.create_default_context(cafile=self.bundle)
        context.set_alpn_protocols(['http/1.1'])
        return context.wrap_socket(sock, server_hostname='localhost')

    def close(self):
        self.proc.communicate('stop\n', timeout=15)
        assert self.proc.returncode == 0
        assert not Path(self.bundle).exists()
        with socket.socket() as sock:
            assert sock.connect_ex(('127.0.0.1', self.port)) != 0


def config(options, filesystem=None):
    return {'network': {'allowedDomains': ['localhost', '127.0.0.1'],
                        'deniedDomains': [], 'tlsTerminate': options},
            'filesystem': dict({'denyRead': [], 'allowWrite': [], 'denyWrite': []}, **(filesystem or {}))}


def clean_env(base, node_extra=None):
    env = dict(os.environ, TMPDIR=str(base))
    for key in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_EXTRA_CA_CERTS']:
        env.pop(key, None)
    if node_extra:
        env['NODE_EXTRA_CA_CERTS'] = str(node_extra)
    return env


def key_id(text, label):
    return re.search(label + r':\s*\n\s*(?:keyid:)?([0-9A-F:]+)', text).group(1)


def probe(argv, base, server, root, options, node_extra=None):
    session = Session(argv, base, options, node_extra)
    try:
        directory = Path(session.bundle).parent
        ca_copy = base / 'public-ca.pem'
        ca_copy.write_text(Path(session.bundle).read_text().split('-----END CERTIFICATE-----')[0] + '-----END CERTIFICATE-----\n')
        with session.tls(server.server_address[1]) as tls:
            leaf = base / 'leaf.pem'
            leaf.write_text(ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True)))
            tls.sendall(f'GET /cli HTTP/1.1\r\nHost: localhost:{server.server_address[1]}\r\nConnection: close\r\n\r\n'.encode())
            head, _ = protocol.response(tls)
            status = head.split(b'\r\n')[0].decode()
        with socket.create_connection(('127.0.0.1', session.port), timeout=5) as sock:
            sock.sendall(b'GET /srt.crl HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
            crl = base / 'crl.der'
            crl.write_bytes(protocol.response(sock)[1])
        cert_text = protocol.command('openssl', 'x509', '-in', str(ca_copy), '-text', '-noout')
        crl_text = protocol.command('openssl', 'crl', '-inform', 'DER', '-in', str(crl), '-text', '-noout')
        verified = protocol.command('openssl', 'verify', '-crl_check', '-CRLfile', str(crl), '-CAfile', str(ca_copy), str(leaf))
        assert key_id(cert_text, 'Subject Key Identifier') == key_id(crl_text, 'Authority Key Identifier')
        assert ': OK' in verified
        assert directory.parent == base
        assert directory.stat().st_mode & 0o777 == 0o700
        blocks = re.findall(r'-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----', Path(session.bundle).read_text(), re.S)
        unique = len(set(ssl.PEM_cert_to_DER_cert(block) for block in blocks))
        return {'status': status, 'aki_equals_ski': True, 'openssl_crl_check': 'OK',
                'directory_mode': '0700', 'tmpdir': True, 'bundle_certificates': len(blocks),
                'bundle_unique': unique, 'cleanup': True}
    finally:
        session.close()


def sandbox(argv, base, options, fs):
    settings = base / 'sandbox.json'
    settings.write_text(json.dumps(config(options, fs)))
    paths = [str(base / 'combined.pem'), str(base / 'root.key')]
    child = '''import glob,json,os,subprocess
paths = %r
bundle = os.environ['SSL_CERT_FILE']
paths += [os.path.join(os.path.dirname(bundle),'ca.key'),bundle]
rc = [subprocess.run(['/bin/cat',p],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode for p in paths]
ca_keys = [os.path.join(directory,'ca.key') for directory in glob.glob(%r)]
key_rc = [subprocess.run(['/bin/cat',p],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode for p in ca_keys]
print(json.dumps({'read_rc':rc,'ephemeral_key_rc':key_rc,'env_11':all(os.environ.get(k)==bundle for k in %r),'bundle':bundle}))
''' % (paths, str(base / 'srt-ca-*'), ENV_KEYS)
    result = subprocess.run(argv + ['-s', str(settings), '-c', shlex.join(['python3', '-c', child])], cwd=ROOT, env=clean_env(base), capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    data = json.loads(result.stdout)
    assert not Path(data.pop('bundle')).exists()
    return data


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--out', default=str(ROOT / 'testdata/phase4a/fixes-cli.json'))
    args = parser.parse_args()
    rows = []
    with tempfile.TemporaryDirectory(prefix='srt-phase4a-fixes-') as temporary:
        base = Path(temporary)
        root = base / 'root.crt'
        key = base / 'root.key'
        protocol.command('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(root), '-days', '2', '-subj', '/CN=Phase4a regression CA', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign,digitalSignature', '-addext', 'authorityKeyIdentifier=none', '-addext', 'subjectKeyIdentifier=01:02:03:04:05:06:07:08:09:0A:0B:0C:0D:0E:0F:10:11:12:13:14')
        key.chmod(0o600)
        combined = base / 'combined.pem'
        combined.write_text(root.read_text() + key.read_text())
        combined.chmod(0o600)
        bundle = base / 'ts-cli.mjs'
        subprocess.run(['bun', 'build', str(ROOT / 'src/cli.ts'), '--target=node', '--outfile=' + str(bundle)], cwd=ROOT, check=True)
        upstream_cert = base / 'upstream.crt'
        upstream_key = base / 'upstream.key'
        protocol.command('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(upstream_key), '-out', str(base / 'upstream.csr'), '-subj', '/CN=localhost')
        extensions = base / 'extensions'
        extensions.write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
        protocol.command('openssl', 'x509', '-req', '-in', str(base / 'upstream.csr'), '-CA', str(root), '-CAkey', str(key), '-CAcreateserial', '-out', str(upstream_cert), '-days', '2', '-extfile', str(extensions))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(upstream_cert, upstream_key)
        context.set_alpn_protocols(['http/1.1'])
        server = protocol.Server(('127.0.0.1', 0), protocol.Upstream)
        server.context = context
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            for name, argv in [('TS', ['node', str(bundle)]), ('Rust', [str(ROOT / 'target/release/srt')])]:
                extra = {'extraCaCertPaths': [str(root)]}
                for label, options, node_extra in [('extra-only', extra, None), ('node-extra', extra, root), ('custom-ski', {'caCertPath': str(root), 'caKeyPath': str(key)}, root), ('exclude', dict(extra, excludeDomains=['localhost']), None)]:
                    if label == 'exclude':
                        session = Session(argv, base, options)
                        try:
                            with session.tls(server.server_address[1]) as tls:
                                assert tls.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(upstream_cert.read_text())
                            data = {'upstream_certificate': True}
                        finally:
                            session.close()
                    else:
                        data = probe(argv, base, server, root, options, node_extra)
                        assert ('502' if label == 'extra-only' else '200') in data['status'], (name, label, data)
                        if name == 'Rust':
                            assert data['bundle_certificates'] == data['bundle_unique']
                    rows.append({'runtime': name, 'case': label, 'result': data, 'status': 'PASS'})
                for label, fs in [('default', {}), ('deny', {'denyRead': [str(base)]}), ('allow-override', {'allowRead': [str(base)]}), ('disabled', {'disabled': True})]:
                    data = sandbox(argv, base, {'caCertPath': str(combined), 'caKeyPath': str(key)}, fs)
                    if name == 'Rust':
                        assert data['read_rc'][0] != 0 and data['read_rc'][1] != 0 and data['read_rc'][3] == 0, data
                        assert data['env_11']
                    rows.append({'runtime': name, 'case': 'private/' + label, 'result': data, 'status': 'HARDENED' if name == 'Rust' else 'BASELINE'})
                data = sandbox(argv, base, {}, {})
                if name == 'Rust':
                    assert data['read_rc'][2] != 0 and data['read_rc'][3] == 0
                    assert data['ephemeral_key_rc'] and all(rc != 0 for rc in data['ephemeral_key_rc'])
                rows.append({'runtime': name, 'case': 'ephemeral-private', 'result': data, 'status': 'HARDENED' if name == 'Rust' else 'BASELINE'})
                settings = base / 'missing.json'
                settings.write_text(json.dumps(config({'extraCaCertPaths': [str(base / 'missing.crt')]})))
                result = subprocess.run(argv + ['-s', str(settings), '-c', 'true'], cwd=ROOT, env=clean_env(base), capture_output=True, text=True, timeout=30)
                assert result.returncode == 0 and result.stderr == '', result.stderr
                rows.append({'runtime': name, 'case': 'missing-extra', 'status': 'PASS', 'stderr': ''})
                if name == 'Rust':
                    settings.write_text(json.dumps(config({})))
                    env = clean_env(base)
                    env.pop('TMPDIR', None)
                    result = subprocess.run(argv + ['-s', str(settings), '-c', 'printf "%s" "$SSL_CERT_FILE"'], cwd=ROOT, env=env, capture_output=True, text=True, timeout=30)
                    assert result.returncode == 0 and result.stderr == ''
                    assert Path(result.stdout).parent.parent == Path('/tmp')
                    assert not Path(result.stdout).exists()
                    rows.append({'runtime': name, 'case': 'tmpdir-fallback', 'status': 'PASS', 'parent': '/tmp', 'cleanup': True})
                    strict_cases = [('rsa1024', 'rsa:1024', 'keyCertSign,cRLSign'),
                                    ('no-crlsign', 'rsa:2048', 'keyCertSign')]
                    for label, algorithm, usage in strict_cases:
                        strict_cert = base / (label + '.crt')
                        strict_key = base / (label + '.key')
                        protocol.command('openssl', 'req', '-x509', '-newkey', algorithm, '-nodes', '-keyout', str(strict_key), '-out', str(strict_cert), '-days', '2', '-subj', '/CN=Strict CA regression', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,' + usage)
                        settings.write_text(json.dumps(config({'caCertPath': str(strict_cert), 'caKeyPath': str(strict_key)})))
                        for runtime, command in [('TS', ['node', str(bundle)]), ('Rust', argv)]:
                            result = subprocess.run(command + ['-s', str(settings), '-c', 'echo CHILD'], cwd=ROOT, env=clean_env(base), capture_output=True, text=True, timeout=30)
                            assert result.returncode == (0 if runtime == 'TS' else 1)
                            assert result.stdout == ('CHILD\n' if runtime == 'TS' else '')
                            rows.append({'runtime': runtime, 'case': label, 'status': 'STRICTER', 'exit': result.returncode, 'stderr': result.stderr})
                    refused = [('mitmProxy', {'network': {'mitmProxy': {}}}),
                               ('credentials', {'credentials': {'files': []}}),
                               ('parentProxy', {'network': {'parentProxy': 'http://127.0.0.1:9'}}),
                               ('decider', {'decider': {}}),
                               ('filterRequest', {'network': {'filterRequest': 'no'}})]
                    for label, value in refused:
                        settings.write_text(json.dumps(value))
                        outputs = [subprocess.run(argv + ['-s', str(settings), '-c', 'echo CHILD'], cwd=ROOT, env=clean_env(base), capture_output=True, text=True, timeout=30) for _ in range(2)]
                        assert all(out.returncode == 1 and out.stdout == '' and 'is not supported in this build' in out.stderr for out in outputs), outputs
                        assert outputs[0].stderr == outputs[1].stderr
                        rows.append({'runtime': name, 'case': 'unsupported/' + label, 'status': 'PASS', 'exit': 1, 'stderr': outputs[0].stderr})
        finally:
            server.shutdown()
            server.server_close()
    Path(args.out).write_text(json.dumps({'coverage': 'Node/TS CLI vs Rust release CLI; no internal API', 'cases': rows}, indent=2) + '\n')
    print(json.dumps({'cases': len(rows), 'failed': 0, 'evidence': args.out}))


if __name__ == '__main__':
    main()
