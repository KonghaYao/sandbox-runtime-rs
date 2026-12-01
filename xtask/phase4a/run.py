"""Phase 4a：仅对自己创建的本地 TLS upstream 做 TS/Rust 差分。"""
import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import socketserver
import ssl
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]


def command(*args):
    return subprocess.check_output(args, stderr=subprocess.DEVNULL, text=True)


def read_head(sock):
    data = b''
    while not data.endswith(b'\r\n\r\n'):
        byte = sock.recv(1)
        if not byte:
            break
        data += byte
    return data


def response(sock):
    head = read_head(sock)
    match = re.search(br'(?im)^content-length: (\d+)', head)
    if match:
        size = int(match[1])
        body = b''
        while len(body) < size:
            part = sock.recv(size - len(body))
            if not part:
                break
            body += part
    else:
        body = b''
        while True:
            part = sock.recv(65536)
            if not part:
                break
            body += part
    return head, body


def normalized(wire):
    return re.sub(r'(?im)^date: [^\r\n]*', 'Date: <DATE>', wire.decode('latin1'))


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        try:
            tls = self.server.context.wrap_socket(self.request, server_side=True)
            with tls:
                head = read_head(tls)
                size = re.search(br'(?im)^content-length: (\d+)', head)
                body = b''
                if size:
                    while len(body) < int(size[1]):
                        body += tls.recv(int(size[1]) - len(body))
                payload = head.split(b'\r\n', 1)[0] + b'|' + body
                tls.sendall(b'HTTP/1.1 200 Original\r\nX-Z: \xff\r\nX-A: second\r\nContent-Length: ' + str(len(payload)).encode() + b'\r\nConnection: close\r\n\r\n' + payload)
        except (ssl.SSLError, ConnectionError):
            pass


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Session:
    def __init__(self, argv, config, base, node_extra=None):
        settings = base / ('config-' + str(time.time_ns()) + '.json')
        settings.write_text(json.dumps(config))
        env = dict(os.environ, TMPDIR='/tmp')
        for key in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_EXTRA_CA_CERTS']:
            env.pop(key, None)
        if node_extra:
            env['NODE_EXTRA_CA_CERTS'] = str(node_extra)
        self.proc = subprocess.Popen(argv + [str(settings)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, env=env)
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(self.proc.stderr.read())
        self.ready = json.loads(line)
        self.auth = base64.b64encode(('srt:' + self.ready['token']).encode()).decode()

    def connect(self, upstream_port, host='127.0.0.1'):
        sock = socket.create_connection(('127.0.0.1', self.ready['port']), timeout=5)
        sock.sendall(('CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\nProxy-Authorization: Basic %s\r\n\r\n' % (host, upstream_port, host, upstream_port, self.auth)).encode())
        return sock, read_head(sock)

    def tls(self, upstream_port, host='127.0.0.1'):
        sock, head = self.connect(upstream_port, host)
        assert head == b'HTTP/1.1 200 Connection Established\r\n\r\n', head
        context = ssl.create_default_context(cafile=self.ready['bundle'])
        context.set_alpn_protocols(['h2', 'http/1.1'])
        return context.wrap_socket(sock, server_hostname=host)

    def close(self):
        port = self.ready['port']
        directory = Path(self.ready['bundle']).parent
        self.proc.stdin.write('stop\n')
        self.proc.stdin.flush()
        self.proc.wait(timeout=5)
        assert self.proc.returncode == 0
        assert not directory.exists()
        probe = socket.socket()
        assert probe.connect_ex(('127.0.0.1', port)) != 0
        probe.close()


def run(argv, base, upstream, extra, excluded=False, untrusted=False):
    config = {'network': {'allowedDomains': ['127.0.0.1', 'localhost'], 'deniedDomains': [], 'requireHostMatch': True,
                          'tlsTerminate': {'extraCaCertPaths': [str(extra)], 'excludeDomains': ['localhost'] if excluded else [], 'maxTunnels': 1, 'handshakeTimeoutMs': 800}}}
    if untrusted:
        config['network']['tlsTerminate']['extraCaCertPaths'] = []
    session = Session(argv, config, base, node_extra=None if untrusted else extra)
    results = {}
    if untrusted:
        with session.tls(upstream.server_address[1]) as tls:
            tls.sendall(('GET / HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nConnection: close\r\n\r\n' % upstream.server_address[1]).encode())
            results['untrusted-upstream'] = normalized(b''.join(response(tls)))
        session.close()
        return results
    ca = command('openssl', 'x509', '-in', session.ready['cert'], '-noout', '-text')
    results['ca-properties'] = all(value in ca for value in ['sandbox-runtime ephemeral CA', '2048 bit', 'CA:TRUE', 'Basic Constraints: critical', 'Key Usage: critical', 'Certificate Sign', 'CRL Sign', 'Subject Key Identifier'])
    results['key-mode'] = oct(Path(session.ready['key']).stat().st_mode & 0o777)
    results['bundle-mode'] = oct(Path(session.ready['bundle']).stat().st_mode & 0o777)
    bundle = Path(session.ready['bundle']).read_text()
    results['bundle-roots-extra-no-key'] = bundle.count('BEGIN CERTIFICATE') > 100 and 'PRIVATE KEY' not in bundle and extra.read_text().strip() in bundle
    if not excluded:
        with session.tls(upstream.server_address[1]) as tls:
            results['alpn'] = tls.selected_alpn_protocol()
            cert = tls.getpeercert()
            results['ip-san'] = cert['subjectAltName']
            leaf = base / 'leaf.pem'
            leaf.write_text(ssl.DER_cert_to_PEM_cert(tls.getpeercert(binary_form=True)))
            results['leaf-verify'] = 'OK' in command('openssl', 'verify', '-CAfile', session.ready['cert'], str(leaf))
            details = command('openssl', 'x509', '-in', str(leaf), '-noout', '-text')
            results['leaf-extensions'] = all(s in details for s in ['TLS Web Server Authentication', 'Subject Key Identifier', 'Authority Key Identifier', 'CA:FALSE'])
            for index in range(2):
                tls.sendall(b'POST /echo?x=1 HTTP/1.1\r\nHost: 127.0.0.1:' + str(upstream.server_address[1]).encode() + b'\r\nX-First: 1\r\nX-Second: 2\r\nContent-Length: 4\r\n\r\ndata')
                head, body = response(tls)
                results['https-keepalive-' + str(index)] = normalized(head + body)
        with session.tls(upstream.server_address[1], 'localhost') as tls:
            results['dns-san'] = tls.getpeercert()['subjectAltName']
            tls.sendall(b'GET / HTTP/1.1\r\nHost: wrong.example\r\nConnection: close\r\n\r\n')
            head, body = response(tls)
            results['host-mismatch'] = normalized(head + body)
        for name, request_target, request_host in [('absolute-mismatch', 'https://wrong.example/', '127.0.0.1:' + str(upstream.server_address[1])), ('duplicate-host', '/', '127.0.0.1:' + str(upstream.server_address[1]) + '\r\nHost: duplicate.example')]:
            with session.tls(upstream.server_address[1]) as tls:
                tls.sendall(('GET ' + request_target + ' HTTP/1.1\r\nHost: ' + request_host + '\r\nConnection: close\r\n\r\n').encode())
                results[name] = normalized(b''.join(response(tls)))
        sock, _ = session.connect(upstream.server_address[1])
        second, head = session.connect(upstream.server_address[1])
        results['max-tunnels'] = (head + second.recv(1024)).decode()
        second.close()
        start = time.monotonic()
        results['handshake-timeout'] = sock.recv(1) == b'' and 0.2 < time.monotonic() - start < 2
        sock.close()
        time.sleep(0.1)
        with session.tls(9) as tls:
            tls.sendall(b'GET / HTTP/1.1\r\nHost: 127.0.0.1:9\r\nConnection: close\r\n\r\n')
            head, body = response(tls)
            results['upstream-failure'] = normalized(head + body)
        for target in ['/srt.crl', 'http://example.invalid/srt.crl?x=1']:
            with socket.create_connection(('127.0.0.1', session.ready['port']), timeout=5) as sock:
                sock.sendall(('GET ' + target + ' HTTP/1.1\r\nHost: x\r\n\r\n').encode())
                head, body = response(sock)
                crl = base / 'test.crl'
                crl.write_bytes(body)
                crl_text = command('openssl', 'crl', '-inform', 'DER', '-in', str(crl), '-noout', '-text')
                ski = re.search(r'Subject Key Identifier:\s*\n\s*([0-9A-F:]+)', ca).group(1)
                aki = re.search(r'Authority Key Identifier:\s*\n\s*(?:keyid:)?([0-9A-F:]+)', crl_text).group(1)
                checked = command('openssl', 'verify', '-crl_check', '-CRLfile', str(crl), '-CAfile', session.ready['cert'], str(leaf))
                results['crl-' + target] = head.startswith(b'HTTP/1.1 200') and b'application/pkix-crl' in head and 'No Revoked Certificates' in crl_text and aki == ski and ': OK' in checked
    else:
        with session.tls(upstream.server_address[1], 'localhost') as tls:
            upstream_der = ssl.PEM_cert_to_DER_cert((base / 'upstream.crt').read_text())
            results['exclude-upstream-cert'] = hashlib.sha1(tls.getpeercert(binary_form=True)).digest() == hashlib.sha1(upstream_der).digest()
            tls.sendall(b'GET /excluded HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
            results['exclude-response'] = normalized(b''.join(response(tls)))
    session.close()
    results['cleanup'] = True
    return results


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rust-fixture', required=True)
    parser.add_argument('--out', default='/tmp/srt-phase4a-evidence.json')
    args = parser.parse_args()
    base = Path(tempfile.mkdtemp(prefix='srt-phase4a-diff-', dir='/tmp'))
    command('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(base / 'root.key'), '-out', str(base / 'root.crt'), '-subj', '/CN=Local test CA', '-days', '2', '-addext', 'basicConstraints=critical,CA:TRUE')
    command('openssl', 'req', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(base / 'upstream.key'), '-out', str(base / 'upstream.csr'), '-subj', '/CN=localhost')
    ext = base / 'extensions'
    ext.write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\nextendedKeyUsage=serverAuth\n')
    command('openssl', 'x509', '-req', '-in', str(base / 'upstream.csr'), '-CA', str(base / 'root.crt'), '-CAkey', str(base / 'root.key'), '-CAcreateserial', '-out', str(base / 'upstream.crt'), '-days', '2', '-extfile', str(ext))
    # 测试密钥只在 /tmp 中，不进入源码、fixture 或报告。
    bundle = base / 'oracle.mjs'
    subprocess.run(['bun', 'build', str(Path(__file__).with_name('oracle.ts')), '--target=node', '--outfile=' + str(bundle)], cwd=ROOT, check=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(base / 'upstream.crt', base / 'upstream.key')
    context.set_alpn_protocols(['http/1.1'])
    server = Server(('127.0.0.1', 0), Upstream)
    server.context = context
    threading.Thread(target=server.serve_forever, daemon=True).start()
    rows = []
    try:
        for excluded, untrusted in [(False, False), (True, False), (False, True)]:
            ts = run(['node', str(bundle)], base, server, base / 'root.crt', excluded, untrusted)
            rust = run([args.rust_fixture], base, server, base / 'root.crt', excluded, untrusted)
            for key in ts:
                rows.append({'case': ('excluded/' if excluded else '') + key, 'status': 'PASS' if ts[key] == rust[key] else 'DIFF', 'ts': ts[key], 'rust': rust[key]})
    finally:
        server.shutdown()
        server.server_close()
    Path(args.out).write_text(json.dumps({'fixtures': str(base), 'cases': rows}, indent=2))
    print(json.dumps({'cases': len(rows), 'PASS': sum(r['status'] == 'PASS' for r in rows), 'DIFF': sum(r['status'] == 'DIFF' for r in rows), 'evidence': args.out}))


if __name__ == '__main__':
    main()
