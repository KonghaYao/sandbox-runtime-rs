"""Phase 4b1 自建差分：Node/TS CLI 为 oracle；仅使用本地 upstream 与假凭证。"""
import base64
import hashlib
import hmac
import http.server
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
import time
import urllib.parse

ROOT = Path(__file__).resolve().parents[2]
RESULTS = []


def check(name, ts, rust, expected=None):
    same = ts == rust and (expected is None or rust == expected)
    RESULTS.append({'case': name, 'result': 'PASS' if same else 'DIFF', 'ts': ts, 'rust': rust})


def head(sock):
    data = b''
    while not data.endswith(b'\r\n\r\n'):
        b = sock.recv(1)
        if not b:
            break
        data += b
    return data


def reply(sock):
    data = head(sock)
    code = int(data.split()[1])
    fields = dict(line.decode('latin1').lower().split(': ', 1) for line in data.split(b'\r\n')[1:] if b': ' in line)
    if 'content-length' in fields:
        body = b''
        while len(body) < int(fields['content-length']):
            b = sock.recv(int(fields['content-length']) - len(body))
            if not b:
                break
            body += b
    else:
        body = b''
        while True:
            b = sock.recv(65536)
            if not b:
                break
            body += b
        if fields.get('transfer-encoding') == 'chunked':
            out = b''
            while body:
                size, body = body.split(b'\r\n', 1)
                n = int(size, 16)
                if not n:
                    break
                out += body[:n]
                body = body[n + 2:]
            body = out
    return code, body


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'

    def do_POST(self):
        data = b''
        if self.headers.get('Transfer-Encoding') == 'chunked':
            while True:
                n = int(self.rfile.readline().split(b';')[0], 16)
                if not n:
                    self.rfile.readline()
                    break
                data += self.rfile.read(n)
                self.rfile.read(2)
        else:
            data = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        payload = json.dumps({'headers': dict((k.lower(), v) for k, v in self.headers.items()), 'body': data.decode(), 'path': self.path}).encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(payload)))
        self.send_header('Connection', 'close')
        self.end_headers()
        self.wfile.write(payload)

    do_GET = do_POST

    def log_message(self, *args):
        pass


def clean_env():
    env = dict(os.environ, TMPDIR='/tmp')
    for k in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NODE_EXTRA_CA_CERTS', 'SRT_DEBUG']:
        env.pop(k, None)
    return env


class Session:
    def __init__(self, argv, config, base, root, env):
        settings = base / ('config-' + str(time.time_ns()) + '.json')
        settings.write_text(json.dumps(config))
        read, write = os.pipe()
        self.control = write
        child_env = clean_env()
        child_env.update(env)
        child_env['NODE_EXTRA_CA_CERTS'] = str(root)
        names = ['SSL_CERT_FILE', 'HTTPS_PROXY', 'SECRET', 'DENIED', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'JWT', 'STRUCT']
        command = 'printf "%s\\n" ' + ' '.join('"$' + n + '"' for n in names) + '; read -r stop'
        self.proc = subprocess.Popen(argv + ['-s', str(settings), '--control-fd', str(read), '-c', command], env=child_env, pass_fds=(read,), stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        os.close(read)
        values = [self.proc.stdout.readline().strip() for _ in names]
        if not values[0]:
            raise RuntimeError(self.proc.stderr.read())
        self.values = dict(zip(names, values))
        self.bundle = values[0]
        proxy = urllib.parse.urlsplit(values[1])
        self.port = proxy.port
        self.auth = base64.b64encode((urllib.parse.unquote(proxy.username) + ':' + proxy.password).encode()).decode()

    def request(self, port, host='localhost', fields=None, body=b'', tls=True, path='/'):
        with socket.create_connection(('127.0.0.1', self.port), timeout=8) as raw:
            if tls:
                raw.sendall(f'CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\nProxy-Authorization: Basic {self.auth}\r\n\r\n'.encode())
                connect = head(raw)
                if not connect.startswith(b'HTTP/1.1 200'):
                    return int(connect.split()[1]), b''
                ctx = ssl.create_default_context(cafile=self.bundle)
                sock = ctx.wrap_socket(raw, server_hostname=host)
                target = path
            else:
                sock = raw
                target = f'http://{host}:{port}{path}'
            headers = {'Host': f'{host}:{port}', 'Connection': 'close', 'Content-Length': str(len(body))}
            if not tls:
                headers['Proxy-Authorization'] = 'Basic ' + self.auth
            headers.update(fields or {})
            sock.sendall(('POST ' + target + ' HTTP/1.1\r\n' + ''.join(f'{k}: {v}\r\n' for k, v in headers.items()) + '\r\n').encode() + body)
            result = reply(sock)
            if tls:
                sock.close()
            return result

    def update(self, config):
        os.write(self.control, (json.dumps(config) + '\n').encode())
        time.sleep(.25)

    def close(self):
        out, err = self.proc.communicate('stop\n', timeout=15)
        os.close(self.control)
        assert not Path(self.bundle).exists()
        with socket.socket() as s:
            assert s.connect_ex(('127.0.0.1', self.port)) != 0
        return self.proc.returncode, err


def jwt(payload):
    enc = lambda obj: base64.urlsafe_b64encode(json.dumps(obj, separators=(',', ':')).encode()).decode().rstrip('=')
    return enc({'alg': 'RS256', 'typ': 'JWT'}) + '.' + enc(payload) + '.test-signature'


def validate_sig(received, secret, access):
    headers = received['headers']
    auth = headers['authorization']
    cred = re.search(r'Credential=([^, ]+)', auth)[1].split('/')
    names = re.search(r'SignedHeaders=([^, ]+)', auth)[1].split(';')
    signature = re.search(r'Signature=([0-9a-f]+)', auth)[1]
    parsed = urllib.parse.urlsplit(received['path'])
    encode = lambda s: urllib.parse.quote(s, safe='-_.~')
    query = []
    for item in parsed.query.split('&'):
        if not item:
            continue
        key, _, value = item.partition('=')
        query.append((encode(urllib.parse.unquote(key)), encode(urllib.parse.unquote(value))))
    canonical_query = '&'.join(k + '=' + v for k, v in sorted(query))
    path = parsed.path if cred[3] == 's3' else urllib.parse.quote(parsed.path, safe='/-_.~')
    lines = ''.join(n + ':' + re.sub(r'[ \t]+', ' ', headers[n].strip()) + '\n' for n in names)
    payload = headers.get('x-amz-content-sha256')
    if payload != 'UNSIGNED-PAYLOAD':
        payload = hashlib.sha256(received['body'].encode()).hexdigest()
    canonical = '\n'.join(['POST', path, canonical_query, lines, ';'.join(names), payload])
    scope = '/'.join(cred[1:])
    to_sign = '\n'.join(['AWS4-HMAC-SHA256', headers['x-amz-date'], scope, hashlib.sha256(canonical.encode()).hexdigest()])
    key = ('AWS4' + secret).encode()
    for value in cred[1:]:
        key = hmac.new(key, value.encode(), hashlib.sha256).digest()
    expected = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
    return cred[0] == access and expected == signature


def main():
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--rust', default=str(ROOT / 'target/release/srt'))
    parser.add_argument('--node', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='srt-4b1-', dir='/tmp') as temp:
        base = Path(temp)
        root, key = base / 'root.crt', base / 'root.key'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(key), '-out', str(root), '-days', '2', '-subj', '/CN=fixture', '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        tls_server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        leaf_key, csr, leaf, ext = base / 'leaf.key', base / 'leaf.csr', base / 'leaf.crt', base / 'leaf.ext'
        ext.write_text('subjectAltName=DNS:localhost,IP:127.0.0.1\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n')
        subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-keyout', str(leaf_key), '-out', str(csr), '-subj', '/CN=localhost'], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run(['openssl', 'x509', '-req', '-in', str(csr), '-CA', str(root), '-CAkey', str(key), '-CAcreateserial', '-out', str(leaf), '-days', '2', '-extfile', str(ext)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        context.load_cert_chain(leaf, leaf_key)
        tls_server.socket = context.wrap_socket(tls_server.socket, server_side=True)
        plain = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        for server in [tls_server, plain]:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        env = {'SECRET': 'fixture-only-token', 'DENIED': 'fixture-denied', 'AWS_ACCESS_KEY_ID': 'AKIDEXAMPLE', 'AWS_SECRET_ACCESS_KEY': 'fixture-only-aws-secret', 'AWS_SESSION_TOKEN': 'fixture-only-session-token', 'JWT': jwt({'secret': 'fixture-claim', 'public': 'visible'}), 'STRUCT': 'key=fixture-structured duplicate=fixture-structured'}
        config = {'network': {'allowedDomains': ['localhost', '127.0.0.1'], 'deniedDomains': [], 'tlsTerminate': {'extraCaCertPaths': [str(root)]}}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}, 'credentials': {'envVars': [{'name': n, 'mode': 'deny' if n == 'DENIED' else 'mask', **({'decode': 'jwt', 'maskClaims': ['secret']} if n == 'JWT' else {}), **({'extract': r'key=(\S+)'} if n == 'STRUCT' else {}), **({'injectHosts': ['localhost']} if n in ['SECRET', 'JWT', 'AWS_ACCESS_KEY_ID', 'AWS_SECRET_ACCESS_KEY', 'AWS_SESSION_TOKEN'] else {})} for n in env]}}
        observed = []
        for argv in [['node', args.node], [args.rust]]:
            result = {}
            for plaintext in [False, True]:
                config['credentials']['allowPlaintextInject'] = plaintext
                if plaintext:
                    config['credentials']['awsPairs'] = [{'accessKeyIdVar': 'AWS_ACCESS_KEY_ID', 'secretAccessKeyVar': 'AWS_SECRET_ACCESS_KEY', 'sessionTokenVar': 'AWS_SESSION_TOKEN'}]
                session = Session(argv, config, base, root, env)
                values = session.values
                result[f'env-mask-{plaintext}'] = bool(re.fullmatch(r'fake_value_[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}', values['SECRET']))
                result[f'env-deny-{plaintext}'] = values['DENIED'] == ''
                result[f'extract-{plaintext}'] = values['STRUCT'].startswith('key=fake_value_') and values['STRUCT'].endswith('duplicate=fixture-structured')
                payload = json.loads(base64.urlsafe_b64decode(values['JWT'].split('.')[1] + '==='))
                result[f'jwt-child-{plaintext}'] = payload['secret'].startswith('fake_value_') and payload['public'] == 'visible' and values['JWT'].endswith('.c3J0LWZha2U')
                for host in ['localhost', '127.0.0.1']:
                    code, body = session.request(tls_server.server_port, host, {'X-Token': values['SECRET'], 'Authorization': 'Bearer ' + values['JWT'], 'X-Claim': payload['secret']}, values['SECRET'].encode())
                    if code != 200:
                        session.close()
                        raise RuntimeError(f'{argv[0]} TLS upstream status {code}, host={host}')
                    received = json.loads(body)
                    allowed = host == 'localhost'
                    result[f'tls-{host}-{plaintext}'] = code == 200 and received['headers']['x-token'] == (env['SECRET'] if allowed else values['SECRET']) and received['body'] == (env['SECRET'] if allowed else values['SECRET']) and received['headers']['authorization'] == 'Bearer ' + (env['JWT'] if allowed else values['JWT']) and received['headers']['x-claim'] == ('fixture-claim' if allowed else payload['secret'])
                code, body = session.request(plain.server_port, fields={'X-Token': values['SECRET']}, body=values['SECRET'].encode(), tls=False)
                received = json.loads(body)
                result[f'plaintext-{plaintext}'] = code == 200 and received['headers']['x-token'] == (env['SECRET'] if plaintext else values['SECRET']) and received['body'] == (env['SECRET'] if plaintext else values['SECRET'])
                auth = f'AWS4-HMAC-SHA256 Credential={values["AWS_ACCESS_KEY_ID"]}/20261130/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date;x-amz-content-sha256, Signature=00'
                fields = {'Authorization': auth, 'X-Amz-Date': '20261130T120000Z', 'X-Amz-Content-Sha256': '00'}
                code, body = session.request(tls_server.server_port, fields=fields, body=values['SECRET'].encode(), path='/a%20b?x=+&x=!&a=%20')
                result[f'sigv4-resign-{plaintext}'] = code == 200 and validate_sig(json.loads(body), env['AWS_SECRET_ACCESS_KEY'], env['AWS_ACCESS_KEY_ID']) and json.loads(body)['headers']['x-amz-security-token'] == env['AWS_SESSION_TOKEN']
                code, body = session.request(tls_server.server_port, '127.0.0.1', fields=fields)
                result[f'sigv4-other-host-{plaintext}'] = code == 200 and values['AWS_ACCESS_KEY_ID'] in json.loads(body)['headers']['authorization'] and env['AWS_ACCESS_KEY_ID'] not in json.loads(body)['headers']['authorization']
                fields['Authorization'] = auth.replace('/s3/', '/iam/')
                code, body = session.request(tls_server.server_port, fields=fields, path='/a%20b?x=+&x=!&a=%20')
                result[f'sigv4-iam-{plaintext}'] = code == 200 and validate_sig(json.loads(body), env['AWS_SECRET_ACCESS_KEY'], env['AWS_ACCESS_KEY_ID'])
                fields['Authorization'] = auth
                fields['X-Amz-Content-Sha256'] = 'UNSIGNED-PAYLOAD'
                code, body = session.request(tls_server.server_port, fields=fields, body=values['SECRET'].encode())
                result[f'sigv4-unsigned-{plaintext}'] = code == 200 and validate_sig(json.loads(body), env['AWS_SECRET_ACCESS_KEY'], env['AWS_ACCESS_KEY_ID'])
                fields['X-Amz-Content-Sha256'] = 'STREAMING-AWS4-HMAC-SHA256-PAYLOAD'
                code, body = session.request(tls_server.server_port, fields=fields)
                result[f'sigv4-default-deny-{plaintext}'] = code == 403 and b'AWS SigV4 streaming request uses a masked credential' in body
                result[f'sigv4-deny-text-{plaintext}'] = body.decode()
                update = json.loads(json.dumps(config))
                update['credentials']['sigv4'] = {'streaming': 'passthrough'}
                session.update(update)
                code, body = session.request(tls_server.server_port, fields=fields)
                result[f'control-sigv4-passthrough-{plaintext}'] = code == 200
                session.update({'broken': True})
                code, body = session.request(tls_server.server_port, fields=fields)
                result[f'control-invalid-keeps-old-{plaintext}'] = code == 200
                update['credentials']['sigv4']['streaming'] = 'deny'
                session.update(update)
                code, body = session.request(tls_server.server_port, fields=fields)
                result[f'control-deny-again-{plaintext}'] = code == 403
                only_sigv4 = json.loads(json.dumps(config))
                only_sigv4['credentials'] = {'sigv4': {'streaming': 'passthrough'}}
                session.update(only_sigv4)
                code, body = session.request(tls_server.server_port, fields=fields)
                result[f'control-only-sigv4-{plaintext}'] = code == 200
                session.update(update)
                # 更新不重新提取 env、不重建注入门控，与 TS 的固定 session registry 一致。
                narrowed = json.loads(json.dumps(update))
                narrowed['credentials']['envVars'] = [{'name': 'SECRET', 'mode': 'deny'}]
                session.update(narrowed)
                code, body = session.request(tls_server.server_port, fields={'X-Token': values['SECRET']})
                result[f'control-env-registry-fixed-{plaintext}'] = code == 200 and json.loads(body)['headers']['x-token'] == env['SECRET']
                session.update(update)
                for shape in ['presigned', 'sigv4a']:
                    extra_fields = {'Authorization': auth.replace('AWS4-HMAC-SHA256', 'AWS4-ECDSA-P256-SHA256')} if shape == 'sigv4a' else {}
                    target = '/?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=00&X-Amz-Credential=' + urllib.parse.quote(values['AWS_ACCESS_KEY_ID'] + '/20261130/us-east-1/s3/aws4_request') if shape == 'presigned' else '/'
                    code, body = session.request(tls_server.server_port, fields=extra_fields, path=target)
                    result[f'{shape}-deny-{plaintext}'] = code == 403
                    update['credentials']['sigv4'][shape] = 'passthrough'
                    session.update(update)
                    code, body = session.request(tls_server.server_port, fields=extra_fields, path=target)
                    result[f'{shape}-passthrough-{plaintext}'] = code == 200
                # 没有认证的明文请求仍为 407。
                with socket.create_connection(('127.0.0.1', session.port), timeout=5) as unauth:
                    unauth.sendall(f'GET http://localhost:{plain.server_port}/ HTTP/1.1\r\nHost: localhost:{plain.server_port}\r\nConnection: close\r\n\r\n'.encode())
                    result[f'unauth-407-{plaintext}'] = reply(unauth)[0] == 407
                # 非注入主机的 SigV4 不能泄漏真实 access key。
                code, raw = session.request(tls_server.server_port, '127.0.0.1', {'X-Token': values['SECRET']}, values['JWT'].encode())
                result[f'no-secret-other-host-{plaintext}'] = code == 200 and not any(env[n].encode() in raw for n in ['SECRET', 'JWT'])
                status, err = session.close()
                result[f'cleanup-{plaintext}'] = status == 0
                result[f'no-secret-stderr-{plaintext}'] = not any(value in err for value in env.values())
                result[f'control-invalid-warning-{plaintext}'] = 'Invalid config on control fd' in err
            # CLI 提取失败策略、文件模式；只把布尔结果写入报告。
            file = base / 'credential.txt'
            file.write_text('fixture-file')
            for source in ['env', 'file']:
                for policy in ['warn', 'deny', 'error', 'match']:
                    cfg = json.loads(json.dumps(config))
                    entry = {'mode': 'mask', **({'name': 'SECRET'} if source == 'env' else {'path': str(file)})}
                    if policy != 'match':
                        entry.update(extract=r'not-found=(\w+)', onExtractNoMatch=policy)
                    cfg['credentials'] = {'envVars' if source == 'env' else 'files': [entry]}
                    settings = base / 'probe.json'
                    settings.write_text(json.dumps(cfg))
                    child_env = clean_env()
                    child_env.update(env, NODE_EXTRA_CA_CERTS=str(root))
                    cmd = 'printf "%s" "$SECRET"' if source == 'env' else 'cat ' + shlex.quote(str(file))
                    proc = subprocess.run(argv + ['-s', str(settings), '-c', cmd], env=child_env, capture_output=True, text=True, timeout=20)
                    expected_code = 1 if policy == 'error' or source == 'file' and policy in ['match', 'deny'] else 0
                    result[f'{source}-{policy}-exit'] = proc.returncode == expected_code
                    if policy in ['warn', 'error']:
                        result[f'{source}-{policy}-diagnostic-text'] = proc.stderr
                    if policy == 'warn':
                        result[f'{source}-warn'] = 'WARNING' in proc.stderr and proc.stdout == (env['SECRET'] if source == 'env' else 'fixture-file')
                    if source == 'env' and policy == 'deny':
                        result['env-no-match-deny-unset'] = proc.stdout == ''
            regression = json.loads(json.dumps(config))
            regression['credentials'] = {}
            regression['network']['tlsTerminate']['maxTunnels'] = 1
            regression['network']['tlsTerminate']['excludeDomains'] = ['localhost']
            session = Session(argv, regression, base, root, env)
            with socket.create_connection(('127.0.0.1', session.port), timeout=5) as raw:
                raw.sendall(f'CONNECT localhost:{tls_server.server_port} HTTP/1.1\r\nHost: localhost:{tls_server.server_port}\r\nProxy-Authorization: Basic {session.auth}\r\n\r\n'.encode())
                assert head(raw).startswith(b'HTTP/1.1 200')
                ctx = ssl.create_default_context(cafile=root)
                with ctx.wrap_socket(raw, server_hostname='localhost') as sock:
                    result['regression-excludeDomains'] = sock.getpeercert(binary_form=True) == ssl.PEM_cert_to_DER_cert(leaf.read_text())
            with socket.create_connection(('127.0.0.1', session.port), timeout=5) as first:
                message = f'CONNECT 127.0.0.1:{tls_server.server_port} HTTP/1.1\r\nHost: 127.0.0.1:{tls_server.server_port}\r\nProxy-Authorization: Basic {session.auth}\r\n\r\n'.encode()
                first.sendall(message)
                assert head(first).startswith(b'HTTP/1.1 200')
                with socket.create_connection(('127.0.0.1', session.port), timeout=5) as second:
                    second.sendall(message)
                    result['regression-maxTunnels'] = head(second).startswith(b'HTTP/1.1 503')
            session.close()
            settings = base / 'defaults.json'
            settings.write_text(json.dumps({'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}))
            p = subprocess.run(argv + ['-s', str(settings), '-c', 'echo fixture-default'], env=clean_env(), capture_output=True, text=True, timeout=15)
            result['regression-default'] = p.returncode == 0 and p.stdout == 'fixture-default\n'
            observed.append(result)
        for name in observed[0]:
            check(name, observed[0][name], observed[1][name], None if 'deny-text' in name or 'diagnostic-text' in name else True)
        for server in [tls_server, plain]:
            server.shutdown()
    print(json.dumps({'cases': len(RESULTS), 'PASS': sum(r['result'] == 'PASS' for r in RESULTS), 'DIFF': sum(r['result'] == 'DIFF' for r in RESULTS), 'results': RESULTS}, indent=2))


if __name__ == '__main__':
    main()
