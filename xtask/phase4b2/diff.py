#!/usr/bin/env python3
"""本地 decider/origin；逐字节比较 TS 与 Rust 的帧及 HTTP（仅归一化端口、Date）。"""
import argparse
import base64
import json
import os
from pathlib import Path
import queue
import re
import socket
import ssl
import struct
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
RUST = os.environ.get('SRT_BIN', str(ROOT / 'target/debug/srt'))
COMMANDS = {'TS': ['bun', 'src/cli.ts', 'proxy'], 'Rust': [RUST, 'proxy']}


def exact(s, n):
    out = bytearray()
    while len(out) < n:
        b = s.recv(n - len(out))
        if not b:
            raise EOFError('decider closed')
        out.extend(b)
    return bytes(out)


def recv(s):
    return exact(s, struct.unpack('>I', exact(s, 4))[0])


def send(s, obj):
    b = json.dumps(obj, separators=(',', ':')).encode()
    s.sendall(struct.pack('>I', len(b)) + b)


def normalize(b, ports):
    b = re.sub(rb'Date: [^\r]+', b'Date: <date>', b, flags=re.I)
    for port in ports:
        b = b.replace(str(port).encode(), b'<port>')
    return b


class Proxy:
    def __init__(self, command, flags=(), unix=False, allowed=None, ca=None):
        self.directory = tempfile.TemporaryDirectory(prefix='srt-4b2-')
        self.client, peer = socket.socketpair()
        self.client.settimeout(8)
        self.life, self.life_out = os.pipe()
        inherited = [peer.fileno(), self.life]
        args = ['--decider-fd', str(peer.fileno()), '--lifeline-fd', str(self.life)]
        self.listener = None
        if unix:
            self.address = str(Path(self.directory.name) / 'proxy.sock')
            self.listener = socket.socket(socket.AF_UNIX)
            self.listener.bind(self.address)
            self.listener.listen()
            args += ['--listen-fd', str(self.listener.fileno())]
            inherited.append(self.listener.fileno())
        else:
            args += ['--listen', '127.0.0.1:0']
        pem = None
        if ca:
            pem = open(ca, 'rb')
            args += ['--ca-fd', str(pem.fileno())]
            inherited.append(pem.fileno())
        self.process = subprocess.Popen(command + args + list(flags), cwd=ROOT, pass_fds=inherited, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        peer.close()
        os.close(self.life)
        if pem:
            pem.close()
        self.lines = queue.Queue()
        self.logs = []
        def logs():
            for line in self.process.stderr:
                self.logs.append(line)
                self.lines.put(line)
        threading.Thread(target=logs, daemon=True).start()
        self.hello = recv(self.client)
        assert self.hello == b'{"t":"hello","proto":1}', self.hello
        send(self.client, {'t': 'hello', 'proto': 1, 'allowedDomains': allowed or ['127.0.0.1', 'localhost'], 'deniedDomains': []})
        while True:
            try:
                line = self.lines.get(timeout=20)
            except queue.Empty:
                raise AssertionError(b''.join(self.logs))
            if b'serving ' in line:
                if not unix:
                    self.address = ('127.0.0.1', int(line.rsplit(b':', 1)[1]))
                break
            if b'stopped' in line:
                raise AssertionError(line)
        self.unix = unix

    def connect(self):
        if self.unix:
            s = socket.socket(socket.AF_UNIX)
            s.connect(self.address)
        else:
            s = socket.create_connection(self.address)
        s.settimeout(8)
        return s

    def close(self):
        os.close(self.life_out)
        code = self.process.wait(timeout=10)
        self.client.close()
        if self.listener:
            self.listener.close()
        self.directory.cleanup()
        return code, b''.join(self.logs)


def read_http(s):
    s.settimeout(8)
    out = b''
    while True:
        b = s.recv(65536)
        if not b:
            return out
        out += b
        if b'\r\n\r\n' in out:
            head, body = out.split(b'\r\n\r\n', 1)
            length = re.search(rb'content-length: (\d+)', head, re.I)
            if length and len(body) >= int(length[1]):
                return out
            if b'transfer-encoding: chunked' in head.lower() and body.endswith(b'0\r\n\r\n'):
                return out


class Origin:
    def __init__(self, tls=None, keep_alive=False):
        if tls:
            self.socket = socket.socket(socket.AF_INET6)
            self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            self.socket.bind(('::', 0))
        else:
            self.socket = socket.socket()
            self.socket.bind(('127.0.0.1', 0))
        self.socket.listen()
        self.port = self.socket.getsockname()[1]
        self.requests = queue.Queue()
        def one(s):
            try:
                if tls:
                    s = tls.wrap_socket(s, server_side=True)
                with s:
                    data = b''
                    while b'\r\n\r\n' not in data:
                        chunk = s.recv(4096)
                        if not chunk:
                            return
                        data += chunk
                    head, body = data.split(b'\r\n\r\n', 1)
                    length = re.search(rb'content-length: (\d+)', head, re.I)
                    if length:
                        while len(body) < int(length[1]):
                            chunk = s.recv(65536)
                            if not chunk:
                                return
                            body += chunk
                    self.requests.put(head + b'\r\n\r\n' + body)
                    response = b'HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Keep: yes\r\nSet-Cookie: hidden\r\nConnection: close\r\n\r\nOK'
                    s.sendall(response.replace(b'Connection: close', b'Connection: keep-alive') if keep_alive else response)
                    if keep_alive:
                        time.sleep(9)
            except (OSError, ssl.SSLError):
                s.close()
        def serve():
            while True:
                try:
                    s, _ = self.socket.accept()
                except OSError:
                    return
                threading.Thread(target=one, args=(s,), daemon=True).start()
        threading.Thread(target=serve, daemon=True).start()


def scenario(command, name):
    flags = ['--strip-response-header', 'set-cookie'] if name == 'strip' else []
    if name in ('plaintext-enabled', 'plaintext-enabled-cred'):
        flags = ['--plaintext-header-set']
    p = Proxy(command, flags, unix=name == 'unix')
    origin = Origin()
    s = p.connect()
    method = 'POST' if name in ('body', 'cut', 'body-deny', 'body-twice') else 'GET'
    if name == 'trace':
        method = 'TRACE'
    data = b'abcdef' if name in ('body', 'cut', 'bodyless', 'body-deny', 'body-twice') else b''
    path = '/public/../admin?x=%2e' if name == 'spelling' else '/path?q=1'
    request = f'{method} http://127.0.0.1:{origin.port}{path} HTTP/1.1\r\nHost: 127.0.0.1:{origin.port}\r\nConnection: close\r\n'
    if data:
        request += f'Content-Length: {len(data)}\r\n'
    s.sendall(request.encode() + b'\r\n' + data)
    frames = []
    if name != 'trace':
        frame = recv(p.client)
        frames.append(normalize(frame, [origin.port]))
        req = json.loads(frame)
        v = {'t': 'verdict', 'id': req['id'], 'action': 'allow'}
        if name == 'deny':
            v.update(action='deny', status=451, reason='not here')
        if name in ('plaintext-cred', 'plaintext-enabled-cred'):
            v.update(cred='api', credential='inspection-placeholder')
        if name in ('plaintext', 'plaintext-enabled'):
            v['setHeaders'] = {'x-tenant': ['a']}
        if name in ('body', 'cut', 'bodyless', 'body-deny', 'body-twice'):
            send(p.client, {'t': 'verdict', 'id': req['id'], 'action': 'need_body', 'max': 3 if name == 'cut' else 6})
            if name != 'bodyless':
                body = recv(p.client)
                frames.append(body)
                assert json.loads(body)['data'] == base64.b64encode(data[:3] if name == 'cut' else data).decode()
                if name == 'body-deny':
                    v.update(action='deny', status=403, reason='body denied')
                elif name == 'body-twice':
                    v = {'t': 'verdict', 'id': req['id'], 'action': 'need_body', 'max': 6}
            else:
                v = None
        if v:
            send(p.client, v)
    response = normalize(read_http(s), [origin.port])
    s.close()
    code, logs = p.close()
    origin.socket.close()
    assert code == 0, (code, logs)
    expected = 451 if name == 'deny' else 405 if name == 'trace' else 503 if name == 'body-twice' else 403 if name in ('bodyless', 'body-deny', 'plaintext', 'plaintext-cred') else 200
    assert response.startswith(f'HTTP/1.1 {expected} '.encode()), response
    if expected == 200:
        upstream = origin.requests.get(timeout=3)
        assert path.encode() in upstream, upstream
        assert upstream.endswith(data), upstream
        if name == 'plaintext-enabled-cred':
            assert b'authorization: Bearer inspection-placeholder' in upstream
            assert b'inspection-placeholder' not in logs
        if name == 'plaintext-enabled':
            assert b'x-tenant: a' in upstream, upstream
        if name == 'strip':
            assert b'set-cookie' not in response.lower(), response
    else:
        assert origin.requests.empty(), 'refused request reached origin'
    return {'frames': [f.decode() for f in frames], 'http': response.decode(), 'exit': code}


def invalid(command, payload):
    p = Proxy(command)
    s = p.connect()
    s.sendall(b'POST http://localhost:80/a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nContent-Length: 0\r\n\r\n')
    frame = recv(p.client)
    p.client.sendall(struct.pack('>I', len(payload)) + payload)
    response = normalize(read_http(s), [])
    code = p.process.wait(timeout=10)
    _, logs = p.close()
    s.close()
    assert code == 0 and b'503' in response and b'decider_unavailable' in response
    stopped = [line.decode() for line in logs.splitlines() if b'stopped' in line]
    return {'frame': frame.decode(), 'http': response.decode(), 'exit': code, 'stopped': stopped}


def tls_case(command, forward=False, idle=None):
    with tempfile.TemporaryDirectory(prefix='srt-4b2-ca-') as directory:
        cert = Path(directory) / 'ca.crt'
        key = Path(directory) / 'ca.key'
        pem = Path(directory) / 'ca.pem'
        subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=phase4b2', '-addext', 'subjectAltName=DNS:localhost', '-addext', 'basicConstraints=critical,CA:TRUE', '-addext', 'keyUsage=critical,keyCertSign,cRLSign', '-keyout', str(key), '-out', str(cert), '-days', '1'], check=True, capture_output=True)
        pem.write_bytes(key.read_bytes() + cert.read_bytes())
        origin = None
        port = 443
        if forward:
            leaf = Path(directory) / 'leaf.crt'
            leaf_key = Path(directory) / 'leaf.key'
            csr = Path(directory) / 'leaf.csr'
            subprocess.run(['openssl', 'req', '-new', '-newkey', 'rsa:2048', '-nodes', '-subj', '/CN=localhost', '-addext', 'subjectAltName=DNS:localhost', '-keyout', str(leaf_key), '-out', str(csr)], check=True, capture_output=True)
            subprocess.run(['openssl', 'x509', '-req', '-in', str(csr), '-CA', str(cert), '-CAkey', str(key), '-CAcreateserial', '-copy_extensions', 'copy', '-days', '1', '-out', str(leaf)], check=True, capture_output=True)
            server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            server.load_cert_chain(str(leaf), str(leaf_key))
            origin = Origin(server, keep_alive=idle == 'response')
            port = origin.port
        old_ca = os.environ.get('NODE_EXTRA_CA_CERTS')
        os.environ['NODE_EXTRA_CA_CERTS'] = str(cert)
        try:
            p = Proxy(command, ca=pem)
        finally:
            if old_ca is None:
                del os.environ['NODE_EXTRA_CA_CERTS']
            else:
                os.environ['NODE_EXTRA_CA_CERTS'] = old_ca
        s = p.connect()
        s.sendall(f'CONNECT localhost:{port} HTTP/1.1\r\nHost: localhost:{port}\r\n\r\n'.encode())
        head = b''
        while not head.endswith(b'\r\n\r\n'):
            head += s.recv(1)
        assert head == b'HTTP/1.1 200 Connection Established\r\n\r\n', head
        context = ssl.create_default_context(cafile=str(cert))
        context.set_alpn_protocols(['http/1.1'])
        s = context.wrap_socket(s, server_hostname='localhost')
        assert s.selected_alpn_protocol() == 'http/1.1'
        assert ('DNS', 'localhost') in s.getpeercert()['subjectAltName']
        if idle == 'first':
            time.sleep(11)
            s.settimeout(2)
            assert s.recv(1) == b''
            s.close()
            code, _ = p.close()
            assert code == 0
            return {'closed': True, 'afterSeconds': 11}
        connection = '' if idle else 'Connection: close\r\n'
        s.sendall(f'GET /private HTTP/1.1\r\nHost: localhost{":" + str(port) if port != 443 else ""}\r\n{connection}\r\n'.encode())
        frame = recv(p.client)
        assert json.loads(frame)['sni'] == 'localhost'
        if forward:
            send(p.client, {'t': 'verdict', 'id': 1, 'action': 'allow', 'cred': 'api', 'credential': 'ephemeral-test-value', 'setHeaders': {'x-tenant': ['a']}})
        else:
            send(p.client, {'t': 'verdict', 'id': 1, 'action': 'deny', 'status': 403, 'reason': 'tls denied'})
        try:
            response = normalize(read_http(s), [port])
        except TimeoutError:
            s.close()
            p.close()
            if origin:
                origin.socket.close()
            return {'error': 'TLS upstream response timed out after 8 seconds'}
        if forward:
            upstream = origin.requests.get(timeout=5)
            assert b'authorization: Bearer ephemeral-test-value' in upstream, 'credential placement failed'
            assert b'x-tenant: a' in upstream and response.startswith(b'HTTP/1.1 200 '), response
            assert b'connection: keep-alive' in upstream.lower()
            origin.socket.close()
        if idle == 'response':
            time.sleep(7)
            s.settimeout(2)
            assert s.recv(1) == b''
        s.close()
        code, logs = p.close()
        assert code == 0 and b'lifeline closed' in logs, logs
        return {'frame': normalize(frame, [port]).decode(), 'response': response.decode(), 'chain': 'verified', 'alpn': 'http/1.1'}


def lifecycle(command, name):
    p = Proxy(command)
    if name == 'lifeline':
        code, logs = p.close()
        assert code == 0 and b'stopped (lifeline closed)' in logs
        return [code, 'stopped (lifeline closed)']
    s = p.connect()
    if name == 'no-ca':
        s.sendall(b'CONNECT localhost:443 HTTP/1.1\r\nHost: localhost:443\r\n\r\n')
    else:
        s.sendall(b'GET http://localhost:80/a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
        recv(p.client)
        if name == 'closed':
            p.client.shutdown(socket.SHUT_WR)
        elif name == 'oversized':
            p.client.sendall(struct.pack('>I', (1 << 20) + 1))
        elif name == 'bad-verdict':
            send(p.client, {'t': 'verdict', 'id': 1, 'action': 'allow', 'setHeaders': {'authorization': ['forbidden']}})
    response = normalize(read_http(s), [])
    s.close()
    code, logs = p.close()
    assert code == 0, logs
    return [code, response.decode()]


def inherited_case(command, name):
    a, b = socket.socketpair()
    a.settimeout(10)
    r, w = os.pipe()
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    flags = ['--listen', '127.0.0.1:' + str(listener.getsockname()[1])] if name == 'bind-failed' else ['--listen-fd', str(listener.fileno())]
    inherited = [b.fileno(), r, listener.fileno()]
    pipe_read = pipe_write = None
    input_read = input_write = None
    if name == 'pipes':
        pipe_read, pipe_write = os.pipe()
        input_read, input_write = os.pipe()
        flags += ['--decider-in', str(input_read), '--decider-out', str(pipe_write)]
        inherited.extend([pipe_write, input_read])
    else:
        flags += ['--decider-fd', str(b.fileno())]
    flags += ['--lifeline-fd', str(r)]
    p = subprocess.Popen(command + flags, cwd=ROOT, pass_fds=inherited, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    b.close()
    os.close(r)
    if pipe_write is not None:
        os.close(pipe_write)
        with os.fdopen(pipe_read, 'rb', buffering=0) as pipe:
            length = struct.unpack('>I', pipe.read(4))[0]
            hello = pipe.read(length)
    else:
        hello = recv(a)
    assert hello == b'{"t":"hello","proto":1}'
    hello_message = {'t': 'hello', 'proto': 1, 'allowedDomains': ['localhost'], 'deniedDomains': []}
    if input_write is not None:
        os.close(input_read)
        data = json.dumps(hello_message, separators=(',', ':')).encode()
        os.write(input_write, struct.pack('>I', len(data)) + data)
    else:
        send(a, hello_message)
    line = p.stderr.readline()
    if name == 'bind-failed':
        code = p.wait(timeout=10)
        assert code == 2 and b'listen EADDRINUSE:' in line, (code, line)
        os.close(w)
        result = [code, normalize(line, [listener.getsockname()[1]]).decode()]
    else:
        assert b'serving fd' in line, line
        os.close(w)
        _, logs = p.communicate(timeout=10)
        assert p.returncode == 0 and b'lifeline closed' in logs, logs
        result = [p.returncode, 'serving fd', 'lifeline closed']
    listener.close()
    a.close()
    if input_write is not None:
        os.close(input_write)
    return result


def body_limit(command, over=False):
    p = Proxy(command)
    s = p.connect()
    maximum = 32 << 20
    length = maximum + int(over)
    s.sendall(f'POST http://localhost:80/large HTTP/1.1\r\nHost: localhost\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n'.encode())
    req = json.loads(recv(p.client))
    send(p.client, {'t': 'verdict', 'id': req['id'], 'action': 'need_body', 'max': maximum})
    failure = []
    def upload():
        try:
            left = length
            while left:
                n = min(left, 65536)
                s.sendall(b'x' * n)
                left -= n
        except OSError as e:
            failure.append(str(e))
    worker = threading.Thread(target=upload)
    worker.start()
    frame = recv(p.client)
    body = json.loads(frame)
    assert len(frame) <= 44739302, len(frame)
    assert base64.b64decode(body['data']) == b'x' * maximum
    assert body.get('cut', False) == over
    send(p.client, {'t': 'verdict', 'id': req['id'], 'action': 'deny', 'status': 403, 'reason': 'large denied'})
    response = normalize(read_http(s), [])
    worker.join(10)
    s.close()
    code, logs = p.close()
    assert not failure and code == 0, (failure, logs)
    return {'bodyLength': maximum, 'frameLength': len(frame), 'cut': over, 'http': response.decode(), 'exit': code}


def write_error(command):
    parent, peer = socket.socketpair()
    r, w = os.pipe()
    listener = socket.socket()
    listener.bind(('127.0.0.1', 0))
    listener.listen()
    proc = subprocess.Popen(command + ['--listen-fd', str(listener.fileno()), '--decider-in', str(peer.fileno()), '--decider-out', str(w)], cwd=ROOT, pass_fds=[peer.fileno(), w, listener.fileno()], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    peer.close()
    os.close(w)
    hello = b'{"t":"hello","proto":1}'
    assert os.read(r, 4) == struct.pack('>I', len(hello))
    assert os.read(r, len(hello)) == hello
    send(parent, {'t': 'hello', 'proto': 1, 'allowedDomains': ['localhost'], 'deniedDomains': []})
    assert b'serving fd' in proc.stderr.readline()
    os.close(r)
    s = socket.create_connection(listener.getsockname())
    s.settimeout(10)
    s.sendall(b'GET http://localhost:80/a HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n')
    response = normalize(read_http(s), [])
    _, logs = proc.communicate(timeout=10)
    assert proc.returncode == 0 and b'stopped (decider: write error:' in logs, logs
    assert b'503' in response and b'decider_unavailable' in response, response
    s.close()
    parent.close()
    listener.close()
    # OS 错误文案是运行时/平台差异；保留 HTTP 原始文案用于对照。
    return [proc.returncode, response.decode(), 'stopped (decider: write error)']


def slow_body_frame(command):
    p = Proxy(command)
    s = p.connect()
    maximum = 32 << 20
    s.sendall(f'POST http://localhost:80/slow HTTP/1.1\r\nHost: localhost\r\nContent-Length: {maximum}\r\nConnection: close\r\n\r\n'.encode())
    req = json.loads(recv(p.client))
    send(p.client, {'t': 'verdict', 'id': req['id'], 'action': 'need_body', 'max': maximum})
    def upload():
        try:
            for _ in range(maximum // 65536):
                s.sendall(b'x' * 65536)
        except OSError:
            pass
    worker = threading.Thread(target=upload, daemon=True)
    worker.start()
    size = struct.unpack('>I', exact(p.client, 4))[0]
    assert size > 44_000_000
    # 帧尚未写完时，TS 仍运行判决的 5 秒计时。
    time.sleep(6)
    response = normalize(read_http(s), [])
    assert b'503' in response and b'decider timed out' in response, response
    s.close()
    worker.join(2)
    code, logs = p.close()
    assert code == 0 and b'xxxx' not in logs
    return {'frameLength': size, 'http': response.decode(), 'exit': code}


def startup_case(command, name):
    a, b = socket.socketpair()
    flags = ['--listen-fd', '99'] if name == 'bad-fd' else ['--listen', '127.0.0.1:0']
    p = subprocess.Popen(command + flags + ['--decider-fd', str(b.fileno())], cwd=ROOT, pass_fds=[b.fileno()], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    b.close()
    assert recv(a) == b'{"t":"hello","proto":1}'
    send(a, {'t': 'hello', 'proto': 2 if name == 'bad-hello' else 1, 'allowedDomains': [], 'deniedDomains': []})
    out, err = p.communicate(timeout=10)
    a.close()
    assert p.returncode == 2 and not out
    assert (b'listen EINVAL:' if name == 'bad-fd' else b'decider unavailable: bad hello') in err
    return [p.returncode, err.decode()]


def debug_case(command, enabled=True):
    # TS 根 CLI 会吞掉 debug；以独立入口作为事件 oracle。
    if command == COMMANDS['TS']:
        command = ['bun', 'src/proxy-main.ts']
    p = Proxy(command, ['--debug'] if enabled else [])
    code, logs = p.close()
    debug = [line.decode() for line in logs.splitlines() if b'[SandboxDebug]' in line]
    assert code == 0
    assert bool(debug) == enabled
    if enabled:
        assert '[SandboxDebug] [proxy-only] shutting down: lifeline closed' in debug
    return [code, debug]


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rust-only', action='store_true')
    parser.add_argument('--allow-known-diff', action='store_true')
    args = parser.parse_args()
    commands = {'Rust': COMMANDS['Rust']} if args.rust_only else COMMANDS
    results = []
    for case in ['allow', 'deny', 'body', 'cut', 'bodyless', 'body-deny', 'body-twice', 'trace', 'spelling', 'strip', 'plaintext', 'plaintext-enabled', 'plaintext-cred', 'plaintext-enabled-cred', 'unix']:
        values = {}
        for runtime, command in commands.items():
            try:
                values[runtime] = scenario(command, case)
            except Exception as e:
                values[runtime] = {'error': repr(e)}
        same = len({json.dumps(v, sort_keys=True) for v in values.values()}) == 1
        passed = same and all('error' not in v for v in values.values())
        results.append({'case': case, 'result': 'PASS' if passed else 'DIFF', **values})
        print(case, results[-1]['result'], flush=True)
        if not passed:
            print(json.dumps(values, indent=2))
    for index, payload in enumerate([b'[]', b'{"t":"verdict","id":1,"action":"allow","x":null}', b'{"t":"verdict","id":1,"id":1,"action":"allow"}', b'{"t":"verdict","id":1,"action":"allow","s":"\\ud800"}', b'\xff']):
        values = {runtime: invalid(command, payload) for runtime, command in commands.items()}
        passed = len({json.dumps(v, sort_keys=True) for v in values.values()}) == 1
        results.append({'case': f'invalid-{index}', 'result': 'PASS' if passed else 'DIFF', **values})
        print(f'invalid-{index}', results[-1]['result'], flush=True)
    for name, flags in [('no-decider', []), ('non-loopback', ['--decider-fd', '9999', '--listen', '0.0.0.0:0']), ('version', ['--version']), ('version-literal', ['--', '--version']), ('version-bad-fd', ['--ca-fd', '9999', '--version'])]:
        values = {}
        for runtime, command in commands.items():
            done = subprocess.run(command + flags, cwd=ROOT, capture_output=True, timeout=10)
            values[runtime] = [done.returncode, done.stdout.decode(), done.stderr.decode()]
        passed = len({json.dumps(v) for v in values.values()}) == 1
        results.append({'case': name, 'result': 'PASS' if passed else 'DIFF', **values})
        print(name, results[-1]['result'])
    for name in ['tls', 'tls-allow', 'lifeline', 'no-ca', 'closed', 'oversized', 'bad-verdict', 'timeout', 'body-32m', 'body-32m-cut', 'write-error', 'bind-failed', 'tcp-fd', 'pipes', 'bad-fd', 'bad-hello', 'debug', 'no-debug', 'tls-idle-first', 'tls-idle-response', 'slow-body-frame']:
        values = {}
        for runtime, command in commands.items():
            try:
                if name == 'slow-body-frame':
                    values[runtime] = slow_body_frame(command)
                elif name.startswith('tls-idle-'):
                    values[runtime] = tls_case(command, name.endswith('response'), name.removeprefix('tls-idle-'))
                elif name in ('bad-fd', 'bad-hello'):
                    values[runtime] = startup_case(command, name)
                elif name in ('debug', 'no-debug'):
                    values[runtime] = debug_case(command, name == 'debug')
                elif name.startswith('body-32m'):
                    values[runtime] = body_limit(command, name.endswith('-cut'))
                elif name == 'write-error':
                    values[runtime] = write_error(command)
                elif name in ('bind-failed', 'tcp-fd', 'pipes'):
                    values[runtime] = inherited_case(command, name)
                else:
                    values[runtime] = tls_case(command, name == 'tls-allow') if name.startswith('tls') else lifecycle(command, name)
            except Exception as e:
                values[runtime] = {'error': repr(e)}
        passed = len({json.dumps(v, sort_keys=True) for v in values.values()}) == 1 and all(not isinstance(v, dict) or 'error' not in v for v in values.values())
        results.append({'case': name, 'result': 'PASS' if passed else 'DIFF', **values})
        print(name, results[-1]['result'], flush=True)
        if not passed:
            print(json.dumps(values, indent=2))
    import pressure
    try:
        value = pressure.pressure(__import__(__name__))
        results.append({'case': 'buffer-budget-256m', 'result': 'PASS', 'Rust': value, 'comparison': 'resource assertion; no TS parity claim'})
    except Exception as e:
        results.append({'case': 'buffer-budget-256m', 'result': 'DIFF', 'Rust': {'error': repr(e)}})
    print('buffer-budget-256m', results[-1]['result'], flush=True)
    out = ROOT / 'testdata/phase4b2'
    out.mkdir(parents=True, exist_ok=True)
    (out / ('rust-results.json' if args.rust_only else 'diff-results.json')).write_text(json.dumps(results, indent=2) + '\n')
    count = sum(r['result'] == 'PASS' for r in results)
    print(f'{len(results)} cases: {count} PASS / {len(results) - count} DIFF')
    differences = [r for r in results if r['result'] != 'PASS']
    return bool(differences)


if __name__ == '__main__':
    raise SystemExit(main())
