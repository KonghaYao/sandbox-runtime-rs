"""Phase 3 本地黑盒差分；只生成自己拥有的 /tmp fixture。"""
import argparse
import json
import os
from pathlib import Path
import selectors
import shlex
import shutil
import socket
import socketserver
import subprocess
import tempfile
import threading
import time

ROOT = Path(__file__).resolve().parents[2]
CLIENT = Path(__file__).with_name('client.py')
PROXY_KEYS = ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy', 'NO_PROXY', 'no_proxy', 'SRT_DEBUG']


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        data = b''
        while b'\r\n\r\n' not in data:
            part = self.request.recv(4096)
            if not part:
                return
            data += part
        first = data.split(b'\r\n', 1)[0]
        header, payload = data.split(b'\r\n\r\n', 1)
        lengths = [line.split(b':', 1)[1].strip() for line in header.split(b'\r\n')[1:] if line.lower().startswith(b'content-length:')]
        if lengths:
            while len(payload) < int(lengths[0]):
                payload += self.request.recv(4096)
        elif b'transfer-encoding: chunked' in header.lower():
            while b'0\r\n\r\n' not in payload and b'0\r\nX-Trailer: private\r\n\r\n' not in payload:
                payload += self.request.recv(4096)
        if b'/body' in first:
            self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(payload)).encode() + b'\r\nConnection: close\r\n\r\n' + payload)
        elif b'/chunked' in first:
            self.request.sendall(b'HTTP/1.1 200 OK\r\nX-First: one\r\nX-Second: two\r\nTransfer-Encoding: chunked\r\nTrailer: X-Trailer\r\nConnection: close\r\n\r\n4\r\ndata\r\n0\r\nX-Trailer: secret\r\n\r\n')
        elif b'/headers' in first:
            body = data.split(b'\r\n\r\n')[0]
            self.request.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: ' + str(len(body)).encode() + b'\r\nConnection: close\r\n\r\n' + body)
        else:
            self.request.sendall(b'HTTP/1.1 200 OK\r\nX-First: one\r\nX-Second: two\r\nContent-Length: 4\r\nConnection: close\r\n\r\necho')


class Echo(socketserver.BaseRequestHandler):
    def handle(self):
        while True:
            data = self.request.recv(65536)
            if not data:
                return
            self.request.sendall(data)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


class Server6(Server):
    address_family = socket.AF_INET6


def cfg(allowed, denied=None, **flags):
    return {'network': {'allowedDomains': allowed, 'deniedDomains': denied or [], **flags},
            'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}


class Session:
    def __init__(self, command, config, base):
        self.base = base
        self.settings = base / 'settings.json'
        self.settings.write_text(json.dumps(config))
        env = dict(os.environ, HOME=str(base), TMPDIR='/tmp')
        for key in PROXY_KEYS:
            env.pop(key, None)
        env['PATH'] = '/usr/bin:/bin:/usr/sbin:/sbin:/usr/local/bin:/opt/homebrew/bin'
        python = shutil.which('python3')
        # pyenv shim 不应在沙箱内再进行初始化。
        python = subprocess.check_output([python, '-c', 'import sys; print(sys.executable)'], text=True).strip()
        self.control, writer = socket.socketpair()
        self.proc = subprocess.Popen(command + ['-s', str(self.settings), '--control-fd', str(writer.fileno()), '-c', shlex.join([python, '-u', str(CLIENT)])],
                                     cwd=base, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                     stderr=subprocess.PIPE, text=True, pass_fds=(writer.fileno(),))
        writer.close()
        self.ready = self.read()
        self.socket_paths = []
        if command[0].endswith('/srt'):
            listed = subprocess.run(['/usr/sbin/lsof', '-a', '-p', str(self.proc.pid), '-U', '-Fn'], capture_output=True, text=True)
            self.socket_paths = [Path(line[1:].split('->', 1)[0]) for line in listed.stdout.splitlines() if line.startswith('n/tmp/srt-proxy-') and '.sock' in line]
        if not self.ready.get('ready'):
            raise RuntimeError('startup failed: ' + str(self.ready))

    def read(self):
        sel = selectors.DefaultSelector()
        sel.register(self.proc.stdout, selectors.EVENT_READ)
        if not sel.select(12):
            self.proc.kill()
            raise RuntimeError('child timed out')
        line = self.proc.stdout.readline()
        sel.close()
        if not line:
            raise RuntimeError('child exited: ' + self.proc.stderr.read())
        return json.loads(line)

    def case(self, case):
        self.proc.stdin.write(json.dumps(case) + '\n')
        self.proc.stdin.flush()
        return self.read()

    def update(self, config):
        self.control.sendall((json.dumps(config) + '\n').encode())
        time.sleep(.2)

    def close(self):
        self.control.close()
        self.proc.stdin.close()
        self.proc.wait(timeout=10)
        stderr = self.proc.stderr.read()
        port = self.ready['port']
        with socket.socket() as s:
            listening = s.connect_ex(('127.0.0.1', port)) == 0
        try:
            os.kill(self.ready['pid'], 0)
            child = True
        except ProcessLookupError:
            child = False
        self.proc.stdout.close()
        self.proc.stderr.close()
        if self.socket_paths and any(path.exists() or path.parent.exists() for path in self.socket_paths):
            raise AssertionError('proxy unix socket directory survived exit')
        return {'code': self.proc.returncode, 'stderr': stderr, 'listening': listening, 'child': child}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--oracle', choices=['bun', 'node'], default='bun')
    args = parser.parse_args()
    base = Path(tempfile.mkdtemp(prefix='srt-p3-diff-', dir='/tmp'))
    ts = ['bun', str(ROOT / 'src/cli.ts')]
    if args.oracle == 'node':
        bundle = base / 'cli.mjs'
        subprocess.run(['bun', 'build', str(ROOT / 'src/cli.ts'), '--target=node', '--format=esm', '--outfile', str(bundle)], cwd=ROOT, check=True, capture_output=True)
        ts = ['node', str(bundle)]
    commands = {'ts': ts, 'rust': [str(ROOT / 'target/release/srt')]}
    http = Server(('127.0.0.1', 0), Upstream)
    echo = Server(('127.0.0.1', 0), Echo)
    http6 = Server6(('::1', 0), Upstream)
    echo6 = Server6(('::1', 0), Echo)
    for s in [http, echo, http6, echo6]:
        threading.Thread(target=s.serve_forever, daemon=True).start()
    hp, ep = http.server_address[1], echo.server_address[1]
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        closed = s.getsockname()[1]
    report = []

    def group(name, config, cases, updates=None):
        results = {}
        for side, command in commands.items():
            directory = base / side
            directory.mkdir(exist_ok=True)
            session = Session(command, config, directory)
            results[side] = [session.case(case) for case in cases]
            if updates:
                for update, case in updates:
                    if update == 'invalid':
                        session.control.sendall(b'{not-json}\n')
                        time.sleep(.2)
                    elif update == 'eof':
                        session.control.close()
                    else:
                        session.update(update)
                    results[side].append(session.case(case))
            results[side].append(session.close())
        names = [c['name'] for c in cases] + [c['name'] for _, c in (updates or [])] + ['cleanup']
        for index, case_name in enumerate(names):
            ts_result, rust = results['ts'][index], results['rust'][index]
            report.append({'case': name + '/' + case_name, 'pass': ts_result == rust, 'severity': None if ts_result == rust else ('P1' if name == 'known-gap-sigv4' else 'P2'), 'input': cases[index] if index < len(cases) else case_name, 'config': config, 'ts': ts_result, 'rust': rust})

    def http_case(name, host='127.0.0.1', port=hp, **extra):
        return {'name': name, 'kind': 'http', 'host': host, 'port': port, **extra}

    def connect_case(name, host='127.0.0.1', **extra):
        return {'name': name, 'kind': 'connect', 'host': host, 'port': ep, **extra}

    def socks_case(name, host='127.0.0.1', **extra):
        return {'name': name, 'kind': 'socks', 'host': host, 'port': ep, **extra}

    allow = cfg(['127.0.0.1', 'localhost', '*.example.com', '[::1]'])
    group('base', allow, [http_case('allowed'), http_case('missing-auth', auth='missing'), http_case('wrong-auth', auth='wrong'),
                         http_case('unlisted', host='not-allowed.test'), http_case('closed-port', port=closed),
                         http_case('canonical', host='LOCALHOST.'), http_case('chunked', target=f'http://127.0.0.1:{hp}/chunked'),
                         http_case('headers', target=f'http://127.0.0.1:{hp}/headers', headers=[['X-Z', 'one'], ['Host', f'127.0.0.1:{hp}'], ['X-A', 'two'], ['Proxy-Connection', 'keep-alive']]),
                         {'name': 'pipeline', 'kind': 'pipeline', 'port': hp},
                         http_case('post-length', method='POST', target=f'http://127.0.0.1:{hp}/body', headers=[['Host', f'127.0.0.1:{hp}'], ['Content-Length', '7']], body='payload'),
                         http_case('post-chunked', method='POST', target=f'http://127.0.0.1:{hp}/body', headers=[['Host', f'127.0.0.1:{hp}'], ['Transfer-Encoding', 'chunked'], ['Trailer', 'X-Trailer']], body='4\r\ndata\r\n0\r\nX-Trailer: private\r\n\r\n'),
                         http_case('duplicate-headers', target=f'http://127.0.0.1:{hp}/headers', headers=[['Host', f'127.0.0.1:{hp}'], ['X-Repeat', 'one'], ['X-Repeat', 'two']]),
                         connect_case('connect'), connect_case('connect-halfclose', halfclose=True), connect_case('connect-denied', host='no.test'),
                         connect_case('connect-no-auth', auth='missing'),
                         socks_case('socks-domain'), socks_case('socks-ipv4', atyp=1), socks_case('socks-denied', host='no.test'),
                         socks_case('socks-no-auth', auth=False), socks_case('socks-wrong-auth', correct=False),
                         {'name': 'direct-blocked', 'kind': 'direct', 'port': hp}, {'name': 'env', 'kind': 'env'}],
          [(cfg([]), http_case('updated-deny')), ('invalid', http_case('invalid-keeps-deny')), (allow, http_case('updated-allow')), ('eof', http_case('eof-keeps-running'))])
    group('deny', cfg(['127.0.0.1'], ['127.0.0.1'], deniedDomainReasons={'127.0.0.1': 'Use the approved service instead'}),
          [http_case('explicit-deny'), connect_case('custom-phrase'), socks_case('socks-explicit-deny')])
    group('ports', cfg([f'127.0.0.1:{hp}'], [f'*:{ep}']), [http_case('matching-port'), connect_case('deny-star-port'), socks_case('socks-deny-star-port')])
    group('empty', cfg([]), [http_case('empty-list')])
    group('opaque', cfg(['127.0.0.1'], refuseOpaqueTunnels=True), [connect_case('connect'), socks_case('socks')])
    group('host-match', cfg(['127.0.0.1'], requireHostMatch=True), [http_case('match'), http_case('mismatch', headers=[['Host', 'other.test']]), http_case('missing-host', headers=[])])
    sigv4 = cfg(['127.0.0.1'])
    sigv4['credentials'] = {'sigv4': {'presigned': 'passthrough'}}
    group('known-gap-sigv4', cfg(['127.0.0.1']), [], [(sigv4, http_case('network-retained'))])
    group('guard-deny-literal', cfg(['localhost'], ['127.0.0.1', '[::1]']), [http_case('resolved-denied', host='localhost')])
    group('guard-localhost-exception', cfg(['localhost'], deniedResolvedAddresses=['127.0.0.0/8', '::1']), [http_case('reserved-localhost', host='localhost')])
    group('ipv6', cfg(['[::1]']), [http_case('http6', host='::1', port=http6.server_address[1]),
          {'name': 'connect6', 'kind': 'connect', 'host': '::1', 'port': echo6.server_address[1]},
          {'name': 'socks6', 'kind': 'socks', 'host': '::1', 'port': echo6.server_address[1], 'atyp': 4}])
    for s in [http6, echo6]:
        s.shutdown()
        s.server_close()
    http.shutdown()
    echo.shutdown()
    http.server_close()
    echo.server_close()
    output = base / ('report-' + args.oracle + '.json')
    output.write_text(json.dumps(report, indent=2))
    passed = sum(c['pass'] for c in report)
    print(f'{len(report)} cases: {passed} PASS / {len(report) - passed} DIFF; {output}')
    for c in report:
        if not c['pass']:
            print(c['case'], '\nTS:', json.dumps(c['ts']), '\nRS:', json.dumps(c['rust']))
    return 0 if passed == len(report) else 1


if __name__ == '__main__':
    raise SystemExit(main())
