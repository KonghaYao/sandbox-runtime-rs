"""Phase 3 raw HTTP 回归差分；只归一化 Date，认证材料不进入输出。"""
import json
from pathlib import Path
import re
import socketserver
import subprocess
import tempfile
import threading

from run import ROOT, Session, cfg


class Upstream(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.settimeout(5)
        head = b''
        while b'\r\n\r\n' not in head:
            part = self.request.recv(4096)
            if not part:
                return
            head += part
        path = head.split(b' ')[1].decode().split('?', 1)[0]
        prefix = {
            '/100': b'HTTP/1.1 100 Continue\r\n\r\n',
            '/103': b'HTTP/1.1 103 Early Hints\r\nLink: </x>\r\n\r\n',
            '/100-103': b'HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\n\r\n',
        }.get(path, b'')
        if path in ['/099', '/000', '/badstatus']:
            code = {'/099': b'099', '/000': b'000', '/badstatus': b'09x'}[path]
            out = b'HTTP/1.1 ' + code + b' Weird\r\nContent-Length: 4\r\n\r\necho'
        elif path == '/chunked':
            out = b'HTTP/1.1 200 Original\r\nTransfer-Encoding: chunked\r\n\r\n4\r\ndata\r\n0\r\nX-T: secret\r\n\r\n'
        elif path == '/eof':
            out = b'HTTP/1.1 200 Original\r\n\r\necho'
        else:
            out = b'HTTP/1.1 200 Original\r\nContent-Length: 4\r\n\r\necho'
        self.request.sendall(prefix + out)


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    base = Path(tempfile.mkdtemp(prefix='srt-p3-http-regressions-', dir='/tmp'))
    bundle = base / 'cli.mjs'
    subprocess.run(['bun', 'build', str(ROOT / 'src/cli.ts'), '--target=node', '--format=esm', '--outfile', str(bundle)], check=True, capture_output=True)
    upstream = Server(('127.0.0.1', 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    port = upstream.server_address[1]

    def case(name, path='/echo', version='1.1', headers=None, **extra):
        return {'name': name, 'kind': 'http', 'host': '127.0.0.1', 'port': port,
                'target': f'http://127.0.0.1:{port}{path}', 'version': version,
                'headers': headers if headers is not None else [['Host', f'127.0.0.1:{port}']], **extra}

    host = ['Host', f'127.0.0.1:{port}']
    cases = [
        case('connection-token', headers=[host, ['Connection', 'X-Remove, close'], ['X-Remove', 'gone']], close=False),
        case('connection-token-case', headers=[host, ['Connection', 'keep-alive, ClOsE']], close=False),
        case('connection-token-leading', headers=[host, ['Connection', 'close, X-Remove']], close=False),
        case('proxy-connection-close', headers=[host, ['Proxy-Connection', 'close']], close=False),
        case('proxy-connection-with-connection', headers=[host, ['Connection', 'keep-alive'], ['Proxy-Connection', 'close']], close=False),
        case('100', '/100'), case('103', '/103'), case('100-103', '/100-103'),
        case('099', '/099'), case('000', '/000'), case('malformed-status', '/badstatus'),
        case('http10-chunked', '/chunked', version='1.0'),
        case('http10-eof', '/eof', version='1.0'),
        case('http10-length', version='1.0'),
        case('http10-hostless', version='1.0', headers=[]),
        case('http11-hostless', headers=[]),
        case('http11-chunked', '/chunked'),
        case('canonical-reason'),
    ]
    report = []
    sessions = {}
    try:
        for side, command in [('ts', ['node', str(bundle)]), ('rust', [str(ROOT / 'target/release/srt')])]:
            directory = base / side
            directory.mkdir()
            sessions[side] = Session(command, cfg(['127.0.0.1'], requireHostMatch=True), directory)
        for item in cases:
            results = {side: session.case(item) for side, session in sessions.items()}
            report.append({'case': item['name'], 'pass': results['ts'] == results['rust'], **results})
        guard = cfg(['127-0-0-1.nip.io'])
        for session in sessions.values():
            session.update(guard)
        denied = {'name': 'connect-loopback', 'kind': 'connect', 'host': '127-0-0-1.nip.io', 'port': port}
        results = {side: session.case(denied) for side, session in sessions.items()}
        report.append({'case': denied['name'], 'pass': results['ts'] == results['rust'], **results})

        # 合法但未实现的 credentials 更新必须整行拒绝，不得顺带放开 allowlist。
        sessions['rust'].update(cfg([]))
        unsupported = cfg(['127.0.0.1'])
        unsupported['credentials'] = {'sigv4': {'presigned': 'passthrough'}}
        sessions['rust'].update(unsupported)
        wire = sessions['rust'].case(case('credentials-old-policy'))['wire']
        report.append({'case': 'credentials-old-policy', 'pass': wire.startswith('HTTP/1.1 403 Forbidden'), 'rust': {'wire': wire}})
    finally:
        for side, session in sessions.items():
            result = session.close()
            result['stderr'] = re.sub(r'control fd \d+', 'control fd <FD>', result['stderr'])
            expected = '' if side == 'ts' else 'Invalid config on control fd <FD>: ignored, previous config still in force\n'
            report.append({'case': 'cleanup/' + side, 'pass': result == {'code': 0, 'stderr': expected, 'listening': False, 'child': False}, side: result})
        upstream.shutdown()
        upstream.server_close()
    output = base / 'report.json'
    output.write_text(json.dumps(report, indent=2))
    for row in report:
        print(('PASS' if row['pass'] else 'DIFF'), row['case'])
        if not row['pass']:
            print(json.dumps(row, ensure_ascii=False))
    differential = [row for row in report if 'ts' in row and 'rust' in row]
    print(json.dumps({'raw_http_cases': len(differential), 'pass': sum(row['pass'] for row in differential),
                      'diff': sum(not row['pass'] for row in differential), 'checks': len(report), 'evidence': str(output)}))
    raise SystemExit(0 if all(row['pass'] for row in report) else 1)


if __name__ == '__main__':
    main()
