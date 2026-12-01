"""沙箱内协议客户端；认证材料只用于请求，绝不写入报告。"""
import base64
import json
import os
import re
import socket
import struct
import sys
import urllib.parse

proxy = urllib.parse.urlsplit(os.environ['HTTP_PROXY'])
port = proxy.port
token = urllib.parse.unquote(proxy.password or '')
user = urllib.parse.unquote(proxy.username or '')
auth = base64.b64encode((user + ':' + token).encode()).decode()
print(json.dumps({'ready': True, 'port': port, 'pid': os.getpid()}), flush=True)


def recv_all(s):
    out = b''
    while True:
        data = s.recv(65536)
        if not data:
            return out
        out += data


def exact(s, n):
    out = b''
    while len(out) < n:
        data = s.recv(n - len(out))
        if not data:
            break
        out += data
    return out


def normalize(data):
    text = data.decode('latin1')
    text = re.sub(r'(?im)^date: [^\r\n]*', 'Date: <DATE>', text)
    return text


def run(case):
    kind = case['kind']
    if kind == 'env':
        keys = ['SANDBOX_RUNTIME', 'TMPDIR', 'HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy',
                'ALL_PROXY', 'all_proxy', 'GRPC_PROXY', 'grpc_proxy', 'NO_PROXY', 'no_proxy',
                'FTP_PROXY', 'ftp_proxy', 'RSYNC_PROXY', 'DOCKER_HTTP_PROXY', 'DOCKER_HTTPS_PROXY',
                'GIT_SSH_COMMAND', 'GIT_CONFIG_PARAMETERS', 'SRT_SSH_PROXY_COMMAND',
                'CLOUDSDK_PROXY_TYPE', 'CLOUDSDK_PROXY_ADDRESS', 'CLOUDSDK_PROXY_PORT',
                'CLOUDSDK_PROXY_USERNAME', 'CLOUDSDK_PROXY_PASSWORD']
        return {k: os.environ.get(k, '<UNSET>').replace(auth, '<BASIC>').replace(token, '<TOKEN>').replace(str(port), '<PORT>') for k in keys}
    if kind == 'direct':
        with socket.socket() as s:
            return {'errno': s.connect_ex(('127.0.0.1', case['port']))}
    with socket.create_connection(('127.0.0.1', port), timeout=5) as s:
        s.settimeout(5)
        if kind == 'socks':
            method = case.get('auth', True)
            s.sendall(bytes([5, 1, 2 if method else 0]))
            selected = exact(s, 2)
            authreply = b''
            if selected == b'\x05\x02':
                password = (token if case.get('correct', True) else 'wrong').encode()
                username = user.encode()
                s.sendall(bytes([1, len(username)]) + username + bytes([len(password)]) + password)
                authreply = exact(s, 2)
                if authreply != b'\x01\x00':
                    return {'selected': selected.hex(), 'auth': authreply.hex()}
            host = case['host']
            atyp = case.get('atyp', 3)
            if atyp == 1:
                address = socket.inet_pton(socket.AF_INET, host)
            elif atyp == 4:
                address = socket.inet_pton(socket.AF_INET6, host)
            else:
                address = bytes([len(host.encode())]) + host.encode()
            s.sendall(bytes([5, 1, 0, atyp]) + address + struct.pack('!H', case['port']))
            reply = exact(s, 10)
            echo = b''
            if len(reply) == 10 and reply[1] == 0:
                s.sendall(b'echo-data')
                echo = exact(s, 9)
            return {'selected': selected.hex(), 'auth': authreply.hex(), 'reply': reply.hex(), 'echo': echo.decode('latin1')}
        if kind == 'pipeline':
            target = 'http://127.0.0.1:%d/echo' % case['port']
            common = 'GET ' + target + ' HTTP/1.1\r\nHost: 127.0.0.1:%d\r\nProxy-Authorization: Basic %s\r\n' % (case['port'], auth)
            s.sendall((common + 'Connection: keep-alive\r\n\r\n' + common + 'Connection: close\r\n\r\n').encode())
            return {'wire': normalize(recv_all(s))}
        bracketed = '[' + case['host'] + ']' if ':' in case['host'] else case['host']
        target = case.get('target', 'http://%s:%d/echo' % (bracketed, case['port']))
        method = 'CONNECT' if kind == 'connect' else case.get('method', 'GET')
        if kind == 'connect':
            target = '%s:%d' % (bracketed, case['port'])
        h = case.get('headers', [['Host', '%s:%d' % (bracketed, case['port'])]])
        h = list(h)
        if case.get('auth', 'correct') != 'missing':
            h.append(['Proxy-Authorization', 'Basic ' + (auth if case.get('auth', 'correct') == 'correct' else 'd3Jvbmc6d3Jvbmc=')])
        if case.get('close', True):
            h.append(['Connection', 'close'])
        request = method + ' ' + target + ' HTTP/' + case.get('version', '1.1') + '\r\n' + ''.join(k + ': ' + v + '\r\n' for k, v in h) + '\r\n' + case.get('body', '')
        s.sendall(request.encode('latin1'))
        if kind == 'connect':
            out = b''
            while b'\r\n\r\n' not in out:
                data = s.recv(1)
                if not data:
                    break
                out += data
            if out.startswith(b'HTTP/1.1 200'):
                s.sendall(b'echo-data')
                result = exact(s, 9)
                if case.get('halfclose'):
                    s.shutdown(socket.SHUT_WR)
                    result += recv_all(s)
                return {'wire': normalize(out), 'echo': result.decode('latin1')}
            out += recv_all(s)
        else:
            out = recv_all(s)
        return {'wire': normalize(out)}


for line in sys.stdin:
    try:
        result = run(json.loads(line))
    except Exception as e:
        result = {'error': type(e).__name__, 'errno': getattr(e, 'errno', None)}
    print(json.dumps(result), flush=True)
