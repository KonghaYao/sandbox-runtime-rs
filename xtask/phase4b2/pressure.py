#!/usr/bin/env python3
"""真实慢上游下累积 allow 后的正文回放，检查 256MiB 拒绝与恢复。"""
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path


def pressure(harness):
    p = harness.Proxy(harness.COMMANDS['Rust'], ['--plaintext-header-set'])
    origin = socket.socket()
    origin.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
    origin.bind(('127.0.0.1', 0))
    origin.listen(32)
    port = origin.getsockname()[1]
    stop = threading.Event()
    accepted = []
    def hold():
        origin.settimeout(0.2)
        while not stop.is_set():
            try:
                client, _ = origin.accept()
                accepted.append(client)
            except socket.timeout:
                pass
            except OSError:
                return
    thread = threading.Thread(target=hold, daemon=True)
    thread.start()
    clients = []
    uploaders = []
    failures = []
    maximum = 32 << 20
    peak = 0
    refused = None
    allowed = 0
    try:
        for index in range(12):
            s = p.connect()
            s.settimeout(20)
            clients.append(s)
            s.sendall(f'POST http://127.0.0.1:{port}/held HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: {maximum}\r\nExpect: 100-continue\r\nConnection: close\r\n\r\n'.encode())
            request = json.loads(harness.recv(p.client))
            harness.send(p.client, {'t': 'verdict', 'id': request['id'], 'action': 'need_body', 'max': maximum})
            response = b''
            while not response.endswith(b'\r\n\r\n'):
                response += s.recv(1)
            if response.startswith(b'HTTP/1.1 503'):
                refused = response + s.recv(4096)
                break
            assert response == b'HTTP/1.1 100 Continue\r\n\r\n', response
            def upload(client=s):
                try:
                    for _ in range(maximum // 65536):
                        client.sendall(b'x' * 65536)
                except OSError as e:
                    failures.append(type(e).__name__)
            worker = threading.Thread(target=upload, daemon=True)
            worker.start()
            uploaders.append(worker)
            # 发送端的 5 秒判决计时仍生效；使用线性帧读取器及时消费大帧。
            p.client.settimeout(8)
            try:
                frame = harness.recv(p.client)
            except (socket.timeout, EOFError):
                s.settimeout(2)
                refused = harness.read_http(s)
                break
            body = json.loads(frame)
            assert body['t'] == 'body' and len(body['data']) == maximum // 3 * 4 + 4
            harness.send(p.client, {'t': 'verdict', 'id': request['id'], 'action': 'allow'})
            del frame, body
            allowed += 1
            # 上游不读正文；上传任务已结束并不代表回放缓冲已经释放。
            time.sleep(0.15)
            s.settimeout(0.01)
            try:
                early = s.recv(4096)
                assert not early or early.startswith(b'HTTP/1.1 100'), (index, early, len(accepted))
            except socket.timeout:
                pass
            if os.uname().sysname == 'Darwin':
                rss = int(subprocess.check_output(['ps', '-o', 'rss=', '-p', str(p.process.pid)]).strip()) * 1024
            else:
                rss = int(Path(f'/proc/{p.process.pid}/statm').read_text().split()[1]) * os.sysconf('SC_PAGE_SIZE')
            peak = max(peak, rss)
        assert refused and b'503' in refused and b'too many request bodies held for inspection' in refused, {'response': refused, 'allowed': allowed, 'peak': peak}
        assert 1 <= allowed < 12, allowed
        assert peak < 768 << 20, peak
    finally:
        for s in clients:
            s.close()
        stop.set()
        origin.close()
        thread.join(2)
        for s in accepted:
            s.close()
        for worker in uploaders:
            worker.join(2)
        code, logs = p.close()
    assert code == 0 and b'xxxx' not in logs
    return {'scope': 'Rust resource assertion', 'allowedBeforeRefusal': allowed, 'status': 503,
            'reason': 'too many request bodies held for inspection', 'peakRssBytes': peak,
            'rssLimitBytes': 768 << 20, 'exit': code}


if __name__ == '__main__':
    import importlib.util
    spec = importlib.util.spec_from_file_location('diff', Path(__file__).with_name('diff.py'))
    harness = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(harness)
    print(json.dumps(pressure(harness), indent=2))
