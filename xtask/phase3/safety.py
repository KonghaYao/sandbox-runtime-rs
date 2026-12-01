"""Rust 本地代理的 fail-closed、curl、退出清理验收。"""
import json
import os
from pathlib import Path
import signal
import selectors
import socket
import subprocess
import tempfile
import threading
import time
from run import ROOT, Server, Upstream, cfg, PROXY_KEYS

base = Path(tempfile.mkdtemp(prefix='srt-p3-safety-', dir='/tmp'))
env = dict(os.environ, HOME=str(base))
for key in PROXY_KEYS:
    env.pop(key, None)
srt = str(ROOT / 'target/release/srt')
settings = base / 'settings.json'
settings.write_text(json.dumps(cfg(['127.0.0.1'])))
server = Server(('127.0.0.1', 0), Upstream)
threading.Thread(target=server.serve_forever, daemon=True).start()
port = server.server_address[1]
report = []


def run(name, command, expected_code=0, expected_stdout=None, **extra):
    result = subprocess.run([srt, '-s', str(settings), '-c', command], env=env, cwd=base,
                            capture_output=True, text=True, timeout=12, **extra)
    entry = {'case': name, 'code': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
    entry['pass'] = result.returncode == expected_code and (expected_stdout is None or result.stdout == expected_stdout)
    report.append(entry)
    return result


# NO_PROXY 的 loopback 例外是 TS 契约；本地代理测试需要显式覆盖它。
run('curl-allowed', f'curl --noproxy "" -fsS http://127.0.0.1:{port}/echo', expected_stdout='echo')
settings.write_text(json.dumps(cfg([])))
run('curl-unlisted', f'curl --noproxy "" -sS -o /dev/null -w "%{{http_code}}" http://127.0.0.1:{port}/echo', expected_stdout='403')
settings.write_text(json.dumps(cfg(['127.0.0.1'])))
run('curl-direct-denied', f'curl --noproxy "*" --max-time 2 -fsS http://127.0.0.1:{port}/echo', expected_code=7)

# 使用资源上限造成真实 bind/socket 启动失败，不添加生产测试后门。
result = subprocess.run(['/bin/bash', '-c', 'ulimit -n 8; exec "$1" -s "$2" -c "echo SPAWNED; touch marker"', '_', srt, str(settings)],
                        cwd=base, env=env, capture_output=True, text=True, timeout=12)
report.append({'case': 'startup-fd-exhaustion', 'code': result.returncode, 'stdout': result.stdout,
               'stderr': result.stderr, 'marker': (base / 'marker').exists(),
               'pass': result.returncode == 1 and not result.stdout and not (base / 'marker').exists() and 'Failed to start local proxy' in result.stderr})
for network in [{'parentProxy': {}}, {'tlsTerminate': {}}, {'mitmProxy': {}}, {'decider': {}}, {'allowPlaintextHeaderSet': True}]:
    config = cfg([])
    config['network'].update(network)
    settings.write_text(json.dumps(config))
    run('unsupported-' + next(iter(network)), 'echo SPAWNED; touch marker', expected_code=1, expected_stdout='')
    report[-1]['pass'] &= not (base / 'marker').exists()
settings.write_text(json.dumps(cfg(['127.0.0.1'])))
# 同进程组后台命令必须被回收，不允许 shell 退出后继续持有 stdio。
run('background-child-cleanup', 'sleep 60 & echo $!', expected_stdout=None)
pid = int(report[-1]['stdout'])
time.sleep(.1)
try:
    os.kill(pid, 0)
    alive = True
except ProcessLookupError:
    alive = False
report[-1]['child_alive'] = alive
report[-1]['pass'] &= not alive
# SIGTERM 转发到整个组；忽略 TERM 的子进程在宽限期后被 KILL。
for name, command in [('signal-forward', 'trap "exit 0" TERM; echo READY; while :; do sleep 1; done'),
                      ('signal-grace-kill', 'trap "" TERM; echo READY; while :; do sleep 1; done')]:
    process = subprocess.Popen([srt, '-s', str(settings), '-c', command], env=env, cwd=base,
                               stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ)
    if not selector.select(8):
        process.kill()
        raise RuntimeError('signal fixture did not start')
    ready = process.stdout.readline()
    process.send_signal(signal.SIGTERM)
    stdout, stderr = process.communicate(timeout=8)
    selector.close()
    report.append({'case': name, 'code': process.returncode, 'stdout': ready + stdout, 'stderr': stderr,
                   'pass': process.returncode == (1 if name == 'signal-grace-kill' else 0)})
server.shutdown()
server.server_close()
output = base / 'report.json'
output.write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
print(f'{sum(c["pass"] for c in report)}/{len(report)} PASS; {output}')
raise SystemExit(0 if all(c['pass'] for c in report) else 1)
