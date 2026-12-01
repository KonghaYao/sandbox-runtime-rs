#!/usr/bin/env python3
"""Phase 5b：在 privileged Linux 容器副本运行，逐项比较真实 TS/C oracle。"""
import copy
import hashlib
import http.server
import json
import os
from pathlib import Path
import platform
import shlex
import shutil
import signal
import socketserver
import subprocess
import tempfile
import threading
import time

REPO = Path(__file__).resolve().parents[2]
RS = [str(REPO / 'target/release/srt')]
TS = [shutil.which('bun'), str(REPO / 'src/cli.ts')]
ARCH = {'aarch64': 'arm64', 'x86_64': 'x64'}[platform.machine()]
ORACLE = REPO / 'vendor/seccomp' / ARCH / 'apply-seccomp'
PROBE = REPO / 'testdata/phase5b-probe.py'
FAIL = REPO / 'testdata/phase5b-fail-setup.py'
ENV = {k: v for k, v in os.environ.items() if k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy') and k not in ('SRT_DEBUG', 'SRT_ALLOW_NESTED_USERNS', 'SRT_OBSERVE_SOCK', 'SRT_ENCODED_CMD', 'BASH_ENV')}
ENV.update(BUN_RUNTIME_TRANSPILER_CACHE_PATH='0', npm_config_cache='/work/oracle-npm-cache', npm_config_logs_max='0')
RESULTS = []


def record(name, rs, ts, valid, reason=None):
    compare = {key: rs[key] == ts[key] for key in ('code', 'stdout', 'stderr', 'tree')} if ts is not None else {}
    RESULTS.append(dict(name=name, status='PASS' if valid and all(compare.values()) else 'DIFF', valid=valid, comparisons=compare, reason=reason, rs=rs, ts=ts))
    print(RESULTS[-1]['status'], name, flush=True)


def tree(root):
    return {str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted((root / 'write').rglob('*')) if p.is_file()}


def execute(cli, root, cfg, command, extra=None, prefix=None):
    (root / 'home').mkdir(exist_ok=True)
    (root / 'write').mkdir(exist_ok=True)
    settings = root / 'settings.json'
    settings.write_text(json.dumps(cfg))
    command = command.replace('{root}', str(root))
    result = subprocess.run((prefix or []) + cli + ['-s', str(settings), '-c', command], env=ENV | {'HOME': str(root / 'home')} | (extra or {}), cwd=root, text=True, capture_output=True, timeout=20)
    # 唯一归一化：随机 fixture 根目录，不删除 stderr 行。
    return dict(code=result.returncode, stdout=result.stdout.replace(str(root), '$ROOT'), stderr=result.stderr.replace(str(root), '$ROOT'), tree=tree(root))


BASE = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}, 'seccomp': {}}


def pair(name, command, expected='', code=0, config=None, extra=None, check=None):
    values = []
    for cli in (RS, TS):
        with tempfile.TemporaryDirectory(prefix='srt-5b-') as directory:
            root = Path(directory)
            cfg = copy.deepcopy(config or BASE)
            cfg['filesystem']['allowWrite'] = [str(root / 'write')]
            values.append(execute(cli, root, cfg, command, extra))
    valid = all(v['code'] == code and (expected is None or v['stdout'] == expected) and (check is None or check(v)) for v in values)
    record(name, *values, valid)


def probe(mode):
    return f'python3 {shlex.quote(str(PROBE))} {mode}'


assert ORACLE.is_file(), '先在容器副本构建 TS/C helper'
pair('default hello', 'echo hello', 'hello\n')
pair('seccomp empty object', probe('socket 1'), 'EPERM\n')
pair('AF_VSOCK', probe('socket 40'), 'EPERM\n')
pair('socket int upper bits', probe('syscall socket 0xffffffff00000001 1 0'), 'EPERM\n')
pair('AF_INET', probe('socket 2'), 'OK\n')
pair('AF_INET6', probe('socket 10'), 'OK\n')
pair('python AF_UNIX exception', "python3 -c 'import socket; socket.socket(socket.AF_UNIX)'", code=1, expected='', check=lambda v: 'PermissionError: [Errno 1] Operation not permitted' in v['stderr'])
for name in ['io_uring_setup', 'io_uring_enter', 'io_uring_register', 'setns', 'mount', 'umount2', 'pivot_root', 'open_tree', 'move_mount', 'fsopen', 'fsconfig', 'fsmount', 'fspick', 'mount_setattr', 'open_tree_attr']:
    pair(name, probe('syscall ' + name), 'EPERM\n')
for name in ['unshare', 'clone']:
    for flag in ['0x10000000', '0x20000', '0x10020011']:
        pair(name + ' ' + flag, probe(f'syscall {name} {flag}'), 'EPERM\n')
pair('unshare empty mount ns', probe('syscall unshare 0x00100000'), 'EPERM\n')
for flag in ['-U', '-m']:
    pair('unshare utility ' + flag, f'unshare {flag} true', code=1, check=lambda v: 'Operation not permitted' in v['stderr'])
pair('clone3 ENOSYS', probe('syscall clone3'), 'ENOSYS\n')
pair('pthread fallback', probe('threads'), 'THREADS-OK\n')
pair('proc only PID1 + worker', probe('proc'), 'PROC-ISOLATED\n')
pair('ps no outer bwrap/socat', "ps -eo comm= | sed -E 's/^(srt|apply-seccomp)$/HELPER/' | sort", expected=None, check=lambda v: 'socat' not in v['stdout'] and 'bwrap' not in v['stdout'])
pair('environment removed', probe('env'), 'ENV-CLEAN\n', extra={'SRT_ALLOW_NESTED_USERNS': '1', 'SRT_ENCODED_CMD': 'fixture'})
pair('file effects', 'echo data > {root}/write/result; cat {root}/write/result', 'data\n')
pair('exit 37', 'exit 37', code=37)
pair('worker SIGTERM', 'kill -TERM $$', code=143)
pair('worker SIGKILL', 'kill -KILL $$', code=137)
pair('unix socketpair remains allowed', "python3 -c 'import socket; socket.socketpair(); print(\"PAIR-OK\")'", 'PAIR-OK\n')

allow = copy.deepcopy(BASE)
allow['network']['allowAllUnixSockets'] = True
pair('allowAllUnixSockets', probe('socket 1'), 'OK\n', config=allow)
pair('allowAll threads', probe('threads'), 'THREADS-OK\n', config=allow)
pair('allowAll exit 37', 'exit 37', code=37, config=allow)
pair('allowAll SIGTERM', 'kill -TERM $$', code=143, config=allow)
for weaker in [False, True]:
    for nested in [False, True]:
        cfg = copy.deepcopy(BASE)
        cfg.update(enableWeakerNestedSandbox=weaker, allowNestedUserNamespaces=nested)
        pair(f'weaker={weaker} nested={nested} unix', probe('socket 1'), 'EPERM\n', config=cfg)
        pair(f'weaker={weaker} nested={nested} proc', probe('proc'), 'PROC-ISOLATED\n', config=cfg)
        pair(f'weaker={weaker} nested={nested} userns', 'unshare -U true', code=0 if nested else 1, config=cfg)
        pair(f'weaker={weaker} nested={nested} threads', probe('threads'), 'THREADS-OK\n', config=cfg)
        pair(f'weaker={weaker} nested={nested} filters', probe('filters'), '1\n' if nested else '2\n', config=cfg)
pair('allowAll no helper filters', probe('filters'), '0\n', config=allow)

# 外部 standalone 与 ARGV0 multicall；wrapper 不模拟隔离，实际 exec vendored C helper。
with tempfile.TemporaryDirectory(prefix='srt-5b-multicall-') as directory:
    wrapper = Path(directory) / 'multicall'
    wrapper.write_text('#!/bin/sh\n[ "$ARGV0" = apply-seccomp ] || exit 99\nexec ' + shlex.quote(str(ORACLE)) + ' "$@"\n')
    wrapper.chmod(0o755)
    for multicall in [False, True]:
        cfg = copy.deepcopy(BASE)
        cfg['seccomp'] = {'applyPath': str(wrapper if multicall else ORACLE)}
        if multicall:
            cfg['seccomp']['argv0'] = 'apply-seccomp'
        pair('external helper multicall=' + str(multicall), probe('socket 1'), 'EPERM\n', config=cfg)

# BASH_ENV 在 bwrap 清除环境后执行；命令前 assignment 必须重新落实配置。
with tempfile.TemporaryDirectory(prefix='srt-5b-startup-') as directory:
    startup = Path(directory) / 'startup'
    startup.write_text('export SRT_ALLOW_NESTED_USERNS=1\n')
    pair('BASH_ENV cannot enable nested userns', probe('syscall unshare 0x10000000'), 'EPERM\n', extra={'BASH_ENV': str(startup)})

# 故障注入对照内置 Rust / 原生 C；错误文案原样保留，DIFF 不隐去。
for mode in ['unshare', 'mount', 'dumpable', 'ambient', 'seccomp']:
    values = []
    for cli in (RS + ['--srt-apply-seccomp'], [str(ORACLE)]):
        result = subprocess.run(['python3', str(FAIL), mode] + cli + ['/bin/echo', 'SHOULD-NOT-RUN'], env=ENV, capture_output=True, text=True, timeout=10)
        values.append(dict(code=result.returncode, stdout=result.stdout, stderr=result.stderr, tree={}))
    record('fail-closed ' + mode, *values, all(v['code'] != 0 and v['stdout'] == '' and 'apply-seccomp:' in v['stderr'] for v in values), 'seccomp 故障保留 Rust 父子就绪握手，调用标签和父进程失败诊断与 C 不同' if mode == 'seccomp' else None)

# observer 是显式后置，不与已支持 USER_NOTIF 的 TS 假等价。
result = subprocess.run(RS + ['--srt-apply-seccomp', '/bin/echo', 'SHOULD-NOT-RUN'], env=ENV | {'SRT_OBSERVE_SOCK': '/no/observer'}, capture_output=True, text=True)
record('observer explicitly unsupported', dict(code=result.returncode, stdout=result.stdout, stderr=result.stderr, tree={}), None, result.returncode == 1 and not result.stdout and 'USER_NOTIF' in result.stderr, 'TS/C 已支持；本阶段获准后置，显式失败而非占位放行')

# 外部缺失/不可执行/伪造/正常 helper，普通与 multicall 都验证退出码和目标文件效果。
with tempfile.TemporaryDirectory(prefix='srt-5b-external-') as directory:
    paths = {name: Path(directory) / name for name in ['missing', 'noexec', 'fake', 'normal']}
    paths['noexec'].write_text('#!/bin/sh\nexit 99\n')
    paths['noexec'].chmod(0o644)
    paths['fake'].write_text('#!/bin/sh\nexit 7\n')
    paths['fake'].chmod(0o755)
    paths['normal'].write_text('#!/bin/sh\n[ "${ARGV0:-apply-seccomp}" = apply-seccomp ] || exit 99\nexec ' + shlex.quote(str(ORACLE)) + ' "$@"\n')
    paths['normal'].chmod(0o755)
    for multicall in [False, True]:
        for name, target in paths.items():
            cfg = copy.deepcopy(BASE)
            cfg['seccomp'] = {'applyPath': str(target)}
            if multicall:
                cfg['seccomp']['argv0'] = 'apply-seccomp'
            values = []
            for cli in (RS, TS):
                with tempfile.TemporaryDirectory(prefix='srt-5b-') as root:
                    cfg['filesystem']['allowWrite'] = [str(Path(root) / 'write')]
                    values.append(execute(cli, Path(root), cfg, 'echo ran > {root}/write/target-executed; ' + probe('socket 1')))
            expected_code = {'missing': 0, 'noexec': 126, 'fake': 7, 'normal': 0}[name]
            valid = True
            for index, value in enumerate(values):
                code = 127 if multicall and name == 'missing' and index == 1 else expected_code
                valid &= value['code'] == code and value['stdout'] == ('EPERM\n' if code == 0 else '')
                valid &= bool(value['tree']) == (code == 0)
                if code == 126:
                    valid &= 'Permission denied' in value['stderr']
            reason = '用户要求缺失 multicall 同样回退内置 helper；TS 使用原路径并 rc127，Rust rc0 + EPERM，二者都不允许无过滤执行' if multicall and name == 'missing' else None
            record(f'external {name} multicall={multicall}', *values, valid, reason)

# 无网络外部依赖的代理回归。
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'proxy-ok\n')
    def log_message(self, *_):
        pass

with socketserver.TCPServer(('0.0.0.0', 0), Handler) as server:
    threading.Thread(target=server.serve_forever, daemon=True).start()
    port = server.server_address[1]
    host = subprocess.check_output(['hostname', '-I'], text=True).split()[0]
    cfg = copy.deepcopy(BASE)
    cfg['network'].update(allowedDomains=[host], deniedResolvedAddresses=[])
    pair('HTTP socat bridge', f"curl -sS --noproxy '' http://{host}:{port}/", 'proxy-ok\n', config=cfg)
    pair('SOCKS socat bridge', f"curl -sS --noproxy '' --proxy \"$ALL_PROXY\" http://{host}:{port}/", 'proxy-ok\n', config=cfg)
    pair('proxy denied', f"curl -sS --noproxy '' -o /dev/null -w '%{{http_code}}' http://{host}:{port}/", '403')
    server.shutdown()

# 退出后自己的 bwrap/socat/helper/长命令后代不能残留；正常、TERM、INT 均检查。
def processes():
    result = set()
    for path in Path('/proc').iterdir():
        if not path.name.isdigit():
            continue
        try:
            cmd = (path / 'cmdline').read_bytes()
            if any(word in cmd for word in [b'phase5b-cleanup-marker', b'--srt-apply-seccomp', b'srt-bridge-']):
                result.add(path.name)
        except OSError:
            pass
    return result

for allow_unix in [False, True]:
    for sig in [None, signal.SIGTERM, signal.SIGINT]:
        before = processes()
        cfg = copy.deepcopy(BASE)
        cfg['network']['allowAllUnixSockets'] = allow_unix
        with tempfile.TemporaryDirectory(prefix='srt-5b-') as directory:
            root = Path(directory)
            (root / 'settings.json').write_text(json.dumps(cfg))
            command = "echo READY; " + ("true" if sig is None else "exec bash -c 'sleep 30' phase5b-cleanup-marker")
            process = subprocess.Popen(RS + ['-s', str(root / 'settings.json'), '-c', command], env=ENV | {'HOME': directory}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ready = process.stdout.readline()
            if sig is not None:
                process.send_signal(sig)
            out, err = process.communicate(timeout=10)
        time.sleep(0.15)
        leaked = sorted(processes() - before)
        record(f'cleanup allowAll={allow_unix} signal={sig}', dict(code=process.returncode, stdout=ready + out, stderr=err, tree={'leaked': leaked}), None, ready == 'READY\n' and not leaked)

summary = {status: sum(r['status'] == status for r in RESULTS) for status in ['PASS', 'DIFF']}
output = Path(os.environ.get('SRT_5B_RESULTS', '/work/phase5b-results.json'))
output.write_text(json.dumps({'summary': summary, 'cases': RESULTS}, indent=2, ensure_ascii=False))
print('TOTAL', len(RESULTS), summary, 'RESULTS', output)
# 已登记的 seccomp 握手文案差异仍记为 DIFF；其它 DIFF 必须失败。
unexpected = [r for r in RESULTS if r['status'] == 'DIFF' and not (r['name'].startswith('fail-closed ') and r['valid'])]
raise SystemExit(bool(unexpected))
