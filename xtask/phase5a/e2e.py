#!/usr/bin/env python3
"""在 privileged Linux 仓库副本运行；不修改只读宿主目录。"""
import hashlib
import json
import stat
import os
from pathlib import Path
import shlex
import shutil
import signal
import subprocess
import tempfile
import time

REPO = Path(__file__).resolve().parents[2]
RS = str(REPO / 'target/release/srt')
TS = [shutil.which('bun'), str(REPO / 'src/cli.ts')]
ENV = {k: v for k, v in os.environ.items() if k.lower() not in ('http_proxy', 'https_proxy', 'all_proxy', 'no_proxy') and k != 'SRT_DEBUG'}
# 把 oracle 的编译缓存/npm 探测日志放在 fixture 外，不过滤被测 HOME 文件树。
ENV.update(BUN_RUNTIME_TRANSPILER_CACHE_PATH='0', npm_config_cache='/work/oracle-npm-cache', npm_config_logs_max='0')
RESULTS = []


def record(name, rs, ts=None, expected=True):
    comparisons = {key: rs.get(key) == ts.get(key) for key in ['code', 'stdout', 'stderr', 'tree']} if ts is not None else {}
    same = ts is None or (all(comparisons.values()) and not ts.get('startup_failure'))
    ok = (rs['code'] == 0 if expected else rs['code'] != 0) and not rs.get('startup_failure')
    RESULTS.append(dict(name=name, status='PASS' if same and ok else 'DIFF', severity=None if same and ok else 'P1', comparisons=comparisons, rs=rs, ts=ts))


def snapshot(root):
    tree = {}
    for path in sorted(root.rglob('*')):
        relative = str(path.relative_to(root))
        if path.name == 'settings.json':
            continue
        info = path.lstat()
        mode = stat.S_IMODE(info.st_mode)
        if path.is_symlink():
            content = ['symlink', os.readlink(path).replace(str(root), '$ROOT')]
        elif path.is_dir():
            content = ['directory']
        elif path.is_file():
            content = ['file', hashlib.sha256(path.read_bytes()).hexdigest()]
        else:
            content = ['special']
        tree[relative] = [mode, info.st_uid, info.st_gid, *content]
    return tree


def run(cli, cwd, cfg, command, extra_env=None):
    path = cwd / 'settings.json'
    path.write_text(json.dumps(cfg))
    env = ENV | {'HOME': str(cwd / 'home')}
    if extra_env:
        env.update(extra_env)
    result = subprocess.run(cli + ['-s', str(path), '-c', command], cwd=cwd, env=env, capture_output=True, text=True, timeout=30)
    return dict(code=result.returncode, stdout=result.stdout, stderr=result.stderr, tree=snapshot(cwd))


def fixture(root):
    for d in ['home/.npm/_logs', 'home/.claude/debug', 'write/secret/open', 'write/.git/hooks', 'write/.vscode', 'write/.claude/commands', 'write/sub/.git', 'outside', 'write/literal[*]', 'write/parent/deny']:
        (root / d).mkdir(parents=True, exist_ok=True)
    for p in ['write/file', 'write/blocked', 'write/secret/hidden', 'write/secret/open/file', 'outside/file', 'write/.git/config', 'write/.git/HEAD', 'write/.git/hooks/pre-commit', 'write/.bashrc', 'write/.mcp.json', 'write/.vscode/file', 'write/.claude/commands/file', 'write/sub/.git/HEAD', 'write/sub/.git/config', 'write/parent/deny/file']:
        (root / p).write_text('original\n')
    (root / 'write/link').symlink_to(root / 'outside', target_is_directory=True)
    (root / 'write/deny-link').symlink_to(root / 'write/blocked')
    (root / 'write/read-link').symlink_to(root / 'write/secret')
    (root / 'write/.env').write_text('SECRET=hidden\n')
    # 无 git add/commit/config：只初始化仓库，用文件写入设置可读配置。
    subprocess.run(['git', 'init', '-q', str(root / 'repo')], check=True, env=ENV | {'GIT_CONFIG_NOSYSTEM': '1'})
    (root / 'repo/.git/config').write_text('[core]\n\trepositoryformatversion = 0\n\tbare = false\n')
    (root / 'repo/.bashrc').write_text('readable-bashrc\n')


def fs_case(name, update, command, expected=True, cwd_write=False):
    pair = []
    for cli in [[RS], TS]:
        with tempfile.TemporaryDirectory(prefix='srt-5a-case-') as t:
            root = Path(t)
            fixture(root)
            cwd = root / 'write' if cwd_write else root
            cfg = {'network': {'allowedDomains': [], 'deniedDomains': [], 'allowAllUnixSockets': True}, 'filesystem': {'denyRead': [], 'allowWrite': [str(root / 'write')], 'denyWrite': []}}
            # 字符串 {root} 仅替换测试路径，不经过 glob。
            cfg['filesystem'].update(json.loads(json.dumps(update).replace('{root}', str(root))))
            if cli == [RS]:
                rs_before = snapshot(root)
            result = run(cli, cwd, cfg, 'echo __SRT_STARTED__; ' + command.replace('{root}', shlex.quote(str(root))), {'HOME': str(root / 'home')})
            if not result['stdout'].startswith('__SRT_STARTED__\n'):
                result['startup_failure'] = True
            result['stdout'] = result['stdout'].replace(str(root), '$ROOT')
            result['stderr'] = result['stderr'].replace(str(root), '$ROOT')
            result['tree'] = snapshot(root)
            pair.append(result)
    if name.endswith('fail closed'):
        blocked = pair[0]
        okay = blocked['code'] == 1 and not blocked['stdout'] and blocked['tree'] == rs_before
        record(name + ' Rust safety contract', dict(code=0 if okay else 1, stdout='', stderr=blocked['stderr']))
    record(name, pair[0], pair[1], expected)
    RESULTS[-1]['repro'] = {'filesystem': update, 'command': command, 'cwd_write': cwd_write}
    if name == 'denyRead wins same allowWrite':
        RESULTS[-1]['severity'] = 'P2'
        RESULTS[-1]['reason'] = '有意按用户要求保持 denyRead 优先；TS 会重新恢复同目标 allowWrite。'
    if name == 'missing deny stub':
        RESULTS[-1].update(severity='P3', reason='普通空文件 ro-bind 写入为 EROFS；TS nodev /dev/null 为 EACCES。两边均拒绝写入且文件树不变。')
    if name == 'denyWrite inside read tmpfs':
        RESULTS[-1].update(severity='P3', reason='Rust 保留空的只读占位目录，TS 隐藏路径不存在；分别为 EROFS/ENOENT，均不可写。')
    if name == 'denyWrite canonical duplicate':
        RESULTS[-1]['severity'] = 'P2'
        RESULTS[-1]['reason'] = 'writable 名称内的 symlink deny 目前 fail-closed；未实现 TS 的 symlink placeholder 分支。'


fs_case('hello', {}, 'echo hello')
fs_case('allowWrite existing file', {}, 'echo ok > {root}/write/file')
fs_case('allowWrite create file', {}, 'echo ok > {root}/write/new')
fs_case('allowWrite outside', {}, 'echo no > {root}/outside/file', False)
fs_case('denyWrite file', {'denyWrite': ['{root}/write/blocked']}, 'echo no > {root}/write/blocked', False)
fs_case('denyWrite directory', {'denyWrite': ['{root}/write/parent']}, 'echo no > {root}/write/parent/new', False)
fs_case('denyWrite duplicate', {'denyWrite': ['{root}/write/blocked', '{root}/write/blocked']}, 'echo no > {root}/write/blocked', False)
fs_case('denyWrite canonical duplicate', {'denyWrite': ['{root}/write/blocked', '{root}/write/deny-link']}, 'echo no > {root}/write/deny-link', False)
fs_case('denyRead file empty', {'denyRead': ['{root}/write/blocked']}, 'test -z "$(cat {root}/write/blocked)"')
fs_case('denyRead directory hidden', {'denyRead': ['{root}/write/secret']}, 'test ! -e {root}/write/secret/hidden')
fs_case('denyRead allowRead carveout', {'denyRead': ['{root}/write/secret'], 'allowRead': ['{root}/write/secret/open']}, 'cat {root}/write/secret/open/file')
fs_case('denyRead exact allowRead', {'denyRead': ['{root}/write/blocked'], 'allowRead': ['{root}/write/blocked']}, 'cat {root}/write/blocked')
fs_case('denyRead wins same allowWrite', {'denyRead': ['{root}/write/secret'], 'allowWrite': ['{root}/write/secret']}, 'test ! -e {root}/write/secret/hidden')
fs_case('denyRead root reopen runtime', {'denyRead': ['/'], 'allowRead': ['/usr', '/bin', '/lib', '/lib64', '/etc', '{root}']}, 'echo root-ok')
fs_case('mandatory hooks', {}, 'echo no > .git/hooks/pre-commit', False, True)
fs_case('mandatory git config', {}, 'echo no > .git/config', False, True)
fs_case('allowGitConfig', {'allowGitConfig': True}, 'echo ok > .git/config', True, True)
fs_case('mandatory bashrc', {}, 'echo no > .bashrc', False, True)
fs_case('mandatory mcp', {}, 'echo no > .mcp.json', False, True)
fs_case('mandatory vscode', {}, 'echo no > .vscode/new', False, True)
fs_case('mandatory commands', {}, 'echo no > .claude/commands/new', False, True)
fs_case('nested config', {}, 'echo no > sub/.git/config', False, True)
fs_case('nested missing hooks', {}, 'mkdir -p sub/.git/hooks && echo no > sub/.git/hooks/new', False, True)
fs_case('symlink write escape', {}, 'echo no > {root}/write/link/file', False)
fs_case('explicit symlink allow dropped', {'allowWrite': ['{root}/write/link']}, 'echo no > {root}/write/link/file', False)
fs_case('literal glob dir', {'allowWrite': [{'path': '{root}/write/literal[*]', 'literal': True}]}, "echo ok > {root}/write/'literal[*]'/new")
fs_case('spelled glob dir', {'allowWrite': ['{root}/write/literal[*]']}, "echo ok > {root}/write/'literal[*]'/new")
fs_case('default dev paths', {}, 'echo dev-ok > /dev/stdout; echo err-ok > /dev/stderr; echo null > /dev/null')
fs_case('default convenience', {}, 'echo ok > {root}/home/.npm/_logs/new')
fs_case('disabled fs', {'disabled': True, 'denyWrite': ['{root}/outside']}, 'echo ok > {root}/outside/file')
fs_case('missing allow dropped', {'allowWrite': ['{root}/missing']}, 'mkdir {root}/missing', False)
fs_case('missing deny stub', {'denyWrite': ['{root}/write/absent']}, 'echo no > {root}/write/absent', False)
fs_case('missing deny ancestor stub', {'denyWrite': ['{root}/write/absent/deep']}, 'mkdir -p {root}/write/absent/deep', False)
fs_case('ancestor pinned', {'denyWrite': ['{root}/write/parent/deny/file']}, 'mv {root}/write/parent {root}/write/moved', False)
fs_case('command exit status', {}, 'exit 23', False)
fs_case('root writable deny', {'allowWrite': ['/'], 'denyWrite': ['{root}/write/blocked']}, 'echo no > {root}/write/blocked', False)
fs_case('root writable ancestor pinned', {'allowWrite': ['/'], 'denyWrite': ['{root}/write/parent/deny/file']}, 'mv {root}/write/parent {root}/write/moved', False)
fs_case('denyWrite preserves denyRead', {'denyRead': ['{root}/write/secret'], 'denyWrite': ['{root}/write']}, 'test ! -e {root}/write/secret/hidden')
fs_case('denyWrite preserves allowRead', {'denyRead': ['{root}/write/secret'], 'allowRead': ['{root}/write/secret/open'], 'denyWrite': ['{root}/write']}, 'cat {root}/write/secret/open/file')
fs_case('convenience deny removal', {'denyRead': ['{root}/home/.npm']}, 'test ! -e {root}/home/.npm/_logs')
fs_case('denyWrite inside read tmpfs', {'denyRead': ['{root}/write/secret'], 'denyWrite': ['{root}/write/secret/open']}, 'echo no > {root}/write/secret/open/new', False)
fs_case('allowRead carveout readonly', {'denyRead': ['{root}/write/secret'], 'allowRead': ['{root}/write/secret/open']}, 'echo no > {root}/write/secret/open/file', False)

fs_case('denyWrite file readable', {'denyWrite': ['{root}/write/blocked']}, 'cat {root}/write/blocked')
fs_case('mandatory bashrc readable', {}, 'cat .bashrc', True, True)
fs_case('mandatory git status readable', {'allowWrite': ['{root}/repo']}, 'cd {root}/repo && cat .git/config && git status --porcelain && cat .bashrc && ! (echo no > .bashrc) && ! (echo no > .git/config) && ! (echo no > .git/hooks/new)')
fs_case('missing deny regular readable', {'denyWrite': ['{root}/write/absent']}, "test -f {root}/write/absent && test ! -c {root}/write/absent && test -z \"$(cat {root}/write/absent)\" && stat -c '%a:%u:%g' {root}/write/absent")
RESULTS[-1].update(severity='P3', reason='按修复要求改为 0666/current uid 的普通空文件；TS 此版本仍使用 nodev 字符设备，读取失败。')
fs_case('denyRead glob fail closed', {'denyRead': ['**/.env']}, 'cat {root}/write/.env')
RESULTS[-1].update(severity='P3', reason='保留 fail-closed：未实现完整运行期 glob 展开，不静默漏掉 deny。')
fs_case('denyWrite glob fail closed', {'denyWrite': ['**/*.tmp']}, 'echo no > {root}/write/new.tmp')
RESULTS[-1].update(severity='P3', reason='保留 fail-closed；TS 对新建 glob 文件本身存在缺口。')
fs_case('denyRead symlink name fail closed', {'denyRead': ['{root}/write/read-link']}, 'cat {root}/write/read-link/hidden')
RESULTS[-1].update(severity='P3', reason='保留 writable symlink 名称的启动前拒绝，未移植 nameLocation。')

# 依赖缺失与 TS 逐字比较（包括 stderr）。
with tempfile.TemporaryDirectory(prefix='srt-5a-deps-') as t:
    root = Path(t)
    (root / 'home').mkdir()
    for missing in ['bwrap', 'socat', 'rg']:
        search = root / missing
        search.mkdir()
        for name in ['bwrap', 'socat', 'rg', 'bash']:
            if name != missing:
                (search / name).symlink_to(shutil.which(name))
        cfg = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}
        result = run([RS], root, cfg, 'echo SHOULD-NOT-RUN', {'PATH': str(search)})
        oracle = run(TS, root, cfg, 'echo SHOULD-NOT-RUN', {'PATH': str(search)})
        record('dependency missing ' + missing, result, oracle, False)
    for key, label in [('bwrapPath', 'bubblewrap (bwrap)'), ('socatPath', 'socat')]:
        cfg = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}, key: str(root / 'missing')}
        result = run([RS], root, cfg, 'echo SHOULD-NOT-RUN')
        oracle = run(TS, root, cfg, 'echo SHOULD-NOT-RUN')
        record('explicit dependency ' + key, result, oracle, False)
    old_bwrap = root / 'bwrap-old'
    old_bwrap.write_text('#!/bin/sh\nif [ "$1" = --version ]; then echo "bubblewrap 0.4.0"; else exec /usr/bin/bwrap "$@"; fi\n')
    old_bwrap.chmod(0o755)
    cfg = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}, 'bwrapPath': str(old_bwrap)}
    result = run([RS], root, cfg, 'echo old-version-ok')
    record('bwrap old version silent', result, run(TS, root, cfg, 'echo old-version-ok'))
    debug = run([RS], root, cfg, 'echo debug-ok', {'SRT_DEBUG': '1'})
    # Phase 5b 已解析内置 seccomp helper，不再产生 seccomp not available；旧 bwrap 警告只在 debug 输出。
    okay = debug['code'] == 0 and debug['stdout'] == 'debug-ok\n' and f'bubblewrap 0.4.0 at {old_bwrap} is older than 0.5.0' in debug['stderr'] and 'seccomp not available' not in debug['stderr']
    record('bwrap warnings debug only', dict(code=0 if okay else 1, stdout=debug['stdout'], stderr=debug['stderr']))
    RESULTS[-1]['reason'] = 'Phase 5b 内置 seccomp helper 已解析，不再输出 seccomp not available；旧 bwrap 版本警告仅在 debug 输出。'

# uid 0 缺 CAP_SETFCAP：模拟 exec 后 bounding/inheritable 集均无该能力。
with tempfile.TemporaryDirectory(prefix='srt-5a-cap-') as t:
    root = Path(t)
    (root / 'home').mkdir()
    cfg = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}
    result = run(['/usr/bin/setpriv', '--bounding-set=-setfcap', '--inh-caps=-setfcap', RS], root, cfg, 'echo SHOULD-NOT-RUN')
    record('uid0 no CAP_SETFCAP', dict(code=0 if result['code'] == 1 and 'running as uid 0 without CAP_SETFCAP' in result['stderr'] and not result['stdout'] else 1, stdout='', stderr=result['stderr']))

# Phase 5b 起 seccomp 已支持；decider 仍未实现，必须确定性拒绝。
with tempfile.TemporaryDirectory(prefix='srt-5a-unsupported-') as t:
    root = Path(t)
    (root / 'home').mkdir()
    base = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}
    allowed = run([RS], root, base | {'seccomp': {}}, 'echo SHOULD-NOT-RUN')
    filtered = run([RS], root, base | {'seccomp': {}}, "python3 -c 'import socket; socket.socket(socket.AF_UNIX)'")
    okay = allowed['code'] == 0 and allowed['stdout'] == 'SHOULD-NOT-RUN\n' and allowed['stderr'] == '' and filtered['code'] != 0 and 'PermissionError: [Errno 1] Operation not permitted' in filtered['stderr']
    record('seccomp supported and filtering', dict(code=0 if okay else 1, stdout=allowed['stdout'], stderr=filtered['stderr']))
    RESULTS[-1]['reason'] = 'Phase 5b 已实现 seccomp:{}：命令放行，AF_UNIX 仍被 EPERM 过滤，不再期待拒绝配置。'
    for extra in [{'decider': {}}, {'seccomp': {}, 'decider': {}}]:
        cfg = base | extra
        result = run([RS], root, cfg, 'echo SHOULD-NOT-RUN')
        wanted = 'Error: Unsupported configuration keys in this build: decider. Refusing to run without the requested configuration.\n'
        okay = result['code'] == 1 and result['stdout'] == '' and result['stderr'] == wanted
        label = 'unsupported decider' if len(extra) == 1 else 'unsupported decider, seccomp accepted'
        record(label, dict(code=0 if okay else 1, stdout='', stderr=result['stderr']))
        RESULTS[-1]['oracle'] = run(TS, root, cfg, 'echo SHOULD-NOT-RUN')
        RESULTS[-1]['reason'] = 'TS 忽略未知键；Rust 只拒绝未实现的 decider，seccomp 已支持且不列入拒绝键。'

# 网络全部使用容器本机 upstream；明确清空 NO_PROXY 以强制经沙箱代理。
import http.server
import threading

class Upstream(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'upstream-ok')
    def log_message(self, *args):
        pass

server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
threading.Thread(target=server.serve_forever, daemon=True).start()
port = server.server_port
for name, allowed, command, expected in [
    ('proxy allow curl', [f'127.0.0.1:{port}'], f'NO_PROXY= no_proxy= curl -fsS --max-time 3 http://127.0.0.1:{port}/', True),
    ('proxy deny curl', [], f'NO_PROXY= no_proxy= curl -fsS --max-time 3 http://127.0.0.1:{port}/', False),
    ('direct blocked', [f'127.0.0.1:{port}'], f'curl --noproxy "*" -fsS --max-time 1 http://127.0.0.1:{port}/', False),
    ('socks curl', [f'127.0.0.1:{port}'], f'NO_PROXY= no_proxy= curl --proxy "socks5h://$(printf %s "${{HTTP_PROXY#http://}}" | sed s/:3128/:1080/)" -fsS --max-time 3 http://127.0.0.1:{port}/', True),
    ('proxy env', [], 'test "${HTTP_PROXY##*@}" = localhost:3128 && test "$SANDBOX_RUNTIME" = 1 && test -n "$CLAUDE_CODE_HOST_HTTP_PROXY_PORT" && test -z "${SRT_ALLOW_NESTED_USERNS:-}"', True),
]:
    pair = []
    for cli in [[RS], TS]:
        with tempfile.TemporaryDirectory(prefix='srt-5a-net-') as t:
            root = Path(t)
            (root / 'home').mkdir()
            cfg = {'network': {'allowedDomains': allowed, 'deniedDomains': [], 'allowAllUnixSockets': True}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}
            pair.append(run(cli, root, cfg, command))
    record(name, pair[0], pair[1], expected)
server.shutdown()

# 外部两个不同代理端口：本地策略代理不启动，仍通过桥转发。
external_http = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
external_socks = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Upstream)
for external in [external_http, external_socks]:
    threading.Thread(target=external.serve_forever, daemon=True).start()
pair = []
for cli in [[RS], TS]:
    with tempfile.TemporaryDirectory(prefix='srt-5a-external-') as t:
        root = Path(t)
        (root / 'home').mkdir()
        cfg = {'network': {'allowedDomains': [], 'deniedDomains': [], 'httpProxyPort': external_http.server_port, 'socksProxyPort': external_socks.server_port}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}
        pair.append(run(cli, root, cfg, 'NO_PROXY= no_proxy= curl -fsS --max-time 3 http://example.invalid/'))
record('external distinct proxy ports', pair[0], pair[1])
external_http.shutdown()
external_socks.shutdown()

# wrapper 仅记录 mount 参数和 env 名称；绝不记录 env 值或代理 token。
with tempfile.TemporaryDirectory(prefix='srt-5a-argv-') as t:
    root = Path(t)
    fixture(root)
    wrapper = root / 'bwrap-wrapper'
    capture = root / 'capture.json'
    wrapper.write_text('''#!/usr/bin/python3
import json, os, sys
args = sys.argv[1:]
if '--version' not in args and '--help' not in args:
    mounts, flags = [], []
    i = 0
    while i < len(args) and args[i] != '--':
        flag = args[i]
        if flag in ('--bind', '--ro-bind'):
            mounts.append(args[i:i+3]); i += 3
        elif flag in ('--tmpfs', '--dev', '--proc', '--remount-ro'):
            mounts.append(args[i:i+2]); i += 2
        elif flag == '--setenv':
            flags.append([flag, args[i+1]]); i += 3
        elif flag in ('--unsetenv', '--cap-drop', '--cap-add'):
            flags.append(args[i:i+2]); i += 2
        else:
            flags.append([flag]); i += 1
    with open(os.environ['SRT_5A_CAPTURE'], 'w') as f:
        json.dump({'mounts': mounts, 'flags': flags}, f)
os.execv('/usr/bin/bwrap', ['/usr/bin/bwrap'] + args)
''')
    wrapper.chmod(0o755)
    cfg = {'network': {'allowedDomains': [], 'deniedDomains': [], 'allowAllUnixSockets': True}, 'filesystem': {'denyRead': [str(root / 'write/secret')], 'allowRead': [str(root / 'write/secret/open')], 'allowWrite': [str(root / 'write')], 'denyWrite': [str(root / 'write/blocked')]}, 'bwrapPath': str(wrapper)}
    plans = []
    for cli in [[RS], TS]:
        result = run(cli, root, cfg, 'echo argv-ok', {'SRT_5A_CAPTURE': str(capture)})
        plan = json.loads(capture.read_text())
        plan['run_code'] = result['code']
        def normalize(value):
            if value.startswith(('/tmp/srt-bridge-', '/tmp/claude-http-', '/tmp/claude-socks-')):
                return '$SOCKET'
            return value.replace(str(root), '$ROOT')
        plan['mounts'] = [[normalize(v) for v in mount] for mount in plan['mounts']]
        plans.append(plan)
    wanted = [['--ro-bind', '/', '/'], ['--tmpfs', '$ROOT/write/secret'], ['--dev', '/dev'], ['--proc', '/proc']]
    # 文件写拒绝必须保留自身源，而不是用字符设备替换可读内容。
    wanted.append(['--ro-bind', '$ROOT/write/blocked', '$ROOT/write/blocked'])
    okay = all(plan['run_code'] == 0 and all(m in plan['mounts'] for m in wanted) and any(m[0] == '--ro-bind' and m[-1] == '$ROOT/write/blocked' for m in plan['mounts']) for plan in plans)
    record('TS argv mount semantics', dict(code=0 if okay else 1, stdout='', stderr=''))
    RESULTS[-1]['plans'] = {'rs': plans[0], 'ts': plans[1]}

def process_snapshot():
    found = set()
    for p in Path('/proc').iterdir():
        if p.name.isdigit():
            try:
                if (p / 'comm').read_text().strip() in ('socat', 'bwrap'):
                    found.add(p.name)
            except OSError:
                pass
    return found


# 普通退出与 SIGTERM：缺失 deny 挂载点和本次 socket/bridge 目录必须全部消失。
for signalled in [False, True]:
    with tempfile.TemporaryDirectory(prefix='srt-5a-cleanup-') as t:
        root = Path(t)
        (root / 'home').mkdir()
        cfg = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [str(root)], 'denyWrite': [str(root / 'absent/deep')]}}
        before_processes = process_snapshot()
        before = {str(p) for pattern in ['srt-bridge-*', 'srt-empty-*', 'srt-proxy-*'] for p in Path('/tmp').glob(pattern)}
        if signalled:
            settings = root / 'settings.json'
            settings.write_text(json.dumps(cfg))
            process = subprocess.Popen([RS, '-s', str(settings), '-c', 'echo READY; sleep 30'], cwd=root, env=ENV | {'HOME': str(root / 'home')}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            ready = process.stdout.readline()
            process.send_signal(signal.SIGTERM)
            _, stderr = process.communicate(timeout=5)
            result = {'code': process.returncode, 'stdout': ready, 'stderr': stderr}
        else:
            result = run([RS], root, cfg, 'echo READY')
        time.sleep(.1)
        after = {str(p) for pattern in ['srt-bridge-*', 'srt-empty-*', 'srt-proxy-*'] for p in Path('/tmp').glob(pattern)}
        ok = result['code'] == 0 and 'READY' in result['stdout'] and not (root / 'absent').exists() and after <= before and process_snapshot() <= before_processes
        record('cleanup signal' if signalled else 'cleanup exit', dict(code=0 if ok else 1, stdout='', stderr=result['stderr']))

# SIGINT 差异实测：Node/Bun 等待 DONE，Rust 有意中断整个进程组。
node_cli = REPO / 'dist/cli.js'
if not node_cli.exists():
    subprocess.run([str(REPO / 'node_modules/.bin/tsc')], cwd=REPO, check=True)
signal_results = []
for label, cli in [('Rust', [RS]), ('Bun', TS), ('Node', [shutil.which('node'), str(node_cli)])]:
    with tempfile.TemporaryDirectory(prefix='srt-5a-sigint-') as t:
        root = Path(t)
        (root / 'home').mkdir()
        cfg = {'network': {'allowedDomains': [], 'deniedDomains': []}, 'filesystem': {'denyRead': [], 'allowWrite': [str(root)], 'denyWrite': []}}
        settings = root / 'settings.json'
        settings.write_text(json.dumps(cfg))
        before_processes = process_snapshot()
        before_temps = {str(p) for pattern in ['srt-bridge-*', 'srt-empty-*', 'claude-http-*', 'claude-socks-*'] for p in Path('/tmp').glob(pattern)}
        process = subprocess.Popen(cli + ['-s', str(settings), '-c', 'echo READY; sleep 3; echo DONE'], cwd=root, env=ENV | {'HOME': str(root / 'home')}, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, start_new_session=True)
        ready = process.stdout.readline()
        start = time.monotonic()
        process.send_signal(signal.SIGINT)
        stdout, stderr = process.communicate(timeout=12)
        elapsed = time.monotonic() - start
        after_temps = {str(p) for pattern in ['srt-bridge-*', 'srt-empty-*', 'claude-http-*', 'claude-socks-*'] for p in Path('/tmp').glob(pattern)}
        result = dict(code=process.returncode, stdout=ready + stdout, stderr=stderr, tree=snapshot(root))
        cleanup_ok = after_temps <= before_temps and process_snapshot() <= before_processes
        okay = result['code'] == 0 and not stderr
        if label == 'Rust':
            okay = okay and cleanup_ok and result['stdout'] == 'READY\n' and elapsed < 2.5
        else:
            okay = okay and result['stdout'] == 'READY\nDONE\n' and elapsed >= 2.5
        record('SIGINT ' + label + ' contract', dict(code=0 if okay else 1, stdout='', stderr=stderr))
        RESULTS[-1].update(observed=result, elapsed=elapsed, cleanup_ok=cleanup_ok)
        signal_results.append(result)
record('SIGINT TS/Rust known difference', signal_results[0], signal_results[1])
RESULTS[-1].update(severity='P3', reason='安全性例外：Rust 向整个进程组转发 SIGINT，并保留 2 秒强杀，避免后代继续执行；Node/Bun 只转发到包装 child。', node=signal_results[2])

out = Path(os.environ.get('SRT_5A_RESULTS', '/work/phase5a-e2e.json'))
out.write_text(json.dumps({'cases': len(RESULTS), 'PASS': sum(x['status'] == 'PASS' for x in RESULTS), 'DIFF': sum(x['status'] == 'DIFF' for x in RESULTS), 'results': RESULTS}, indent=2))
for result in RESULTS:
    print(result['status'], result['name'])
    if result['status'] == 'DIFF':
        print(json.dumps({key: value for key, value in result.items() if key not in ('rs', 'ts', 'node')}, indent=2))
print('TOTAL', len(RESULTS), 'PASS', sum(x['status'] == 'PASS' for x in RESULTS), 'DIFF', sum(x['status'] == 'DIFF' for x in RESULTS))
# 有 DIFF 的部分交付不冒充完整验收通过。
raise SystemExit(1 if any(x['status'] == 'DIFF' for x in RESULTS) else 0)
