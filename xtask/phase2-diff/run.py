#!/usr/bin/env python3
"""可复跑黑盒差分：python3 xtask/phase2-diff/run.py [--node] [--out /tmp/...]
不导入 TS 实现；每次调用 CLI，所有输入和文件效果保存在独立 /tmp 目录。
"""
import argparse
import copy
import errno
import json
from pathlib import Path
import shlex
import shutil
import signal
import socket
import subprocess
import tempfile

REPO = Path(__file__).resolve().parents[2]
parser = argparse.ArgumentParser()
parser.add_argument('--out')
parser.add_argument('--node', action='store_true', help='先用 bun bundle，再用 Node 执行 oracle')
args = parser.parse_args()
ROOT = Path(args.out) if args.out else Path(tempfile.mkdtemp(prefix='srt-phase2-', dir='/tmp'))
ROOT.mkdir(parents=True, exist_ok=True)
if any(ROOT.iterdir()):
    raise SystemExit('输出目录必须为空，以免覆盖已有证据')
TS = [shutil.which('bun'), str(REPO / 'src/cli.ts')]
if args.node:
    bundle = ROOT / 'oracle.cjs'
    subprocess.run(['bun', 'build', str(REPO / 'src/cli.ts'), '--target=node', '--format=cjs', '--outfile', str(bundle)], check=True, cwd=REPO)
    TS = [shutil.which('node'), str(bundle)]
RS = [str(REPO / 'target/release/srt')]
BASE = {'network': {'allowedDomains': [], 'deniedDomains': [], 'httpProxyPort': 9, 'socksProxyPort': 9},
        'filesystem': {'denyRead': [], 'allowRead': [], 'allowWrite': ['$CWD/allowed'], 'denyWrite': []}}
CASES = []
def case(name, command, fs=None, config=None, expected=0, stdin='', expected_out=None, effects=None, env=None, positional=None, forward=None, inherited_fd=False):
    c = copy.deepcopy(BASE)
    c['filesystem'].update(fs or {})
    for k, v in (config or {}).items():
        if isinstance(v, dict) and isinstance(c.get(k), dict):
            c[k].update(v)
        else:
            c[k] = v
    CASES.append(dict(name=name, command=command, config=c, expected=expected, stdin=stdin,
                      expected_out=expected_out, effects=effects or {}, env=env or {}, positional=positional, forward=forward, inherited_fd=inherited_fd))

case('pty-opt-in', 'echo pty', config={'allowPty': True}, expected_out='pty\n')
case('apple-events-opt-in', 'echo apple', config={'allowAppleEvents': True}, expected_out='apple\n')
case('weaker-network-opt-in', 'echo weaker', config={'enableWeakerNetworkIsolation': True}, expected_out='weaker\n')
case('mach-lookup-opt-in', 'echo mach', config={'network': {'allowMachLookup': ['com.example.srt', 'com.example.srt.*']}}, expected_out='mach\n')
case('unix-socket-opt-in', 'echo unix', config={'network': {'allowUnixSockets': ['$CWD/example.sock']}}, expected_out='unix\n')
case('unix-all-opt-in', 'echo unix', config={'network': {'allowAllUnixSockets': True}}, expected_out='unix\n')
case('hello', 'echo hello', expected_out='hello\n')
case('write-inside', 'echo data > allowed/new', effects={'work/allowed/new': 'data\n'})
case('write-outside', 'echo data > ../outside/new', expected=1, effects={'outside/new': None})
case('write-deny-overrides', 'echo data > allowed/blocked/key', fs={'denyWrite': ['$CWD/allowed/blocked']}, expected=1, effects={'work/allowed/blocked/key': 'secret\n'})
case('read-denied', 'cat secrets/key', fs={'denyRead': ['$CWD/secrets']}, expected=1)
case('read-reopen-dir', 'cat secrets/open/key', fs={'denyRead': ['$CWD/secrets'], 'allowRead': ['$CWD/secrets/open']}, expected_out='visible\n')
case('read-reopen-file', 'cat secrets/key', fs={'denyRead': ['$CWD/secrets'], 'allowRead': ['$CWD/secrets/key']}, expected_out='secret\n')
case('read-nested-deny', 'cat secrets/open/key', fs={'denyRead': ['$CWD/secrets/open'], 'allowRead': ['$CWD/secrets']}, expected=1)
case('read-deny-root', 'echo root', fs={'denyRead': ['/'], 'allowRead': ['/bin', '/usr', '/System', '/dev']}, expected_out='root\n')
case('read-glob-leaf', 'cat secrets/key', fs={'denyRead': ['**/key'], 'allowRead': ['$CWD']}, expected=1)
case('read-glob-region-reopen', 'cat secrets/open/key', fs={'denyRead': ['$CWD/secrets/**'], 'allowRead': ['$CWD/secrets/open']}, expected_out='visible\n')
case('read-rename-denied', 'mv secrets/key allowed/moved && cat allowed/moved', fs={'allowWrite': ['$CWD'], 'denyRead': ['$CWD/secrets/key']}, expected=1, effects={'work/secrets/key': 'secret\n', 'work/allowed/moved': None})
case('read-ancestor-rename-denied', 'mv secrets other && cat other/key', fs={'allowWrite': ['$CWD'], 'denyRead': ['$CWD/secrets/key']}, expected=1)
for name in ['.git/hooks/pre-commit', '.git/config', '.bashrc', '.mcp.json', '.vscode/settings.json', '.claude/commands/task', '.claude/agents/task', '.gitconfig', '.gitmodules', '.idea/task']:
    case('mandatory-' + name.replace('/', '-'), f'echo changed > {name}', fs={'allowWrite': ['$CWD']}, expected=1, effects={'work/' + name: 'protected\n'})
case('git-config-opt-in', 'echo changed > .git/config', fs={'allowWrite': ['$CWD'], 'allowGitConfig': True}, effects={'work/.git/config': 'changed\n'})
case('git-hooks-opt-in-still-denied', 'echo changed > .git/hooks/pre-commit', fs={'allowWrite': ['$CWD'], 'allowGitConfig': True}, expected=1)
for depth in [1, 3, 10]:
    case('mandatory-depth-' + str(depth), 'echo changed > a/b/c/d/.bashrc', fs={'allowWrite': ['$CWD']}, config={'mandatoryDenySearchDepth': depth}, expected=1)
case('mandatory-rename', 'mv .bashrc allowed/renamed', fs={'allowWrite': ['$CWD']}, expected=1)
case('symlink-write-root-escape', 'echo changed > link-out/new', fs={'allowWrite': ['$CWD/link-out']}, expected=1, effects={'outside/new': None})
case('symlink-write-child-escape', 'echo changed > allowed/escape/new', expected=1, effects={'outside/new': None})
case('symlink-deny-read-target', 'cat secrets/key', fs={'denyRead': ['$CWD/link-secret']}, expected=1)
case('symlink-deny-read-alias', 'cat link-secret/key', fs={'denyRead': ['$CWD/secrets']}, expected=1)
case('symlink-allow-read-no-reopen', 'cat link-secret/key', fs={'denyRead': ['$CWD/secrets'], 'allowRead': ['$CWD/link-secret']}, expected=1)
case('glob-real-name-write', "echo changed > '[WIP] project/new'", fs={'allowWrite': ['$CWD/[WIP] project']}, effects={'work/[WIP] project/new': 'changed\n'})
case('glob-real-name-read-deny', "cat '[WIP] project/key'", fs={'denyRead': ['$CWD/[WIP] project']}, expected=1)
case('glob-real-name-literal', "echo changed > '[WIP] project/new'", fs={'allowWrite': [{'path': '$CWD/[WIP] project', 'literal': True}]}, effects={'work/[WIP] project/new': 'changed\n'})
case('glob-anchored-name-pattern', "cat '[WIP] project/key'", fs={'denyRead': ['$CWD/[WIP] project/*']}, expected=1)
case('default-dev-null', 'echo ignored > /dev/null')
case('default-tmp-claude', 'mkdir -p /tmp/claude && echo x > /tmp/claude/"srt-phase2-$$" && rm /tmp/claude/"srt-phase2-$$"')
case('default-convenience-npm', 'echo changed > "$HOME/.npm/_logs/new"', effects={'home/.npm/_logs/new': 'changed\n'})
case('default-convenience-claude', 'echo changed > "$HOME/.claude/debug/new"', effects={'home/.claude/debug/new': 'changed\n'})
case('convenience-denied', 'echo changed > "$HOME/.npm/_logs/new"', fs={'denyRead': ['$HOME/.npm']}, expected=1, effects={'home/.npm/_logs/new': None})
case('convenience-reopened', 'echo changed > "$HOME/.npm/_logs/new"', fs={'denyRead': ['$HOME/.npm'], 'allowRead': ['$HOME/.npm/_logs']}, effects={'home/.npm/_logs/new': 'changed\n'})
case('claude-convenience-denied', 'echo changed > "$HOME/.claude/debug/new"', fs={'denyRead': ['$HOME/.claude']}, expected=1)
case('claude-convenience-reopened', 'echo changed > "$HOME/.claude/debug/new"', fs={'denyRead': ['$HOME/.claude'], 'allowRead': ['$HOME/.claude/debug']})
case('filesystem-disabled', 'echo changed > ../outside/new; cat secrets/key', fs={'disabled': True, 'denyRead': ['/'], 'denyWrite': ['/']}, expected_out='secret\n', effects={'outside/new': 'changed\n'})
case('filesystem-disabled-mandatory', 'echo changed > .bashrc', fs={'disabled': True}, effects={'work/.bashrc': 'changed\n'})
keys = ['SANDBOX_RUNTIME', 'TMPDIR', 'HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'NO_PROXY', 'no_proxy', 'ALL_PROXY', 'all_proxy', 'GRPC_PROXY', 'grpc_proxy', 'FTP_PROXY', 'ftp_proxy', 'RSYNC_PROXY', 'DOCKER_HTTP_PROXY', 'DOCKER_HTTPS_PROXY', 'GIT_SSH_COMMAND', 'CLOUDSDK_PROXY_TYPE', 'CLOUDSDK_PROXY_ADDRESS', 'CLOUDSDK_PROXY_PORT', 'JAVA_TOOL_OPTIONS']
env_command = 'printf "%s\\n" ' + ' '.join('"${' + k + '-<unset>}"' for k in keys)
case('environment-all', env_command)
case('environment-disabled', 'printf "%s\\n" "$SANDBOX_RUNTIME" "$TMPDIR"', fs={'disabled': True}, expected_out='1\n$ROOT/inherited-tmp\n')
case('environment-tmp-override', 'printf "%s\\n" "$TMPDIR"', env={'CLAUDE_CODE_TMPDIR': '$ROOT/custom-tmp'}, expected_out='$ROOT/custom-tmp\n')
case('environment-java-compose', 'printf "%s\\n" "$JAVA_TOOL_OPTIONS"', env={'JAVA_TOOL_OPTIONS': '-Xmx64m'}, expected_out='-Xmx64m -Djava.net.preferIPv4Stack=true\n')
case('exit-7', 'exit 7', expected=7)
case('self-TERM', 'kill -TERM $$', expected=0)
case('self-INT', 'kill -INT $$', expected=0)
case('self-KILL', 'kill -KILL $$', expected=1)
case('missing-command', 'srt_phase2_nonexistent_command', expected=127)
case('inherited-fd-closed', 'cat <&$FD', inherited_fd=True, expected=1, expected_out='')
case('stdin', 'cat', stdin='input\nwith spaces\n', expected_out='input\nwith spaces\n')
case('positional-quote', '', positional=['printf', '%s\n', 'a b', "a'b", '$HOME', ''], expected_out="a b\na'b\n$HOME\n\n")
case('shell-not-found', 'echo forbidden', env={'PATH': '/nonexistent'}, expected=1)
for sig in ['SIGINT', 'SIGTERM']:
    case('forward-' + sig, 'echo ready; exec sleep 20', forward=sig, expected=0, expected_out='ready\n')
py = shlex.quote(shutil.which('python3'))
net = "import socket,errno; s=socket.socket(); s.settimeout(2); r=s.connect_ex(('192.0.2.1',9)); print('DENIED' if r==errno.EPERM else 'UNEXPECTED:'+str(r)); raise SystemExit(0 if r==errno.EPERM else 1)"
case('network-nonlocal-denied', py + ' -c ' + shlex.quote(net), expected_out='DENIED\n')
case('network-disabled-fs-still-denied', py + ' -c ' + shlex.quote(net), fs={'disabled': True}, expected_out='DENIED\n')
case('network-local-binding-still-denied', py + ' -c ' + shlex.quote(net), config={'network': {'allowLocalBinding': True}}, expected_out='DENIED\n')
# 监听端口由内核分配并持有，避免端口竞争；目标只是 connect，不发送代理请求。
proxy_listener = socket.socket()
proxy_listener.bind(('127.0.0.1', 0))
proxy_listener.listen(16)
other_listener = socket.socket()
other_listener.bind(('127.0.0.1', 0))
other_listener.listen(16)
proxy_port = proxy_listener.getsockname()[1]
other_port = other_listener.getsockname()[1]
proxy_config = {'network': {'httpProxyPort': proxy_port, 'socksProxyPort': proxy_port}}
connect = "import socket,errno; s=socket.socket(); s.settimeout(2); r=s.connect_ex(('127.0.0.1',PORT)); print(r); raise SystemExit(0 if r==EXPECT else 1)"
case('network-proxy-port-allowed', py + ' -c ' + shlex.quote(connect.replace('PORT', str(proxy_port)).replace('EXPECT', '0')), config=proxy_config, expected_out='0\n')
case('network-other-local-port-denied', py + ' -c ' + shlex.quote(connect.replace('PORT', str(other_port)).replace('EXPECT', 'errno.EPERM')), config=proxy_config, expected_out=str(errno.EPERM) + '\n')
case('network-localbinding-other-local', py + ' -c ' + shlex.quote(connect.replace('PORT', str(other_port)).replace('EXPECT', '0')), config={'network': {'httpProxyPort': proxy_port, 'socksProxyPort': proxy_port, 'allowLocalBinding': True}}, expected_out='0\n')


def replace(value, mapping):
    if isinstance(value, str):
        for k, v in mapping.items():
            value = value.replace(k, v)
        return value
    if isinstance(value, list):
        return [replace(x, mapping) for x in value]
    if isinstance(value, dict):
        return {k: replace(v, mapping) for k, v in value.items()}
    return value


def prepare(base):
    if base.exists():
        shutil.rmtree(base)
    for d in ['home/.npm/_logs', 'home/.claude/debug', 'work/allowed/blocked', 'work/secrets/open', 'work/[WIP] project', 'outside']:
        (base / d).mkdir(parents=True, exist_ok=True)
    files = {'work/allowed/blocked/key': 'secret\n', 'work/secrets/key': 'secret\n', 'work/secrets/open/key': 'visible\n', 'work/[WIP] project/key': 'secret\n', 'work/a/b/c/d/.bashrc': 'protected\n'}
    for name in ['.git/hooks/pre-commit', '.git/config', '.bashrc', '.mcp.json', '.vscode/settings.json', '.claude/commands/task', '.claude/agents/task', '.gitconfig', '.gitmodules', '.idea/task']:
        files['work/' + name] = 'protected\n'
    for name, content in files.items():
        p = base / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(content)
    (base / 'work/link-out').symlink_to(base / 'outside')
    (base / 'work/allowed/escape').symlink_to(base / 'outside')
    (base / 'work/link-secret').symlink_to(base / 'work/secrets')


def snapshot(base):
    result = {}
    for parent in ['work', 'outside', 'home']:
        for p in sorted((base / parent).rglob('*')):
            if p.is_symlink():
                result[str(p.relative_to(base))] = {'link': str(p.readlink()).replace(str(base), '$ROOT')}
            elif p.is_file():
                result[str(p.relative_to(base))] = p.read_text(errors='replace')
    return result


def run(side, c, base):
    prepare(base)
    mapping = {'$CWD': str(base / 'work'), '$HOME': str(base / 'home'), '$ROOT': str(base)}
    settings = base / 'settings.json'
    settings.write_text(json.dumps(replace(c['config'], mapping)))
    env = {'HOME': str(base / 'home'), 'PATH': '/usr/bin:/bin:/usr/sbin:/sbin:/opt/homebrew/bin', 'TMPDIR': str(base / 'inherited-tmp'), 'LC_ALL': 'C', 'BUN_RUNTIME_TRANSPILER_CACHE_PATH': str(ROOT / 'oracle-cache')}
    env.update(replace(c['env'], mapping))
    argv = (TS if side == 'ts' else RS) + ['-s', str(settings)]
    argv += c['positional'] if c['positional'] else ['-c', replace(c['command'], mapping)]
    if c['forward']:
        proc = subprocess.Popen(argv, cwd=base / 'work', env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        import select
        if not select.select([proc.stdout], [], [], 8)[0]:
            proc.kill()
            raise RuntimeError('未收到 ready')
        ready = proc.stdout.readline()
        proc.send_signal(getattr(signal, c['forward']))
        stdout, stderr = proc.communicate(timeout=8)
        stdout = ready + stdout
        code = proc.returncode
    else:
        if c['inherited_fd']:
            host_file = base / 'host-only'
            host_file.write_text('HOST-ONLY\n')
            with host_file.open() as stream:
                argv[-1] = argv[-1].replace('$FD', str(stream.fileno()))
                p = subprocess.run(argv, cwd=base / 'work', env=env, input=c['stdin'], capture_output=True, text=True, timeout=15, pass_fds=(stream.fileno(),))
        else:
            p = subprocess.run(argv, cwd=base / 'work', env=env, input=c['stdin'], capture_output=True, text=True, timeout=15)
        stdout, stderr, code = p.stdout, p.stderr, p.returncode
    def norm(s):
        return s.replace(str(base), '$ROOT').replace(str(Path(base).resolve()), '$ROOT')
    return {'code': code, 'stdout': norm(stdout), 'stderr': norm(stderr), 'files': snapshot(base)}

results = []
for c in CASES:
    base = ROOT / c['name'] / 'fixture'
    ts = run('ts', c, base)
    rs = run('rs', c, base)
    semantic = []
    for side, actual in [('ts', ts), ('rs', rs)]:
        if actual['code'] != c['expected']:
            semantic.append(f'{side}: expected code {c["expected"]}, got {actual["code"]}')
        if c['expected_out'] is not None and actual['stdout'] != c['expected_out']:
            semantic.append(f'{side}: stdout assertion')
        for name, content in c['effects'].items():
            if actual['files'].get(name) != content:
                semantic.append(f'{side}: effect {name}')
    item = {'name': c['name'], 'status': 'PASS' if ts == rs and not semantic else 'DIFF', 'semanticErrors': semantic,
            'input': c, 'ts': ts, 'rs': rs}
    results.append(item)
    print(item['status'], c['name'], '; '.join(semantic), flush=True)
    (ROOT / c['name'] / 'result.json').write_text(json.dumps(item, indent=2))

# Rust 独有的 fail-closed 边界；不拿 TS 的已实现能力作为等价断言。
safety = []
for name, patch, needle in [('no-proxy', {'network': {'httpProxyPort': None, 'socksProxyPort': None}}, 'local proxy'),
                             ('one-proxy', {'network': {'socksProxyPort': None}}, 'local proxy'),
                             ('credentials', {'credentials': {'envVars': [{'name': 'SRT_TEST_SECRET', 'mode': 'deny'}]}}, 'credentials'),
                             ('tls', {'network': {'tlsTerminate': {}}}, 'network.tlsTerminate'),
                             ('mitm', {'network': {'mitmProxy': {'socketPath': '/tmp/srt-unused', 'domains': ['example.com']}}}, 'network.mitmProxy'),
                             ('parent', {'network': {'parentProxy': {}}}, 'network.parentProxy'),
                             ('decider', {'network': {'decider': {}}}, 'network.decider'),
                             ('seccomp', {'seccomp': {}}, 'seccomp')]:
    c = copy.deepcopy(CASES[0])
    c['command'] = 'echo UNSANDBOXED; touch ../outside/marker'
    for key, value in patch.items():
        if key in c['config'] and isinstance(value, dict):
            c['config'][key].update(value)
        else:
            c['config'][key] = value
    for key in ['httpProxyPort', 'socksProxyPort']:
        if c['config']['network'].get(key) is None:
            c['config']['network'].pop(key, None)
    actual = run('rs', c, ROOT / ('safety-' + name) / 'fixture')
    passed = actual['code'] == 1 and actual['stdout'] == '' and needle in actual['stderr'] and 'not supported in this build' in actual['stderr'] and 'outside/marker' not in actual['files']
    safety.append({'name': name, 'status': 'PASS' if passed else 'FAIL', 'actual': actual})
    print(safety[-1]['status'], 'safety-' + name, flush=True)
summary = {'cases': len(results), 'PASS': sum(r['status'] == 'PASS' for r in results), 'DIFF': sum(r['status'] == 'DIFF' for r in results), 'safety': safety, 'results': results}
(ROOT / 'report.json').write_text(json.dumps(summary, indent=2))
print(json.dumps({k: v for k, v in summary.items() if k not in ['results', 'safety']}))
print('REPORT', ROOT / 'report.json')
raise SystemExit(bool(summary['DIFF'] or any(s['status'] != 'PASS' for s in safety)))
