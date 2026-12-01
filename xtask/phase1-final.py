"""用 Node bundle 记录 Phase 1 收口证据；临时文件仅位于 /tmp。"""
import argparse
import collections
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
parser = argparse.ArgumentParser()
parser.add_argument('--node-bundle', required=True)
parser.add_argument('--previous', default='/tmp/srt-verify-phase1-r2')
parser.add_argument('--output', default='/tmp/srt-phase1-final-results')
parser.add_argument('--save-golden', action='store_true')
parser.add_argument('--config-oracle', help='Node loadConfig 语料输出 JSON（可选）')
args = parser.parse_args()
OUT = Path(args.output)
OUT.mkdir(parents=True, exist_ok=True)
NODE = ['node', str(Path(args.node_bundle).resolve())]
RUST = [str(ROOT / 'target/release/srt')]
BASE = dict(network=dict(allowedDomains=[], deniedDomains=[]),
            filesystem=dict(denyRead=[], allowWrite=[], denyWrite=[]))


def capture(cmd, argv, env, cwd, setup=None, close=None, pass_fds=()):
    cmd = cmd + argv
    if setup:
        cmd = ['bash', '-c', setup + '; exec "$@"', '_'] + cmd
    if close == 'stderr':
        cmd = ['bash', '-c', 'exec 2>&-; exec "$@"', '_'] + cmd
    try:
        if close == 'stdout':
            r, w = os.pipe()
            os.close(r)
            try:
                p = subprocess.run(cmd, stdout=w, stderr=subprocess.PIPE, env=env,
                                   cwd=cwd, timeout=15, pass_fds=pass_fds)
                return dict(code=p.returncode, stdout='', stderr=p.stderr.decode(errors='replace'))
            finally:
                os.close(w)
        p = subprocess.run(cmd, capture_output=True, env=env, cwd=cwd,
                           timeout=15, pass_fds=pass_fds)
        return dict(code=p.returncode, stdout=p.stdout.decode(errors='replace'),
                    stderr=p.stderr.decode(errors='replace'))
    except subprocess.TimeoutExpired:
        return dict(code='TIMEOUT', stdout='', stderr='')


def pair(case):
    with tempfile.TemporaryDirectory(prefix='srt-final-', dir='/tmp') as d:
        env = dict(PATH=os.environ['PATH'], HOME=d, TMPDIR=d)
        env.update(case.get('env', {}))
        argv = [os.fsencode(a).replace(b'$NONUTF8', b'\xff') for a in case['argv']]
        if case.get('nonUtf8Home'):
            env['HOME'] = b'/tmp/srt-final-home-\xff'
        ts = capture(NODE, argv, env, d, case.get('setup'), case.get('close'))
        rs = capture(RUST, argv, env, d, case.get('setup'), case.get('close'))
        for result in (ts, rs):
            for key in ('stdout', 'stderr'):
                result[key] = result[key].replace(d, '$TMP')
        return dict(case, ts=ts, rust=rs, equal=ts == rs)


def record(name, rows):
    (OUT / (name + '.json')).write_text(json.dumps(rows, ensure_ascii=True, indent=2) + '\n')
    print(name, 'cases', len(rows), 'equal', sum(r['equal'] for r in rows),
          'DIFF', sum(not r['equal'] for r in rows), flush=True)
    for row in rows:
        if not row['equal']:
            print('DIFF', json.dumps(row, ensure_ascii=True), flush=True)


regressions = [
    ['proxy', '-s', '/x'], ['proxy', '--control-fd', '20'],
    ['proxy', '-c', 'echo', 'hi'], ['proxy', '-'], ['--', 'proxy'],
    ['--', 'proxy', '--version'], ['-x', '--', '--help'], ['-x', '--', '-h'],
    ['windows-install', '--version'], ['windows-install', '-h'],
    ['windows-install', '--control-fd', '2'], ['windows-uninstall', '--version'],
    ['windows-uninstall', '-h'], ['windows-uninstall', '--control-fd', '2'],
    ['windows-install', '-x'], ['windows-install', '--sublayer-guid'],
    ['--control-fd', '2147483648'], ['--control-fd', '4294967296'],
    ['--control-fd', '999999999999999999999999'],
    ['--control-fd', '1000000000000000000000'],
    ['--control-fd', '0002147483647'], ['--control-fd', '9' * 400],
]
regression_rows = [pair(dict(argv=a)) for a in regressions]
record('regressions', regression_rows)
if args.save_golden:
    assert all(r['equal'] for r in regression_rows)
    (ROOT / 'testdata/ts-golden/phase1-node-regressions.json').write_text(
        json.dumps([dict(argv=r['argv'], ts=r['ts']) for r in regression_rows], indent=2) + '\n')
edge_cases = [
    dict(name='non-utf8-argv-version', argv=['--version', '$NONUTF8']),
    dict(name='non-utf8-argv-settings', argv=['-s', '$NONUTF8']),
    dict(name='stdout-help-closed', argv=['--help'], close='stdout'),
    dict(name='stdout-version-closed', argv=['--version'], close='stdout'),
    dict(name='stderr-closed', argv=['-s', '/tmp/srt-final-missing'], close='stderr'),
    dict(name='directory-fd', argv=['--control-fd', '20'], setup='exec 20</tmp'),
    dict(name='closed-fd', argv=['--control-fd', '20'], setup='exec 20<&-'),
    dict(name='non-utf8-home', argv=['--control-fd', '20'], nonUtf8Home=True, env={'SRT_DEBUG': '1'}),
]
record('edges', [pair(c) for c in edge_cases])
for name in ('cli-cases', 'cli-fuzz-cases'):
    cases = json.loads((Path(args.previous) / (name + '.json')).read_text())
    record(name, [pair(c) for c in cases])

fd_rows = []
for case in json.loads((Path(args.previous) / 'fd-cases.json').read_text()):
    with tempfile.TemporaryDirectory(prefix='srt-final-fd-', dir='/tmp') as d:
        tmp = Path(d)
        (tmp / 'f').write_text('payload')
        (tmp / 'fw').write_text('')
        valid = tmp / 'valid.json'
        invalid = tmp / 'invalid.json'
        valid.write_text(json.dumps(BASE))
        bad = dict(BASE, network=dict(allowedDomains=[1], deniedDomains=[]))
        invalid.write_text(json.dumps(bad))
        r, w = socket.socketpair()
        try:
            env = dict(PATH=os.environ['PATH'], HOME=d, TMPDIR=d, TMPD=d,
                       VALID=str(valid), INVALID=str(invalid), SOCKFD=str(r.fileno()))
            env.update(case.get('env', {}))
            pass_fds = [r.fileno()] if 'SOCKFD' in case['setup'] else []
            ts = capture(NODE, case['argv'], env, d, case['setup'], pass_fds=pass_fds)
            # 每次 shell setup 都要新建 FIFO，不能把 Node 的夹具泄漏给 Rust。
            (tmp / 'fifo').unlink(missing_ok=True)
            rs = capture(RUST, case['argv'], env, d, case['setup'], pass_fds=pass_fds)
            fd_rows.append(dict(case, ts=ts, rust=rs, equal=ts == rs))
        finally:
            r.close()
            w.close()
record('control-fd', fd_rows)

with tempfile.TemporaryDirectory(prefix='srt-final-safe-', dir='/tmp') as d:
    path = Path(d)
    settings = path / 'valid.json'
    settings.write_text(json.dumps(BASE))
    marker = path / 'marker'
    r, w = os.pipe()
    os.write(w, b'hello-control')
    try:
        env = dict(PATH=os.environ['PATH'], HOME=d, TMPDIR=d)
        result = capture(RUST, ['-s', str(settings), '--control-fd', str(r), '-c',
                               'echo CHILD; touch marker'], env, d, pass_fds=[r])
        os.close(w)
        w = None
        leftover = os.read(r, 100)
        safe = (result == dict(code=1, stdout='', stderr='Error: sandbox execution is not available in this build\n')
                and not marker.exists() and leftover == b'hello-control')
        evidence = dict(result=result, markerExists=marker.exists(),
                        leftover=leftover.decode(), passed=safe)
        (OUT / 'fail-closed.json').write_text(json.dumps(evidence, indent=2) + '\n')
        print('fail-closed', json.dumps(evidence), flush=True)
        assert safe
    finally:
        os.close(r)
        if w is not None:
            os.close(w)

# 保留所有实际输出，分类只允许明确的已知边界，未知差异仍标记待修复。
summary = {}
if args.config_oracle:
    config_rows = []
    for case in json.loads(Path(args.config_oracle).read_text()):
        expected = dict(code=1, stdout='', stderr='Error: No command specified. Use -c <command> or provide command arguments.\n')
        if case['kind'] != 'ok':
            reason = (case['file'] + ' is empty. Delete it, or put a config in it.') if case['kind'] == 'empty' else case['reason']
            expected['stderr'] = ('Error: ' + reason + '\nRefusing to run with the built-in defaults, which would drop '
                                  "this file's rules (its denyRead, allowRead and credential entries included).\n")
        actual = capture(RUST, ['-s', case['file']], dict(PATH=os.environ['PATH'], HOME='/tmp/srt-final-no-home'), '/tmp')
        category = '已修复/精确一致'
        if actual != expected:
            if 'regular expression' in expected['stderr'] and 'regular expression' in actual['stderr']:
                category = '诊断归一化：V8/regress 正则'
            elif 'is not valid JSON:' in expected['stderr'] and 'is not valid JSON:' in actual['stderr']:
                category = '诊断归一化：JSON 语法'
            elif 'is not valid JSON:' in actual['stderr']:
                category = '声明延后：JSON 严格性'
            else:
                category = 'Node 契约差异：待修复'
        config_rows.append(dict(name=case['name'], ts=expected, rust=actual,
                                equal=expected == actual, category=category))
    record('config', config_rows)
    summary['config'] = dict(cases=len(config_rows), equal=sum(r['equal'] for r in config_rows),
                            categories=dict(collections.Counter(r['category'] for r in config_rows)))
for name in ('regressions', 'edges', 'cli-cases', 'cli-fuzz-cases', 'control-fd'):
    rows = json.loads((OUT / (name + '.json')).read_text())
    for row in rows:
        category = '已修复/精确一致'
        if not row['equal']:
            ts, rust = row['ts']['stderr'], row['rust']['stderr']
            if 'ENXIO:' in ts and 'EBADF:' in rust:
                category = '运行时归一化：Node/Bun 占用 fd 3'
            elif 'Windows sandbox management is not available' in rust:
                category = '声明延后：Windows 实际行为 Phase 6'
            elif 'execution is not available in this build' in rust:
                category = '声明延后：沙箱/代理执行'
            elif 'Initializing sandbox...' in ts:
                category = '声明延后：Phase 2 初始化'
            else:
                category = 'Node 契约差异：待修复'
        row['category'] = category
    record(name, rows)
    summary[name] = dict(cases=len(rows), equal=sum(r['equal'] for r in rows),
                         categories=dict(collections.Counter(r['category'] for r in rows)))
(OUT / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2) + '\n')
assert not any('Node 契约差异：待修复' in item['categories'] for item in summary.values()), summary
if args.save_golden:
    evidence = dict(oracle=dict(runtime='Node', version=subprocess.check_output(['node', '--version'], text=True).strip(),
                               bundle=args.node_bundle), summary=summary,
                    regressions=json.loads((OUT / 'regressions.json').read_text()),
                    edges=json.loads((OUT / 'edges.json').read_text()),
                    remainingDiffs={name: [r for r in json.loads((OUT / (name + '.json')).read_text()) if not r['equal']]
                                    for name in summary},
                    failClosed=json.loads((OUT / 'fail-closed.json').read_text()))
    (ROOT / 'testdata/ts-golden/phase1-final-evidence.json').write_text(
        json.dumps(evidence, ensure_ascii=True, indent=2) + '\n')
