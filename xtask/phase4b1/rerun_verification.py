"""只读复跑独立 Phase 4b1 harness；证据不保存凭证、代理 URL 或私钥。"""
import base64
import contextlib
import hashlib
import io
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import sys
import urllib.parse

ROOT = Path(__file__).resolve().parents[2]
BASE = Path('/tmp/srt-verify-phase4b1')
sys.path.insert(0, str(BASE))
import lib  # noqa: E402
from obs import dechunk, parse_client  # noqa: E402
from verify_sig import verify  # noqa: E402

RESULTS = []


def check(name, ts, rust, expected=None):
    passed = ts == rust and (expected is None or rust == expected)
    RESULTS.append({'case': name, 'result': 'PASS' if passed else 'FAIL', 'ts': ts, 'rust': rust})


def script(name):
    records = []
    original = lib.run

    def observe(impl, config, command, env_extra=None, *args, **kwargs):
        result = original(impl, config, command, env_extra, *args, **kwargs)
        records.append((impl, config, env_extra or {}, result))
        return result

    lib.run = observe
    try:
        with contextlib.redirect_stdout(io.StringIO()):
            return runpy.run_path(str(BASE / name), run_name='__main__'), records
    finally:
        lib.run = original


def status(result):
    return (parse_client(result['stdout']) or {}).get('status')


def header(result, key):
    return [v for up in result['upstream'] for k, v in up['headers'] if k.lower() == key]


def pair(name, records, predicate, expected=True):
    values = {impl: predicate(config, env, result) for impl, config, env, result in records}
    check(name, values['ts'], values['rust'], expected)


def main():
    # 保存哈希而非修改验证脚本；upstream 生命周期仅限本次验收。
    sources = list(BASE.glob('*.py')) + list(BASE.glob('*.mjs')) + list((BASE / 'rsattr/src').glob('*.rs'))
    before = {str(p.relative_to(BASE)): hashlib.sha256(p.read_bytes()).hexdigest() for p in sources}
    upstream = subprocess.Popen(
        ['python3', str(BASE / 'upstream.py'), str(BASE / 'up.jsonl')],
        stdout=subprocess.PIPE, text=True,
    )
    try:
        ready = upstream.stdout.readline().split()
        upstream.stdout.close()  # control.py 依赖首个可用 fd 为 3。
        assert ready[0] == 'READY'
        lib.HTTP_PORT, lib.HTTPS_PORT = map(int, ready[1:])

        _, records = script('run14.py')
        newline = records[6:9]
        for impl, _, _, result in newline:
            client = parse_client(result['stdout'])
            observation = {
                'status': client['status'], 'body': dechunk(client['body']),
                'proxy_error': client['headers'].get('x-proxy-error'),
                'upstream_requests': len(result['upstream']),
            }
            if impl == 'ts':
                ts = observation
            else:
                check('header.newline.' + impl, ts, observation,
                      {'status': 502, 'body': 'Bad Gateway', 'proxy_error': None, 'upstream_requests': 0})
        pair('sigv4.resign.independent_hmac', records[9:12], lambda _, env, r: status(r) == 200 and verify(
            r['upstream'][0], env['AWS_ACCESS_KEY_ID'], env['AWS_SECRET_ACCESS_KEY'], env['AWS_SESSION_TOKEN'],
        )['ok'])

        script('run15.py')
        command = 'echo ' + 'a' * 94 + '😀b; printenv HTTP_PROXY'
        values = {}
        for impl in ('ts', 'tsnode', 'rust'):
            result = lib.run(impl, json.loads((BASE / 'cfg_attr.json').read_text()), command)
            url = urllib.parse.urlsplit(result['stdout'].splitlines()[-1])
            user = urllib.parse.unquote(url.username)[4:]
            decoded = base64.b64decode(user).decode()
            values[impl] = {'chars': len(decoded), 'utf16_units': len(decoded.encode('utf-16-le')) // 2,
                            'replacement_end': decoded.endswith('\ufffd')}
        expected = {'chars': 100, 'utf16_units': 100, 'replacement_end': True}
        check('attribution.utf16.bun', values['ts'], values['rust'], expected)
        check('attribution.utf16.node', values['tsnode'], values['rust'], expected)

        env = lib.clean_env({'HTTPS_PORT': str(lib.HTTPS_PORT),
            'AWS_ACCESS_KEY_ID': 'fixture-access', 'AWS_SECRET_ACCESS_KEY': 'fixture-secret',
            'AWS_SESSION_TOKEN': 'fixture-session'})
        ts = subprocess.run(['bun', str(BASE / 'attrib3_ts.mjs')], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=60)
        assert ts.returncode == 0, 'TS attribution harness failed'
        rs = subprocess.run(['cargo', 'run', '--locked', '--quiet', '--manifest-path',
                             str(BASE / 'rsattr/Cargo.toml')], cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=120)
        assert rs.returncode == 0, 'Rust attribution harness failed'
        legacy_ts, rs = json.loads(ts.stdout.splitlines()[-1]), json.loads(rs.stdout.splitlines()[-1])
        assert json.loads(legacy_ts['first'])['status'] == 200
        ts = subprocess.run(['bun', str(ROOT / 'xtask/phase4b1/streaming_attribution.ts')],
                            cwd=ROOT, env=env, capture_output=True, text=True, timeout=60)
        assert ts.returncode == 0, 'wrapped TS attribution harness failed'
        ts = json.loads(ts.stdout.splitlines()[-1])
        check('sigv4.streaming.events', ts['events'], len(rs['events']), 0)
        check('sigv4.streaming.annotate', ts['annotate'], rs['annotate'], 'stderr')
        check('sigv4.streaming.status', ts['status'], json.loads(rs['status'])['status'], 403)

        _, records = script('run1.py')
        pair('env.mask_deny', records[4:6], lambda _, env, r:
             r['exit'] == 0 and env['SECRET_TOKEN'] not in r['stdout'] and 'OTHER_SECRET=' not in r['stdout'])
        pair('injectHosts.match', records[0:2], lambda _, env, r: header(r, 'x-token') == [env['SECRET_TOKEN']])
        pair('injectHosts.other', records[2:4], lambda _, env, r:
             len(header(r, 'x-token')) == 1 and env['SECRET_TOKEN'] not in header(r, 'x-token')[0])

        _, records = script('run2.py')
        pair('jwt.claims', records[0:2], lambda _, env, r: r['exit'] == 0 and status(r) == 200 and
             env['MY_JWT'] not in r['stdout'] and header(r, 'authorization') == ['Bearer {' + env['MY_JWT'] + '}'])
        _, records = script('run3.py')
        pair('sigv4.literal.resign', records[2:4], lambda _, env, r: status(r) == 200 and verify(
             r['upstream'][0], env['AWS_ACCESS_KEY_ID'], env['AWS_SECRET_ACCESS_KEY'], env['AWS_SESSION_TOKEN'])['ok'])
        pair('sigv4.deny', records[4:6], lambda _, env, r: status(r) == 403 and not r['upstream'])
        pair('sigv4.passthrough', records[6:8], lambda _, env, r: status(r) == 200 and
             env['AWS_ACCESS_KEY_ID'] in header(r, 'authorization')[0] and not verify(
                 r['upstream'][0], env['AWS_ACCESS_KEY_ID'], env['AWS_SECRET_ACCESS_KEY'], env['AWS_SESSION_TOKEN'])['ok'])

        control, _ = script('control.py')
        check('control.sigv4', control['res']['ts'], control['res']['rust'], {
            'mask_fake_shape': True, 'stream.initial': 403, 'stream.passthrough': 200,
            'stream.after_invalid': 200, 'stream.deny_again': 403, 'stream.only_sigv4_block': 200,
            'secret.before': 200, 'secret.after_env_deny_update': 200, 'exit': 0,
            'invalid_warning': True, 'real_values_in_stderr': False,
        })
        regression, _ = script('regression.py')
        check('cleanup', regression['res']['ts']['cleanup'], regression['res']['rust']['cleanup'],
              {'bundle_gone': True, 'port_closed': True})
        for key in ('default', 'exclude', 'maxTunnels'):
            # TLS recv 可含不同数量的响应字节；只比较已定义的状态/证书语义。
            left, right = regression['res']['ts'][key], regression['res']['rust'][key]
            if key == 'exclude':
                left, right = ({k: v for k, v in x.items() if k != 'resp'} for x in (left, right))
            check('regression.' + key, left, right)

        attr = subprocess.run(['bun', str(BASE / 'attrib_ts.mjs')], cwd=ROOT, env=lib.clean_env({}),
                              capture_output=True, text=True, timeout=60)
        assert attr.returncode == 0
        attr = json.loads(attr.stdout.splitlines()[-1])
        for key in ('ignore.wildcard', 'ignore.percmd.suppressed', 'ignore.percmd.other', 'ignore.nomatch'):
            # Rust HTTP/SOCKS 并发归属单测由 workspace test 单独执行；此处保存 TS oracle。
            assert attr[key] is True
        RESULTS.append({'case': 'attribution.ignore.oracle', 'result': 'PASS',
                        'ts': {k: v for k, v in attr.items() if k.startswith('ignore.')},
                        'rust': 'cargo test: concurrent_commands_and_socks_keep_attribution_separate; attribution_fixture'})
        rust_attr = subprocess.run(['cargo', 'run', '--locked', '--quiet', '-p', 'srt-proxy',
                                    '--example', 'attribution_fixture'], cwd=ROOT,
                                   env=lib.clean_env({}), capture_output=True, text=True, timeout=120)
        assert rust_attr.returncode == 0
        rust_attr = json.loads(rust_attr.stdout)
        assert len(rust_attr['events']) == 3 and '<sandbox_violations>' in rust_attr['annotation']
        assert rust_attr['otherAnnotation'] == 'stderr'

        _, records = script('run12.py')
        for index, label in enumerate(('noalg', 'badpayload', 'twoparts', 'claimnumber', 'emptyclaims')):
            pair('diagnostic.jwt.' + label, records[index * 2:index * 2 + 2],
                 lambda _, env, r: {'exit': r['exit'], 'stderr': r['stderr']}, expected=None)
        _, records = script('run13.py')
        for index in range(6):
            pair('diagnostic.file_jwt.' + str(index), records[index * 2:index * 2 + 2],
                 lambda _, env, r: {'exit': r['exit'], 'stderr': r['stderr']}, expected=None)
        _, records = script('run6.py')
        pair('diagnostic.extract.optional', records[-2:],
             lambda _, env, r: {'exit': r['exit'], 'stderr': r['stderr']}, expected=None)
    finally:
        upstream.terminate()
        upstream.wait(timeout=10)
    unchanged = all(hashlib.sha256((BASE / name).read_bytes()).hexdigest() == digest for name, digest in before.items())
    assert unchanged, 'independent harness source changed'
    output = {'scripts_unchanged': unchanged, 'script_sha256': before, 'cases': RESULTS,
              'passed': sum(r['result'] == 'PASS' for r in RESULTS),
              'failed': sum(r['result'] == 'FAIL' for r in RESULTS)}
    target = ROOT / 'testdata/phase4b1/fix-verification.json'
    target.write_text(json.dumps(output, indent=2, ensure_ascii=False) + '\n')
    print(json.dumps({'passed': output['passed'], 'failed': output['failed'],
                      'scripts_unchanged': unchanged, 'evidence': str(target)}))
    return 1 if output['failed'] else 0


if __name__ == '__main__':
    raise SystemExit(main())
