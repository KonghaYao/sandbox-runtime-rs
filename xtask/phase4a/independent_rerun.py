"""原样执行独立验证脚本；不修改 /tmp 中的脚本，汇总其最新 JSON。"""
import hashlib
import json
from pathlib import Path
import subprocess
import time

ROOT = Path(__file__).resolve().parents[2]
BASE = Path('/tmp/srt-verify-phase4a')
OUT = ROOT / 'testdata/phase4a'
SCRIPTS = ['node_oracle.py', 'e2e.py', 'limits.py', 'sandbox_run.py', 'lifecycle.py']


def main():
    hashes = {name: hashlib.sha256((BASE / name).read_bytes()).hexdigest() for name in SCRIPTS + ['lib.py', 'upstream.py']}
    logs = {}
    with (OUT / 'independent-upstream.log').open('w') as log:
        upstream = subprocess.Popen(['python3', str(BASE / 'upstream.py'), str(BASE / 'upstream.port'), str(OUT / 'independent-upstream.jsonl'), str(BASE / 'pki/up.crt'), str(BASE / 'pki/up.key')], stdout=log, stderr=log)
        try:
            time.sleep(0.5)
            assert upstream.poll() is None
            for name in SCRIPTS:
                result = subprocess.run(['python3', str(BASE / name)], cwd=ROOT, capture_output=True, text=True, timeout=180)
                logs[name] = {'exit': result.returncode, 'stdout': result.stdout, 'stderr': result.stderr}
                assert result.returncode == 0, logs[name]
        finally:
            upstream.terminate()
            upstream.wait(timeout=5)
    for name, digest in hashes.items():
        assert hashlib.sha256((BASE / name).read_bytes()).hexdigest() == digest
    data = {name: json.loads((BASE / (name + '.json')).read_text()) for name in ['node_oracle', 'e2e', 'limits', 'sandbox', 'lifecycle']}
    oracle = data['node_oracle']
    for runtime in ['node', 'rust']:
        assert oracle['crlcheck-' + runtime]['code'] == 0
        assert '502 Bad Gateway' in oracle['extra-only-' + runtime]
        assert '200 OK' in oracle['node-extra-' + runtime]
    sandbox = data['sandbox']
    for case in ['default-rust', 'denytmp-rust', 'customdeny-rust']:
        assert 'BUNDLE=0' in sandbox[case]['stdout']
        assert 'DERIVED_KEY=1' in sandbox[case]['stdout']
        assert 'CURL=200' in sandbox[case]['stdout']
    assert 'CUSTOM_CERT=1' in sandbox['customdeny-rust']['stdout']
    assert 'CUSTOM_KEY=1' in sandbox['customdeny-rust']['stdout']
    for runtime in ['ts', 'rust']:
        e2e = data['e2e']
        assert '200 OK' in e2e['terminated-' + runtime]['response']
        assert e2e['excluded-' + runtime]['leaf_is_upstream']
        assert '200 OK' in e2e['custom-' + runtime]['response']
        limits = data['limits']
        assert '503 Service Unavailable' in limits['limits-' + runtime]['second']
        assert 150 <= limits['timeout-' + runtime]['elapsed_ms'] < 1000
        life = data['lifecycle']
        assert life[runtime]['unique_fp'] == 3
        assert not life['sigterm-' + runtime]['ca_dir_exists']
        assert life['sigterm-' + runtime]['port_connect'] != 0
        assert life['spawnfail-' + runtime]['code'] == 127
    summary = {'CRL': 'PASS (previous FAIL)', 'extra-only-upstream': 'PASS (previous FAIL)',
               'private-key': 'PASS (previous FAIL)', 'scripts_unchanged_sha256': hashes,
               'coverage': '原独立脚本使用 CLI；combined/11 env/TMPDIR 由 fixes-cli.json 补充',
               'runs': logs, 'results': data}
    (OUT / 'independent-rerun.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps({key: summary[key] for key in ['CRL', 'extra-only-upstream', 'private-key']}))


if __name__ == '__main__':
    main()
