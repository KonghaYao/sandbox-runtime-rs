"""同步运行验收命令，保存退出码、计数和 lock 摘要（不更新 lock）。"""
import hashlib
import json
from pathlib import Path
import re
import subprocess

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / 'testdata/phase4a'


def main():
    before = hashlib.sha256((ROOT / 'Cargo.lock').read_bytes()).hexdigest()
    rows = []
    for name, argv in [
        ('fmt', ['cargo', 'fmt', '--check']),
        ('clippy', ['cargo', 'clippy', '--workspace', '--all-targets', '--', '-D', 'warnings']),
        ('test', ['cargo', 'test', '--workspace']),
        ('release', ['cargo', 'build', '-p', 'srt', '--release', '--locked']),
        ('fixture', ['cargo', 'build', '-p', 'srt-proxy', '--example', 'mitm_fixture', '--locked']),
    ]:
        result = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=180)
        log = result.stdout + result.stderr
        (OUT / ('fixes-' + name + '.log')).write_text(log)
        row = {'command': ' '.join(argv), 'exit': result.returncode}
        if name == 'test':
            totals = re.findall(r'test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored;', result.stdout)
            row['including_isolated_subprocess_tests'] = dict(zip(['passed', 'failed', 'ignored'], [sum(int(t[i]) for t in totals) for i in range(3)]))
        rows.append(row)
        print(json.dumps(row), flush=True)
        assert result.returncode == 0, log
    after = hashlib.sha256((ROOT / 'Cargo.lock').read_bytes()).hexdigest()
    assert before == after
    (OUT / 'fixes-checks.json').write_text(json.dumps({'root': str(ROOT), 'lock_sha256_before': before, 'lock_sha256_after': after, 'checks': rows}, indent=2) + '\n')


if __name__ == '__main__':
    main()
