"""对比 CLI 不可观测的违规 store；oracle 仍使用 Node 运行时。"""
import json
import os
from pathlib import Path
import subprocess
import tempfile
from run import ROOT, PROXY_KEYS

base = Path(tempfile.mkdtemp(prefix='srt-p3-violations-', dir='/tmp'))
bundle = base / 'oracle.mjs'
env = dict(os.environ)
for key in PROXY_KEYS:
    env.pop(key, None)
subprocess.run(['bun', 'build', str(Path(__file__).with_name('violation-oracle.ts')), '--target=node', '--format=esm', '--outfile', str(bundle)], cwd=ROOT, check=True, capture_output=True)
ts = subprocess.run(['node', str(bundle)], env=env, capture_output=True, text=True, timeout=20, check=True)
rs = subprocess.run(['cargo', 'run', '--quiet', '-p', 'srt-proxy', '--example', 'violations'], cwd=ROOT, env=env, capture_output=True, text=True, timeout=60, check=True)
ts_lines = json.loads(ts.stdout)
rs_lines = json.loads(rs.stdout)
report = {'ts': ts_lines, 'rust': rs_lines, 'pass': ts_lines == rs_lines, 'stderr': {'ts': ts.stderr, 'rust': rs.stderr}}
(base / 'report.json').write_text(json.dumps(report, indent=2))
print(json.dumps(report, indent=2))
print(base / 'report.json')
raise SystemExit(0 if report['pass'] else 1)
