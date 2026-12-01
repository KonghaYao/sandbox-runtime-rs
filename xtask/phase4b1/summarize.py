"""汇总差分证据；不保存会话 token、凭证或私钥。"""
import json
from pathlib import Path

base = Path('/tmp')
main = json.loads((base / 'srt-phase4b1-diff.json').read_text())
rows = main['results']
for suite in ['vectors', 'attribution']:
    ts = json.loads((base / f'srt-phase4b1-{suite}-ts.json').read_text())
    rust = json.loads((base / f'srt-phase4b1-{suite}-rust.json').read_text())
    for name in ts:
        a, b = ts[name], rust[name]
        if isinstance(a, list):
            for i, value in enumerate(a):
                other = b[i] if i < len(b) else None
                rows.append({'case': f'{suite}/{name}/{i}', 'result': 'PASS' if value == other else 'DIFF', 'ts': value, 'rust': other})
        else:
            rows.append({'case': f'{suite}/{name}', 'result': 'PASS' if a == b else 'DIFF', 'ts': a, 'rust': b})
report = {'cases': len(rows), 'PASS': sum(r['result'] == 'PASS' for r in rows), 'DIFF': sum(r['result'] == 'DIFF' for r in rows), 'results': rows}
import argparse
parser = argparse.ArgumentParser()
parser.add_argument('--out')
args = parser.parse_args()
if args.out:
    target = Path(args.out)
    target.parent.mkdir(parents=True, exist_ok=True)
    # 临时根路径归一化，避免保存随机路径。
    import re
    payload = re.sub(r'/tmp/srt-4b1-[^/\\" ]+', '<TMP>', json.dumps(report, indent=2, ensure_ascii=False))
    target.write_text(payload + '\n')
print(json.dumps({k: report[k] for k in ['cases', 'PASS', 'DIFF']}))
