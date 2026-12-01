"""CA 启动失败必须阻止子进程；诊断内容差异单独记录。"""
import argparse
import json
import os
from pathlib import Path
import subprocess


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rust-srt', required=True)
    args = parser.parse_args()
    base = Path(json.loads(Path('/tmp/srt-phase4a-evidence.json').read_text())['fixtures'])
    ec = base / 'ec.key'
    subprocess.run(['openssl', 'genpkey', '-algorithm', 'EC', '-pkeyopt', 'ec_paramgen_curve:P-256', '-out', str(ec)], check=True, capture_output=True)
    mismatched = base / 'wrong.key'
    subprocess.run(['openssl', 'genrsa', '-out', str(mismatched), '2048'], check=True, capture_output=True)
    marker = base / 'must-not-run'
    rows = []
    for name, options in [
        ('missing-cert', {'caCertPath': str(base / 'absent.crt'), 'caKeyPath': str(base / 'root.key')}),
        ('missing-key', {'caCertPath': str(base / 'root.crt'), 'caKeyPath': str(base / 'absent.key')}),
        ('mismatched-pair', {'caCertPath': str(base / 'root.crt'), 'caKeyPath': str(mismatched)}),
        ('non-rsa', {'caCertPath': str(base / 'root.crt'), 'caKeyPath': str(ec)}),
    ]:
        config = {'network': {'allowedDomains': [], 'deniedDomains': [], 'tlsTerminate': options}, 'filesystem': {'denyRead': [], 'allowWrite': [], 'denyWrite': []}}
        settings = base / 'failure.json'
        settings.write_text(json.dumps(config))
        cli_args = ['-s', str(settings), '-c', 'echo CHILD; touch ' + str(marker)]
        outputs = {}
        for runtime, command in [('ts', ['node', str(base / 'cli.mjs')]), ('rust', [args.rust_srt])]:
            env = dict(os.environ, HOME=str(base), TMPDIR='/tmp', SRT_GOLDEN_ARGV=json.dumps(cli_args))
            for key in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy']:
                env.pop(key, None)
            out = subprocess.run(command + cli_args, env=env, capture_output=True, text=True, timeout=20)
            outputs[runtime] = {'exit': out.returncode, 'stdout': out.stdout, 'stderr': out.stderr.replace(str(base), '<FIXTURE>')}
            assert out.returncode == 1 and not out.stdout and not marker.exists(), outputs
        rows.append({'case': name, 'status': 'DIFF', 'severity': 'P3', 'semantic_pass': True, 'comparison': '启动失败、exit=1、子进程未运行一致；stderr 文案不同', **outputs})
    evidence = Path(__file__).resolve().parents[2] / 'testdata/phase4a/failures.json'
    evidence.write_text(json.dumps(rows, indent=2) + '\n')
    print(json.dumps({'cases': len(rows), 'semantic_PASS': len(rows), 'PASS': 0, 'DIFF': len(rows), 'evidence': str(evidence)}))


if __name__ == '__main__':
    main()
