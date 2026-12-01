"""macOS 真实 seatbelt / 信任环境 / curl / 清理检查。"""
import argparse
import importlib.util
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import threading

spec = importlib.util.spec_from_file_location('phase4a', Path(__file__).with_name('run.py'))
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--rust-srt', required=True)
    args = parser.parse_args()
    evidence = json.loads(Path('/tmp/srt-phase4a-evidence.json').read_text())
    base = Path(evidence['fixtures'])
    import ssl
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(base / 'upstream.crt', base / 'upstream.key')
    server = mod.Server(('127.0.0.1', 0), mod.Upstream)
    server.context = context
    threading.Thread(target=server.serve_forever, daemon=True).start()
    keys = ['NODE_EXTRA_CA_CERTS', 'SSL_CERT_FILE', 'CURL_CA_BUNDLE', 'REQUESTS_CA_BUNDLE', 'PIP_CERT', 'GIT_SSL_CAINFO', 'AWS_CA_BUNDLE', 'CARGO_HTTP_CAINFO', 'DENO_CERT', 'CLOUDSDK_CORE_CUSTOM_CA_CERTS_FILE', 'NIX_SSL_CERT_FILE']
    child = '''import json,os,subprocess
keys = %r
bundle = os.environ['SSL_CERT_FILE']
with open(bundle) as f: data = f.read()
try:
    with open(os.path.join(os.path.dirname(bundle),'ca.key')): pass
    key_denied = False
except PermissionError:
    key_denied = True
except FileNotFoundError:
    key_denied = True
result = subprocess.run(['/usr/bin/curl','--silent','--show-error','--noproxy','','--proxy',os.environ['HTTPS_PROXY'],'--cacert',bundle,'https://127.0.0.1:%d/cli'],capture_output=True,text=True)
print(json.dumps({'env':all(os.environ.get(k)==bundle for k in keys),'read':data.count('BEGIN CERTIFICATE')>100,'key_denied':key_denied,'curl':result.returncode,'body':result.stdout,'bundle':bundle,'error':result.stderr}))
''' % (keys, server.server_address[1])
    config = {'network': {'allowedDomains': ['127.0.0.1'], 'deniedDomains': [], 'tlsTerminate': {'extraCaCertPaths': [str(base / 'root.crt')]}}, 'filesystem': {'denyRead': ['/tmp'], 'allowWrite': [], 'denyWrite': []}}
    settings = base / 'cli-settings.json'
    settings.write_text(json.dumps(config))
    bundle = base / 'cli.mjs'
    subprocess.run(['bun', 'build', str(mod.ROOT / 'xtask/ts-cli.ts'), '--target=node', '--outfile=' + str(bundle)], check=True, cwd=mod.ROOT)
    env = dict(os.environ, HOME=str(base), TMPDIR='/tmp', NODE_EXTRA_CA_CERTS=str(base / 'root.crt'))
    for key in ['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy', 'ALL_PROXY', 'all_proxy']:
        env.pop(key, None)
    rows = []
    try:
        for name, argv in [('TS', ['node', str(bundle)]), ('Rust', [args.rust_srt])]:
            cli_args = ['-s', str(settings), '-c', shlex.join([sys.executable, '-c', child])]
            runtime_env = dict(env)
            if name == 'TS':
                runtime_env['SRT_GOLDEN_ARGV'] = json.dumps(cli_args)
            out = subprocess.run(argv + cli_args, env=runtime_env, capture_output=True, text=True, timeout=30, cwd=mod.ROOT)
            if out.returncode != 0:
                rows.append({'runtime': name, 'exit': out.returncode, 'stderr': out.stderr})
                continue
            result = json.loads(out.stdout)
            directory = Path(result.pop('bundle')).parent
            assert not directory.exists(), directory
            rows.append({'runtime': name, **result, 'cleanup': True})
        assert rows[1].get('env') and rows[1]['curl'] == 0, rows
        (mod.ROOT / 'testdata/phase4a/macos.json').write_text(json.dumps(rows, indent=2) + '\n')
        print(json.dumps(rows))
    finally:
        server.shutdown()
        server.server_close()


if __name__ == '__main__':
    main()
