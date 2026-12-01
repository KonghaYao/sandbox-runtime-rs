"""只在 testdata 内创建夹具；记录真实外层 CLI 与 Rust 的输出。"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / 'testdata/ts-golden'
BASE = Path(tempfile.mkdtemp(prefix='phase1-evidence-', dir=OUT))
records = []


def capture(command, argv, env):
    result = subprocess.run(command + argv, cwd=ROOT, env=env,
                            capture_output=True, text=True, timeout=15)
    return dict(exit=result.returncode, stdout=result.stdout, stderr=result.stderr)


try:
    home = BASE / 'home'
    home.mkdir()
    settings = BASE / 'settings.json'
    config = dict(network=dict(allowedDomains=[], deniedDomains=[]),
                  filesystem=dict(denyRead=[], allowWrite=[], denyWrite=[]))
    settings.write_text(json.dumps(config))
    env = dict(os.environ, HOME=str(home), SRT_DEBUG='', DEBUG='')
    cases = [
        ['proxy', '--version'], ['proxy', '-V'], ['proxy', '-VV'],
        ['--help', '--version'], ['-h', '-V'],
        ['--help', 'foo', '--version'], ['-h', '--', '--version'],
        ['--help', 'proxy'], ['proxy', '--', '--version'],
        ['--control-fd', '20'],
        *[['--control-fd', str(fd)] for fd in range(3)],
        ['proxy', '--listn'], ['proxy', '--lisetn'],
    ]
    for argv in cases:
        records.append(dict(argv=argv, ts=capture(['bun', 'src/cli.ts'], argv, env),
                            rust=capture(['target/release/srt'], argv, env)))
    for value in [None, '', '/', '.']:
        e = dict(env, SRT_DEBUG='1')
        e.pop('HOME', None)
        if value is not None:
            e['HOME'] = value
        argv = ['--control-fd', '20']
        records.append(dict(HOME=value, argv=argv,
                            ts=capture(['bun', 'src/cli.ts'], argv, e),
                            rust=capture(['target/release/srt'], argv, e)))
    for field in ['allowedDomains', 'deniedDomains']:
        config['network'] = dict(allowedDomains=[], deniedDomains=[])
        config['network'][field] = ['[example.com.]:443']
        settings.write_text(json.dumps(config))
        argv = ['-s', str(settings)]
        records.append(dict(domain=field, argv=argv,
                            ts=capture(['bun', 'src/cli.ts'], argv, env),
                            rust=capture(['target/release/srt'], argv, env)))
    config['network'] = dict(allowedDomains=[], deniedDomains=[])
    settings.write_text(json.dumps(config))
    marker = BASE / 'child-marker'
    argv = ['-s', str(settings), '-c', f"echo CHILD; touch '{marker}'"]
    records.append(dict(name='fail-closed', argv=argv,
                        rust=capture(['target/release/srt'], argv, env),
                        markerExists=marker.exists()))
    # 每条原始输出保留在仓库内，夹具路径只做稳定占位替换。
    raw = json.dumps(records, ensure_ascii=True, indent=2).replace(str(BASE), '$FIXTURE')
    (OUT / 'phase1-evidence.json').write_text(raw + '\n')
    print(raw)
finally:
    shutil.rmtree(BASE)
