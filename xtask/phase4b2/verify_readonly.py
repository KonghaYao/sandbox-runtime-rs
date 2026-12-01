#!/usr/bin/env python3
"""只读执行独立验证脚本，结果与 argv0 产物重定向到 testdata。

不修改验证脚本；只拦截其输出目录与历史 argv0 二进制路径。
"""
import argparse
import importlib.util
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[2]
SOURCE = Path('/tmp/srt-verify-phase4b2')
OUT = ROOT / 'testdata/phase4b2/independent'


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('scripts', nargs='*', default=['cli', 'proto', 'creds', 'headers', 'violations', 'body', 'extras', 'tls_limits'])
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    binary = OUT / 'srt-proxy'
    shutil.copy2(ROOT / 'target/release/srt', binary)
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(SOURCE))
    spec = importlib.util.spec_from_file_location('lib', SOURCE / 'lib.py')
    lib = importlib.util.module_from_spec(spec)
    sys.modules['lib'] = lib
    spec.loader.exec_module(lib)
    lib.OUT = OUT
    original = subprocess.Popen

    class CurrentBinary(original):
        def __init__(self, argv, *a, **kw):
            if isinstance(argv, (list, tuple)) and str(argv[0]) == str(SOURCE / 'srt-proxy'):
                argv = [str(binary), *argv[1:]]
            super().__init__(argv, *a, **kw)

    subprocess.Popen = CurrentBinary
    for script in args.scripts:
        lib.results.clear()
        sys.argv = [str(SOURCE / (script + '.py'))]
        print('SCRIPT', script, flush=True)
        runpy.run_path(sys.argv[0], run_name='__main__')
        (OUT / (script + '-captured.json')).write_text(json.dumps(lib.results, indent=2) + '\n')
    binary.unlink()


if __name__ == '__main__':
    main()
