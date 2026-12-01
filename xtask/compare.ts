// 真实进程逐字对照，只选择解析/配置拒绝路径，不执行 TS 沙箱命令。
import { spawnSync } from 'node:child_process'
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs'
import { join } from 'node:path'

const build = spawnSync(
  'cargo',
  ['build', '-p', 'srt', '--message-format=json'],
  { encoding: 'utf8', timeout: 120000 },
)
if (build.status !== 0) throw new Error(build.stderr)
const binary = build.stdout
  .split('\n')
  .filter(Boolean)
  .map(line => JSON.parse(line))
  .findLast(
    item =>
      item.reason === 'compiler-artifact' &&
      item.target.name === 'srt' &&
      item.executable,
  )?.executable
if (!binary) throw new Error('没有找到 srt 产物')
const temp = mkdtempSync(join('testdata', 'srt-compare-'))
const home = join(temp, 'home')
mkdirSync(home)
const settings = join(temp, 'settings.json')
const cases = [
  { argv: ['--version'] },
  { argv: ['-V'] },
  { argv: ['echo', '--version'] },
  { argv: ['-c'] },
  { argv: ['-s'] },
  { argv: ['--settings'] },
  { argv: ['--control-fd'] },
  { argv: ['--control-fd', '2'] },
  { argv: ['--control-fd', '3e0'] },
  { argv: ['--control-fd', '0x10'] },
  { argv: ['--settings', '/nonexistent', '-c', 'echo hi'] },
  { argv: ['-s', '$SETTINGS', '-c', 'echo hi'], content: '' },
  { argv: ['-s', '$SETTINGS', 'echo', 'hi'], content: '{}' },
  { argv: ['-s', '$SETTINGS', '-c', 'echo hi'], content: '{"network":{}}' },
  { argv: ['-s', '$SETTINGS', '-c', 'echo hi'], directory: true },
  { argv: ['proxy'] },
  { argv: ['proxy', '--listen'] },
  { argv: ['proxy', '--decider-fd', '3', '--listen', '0.0.0.0:80'] },
  { argv: ['proxy', '--version'] },
]
const output: any[] = []
try {
  for (const c of cases) {
    rmSync(settings, { recursive: true, force: true })
    if ('content' in c) writeFileSync(settings, c.content!)
    if ('directory' in c) mkdirSync(settings)
    const argv = c.argv.map(s => s.replaceAll('$SETTINGS', settings))
    const env = {
      ...process.env,
      HOME: home,
      SRT_DEBUG: '',
      DEBUG: '',
      SRT_GOLDEN_ARGV: JSON.stringify(argv),
    }
    const ts = spawnSync('bun', ['xtask/ts-cli.ts'], {
      encoding: 'utf8',
      timeout: 8000,
      env,
    })
    const rust = spawnSync(binary, argv, {
      encoding: 'utf8',
      timeout: 15000,
      env,
    })
    if (ts.error || rust.error) throw ts.error ?? rust.error
    const capture = (r: typeof ts) => ({
      code: r.status,
      stdout: r.stdout.replaceAll(settings, '$SETTINGS'),
      stderr: r.stderr.replaceAll(settings, '$SETTINGS'),
    })
    const a = capture(ts),
      b = capture(rust)
    output.push({
      argv: c.argv,
      fixture:
        'directory' in c ? 'directory' : 'content' in c ? c.content : 'missing',
      ts: a,
      rust: b,
      equal: JSON.stringify(a) === JSON.stringify(b),
    })
    console.log(JSON.stringify(output.at(-1)))
  }
  writeFileSync(
    'testdata/ts-golden/comparisons.json',
    JSON.stringify(output, null, 2) + '\n',
  )
  console.log(
    `逐字对照：${output.filter(c => c.equal).length} PASS / ${output.filter(c => !c.equal).length} 已知契约差异`,
  )
} finally {
  rmSync(temp, { recursive: true, force: true })
}
