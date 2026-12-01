// 仅开发期使用；运行时与 Rust 测试只读取生成的静态 JSON。
import { BlockList } from 'node:net'
import { addRange, addressInSet } from '../src/sandbox/address.ts'
import { SandboxRuntimeConfigSchema as schema } from '../src/sandbox/sandbox-config.ts'
import { globToRegex, denyGlobRegex } from '../src/sandbox/glob-pattern.ts'
import {
  splitDomainPatternPort,
  matchesDomainPatternWithPort,
} from '../src/sandbox/domain-pattern.ts'
import {
  generateProxyEnvVars,
  isSymlinkOutsideBoundary,
  getDefaultWritePaths,
} from '../src/sandbox/sandbox-utils.ts'
import { quote } from '../src/utils/shell-quote.ts'
import { mkdirSync, writeFileSync, mkdtempSync, rmSync } from 'node:fs'
import { homedir } from 'node:os'
import { join } from 'node:path'
import { spawnSync } from 'node:child_process'

const base = () => ({
  network: { allowedDomains: ['*.example.com:443'], deniedDomains: [] },
  filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
})
const full = {
  ...base(),
  network: {
    ...base().network,
    deniedDomainReasons: { 'example.com': 'policy' },
    strictAllowlist: true,
    deniedResolvedAddresses: ['10.0.0.0/8'],
    allowUnixSockets: ['/tmp/socket'],
    allowAllUnixSockets: false,
    allowLocalBinding: false,
    allowMachLookup: ['com.example.*'],
    httpProxyPort: 3128,
    socksProxyPort: 1080,
    mitmProxy: { socketPath: '/tmp/mitm', domains: ['example.com'] },
    allowPlaintextHeaderSet: false,
    stripResponseHeaders: ['set-cookie'],
    refuseOpaqueTunnels: true,
    requireHostMatch: true,
    ambiguousRequestTarget: 'refuse',
    tlsTerminate: {
      caCertPath: '/cert',
      caKeyPath: '/key',
      excludeDomains: ['other.example.com'],
      extraCaCertPaths: ['/extra'],
      maxTunnels: 256,
      handshakeTimeoutMs: 10000,
    },
    parentProxy: {
      http: 'http://localhost:8080',
      https: 'http://localhost:8080',
      noProxy: 'localhost',
    },
  },
  filesystem: {
    ...base().filesystem,
    disabled: false,
    allowRead: ['/read'],
    allowGitConfig: false,
  },
  credentials: {
    files: [
      {
        path: '/credential',
        mode: 'deny',
        extract: '(token)',
        onExtractNoMatch: 'deny',
        decode: 'jwt',
        maskClaims: ['token'],
        maskDuplicates: true,
        injectHosts: ['api.example.com'],
      },
    ],
    envVars: [
      {
        name: 'TOKEN',
        mode: 'mask',
        extract: '(token)',
        onExtractNoMatch: 'deny',
        decode: 'jwt',
        maskClaims: ['token'],
        injectHosts: ['api.example.com'],
      },
      { name: 'KEY_ID', mode: 'mask' },
      { name: 'SECRET', mode: 'mask' },
    ],
    allowPlaintextInject: false,
    awsPairs: [
      {
        accessKeyIdVar: 'KEY_ID',
        secretAccessKeyVar: 'SECRET',
        sessionTokenVar: 'TOKEN',
      },
    ],
    sigv4: { streaming: 'deny', presigned: 'passthrough', sigv4a: 'deny' },
  },
  ignoreViolations: { '*': ['/x'] },
  enableWeakerNestedSandbox: false,
  allowNestedUserNamespaces: false,
  enableWeakerNetworkIsolation: false,
  allowAppleEvents: false,
  ripgrep: { command: 'rg', args: ['--hidden'], argv0: 'rg' },
  mandatoryDenySearchDepth: 3,
  allowPty: true,
  seccomp: { applyPath: '/apply', argv0: 'apply' },
  bwrapPath: '/bwrap',
  socatPath: '/socat',
  javaAgentJarPath: '/agent.jar',
  windows: {
    backend: 'srt-win',
    sandboxUser: 'sandbox',
    sublayerGuid: '00000000-0000-0000-0000-000000000000',
    wfpSublayerGuid: '00000000-0000-0000-0000-000000000000',
    proxyPortRange: [60080, 60089],
    srtWin: { path: '/srt-win' },
  },
  git: { safeDirectories: ['/repo'] },
}
// 令完整 fixture 合法；另外生成 structured AWS pair 的反例。
delete full.credentials.awsPairs[0].sessionTokenVar
const config: any[] = []
function add(input: any, name: string) {
  const result = schema.safeParse(input)
  config.push({
    name,
    input,
    issues: result.success
      ? []
      : result.error.issues.map(({ path, message, code }) => ({
          path,
          message,
          code,
        })),
    ...(result.success ? { output: result.data } : {}),
  })
}
add(base(), 'minimal')
add(full, 'full')
function paths(
  v: any,
  prefix: (string | number)[] = [],
): (string | number)[][] {
  return [
    prefix,
    ...(Array.isArray(v)
      ? v.flatMap((x, i) => paths(x, [...prefix, i]))
      : v && typeof v === 'object'
        ? Object.entries(v).flatMap(([k, x]) => paths(x, [...prefix, k]))
        : []),
  ]
}
const values = [null, true, 0, 1.5, '', 'invalid', [], {}, -1, 65537]
for (const path of paths(full)) {
  for (const [i, value] of values.entries()) {
    const input = structuredClone(full)
    if (path.length === 0) {
      add(value, `root-${i}`)
      continue
    }
    let at: any = input
    for (const key of path.slice(0, -1)) at = at[key]
    at[path.at(-1)!] = value
    add(input, `${path.join('.')}-${i}`)
  }
  if (path.length) {
    const input = structuredClone(full)
    let at: any = input
    for (const key of path.slice(0, -1)) at = at[key]
    if (Array.isArray(at)) continue
    delete at[path.at(-1)!]
    add(input, `${path.join('.')}-absent`)
  }
}
for (const key of ['denyRead', 'allowRead', 'allowWrite', 'denyWrite']) {
  for (const value of [
    '',
    { path: '/x', literal: true },
    { path: '/x' },
    { path: '', literal: true },
    { path: '/x', literal: true, x: 1 },
    { path: '/x', literal: false },
    '/root/*/',
    '~/**/',
    'build/*/',
  ]) {
    const input = base()
    ;(input.filesystem as any)[key] = [value]
    add(input, `path-entry-${key}-${JSON.stringify(value)}`)
  }
}
for (const host of [
  '[example.com.]',
  '[example.com.]:443',
  '[EXAMPLE.com.]',
  'example.com.',
  'example.com.:443',
  '[example.com.]:0',
  '[example.com.]:0443',
  '[example.com.]:65535',
  '[example.com.]:65536',
  'localhost',
  'example.com',
  '*.example.com',
  '*.com',
  '*',
  '::1',
  '[::1]',
  '[::1]:443',
  'example.com:0443',
  '*:22',
  'example.com:65536',
  '[fe80::1%en0]:443',
  'evil.com:443.allowed.com',
]) {
  for (const list of ['allowedDomains', 'deniedDomains']) {
    const input = base()
    ;(input.network as any)[list] = [host]
    add(input, `domain-${list}-${host}`)
  }
}
for (const extract of [
  'abc',
  '(?:x)',
  '(x)',
  '(?<token>x)',
  '[',
  '(',
  '\\',
  '(?<=x)(y)',
  '(a)\\1',
  '[^]',
]) {
  const input = {
    ...base(),
    credentials: { files: [{ path: '/x', mode: 'deny', extract }] },
  }
  add(input, `extract-${extract}`)
}
for (const list of ['files', 'envVars'])
  for (const mode of ['deny', 'mask'])
    for (const hosts of [
      undefined,
      [],
      ['api.example.com'],
      ['elsewhere.test'],
      ['*.api.example.com'],
    ])
      for (const tls of [false, true]) {
        const input: any = base()
        if (tls)
          input.network.tlsTerminate = { excludeDomains: ['api.example.com'] }
        input.credentials = {
          [list]: [
            {
              [list === 'files' ? 'path' : 'name']:
                list === 'files' ? '/x/' : 'TOKEN',
              mode,
              ...(hosts === undefined ? {} : { injectHosts: hosts }),
              maskClaims: [],
            },
          ],
        }
        add(input, `credential-${list}-${mode}-${JSON.stringify(hosts)}-${tls}`)
      }
for (const section of ['credentials', 'awsPairs', 'sigv4']) {
  const input: any = base()
  input.credentials =
    section === 'credentials'
      ? { x: 1, y: 2 }
      : section === 'sigv4'
        ? { sigv4: { x: 1 } }
        : { awsPairs: [{ accessKeyIdVar: 'A', secretAccessKeyVar: 'B', x: 1 }] }
  add(input, `strict-${section}`)
}
for (const value of [null, {}, 'function', true, 1]) {
  const input: any = base()
  input.network.filterRequest = value
  add(input, 'filterRequest')
}
for (const range of [
  [0, 65536],
  [20, 1],
  [1, 100],
  [1],
  [1, 2, 3],
  [1.5, 2],
  [1, 65],
  [1, 66],
]) {
  const input: any = base()
  input.windows = { proxyPortRange: range }
  add(input, `tuple-${range}`)
}
const out = 'testdata/ts-golden'
mkdirSync(out, { recursive: true })
writeFileSync(join(out, 'config.json'), JSON.stringify(config, null, 2) + '\n')
const jsonBoundaries = [
  {
    name: 'lone-high-surrogate',
    raw: JSON.stringify(base()).replace('[]', '["x.\\ud800"]'),
    rustAccepts: false,
  },
  {
    name: 'lone-low-surrogate',
    raw: JSON.stringify(base()).replace('[]', '["x.\\udfff"]'),
    rustAccepts: false,
  },
  {
    name: 'deep-200',
    raw: JSON.stringify({
      ...base(),
      extra: JSON.parse('['.repeat(200) + '0' + ']'.repeat(200)),
    }),
    rustAccepts: false,
  },
  {
    name: 'overflow-number',
    raw: JSON.stringify(base()).replace('[]', '[1e400]'),
    rustAccepts: false,
  },
].map(c => {
  let parsed
  try {
    parsed = JSON.parse(c.raw)
  } catch {}
  return {
    ...c,
    tsAccepts: parsed !== undefined && schema.safeParse(parsed).success,
  }
})
writeFileSync(
  join(out, 'json-boundaries.json'),
  JSON.stringify(jsonBoundaries, null, 2) + '\n',
)
const ruleVectors: any[] = []
for (const range of [
  '::/0',
  'fc00::/0',
  '::/80',
  '::/81',
  '::/96',
  '::1',
  '10.0.0.0/8',
  '::ffff:10.0.0.0/104',
  '0.0.0.0/0',
  '::ffff:0.0.0.0/96',
  'fc00::/7',
]) {
  const list = new BlockList()
  if (!addRange(list, range)) throw new Error(range)
  ruleVectors.push({
    kind: 'address',
    range,
    matches: [
      '10.1.2.3',
      '::ffff:10.1.2.3',
      '::ffff:a01:203',
      '::a01:203',
      '::1',
      'fc00::1',
      '2001:db8::1',
      '192.0.2.1',
      '::ffff:192.0.2.1',
    ].map(host => ({ host, result: addressInSet(list, host) })),
  })
}
for (const pattern of [
  '*.ts',
  '**/*.ts',
  '**/**/',
  '***/*',
  '[user-id]',
  '[+-9]',
  '[!a]',
  'a?',
  'a??',
  'a\\\\*',
  '[',
  '[]',
  'x[^]',
  'x[💩]',
  '[z-a]*',
  '**/secret/**',
]) {
  const names = [
    'a.ts',
    'x/a.ts',
    'a💩',
    'a\\\\x',
    '[user-id]',
    '/',
    'secret/key',
    'x💩',
  ]
  ruleVectors.push({
    kind: 'glob',
    pattern,
    regex: globToRegex(pattern),
    denyRegex: denyGlobRegex(pattern),
    matches: names.map(name => ({
      name,
      result: new RegExp(globToRegex(pattern)).test(name),
    })),
  })
}
for (const pattern of [
  '[example.com.]',
  '[example.com.]:443',
  '[EXAMPLE.com.]',
  'example.com.',
  'example.com.:443',
  '[example.com.]:0',
  '[example.com.]:0443',
  '[example.com.]:65535',
  '[example.com.]:65536',
  'example.com:443',
  '*.example.com',
  '[::1]:443',
  '[::ffff:127.0.0.1]',
  '*.com',
  '*:22',
  'evil.com:0',
]) {
  ruleVectors.push({
    kind: 'domain',
    pattern,
    split: splitDomainPatternPort(pattern),
    matches: [
      'example.com',
      'EXAMPLE.com',
      'example.com.',
      'api.example.com',
      '127.0.0.1',
      '::1',
    ].flatMap(host =>
      [22, 443, 65535].map(port => ({
        host,
        port,
        result: matchesDomainPatternWithPort(host, port, pattern),
      })),
    ),
  })
}
const oldCode = process.env.CLAUDE_CODE_TMPDIR,
  oldLegacy = process.env.CLAUDE_TMPDIR
delete process.env.CLAUDE_CODE_TMPDIR
delete process.env.CLAUDE_TMPDIR
for (const http of [undefined, 3128])
  for (const socks of [undefined, 1080])
    for (const ca of [undefined, '/ca'])
      for (const skip of [false, true]) {
        ruleVectors.push({
          kind: 'env',
          http: http ?? null,
          socks: socks ?? null,
          ca: ca ?? null,
          skip,
          platform: process.platform === 'darwin' ? 'macos' : 'linux',
          output: generateProxyEnvVars(http, socks, ca, undefined, skip),
        })
      }
if (oldCode !== undefined) process.env.CLAUDE_CODE_TMPDIR = oldCode
if (oldLegacy !== undefined) process.env.CLAUDE_TMPDIR = oldLegacy
for (const args of [
  [],
  ['echo', 'hi'],
  ['', 'a b'],
  ["a'b!"],
  ['=ls', 'A=x'],
  ['$(id)', 'x\\\\y'],
])
  ruleVectors.push({ kind: 'quote', args, output: quote(args) })
for (const [original, resolved] of [
  ['/a/b/', '/a/b'],
  ['x', '/x'],
  ['', ''],
  ['', '/'],
  ['/a//b/../c/', '/a/c'],
  ['/tmp/x', '/private/tmp/x'],
  ['/a/b', '/a'],
  ['/a/b', '/a/b/c'],
  ['/a/b', '/else/where'],
  ['/tmp/x', '/private/tmp'],
])
  ruleVectors.push({
    kind: 'boundary',
    original,
    resolved,
    output: isSymlinkOutsideBoundary(original, resolved),
  })
const oldHome = process.env.HOME
process.env.HOME = '/nonexistent/srt-golden-home'
for (const rules of [
  undefined,
  { denyRead: ['~/.npm/**'] },
  { denyRead: ['~/.claude'], allowRead: ['~/.claude/debug'] },
  { denyRead: ['**/.claude'] },
  { denyRead: [{ path: '~/.npm', literal: true }] },
])
  ruleVectors.push({
    kind: 'defaults',
    rules: rules ?? null,
    home: process.env.HOME,
    cwd: '$CWD',
    output: getDefaultWritePaths(rules as any).map(p =>
      p.replace(homedir(), '/nonexistent/srt-golden-home'),
    ),
  })
if (oldHome !== undefined) process.env.HOME = oldHome
else delete process.env.HOME
writeFileSync(
  join(out, 'rules.json'),
  JSON.stringify(ruleVectors, null, 2) + '\n',
)

const temp = mkdtempSync(join('/tmp', 'srt-golden-'))
const nodeBundle = join(temp, 'cli.mjs')
const build = spawnSync(
  'bun',
  [
    'build',
    '--target=node',
    '--format=esm',
    `--outfile=${nodeBundle}`,
    'src/cli.ts',
  ],
  { encoding: 'utf8' },
)
if (build.error) throw build.error
if (build.status !== 0) throw new Error(build.stderr)
try {
  const fixtures: Record<
    string,
    { argv?: string[]; content?: string; directory?: boolean }
  > = {
    missing: {},
    empty: { content: '' },
    whitespace: { content: ' \n\t' },
    invalid: { content: '{ invalid }' },
    schema: { content: '{}' },
    network: { content: '{"network":{}}' },
    root: { content: 'null' },
    directory: { directory: true },
    valid: { content: JSON.stringify(base()) },
    defaultEmpty: { content: '' },
    defaultSchema: { content: '{}' },
  }
  const cli: any[] = []
  function run(
    argv: string[],
    fixture = 'missing',
    env: Record<string, string> = {},
  ) {
    const f = fixtures[fixture]
    const home = join(temp, 'home')
    mkdirSync(home, { recursive: true })
    const setting = fixture.startsWith('default')
      ? join(home, '.srt-settings.json')
      : join(temp, 'settings.json')
    rmSync(setting, { recursive: true, force: true })
    if (f.directory) mkdirSync(setting)
    else if (f.content !== undefined) writeFileSync(setting, f.content)
    const actual = argv.map(a => a.replaceAll('$SETTINGS', setting))
    const result = spawnSync('node', [nodeBundle, ...actual], {
      encoding: 'utf8',
      timeout: 8000,
      env: { ...process.env, HOME: home, SRT_DEBUG: '', DEBUG: '', ...env },
    })
    if (result.error) throw result.error
    const normalize = (s: string) =>
      s.replaceAll(setting, '$SETTINGS').replaceAll(home, '$HOME')
    const expected = {
      code: result.status,
      stdout: normalize(result.stdout),
      stderr: normalize(result.stderr),
    }
    const rawStderr = expected.stderr
    const normalization =
      fixture === 'invalid' ? 'json-syntax-message' : undefined
    if (normalization)
      expected.stderr = expected.stderr.replace(
        /(is not valid JSON: )[^\n]*/,
        '$1<JSON syntax error>',
      )
    cli.push({
      name: `${fixture}: ${argv.join(' ')}`,
      argv,
      fixture,
      env,
      ...expected,
      ...(normalization ? { normalization, rawStderr } : {}),
    })
  }
  for (const argv of [
    ['--version'],
    ['-V'],
    ['--help'],
    ['-h'],
    ['echo', '--version'],
    ['-dV'],
    ['-Vd'],
    ['--unknown', '--version'],
    ['-s', '$SETTINGS', '--', '--version', '-c'],
    ['-c'],
    ['-s'],
    ['--settings'],
    ['--control-fd'],
    ['-c', 'echo hi', '--settings'],
    ['echo', '-c'],
    ['-dc'],
    ['--control-fd=2'],
    ['--control-fd', '-1'],
    ['--control-fd', '3e0'],
    ['--control-fd', ' 3 '],
    ['--control-fd', '0x10'],
    ['--control-fd', ''],
    ['--control-fd', 'NaN'],
    ['--control-fd', '2', '--version'],
    ['--settings', '--version'],
  ])
    run(argv)
  for (const argv of [
    ['proxy', '--version'],
    ['proxy', '--help', '--version'],
    ['proxy', '--ca-fd', '--version'],
    ['proxy', '--', '--version'],
    ['proxy', '--garbage', '--version'],
    ['proxy', '--ca-fd', '999999', '--version'],
    ['proxy'],
    ['proxy', '--listen'],
    ['proxy', '--decider-fd'],
    ['proxy', '--unknown'],
    ['proxy', 'oops'],
    ['proxy', '--decider-fd', '3'],
    ['proxy', '--decider-fd', '3', '--listen', 'bad'],
    ['proxy', '--decider-fd', '3', '--listen', 'host:65536'],
    ['proxy', '--decider-fd', '3', '--listen', '0.0.0.0:80'],
    ['proxy', '--decider-in', '3'],
    ['proxy', '--help'],
  ])
    run(argv)
  for (const fixture of [
    'missing',
    'empty',
    'whitespace',
    'invalid',
    'schema',
    'network',
    'root',
    'directory',
  ]) {
    run(['--settings', '$SETTINGS', '-c', 'echo hi'], fixture)
    run(['-s', '$SETTINGS', 'echo', 'hi'], fixture)
    run(['echo', '--settings=$SETTINGS', '--unknown', '--', '-d'], fixture)
    run(['-d', '--settings', '$SETTINGS', '-c', 'echo hi'], fixture)
  }
  for (const args of [
    [],
    ['-d'],
    ['-c', ''],
    ['--settings='],
    ['--settings', '$SETTINGS', '--', '--version'],
    ['--unknown', 'proxy', '--version'],
    ['--version=foo'],
    ['-hV'],
    ['-dV'],
    ['-sé'],
    ['-💩'],
    ['echo', '-dcfoo'],
    ['--unknown=x', '-s$SETTINGS', 'x'],
    ['--control-fd=0003', '-s', '$SETTINGS'],
    ['-s$SETTINGS', '--control-fd', '3'],
    ['--debug=true', '-s', '$SETTINGS'],
    ['--settings', '$SETTINGS', '-c', '--version'],
  ])
    run(['-s', '$SETTINGS', ...args])
  for (const argv of [
    ['echo', '--unknown', '-d'],
    ['-c', 'echo hi'],
    ['--', '-c', 'echo hi'],
    ['--settings=', '--version'],
  ])
    run(['-s', '$SETTINGS', ...argv])
  run(['--settings', '$SETTINGS', '-c', 'echo hi'], 'schema', { DEBUG: '1' })
  run(['-c'], 'missing', { SRT_DEBUG: 'true' })
  for (const argv of [
    ['--version', '-s'],
    ['--version', '--control-fd', '2'],
    ['proxy', '--', '-V'],
    ['--help', '--version'],
    ['-h', '-V'],
    ['--help', 'foo', '--version'],
    ['-h', '--', '--version'],
    ['--help', 'proxy'],
    ['--help', '-s'],
    ['proxy', '-V'],
    ['proxy', '-VV'],
    ['proxy', '--listn'],
    ['proxy', '--lisetn'],
    ['proxy', '--decider'],
    ['proxy', '--hlep'],
    ['--control-fd', '20'],
    ['--control-fd', '0'],
    ['--control-fd', '1'],
    ['--control-fd', '2'],
  ])
    run(argv)
  run(['--version'], 'defaultEmpty')
  run(['-c', 'echo hi'], 'defaultEmpty')
  run(['echo', 'hi'], 'defaultSchema')
  writeFileSync(join(out, 'cli.json'), JSON.stringify(cli, null, 2) + '\n')
  console.log(
    `CLI: ${cli.length} cases; config: ${config.length} cases, ${config.reduce((n, c) => n + c.issues.length, 0)} issues`,
  )
} finally {
  rmSync(temp, { recursive: true, force: true })
}
