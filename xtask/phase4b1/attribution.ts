import {
  SandboxManager,
  registerCommandText,
} from '../../src/sandbox/sandbox-manager.js'
import { encodeSandboxedCommand } from '../../src/sandbox/sandbox-utils.js'
import net from 'node:net'
const config = {
  network: {
    allowedDomains: [],
    deniedDomains: ['bad.example.com'],
    deniedDomainReasons: { 'bad.example.com': 'fixture denial' },
  },
  filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
  ignoreViolations: {
    '* one': ['unused'],
    '*': ['global'],
    'ignored-command': ['bad.example.com'],
  },
}
await SandboxManager.initialize(config)
await SandboxManager.wrapWithSandbox('echo fixture')
const port = SandboxManager.getProxyPort()!
const token = SandboxManager.getProxyAuthToken()!
const id = 'fixture-command-id'
registerCommandText('first-command', { commandId: id })
for (const user of [
  'srt.' + encodeSandboxedCommand(id),
  'srt.' + encodeSandboxedCommand('ignored-command'),
  'srt.' + encodeSandboxedCommand('other-command'),
  'srt',
]) {
  await new Promise<void>((resolve, reject) => {
    const socket = net.connect(port, '127.0.0.1', () =>
      socket.write(
        `CONNECT bad.example.com:443 HTTP/1.1\r\nHost: bad.example.com:443\r\nProxy-Authorization: Basic ${Buffer.from(user + ':' + token).toString('base64')}\r\n\r\n`,
      ),
    )
    socket.on('data', () => {})
    socket.on('end', resolve)
    socket.on('error', reject)
  })
}
SandboxManager.updateConfig({
  ...config,
  network: {
    ...config.network,
    deniedDomains: ['global.example.com'],
    deniedDomainReasons: { 'global.example.com': 'global' },
  },
})
await new Promise<void>((resolve, reject) => {
  const socket = net.connect(port, '127.0.0.1', () =>
    socket.write(
      `CONNECT global.example.com:443 HTTP/1.1\r\nHost: global.example.com:443\r\nProxy-Authorization: Basic ${Buffer.from('srt:' + token).toString('base64')}\r\n\r\n`,
    ),
  )
  socket.on('data', () => {})
  socket.on('end', resolve)
  socket.on('error', reject)
})
const events = SandboxManager.getSandboxViolationStore()
  .getViolations()
  .map(({ line, command, encodedCommand }) => ({
    line,
    command: command ?? null,
    encodedCommand: encodedCommand ?? null,
  }))
console.log(
  JSON.stringify({
    events,
    annotation: SandboxManager.annotateStderrWithSandboxFailures(id, 'stderr'),
    otherAnnotation: SandboxManager.annotateStderrWithSandboxFailures(
      'absent',
      'stderr',
    ),
  }),
)
await SandboxManager.reset()
