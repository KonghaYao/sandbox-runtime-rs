// CLI 不导出违规 store；仅此开发期 oracle 使用只读 TS 库接口取证。
import { SandboxManager } from '../../src/sandbox/sandbox-manager.js'
import { connect } from 'node:net'

const config = {
  network: {
    allowedDomains: ['127.0.0.1'],
    deniedDomains: ['bad.example.com'],
    deniedDomainReasons: {
      'bad.example.com': 'Use the approved service instead',
    },
    requireHostMatch: true,
    refuseOpaqueTunnels: true,
  },
  filesystem: { denyRead: [], allowWrite: [], denyWrite: [] },
}
await SandboxManager.initialize(config)
const token = SandboxManager.getProxyAuthToken()!
const port = SandboxManager.getProxyPort()!
const auth = Buffer.from(`srt:${token}`).toString('base64')
async function request(method: string, target: string, host: string) {
  await new Promise<void>((resolve, reject) => {
    const socket = connect(port, '127.0.0.1', () => {
      socket.write(
        `${method} ${target} HTTP/1.1\r\nHost: ${host}\r\nProxy-Authorization: Basic ${auth}\r\nConnection: close\r\n\r\n`,
      )
    })
    socket.on('data', () => {})
    socket.once('end', resolve)
    socket.once('error', reject)
  })
}
try {
  await request(
    'GET',
    'http://bad.example.com:12345/path',
    'bad.example.com:12345',
  )
  await request(
    'GET',
    'http://other.example.com:12345/path',
    'other.example.com:12345',
  )
  await request(
    'GET',
    'http://127.0.0.1:12345/path?hidden=value',
    'other.example.com:12345',
  )
  await request('CONNECT', '127.0.0.1:12345', '127.0.0.1:12345')
  console.log(
    JSON.stringify(
      SandboxManager.getSandboxViolationStore()
        .getViolations()
        .map(v => v.line),
    ),
  )
} finally {
  await SandboxManager.reset()
}
