// 使用真实 wrapped command 的环境验证 streaming 拒绝与违规事件。
import { SandboxManager } from '../../src/index.ts'
import { spawn } from 'node:child_process'

const config = {
  network: {
    allowedDomains: ['localhost', '127.0.0.1'],
    deniedDomains: [],
    tlsTerminate: {},
  },
  filesystem: { denyRead: [], allowRead: [], allowWrite: [], denyWrite: [] },
  credentials: {
    envVars: [
      { name: 'AWS_ACCESS_KEY_ID', mode: 'mask', injectHosts: ['localhost'] },
      {
        name: 'AWS_SECRET_ACCESS_KEY',
        mode: 'mask',
        injectHosts: ['localhost'],
      },
      { name: 'AWS_SESSION_TOKEN', mode: 'mask', injectHosts: ['localhost'] },
    ],
  },
}
await SandboxManager.initialize(
  config as Parameters<typeof SandboxManager.initialize>[0],
)
try {
  const port = Number(process.env.HTTPS_PORT)
  if (!Number.isInteger(port) || port < 1 || port > 65535)
    throw new Error('invalid HTTPS_PORT')
  const command = `SIG_CONTENT_SHA256=STREAMING-AWS4-HMAC-SHA256-PAYLOAD TARGET_URL=https://localhost:${port}/bucket/key node /tmp/srt-verify-phase4b1/sigclient_nv.mjs`
  const wrapped = await SandboxManager.wrapWithSandbox(command)
  const result = await new Promise<{ code: number | null; stdout: string }>(
    (resolve, reject) => {
      const child = spawn('/bin/sh', ['-c', wrapped], { env: process.env })
      let stdout = ''
      child.stdout.on('data', data => {
        stdout += data
      })
      child.stderr.resume()
      child.on('error', reject)
      child.on('exit', code => resolve({ code, stdout }))
    },
  )
  if (result.code !== 0) throw new Error('streaming client failed')
  const response = JSON.parse(result.stdout.split('\n')[0])
  console.log(
    JSON.stringify({
      status: response.status,
      events: SandboxManager.getSandboxViolationStore().getViolations().length,
      annotate: SandboxManager.annotateStderrWithSandboxFailures(
        command,
        'stderr',
      ),
    }),
  )
} finally {
  await SandboxManager.reset()
}
