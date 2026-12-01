import { readFileSync } from 'node:fs'
import { randomBytes } from 'node:crypto'
import { createInterface } from 'node:readline'
import { rootCertificates } from 'node:tls'
import { createHttpProxyServer } from '../../src/sandbox/http-proxy.js'
import { createMitmCA, disposeMitmCASync } from '../../src/sandbox/mitm-ca.js'
import { matchesDomainPatternWithPort } from '../../src/sandbox/domain-pattern.js'

const config = JSON.parse(readFileSync(process.argv[2]!, 'utf8'))
const options = config.network.tlsTerminate
const ca = createMitmCA(options)
const token = randomBytes(16).toString('hex')
const roots = [...rootCertificates]
if (process.env.NODE_EXTRA_CA_CERTS) {
  roots.push(readFileSync(process.env.NODE_EXTRA_CA_CERTS, 'utf8'))
}
const proxy = createHttpProxyServer({
  filter: async () => true,
  mitmCA: ca,
  proxyAuthToken: token,
  tlsTerminateUpstreamCA: roots,
  shouldTerminateTLS: (host, port) =>
    !(options.excludeDomains ?? []).some((pattern: string) =>
      matchesDomainPatternWithPort(host, port, pattern),
    ),
  maxTerminatedTunnels: options.maxTunnels,
  tlsHandshakeTimeoutMs: options.handshakeTimeoutMs,
  requireHostMatch: config.network.requireHostMatch,
})
proxy.listen(0, '127.0.0.1', () => {
  const address = proxy.address() as { port: number }
  console.log(
    JSON.stringify({
      port: address.port,
      token,
      bundle: ca.trustBundlePath,
      cert: ca.certPath,
      key: ca.keyPath,
    }),
  )
})
createInterface({ input: process.stdin }).once('line', () => {
  proxy.closeAllConnections()
  proxy.close()
  disposeMitmCASync(ca)
  process.exit(0)
})
process.on('exit', () => disposeMitmCASync(ca))
