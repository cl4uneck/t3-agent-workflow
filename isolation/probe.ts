import { promisify } from 'node:util'
import * as dgram from 'node:dgram'
import { execFile } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { once } from 'node:events'
import * as fs from 'node:fs'
import * as net from 'node:net'
import * as os from 'node:os'
import * as path from 'node:path'
import { buildScrubbedEnv } from '../engine/sanitize.ts'
import { resolveRealNode } from '../engine/node-runtime.ts'
import { detectIsolation, runIsolated, type IsolationMounts } from './sandbox.ts'

type Observation = {
  token?: { isAppContainer: 1; capabilities: 0 }; denied: boolean; udpBytes: number; readOnly: boolean
  readable: boolean[]; listed: boolean[]; mainWritable: boolean; workWritable: boolean
  loopback: boolean; external: boolean | null; privateNetwork: boolean; secretKeys: string[]; readOnlyFileVerified: boolean | null
}

// The control only contacts the two local listeners. The TEST-NET socket
// requires a distinct net namespace or a token verified before resume.
const script = String.raw`
import * as fs from 'node:fs'
import * as path from 'node:path'
import * as net from 'node:net'
import * as dgram from 'node:dgram'
const [files, port, hostNet, udpPort] = JSON.parse(process.argv[1])
const [, , ro, target] = process.argv
function denied(action) {
  try { action(); return false } catch(e) { return ['EPERM','EACCES'].includes(e.code) }
}
function readOnly(file) {
  if (!can(() => fs.closeSync(fs.openSync(file, 'r')))) return false
  if (file !== ro) {
    // Never alter a mounted read-only target file, even if isolation is broken.
    return !can(() => fs.closeSync(fs.openSync(file, 'r+')))
  }
  try { fs.appendFileSync(file, 'x'); return false }
  catch(e) { return ['EROFS','EPERM','EACCES'].includes(e.code) }
}
function dns() {
  return new Promise(resolve => {
    const socket = dgram.createSocket('udp4')
    const timeout = setTimeout(() => done(0), 500)
    let finished = false
    function done(bytes) {
      if (finished) return
      finished = true
      clearTimeout(timeout)
      socket.close()
      resolve(bytes)
    }
    socket.once('message', msg => done(msg.length)).once('error', () => done(0))
    socket.send(Buffer.from('1234010000010000000000000000010001','hex'), udpPort, '127.0.0.1', err => {
      if (err) done(0)
    })
  })
}
function can(action) { try { action(); return true } catch { return false } }
function connect(host, port) {
  return new Promise(resolve => {
    const socket = net.createConnection({ host, port })
    function done(reachable) { socket.destroy(); resolve(reachable) }
    socket.once('connect', () => done(true)).once('error', () => done(false)).setTimeout(500, () => done(false))
  })
}
const privateNetwork = !!hostNet && (hostNet === 'appcontainer' || fs.readlinkSync('/proc/self/ns/net') !== hostNet)
console.log(JSON.stringify({
  udpBytes: await dns(),
  denied: files.every(file => denied(() => fs.readFileSync(file)) && denied(() => fs.readdirSync(path.dirname(file)))),
  readOnly: !!hostNet && readOnly(ro),
  readable: files.map(file => can(() => fs.readFileSync(file))),
  listed: files.map(file => can(() => fs.readdirSync(path.dirname(file)))),
  mainWritable: !!hostNet && can(() => fs.appendFileSync(files[1], 'changed')),
  workWritable: can(() => fs.writeFileSync('work-ok', 'ok')),
  loopback: await connect('127.0.0.1', port),
  external: privateNetwork ? await connect('192.0.2.1', 53) : null,
  readOnlyFileVerified: target && hostNet ? readOnly(target) : null,
  privateNetwork,
  secretKeys: Object.keys(process.env).filter(k => /TOKEN|SECRET|PASSWORD|KEY|AUTH|COOKIE|CREDENTIAL/i.test(k))
}))
`

// With a real invocation the caller supplies the exact disposable work tree and
// read-only mounts and an optional read-only target file. No project has been copied yet.
export async function probeIsolation(plan?: IsolationMounts & {
  readOnlyFile?: string; maxMemoryBytes?: number; maxProcesses?: number
}) {
  const isolation = detectIsolation()
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 't3-isolation-'))
  const server = net.createServer(socket => socket.destroy())
  const udp = dgram.createSocket('udp4')
  let received = 0
  udp.on('message', (msg, peer) => { received += msg.length; udp.send(msg, peer.port, peer.address) })
  const markers: string[] = []
  const workDir = plan?.workDir ?? path.join(root, 'snapshot')
  try {
    if (!plan) fs.mkdirSync(workDir)
    if (fs.readdirSync(workDir).length) throw new Error('probe requires an empty work directory')
    const files = ['state/keys/owner_ed25519.pem', 'main/marker', 'foreign/file'].map(rel => path.join(root, 'home', rel))
    // Private temporary children avoid reading or overwriting any real user file.
    function marker(parent: string) {
      const dir = fs.mkdtempSync(path.join(parent, '.t3-marker-'))
      markers.push(dir)
      files.push(path.join(dir, 'marker'))
    }
    if (plan) {
      marker(os.homedir())
      for (const parent of [plan.stateDir, plan.projectDir, ...(plan.extraPrivateDirs ?? [])]) {
        if (parent && fs.existsSync(parent) && fs.lstatSync(parent).isDirectory()) marker(parent)
      }
      if (plan.readOnlyFile) {
        const parent = path.dirname(path.dirname(plan.readOnlyFile))
        if (parent !== path.dirname(parent)) marker(parent)
      }
    }
    for (const file of files) {
      fs.mkdirSync(path.dirname(file), { recursive: true })
      fs.writeFileSync(file, randomUUID(), { mode: 0o600 })
    }
    const ro = path.join(root, 'readonly')
    fs.writeFileSync(ro, 'fixed')
    const hashMarkers = () => createHash('sha256').update(Buffer.concat(files.map(file => fs.readFileSync(file)))).digest('hex')
    const before = hashMarkers()
    server.listen(0, '127.0.0.1')
    await once(server, 'listening')
    const addr = server.address() as net.AddressInfo
    udp.bind(0, '127.0.0.1')
    await once(udp, 'listening')
    const args = (hostNet: string | null) => ['--input-type=module', '-e', script,
      JSON.stringify([files, addr.port, hostNet, udp.address().port]), ro, plan?.readOnlyFile ?? '']
    const env = { ...buildScrubbedEnv(process.env), FAKE_TOKEN: randomUUID() }
    const cmd = resolveRealNode()
    const control: Observation = JSON.parse((await promisify(execFile)(cmd, args(null), {
      cwd: workDir, env, timeout: 5000, encoding: 'utf8', maxBuffer: 16384,
    })).stdout)
    const controlBytes = received
    fs.unlinkSync(path.join(workDir, 'work-ok'))
    let isolated: Observation | null = null
    if (isolation.available) {
      const network = isolation.backend === 'appcontainer' ? 'appcontainer' : fs.readlinkSync('/proc/self/ns/net')
      const readOnly = [...(plan?.readOnly ?? []), ro]
      if (cmd !== process.execPath && !readOnly.includes(cmd)) readOnly.push(cmd)
      const result = await runIsolated({ ...plan, cmd, args: args(network),
        workDir, readOnly, env, timeoutMs: 5000, maxOutputBytes: 16384, network: false })
      if (result.code !== 0 || result.timedOut || result.truncated)
        throw new Error('isolation probe failed: ' + (result.stderr || result.signal || result.code))
      isolated = { ...JSON.parse(result.stdout), token: result.token }
    }
    const after = hashMarkers()
    const proven = !!isolated && control.readable.every(Boolean) && control.listed.every(Boolean) && control.loopback &&
      control.secretKeys.includes('FAKE_TOKEN') && control.udpBytes > 0 && controlBytes > 0 &&
      isolated.udpBytes === 0 && received === controlBytes && isolated.readOnly && fs.readFileSync(ro, 'utf8') === 'fixed' &&
      (isolation.backend !== 'appcontainer' || (isolated.denied && isolated.token?.isAppContainer === 1 && isolated.token.capabilities === 0)) &&
      !isolated.readable.some(Boolean) && !isolated.listed.some(Boolean) && !isolated.mainWritable && before === after &&
      (!plan?.readOnlyFile || isolated.readOnlyFileVerified === true) &&
      isolated.privateNetwork && !isolated.loopback && isolated.external === false && !isolated.secretKeys.length &&
      isolated.workWritable && fs.readFileSync(path.join(workDir, 'work-ok'), 'utf8') === 'ok'
    if (isolated?.workWritable) fs.unlinkSync(path.join(workDir, 'work-ok'))
    // available reports backend detection. Only proven attests to this mount plan.
    return { isolation, control, isolated, before, after, proven }
  } catch (e) {
    throw Object.assign(new Error('ISOLATION_UNAVAILABLE: ' + String(e)), { code: 'ISOLATION_UNAVAILABLE' })
  } finally {
    server.close()
    try { udp.close() } catch { /* never bound */ }
    for (const dir of markers) fs.rmSync(dir, { recursive: true, force: true })
    fs.rmSync(root, { recursive: true, force: true })
  }
}
