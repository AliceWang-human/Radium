// Run with node scripts/test-background.cjs. Only local test listeners are used.
const assert = require('node:assert/strict')
const { once } = require('node:events')
const fs = require('node:fs')
const net = require('node:net')
const os = require('node:os')
const path = require('node:path')
const readline = require('node:readline')
const vm = require('node:vm')
const ts = require('typescript')

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'hacbox-background-'))
const app = { getPath: () => root, getAppPath: () => root }
const sandbox = {
  exports: {}, process, console, AbortSignal, setTimeout, clearTimeout,
  require(id) {
    if (id === 'electron') return { app }
    if (id === '../shared/mac-lab.json') return require('../src/shared/mac-lab.json')
    if (id === '../shared/types') return {}
    if (id === 'node:child_process') return { spawn: () => assert.fail('unexpected child process') }
    return require(id)
  }
}
const source = fs.readFileSync(path.join(__dirname, '../src/main/core-client.ts'), 'utf8')
vm.runInNewContext(ts.transpile(source, {
  module: ts.ModuleKind.CommonJS,
  target: ts.ScriptTarget.ES2022,
  esModuleInterop: true
}), sandbox)
const { CoreClient } = sandbox.exports
const dir = path.join(root, process.platform === 'darwin' ? require('../src/shared/mac-lab.json').dataName : 'HacBox')
const file = path.join(dir, 'background-endpoint.json')

async function check(mode) {
  const calls = []
  const client = new CoreClient()
  client.getExpectedBinaryInfo = async () => ({ sha256: 'current', mtimeMs: null })
  client.spawnStdioCore = async () => {
    assert.ok(!fs.existsSync(file), 'previous owner has not finished shutting down')
    calls.push('spawn')
    if (mode === 'upgrade-start-fail') {
      client.sendRawCall = async (method) => {
        calls.push('new:' + method)
        if (method === 'state/get') return { status: { state: 'STOPPED' } }
        if (method === 'core/start') throw new Error('TUN mode requires root authorization')
        return true
      }
    }
  }
  const server = net.createServer((socket) => {
    socket.on('error', () => socket.destroy())
    readline.createInterface({ input: socket }).on('line', (line) => {
      const { id, method, params } = JSON.parse(line)
      calls.push(method)
      let result = true
      if (method === 'auth') {
        assert.equal(params.token, 'test-only')
        if (mode === 'timeout') return
        result = { ok: mode !== 'denied', background: mode !== 'service', pid: process.pid }
      }
      if (method === 'state/get') result = { status: { state: mode === 'upgrade-start-fail' ? 'RUNNING' : 'STOPPED' } }
      socket.write(JSON.stringify({ id, result }) + '\n')
      if (method === 'core/exitBackground') {
        setTimeout(() => {
          fs.unlinkSync(file)
          socket.end()
        }, 40)
      }
    })
  })
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  fs.writeFileSync(file, JSON.stringify({
    addr: '127.0.0.1:' + server.address().port,
    token: 'test-only',
    pid: process.pid,
    binaryPath: client.coreBinaryPath,
    binarySha256: mode === 'upgrade' || mode === 'upgrade-start-fail' ? 'old' : 'current'
  }))
  try {
    if (mode === 'reused-pid') {
      await new Promise(resolve => server.close(resolve))
      await client.connect()
      assert.deepEqual(calls, ['spawn'])
    } else if (['denied', 'timeout', 'service'].includes(mode)) {
      await assert.rejects(client.connect())
      assert.deepEqual(calls, ['auth'])
      assert.ok(fs.existsSync(file))
    } else if (mode === 'upgrade') {
      await client.connect()
      assert.deepEqual(calls, ['auth', 'state/get', 'core/exitBackground', 'spawn'])
    } else if (mode === 'upgrade-start-fail') {
      await client.connect()
      assert.deepEqual(calls, ['auth', 'state/get', 'core/exitBackground', 'spawn', 'new:state/get', 'new:core/start'])
    } else {
      await client.connect()
      await client.call(mode)
      const results = await Promise.all([client.reconnect(), client.connect()])
      if (process.platform === 'darwin') {
        // Installing or removing the Mac network helper keeps the user core.
        assert.deepEqual(calls, ['auth', mode, 'auth'])
        assert.ok(results.every(result => result.mode === 'service'))
        assert.ok(fs.existsSync(file))
        await client.shutdown()
        assert.deepEqual(calls, ['auth', mode, 'auth', 'core/exitBackground'])
        assert.ok(!fs.existsSync(file))
      } else {
        assert.deepEqual(calls, ['auth', mode, 'core/exitBackground', 'spawn'])
      }
    }
  } finally {
    await client.shutdown()
    server.close()
    if (fs.existsSync(file)) fs.unlinkSync(file)
  }
}

async function run() {
  fs.mkdirSync(dir)
  try {
    for (const mode of ['reused-pid', 'denied', 'timeout', 'service', 'upgrade', 'upgrade-start-fail', 'privilege/install', 'privilege/uninstall']) {
      await check(mode)
    }
    console.log('Background core lifecycle checks passed')
  } finally {
    fs.rmdirSync(dir)
    fs.rmdirSync(root)
  }
}

run().catch((err) => {
  console.error(err)
  process.exitCode = 1
})
