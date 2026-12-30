// Compatibility fixture for the published Mac desktop. These test data never
// participate in command dispatch or authorization.
import { test } from 'node:test'
import { entries } from './rpc-fixture.cjs'
import assert from 'node:assert/strict'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = fileURLToPath(new URL('../', import.meta.url))
const read = file => readFileSync(join(root, file), 'utf8')
const names = text => text.trim().split(/\s+/).sort()
const list = select => entries.filter(select).map(item => item.name).sort()
const original = {
  Network: names(`
    privilege/install privilege/uninstall
  `),
  Interactive: names(`
    apps/bundles apps/installed apps/running apps/syncLocalTool connections/close
    connections/closeAll core/reload core/start core/stop egress/inspect import/text
    localPort/check localPort/forgetTool localPort/suggest policy/testGroup
    ruleset/delete ruleset/save ruleset/update ruleset/updateAll settings/update
    subscription/add subscription/importRaw subscription/refresh subscription/refreshAll
    sync/inspect sync/pull sync/push sync/test tailscale/logout tailscale/ping
    tailscale/setExitNode urltest/batch
  `),
  Smoke: names(`
    config/undo connections/list core/checkConfig core/previewConfig group/activate
    group/delete group/edit group/save localPort/tools logs/clear logs/recent
    logs/setStream policy/applyTemplate policy/delete policy/list policy/reorder
    policy/runtimeGroups policy/save policy/select privilege/status profile/delete
    profile/exportLink profile/save profile/select profiles/clearLatencies
    profiles/deduplicate profiles/deleteTimedOut profiles/exportLinks
    profiles/resetTraffic routingProfile/delete routingProfile/duplicate
    routingProfile/save routingProfile/select rule/delete rule/resetDefaults rule/save
    ruleset/list state/get tailscale/status traffic/reset traffic/stats urltest/cancel
  `),
  Trial: names(`
    connections/list localPort/tools logs/recent logs/setStream policy/list
    policy/runtimeGroups privilege/status ruleset/list state/get tailscale/status
    traffic/stats
  `),
}

test('published commands retain their exact audience, extra operation calls are explicit', () => {
  const status = ['operation/ack', 'operation/get', 'operation/list']
  assert.deepEqual(list(m => m.gate === 'Smoke'), [...original.Smoke, 'rule/explain', 'rule/swapOrder', 'settings/preview', 'config/activity'].sort())
  assert.deepEqual(list(m => m.gate === 'Network'), original.Network)
  assert.deepEqual(list(m => m.gate === 'Interactive'), [...original.Interactive, 'core/reclaimSystemProxy','core/resetNetwork', ...status, 'operation/cancel'].sort())
  assert.deepEqual(list(m => m.trial), [...original.Trial, ...status].sort())
  assert.deepEqual(list(m => m.gate === 'Private'), names(`
    auth ping core/prepareBackground core/cancelBackground core/exitBackground core/powerEvent
    core/freezeWrites core/thawWrites dashboard/open backup/import backup/export backup/preview
  `))
  assert.equal(new Set(entries.map(m => m.name)).size, entries.length)
  assert.equal(entries.length, 98)
  assert.deepEqual(list(m => m.trial && ['Change','Tracked'].includes(m.effect)), [])
  assert.deepEqual(list(m => m.wait === 'STOP'), ['core/exitBackground','core/stop'])
  assert.deepEqual(list(m => m.wait === '150'), original.Network)
  assert.ok(entries.every(m => ['6','10','12','35','100','150','STOP'].includes(m.wait)))
})

test('each Mac command has a core destination and only registered writes use result recovery', () => {
  const directory = 'core-daemon/internal/rpc'
  const go = readdirSync(join(root,directory))
    .filter(name => name.endsWith('.go') && !name.endsWith('_test.go') && !name.endsWith('_windows.go'))
    .map(name => read(join(directory,name))).join('\n')
  const commands = new Set([...go.matchAll(/(?:^\s*case\s+|req\.Method ==\s*)((?:"[a-zA-Z0-9/]+"(?:,\s*)?)+)/gm)]
    .flatMap(match => [...match[1].matchAll(/"([^"]+)"/g)].map(m => m[1])))
  assert.deepEqual(list(m => !commands.has(m.name)), [])
  const ops = read(directory + '/operations.go')
  const handled = ops.match(/case ([^:\n]+):\s+var p operationParams\s+if len\(req\.Params\)/)
  assert.ok(handled)
  const tracked = list(m => m.effect === 'Tracked')
  assert.deepEqual([...handled[1].matchAll(/"([^"]+)"/g)].map(m => m[1]).sort(), tracked)
  const bridge = read('desktop/src/shared/operations.ts')
  const batch = bridge.match(/const batch = '([^']+)'/)[1]
  const registered = bridge.match(/const tracked = new Set\(\[([^\]]+)\]\)/)[1].replace(/\bbatch\b/, "'"+batch+"'")
  assert.deepEqual([...registered.matchAll(/'([^']+)'/g)].map(m => m[1]).sort(), tracked)
  assert.deepEqual(tracked, ['backup/import','ruleset/updateAll','subscription/refreshAll','sync/pull','sync/push'])
  assert.ok(entries.filter(m => tracked.includes(m.name)).every(m => m.wait === '100'))
})
