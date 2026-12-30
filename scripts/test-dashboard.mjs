import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { runInNewContext } from 'node:vm'

const source = readFileSync(new URL('./macos/dashboard/radium.js', import.meta.url), 'utf8')
const storage = source.slice(0, source.indexOf('async function openDashboard')) + 'dashboardStorage'

test('the local dashboard persists only enumerated UI preferences', () => {
  const disk = new Map()
  const make = runInNewContext(storage, { window: { localStorage: {
    getItem: k => disk.get(k), setItem: (k, v) => disk.set(k, v), removeItem: k => disk.delete(k)
  } } })
  const panel = make([{secret:'one-session'}])
  const name = 'sing-box-dashboard.'
  assert.ok(panel.getItem(name + 'servers').includes('one-session'))
  panel.setItem(name + 'servers', 'private')
  panel.setItem(name + 'language', 'zh-Hans')
  panel.setItem(name + 'theme', 'dark')
  panel.setItem(name + 'theme', 'private')
  panel.setItem(name + 'custom', 'private')
  assert.deepEqual([...disk.values()], ['zh-Hans', 'dark'])
  const fresh = make([])
  assert.equal(fresh.getItem(name + 'theme'), 'dark')
  assert.equal(fresh.getItem(name + 'language'), 'zh-Hans')
  assert.ok(!fresh.getItem(name + 'servers').includes('private'))
  fresh.clear()
  assert.equal(disk.size, 0)
})

test('disabled storage does not prevent the one-time handoff', () => {
  const make = runInNewContext(storage, {window:{ get localStorage() { throw Error('denied') } }})
  assert.ok(make([{secret:'transient'}]).getItem('sing-box-dashboard.servers').includes('transient'))
})
