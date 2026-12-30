import { test } from 'node:test'
import assert from 'node:assert/strict'
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkRelease } from './radium-release.mjs'

const root = fileURLToPath(new URL('../', import.meta.url))
const cfg = 'rust-desktop/tauri.network.conf.json'
const updater = 'rust-desktop/src/updater/release.rs'
const base = checkRelease(root)
const notes = 'docs/releases/' + base.tag + '.md'
const view = 'desktop/src/renderer/src/utils/radiumRelease.ts'
function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), 'radium-release-'))
  t.after(() => rmSync(dir, { force:true, recursive:true }))
  for (const file of [cfg, updater, 'rust-desktop/compatibility.json', 'desktop/src/shared/mac-release.json',
    'rust-desktop/src/install/verify.rs', 'rust-desktop/Cargo.toml', 'rust-desktop/Cargo.lock', notes, view]) {
    mkdirSync(dirname(join(dir,file)), { recursive:true })
    copyFileSync(join(root,file),join(dir,file))
  }
  return {
    read: file => readFileSync(join(dir,file),'utf8'),
    write: (file,text) => writeFileSync(join(dir,file),text),
    check: options => checkRelease(dir,options)
  }
}

test('a future local version updates the packages and embedded notes together', t => {
  const {read, write, check} = fixture(t)
  const version = '9.8.7'
  write(cfg, JSON.stringify({...JSON.parse(read(cfg)), version}))
  write('docs/releases/v' + version + '.md',read(notes).replaceAll(base.version,version))
  assert.throws(()=>check(),/stale/)
  check({write:true})
  assert.equal(check().version,version)
  assert.match(read(view),/v9\.8\.7\.md/)
  for (const file of ['rust-desktop/Cargo.toml','rust-desktop/Cargo.lock']) {
    assert.match(read(file),/name = "barium-rust-desktop"\nversion = "9\.8\.7"/)
  }
})

test('release verification rejects identity, translation, channel and origin drift', t => {
  const {read, write, check} = fixture(t)
  for (const options of [{tag:'other'},{asset:'other.dmg'},{channel:'unknown'},{qaFeed:'x'},{failBoot:1},{failSwap:'1'}]) {
    assert.throws(()=>check(options),/Radium release/)
  }
  assert.equal(check({channel:'qa-updater',qaFeed:'a'.repeat(64)}).tag,base.tag)
  for (const [file,mutate] of [
    [cfg, s=>JSON.stringify({...JSON.parse(s),identifier:'other'})],
    ['desktop/src/shared/mac-release.json',s=>JSON.stringify({...JSON.parse(s),syncFolder:'other'})],
    [notes,s=>s + '\n## English\nextra\n'],
    [notes,s=>s.slice(0,s.indexOf('## English'))],
    [notes,s=>s + '\nBuild 1\n'],
    [updater,s=>s.replaceAll('AliceWang-human','other')],
    [view,s=>s+'// stale\n']
  ]) {
    const initial=read(file)
    write(file,mutate(initial))
    assert.throws(()=>check(),/Radium release/)
    write(file,initial)
    assert.deepEqual(check(),base)
  }
})

test('only the QA channel accepts the installed release and next local patch as fixtures', t => {
  const {check} = fixture(t)
  const [major, minor, patch] = base.version.split('.')
  const channel = 'qa-updater'
  for (const qaVersion of [base.version, [major, minor, Number(patch) + 1].join('.')]) {
    assert.equal(check({channel, qaVersion}).version, base.version)
    assert.throws(() => check({qaVersion}), /QA input/)
  }
  for (const qaVersion of ['', '1.00.4', 'not-a-version', '8.9.10', '../1.0.4']) {
    assert.throws(() => check({channel, qaVersion}), /invalid fixture version/)
  }
  assert.throws(() => check({channel, qaFeed:'bad'}), /invalid fixture digest/)
})

test('a repack of the same release must match its macOS revision', t => {
  const { read, write, check } = fixture(t)
  const config = JSON.parse(read(cfg))
  const revision = config.bundle.macOS.bundleVersion
  assert.equal(check({ revision }).version, base.version)
  assert.throws(() => check({ revision: String(Number(revision) - 1) }), /unexpected macOS bundle revision/)
  assert.throws(() => check({ channel: 'qa-updater', revision }), /unexpected macOS bundle revision/)
  for (const invalid of [undefined, '', '0', '035', '1.0.5', 35, '10000']) {
    config.bundle.macOS.bundleVersion = invalid
    write(cfg, JSON.stringify(config))
    assert.throws(() => check(), /invalid macOS bundle revision/)
  }
})
