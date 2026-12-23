// Run the renderer validators and real editor submit handlers without a window.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')

const scripts = new Map()
function load(file, imports = {}) {
  if (!scripts.has(file)) {
    let src = fs.readFileSync(path.join(__dirname, '../src/renderer/src', file), 'utf8')
    if (file === 'pages/ProxiesPage.tsx') src += '\nexport { NodeEditorForm }'
    scripts.set(file, new vm.Script(ts.transpile(src, {
      module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX
    }, file), { filename: file }))
  }
  const exports = {}
  const symbols = new Proxy({}, { get: (_, key) => key })
  scripts.get(file).runInNewContext({ exports, window: { hacbox: {} }, URL, require: id => imports[id] || symbols })
  return exports
}
const validation = load('utils/configInputs.ts')

test('resolver editor accepts explicit ports, IPv6 and encrypted resolver paths', () => {
  for (const addr of ['local', ' 192.0.2.1 ', '192.0.2.2:65535', '2001:db8::4', '[::1]:5353',
    'UDP://resolver.example:1', 'tcp://[::1]:54', 'tls://dns.example', 'quic://dns.example:8853',
    'https://dns.example:444/a%2Fb?tenant=A', 'h3://1.1.1.1/?q=a%20b']) {
    assert.equal(validation.validDnsAddress(addr), true, addr)
  }
  for (const addr of ['', ' ', 'tcp://', 'udp://:52', 'https:///dns-query', 'https://resolver.example:abc',
    'tls://dns.example:65536', 'h3://dns.example:0', 'tcp://dns.example:', '127.0.0.1:-1',
    'udp://a:1:2', 'https://[::1]oops', 'tcp://dns.example/path', 'http://resolver.example',
    '123.4.5.999', '[192.0.2.1]:53', 'dns..example', '-bad.org', '[2001:db8::1', 'https://secret@dns.example']) {
    assert.equal(validation.validDnsAddress(addr), false, addr)
  }
})

function editor(file, component, state, props) {
  let index = 0
  const data = []
  const strings = { directDnsLabel: 'direct', remoteDnsLabel: 'remote', accentColorNames: [] }
  const form = load(file, {
    react: {
      useMemo: fn => fn(), useEffect() {},
      useState(initial) {
        const i = index++
        if (!(i in data)) data[i] = typeof initial === 'function' ? initial() : initial
        return [data[i], next => { data[i] = typeof next === 'function' ? next(data[i]) : next }]
      }
    },
    'react/jsx-runtime': require('react/jsx-runtime'),
    '@/utils/configInputs': validation,
    '@/utils/macAccess': { macText: () => (_, __, en) => en },
    '@/store/useAppStore': { useAppStore: f => f(state) },
    '@/utils/identity': { isMacDesktop: true, macEdition: 'lab' },
    '@shared/mac-disclaimer': { macNotice: () => null },
    '@shared/types': { desktopNetwork: () => ({}), canMacHandoff: () => false },
    '@/i18n/strings': { resolveStrings: () => strings },
    '@/theme/palettes': { HACBOX_PALETTES: [{ name: 'test' }] }
  })[component]
  return () => {
    index = 0
    const inputs = []
    function visit(n) {
      if (Array.isArray(n)) return n.forEach(visit)
      if (!n?.props) return
      inputs.push({ ...n.props, tag: n.type })
      for (const key of ['left', 'right', 'children']) visit(n.props[key])
    }
    visit(form({ strings, ...props }))
    return inputs
  }
}

test('both DNS forms keep an invalid draft, reject Enter, then save only the corrected field', () => {
  for (const field of ['direct', 'remote']) {
    const writes = []
    const render = editor('pages/SettingsPage.tsx', 'SettingsPage', {
      settings: { directDns: 'local', remoteDns: 'local' }, updateSettings: patch => writes.push(patch)
    })
    render().find(n => n.title === field && n.valueText === 'local').onClick()
    render().find(n => n.tag === 'PrismTextField' && n.value === 'local').onChange('tcp://')
    assert.ok(render().some(n => n.role === 'alert' && n.children.includes('DNS')))
    render().find(n => n.tag === 'form').onSubmit({ preventDefault() {} })
    assert.equal(writes.length, 0)
    render().find(n => n.tag === 'PrismTextField' && n.value === 'tcp://').onChange(' [::1]:5353 ')
    render().find(n => n.tag === 'form').onSubmit({ preventDefault() {} })
    assert.deepEqual({ ...writes[0] }, { [field + 'Dns']: '[::1]:5353' })
  }
})

test('legacy blank CUSTOM node stays editable and cannot be submitted until corrected', () => {
  const writes = []
  const render = editor('pages/ProxiesPage.tsx', 'NodeEditorForm', {}, {
    profile: { id: 5, name: 'Legacy', config: { protocol: 'CUSTOM' } },
    allProfiles: [], policyGroups: [], onSave: node => writes.push(node)
  })
  const input = value => render().find(n => n.tag === 'SecretField').onChange(value)
  const submit = () => render().find(n => n.tag === 'form').onSubmit({ preventDefault() {} })
  for (const bad of ['', ' ', '[1]', 'null', '{"private":']) {
    input(bad)
    assert.equal(render().find(n => n.type === 'submit').disabled, true)
    assert.doesNotMatch(render().find(n => n.role === 'alert').children, /private/)
    submit()
  }
  assert.equal(writes.length, 0)
  const valid = '{"outbounds":[{"type":"direct"}]}'
  input(valid)
  submit()
  assert.equal(writes.length, 1)
  assert.equal(writes[0].id, 5)
  assert.equal(writes[0].config.rawSingBoxJson, valid)
})
