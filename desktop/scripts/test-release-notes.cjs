// Offline. Render the actual TSX with React, substituting only the Electron bridge and dialog chrome.
const assert = require('node:assert/strict')
const fs = require('node:fs')
const path = require('node:path')
const { test } = require('node:test')
const vm = require('node:vm')
const ts = require('typescript')
const React = require('react')
const { renderToStaticMarkup } = require('react-dom/server')

function fixture(appName = 'Barium') {
  const opened = []
  const links = []
  const runtime = require('react/jsx-runtime')
  const modules = {
    react: React,
    '@/utils/identity': { appName },
    'react/jsx-runtime': {
      ...runtime,
      jsx(type, props, key) {
        if (props.role === 'link') links.push(props)
        return runtime.jsx(type, props, key)
      }
    },
    '@/i18n/strings': { resolveStrings: () => ({ updatePromptNoNotes: '暂无说明' }) },
    '@/prism/HacIcon': { HacIcon: () => null },
    '@/prism/PrismKit': { PrismModalPortal: ({ children }) => children, PrismPillButton: () => null }
  }
  function load(name) {
    const file = path.join(__dirname, '../src/renderer/src/components', name.startsWith('../utils/') ? name + '.ts' : name + '.tsx')
    const code = ts.transpile(fs.readFileSync(file, 'utf8'), {
      module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, jsx: ts.JsxEmit.ReactJSX, esModuleInterop: true
    }, file)
    const exports = {}
    new vm.Script(code, { filename: file }).runInNewContext({
      exports, URL, require: id => modules[id],
      window: { hacbox: { openExternal: async url => { opened.push(url) } } }
    })
    modules['@/components/' + name] = exports
    return exports[name]
  }
  modules['@/i18n/locale'] = require('./test-support/locale.cjs')()
  for (const name of ['macAccess', 'radiumNotes']) {
    load('../utils/' + name)
    modules['@/utils/' + name] = modules['@/components/../utils/' + name]
  }
  const Notes = load('ReleaseNotesMarkdown')
  modules['@/assets/Radium_512x512.png'] = 'Radium_512x512.png'
  load('RadiumAnimatedIcon')
  const Dialog = load('StartupUpdateDialog')
  return {
    opened, links,
    render: text => renderToStaticMarkup(React.createElement(Notes, { text })),
    startup: (releaseNotes, language) => renderToStaticMarkup(React.createElement(Dialog, {
      open: true, language, currentVersion: '1.0.2', latestVersion: '1.0.3', releaseNotes
    }))
  }
}

test('release headings, paragraphs, emphasis and lists render in Chinese and English', () => {
  const { render } = fixture()
  const html = render([
    '# Barium v1.0.3', '', '## 修复连接时的内核崩溃', '此前出现 `Core output closed`。',
    '- 保留 **现有连接**', '- 提示 *端口冲突*', '', '#### Barium for macOS',
    '3. Open **Tools → Settings**', '4. Select _Reauthorize_.'
  ].join('\r\n'))
  assert.match(html, /<h1[^>]*>Barium v1.0.3<\/h1>/)
  assert.match(html, /<h2[^>]*>修复连接时的内核崩溃<\/h2>/)
  assert.match(html, /<p>此前出现 <code[^>]*>Core output closed<\/code>。<\/p>/)
  assert.match(html, /<ul[^>]*><li>保留 <strong[^>]*>现有连接<\/strong><\/li><li>提示 <em>端口冲突<\/em>/)
  assert.match(html, /<h4[^>]*>Barium for macOS<\/h4>/)
  assert.match(html, /<ol start="3"[^>]*>.*<em>Reauthorize<\/em>/)
  assert.doesNotMatch(html, /#|\*|`/)
})

test('tables scroll and fenced code stays literal', () => {
  const { render } = fixture()
  const html = render([
    '| 系统 | 版本 |', '| :--- | ---: |', '| macOS | **13+** |', '',
    '> Apple Silicon', '---', '```log', '# raw **log** <tag>', '```'
  ].join('\n'))
  assert.match(html, /overflow-x-auto"><table/)
  assert.match(html, /<th [^>]*>系统<\/th>/)
  assert.match(html, /<td [^>]*><strong[^>]*>13\+<\/strong>/)
  assert.match(html, /<blockquote[^>]*>Apple Silicon<\/blockquote><hr/)
  assert.match(html, /<pre[^>]*><code># raw \*\*log\*\* &lt;tag&gt;<\/code>/)
})

test('release links only go through openExternal after explicit clicks', () => {
  const { render, links, opened } = fixture()
  const guide = 'https://github.com/AliceWang-human/Barium/blob/v1.0.3/docs/guide.md'
  const apple = 'https://support.apple.com/zh-cn/102445'
  const html = render('[安装说明](' + guide + ') · [Apple](' + apple + ')')
  assert.match(html, /role="link".*>安装说明<\/button>/)
  assert.equal(links.length, 2)
  assert.deepEqual(opened, [])
  for (const link of links) link.onClick()
  assert.deepEqual(opened, [guide, apple])
})

test('untrusted release content cannot load images, execute HTML or open unexpected destinations', () => {
  const { render, links, opened } = fixture()
  const html = render([
    '<img src="https://host.invalid" onerror="alert(1)"><script>alert(1)</script>',
    '![alt](https://github.com/pixel.png) [file](file:///tmp/app) [data](data:text/html,abc)',
    '[bad](javascript:alert) [bad](http://github.com) [bad](https://github.com.evil.invalid)',
    '[bad](https://github.com@evil.invalid) [bad](https://user@github.com) [bad](https://github.com:8080)',
    '[bad](//github.com) [bad](about:blank) [bad](https://)'
  ].join('\n'))
  assert.match(html, /&lt;img/)
  assert.match(html, /alt/)
  assert.doesNotMatch(html, /<(img|script|a |button|iframe|style|svg)\b|pixel\.png/)
  assert.deepEqual(links, [])
  assert.deepEqual(opened, [])
})

test('the startup dialog scrolls through the same rendered notes beyond line 12 and has a localized empty state', () => {
  const { startup, render } = fixture()
  const notes = '# Barium\n' + '- Test\n'.repeat(14) + '## 安装说明'
  const html = startup(notes)
  assert.ok(html.includes(render(notes)))
  assert.match(html, /max-h-\[176px\] overflow-y-auto/)
  assert.match(html, /<h2[^>]*>安装说明<\/h2>/)
  assert.match(startup('  \r\n '), /暂无说明/)
})

test('Radium update prompt keeps decorative motion and leaves the connection dot to the Dock', () => {
  const { startup } = fixture('Radium')
  assert.match(startup('', 'EN'), /radium-halo.*radium-logo.*radium-artwork.*Radium_512x512.png.*radium-ink.*radium-wave/)
  assert.doesNotMatch(startup('', 'EN'), /radium-(status-dot|orbit|rim)/)
  assert.doesNotMatch(fixture().startup('', 'EN'), /radium-icon-wrapper/)
})

test('Radium startup prompt never mixes release translations', () => {
  const { startup } = fixture('Radium')
  const body = '## 简体中文\n简体内容\n## 繁體中文\n繁體內容\n## English\nEnglish text'
  for (const [language, content, other] of [
    ['EN', /English text/, /简体内容|繁體內容/],
    ['ZH_TW', /繁體內容/, /简体内容|English text/],
    ['ZH_CN', /简体内容/, /繁體內容|English text/]
  ]) {
    const html = startup(body, language)
    assert.match(html, content)
    assert.doesNotMatch(html, other)
  }
  assert.match(startup('## English\nEnglish text', 'ZH_CN'), /暂无说明/)
})
