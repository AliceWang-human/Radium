// Run the real locale resolver with the same navigator as the view fixture.
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const { Script } = require('node:vm')
const ts = require('typescript')
const filename = join(__dirname, '../../src/renderer/src/i18n/locale.ts')
const script = new Script(ts.transpile(readFileSync(filename, 'utf8'), {
  module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022
}, filename), { filename })
module.exports = navigator => {
  const exports = {}
  script.runInNewContext({ exports, navigator })
  return exports
}
