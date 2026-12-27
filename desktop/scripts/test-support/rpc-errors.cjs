// The same boundary code and schema run in every renderer fixture.
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const { runInNewContext } = require('node:vm')
const ts = require('typescript')
const schema = require('../../../core-daemon/internal/rpc/public_errors.json')
const filename = join(__dirname, '../../src/shared/rpc-errors.ts')
const script = ts.transpile(readFileSync(filename, 'utf8'), {
  module: ts.ModuleKind.CommonJS, target: ts.ScriptTarget.ES2022, esModuleInterop: true
}, filename)
runInNewContext(script, {
  exports,
  require(id) {
    if (id === '../../../core-daemon/internal/rpc/public_errors.json') return schema
    throw new Error('Unexpected dependency ' + id)
  }
}, {filename})
