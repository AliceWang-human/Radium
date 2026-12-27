// Read-only contract inspection for the menu and offline compatibility tests.
const { readFileSync } = require('node:fs')
const { join } = require('node:path')
const read = file => readFileSync(join(__dirname, '..', file), 'utf8')
const catalog = read('rust-desktop/src/core/commands.rs')
const entries = [...catalog.matchAll(/^\s*"([a-zA-Z0-9/]+)" => \((\w+), (\w+), (\w+), (true|false)\),$/gm)]
  .map(([, name, gate, effect, wait, trial]) => ({name, gate, effect, wait, trial:trial === 'true'}))

module.exports = { entries }
