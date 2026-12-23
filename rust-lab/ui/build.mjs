import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'
import { build } from '../../desktop/node_modules/vite/dist/node/index.js'

const root = fileURLToPath(new URL('.', import.meta.url))
const modules = join(root, '../../desktop/node_modules')
execFileSync(process.execPath, [join(modules, 'typescript/bin/tsc'), '-p', root], { stdio: 'inherit' })

// Use the desktop lockfile without loading Electron's config or production .env files.
await build({
  root,
  configFile: false,
  envFile: false,
  publicDir: false,
  base: './',
  resolve: { alias: { react: join(modules, 'react'), 'react-dom': join(modules, 'react-dom') } },
  esbuild: { jsx: 'automatic' },
  build: { target: 'safari16', modulePreload: false, assetsInlineLimit: 0 }
})
