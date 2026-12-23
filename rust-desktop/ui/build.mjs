import { execFileSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'
import { build } from '../../desktop/node_modules/vite/dist/node/index.js'
import tailwind from '../../desktop/node_modules/@tailwindcss/vite/dist/index.mjs'
const root = fileURLToPath(new URL('.', import.meta.url))
const desktop = join(root, '../../desktop')
const network = process.env.BARIUM_RUST_NETWORK === '1'
process.chdir(desktop)
execFileSync(process.execPath, [join(desktop, 'node_modules/typescript/bin/tsc'), '-p', root], { stdio: 'inherit' })
await build({
  root, base: './', configFile: false, envFile: false, publicDir: false,
  define: { __BARIUM_RUST_NETWORK__: JSON.stringify(network) },
  resolve: { alias: {
    ...(network && { '@shared/mac-lab.json': join(root, 'network-build.ts') }),
    '@shared': join(desktop, 'src/shared'), '@': join(desktop, 'src/renderer/src')
  } },
  plugins: [{
    name: 'desktop-tailwind-sources',
    enforce: 'pre',
    transformIndexHtml(html) {
      return network ? html.replaceAll('Barium Rust Desktop Lab', 'Radium') : html
    },
    transform(css, id) {
      if (id.endsWith('/theme/tokens.css')) return css + '\n@source "../";'
    }
  }, tailwind()],
  esbuild: { jsx: 'automatic' },
  build: { target: 'safari16', assetsInlineLimit: 0, modulePreload: false }
})
