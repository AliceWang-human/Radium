import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { resolve } from 'path'
import { defineConfig, externalizeDepsPlugin } from 'electron-vite'
import react from '@vitejs/plugin-react'
import tailwindcss from '@tailwindcss/vite'

// Set the identity in all three bundles at build time. Never consult the
// installed user's settings or environment to choose a product.
export default defineConfig(({ mode }) => {
  const alias: Record<string, string> = {}
  if (mode === 'mac-release') {
    alias['@shared/mac-lab.json'] = resolve('src/shared/mac-release.json')
    alias['../shared/mac-lab.json'] = resolve('src/shared/mac-release.json')
  }
  alias['@shared'] = resolve('src/shared')
  return {
    main: {
      define: {
        __BOREAL_PATCH_HELPER__: JSON.stringify(mode === 'mac-release' && process.env.BOREAL_PHASE11_CORE
          ? createHash('sha256').update(readFileSync(resolve('resources/bin/boreal-network'))).digest('hex')
          : '')
      },
      plugins: [externalizeDepsPlugin()],
      resolve: { alias: { ...alias } }
    },
    preload: {
      plugins: [externalizeDepsPlugin()],
      resolve: { alias: { ...alias } }
    },
    renderer: {
      build: { minify: 'esbuild' },
      resolve: { alias: { ...alias, '@': resolve('src/renderer/src') } },
      plugins: [react(), tailwindcss()]
    }
  }
})
