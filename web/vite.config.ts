import fs from 'node:fs'
import path from 'node:path'
import zlib from 'node:zlib'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

const apiTarget = process.env.VITE_API_TARGET || 'http://127.0.0.1:8080'
const isLoopbackTarget = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(
  apiTarget,
)
// Preserve the browser's Host header for loopback proxies so Origin matches Host on
// cookie-authenticated mutating requests without requiring cross-origin CORS overrides.
const changeOrigin = !isLoopbackTarget

const COMPRESSIBLE_EXTS = new Set(['.js', '.mjs', '.css', '.html', '.svg', '.json'])
const MIN_COMPRESS_BYTES = 512

/** Emits `.br` (Brotli q11) and `.gz` (gzip level 9) siblings for built static assets. */
function precompressStaticAssets(): Plugin {
  let outDir = 'dist'
  return {
    name: 'messenger-precompress-static-assets',
    apply: 'build',
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir)
    },
    writeBundle() {
      if (!fs.existsSync(outDir)) return
      const unlinkIfExists = (filePath: string) => {
        try {
          fs.unlinkSync(filePath)
        } catch (err) {
          if ((err as NodeJS.ErrnoException).code !== 'ENOENT') throw err
        }
      }
      const walk = (dir: string) => {
        for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
          const full = path.join(dir, entry.name)
          if (entry.isDirectory()) {
            walk(full)
          } else if (entry.isFile() && COMPRESSIBLE_EXTS.has(path.extname(entry.name).toLowerCase())) {
            const raw = fs.readFileSync(full)
            if (raw.length < MIN_COMPRESS_BYTES) {
              unlinkIfExists(`${full}.br`)
              unlinkIfExists(`${full}.gz`)
              continue
            }
            const br = zlib.brotliCompressSync(raw, {
              params: {
                [zlib.constants.BROTLI_PARAM_QUALITY]: 11,
                [zlib.constants.BROTLI_PARAM_SIZE_HINT]: raw.length,
              },
            })
            if (br.length < raw.length) {
              fs.writeFileSync(`${full}.br`, br)
            } else {
              unlinkIfExists(`${full}.br`)
            }
            const gz = zlib.gzipSync(raw, { level: 9 })
            if (gz.length < raw.length) {
              fs.writeFileSync(`${full}.gz`, gz)
            } else {
              unlinkIfExists(`${full}.gz`)
            }
          }
        }
      }
      walk(outDir)
    },
  }
}

export default defineConfig({
  // Relative asset URLs so the build works from a sub-path, file:// or a Capacitor/WebView shell.
  base: './',
  plugins: [react(), precompressStaticAssets()],
  server: {
    // Loopback only by default; opt in to LAN exposure explicitly with `npm run dev -- --host`.
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin,
      },
      '/health': {
        target: apiTarget,
        changeOrigin,
      },
      '/ws': {
        target: apiTarget,
        ws: true,
        changeOrigin,
      },
    },
  },
})
