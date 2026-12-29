import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const apiTarget = process.env.VITE_API_TARGET || 'http://127.0.0.1:8080'
const isLoopbackTarget = /^https?:\/\/(127\.0\.0\.1|localhost|\[::1\])(?::\d+)?(?:\/|$)/i.test(
  apiTarget,
)
// Preserve the browser's Host header for loopback proxies so Origin matches Host on
// cookie-authenticated mutating requests without requiring cross-origin CORS overrides.
const changeOrigin = !isLoopbackTarget

export default defineConfig({
  // Relative asset URLs so the build works from a sub-path, file:// or a Capacitor/WebView shell.
  base: './',
  plugins: [react()],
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
