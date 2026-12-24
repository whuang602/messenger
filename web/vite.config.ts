import react from '@vitejs/plugin-react'
import { defineConfig } from 'vite'

const apiTarget = process.env.VITE_API_TARGET || 'http://127.0.0.1:8080'

export default defineConfig({
  // Relative asset URLs so the build works from a sub-path, file:// or a Capacitor/WebView shell.
  base: './',
  plugins: [react()],
  server: {
    // Loopback only by default: the proxy exposes the backend (and its credential-less login).
    // Opt in to LAN exposure explicitly with `npm run dev -- --host`.
    host: '127.0.0.1',
    port: 5173,
    proxy: {
      '/api': {
        target: apiTarget,
        changeOrigin: true,
      },
      '/health': {
        target: apiTarget,
        changeOrigin: true,
      },
      '/ws': {
        target: apiTarget,
        ws: true,
        changeOrigin: true,
      },
    },
  },
})
