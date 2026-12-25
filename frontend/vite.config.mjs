import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

export default defineConfig({
  base: '/ui/',
  publicDir: false,
  plugins: [vue()],
  server: {
    proxy: {
      '/jsonrpc': {
        target: 'http://127.0.0.1:6800',
        changeOrigin: true,
        ws: true
      }
    }
  },
  build: {
    outDir: 'dist',
    assetsDir: 'assets',
    emptyOutDir: true
  }
})
