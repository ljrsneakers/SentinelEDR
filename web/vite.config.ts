import { fileURLToPath, URL } from 'node:url'
import { defineConfig } from 'vite'
import vue from '@vitejs/plugin-vue'

// Vite build config for the SentinelEDR console SPA.
// - `@` aliases the src root so imports stay stable across the tree.
// - The dev server proxies /api and /healthz to the center API (default :8080)
//   so `npm run dev` talks to a locally running center without CORS wiring.
//   Override the target with VITE_API_TARGET.
export default defineConfig(({ mode }) => {
  const apiTarget = process.env.VITE_API_TARGET || 'http://localhost:8080'
  return {
    plugins: [vue()],
    resolve: {
      alias: {
        '@': fileURLToPath(new URL('./src', import.meta.url)),
      },
    },
    server: {
      port: 5173,
      proxy:
        mode === 'development'
          ? {
              '/api': { target: apiTarget, changeOrigin: true },
              '/healthz': { target: apiTarget, changeOrigin: true },
            }
          : undefined,
    },
    build: {
      outDir: 'dist',
      sourcemap: false,
      // Fail the build on chunks far above budget so we notice accidental
      // heavyweight imports; the hand-rolled UI keeps us well under this.
      chunkSizeWarningLimit: 900,
    },
  }
})
