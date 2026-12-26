import react from '@vitejs/plugin-react'
import { defineConfig } from 'vitest/config'

export default defineConfig({
  plugins: [react()],
  server: {
    // `npm run dev` serves the pages and passes API requests on to `securereview-web`.
    proxy: { '/api': 'http://127.0.0.1:8000' },
    // The example on the start page comes from the examples folder of the repository.
    fs: { allow: ['..'] },
  },
  build: {
    // The site's security policy does not allow files embedded as data: links.
    assetsInlineLimit: 0,
  },
  test: {
    environment: 'jsdom',
    setupFiles: './src/test-setup.ts',
  },
})
