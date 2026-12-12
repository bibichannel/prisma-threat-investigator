import {defineConfig} from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  build: {outDir: '../backend/pti/static', emptyOutDir: true, chunkSizeWarningLimit: 4000},
  server: {proxy: {'/api': 'http://127.0.0.1:8765'}},
});
