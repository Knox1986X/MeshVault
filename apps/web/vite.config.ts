import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    allowedHosts: true as unknown as string[],
  },
  preview: {
    host: true,
    port: 5173,
    allowedHosts: true as unknown as string[],
  },
  build: {
    target: 'es2022',
    chunkSizeWarningLimit: 1500,
  },
});
