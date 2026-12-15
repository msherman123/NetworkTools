import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// In development, run the engine with NETWORKTOOLS_DEV=1 and use `npm run dev`.
export default defineConfig({
  plugins: [react()],
  build: { chunkSizeWarningLimit: 1200 },
  server: {
    port: 5173,
    proxy: { "/api": { target: "http://127.0.0.1:8765", ws: true } },
  },
});
