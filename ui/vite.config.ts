import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import tailwindcss from "@tailwindcss/vite";
export default defineConfig({
  plugins: [react(), tailwindcss()],
  // fileURLToPath decodes %20 and drops the leading slash before Windows drive letters.
  resolve: { alias: { "@": fileURLToPath(new URL("./src", import.meta.url)) } },
  // Emit fonts and logos as files: the CSP (default-src 'self') blocks data: URLs.
  build: { assetsInlineLimit: 0 },
  server: { proxy: { "/api": "http://127.0.0.1:8080" } },
});
