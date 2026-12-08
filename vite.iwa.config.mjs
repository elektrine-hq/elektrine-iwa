import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { defineConfig } from "vite";
import { svelte } from "@sveltejs/vite-plugin-svelte";

const assetsDir = path.dirname(fileURLToPath(import.meta.url));
const iwaRoot = path.resolve(assetsDir, "iwa");
const defaultBaseOutDir = fs.existsSync(path.resolve(assetsDir, "../priv"))
  ? path.resolve(assetsDir, "../priv/iwa")
  : path.resolve(assetsDir, "out");
const iwaOutDir = process.env.ELEKTRINE_IWA_DIST_DIR
  ? path.resolve(process.env.ELEKTRINE_IWA_DIST_DIR)
  : path.join(
      process.env.ELEKTRINE_IWA_OUT_DIR
        ? path.resolve(process.env.ELEKTRINE_IWA_OUT_DIR)
        : defaultBaseOutDir,
      "dist",
    );

export default defineConfig({
  root: iwaRoot,
  base: "/",
  publicDir: false,
  define: {
    __IWA_WEB_BUNDLE_ID__: JSON.stringify(process.env.VITE_IWA_WEB_BUNDLE_ID || ""),
    __IWA_VERSION__: JSON.stringify(process.env.VITE_IWA_VERSION || "1.0.0"),
  },
  build: {
    outDir: iwaOutDir,
    emptyOutDir: true,
    assetsDir: "assets",
    target: "es2022",
    modulePreload: false,
    cssCodeSplit: false,
    sourcemap: false,
    rollupOptions: {
      input: path.resolve(iwaRoot, "index.html"),
    },
  },
  plugins: [
    svelte({
      configFile: false,
      compilerOptions: {
        css: "external",
        hmr: false,
      },
    }),
  ],
});
