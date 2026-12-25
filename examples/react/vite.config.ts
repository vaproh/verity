import { defineConfig, type Plugin } from "vite";
import react from "@vitejs/plugin-react";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const integrations = path.resolve(root, "../../integrations");

// The wrapper component lives in ../../integrations/react and imports "react"
// by package name. Resolve bare imports from the wrapper against this example's
// node_modules so the source-distributed component works without being copied in.
function resolveWrapperDeps(): Plugin {
  const fakeImporter = path.join(root, "src", "__wrapper_importer__.ts");
  return {
    name: "verity-resolve-wrapper-deps",
    async resolveId(source, importer, options) {
      if (!importer || !importer.startsWith(integrations)) return null;
      if (source.startsWith(".") || source.startsWith("/") || source.startsWith("\0")) return null;
      return this.resolve(source, fakeImporter, { ...options, skipSelf: true });
    },
  };
}

export default defineConfig({
  plugins: [resolveWrapperDeps(), react()],
  resolve: {
    dedupe: ["react", "react-dom"],
  },
  server: {
    fs: { allow: ["../.."] },
  },
});
