import { defineConfig, type Plugin } from "vite";
import { svelte, vitePreprocess } from "@sveltejs/vite-plugin-svelte";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.dirname(fileURLToPath(import.meta.url));
const integrations = path.resolve(root, "../../integrations");

// The wrapper component lives in ../../integrations/svelte and imports "svelte"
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
  plugins: [resolveWrapperDeps(), svelte({ preprocess: vitePreprocess() })],
  server: {
    fs: { allow: ["../.."] },
  },
});
