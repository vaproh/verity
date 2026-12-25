// Builds the Verity admin dashboard into web/dashboard/dist.
// Output: index.html, app.js (ES module, minified, es2020), app.css, fonts/*.
import { build } from "esbuild";
import { cpSync, existsSync, mkdirSync, readdirSync, rmSync, statSync } from "node:fs";
import { dirname, join, relative } from "node:path";
import { fileURLToPath } from "node:url";

const root = dirname(fileURLToPath(import.meta.url));
const src = join(root, "src");
const dist = join(root, "dist");

rmSync(dist, { recursive: true, force: true });
mkdirSync(join(dist, "fonts"), { recursive: true });

cpSync(join(src, "index.html"), join(dist, "index.html"));
for (const name of ["OFL-Inter.txt", "OFL-JetBrainsMono.txt"]) {
  const from = join(src, "fonts", name);
  if (existsSync(from)) cpSync(from, join(dist, "fonts", name));
}

const common = { bundle: true, minify: true, target: "es2020", logLevel: "warning", legalComments: "none" };

const js = await build({
  ...common,
  entryPoints: [join(src, "main.ts")],
  format: "esm",
  outfile: join(dist, "app.js"),
  metafile: true,
});

await build({
  ...common,
  entryPoints: [join(src, "styles.css")],
  outfile: join(dist, "app.css"),
  loader: { ".woff2": "file" },
  assetNames: "fonts/[name]",
});

const walk = (dir) =>
  readdirSync(dir).flatMap((entry) => {
    const full = join(dir, entry);
    return statSync(full).isDirectory() ? walk(full) : [full];
  });

let total = 0;
const report = [];
for (const file of walk(dist).sort()) {
  const size = statSync(file).size;
  total += size;
  report.push(`${relative(dist, file).padEnd(42)} ${(size / 1024).toFixed(1).padStart(8)} KB`);
}
console.log(report.join("\n"));
console.log(`${"total".padEnd(42)} ${(total / 1024).toFixed(1).padStart(8)} KB`);
if (total > 900 * 1024) console.warn("warning: dist exceeds the 900 KB budget");
void js;
