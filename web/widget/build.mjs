#!/usr/bin/env node
// Builds dist/widget.js (IIFE, global Verity, Shadow DOM styles embedded) and dist/widget.css.
import { build } from "esbuild";
import { copyFileSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { gzipSync } from "node:zlib";
import { fileURLToPath } from "node:url";
import path from "node:path";

const root = path.dirname(fileURLToPath(import.meta.url));
const src = (f) => path.join(root, "src", f);
const dist = path.join(root, "dist");
const VERSION = "1.0.0";
const GZIP_LIMIT = 35 * 1024;

const kb = (n) => (n / 1024).toFixed(2) + " KB";

mkdirSync(dist, { recursive: true });

const jsResult = await build({
  entryPoints: [src("index.ts")],
  bundle: true,
  format: "iife",
  platform: "browser",
  target: "es2020",
  minify: true,
  charset: "utf8",
  write: false,
  legalComments: "none",
  define: { __VERITY_VERSION__: JSON.stringify(VERSION) },
  banner: { js: `/*! Verity widget v${VERSION} | MIT License */` },
  logLevel: "warning",
});
const jsCode = jsResult.outputFiles[0].text;
writeFileSync(path.join(dist, "widget.js"), jsCode);

// widget.css is generated from the same THEME defaults as the widget style.
const cssResult = await build({
  entryPoints: [src("hostcss.ts")],
  bundle: true,
  format: "esm",
  platform: "neutral",
  target: "es2020",
  write: false,
  logLevel: "warning",
});
const mod = await import("data:text/javascript;base64," + Buffer.from(cssResult.outputFiles[0].text).toString("base64"));
const cssCode = mod.hostCss();
writeFileSync(path.join(dist, "widget.css"), cssCode);

// Memory-bound proof-of-work wasm module (Argon2id); served next to widget.js.
const wasmSrc = path.join(root, "wasm", "widget-pq.wasm");
copyFileSync(wasmSrc, path.join(dist, "widget-pq.wasm"));
const wasmCode = readFileSync(wasmSrc);

const jsRaw = Buffer.byteLength(jsCode);
const jsGzip = gzipSync(Buffer.from(jsCode)).length;
const cssRaw = Buffer.byteLength(cssCode);
const cssGzip = gzipSync(Buffer.from(cssCode)).length;
const wasmRaw = wasmCode.length;
const wasmGzip = gzipSync(wasmCode).length;

console.log(`widget.js   ${kb(jsRaw)} raw, ${kb(jsGzip)} gzip`);
console.log(`widget.css  ${kb(cssRaw)} raw, ${kb(cssGzip)} gzip`);
console.log(`widget-pq.wasm ${kb(wasmRaw)} raw, ${kb(wasmGzip)} gzip`);

if (jsGzip > GZIP_LIMIT) {
  console.error(`widget.js gzip size ${kb(jsGzip)} exceeds limit of ${kb(GZIP_LIMIT)}`);
  process.exit(1);
}
