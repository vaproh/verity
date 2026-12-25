import { defineConfig } from "@playwright/test";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const repoRoot = resolve(here, "../..");
const cachedChromium = join(homedir(), ".cache/ms-playwright/chromium-1259/chrome-linux64/chrome");
const executablePath = process.env.VERITY_CHROMIUM_PATH || (existsSync(cachedChromium) ? cachedChromium : undefined);

export default defineConfig({
  testDir: "./test/e2e",
  outputDir: "./test-results",
  timeout: 45_000,
  expect: { timeout: 8_000 },
  fullyParallel: false,
  workers: 1,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: "http://localhost:4173",
    viewport: { width: 1440, height: 900 },
    colorScheme: "light",
    permissions: ["clipboard-read", "clipboard-write"],
    launchOptions: { executablePath, args: ["--no-sandbox"] },
    trace: "retain-on-failure",
    screenshot: "only-on-failure",
  },
  webServer: {
    command: "node web/dashboard/mock/server.mjs",
    cwd: repoRoot,
    url: "http://localhost:4173/admin/",
    reuseExistingServer: true,
    timeout: 30_000,
  },
  projects: [{ name: "chromium" }],
});
