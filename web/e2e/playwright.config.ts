import { defineConfig } from "@playwright/test";
import { existsSync } from "node:fs";
import os from "node:os";
import path from "node:path";

// The local Chromium cache may hold a slightly different revision than the one
// @playwright/test expects; reuse it when present. CI installs the matching one.
const cachedChrome = path.join(os.homedir(), ".cache/ms-playwright/chromium-1259/chrome-linux64/chrome");
const executablePath = process.env.VERITY_CHROMIUM_PATH || (existsSync(cachedChrome) ? cachedChrome : undefined);

export default defineConfig({
  testDir: "./tests",
  outputDir: "./test-results",
  fullyParallel: false,
  workers: 1,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: [["list"], ["html", { outputFolder: "playwright-report", open: "never" }]],
  use: {
    browserName: "chromium",
    headless: true,
    launchOptions: { executablePath, args: ["--no-sandbox"] },
    viewport: { width: 1360, height: 900 },
    trace: "retain-on-failure",
  },
  webServer: [
    {
      command: "bash web/e2e/start-server.sh",
      cwd: process.cwd(),
      url: "http://127.0.0.1:8097/health",
      reuseExistingServer: false,
      timeout: 30_000,
    },
    {
      command: "node web/e2e/customer-app-server.mjs",
      cwd: process.cwd(),
      url: "http://127.0.0.1:8099/health",
      reuseExistingServer: false,
      timeout: 15_000,
    },
  ],
});
