import { defineConfig } from "@playwright/test";
import { existsSync } from "node:fs";
import { homedir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const bundled = join(homedir(), ".cache/ms-playwright/chromium-1259/chrome-linux64/chrome");
const executablePath = process.env.VERITY_CHROMIUM_PATH || (existsSync(bundled) ? bundled : undefined);
const PORT = Number(process.env.VERITY_MOCK_PORT || 4173);

export default defineConfig({
  testDir: "./test/e2e",
  outputDir: "/tmp/verity-widget-test-results",
  timeout: 30000,
  expect: { timeout: 6000 },
  fullyParallel: true,
  workers: process.env.CI ? 2 : undefined,
  reporter: [["list"]],
  use: {
    baseURL: `http://127.0.0.1:${PORT}`,
    launchOptions: { executablePath, args: ["--no-sandbox"] },
    trace: "off",
  },
  webServer: {
    command: `node ${join(here, "test/mock-server.mjs")}`,
    url: `http://127.0.0.1:${PORT}/healthz`,
    reuseExistingServer: !process.env.CI,
    timeout: 20000,
    cwd: here,
    env: { VERITY_MOCK_PORT: String(PORT) },
  },
});
