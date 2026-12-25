import { defineConfig } from "@playwright/test";

const port = Number(process.env.DASH_PORT ?? 19090);

export default defineConfig({
  testDir: "tests",
  fullyParallel: true,
  forbidOnly: !!process.env.CI,
  retries: 0,
  reporter: process.env.CI ? [["github"], ["html", { open: "never" }]] : "list",
  use: { baseURL: `http://127.0.0.1:${port}`, trace: "retain-on-failure" },
  // Signing out ends the session of everybody, so it waits for the rest.
  projects: [
    { name: "pages", testIgnore: "session.spec.js" },
    { name: "session", testMatch: "session.spec.js", dependencies: ["pages"] },
  ],
  webServer: {
    command: "sh demo.sh",
    url: `http://127.0.0.1:${port}/healthz`,
    timeout: 180_000,
    gracefulShutdown: { signal: "SIGTERM", timeout: 5000 },
    reuseExistingServer: !process.env.CI,
  },
});
