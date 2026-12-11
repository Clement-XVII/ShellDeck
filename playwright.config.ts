// Tests d'interface : l'interface tourne dans Edge avec un backend simulé (src/dev/mock.ts).
//   npm run test:ui
import { defineConfig } from "@playwright/test";

export default defineConfig({
  testDir: "tests/ui",
  timeout: 30_000,
  retries: 0,
  reporter: [["list"]],
  use: {
    baseURL: "http://localhost:1421",
    channel: "msedge",
    viewport: { width: 1400, height: 900 },
    locale: "fr-FR",
  },
  webServer: {
    command: "npm run dev:mock",
    url: "http://localhost:1421",
    reuseExistingServer: true,
    timeout: 60_000,
  },
});
