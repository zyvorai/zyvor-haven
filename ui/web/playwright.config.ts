// Copyright 2026 Zyvor AI Labs · https://zyvor.dev
// SPDX-License-Identifier: LicenseRef-Zyvor-Production-2.0

import { defineConfig } from '@playwright/test';

// The smoke test needs a running haven-idp dev server and haven-console; hack/e2e-smoke.sh
// starts both and runs `npm run e2e`.
export default defineConfig({
  testDir: 'e2e',
  timeout: 60_000,
  retries: 0,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: process.env.HAVEN_E2E_CONSOLE_URL ?? 'http://127.0.0.1:18080',
    viewport: { width: 1280, height: 800 },
    trace: 'retain-on-failure',
  },
  outputDir: process.env.HAVEN_E2E_OUT ?? 'test-results',
});
