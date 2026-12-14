import { spawn } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { chromium } from 'playwright';

const ROOT_DIR = path.resolve(import.meta.dirname, '..');
const SCREENSHOT_DIR = path.join(ROOT_DIR, 'docs', 'screenshots');
const PREVIEW_PORT = 4179;
const PREVIEW_URL = `http://127.0.0.1:${PREVIEW_PORT}`;

async function waitForServer(url, timeoutMs = 15000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const res = await fetch(url);
      if (res.ok) return;
    } catch {
      // server starting
    }
    await new Promise((r) => setTimeout(r, 250));
  }
  throw new Error(`Preview server at ${url} did not become ready within ${timeoutMs}ms`);
}

async function main() {
  fs.mkdirSync(SCREENSHOT_DIR, { recursive: true });

  const viteEntry = path.join(ROOT_DIR, 'node_modules', 'vite', 'bin', 'vite.js');

  const server = spawn(
    process.execPath,
    [viteEntry, 'preview', '--port', String(PREVIEW_PORT), '--host', '127.0.0.1'],
    {
      cwd: ROOT_DIR,
      stdio: 'ignore',
    }
  );

  try {
    await waitForServer(PREVIEW_URL);

    const browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({
      viewport: { width: 1440, height: 900 },
    });
    const page = await context.newPage();

    await page.goto(PREVIEW_URL, { waitUntil: 'networkidle' });

    // 1. Default Arctic Daylight theme: Message & EML Inspector with Bank Phish preset
    await page.getByRole('button', { name: /Urgent Bank Suspension Phish/i }).click();
    await page.waitForTimeout(450);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, '01-message-eml-arctic.png'),
      fullPage: false,
    });

    // 2. Link Safety Guard module with Punycode & Homoglyph URL preset
    await page.getByRole('button', { name: /Link Safety Guard/i }).click();
    await page.waitForTimeout(200);
    await page.getByRole('button', { name: /Lookalike Punycode & Homoglyph URL/i }).click();
    await page.waitForTimeout(450);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, '02-link-safety-guard.png'),
      fullPage: false,
    });

    // 3. Switch theme to Cyber Ops (dark) and capture QR Quishing Lab
    await page.getByRole('button', { name: /Arctic Daylight/i }).click();
    await page.getByRole('button', { name: /Cyber Ops/i }).click();
    await page.getByRole('button', { name: /QR Quishing Lab/i }).click();
    await page.waitForTimeout(200);
    await page.getByRole('button', { name: /Test Sample Quishing QR/i }).click();
    await page.waitForTimeout(300);
    await page.getByRole('button', { name: /Analyze QR Payload/i }).click();
    await page.waitForTimeout(450);
    await page.screenshot({
      path: path.join(SCREENSHOT_DIR, '03-qr-quishing-cyber-ops.png'),
      fullPage: false,
    });

    await browser.close();
    console.log(`Captured screenshots into ${SCREENSHOT_DIR}`);
  } finally {
    server.kill('SIGTERM');
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
