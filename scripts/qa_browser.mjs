// Real-browser Playwright QA for Before You Send 2.0 against local production server.
// Covers Desktop 1440x900 + Mobile 390x844, cold/warm load timing, all 4 tabs,
// approval revocation on 1-field mutation, full page.reload() persistence, and clean teardown.

import { spawn, spawnSync } from "node:child_process";
import { createRequire } from "node:module";
import { existsSync } from "node:fs";

const require = createRequire(import.meta.url);
const playwrightPath = "D:\\Tools\\node-championship\\node_modules\\playwright";
if (!existsSync(playwrightPath)) {
  console.error(`FAIL: playwright not found at ${playwrightPath}`);
  process.exit(1);
}
process.env.PLAYWRIGHT_BROWSERS_PATH = "D:\\Tools\\playwright-browsers";
const { chromium } = require(playwrightPath);

const PORT = 3192;
const URL = `http://127.0.0.1:${PORT}`;
const failures = [];

function check(cond, msg) {
  if (!cond) {
    console.error(`FAIL: ${msg}`);
    failures.push(msg);
  }
}

async function waitForServer(url, timeoutMs = 30000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    try {
      const r = await fetch(url);
      if (r.ok) return true;
    } catch {
      // retry
    }
    await new Promise((res) => setTimeout(res, 250));
  }
  return false;
}

const server = spawn(
  process.execPath,
  ["node_modules/next/dist/bin/next", "start", "-p", String(PORT), "-H", "127.0.0.1"],
  { cwd: process.cwd(), stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, NODE_ENV: "production" } },
);

let browser;
try {
  const ready = await waitForServer(URL);
  if (!ready) throw new Error("Next.js production server did not become ready in 30s");

  browser = await chromium.launch({ headless: true });

  // --- Desktop 1440x900 ---
  const dCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const dPage = await dCtx.newPage();
  const consoleErrors = [];
  const expectedSecurityConsoleLogs = [];
  let expectStatus = null;
  const pageErrors = [];
  dPage.on("console", (m) => {
    if (m.type() !== "error") return;
    const txt = m.text();
    if (expectStatus && txt.includes(`status of ${expectStatus}`)) {
      expectedSecurityConsoleLogs.push(txt);
    } else {
      consoleErrors.push(txt);
    }
  });
  dPage.on("pageerror", (e) => pageErrors.push(String(e)));

  const tCold0 = Date.now();
  await dPage.goto(URL, { waitUntil: "networkidle" });
  const coldMs = Date.now() - tCold0;

  const tWarm0 = Date.now();
  await dPage.goto(URL, { waitUntil: "networkidle" });
  const warmMs = Date.now() - tWarm0;

  console.log(`LOAD_TIMING_MS cold=${coldMs} warm=${warmMs}`);

  // Scope banner visible
  const scopeText = await dPage.locator('[data-testid="scope-banner"]').innerText();
  check(scopeText.includes("Cannot block actions taken directly inside external apps"), "Scope boundary banner missing");

  // Layout check (desktop)
  const dGeom = await dPage.evaluate(() => {
    const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    const tabs = [...document.querySelectorAll('[role="tab"]')].map((el) => el.getBoundingClientRect());
    let tabOverlap = 0;
    for (let i = 0; i < tabs.length; i += 1) {
      for (let j = i + 1; j < tabs.length; j += 1) {
        const a = tabs[i], b = tabs[j];
        const x = Math.max(0, Math.min(a.right, b.right) - Math.max(a.left, b.left));
        const y = Math.max(0, Math.min(a.bottom, b.bottom) - Math.max(a.top, b.top));
        if (x > 2 && y > 2) tabOverlap += 1;
      }
    }
    return { overflow, tabOverlap };
  });
  console.log(`DESKTOP_GEOM overflow=${dGeom.overflow} tabOverlap=${dGeom.tabOverlap}`);
  check(!dGeom.overflow, "Desktop horizontal overflow detected");
  check(dGeom.tabOverlap === 0, `Desktop tab overlap count=${dGeom.tabOverlap}`);

  // 1) Email tab preset -> HOLD -> diff-view -> Auto-Fix -> approve -> server gate -> mutate 1 field -> revoked -> reload persistence
  await dPage.locator('[data-testid="load-preset-email"]').click();
  await dPage.locator('[data-testid="gate-status-email"]').waitFor({ state: "visible" });
  const emStatus1 = await dPage.locator('[data-testid="gate-status-email"]').innerText();
  check(emStatus1.includes("HOLD"), "Email preset did not trigger HOLD");
  check(await dPage.locator('[data-testid="finding-EMAIL_SOURCE_FACT_CONTRADICTION"]').isVisible(), "Email fact contradiction finding missing");
  check(await dPage.locator('[data-testid="diff-view"]').isVisible(), "Visual Before/After diff view missing");

  const shotDir = "D:\\Hackathons\\19_AWS_Amplify_Your_Ideas_2027-01\\bys_v2_submission_pack\\screenshots";
  await dPage.evaluate(async () => { await document.fonts?.ready; });
  const { mkdirSync } = await import("node:fs");
  mkdirSync(shotDir, { recursive: true });
  await dPage.screenshot({ path: `${shotDir}\\01-email-gate-hold-and-diff.png`, fullPage: true });

  await dPage.locator('[data-testid="autofix-email"]').click();
  await dPage.waitForTimeout(250);
  // Check all visible block acknowledgement boxes + scope box
  const emAcks = dPage.locator('[data-testid^="ack-em-"]');
  const emAckCount = await emAcks.count();
  for (let i = 0; i < emAckCount; i += 1) await emAcks.nth(i).check();
  await dPage.locator('[data-testid="ack-scope-boundary"]').check();
  await dPage.locator('[data-testid="approve-email"]').click();
  await dPage.locator('[data-testid="receipt-email"]').waitFor({ state: "visible" });
  check(await dPage.locator('[data-testid="receipt-png-preview"]').isVisible(), "PNG receipt card preview missing");

  // Server execution gate proof inside real UI (valid dry-run HTTP 200, tampered HTTP 409)
  await dPage.locator('[data-testid="exec-ok-email"]').click();
  await dPage.locator('[data-testid="exec-result-email"]').waitFor({ state: "visible" });
  const execOkText = await dPage.locator('[data-testid="exec-result-email"]').innerText();
  check(execOkText.includes("HTTP 200") && execOkText.includes("executed=true"), `Expected HTTP 200 executed=true, got: ${execOkText}`);

  expectStatus = 409;
  await dPage.locator('[data-testid="exec-tamper-email"]').click();
  await dPage.waitForTimeout(250);
  expectStatus = null;
  const execTamperText = await dPage.locator('[data-testid="exec-result-email"]').innerText();
  check(execTamperText.includes("HTTP 409") && execTamperText.includes("executed=false") && execTamperText.includes("ERR_INPUT_MUTATED"), `Expected HTTP 409 ERR_INPUT_MUTATED, got: ${execTamperText}`);
  await dPage.locator('[data-testid="receipt-email"]').scrollIntoViewIfNeeded();
  await dPage.screenshot({ path: `${shotDir}\\02-server-gate-tamper-409-and-receipt-card.png`, fullPage: false });

  // Direct HTTP attack check against /api/guardian/execute (attachment tamper + forged report + forged receiptSha256)
  expectStatus = 403;
  const directExec = await dPage.evaluate(async () => {
    const baseEmail = {
      senderEmail: "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "Report",
      body: "Clean summary.",
      attachments: "summary.pdf",
      sourceFacts: "",
      spendApproved: false,
    };
    const r = await fetch("/api/guardian", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: baseEmail }) });
    const rep = await r.json();
    const forgedRes = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workflow: "email",
        payload: { ...baseEmail, attachments: ".env.production" },
        report: { gateDecision: "CLEAR" },
        approval: {
          workflow: "email",
          reportInputSha256: rep.inputSha256,
          approvedAt: "2026-12-26T00:00:00Z",
          acknowledgedFindingIds: [],
          appliedAutoFix: false,
          reviewerNote: "",
          scopeBoundaryAck: true,
          receiptSha256: "0".repeat(64),
        },
      }),
    });
    return { status: forgedRes.status, body: await forgedRes.json() };
  });
  expectStatus = null;
  console.log(`DIRECT_HTTP_EXEC_ATTACK status=${directExec.status} executed=${directExec.body.executed} code=${directExec.body.code}`);
  check(directExec.status === 403 && directExec.body.executed === false && directExec.body.code === "ERR_APPROVAL_TAMPERED", "Direct HTTP forged approval attack was not blocked!");

  // Mutate 1 field after approval -> approval MUST be revoked!
  await dPage.locator("#em-recipients").fill("tampered@external-partner.test");
  await dPage.locator('[data-testid="approval-revoked"]').waitFor({ state: "visible" });
  check((await dPage.locator('[data-testid="receipt-email"]').count()) === 0, "Email receipt stayed visible after input mutation!");

  // 2) Share tab preset -> HOLD -> verify Drive + AWS S3 findings visible
  await dPage.locator('[data-testid="tab-share"]').click();
  await dPage.locator('[data-testid="load-preset-share"]').click();
  await dPage.locator('[data-testid="gate-status-share"]').waitFor({ state: "visible" });
  check((await dPage.locator('[data-testid="finding-SHARE_PUBLIC_SENSITIVE_OR_FOLDER"]').count()) >= 2, "Share public folder/sensitive findings missing");
  check((await dPage.locator('[data-testid="finding-SHARE_S3_PUBLIC_POLICY"]').count()) >= 1, "Share AWS S3 public policy finding missing");
  await dPage.screenshot({ path: `${shotDir}\\03-share-drive-s3-billing-gate.png`, fullPage: true });

  // 3) Submission tab preset -> HOLD (duplicate unique ID) -> approve -> reload persistence test
  await dPage.locator('[data-testid="tab-submission"]').click();
  await dPage.locator('[data-testid="load-preset-submission"]').click();
  await dPage.locator('[data-testid="gate-status-submission"]').waitFor({ state: "visible" });
  check(await dPage.locator('[data-testid="finding-SUBMISSION_DUPLICATE_ENTRY"]').isVisible(), "Submission duplicate ID finding missing");
  await dPage.locator('[data-testid="autofix-submission"]').click();
  await dPage.waitForTimeout(250);
  const subAcks = dPage.locator('[data-testid^="ack-sub-"]');
  const subAckCount = await subAcks.count();
  for (let i = 0; i < subAckCount; i += 1) await subAcks.nth(i).check();
  await dPage.locator('[data-testid="ack-scope-boundary"]').check();
  await dPage.locator('[data-testid="approve-submission"]').click();
  await dPage.locator('[data-testid="receipt-submission"]').waitFor({ state: "visible" });

  // 4) v1 AI Fact-Check tab -> Try an example -> Find the claims
  await dPage.locator('[data-testid="tab-factcheck"]').click();
  await dPage.getByRole("button", { name: /Try an example/i }).click();
  await dPage.getByRole("button", { name: /Find the claims/i }).click();
  await dPage.locator(".claim").first().waitFor({ state: "visible", timeout: 8000 });
  const v1Claims = await dPage.locator(".claim").count();
  console.log(`V1_FACTCHECK_CLAIMS=${v1Claims}`);
  check(v1Claims >= 4, `Expected >=4 v1 claims, got ${v1Claims}`);
  await dPage.screenshot({ path: `${shotDir}\\04-submission-unique-id-and-v1-factcheck.png`, fullPage: true });

  // 5) Full reload persistence check (HARNESS_CORE_v3.2.md §4)
  await dPage.reload({ waitUntil: "networkidle" });
  const histAfterReload = await dPage.locator('[data-testid="history-panel"]').innerText();
  console.log(`RELOAD_HISTORY_HEADER=${histAfterReload.split("\n")[0]}`);
  check(histAfterReload.includes("Saved Local Audit Receipts (2)"), "Saved receipts did not survive full page.reload()!");

  // Clear history and reload again to confirm deletion
  await dPage.locator('[data-testid="clear-history"]').click();
  await dPage.reload({ waitUntil: "networkidle" });
  const histAfterClear = await dPage.locator('[data-testid="history-panel"]').innerText();
  check(histAfterClear.includes("Saved Local Audit Receipts (0)"), "History did not stay empty after clear + reload!");

  console.log(`DESKTOP_ERRORS unexpectedConsole=${consoleErrors.length} expectedSecurityDenies=${expectedSecurityConsoleLogs.length} page=${pageErrors.length}`);
  check(expectedSecurityConsoleLogs.length === 2, `Expected 2 server deny logs (409,403), got ${expectedSecurityConsoleLogs.length}`);
  check(consoleErrors.length === 0, `Desktop unexpected console errors: ${consoleErrors.join(" | ")}`);
  check(pageErrors.length === 0, `Desktop page errors: ${pageErrors.join(" | ")}`);
  await dCtx.close();

  // --- Mobile 390x844 ---
  const mCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const mPage = await mCtx.newPage();
  const mConsole = [];
  const mPageErr = [];
  mPage.on("console", (m) => { if (m.type() === "error") mConsole.push(m.text()); });
  mPage.on("pageerror", (e) => mPageErr.push(String(e)));

  await mPage.goto(URL, { waitUntil: "networkidle" });
  await mPage.locator('[data-testid="load-preset-email"]').click();
  await mPage.locator('[data-testid="gate-status-email"]').waitFor({ state: "visible" });

  const mGeom = await mPage.evaluate(() => {
    const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    const minBtnH = Math.min(...[...document.querySelectorAll('[role="tab"], [data-testid^="run-check-"], [data-testid^="load-preset-"]')].map((el) => el.getBoundingClientRect().height));
    return { overflow, minBtnH: Math.round(minBtnH) };
  });
  console.log(`MOBILE_GEOM overflow=${mGeom.overflow} minBtnH=${mGeom.minBtnH} console=${mConsole.length} page=${mPageErr.length}`);
  check(!mGeom.overflow, "Mobile horizontal overflow detected");
  check(mGeom.minBtnH >= 44, `Mobile touch target too small: ${mGeom.minBtnH}px`);
  check(mConsole.length === 0, `Mobile console errors: ${mConsole.join(" | ")}`);
  check(mPageErr.length === 0, `Mobile page errors: ${mPageErr.join(" | ")}`);
  await mCtx.close();
} finally {
  if (browser) await browser.close();
  if (server.pid) {
    spawnSync("taskkill", ["/PID", String(server.pid), "/T", "/F"], { stdio: "ignore" });
  }
}

if (failures.length > 0) {
  console.error(`QA_BROWSER=FAIL (${failures.length})`);
  process.exit(1);
}
console.log("QA_BROWSER=PASS");
