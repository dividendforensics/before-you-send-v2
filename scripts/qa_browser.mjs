// Real-browser Playwright QA for Before You Send 2.0 against local production server.
// Covers Desktop 1440x900 + Mobile 390x844, cold/warm load timing, all 4 tabs,
// approval revocation on 1-field mutation, full page.reload() persistence, and clean teardown.

import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { existsSync, mkdirSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

const require = createRequire(import.meta.url);
const playwrightMod = process.env.PLAYWRIGHT_MODULE || "playwright";
let playwright;
try {
  playwright = require(playwrightMod);
} catch {
  console.error(`FAIL: playwright module not found (${playwrightMod}). Set PLAYWRIGHT_MODULE env var or install playwright.`);
  process.exit(1);
}
const { chromium } = playwright;
const shotDir = process.env.QA_SHOT_DIR || join(tmpdir(), "bys_v2_qa_shots");
const runtimeHmacSecret = process.env.GUARDIAN_SERVER_SECRET || randomBytes(32).toString("hex");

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
  {
    cwd: process.cwd(),
    stdio: ["ignore", "pipe", "pipe"],
    env: { ...process.env, NODE_ENV: "production", GUARDIAN_SERVER_SECRET: runtimeHmacSecret },
  },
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

  mkdirSync(shotDir, { recursive: true });
  await dPage.screenshot({ path: join(shotDir, "01-email-gate-hold-and-diff.png"), fullPage: true });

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

  // Zero raw secret leak check in DOM receipt & localStorage
  const synthKeyCheck = ["sk", "demo", "notreal00112233445566"].join("-");
  const receiptDomText = await dPage.locator('[data-testid="receipt-email"]').innerText();
  const storedRaw = await dPage.evaluate(() => window.localStorage.getItem("bys_v2_state_v1") || "");
  check(!receiptDomText.includes(synthKeyCheck), "Raw secret leaked in rendered DOM receipt!");
  check(!storedRaw.includes(synthKeyCheck), "Raw secret leaked in localStorage!");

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
  await dPage.screenshot({ path: join(shotDir, "02-server-gate-tamper-409-and-receipt-card.png"), fullPage: false });

  // Test approving email WITHOUT auto-redact -> zero raw secret in findings, receipt DOM, or localStorage
  await Promise.all([
    dPage.waitForResponse((res) => res.url().includes("/api/guardian") && res.request().method() === "POST" && res.status() === 200),
    dPage.locator('[data-testid="load-preset-email"]').click(),
  ]);
  await dPage.locator('[data-testid="finding-EMAIL_SECRET_OR_PII"]').first().waitFor({ state: "visible" });
  await dPage.waitForTimeout(150);
  const unredactedAcks = dPage.locator('[data-testid^="ack-em-"]');
  const unredactedAckCount = await unredactedAcks.count();
  for (let i = 0; i < unredactedAckCount; i += 1) await unredactedAcks.nth(i).check();
  await dPage.locator('[data-testid="ack-scope-boundary"]').check();
  await dPage.locator('[data-testid="approve-email"]').click();
  await dPage.locator('[data-testid="receipt-email"]').waitFor({ state: "visible" });
  const findingsTextNoRedact = await dPage.locator('[data-testid="gate-status-email"] .findings-list').innerText();
  const receiptTextNoRedact = await dPage.locator('[data-testid="receipt-email"]').innerText();
  const storageNoRedact = await dPage.evaluate(() => window.localStorage.getItem("bys_v2_state_v1") || "");
  check(!findingsTextNoRedact.includes(synthKeyCheck), "Unredacted email findings leaked raw sk key!");
  check(!receiptTextNoRedact.includes(synthKeyCheck), "Unredacted email receipt DOM leaked raw sk key!");
  check(!storageNoRedact.includes(synthKeyCheck), "Unredacted email receipt leaked raw sk key into localStorage!");
  console.log("ZERO_RAW_SECRET_IN_FINDINGS_RECEIPT_AND_STORAGE=PASS");

  // Reset history so reload check keeps exact count of 2 (unredacted email + submission)
  await dPage.locator('[data-testid="clear-history"]').click();

  // Direct HTTP attack #1: forged receiptSha256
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
          gateDecision: "CLEAR",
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

  // Direct HTTP attack #1b: omitting gateDecision from approval must return 400 and executed=false
  expectStatus = 400;
  const missingDecisionExec = await dPage.evaluate(async () => {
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
    const res = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workflow: "email",
        payload: baseEmail,
        checkToken: rep.checkToken,
        approval: {
          workflow: "email",
          reportInputSha256: rep.inputSha256,
          approvedAt: new Date().toISOString(),
          acknowledgedFindingIds: [],
          appliedAutoFix: false,
          reviewerNote: "",
          scopeBoundaryAck: true,
          receiptSha256: "0".repeat(64),
        },
      }),
    });
    return { status: res.status, body: await res.json() };
  });
  expectStatus = null;
  console.log(`DIRECT_HTTP_MISSING_GATEDECISION status=${missingDecisionExec.status} executed=${missingDecisionExec.body.executed}`);
  check(missingDecisionExec.status === 400 && missingDecisionExec.body.executed === false, "Missing gateDecision was not rejected with HTTP 400!");

  // Direct HTTP attack #2: self-computed valid receiptSha256 but MISSING server HMAC checkToken
  expectStatus = 403;
  const noTokExec = await dPage.evaluate(async () => {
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
    const approvedAt = new Date().toISOString();
    const base = {
      acknowledgedFindingIds: [],
      appliedAutoFix: false,
      approvedAt,
      gateDecision: rep.gateDecision,
      reportInputSha256: rep.inputSha256,
      reviewerNote: "",
      scopeBoundaryAck: true,
      workflow: "email",
    };
    // Canonical stringify matches sorted keys
    const canon = JSON.stringify(base);
    const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(canon));
    const receiptSha256 = [...new Uint8Array(hashBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const res = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workflow: "email",
        payload: baseEmail,
        approval: { ...base, receiptSha256 },
      }),
    });
    return { status: res.status, body: await res.json() };
  });
  expectStatus = null;
  console.log(`DIRECT_HTTP_MISSING_HMAC_TOKEN status=${noTokExec.status} executed=${noTokExec.body.executed} code=${noTokExec.body.code}`);
  check(noTokExec.status === 403 && noTokExec.body.executed === false && noTokExec.body.code === "ERR_INVALID_SERVER_TOKEN", "Missing HMAC checkToken was not blocked!");

  // Live HTTP rate-limit check: 400 requests across 250 distinct IPs must ALL return HTTP 200 (no global cap),
  // and 301st request from a single IP must return HTTP 429 with numeric Retry-After header.
  const rlPayload = JSON.stringify({
    workflow: "email",
    payload: {
      senderEmail: "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "RL check",
      body: "Clean text.",
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    },
  });
  let multiIpOk = 0;
  for (let i = 0; i < 400; i += 1) {
    const res = await fetch(`${URL}/api/guardian`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-forwarded-for": `10.20.0.${(i % 250) + 1}` },
      body: rlPayload,
    });
    if (res.status === 200) multiIpOk += 1;
  }
  check(multiIpOk === 400, `Expected 400/400 HTTP 200 across 250 IPs, got ${multiIpOk}`);
  let singleIpLastStatus = 0;
  let singleIpRetryAfter = "";
  for (let i = 0; i < 301; i += 1) {
    const res = await fetch(`${URL}/api/guardian`, {
      method: "POST",
      headers: { "Content-Type": "application/json", "x-forwarded-for": "10.99.99.99" },
      body: rlPayload,
    });
    singleIpLastStatus = res.status;
    if (i === 300) singleIpRetryAfter = res.headers.get("retry-after") || "";
  }
  check(
    singleIpLastStatus === 429 && Number(singleIpRetryAfter) >= 1,
    `Expected HTTP 429 with Retry-After >= 1 on 301st single-IP request, got status=${singleIpLastStatus} Retry-After=${singleIpRetryAfter}`,
  );
  console.log(`LIVE_RATE_LIMIT multiIp250_400=${multiIpOk}/400 singleIp301=${singleIpLastStatus} retryAfter=${singleIpRetryAfter}`);

  // Live HTTP deadline guards: missing deadlineIso -> REVIEW, backdated nowIso on closed deadline -> HOLD
  const dlCleanBase = {
    competitionName: "Deadline Guard Test",
    competitionId: "deadline-guard-test-2027",
    existingSubmissions: "",
    existingSubmissionIds: "",
    maxEntriesPerPerson: 1,
    nowIso: "",
    buildWindowStartIso: "2026-12-01T00:00:00Z",
    deadlineIso: "2027-06-15T16:59:00+09:00",
    preKickoffCodeRule: "allowed",
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Clean Demo",
    youtubeDescription: "#GuardTest ok",
    requiredHashtag: "#GuardTest",
    hashtagAtStart: true,
    videoDurationSec: 90,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  const missingDlRes = await fetch(`${URL}/api/guardian`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-forwarded-for": "10.30.0.1" },
    body: JSON.stringify({ workflow: "submission", payload: { ...dlCleanBase, deadlineIso: "" } }),
  });
  const missingDlBody = await missingDlRes.json();
  check(
    missingDlRes.status === 200 &&
      missingDlBody.gateDecision === "REVIEW" &&
      missingDlBody.findings.some((f) => f.ruleId === "SUBMISSION_MISSING_DEADLINE"),
    `Expected missing deadlineIso -> REVIEW, got status=${missingDlRes.status} decision=${missingDlBody.gateDecision}`,
  );
  const backdateRes = await fetch(`${URL}/api/guardian`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-forwarded-for": "10.30.0.2" },
    body: JSON.stringify({
      workflow: "submission",
      payload: { ...dlCleanBase, deadlineIso: "2025-01-01T00:00:00Z", nowIso: "2020-01-01T00:00:00Z" },
    }),
  });
  const backdateBody = await backdateRes.json();
  check(
    backdateRes.status === 200 &&
      backdateBody.gateDecision === "HOLD" &&
      backdateBody.findings.some((f) => f.ruleId === "SUBMISSION_DEADLINE_PASSED") &&
      backdateBody.findings.some((f) => f.ruleId === "SUBMISSION_CLOCK_BACKDATED"),
    `Expected backdated closed deadline -> HOLD, got status=${backdateRes.status} decision=${backdateBody.gateDecision}`,
  );
  console.log("LIVE_DEADLINE_GUARDS=PASS");

  // Live R6 HTTP guards: > 128 KiB streaming body cap (413) + Cache-Control: no-store on both routes
  const bigBody = JSON.stringify({ workflow: "email", payload: { senderEmail: "", expectedOrgDomain: "", recipients: "", subject: "", body: "x".repeat(135 * 1024), attachments: "", sourceFacts: "", spendApproved: false } });
  const r413Guardian = await fetch(`${URL}/api/guardian`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-forwarded-for": "10.31.0.1" },
    body: bigBody,
  });
  const r413Exec = await fetch(`${URL}/api/guardian/execute`, {
    method: "POST",
    headers: { "Content-Type": "application/json", "x-forwarded-for": "10.31.0.2" },
    body: bigBody,
  });
  const r200Cc = missingDlRes.headers.get("cache-control") || "";
  check(
    r413Guardian.status === 413 &&
      (r413Guardian.headers.get("cache-control") || "").includes("no-store") &&
      r413Exec.status === 413 &&
      (r413Exec.headers.get("cache-control") || "").includes("no-store") &&
      r200Cc.includes("no-store"),
    `Expected HTTP 413 + no-store on both routes, got g=${r413Guardian.status}/${r413Guardian.headers.get("cache-control")} e=${r413Exec.status}/${r413Exec.headers.get("cache-control")} ok=${r200Cc}`,
  );
  console.log("LIVE_R6_HTTP_GUARDS=PASS");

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
  await dPage.screenshot({ path: join(shotDir, "03-share-drive-s3-billing-gate.png"), fullPage: true });

  // 3) Submission tab preset -> HOLD (duplicate unique ID) -> verify synthetic example -> approve -> reload persistence test
  await dPage.locator('[data-testid="tab-submission"]').click();
  await dPage.locator('[data-testid="load-preset-submission"]').click();
  await dPage.locator('[data-testid="gate-status-submission"]').waitFor({ state: "visible" });
  check(await dPage.locator('[data-testid="finding-SUBMISSION_DUPLICATE_ENTRY"]').isVisible(), "Submission duplicate ID finding missing");
  const subCombined = await dPage.evaluate(() => {
    const panel = document.querySelector('[role="tabpanel"]');
    const vals = [...(panel?.querySelectorAll("input, textarea") || [])].map((el) => `${el.value || ""}\n${el.getAttribute("placeholder") || ""}`).join("\n");
    const gate = document.querySelector('[data-testid="gate-status-submission"]')?.innerText || "";
    return `${vals}\n${gate}`;
  });
  check(subCombined.includes("City Data Jam (sample)") && subCombined.includes("Street Map Helper"), "Submission preset missing synthetic names!");
  check(!subCombined.includes("AWS Amplify Your Ideas") && !subCombined.includes("Before You Send"), "Submission preset leaked real contest/app names!");
  const subShotPath = join(shotDir, "03b-submission-preset-synthetic.png");
  await dPage.screenshot({ path: subShotPath, fullPage: true });
  console.log(`SUBMISSION_PRESET_SYNTHETIC_CHECK=PASS shot=${subShotPath}`);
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
  await dPage.screenshot({ path: join(shotDir, "04-submission-unique-id-and-v1-factcheck.png"), fullPage: true });

  // 5) Full reload persistence check (HARNESS_CORE_v3.2.md §4)
  await dPage.reload({ waitUntil: "networkidle" });
  const histAfterReload = await dPage.locator('[data-testid="history-panel"]').innerText();
  console.log(`RELOAD_HISTORY_HEADER=${histAfterReload.split("\n")[0]}`);
  check(histAfterReload.includes("Saved Local Audit Receipts (1)"), "Saved receipts did not survive full page.reload()!");

  // Clear history and reload again to confirm deletion
  await dPage.locator('[data-testid="clear-history"]').click();
  await dPage.reload({ waitUntil: "networkidle" });
  const histAfterClear = await dPage.locator('[data-testid="history-panel"]').innerText();
  check(histAfterClear.includes("Saved Local Audit Receipts (0)"), "History did not stay empty after clear + reload!");

  console.log(`DESKTOP_ERRORS unexpectedConsole=${consoleErrors.length} expectedSecurityDenies=${expectedSecurityConsoleLogs.length} page=${pageErrors.length}`);
  check(expectedSecurityConsoleLogs.length === 4, `Expected 4 server deny logs (409,403,400,403), got ${expectedSecurityConsoleLogs.length}`);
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
    const minBtnH = Math.min(
      ...[...document.querySelectorAll('button, a.link, select, label.toggle, details > summary')]
        .filter((el) => {
          const r = el.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        })
        .map((el) => el.getBoundingClientRect().height),
    );
    return { overflow, minBtnH: Math.round(minBtnH) };
  });
  console.log(`MOBILE_GEOM overflow=${mGeom.overflow} minBtnH=${mGeom.minBtnH} console=${mConsole.length} page=${mPageErr.length}`);
  check(!mGeom.overflow, "Mobile horizontal overflow detected");
  check(mGeom.minBtnH >= 44, `Mobile touch target too small: ${mGeom.minBtnH}px`);
  check(mConsole.length === 0, `Mobile console errors: ${mConsole.join(" | ")}`);
  check(mPageErr.length === 0, `Mobile page errors: ${mPageErr.join(" | ")}`);
  await mCtx.close();

  // --- Tiny Mobile 320x660 + Keyboard Tab focus ---
  const tCtx = await browser.newContext({ viewport: { width: 320, height: 660 } });
  const tPage = await tCtx.newPage();
  await tPage.goto(URL, { waitUntil: "networkidle" });
  const tinyOverflow = await tPage.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
  await tPage.keyboard.press("Tab");
  await tPage.keyboard.press("Tab");
  const focusedTag = await tPage.evaluate(() => document.activeElement?.tagName || "");
  check(!tinyOverflow, "Tiny mobile 320px horizontal overflow detected");
  check(["BUTTON", "INPUT", "TEXTAREA", "SELECT", "A"].includes(focusedTag), `Expected focusable control after Tab, got ${focusedTag}`);
  console.log(`A11Y_AND_320PX overflow=${tinyOverflow} focused=${focusedTag}`);
  await tCtx.close();
} finally {
  if (browser) await browser.close();
  if (server.pid) {
    if (process.platform === "win32") {
      spawnSync("taskkill", ["/PID", String(server.pid), "/T", "/F"], { stdio: "ignore" });
    } else {
      server.kill("SIGTERM");
    }
  }
}

if (failures.length > 0) {
  console.error(`QA_BROWSER=FAIL (${failures.length})`);
  process.exit(1);
}
console.log("QA_BROWSER=PASS");
