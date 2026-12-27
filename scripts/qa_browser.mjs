// Real-browser Playwright QA for Before You Send (Option A first screen + Option B side-by-side results).
// Covers Desktop 1440x900 + Mobile 390x844 (6 screenshots), 3-click Ready-to-send flow, Quote Lock highlights,
// .env.production removal from real input, zero raw secrets, HTTP 403/400/409/413/429 guards,
// Also-check tools (Share, Submission synthetic preset, Claim-by-claim fact-check), reload persistence, and 320px/a11y.

import { spawn, spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { createRequire } from "node:module";
import { mkdirSync } from "node:fs";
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
const shotDir = process.env.QA_SHOT_DIR || join(tmpdir(), "bys_v2_judge_shots");
const runtimeHmacSecret = process.env.GUARDIAN_SERVER_SECRET || randomBytes(32).toString("hex");

const PORT = 3192;
const URL = `http://127.0.0.1:${PORT}`;
const failures = [];
const JARGON_RE = /\b(HMAC|SHA-256|Synthetic Self-Checks|v1)\b/i;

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

async function auditFirstScreen(page, label) {
  return page.evaluate(() => {
    const h1 = document.querySelector("h1")?.textContent?.trim() ?? "";
    const lede = document.querySelector(".lede")?.textContent?.trim() ?? "";
    const ledeWords = lede ? lede.split(/\s+/).filter(Boolean).length : 0;
    const cta = document.querySelector('[data-testid="load-preset-email"]');
    const rect = cta ? cta.getBoundingClientRect() : null;
    const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;

    function collectVisibleText(node) {
      if (node.nodeType === Node.TEXT_NODE) return node.textContent || "";
      if (node.nodeType !== Node.ELEMENT_NODE) return "";
      const style = window.getComputedStyle(node);
      if (style.display === "none" || style.visibility === "hidden") return "";
      if (node.tagName === "DETAILS" && !node.hasAttribute("open")) {
        const sum = node.querySelector(":scope > summary");
        return sum ? collectVisibleText(sum) : "";
      }
      let out = "";
      for (const child of node.childNodes) out += " " + collectVisibleText(child);
      return out;
    }

    const visibleText = collectVisibleText(document.body);
    const scopeText = document.querySelector('[data-testid="scope-banner"]')?.textContent || "";
    return {
      h1,
      ledeWords,
      ctaTop: rect ? Math.round(rect.top) : null,
      ctaBottom: rect ? Math.round(rect.bottom) : null,
      vh: window.innerHeight,
      overflow,
      visibleText,
      scopeText,
    };
  }).then((m) => {
    const jargon = m.visibleText.match(JARGON_RE)?.[0] ?? "none";
    console.log(
      `FIRST_SCREEN_${label} h1="${m.h1}" ledeWords=${m.ledeWords} ctaY=[${m.ctaTop}, ${m.ctaBottom}]/${m.vh} overflow=${m.overflow} jargon=${jargon}`,
    );
    check(m.h1 === "AI wrote it. Your name is on it.", `${label} wrong h1: ${m.h1}`);
    check(m.ledeWords <= 25, `${label} ledeWords=${m.ledeWords} > 25`);
    check(m.ctaTop !== null && m.ctaTop >= 0 && m.ctaBottom <= m.vh, `${label} CTA outside fold: [${m.ctaTop}, ${m.ctaBottom}]/${m.vh}`);
    check(!m.overflow, `${label} horizontal overflow detected`);
    check(jargon === "none", `${label} visible jargon outside closed <details>: ${jargon}`);
    check(m.scopeText.includes("Cannot block actions taken directly inside external apps"), `${label} scope boundary missing inside How it works`);
  });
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

  mkdirSync(shotDir, { recursive: true });
  browser = await chromium.launch({ headless: true });
  const synthKeyCheck = ["sk", "demo", "notreal00112233445566"].join("-");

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

  // Screenshot 1: Desktop First Screen (Option A)
  await auditFirstScreen(dPage, "DESKTOP");
  await dPage.screenshot({ path: join(shotDir, "01-first-screen-1440x900.png"), fullPage: false });

  // Strict 3-click flow timing
  const tFlow0 = Date.now();
  // Click #1: Try the risky email (auto-checks on server + unified Quote Lock)
  await dPage.locator('[data-testid="load-preset-email"]').click();
  await dPage.locator('[data-testid="gate-status-email"]').waitFor({ state: "visible" });
  await dPage.locator('[data-testid="source-highlight"] mark').first().waitFor({ state: "visible", timeout: 8000 });
  const tClick1Ms = Date.now() - tFlow0;

  // Verify Option B side-by-side highlights & 3 urgent issues
  const holdResult = await dPage.evaluate(() => {
    const srcMark = document.querySelector('[data-testid="source-highlight"] mark')?.textContent || "";
    const draftMark = document.querySelector('[data-testid="draft-highlight"] mark')?.textContent || "";
    const gateText = document.querySelector('[data-testid="gate-status-email"]')?.textContent || "";
    const findingCount = document.querySelectorAll('[data-testid^="finding-"]').length;
    const wb = document.querySelector(".workbench");
    const panels = wb ? [...wb.children].map((el) => el.getBoundingClientRect()) : [];
    const sideBySide = panels.length === 2 && panels[1].left > panels[0].left + 100;
    const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    return { srcMark, draftMark, gateText, findingCount, sideBySide, overflow };
  });
  check(holdResult.sideBySide, "Desktop result screen is not side-by-side (Option B)!");
  check(!holdResult.overflow, "Desktop result screen has horizontal overflow!");
  check(holdResult.findingCount === 3, `Expected 3 urgent findings on sample email, got ${holdResult.findingCount}`);
  check(holdResult.srcMark.includes("14%"), `Left source highlight missing 14%: "${holdResult.srcMark}"`);
  check(holdResult.draftMark.includes("18%"), `Right draft highlight missing 18%: "${holdResult.draftMark}"`);
  check(!holdResult.gateText.includes(synthKeyCheck), "Raw synthetic key visible in result screen!");
  check(await dPage.locator('[data-testid="finding-EMAIL_SOURCE_FACT_CONTRADICTION"]').isVisible(), "Missing fact contradiction finding");
  check(await dPage.locator('[data-testid="finding-EMAIL_SECRET_OR_PII"]').isVisible(), "Missing secret finding");
  check(await dPage.locator('[data-testid="finding-EMAIL_RISKY_ATTACHMENT"]').isVisible(), "Missing risky attachment finding");
  console.log(`DESKTOP_HOLD sideBySide=${holdResult.sideBySide} findings=${holdResult.findingCount} click1Ms=${tClick1Ms}`);

  // Screenshot 2: Desktop Result Screen (HOLD, side-by-side 14% vs 18%)
  await dPage.screenshot({ path: join(shotDir, "02-result-hold-1440x900.png"), fullPage: false });

  // Click #2: Fix it for me -> server re-evaluation returns genuine CLEAR ("Ready to send")
  await dPage.locator('[data-testid="autofix-email"]').click();
  await dPage.locator('[data-testid="ready-to-send"]').waitFor({ state: "visible", timeout: 8000 });
  const tClick2Ms = Date.now() - tFlow0;

  const afterFix = await dPage.evaluate(() => ({
    attVal: document.getElementById("em-attachments")?.value ?? "",
    bodyVal: document.getElementById("em-body")?.value ?? "",
    pillsText: document.querySelector('[data-testid="draft-attachments-pills"]')?.textContent ?? "",
    previewText: document.querySelector('[data-testid="draft-preview"]')?.textContent ?? "",
  }));
  check(!afterFix.attVal.includes(".env"), `.env.production remained in #em-attachments after Fix it for me: "${afterFix.attVal}"`);
  check(afterFix.attVal.includes("q4-summary.pdf"), `q4-summary.pdf missing from #em-attachments: "${afterFix.attVal}"`);
  check(afterFix.bodyVal.includes("14%") && !afterFix.bodyVal.includes("18%"), "Body input did not update 18% -> 14%");
  check(!afterFix.bodyVal.includes(synthKeyCheck), "Raw synthetic key remained in #em-body after Fix it for me!");
  check(!afterFix.pillsText.includes(".env"), `.env.production remained in attachment pills: "${afterFix.pillsText}"`);
  check(!afterFix.previewText.includes(synthKeyCheck), "Raw synthetic key remained in preview after Fix it for me!");
  console.log(`DESKTOP_AFTER_FIX readyToSend=true envRemoved=true click2Ms=${tClick2Ms}`);

  // Screenshot 3: Desktop After Fix (Ready to send)
  await dPage.screenshot({ path: join(shotDir, "03-after-fix-ready-1440x900.png"), fullPage: false });

  // Click #3: Approve & issue receipt (1 click on genuine CLEAR!)
  await dPage.locator('[data-testid="approve-email"]').click();
  await dPage.locator('[data-testid="receipt-email"]').waitFor({ state: "visible" });
  const tClick3Ms = Date.now() - tFlow0;
  check(await dPage.locator('[data-testid="receipt-png-preview"]').isVisible(), "PNG receipt card preview missing");
  console.log(`THREE_CLICK_FLOW_MS total=${tClick3Ms}`);
  check(tClick3Ms < 60000, `3-click flow exceeded 60s: ${tClick3Ms}ms`);

  // Zero raw secret in receipt DOM & localStorage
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

  // Mutate 1 field after approval -> approval MUST be revoked!
  await dPage.locator("#em-recipients").fill("tampered@external-partner.test");
  await dPage.locator('[data-testid="approval-revoked"]').waitFor({ state: "visible" });
  check((await dPage.locator('[data-testid="receipt-email"]').count()) === 0, "Email receipt stayed visible after input mutation!");

  // Direct HTTP unredacted email approval check (zero raw secret in findings, receipt DOM, or localStorage)
  await dPage.locator('[data-testid="clear-history"]').click();
  await dPage.getByRole("button", { name: /Start over/i }).click();
  await dPage.locator('[data-testid="load-preset-email"]').click();
  await dPage.locator('[data-testid="finding-EMAIL_SECRET_OR_PII"]').waitFor({ state: "visible" });
  const unredactedAcks = dPage.locator('[data-testid^="ack-em-"]');
  const unredactedAckCount = await unredactedAcks.count();
  for (let i = 0; i < unredactedAckCount; i += 1) await unredactedAcks.nth(i).check();
  await dPage.locator('[data-testid="ack-scope-boundary"]').check();
  await dPage.locator('[data-testid="approve-email"]').click();
  await dPage.locator('[data-testid="receipt-email"]').waitFor({ state: "visible" });
  const receiptTextNoRedact = await dPage.locator('[data-testid="receipt-email"]').innerText();
  const storageNoRedact = await dPage.evaluate(() => window.localStorage.getItem("bys_v2_state_v1") || "");
  check(!receiptTextNoRedact.includes(synthKeyCheck), "Unredacted email receipt DOM leaked raw sk key!");
  check(!storageNoRedact.includes(synthKeyCheck), "Unredacted email receipt leaked raw sk key into localStorage!");
  console.log("ZERO_RAW_SECRET_IN_FINDINGS_RECEIPT_AND_STORAGE=PASS");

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

  // Direct HTTP attack #1b: omitting gateDecision -> 400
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

  // Direct HTTP attack #2: missing HMAC checkToken -> 403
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
    const base = {
      acknowledgedFindingIds: [],
      appliedAutoFix: false,
      approvedAt: new Date().toISOString(),
      gateDecision: rep.gateDecision,
      reportInputSha256: rep.inputSha256,
      reviewerNote: "",
      scopeBoundaryAck: true,
      workflow: "email",
    };
    const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(base)));
    const receiptSha256 = [...new Uint8Array(hashBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const res = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: "email", payload: baseEmail, approval: { ...base, receiptSha256 } }),
    });
    return { status: res.status, body: await res.json() };
  });
  expectStatus = null;
  console.log(`DIRECT_HTTP_MISSING_HMAC_TOKEN status=${noTokExec.status} executed=${noTokExec.body.executed} code=${noTokExec.body.code}`);
  check(noTokExec.status === 403 && noTokExec.body.executed === false && noTokExec.body.code === "ERR_INVALID_SERVER_TOKEN", "Missing HMAC checkToken was not blocked!");

  // Live HTTP rate-limit & R6 deadline/413 guards
  const rlPayload = JSON.stringify({
    workflow: "email",
    payload: { senderEmail: "dev@northwind.example", expectedOrgDomain: "northwind.example", recipients: "team@northwind.example", subject: "RL check", body: "Clean text.", attachments: "", sourceFacts: "", spendApproved: false },
  });
  let multiIpOk = 0;
  for (let i = 0; i < 400; i += 1) {
    const res = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": `10.20.0.${(i % 250) + 1}` }, body: rlPayload });
    if (res.status === 200) multiIpOk += 1;
  }
  check(multiIpOk === 400, `Expected 400/400 HTTP 200 across 250 IPs, got ${multiIpOk}`);
  let singleIpLastStatus = 0;
  let singleIpRetryAfter = "";
  for (let i = 0; i < 301; i += 1) {
    const res = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.99.99.99" }, body: rlPayload });
    singleIpLastStatus = res.status;
    if (i === 300) singleIpRetryAfter = res.headers.get("retry-after") || "";
  }
  check(singleIpLastStatus === 429 && Number(singleIpRetryAfter) >= 1, `Expected HTTP 429 with Retry-After >= 1, got ${singleIpLastStatus}/${singleIpRetryAfter}`);
  console.log(`LIVE_RATE_LIMIT multiIp250_400=${multiIpOk}/400 singleIp301=${singleIpLastStatus} retryAfter=${singleIpRetryAfter}`);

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
  const missingDlRes = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.30.0.1" }, body: JSON.stringify({ workflow: "submission", payload: { ...dlCleanBase, deadlineIso: "" } }) });
  const missingDlBody = await missingDlRes.json();
  check(missingDlRes.status === 200 && missingDlBody.gateDecision === "REVIEW", "Expected missing deadlineIso -> REVIEW");
  const backdateRes = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.30.0.2" }, body: JSON.stringify({ workflow: "submission", payload: { ...dlCleanBase, deadlineIso: "2025-01-01T00:00:00Z", nowIso: "2020-01-01T00:00:00Z" } }) });
  const backdateBody = await backdateRes.json();
  check(backdateRes.status === 200 && backdateBody.gateDecision === "HOLD", "Expected backdated closed deadline -> HOLD");
  console.log("LIVE_DEADLINE_GUARDS=PASS");

  const bigBody = JSON.stringify({ workflow: "email", payload: { senderEmail: "", expectedOrgDomain: "", recipients: "", subject: "", body: "x".repeat(135 * 1024), attachments: "", sourceFacts: "", spendApproved: false } });
  const r413Guardian = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.31.0.1" }, body: bigBody });
  const r413Exec = await fetch(`${URL}/api/guardian/execute`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.31.0.2" }, body: bigBody });
  check(r413Guardian.status === 413 && (r413Guardian.headers.get("cache-control") || "").includes("no-store") && r413Exec.status === 413 && (r413Exec.headers.get("cache-control") || "").includes("no-store"), "Expected HTTP 413 + no-store on both routes");
  console.log("LIVE_R6_HTTP_GUARDS=PASS");

  // Also check: Share
  await dPage.locator('[data-testid="tab-share"]').click();
  await dPage.locator('[data-testid="load-preset-share"]').click();
  await dPage.locator('[data-testid="gate-status-share"]').waitFor({ state: "visible" });
  check((await dPage.locator('[data-testid="finding-SHARE_PUBLIC_SENSITIVE_OR_FOLDER"]').count()) >= 2, "Share findings missing");
  await dPage.getByRole("button", { name: /Back to Email check/i }).click();

  // Also check: Submission synthetic preset -> approve -> reload persistence
  await dPage.locator('[data-testid="tab-submission"]').click();
  await dPage.locator('[data-testid="load-preset-submission"]').click();
  await dPage.locator('[data-testid="gate-status-submission"]').waitFor({ state: "visible" });
  const subText = await dPage.locator('[data-testid="gate-status-submission"]').innerText();
  check(subText.includes("citydatajam.example"), "Submission preset missing synthetic ID");
  check(!subText.includes("AWS Amplify Your Ideas") && !subText.includes("Before You Send"), "Submission preset leaked real contest name");
  await dPage.locator('[data-testid="autofix-submission"]').click();
  await dPage.waitForTimeout(250);
  const subAcks = dPage.locator('[data-testid^="ack-sub-"]');
  const subAckCount = await subAcks.count();
  for (let i = 0; i < subAckCount; i += 1) await subAcks.nth(i).check();
  await dPage.locator('[data-testid="ack-scope-boundary"]').check();
  await dPage.locator('[data-testid="approve-submission"]').click();
  await dPage.locator('[data-testid="receipt-submission"]').waitFor({ state: "visible" });
  await dPage.getByRole("button", { name: /Back to Email check/i }).click();

  // Also check: Claim-by-claim fact check
  await dPage.locator('[data-testid="tab-factcheck"]').click();
  await dPage.getByRole("button", { name: /Try an example/i }).click();
  await dPage.getByRole("button", { name: /Find the claims/i }).click();
  await dPage.locator(".claim").first().waitFor({ state: "visible", timeout: 8000 });
  const factClaims = await dPage.locator(".claim").count();
  console.log(`CLAIM_FACTCHECK_COUNT=${factClaims}`);
  check(factClaims >= 4, `Expected >=4 fact-check claims, got ${factClaims}`);

  // Reload persistence check
  await dPage.reload({ waitUntil: "networkidle" });
  const histAfterReload = await dPage.locator('[data-testid="history-panel"]').innerText();
  check(histAfterReload.includes("Saved Local Audit Receipts (1)"), "Saved receipts did not survive full page.reload()!");
  await dPage.locator('[data-testid="clear-history"]').click();
  await dPage.reload({ waitUntil: "networkidle" });
  const histAfterClear = await dPage.locator('[data-testid="history-panel"]').innerText();
  check(histAfterClear.includes("Saved Local Audit Receipts (0)"), "History did not stay empty after clear + reload!");

  console.log(`DESKTOP_ERRORS unexpectedConsole=${consoleErrors.length} expectedSecurityDenies=${expectedSecurityConsoleLogs.length} page=${pageErrors.length}`);
  check(expectedSecurityConsoleLogs.length === 4, `Expected 4 server deny logs (409,403,400,403), got ${expectedSecurityConsoleLogs.length}`);
  check(consoleErrors.length === 0, `Desktop unexpected console errors: ${consoleErrors.join(" | ")}`);
  check(pageErrors.length === 0, `Desktop page errors: ${pageErrors.join(" | ")}`);
  await dCtx.close();

  // --- Mobile 390x844 (Screenshots 4, 5, 6) ---
  const mCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const mPage = await mCtx.newPage();
  const mConsole = [];
  const mPageErr = [];
  mPage.on("console", (m) => { if (m.type() === "error") mConsole.push(m.text()); });
  mPage.on("pageerror", (e) => mPageErr.push(String(e)));

  await mPage.goto(URL, { waitUntil: "networkidle" });
  await auditFirstScreen(mPage, "MOBILE");
  await mPage.screenshot({ path: join(shotDir, "04-first-screen-390x844.png"), fullPage: false });

  await mPage.locator('[data-testid="load-preset-email"]').click();
  await mPage.locator('[data-testid="gate-status-email"]').waitFor({ state: "visible" });
  await mPage.locator('[data-testid="source-highlight"] mark').first().waitFor({ state: "visible", timeout: 8000 });
  const mHoldStack = await mPage.evaluate(() => {
    const panels = [...(document.querySelector(".workbench")?.children || [])].map((el) => el.getBoundingClientRect());
    const stacked = panels.length === 2 && Math.abs(panels[1].left - panels[0].left) < 10;
    const overflow = document.documentElement.scrollWidth > document.documentElement.clientWidth + 1;
    const minBtnH = Math.min(
      ...[...document.querySelectorAll("button, a.link, select, label.toggle, details > summary")]
        .filter((el) => {
          const r = el.getBoundingClientRect();
          return r.width > 0 && r.height > 0;
        })
        .map((el) => el.getBoundingClientRect().height),
    );
    return { stacked, overflow, minBtnH: Math.round(minBtnH) };
  });
  check(mHoldStack.stacked, "Mobile result screen should stack vertically (1 column)!");
  check(!mHoldStack.overflow, "Mobile horizontal overflow detected");
  check(mHoldStack.minBtnH >= 44, `Mobile touch target too small: ${mHoldStack.minBtnH}px`);
  await mPage.screenshot({ path: join(shotDir, "05-result-hold-390x844.png"), fullPage: false });

  await mPage.locator('[data-testid="autofix-email"]').click();
  await mPage.locator('[data-testid="ready-to-send"]').waitFor({ state: "visible", timeout: 8000 });
  await mPage.evaluate(() => window.scrollTo(0, 0));
  await mPage.waitForTimeout(100);
  await mPage.screenshot({ path: join(shotDir, "06-after-fix-ready-390x844.png"), fullPage: false });
  const mAttVal = await mPage.locator("#em-attachments").inputValue();
  check(!mAttVal.includes(".env"), `Mobile #em-attachments still has .env: "${mAttVal}"`);
  console.log(`MOBILE_GEOM stacked=${mHoldStack.stacked} overflow=${mHoldStack.overflow} minBtnH=${mHoldStack.minBtnH} console=${mConsole.length} page=${mPageErr.length}`);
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
  check(["BUTTON", "INPUT", "TEXTAREA", "SELECT", "A", "SUMMARY"].includes(focusedTag), `Expected focusable control after Tab, got ${focusedTag}`);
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
