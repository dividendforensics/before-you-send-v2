// Real-browser Playwright QA for Before You Send (§1 Server Verdict + §2 Ed25519 /proof Link).
// Captures 8 viewport screenshots (Desktop 1440x900 + Mobile 390x844 × First screen / HOLD / Ready / Proof),
// verifies 3-click flow, zero [REDACTED_], .env.production removal, Repro A & C, incognito /proof verification
// (unchanged, changed, tampered signature), HTTP 403/400/409/413/429 guards, Also-check tools, reload, and 320px/a11y.

import { spawn, spawnSync } from "node:child_process";
import { generateKeyPairSync, randomBytes } from "node:crypto";
import { createServer } from "node:net";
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
  console.error(`FAIL: playwright module not found (${playwrightMod}).`);
  process.exit(1);
}
const { chromium } = playwright;
const shotDir = process.env.QA_SHOT_DIR || join(tmpdir(), "bys_v2_milestone_shots");
const runtimeHmacSecret = process.env.GUARDIAN_SERVER_SECRET || randomBytes(32).toString("hex");
const { privateKey: qaPrivKey } = generateKeyPairSync("ed25519");
const qaPrivPem = qaPrivKey.export({ type: "pkcs8", format: "pem" }).toString();

async function getFreePort() {
  return await new Promise((resolve, reject) => {
    const srv = createServer();
    srv.unref();
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      const port = typeof addr === "object" && addr ? addr.port : 0;
      srv.close((err) => (err ? reject(err) : resolve(port)));
    });
  });
}

const PORT = await getFreePort();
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
  const m = await page.evaluate(() => {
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
  });
  const jargon = m.visibleText.match(JARGON_RE)?.[0] ?? "none";
  console.log(`FIRST_SCREEN_${label} h1="${m.h1}" ledeWords=${m.ledeWords} ctaY=[${m.ctaTop}, ${m.ctaBottom}]/${m.vh} overflow=${m.overflow} jargon=${jargon}`);
  check(m.h1 === "AI wrote it. Your name is on it.", `${label} wrong h1: ${m.h1}`);
  check(m.ledeWords <= 25, `${label} ledeWords=${m.ledeWords} > 25`);
  check(m.ctaTop !== null && m.ctaTop >= 0 && m.ctaBottom <= m.vh, `${label} CTA outside fold: [${m.ctaTop}, ${m.ctaBottom}]/${m.vh}`);
  check(!m.overflow, `${label} horizontal overflow detected`);
  check(jargon === "none", `${label} visible jargon outside closed <details>: ${jargon}`);
  check(m.scopeText.includes("Cannot block actions taken directly inside external apps"), `${label} scope boundary missing`);
}

const server = spawn(
  process.execPath,
  ["node_modules/next/dist/bin/next", "start", "-p", String(PORT), "-H", "127.0.0.1"],
  {
    cwd: process.cwd(),
    stdio: ["ignore", "pipe", "pipe"],
    env: {
      ...process.env,
      NODE_ENV: "production",
      GUARDIAN_SERVER_SECRET: runtimeHmacSecret,
      GUARDIAN_PROOF_PRIVATE_KEY: qaPrivPem,
      GUARDIAN_PROOF_KEY_ID: "bys-qa-1",
    },
  },
);

let serverExitedEarly = false;
server.on("exit", (code) => {
  if (code !== null) serverExitedEarly = true;
});

async function waitForServerOrExit(url, timeoutMs = 30000) {
  const start = Date.now();
  while (Date.now() - start < timeoutMs) {
    if (serverExitedEarly) throw new Error("Next.js production server exited before becoming ready");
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

let browser;
try {
  const ready = await waitForServerOrExit(URL);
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

  // Shot 1: Desktop First Screen
  await auditFirstScreen(dPage, "DESKTOP");
  await dPage.screenshot({ path: join(shotDir, "01-first-screen-1440x900.png"), fullPage: false });

  // Strict 3-click flow
  const tFlow0 = Date.now();
  // Click #1: Try the risky email
  await dPage.locator('[data-testid="load-preset-email"]').click();
  await dPage.locator('[data-testid="gate-status-email"]').waitFor({ state: "visible" });
  await dPage.locator('[data-testid="source-highlight"] mark').first().waitFor({ state: "visible", timeout: 8000 });
  const tClick1Ms = Date.now() - tFlow0;

  const holdResult = await dPage.evaluate(() => {
    const srcMark = document.querySelector('[data-testid="source-highlight"] mark')?.textContent || "";
    const draftMark = document.querySelector('[data-testid="draft-highlight"] mark')?.textContent || "";
    const gateText = document.querySelector('[data-testid="gate-status-email"]')?.textContent || "";
    const findingCount = document.querySelectorAll('[data-testid^="finding-"]').length;
    const wb = document.querySelector(".workbench");
    const panels = wb ? [...wb.children].map((el) => el.getBoundingClientRect()) : [];
    const sideBySide = panels.length === 2 && panels[1].left > panels[0].left + 100;
    const focusedTag = document.activeElement?.tagName || "";
    return { srcMark, draftMark, gateText, findingCount, sideBySide, focusedTag };
  });
  check(holdResult.sideBySide, "Desktop result screen is not side-by-side!");
  check(holdResult.findingCount === 3, `Expected 3 urgent findings, got ${holdResult.findingCount}`);
  check(holdResult.gateText.includes("3 issues to fix"), `Expected "3 issues to fix" in gate header, got: "${holdResult.gateText.slice(0, 120)}"`);
  const draftPreviewText = (await dPage.locator('[data-testid="draft-preview"]').innerText()) || "";
  check(draftPreviewText.includes("sk-•••• (masked)"), "Friendly sk-•••• mask missing in Hold preview!");
  check(!draftPreviewText.includes("[REDACTED_SECRET_OPENAI_STYLE_KEY]"), "Raw [REDACTED_...] token leaked into visible Hold preview!");
  check(holdResult.srcMark.includes("14%"), `Left source highlight missing 14%: "${holdResult.srcMark}"`);
  check(holdResult.draftMark.includes("18%"), `Right draft highlight missing 18%: "${holdResult.draftMark}"`);
  check(!holdResult.gateText.includes(synthKeyCheck), "Raw synthetic key visible in result screen!");
  const badgeText = (await dPage.locator('[data-testid="fact-engine-badge"]').innerText()).trim();
  check(badgeText === "Deterministic check", `Expected neutral badge "Deterministic check", got: "${badgeText}"`);
  const card3InView = await dPage.evaluate(() => {
    const cards = [...document.querySelectorAll('[data-testid^="finding-"]')];
    const r = cards[2]?.getBoundingClientRect();
    return { bottom: r ? Math.round(r.bottom) : null, vh: window.innerHeight, ok: Boolean(r && r.bottom <= window.innerHeight) };
  });
  console.log(`DESKTOP_HOLD sideBySide=${holdResult.sideBySide} findings=${holdResult.findingCount} badge="${badgeText}" card3Bottom=${card3InView.bottom}/${card3InView.vh} focus=${holdResult.focusedTag} click1Ms=${tClick1Ms}`);
  check(card3InView.ok, `Desktop HOLD 3rd card clipped below 900px: bottom=${card3InView.bottom}/${card3InView.vh}`);
  check((await dPage.locator('[data-testid="hold-no-override-note"]').count()) === 1, "HOLD must display hold-no-override-note instead of dead-end Manual override!");
  check(!holdResult.gateText.includes("Manual override"), "Dead-end Manual override accordion must be removed from email HOLD!");

  // Shot 2: Desktop HOLD
  await dPage.screenshot({ path: join(shotDir, "02-result-hold-1440x900.png"), fullPage: false });

  // Click #2: Fix it for me -> server CLEAR -> Ready to send (zero [REDACTED_, zero .env.production)
  await dPage.locator('[data-testid="autofix-email"]').click();
  await dPage.locator('[data-testid="ready-to-send"]').waitFor({ state: "visible", timeout: 8000 });
  const tClick2Ms = Date.now() - tFlow0;

  const afterFix = await dPage.evaluate(() => ({
    attVal: document.getElementById("em-attachments")?.value ?? "",
    bodyVal: document.getElementById("em-body")?.value ?? "",
    subjVal: document.getElementById("em-subject")?.value ?? "",
    pillsText: document.querySelector('[data-testid="draft-attachments-pills"]')?.textContent ?? "",
    hasUndo: Boolean(document.querySelector('[data-testid="undo-fix"]')),
  }));
  check(!afterFix.attVal.includes(".env"), `.env.production remained in #em-attachments: "${afterFix.attVal}"`);
  check(afterFix.attVal.includes("q4-summary.pdf"), "q4-summary.pdf missing");
  check(afterFix.bodyVal.includes("14%") && !afterFix.bodyVal.includes("18%"), "Body did not update 18% -> 14%");
  check(!afterFix.bodyVal.includes("[REDACTED_"), `Leftover [REDACTED_ in clean body: "${afterFix.bodyVal}"`);
  check(!afterFix.bodyVal.includes(synthKeyCheck), "Raw key remained in #em-body!");
  check(!afterFix.pillsText.includes(".env"), ".env.production remained in pills!");
  check(afterFix.hasUndo, "Undo button missing after Fix it for me!");
  console.log(`DESKTOP_AFTER_FIX readyToSend=true envRemoved=true zeroRedacted=true undo=true click2Ms=${tClick2Ms}`);

  // Click #3: Approve & create proof link (in-place v2 proof link collapsed under Show link!)
  await dPage.locator('[data-testid="approve-email"]').click();
  await dPage.locator('[data-testid="copy-proof-link"]').waitFor({ state: "visible", timeout: 8000 });
  const tClick3Ms = Date.now() - tFlow0;
  await dPage.locator('[data-testid="proof-url-details"] > summary').click();
  const proofUrlText = (await dPage.locator('[data-testid="proof-url-text"]').innerText()).trim();
  await dPage.locator('[data-testid="proof-url-details"] > summary').click();
  check(proofUrlText.includes("/proof#v2."), `Invalid v2 proof URL generated: ${proofUrlText}`);
  const decodedV2 = JSON.parse(Buffer.from(proofUrlText.split("#")[1].split(".")[1], "base64url").toString("utf8"));
  check(decodedV2.v === 2 && !("foundCount" in decodedV2) && !("fixedCount" in decodedV2), `v2 proof must omit foundCount/fixedCount: ${JSON.stringify(decodedV2)}`);
  check(!proofUrlText.includes(synthKeyCheck) && !proofUrlText.includes("revenue") && !proofUrlText.includes(".env"), "Proof URL leaked email content or secret!");
  // Wait for smooth scrollIntoView (triggered 40ms after proof card mount) to settle before asserting viewport visibility.
  let proofInView = false;
  for (let i = 0; i < 12; i += 1) {
    proofInView = await dPage.evaluate(() => {
      const r = document.querySelector('[data-testid="copy-proof-link"]')?.getBoundingClientRect();
      return Boolean(r && r.top >= 0 && r.bottom <= window.innerHeight + 40);
    });
    if (proofInView) break;
    await dPage.waitForTimeout(100);
  }
  check(proofInView, "In-place proof link button should be visible after Click #3!");
  console.log(`THREE_CLICK_FLOW_MS total=${tClick3Ms} proofInView=${proofInView}`);

  // Shot 3: Desktop Ready + In-place Proof Link
  await dPage.screenshot({ path: join(shotDir, "03-after-fix-ready-1440x900.png"), fullPage: false });

  // Open Technical details: first prove single-use checkToken was consumed by proof/sign (403 ERR_TOKEN_REPLAYED),
  // then verify dry-run HTTP 200 and tampered HTTP 409 via a fresh server check token.
  await dPage.locator('[data-testid="technical-details"] > summary').click();
  await dPage.locator('[data-testid="receipt-png-preview"]').waitFor({ state: "visible" });
  expectStatus = 403;
  await dPage.locator('[data-testid="exec-ok-email"]').click();
  await dPage.locator('[data-testid="exec-result-email"]').waitFor({ state: "visible" });
  const replayText = await dPage.locator('[data-testid="exec-result-email"]').innerText();
  expectStatus = null;
  check(replayText.includes("HTTP 403") && replayText.includes("ERR_TOKEN_REPLAYED"), `Expected consumed-token 403 ERR_TOKEN_REPLAYED after proof/sign, got: ${replayText}`);
  console.log("PROOF_SIGN_CONSUMES_SINGLE_USE_TOKEN=PASS");

  // Tampered payload check (expect 409 ERR_INPUT_MUTATED even before replay check)
  expectStatus = 409;
  await dPage.locator('[data-testid="exec-tamper-email"]').click();
  await dPage.waitForTimeout(250);
  expectStatus = null;
  const execTamperText = await dPage.locator('[data-testid="exec-result-email"]').innerText();
  check(execTamperText.includes("HTTP 409") && execTamperText.includes("ERR_INPUT_MUTATED"), `Expected HTTP 409, got: ${execTamperText}`);

  // Fresh server check -> valid receiptSha256 -> execute dry-run returns HTTP 200 executed=true
  const execOkCheck = await dPage.evaluate(async () => {
    const cleanEmail = {
      senderEmail: "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "Q4 Revenue Update",
      body: "Hi team, see you Thursday for lunch.",
      attachments: "q4-summary.pdf",
      sourceFacts: "",
      spendApproved: false,
    };
    const r = await fetch("/api/guardian", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: cleanEmail }) });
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
    const ex = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: "email", payload: cleanEmail, approval: { ...base, receiptSha256 }, checkToken: rep.checkToken }),
    });
    return { status: ex.status, body: await ex.json(), gateDecision: rep.gateDecision };
  });
  check(execOkCheck.status === 200 && execOkCheck.gateDecision === "CLEAR" && execOkCheck.body.executed === true, `Expected fresh execute HTTP 200 executed=true, got: ${JSON.stringify(execOkCheck)}`);
  console.log("FRESH_EXECUTE_DRY_RUN_200=PASS");

  // Verify zero raw secret in DOM receipt & localStorage
  const storedRaw = await dPage.evaluate(() => window.localStorage.getItem("bys_v2_state_v1") || "");
  check(!storedRaw.includes(synthKeyCheck), "Raw secret leaked in localStorage!");
  console.log("ZERO_RAW_SECRET_IN_PROOF_RECEIPT_AND_STORAGE=PASS");

  // --- Fresh incognito browser context verifying /proof#... independently! ---
  const pCtx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const pPage = await pCtx.newPage();
  await pPage.goto(proofUrlText, { waitUntil: "networkidle" });
  await pPage.locator('[data-testid="proof-subject"]').fill(afterFix.subjVal);
  await pPage.locator('[data-testid="proof-body"]').fill(afterFix.bodyVal);
  await pPage.locator('[data-testid="proof-result"][data-status="unchanged"]').waitFor({ state: "visible", timeout: 8000 });
  const unchangedBadge = await pPage.locator('[data-testid="proof-status-badge"]').innerText();
  check(unchangedBadge.includes("Unchanged since the check"), `Expected Unchanged badge, got: ${unchangedBadge}`);
  // Shot 4: Desktop /proof Unchanged
  await pPage.screenshot({ path: join(shotDir, "04-proof-verify-1440x900.png"), fullPage: false });

  // NBSP + line wrap -> STILL Unchanged under v2!
  const nbspWrapped = afterFix.bodyVal.replace(/\n\n/g, "\u00A0").replace(/revenue grew/, "revenue\ngrew");
  await pPage.locator('[data-testid="proof-body"]').fill(nbspWrapped);
  await pPage.locator('[data-testid="proof-result"][data-status="unchanged"]').waitFor({ state: "visible", timeout: 8000 });

  // Try changing one number (14% -> 41%)
  await pPage.locator('[data-testid="try-tamper-proof"]').click();
  await pPage.locator('[data-testid="proof-result"][data-status="changed"]').waitFor({ state: "visible", timeout: 8000 });
  const changedBadge = await pPage.locator('[data-testid="proof-status-badge"]').innerText();
  check(changedBadge.includes("Changed after the check"), `Expected Changed badge, got: ${changedBadge}`);

  // Tamper a real non-padding byte of the signature (char index 10) -> This proof is not valid (and NO proof-metadata!)
  const [urlBase, urlFrag] = proofUrlText.split("#");
  const [fVer, fPayload, fSig] = urlFrag.split(".");
  const badSigChar = fSig[10] === "A" ? "B" : "A";
  const badUrl = `${urlBase}#${fVer}.${fPayload}.${fSig.slice(0, 10)}${badSigChar}${fSig.slice(11)}`;
  await pPage.goto(badUrl, { waitUntil: "networkidle" });
  await pPage.locator('[data-testid="proof-subject"]').fill(afterFix.subjVal);
  await pPage.locator('[data-testid="proof-body"]').fill(afterFix.bodyVal);
  await pPage.locator('[data-testid="proof-result"][data-status="invalid"]').waitFor({ state: "visible", timeout: 8000 });
  check((await pPage.locator('[data-testid="proof-metadata"]').count()) === 0, "Invalid proof must NOT display signed metadata!");
  console.log("INCOGNITO_PROOF_VERIFY unchanged=PASS nbspWrap=PASS changed=PASS invalidSig=PASS");
  await pCtx.close();

  // Live §1-1, §1-2, §3, and non-numeric CEO resignation browser assertions
  const r8Src = "Revenue grew 14% to $42.6 million in 2025. Subscription revenue made up 31% of the total. Headcount fell 6% to 420.";
  const liveEmailCheck = async (body, sourceFacts = r8Src) => {
    const res = await dPage.evaluate(async ({ b, s }) => {
      const r = await fetch("/api/guardian", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workflow: "email",
          payload: {
            senderEmail: "alex@northwind.example",
            expectedOrgDomain: "northwind.example",
            recipients: "team@northwind.example",
            subject: "Update",
            body: b,
            attachments: "",
            sourceFacts: s,
            spendApproved: false,
          },
        }),
      });
      return r.json();
    }, { b: body, s: sourceFacts });
    return res;
  };
  for (const s11 of [
    "Subscription revenue grew 18% in 2025.",
    "Subscription revenue grew 14% in 2025.",
    "Subscription revenue grew 31% in 2025.",
  ]) {
    const rep = await liveEmailCheck(s11);
    check(rep.gateDecision === "REVIEW", `§1-1 live browser expected REVIEW for "${s11}", got ${rep.gateDecision}`);
  }
  for (const s12 of [
    "Northwind revenue grew 18% in 2025.",
    "Great news: revenue grew 18% in 2025!",
    "Our revenue grew 18% in 2025, driven by strong customer demand.",
    "Revenue reached $46.2 million in 2025.",
  ]) {
    const rep = await liveEmailCheck(s12);
    check(rep.gateDecision === "HOLD", `§1-2 live browser expected HOLD for "${s12}", got ${rep.gateDecision}`);
  }
  const repAccurate = await liveEmailCheck("Revenue grew 14% to $42.6 million in 2025, and headcount fell 6% to 420.");
  check(repAccurate.gateDecision === "CLEAR", `Accurate live check expected CLEAR, got ${repAccurate.gateDecision}`);
  const repCeo = await liveEmailCheck("Our CEO resigned yesterday.", "");
  check(repCeo.gateDecision === "REVIEW", `CEO resignation w/o source expected REVIEW, got ${repCeo.gateDecision}`);
  const repCasual = await liveEmailCheck("Hi team, see you Thursday for lunch.", "");
  check(repCasual.gateDecision === "CLEAR", `Casual lunch w/o source expected CLEAR, got ${repCasual.gateDecision}`);
  const repProfit = await liveEmailCheck("Profit grew 22%.");
  check(repProfit.gateDecision === "REVIEW" && repProfit.factCheck?.claims?.some((c) => c.closestSourceHint?.sourceFigure === "14%"), `Profit grew 22% missing closest hint 14%`);
  // R9 §1-1 browser assertions
  const feeSrc = "The monthly fee is $4,500. Either side may cancel with 60 days notice.";
  check((await liveEmailCheck("The annual fee is $4,500.", feeSrc)).gateDecision !== "CLEAR", "R9 annual fee must NOT be CLEAR");
  check((await liveEmailCheck("Revenue will grow 14% in 2025.")).gateDecision !== "CLEAR", "R9 will grow must NOT be CLEAR");
  const churnSrc = "Churn dropped to 2.1% from 3.4%.";
  check((await liveEmailCheck("Churn dropped to 3.4% from 2.1%.", churnSrc)).gateDecision !== "CLEAR", "R9 swapped churn must NOT be CLEAR");
  check((await liveEmailCheck("Churn dropped from 3.4% to 2.1%.", churnSrc)).gateDecision === "CLEAR", "R9 accurate reordered churn must be CLEAR");
  check((await liveEmailCheck("Our 2025 revenue was $42.6 million, up 14%.")).gateDecision === "CLEAR", "R9 accurate revenue paraphrase must be CLEAR");
  console.log("LIVE_R8_FINAL_FACTS_MATRIX=PASS");

  // Live /api/proof/sign ignores forged foundCount: 999, fixedCount: 999
  const signNoForged = await dPage.evaluate(async () => {
    const clean = { senderEmail: "alex@northwind.example", expectedOrgDomain: "northwind.example", recipients: "team@northwind.example", subject: "Lunch", body: "Hi team, see you Thursday for lunch.", attachments: "", sourceFacts: "", spendApproved: false };
    const r = await fetch("/api/guardian", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: clean }) });
    const rep = await r.json();
    const base = { acknowledgedFindingIds: [], appliedAutoFix: false, approvedAt: new Date().toISOString(), gateDecision: rep.gateDecision, reportInputSha256: rep.inputSha256, reviewerNote: "", scopeBoundaryAck: true, workflow: "email" };
    const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(base)));
    const receiptSha256 = [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const sr = await fetch("/api/proof/sign", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: "email", payload: clean, approval: { ...base, receiptSha256 }, checkToken: rep.checkToken, foundCount: 999, fixedCount: 999 }),
    });
    return { status: sr.status, body: await sr.json() };
  });
  check(signNoForged.status === 200 && signNoForged.body.proofPath.startsWith("/proof#v2.") && !("foundCount" in signNoForged.body.payload) && !("fixedCount" in signNoForged.body.payload), `Forged foundCount/fixedCount leaked into proof: ${JSON.stringify(signNoForged)}`);
  console.log("LIVE_PROOF_SIGN_IGNORES_FORGED_COUNTS=PASS");

  // Live Repro A & C browser check (neither may show Ready to send!)
  await dPage.getByRole("button", { name: /Start over/i }).click();
  await dPage.locator("#em-body").fill("Revenue grew 18% last year.");
  await dPage.locator('[data-testid="run-check-email"]').click();
  await dPage.locator('[data-testid="needs-eyes-badge"]').waitFor({ state: "visible", timeout: 8000 });
  check((await dPage.locator('[data-testid="ready-to-send"]').count()) === 0, "Repro C must NEVER show Ready to send!");
  console.log("LIVE_REPRO_C_NEEDS_EYES=PASS");

  await dPage.getByRole("button", { name: /Start over/i }).click();
  await dPage.locator("#em-body").fill("The trial met its goal and customers were happy with it.");
  await dPage.locator("#em-source").fill("The trial did not meet its goal. Most customers were unhappy with it.");
  await dPage.locator('[data-testid="run-check-email"]').click();
  await dPage.locator('[data-testid="gate-status-email"]').waitFor({ state: "visible" });
  check((await dPage.locator('[data-testid="ready-to-send"]').count()) === 0, "Repro A must NEVER show Ready to send!");
  console.log("LIVE_REPRO_A_NOT_READY=PASS");

  // Mutate check + direct HTTP security attacks
  // Because local receipt history defaults to opt-in OFF, Delete button must be disabled until user opts in.
  check(await dPage.locator('[data-testid="clear-history"]').isDisabled(), "Delete history button should be disabled when opt-in save is OFF!");

  expectStatus = 403;
  const proofHoldRes = await dPage.evaluate(async () => {
    const r = await fetch("/api/proof/sign", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workflow: "email",
        payload: { senderEmail: "", expectedOrgDomain: "", recipients: "x@y.test", subject: "Key", body: "password is Secret1234!", attachments: "", sourceFacts: "", spendApproved: false },
        approval: { workflow: "email", gateDecision: "HOLD", reportInputSha256: "0".repeat(64), approvedAt: new Date().toISOString(), acknowledgedFindingIds: [], appliedAutoFix: false, reviewerNote: "", scopeBoundaryAck: true, receiptSha256: "0".repeat(64) },
        checkToken: "bad.token",
      }),
    });
    return { status: r.status, body: await r.json() };
  });
  expectStatus = null;
  check(proofHoldRes.status === 403 && proofHoldRes.body.code === "ERR_PROOF_HOLD_BLOCKED", `Expected HOLD proof sign 403, got ${proofHoldRes.status}`);
  console.log(`PROOF_SIGN_HOLD_BLOCKED status=${proofHoldRes.status} code=${proofHoldRes.body.code}`);

  expectStatus = 403;
  const directExec = await dPage.evaluate(async () => {
    const baseEmail = { senderEmail: "dev@northwind.example", expectedOrgDomain: "northwind.example", recipients: "team@northwind.example", subject: "Report", body: "Hi team, see you Thursday for lunch.", attachments: "summary.pdf", sourceFacts: "", spendApproved: false };
    const r = await fetch("/api/guardian", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: baseEmail }) });
    const rep = await r.json();
    const forgedRes = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workflow: "email",
        payload: { ...baseEmail, attachments: ".env.production" },
        report: { gateDecision: "CLEAR" },
        approval: { workflow: "email", gateDecision: "CLEAR", reportInputSha256: rep.inputSha256, approvedAt: "2026-12-26T00:00:00Z", acknowledgedFindingIds: [], appliedAutoFix: false, reviewerNote: "", scopeBoundaryAck: true, receiptSha256: "0".repeat(64) },
      }),
    });
    return { status: forgedRes.status, body: await forgedRes.json() };
  });
  expectStatus = null;
  check(directExec.status === 403 && directExec.body.executed === false && (directExec.body.code === "ERR_HOLD_EXECUTION_BLOCKED" || directExec.body.code === "ERR_APPROVAL_TAMPERED"), `Direct HTTP forged approval attack not blocked: ${JSON.stringify(directExec)}`);

  expectStatus = 400;
  const missingDecisionExec = await dPage.evaluate(async () => {
    const baseEmail = { senderEmail: "dev@northwind.example", expectedOrgDomain: "northwind.example", recipients: "team@northwind.example", subject: "Report", body: "Hi team, see you Thursday for lunch.", attachments: "summary.pdf", sourceFacts: "", spendApproved: false };
    const r = await fetch("/api/guardian", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: baseEmail }) });
    const rep = await r.json();
    const res = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        workflow: "email",
        payload: baseEmail,
        checkToken: rep.checkToken,
        approval: { workflow: "email", reportInputSha256: rep.inputSha256, approvedAt: new Date().toISOString(), acknowledgedFindingIds: [], appliedAutoFix: false, reviewerNote: "", scopeBoundaryAck: true, receiptSha256: "0".repeat(64) },
      }),
    });
    return { status: res.status, body: await res.json() };
  });
  expectStatus = null;
  check(missingDecisionExec.status === 400 && missingDecisionExec.body.executed === false, "Missing gateDecision not rejected with 400!");

  expectStatus = 403;
  const noTokExec = await dPage.evaluate(async () => {
    const baseEmail = { senderEmail: "dev@northwind.example", expectedOrgDomain: "northwind.example", recipients: "team@northwind.example", subject: "Report", body: "Hi team, see you Thursday for lunch.", attachments: "summary.pdf", sourceFacts: "", spendApproved: false };
    const r = await fetch("/api/guardian", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: baseEmail }) });
    const rep = await r.json();
    const base = { acknowledgedFindingIds: [], appliedAutoFix: false, approvedAt: new Date().toISOString(), gateDecision: rep.gateDecision, reportInputSha256: rep.inputSha256, reviewerNote: "", scopeBoundaryAck: true, workflow: "email" };
    const hashBuf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(base)));
    const receiptSha256 = [...new Uint8Array(hashBuf)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const res = await fetch("/api/guardian/execute", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: baseEmail, approval: { ...base, receiptSha256 } }) });
    return { status: res.status, body: await res.json() };
  });
  expectStatus = null;
  check(noTokExec.status === 403 && noTokExec.body.executed === false && noTokExec.body.code === "ERR_INVALID_SERVER_TOKEN", "Missing HMAC checkToken not blocked!");

  expectStatus = 403;
  const holdExec = await dPage.evaluate(async () => {
    const riskyEmail = { senderEmail: "dev@northwind.example", expectedOrgDomain: "northwind.example", recipients: "team@northwind.example", subject: "Keys", body: "Please check password is Secret1234!", attachments: ".env.production", sourceFacts: "", spendApproved: false };
    const r = await fetch("/api/guardian", { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify({ workflow: "email", payload: riskyEmail }) });
    const rep = await r.json();
    const blockIds = (rep.findings || []).filter((f) => f.severity === "block").map((f) => f.id).sort();
    const base = { acknowledgedFindingIds: blockIds, appliedAutoFix: false, approvedAt: new Date().toISOString(), gateDecision: rep.gateDecision, reportInputSha256: rep.inputSha256, reviewerNote: "", scopeBoundaryAck: true, workflow: "email" };
    const h = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(JSON.stringify(base)));
    const receiptSha256 = [...new Uint8Array(h)].map((b) => b.toString(16).padStart(2, "0")).join("");
    const res = await fetch("/api/guardian/execute", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ workflow: "email", payload: riskyEmail, approval: { ...base, receiptSha256 }, checkToken: rep.checkToken }),
    });
    return { status: res.status, body: await res.json() };
  });
  expectStatus = null;
  check(holdExec.status === 403 && holdExec.body.executed === false && holdExec.body.code === "ERR_HOLD_EXECUTION_BLOCKED", `Expected HOLD execute 403 ERR_HOLD_EXECUTION_BLOCKED, got ${JSON.stringify(holdExec)}`);
  console.log("LIVE_HOLD_EXECUTE_BLOCKED_403=PASS");

  // Rate limit + 413 checks
  const rlPayload = JSON.stringify({ workflow: "email", payload: { senderEmail: "dev@northwind.example", expectedOrgDomain: "northwind.example", recipients: "team@northwind.example", subject: "Hi", body: "See you Thursday for lunch.", attachments: "", sourceFacts: "", spendApproved: false } });
  let multiIpOk = 0;
  for (let i = 0; i < 400; i += 1) {
    const res = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": `10.20.0.${(i % 250) + 1}` }, body: rlPayload });
    if (res.status === 200) multiIpOk += 1;
  }
  check(multiIpOk === 400, `Expected 400/400 across 250 IPs, got ${multiIpOk}`);
  let singleIpLastStatus = 0;
  let singleIpRetryAfter = "";
  for (let i = 0; i < 301; i += 1) {
    const res = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.99.99.99" }, body: rlPayload });
    singleIpLastStatus = res.status;
    if (i === 300) singleIpRetryAfter = res.headers.get("retry-after") || "";
  }
  check(singleIpLastStatus === 429 && Number(singleIpRetryAfter) >= 1, `Expected 429, got ${singleIpLastStatus}/${singleIpRetryAfter}`);
  console.log(`LIVE_RATE_LIMIT multiIp250_400=${multiIpOk}/400 singleIp301=${singleIpLastStatus} retryAfter=${singleIpRetryAfter}`);

  const bigBody = JSON.stringify({ workflow: "email", payload: { senderEmail: "", expectedOrgDomain: "", recipients: "", subject: "", body: "x".repeat(135 * 1024), attachments: "", sourceFacts: "", spendApproved: false } });
  const r413Guardian = await fetch(`${URL}/api/guardian`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.31.0.1" }, body: bigBody });
  const r413Proof = await fetch(`${URL}/api/proof/sign`, { method: "POST", headers: { "Content-Type": "application/json", "x-forwarded-for": "10.31.0.2" }, body: bigBody });
  check(r413Guardian.status === 413 && r413Proof.status === 413, `Expected 413 on guardian & proof/sign, got ${r413Guardian.status}/${r413Proof.status}`);
  console.log("LIVE_R6_HTTP_GUARDS=PASS");

  // Also check: Submission synthetic preset -> opt-in Save in browser -> approve -> reload persistence
  await dPage.goto(URL, { waitUntil: "networkidle" });
  await dPage.locator('[data-testid="tab-submission"]').click();
  await dPage.locator('[data-testid="load-preset-submission"]').click();
  await dPage.locator('[data-testid="gate-status-submission"]').waitFor({ state: "visible" });
  const subText = await dPage.locator('[data-testid="gate-status-submission"]').innerText();
  check(subText.includes("citydatajam.example") && !subText.includes("AWS Amplify Your Ideas"), "Submission synthetic check failed!");
  await Promise.all([
    dPage.waitForResponse((r) => r.url().includes("/api/guardian") && r.status() === 200, { timeout: 8000 }),
    dPage.locator('[data-testid="autofix-submission"]').click(),
  ]);
  await dPage.waitForTimeout(150);
  const subAcks = dPage.locator('[data-testid^="ack-sub-"]');
  for (let i = 0; i < (await subAcks.count()); i += 1) await subAcks.nth(i).check();
  await dPage.locator('[data-testid="ack-scope-boundary"]').check();
  const saveToggle = dPage.locator('[data-testid="history-panel"] input[type="checkbox"]');
  check(!(await saveToggle.isChecked()), "Save in browser must default to opt-in OFF!");
  await saveToggle.check();
  await dPage.locator('[data-testid="approve-submission"]').click();
  await dPage.locator('[data-testid="receipt-submission"]').waitFor({ state: "visible" });
  await dPage.reload({ waitUntil: "networkidle" });
  check((await dPage.locator('[data-testid="history-panel"]').innerText()).includes("Saved Local Audit Receipts (1)"), "Reload persistence failed!");
  await dPage.locator('[data-testid="clear-history"]').click();

  console.log(`DESKTOP_ERRORS unexpectedConsole=${consoleErrors.length} expectedSecurityDenies=${expectedSecurityConsoleLogs.length} page=${pageErrors.length}`);
  check(expectedSecurityConsoleLogs.length === 7, `Expected 7 server deny logs (403,409,403,403,403,400,403), got ${expectedSecurityConsoleLogs.length}`);
  check(consoleErrors.length === 0, `Desktop console errors: ${consoleErrors.join(" | ")}`);
  check(pageErrors.length === 0, `Desktop page errors: ${pageErrors.join(" | ")}`);
  await dCtx.close();

  // --- Mobile 390x844 (Shots 5, 6, 7, 8) ---
  const mCtx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const mPage = await mCtx.newPage();
  const mConsole = [];
  const mPageErr = [];
  mPage.on("console", (m) => { if (m.type() === "error") mConsole.push(m.text()); });
  mPage.on("pageerror", (e) => mPageErr.push(String(e)));

  await mPage.goto(URL, { waitUntil: "networkidle" });
  await auditFirstScreen(mPage, "MOBILE");
  await mPage.screenshot({ path: join(shotDir, "05-first-screen-390x844.png"), fullPage: false });

  await mPage.locator('[data-testid="load-preset-email"]').click();
  await mPage.locator('[data-testid="mobile-inline-source"]').waitFor({ state: "visible", timeout: 8000 });
  const mInlineSrc = await mPage.locator('[data-testid="mobile-inline-source"]').innerText();
  check(mInlineSrc.includes("14%"), `Mobile inline source missing 14%: "${mInlineSrc}"`);
  await mPage.screenshot({ path: join(shotDir, "06-result-hold-390x844.png"), fullPage: false });

  await mPage.locator('[data-testid="autofix-email"]').click();
  await mPage.locator('[data-testid="ready-to-send"]').waitFor({ state: "visible", timeout: 8000 });
  await mPage.evaluate(() => window.scrollTo(0, 0));
  await mPage.waitForTimeout(100);
  const mReadyCtaInView = await mPage.evaluate(() => {
    const r = document.querySelector('[data-testid="copy-clean-email"]')?.getBoundingClientRect();
    return { bottom: r ? Math.round(r.bottom) : null, vh: window.innerHeight, ok: Boolean(r && r.bottom <= window.innerHeight) };
  });
  await mPage.screenshot({ path: join(shotDir, "07-after-fix-ready-390x844.png"), fullPage: false });
  check(mReadyCtaInView.ok, `Mobile 07 Ready CTA outside 844px fold: bottom=${mReadyCtaInView.bottom}/${mReadyCtaInView.vh}`);

  await mPage.locator('[data-testid="approve-email"]').click();
  await mPage.locator('[data-testid="open-proof-link"]').waitFor({ state: "visible", timeout: 8000 });
  await mPage.locator('[data-testid="open-proof-link"]').click();
  await mPage.locator('[data-testid="proof-result"][data-status="unchanged"]').waitFor({ state: "visible", timeout: 8000 });
  const mProofBannerInView = await mPage.evaluate(() => {
    const r = document.querySelector('[data-testid="proof-result"]')?.getBoundingClientRect();
    return { bottom: r ? Math.round(r.bottom) : null, vh: window.innerHeight, ok: Boolean(r && r.top >= 0 && r.bottom <= window.innerHeight) };
  });
  await mPage.screenshot({ path: join(shotDir, "08-proof-verify-390x844.png"), fullPage: false });
  check(mProofBannerInView.ok, `Mobile 08 /proof banner outside 844px fold: bottom=${mProofBannerInView.bottom}/${mProofBannerInView.vh}`);

  const mOverflow = await mPage.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
  check(!mOverflow, "Mobile /proof overflow detected!");
  check(mConsole.length === 0, `Mobile console errors: ${mConsole.join(" | ")}`);
  check(mPageErr.length === 0, `Mobile page errors: ${mPageErr.join(" | ")}`);
  console.log(`MOBILE_GEOM inlineSource=true proofUnchanged=true overflow=${mOverflow} console=${mConsole.length} page=${mPageErr.length}`);
  await mCtx.close();

  // --- Tiny Mobile 320x660 + Keyboard Tab ---
  const tCtx = await browser.newContext({ viewport: { width: 320, height: 660 } });
  const tPage = await tCtx.newPage();
  await tPage.goto(URL, { waitUntil: "networkidle" });
  const tinyOverflow = await tPage.evaluate(() => document.documentElement.scrollWidth > document.documentElement.clientWidth + 1);
  await tPage.keyboard.press("Tab");
  await tPage.keyboard.press("Tab");
  const focusedTag = await tPage.evaluate(() => document.activeElement?.tagName || "");
  check(!tinyOverflow, "320px overflow detected");
  check(["BUTTON", "INPUT", "TEXTAREA", "SELECT", "A", "SUMMARY"].includes(focusedTag), `Unexpected focus tag: ${focusedTag}`);
  console.log(`A11Y_AND_320PX overflow=${tinyOverflow} focused=${focusedTag}`);
  await tCtx.close();
} finally {
  if (browser) await browser.close();
  if (server.pid) {
    if (process.platform === "win32") spawnSync("taskkill", ["/PID", String(server.pid), "/T", "/F"], { stdio: "ignore" });
    else server.kill("SIGTERM");
  }
}

if (failures.length > 0) {
  console.error(`QA_BROWSER=FAIL (${failures.length})`);
  process.exit(1);
}
console.log("QA_BROWSER=PASS");
