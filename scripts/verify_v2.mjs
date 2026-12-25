// Anti-False-Green verification runner for Before You Send 2.0.
// Enforces: executed tests > 0, failed === 0, skipped === 0, and dynamic source hygiene scan.

import { spawnSync } from "node:child_process";
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, extname } from "node:path";

const ROOT = process.cwd();
const failures = [];

// 1. Run node:test and parse counts strictly (TAP or spec output)
const testRun = spawnSync(
  process.execPath,
  ["--test", "--test-reporter=tap", "--experimental-strip-types", "tests/claims.test.ts", "tests/guardian.test.ts"],
  { cwd: ROOT, encoding: "utf8", env: { ...process.env } },
);

const stdout = `${testRun.stdout ?? ""}\n${testRun.stderr ?? ""}`;
process.stdout.write(stdout);

const totalMatch = stdout.match(/^# tests (\d+)/m);
const passMatch = stdout.match(/^# pass (\d+)/m);
const failMatch = stdout.match(/^# fail (\d+)/m);
const skipMatch = stdout.match(/^# skipped (\d+)/m);

const total = totalMatch ? Number(totalMatch[1]) : 0;
const passed = passMatch ? Number(passMatch[1]) : 0;
const failed = failMatch ? Number(failMatch[1]) : -1;
const skipped = skipMatch ? Number(skipMatch[1]) : -1;

console.log(`VERIFY_TESTS total=${total} pass=${passed} fail=${failed} skipped=${skipped} exit=${testRun.status}`);

if (testRun.status !== 0) failures.push(`node:test exited with ${testRun.status}`);
if (total <= 0) failures.push("Zero tests executed (false-green blocked)");
if (passed !== total) failures.push(`Passed (${passed}) !== Total (${total})`);
if (failed !== 0) failures.push(`Failed tests: ${failed}`);
if (skipped !== 0) failures.push(`Skipped tests detected: ${skipped}`);

// 2. Dynamic recursive hygiene scan over source files
const SCAN_DIRS = ["app", "components", "lib", "tests", "scripts"];
const SCAN_EXTS = new Set([".ts", ".tsx", ".js", ".mjs", ".css", ".md"]);
const SECRET_RE = /(?:sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|AIza[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY)/;
const EMAIL_RE = /kjong0626/i;
const HYPE_RE = /(?:97\.5점|98\/100|100점|보안\s*인증|원천\s*차단)/;

function walk(dir, out) {
  for (const entry of readdirSync(dir)) {
    if (entry === "node_modules" || entry === ".next" || entry === ".git") continue;
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else if (SCAN_EXTS.has(extname(entry))) out.push(full);
  }
}

const files = ["README.md"].filter((f) => {
  try {
    return statSync(join(ROOT, f)).isFile();
  } catch {
    return false;
  }
}).map((f) => join(ROOT, f));

for (const d of SCAN_DIRS) {
  try {
    walk(join(ROOT, d), files);
  } catch {
    // skip absent dir
  }
}

let secretHits = 0;
let emailHits = 0;
let hypeHits = 0;

for (const f of files) {
  const rel = f.slice(ROOT.length + 1).replace(/\\/g, "/");
  // Skip regex definitions inside this script itself and detector table in secrets.ts
  if (rel === "scripts/verify_v2.mjs") continue;
  const txt = readFileSync(f, "utf8");
  if (SECRET_RE.test(txt)) {
    secretHits += 1;
    failures.push(`SECRET match in ${rel}`);
  }
  if (EMAIL_RE.test(txt)) {
    emailHits += 1;
    failures.push(`EMAIL match in ${rel}`);
  }
  if (HYPE_RE.test(txt)) {
    hypeHits += 1;
    failures.push(`HYPE/SELF-SCORE match in ${rel}`);
  }
}

console.log(`VERIFY_HYGIENE scannedFiles=${files.length} SECRET=${secretHits} EMAIL=${emailHits} HYPE=${hypeHits}`);

if (failures.length > 0) {
  for (const err of failures) console.error(`FAIL: ${err}`);
  process.exit(1);
}
console.log("VERIFY_V2=PASS");
