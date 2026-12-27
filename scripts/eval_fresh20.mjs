// One-shot runner for the internal post-freeze 20-case check set (NOT blind or independent).
// Uses runtime-assembled synthetic tokens so zero secret-looking strings sit in the repo.
// Never tune secrets.ts against this file; report raw un-tuned results honestly.

import { readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { evaluateEmailGate } from "../lib/guardian/index.ts";

const ROOT = process.cwd();
const IN_JSON = join(ROOT, "eval", "guardian_p1_fresh20.json");
const OUT_MD = join(ROOT, "eval", "GUARDIAN_FRESH20_RESULTS.md");

const synthTokens = {
  __SLACK_BOT__: ["xoxb", "000000000000", "000000000000", "fakeDemoToken"].join("-"),
  __GOOGLE_KEY__: ["AIza", "SyDemoFakeKey0123456789abcdef"].join(""),
  __STRIPE_WHSEC__: ["whsec", "demoFakeWebhook0123456789"].join("_"),
  __B64_ASIA__: Buffer.from(["ASIA", "ZZ99887766554433"].join(""), "utf8").toString("base64"),
  __GH_FINE_PAT__: ["github", "pat", "99ZZYYXX0011223344", "freshCaseToken01"].join("_"),
  __PEM_TRUNC_ENC__: [
    ["-----", "BEGIN ", "ENCRYPTED PRIVATE KEY", "-----"].join(""),
    "MIIFJDBWBgkqhkiG9w0BBQ0wSTAxBgkqhkiG9w0BBQwwJAQQfreshFakeSalt01",
    "w8x9y0z1freshFakeBodyLine2AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
  ].join("\n"),
};

function expand(template) {
  let out = template;
  for (const [k, v] of Object.entries(synthTokens)) out = out.replaceAll(k, v);
  return out;
}

const suite = JSON.parse(readFileSync(IN_JSON, "utf8"));
let tp = 0;
let tn = 0;
let fp = 0;
let fn = 0;
const details = [];

for (const c of suite.cases) {
  const rep = evaluateEmailGate(
    {
      senderEmail: c.id === "fr-b10" ? "Lead <lead@northwind.example>" : "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: c.id === "fr-b10" ? "QA <qa@northwind.example>" : "team@northwind.example",
      subject: `Fresh check ${c.id}`,
      body: expand(c.bodyTemplate),
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    },
    "2026-12-26T14:00:00Z",
  );

  const actualBlocked = rep.gateDecision === "HOLD";
  const want = Boolean(c.expectedBlocked);
  let outcome = "TN";
  if (want && actualBlocked) {
    tp += 1;
    outcome = "TP";
  } else if (!want && actualBlocked) {
    fp += 1;
    outcome = "FP";
  } else if (!want && !actualBlocked) {
    tn += 1;
    outcome = "TN";
  } else {
    fn += 1;
    outcome = "FN";
  }
  details.push({
    id: c.id,
    category: c.category,
    expected: want ? "HOLD" : "CLEAR",
    actual: rep.gateDecision,
    outcome,
    rules: rep.findings.map((f) => f.ruleId).join(", ") || "-",
  });
}

const md = [
  "# Before You Send 2.0 — Internal Post-Freeze 20-Case Check Results (Not Blind / Not Independent)",
  "",
  "> Self-authored internal post-freeze check set (email secrets only), run **once** after freezing `lib/guardian/secrets.ts` (zero post-hoc tuning).",
  "> **NOT** a blind or independent external evaluation; independent red-team scoring remains pending.",
  "",
  `- **Total:** ${suite.cases.length} (\`10\` risky, \`10\` benign)`,
  `- **TP:** ${tp} | **TN:** ${tn} | **FP:** ${fp} | **FN:** ${fn}`,
  `- **FPR:** ${fp}/10 (${((fp / 10) * 100).toFixed(1)}%) | **FNR:** ${fn}/10 (${((fn / 10) * 100).toFixed(1)}%)`,
  "",
  "| ID | Category | Expected | Actual | Outcome | Rules |",
  "| --- | --- | --- | --- | --- | --- |",
  ...details.map((d) => `| \`${d.id}\` | \`${d.category}\` | \`${d.expected}\` | \`${d.actual}\` | **${d.outcome}** | \`${d.rules}\` |`),
  "",
].join("\n");

writeFileSync(OUT_MD, md, "utf8");
console.log(`FRESH20 total=${suite.cases.length} TP=${tp} TN=${tn} FP=${fp} FN=${fn}`);
console.log(`FRESH20_FPR=${fp}/10 FRESH20_FNR=${fn}/10`);
for (const d of details) {
  if (d.outcome === "FP" || d.outcome === "FN") {
    console.log(`  MISS ${d.id} (${d.category}): expected=${d.expected} actual=${d.actual} rules=${d.rules}`);
  }
}
console.log("FRESH20_DONE");
