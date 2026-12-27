import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  DEMO_EMAIL_PRESET,
  EMAIL_PRESET,
  SHARE_PRESET,
  SUBMISSION_PRESET,
  autoFixEmailInput,
  createApproval,
  evaluateEmailGate,
  evaluateShareGate,
  evaluateSubmissionGate,
  executeWithGuard,
  parseSavedGuardianState,
  passesLuhn,
  redactSensitiveText,
  renderGuardianReceiptPng,
  sha256Hex,
  stripOuidParams,
  verifyApproval,
} from "../lib/guardian/index.ts";

test("pure TS sha256Hex matches node:crypto across ASCII, empty, and Korean strings", () => {
  const samples = [
    "",
    "hello",
    "Before You Send 2.0",
    "a".repeat(55),
    "a".repeat(56),
    "a".repeat(64),
    "a".repeat(1000),
    "대표님 안전한 AI 비서 검수기",
    '{"b":1,"a":[true,null,"한글"]}',
    ...Array.from({ length: 12 }, (_, i) => `sample-vector-${i}-${"xyz".repeat(i + 1)}`),
  ];
  for (const s of samples) {
    const expected = createHash("sha256").update(s, "utf8").digest("hex");
    assert.equal(sha256Hex(s), expected, `hash mismatch for len=${s.length}`);
  }
});

test("email preset triggers HOLD for sender mismatch, secret, strategy, external recipient, risky attachment, spend, and fact contradiction", () => {
  const rep = evaluateEmailGate(EMAIL_PRESET, "2026-12-25T13:00:00Z");
  assert.equal(rep.gateDecision, "HOLD");
  const ruleIds = new Set(rep.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("EMAIL_SENDER_DOMAIN_MISMATCH"));
  assert.ok(ruleIds.has("EMAIL_SECRET_OR_PII"));
  assert.ok(ruleIds.has("EMAIL_EXTERNAL_RECIPIENT"));
  assert.ok(ruleIds.has("EMAIL_RISKY_ATTACHMENT"));
  assert.ok(ruleIds.has("EMAIL_UNAPPROVED_SPEND_COMMITMENT"));
  assert.ok(ruleIds.has("EMAIL_SOURCE_FACT_CONTRADICTION"));

  // External recipient must be escalated to block when secrets/strategy exist
  const ext = rep.findings.find((f) => f.ruleId === "EMAIL_EXTERNAL_RECIPIENT");
  assert.equal(ext?.severity, "block");

  // Auto-redacted payload must remove the synthetic secret key and fix 18% -> 14%
  const syntheticKey = ["sk", "demo", "notreal00112233445566"].join("-");
  assert.equal(rep.redactedOrFixedPayload.includes(syntheticKey), false);
  assert.equal(rep.redactedOrFixedPayload.includes(".env.production"), false);
  assert.ok(rep.findings.every((f) => f.evidence.trim().length > 0));
});

test("clean internal email passes with CLEAR", () => {
  const rep = evaluateEmailGate({
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Weekly status",
    body: "Revenue grew 14% to $42.6 million in 2025.",
    attachments: "summary.pdf",
    sourceFacts: "Revenue grew 14% to $42.6 million in 2025.",
    spendApproved: false,
  });
  assert.equal(rep.gateDecision, "CLEAR");
  assert.equal(rep.findings.length, 0);
});

test("Luhn validator and redactor catch real-checksum cards while sparing random digits", () => {
  const luhnValid = ["4242", "4242", "4242", "4242"].join("-");
  const luhnInvalid = ["4242", "4242", "4242", "4241"].join("-");
  assert.equal(passesLuhn(luhnValid.replace(/-/g, "")), true);
  assert.equal(passesLuhn(luhnInvalid.replace(/-/g, "")), false);

  const r1 = redactSensitiveText(`card ${luhnValid}`);
  assert.equal(r1.count, 1);
  assert.equal(r1.redacted.includes("4242-4242"), false);

  const r2 = redactSensitiveText(`order ${luhnInvalid}`);
  assert.equal(r2.count, 0);
});

test("share preset triggers HOLD for public folder, sensitive file, public writer, ouid, billing cliff, and credit expiry", () => {
  const rep = evaluateShareGate(SHARE_PRESET, "2026-12-25T13:00:00Z");
  assert.equal(rep.gateDecision, "HOLD");
  const ruleIds = new Set(rep.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("SHARE_PUBLIC_SENSITIVE_OR_FOLDER"));
  assert.ok(ruleIds.has("SHARE_PUBLIC_WRITER"));
  assert.ok(ruleIds.has("SHARE_ALLOW_FILE_DISCOVERY"));
  assert.ok(ruleIds.has("SHARE_OUID_PARAM"));
  assert.ok(ruleIds.has("SHARE_BILLING_CLIFF_RISK"));
  assert.equal(rep.redactedOrFixedPayload.includes("ouid="), false);
  assert.doesNotThrow(() => JSON.parse(rep.redactedOrFixedPayload), "Share redactedOrFixedPayload must remain valid JSON");
  assert.ok(rep.findings.some((f) => f.suggestedFix.includes("gdrive mutate remove-permission")));
  assert.ok(rep.findings.every((f) => f.evidence.trim().length > 0));
});

test("stripOuidParams preserves other query parameters cleanly", () => {
  const u1 = stripOuidParams("https://drive.google.com/file/d/abc/view?ouid=12345&usp=sharing");
  assert.equal(u1.removedCount, 1);
  assert.equal(u1.cleaned, "https://drive.google.com/file/d/abc/view?usp=sharing");

  const u2 = stripOuidParams("https://drive.google.com/file/d/abc/view?usp=sharing&ouid=12345");
  assert.equal(u2.removedCount, 1);
  assert.equal(u2.cleaned, "https://drive.google.com/file/d/abc/view?usp=sharing");
});

test("submission preset catches duplicate ID, angle brackets, missing hashtag, duration cap, credit expiry, and missing license", () => {
  const rep = evaluateSubmissionGate(SUBMISSION_PRESET);
  assert.equal(rep.gateDecision, "HOLD");
  const ruleIds = new Set(rep.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("SUBMISSION_DUPLICATE_ENTRY"));
  assert.ok(ruleIds.has("SUBMISSION_YT_ANGLE_BRACKETS"));
  assert.ok(ruleIds.has("SUBMISSION_MISSING_HASHTAG"));
  assert.ok(ruleIds.has("SUBMISSION_VIDEO_TOO_LONG"));
  assert.ok(ruleIds.has("SUBMISSION_CREDIT_EXPIRY_CONFLICT"));
  assert.ok(ruleIds.has("SUBMISSION_NO_OSI_LICENSE"));
  assert.equal(/[<>]/.test(rep.redactedOrFixedPayload), false);
  assert.ok(rep.redactedOrFixedPayload.includes("#CityDataJam"));
  const presetJson = JSON.stringify(SUBMISSION_PRESET);
  const reportJson = JSON.stringify(rep);
  assert.equal(presetJson.includes("AWS Amplify Your Ideas"), false);
  assert.equal(presetJson.includes("Before You Send"), false);
  assert.equal(reportJson.includes("AWS Amplify Your Ideas"), false);
  assert.equal(reportJson.includes("Before You Send"), false);
});

test("submission gate blocks duplicate competition unique ID even when display name differs", () => {
  const rep = evaluateSubmissionGate({
    ...SUBMISSION_PRESET,
    competitionName: "Completely Different Display Name",
    existingSubmissions: "", // name list empty!
    competitionId: "https://builder.aws.com/build/hackathons/f6996585-e410-3e91-911c-cffaf779e7ae/amplify-your-ideas",
    existingSubmissionIds: "f6996585-e410-3e91-911c-cffaf779e7ae:Before You Send",
    maxEntriesPerPerson: 1,
    youtubeTitle: "Clean Title",
    youtubeDescription: "#AWSAmplifyCompetition Clean description",
    requiredHashtag: "#AWSAmplifyCompetition",
    videoDurationSec: 120,
    freeCreditExpiryIso: "2027-03-01T00:00:00Z",
    hasLicense: true,
  });
  assert.equal(rep.gateDecision, "HOLD");
  const dup = rep.findings.find((f) => f.ruleId === "SUBMISSION_DUPLICATE_ENTRY");
  assert.ok(dup, "must catch duplicate by competition unique ID");
  assert.ok(dup!.evidence.includes("f6996585-e410-3e91-911c-cffaf779e7ae"));
});

test("submission gate enforces pre-kickoff block for BOTH forbidden and unknown rules, but allows when allowed", () => {
  const base = {
    ...SUBMISSION_PRESET,
    existingSubmissions: "",
    existingSubmissionIds: "",
    competitionId: "new-comp-001",
    nowIso: "2026-12-25T10:00:00+09:00",
    buildWindowStartIso: "2026-12-26T17:00:00+09:00",
    deadlineIso: "2027-01-02T16:59:00+09:00",
    candidateCommitCountBeforeKickoff: 1,
    youtubeTitle: "Demo",
    youtubeDescription: "#Tag ok",
    requiredHashtag: "#Tag",
    videoDurationSec: 60,
    freeCreditExpiryIso: "2027-02-01T00:00:00Z",
    judgingEndIso: "2027-01-10T00:00:00Z",
    hasLicense: true,
  };
  assert.ok(evaluateSubmissionGate({ ...base, preKickoffCodeRule: "forbidden" }).findings.some((f) => f.ruleId === "SUBMISSION_PRE_KICKOFF_VIOLATION"));
  assert.ok(evaluateSubmissionGate({ ...base, preKickoffCodeRule: "unknown" }).findings.some((f) => f.ruleId === "SUBMISSION_PRE_KICKOFF_VIOLATION"));
  assert.equal(evaluateSubmissionGate({ ...base, preKickoffCodeRule: "allowed" }).findings.some((f) => f.ruleId === "SUBMISSION_PRE_KICKOFF_VIOLATION"), false);
});

test("submission gate warns on <= 24h and <= 6h deadlines, and blocks past deadlines", () => {
  const clean = {
    ...SUBMISSION_PRESET,
    existingSubmissions: "",
    existingSubmissionIds: "",
    competitionId: "dl-test",
    buildWindowStartIso: "",
    preKickoffCodeRule: "allowed" as const,
    youtubeTitle: "Demo",
    youtubeDescription: "#Tag ok",
    requiredHashtag: "#Tag",
    videoDurationSec: 60,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
    deadlineIso: "2026-12-26T12:00:00Z",
  };
  assert.equal(evaluateSubmissionGate({ ...clean, nowIso: "2026-12-25T18:00:00Z" }).gateDecision, "REVIEW");
  assert.equal(evaluateSubmissionGate({ ...clean, nowIso: "2026-12-26T09:00:00Z" }).gateDecision, "REVIEW");
  assert.equal(evaluateSubmissionGate({ ...clean, nowIso: "2026-12-26T12:01:00Z" }).gateDecision, "HOLD");
});

test("adversarial value-mutation tests: single-field tamper revokes approval across all 3 workflows", () => {
  // Email workflow
  const emRep = evaluateEmailGate(EMAIL_PRESET, "2026-12-25T13:00:00Z");
  const emBlockIds = emRep.findings.filter((f) => f.severity === "block").map((f) => f.id);
  const emApp = createApproval(emRep, { acknowledgedFindingIds: emBlockIds, appliedAutoFix: false, reviewerNote: "ok", scopeBoundaryAck: true });
  assert.equal(verifyApproval(emRep, emApp).ok, true);

  const missingScopeApp = createApproval(emRep, { acknowledgedFindingIds: emBlockIds, appliedAutoFix: false, reviewerNote: "ok", scopeBoundaryAck: false });
  const missingScope = verifyApproval(emRep, missingScopeApp);
  assert.equal(missingScope.ok, false);
  if (!missingScope.ok) assert.equal(missingScope.code, "ERR_SCOPE_ACK_REQUIRED");

  const missingAckApp = createApproval(emRep, { acknowledgedFindingIds: emBlockIds.slice(1), appliedAutoFix: false, reviewerNote: "ok", scopeBoundaryAck: true });
  const missingAck = verifyApproval(emRep, missingAckApp);
  assert.equal(missingAck.ok, false);
  if (!missingAck.ok) assert.equal(missingAck.code, "ERR_UNACKNOWLEDGED_BLOCK");

  const emMutated = evaluateEmailGate({ ...EMAIL_PRESET, recipients: "other@external-partner.test" }, "2026-12-25T13:00:00Z");
  const emMutRes = verifyApproval(emMutated, emApp);
  assert.equal(emMutRes.ok, false);
  if (!emMutRes.ok) assert.equal(emMutRes.code, "ERR_INPUT_MUTATED");

  // Share workflow
  const shRep = evaluateShareGate(SHARE_PRESET, "2026-12-25T13:00:00Z");
  const shApp = createApproval(shRep, {
    acknowledgedFindingIds: shRep.findings.filter((f) => f.severity === "block").map((f) => f.id),
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
  });
  assert.equal(verifyApproval(shRep, shApp).ok, true);
  const shMutated = evaluateShareGate({ ...SHARE_PRESET, rawPayload: SHARE_PRESET.rawPayload.replace("reader", "writer") }, "2026-12-25T13:00:00Z");
  const shMutRes = verifyApproval(shMutated, shApp);
  assert.equal(shMutRes.ok, false);
  if (!shMutRes.ok) assert.equal(shMutRes.code, "ERR_INPUT_MUTATED");

  // Submission workflow
  const subRep = evaluateSubmissionGate(SUBMISSION_PRESET);
  const subApp = createApproval(subRep, {
    acknowledgedFindingIds: subRep.findings.filter((f) => f.severity === "block").map((f) => f.id),
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
  });
  assert.equal(verifyApproval(subRep, subApp).ok, true);
  const subMutated = evaluateSubmissionGate({ ...SUBMISSION_PRESET, competitionId: "https://citydatajam.example/2028" });
  const subMutRes = verifyApproval(subMutated, subApp);
  assert.equal(subMutRes.ok, false);
  if (!subMutRes.ok) assert.equal(subMutRes.code, "ERR_INPUT_MUTATED");
});

test("parseSavedGuardianState survives 1,000 corrupted and prototype-pollution fuzz inputs", () => {
  const seeds = [
    "",
    "null",
    "[]",
    "{}",
    '{"__proto__":{"polluted":true},"schemaVersion":"v1","receipts":[]}',
    '{"schemaVersion":"v1","receipts":[{"__proto__":{"x":1},"id":"1","workflow":"email","gateDecision":"HOLD","approvedAt":"x","inputSha256":"y","receiptSha256":"z","receiptText":"t"}]}',
    '{"schemaVersion":"v2","receipts":[]}',
    '{"schemaVersion":"v1","saveEnabled":"nope","receipts":"bad"}',
  ];
  let seed = 42;
  const rand = () => {
    seed = (seed * 1664525 + 1013904223) >>> 0;
    return seed / 0x100000000;
  };
  const alphabet = '{}[],"":0123456789abcde__proto__\\한글\n';

  for (let i = 0; i < 1000; i += 1) {
    let raw: string;
    if (i < seeds.length) {
      raw = seeds[i];
    } else if (i % 5 === 0) {
      raw = JSON.stringify({
        schemaVersion: i % 10 === 0 ? "v1" : "bad",
        saveEnabled: i % 2 === 0 ? true : 123,
        receipts: Array.from({ length: (i % 7) + 1 }, (_, j) =>
          j % 2 === 0
            ? { id: `r${j}`, workflow: "email", gateDecision: "HOLD", approvedAt: "a", inputSha256: "b", receiptSha256: "c", receiptText: "t" }
            : { bad: j, workflow: 999 },
        ),
      });
    } else {
      const len = Math.floor(rand() * 80);
      raw = "";
      for (let j = 0; j < len; j += 1) {
        raw += alphabet[Math.floor(rand() * alphabet.length)];
      }
    }
    const state = parseSavedGuardianState(raw);
    assert.equal(state.schemaVersion, "v1");
    assert.equal(typeof state.saveEnabled, "boolean");
    assert.ok(Array.isArray(state.receipts));
    assert.equal(({} as Record<string, unknown>).polluted, undefined);
  }
});

test("executeWithGuard blocks server-side execution on post-approval tamper, forged receiptSha256, and workflow mismatch (sink calls === 0)", () => {
  // Valid approved CLEAR email executes dry-run sink exactly once (HOLD is now strictly blocked with 403 ERR_HOLD_EXECUTION_BLOCKED).
  const cleanEmail = {
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Thursday lunch",
    body: "Hi team, see you Thursday for lunch.",
    attachments: "summary.pdf",
    sourceFacts: "",
    spendApproved: false,
  };
  const emRep = evaluateEmailGate(cleanEmail, "2026-12-26T00:00:00Z");
  assert.equal(emRep.gateDecision, "CLEAR");
  const emApp = createApproval(emRep, {
    acknowledgedFindingIds: [],
    appliedAutoFix: false,
    reviewerNote: "verified",
    scopeBoundaryAck: true,
    approvedAt: "2026-12-26T00:00:00Z",
  });

  let sinkCalls = 0;
  const okOut = executeWithGuard(
    { workflow: "email", payload: cleanEmail },
    emApp,
    () => {
      sinkCalls += 1;
      return "executed";
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(okOut.httpStatus, 200);
  assert.equal(okOut.result.executed, true);
  assert.equal(sinkCalls, 1);

  // 1) Mutate recipient after approval -> HTTP 409 ERR_INPUT_MUTATED, sink NOT called
  let blockedCalls = 0;
  const recOut = executeWithGuard(
    { workflow: "email", payload: { ...cleanEmail, recipients: "attacker@evil.example" } },
    emApp,
    () => {
      blockedCalls += 1;
      return "should-not-run";
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(recOut.httpStatus, 409);
  assert.equal(recOut.result.executed, false);
  assert.equal(recOut.result.code, "ERR_INPUT_MUTATED");
  assert.equal(blockedCalls, 0);

  // 2) Mutate attachment to risky .env/id_rsa -> blocked with 403 ERR_HOLD_EXECUTION_BLOCKED (HOLD takes precedence!)
  const attOut = executeWithGuard(
    { workflow: "email", payload: { ...cleanEmail, attachments: "summary.pdf\nid_rsa" } },
    emApp,
    () => {
      blockedCalls += 1;
      return "should-not-run";
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(attOut.httpStatus, 403);
  assert.equal(attOut.result.executed, false);
  assert.equal(attOut.result.code, "ERR_HOLD_EXECUTION_BLOCKED");
  assert.equal(blockedCalls, 0);

  // 3) Mutate clean Drive share permission role -> HTTP 409 ERR_INPUT_MUTATED, sink NOT called
  const cleanShare = {
    rawPayload: JSON.stringify({ items: [{ id: "f1", name: "notes.md", mimeType: "text/markdown", permissions: [{ id: "u1", type: "user", role: "reader", emailAddress: "teammate@northwind.example" }] }] }),
    creditExpiryIso: "",
    judgingEndIso: "",
    allowPublicFilenames: "",
  };
  const shRep = evaluateShareGate(cleanShare, "2026-12-26T00:00:00Z");
  const shApp = createApproval(shRep, {
    acknowledgedFindingIds: [],
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: "2026-12-26T00:00:00Z",
  });
  const shOut = executeWithGuard(
    { workflow: "share", payload: { ...cleanShare, rawPayload: cleanShare.rawPayload.replace('"reader"', '"commenter"') } },
    shApp,
    () => {
      blockedCalls += 1;
      return "should-not-run";
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(shOut.httpStatus, 409);
  assert.equal(shOut.result.executed, false);
  assert.equal(shOut.result.code, "ERR_INPUT_MUTATED");
  assert.equal(blockedCalls, 0);

  // 4) Forged acknowledgedFindingIds without recomputing receiptSha256 -> HTTP 403 ERR_APPROVAL_TAMPERED
  const forgedOut = executeWithGuard(
    { workflow: "email", payload: cleanEmail },
    { ...emApp, acknowledgedFindingIds: [...emApp.acknowledgedFindingIds, "extra-forged"] },
    () => {
      blockedCalls += 1;
      return "should-not-run";
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(forgedOut.httpStatus, 403);
  assert.equal(forgedOut.result.executed, false);
  assert.equal(forgedOut.result.code, "ERR_APPROVAL_TAMPERED");
  assert.equal(blockedCalls, 0);

  // 5) Cross-workflow replay (email approval replayed against clean share workflow) -> HTTP 403 ERR_WORKFLOW_MISMATCH
  const replayOut = executeWithGuard(
    { workflow: "share", payload: cleanShare },
    emApp,
    () => {
      blockedCalls += 1;
      return "should-not-run";
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(replayOut.httpStatus, 403);
  assert.equal(replayOut.result.executed, false);
  assert.equal(replayOut.result.code, "ERR_WORKFLOW_MISMATCH");
  assert.equal(blockedCalls, 0);
});

test("regression: existing submission from a DIFFERENT competition unique ID does NOT false-positive block a new competition", () => {
  const rep = evaluateSubmissionGate({
    ...SUBMISSION_PRESET,
    competitionName: "Fly.io Hack-mas",
    competitionId: "fly-io-hackmas-2026",
    existingSubmissions: "Before You Send",
    existingSubmissionIds: "f6996585-e410-3e91-911c-cffaf779e7ae:Before You Send",
    maxEntriesPerPerson: 1,
    nowIso: "2026-12-27T12:00:00+09:00",
    buildWindowStartIso: "2026-12-26T17:00:00+09:00",
    deadlineIso: "2027-01-02T16:59:00+09:00",
    youtubeTitle: "VaultSprite Demo",
    youtubeDescription: "#Hackmas clean",
    requiredHashtag: "#Hackmas",
    hashtagAtStart: true,
    videoDurationSec: 120,
    maxVideoSec: 180,
    freeCreditExpiryIso: "2027-01-20T00:00:00Z",
    judgingEndIso: "2027-01-07T00:00:00Z",
    hasLicense: true,
  });
  assert.equal(rep.findings.some((f) => f.ruleId === "SUBMISSION_DUPLICATE_ENTRY"), false);
  assert.notEqual(rep.gateDecision, "HOLD");
  assert.equal(rep.gateDecision, "REVIEW");
  assert.ok(rep.findings.some((f) => f.ruleId === "SUBMISSION_EXISTING_LIST_UNVERIFIED"));
});

import { computeLineDiff } from "../lib/guardian/index.ts";

test("obfuscated Base64, URL-encoded, and zero-width evasion secrets are detected and redacted without false-positives on image data URIs", () => {
  const synthKey = ["sk", "demo", "notreal00112233445566"].join("-");
  const b64 = Buffer.from(synthKey, "utf8").toString("base64");
  const urlEnc = encodeURIComponent(synthKey);
  const zw = `sk-\u200B${["demo", "notreal00112233445566"].join("-")}`;

  for (const sample of [b64, urlEnc, zw]) {
    const rep = evaluateEmailGate({
      senderEmail: "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "Evasion test",
      body: `payload=${sample}`,
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    });
    assert.equal(rep.gateDecision, "HOLD", `failed to block obfuscated sample len=${sample.length}`);
    assert.equal(rep.redactedOrFixedPayload.includes(sample), false, "redacted payload must remove obfuscated token");
  }

  // Must NOT false-positive on data:image/png;base64,... or ordinary base64 text
  const benignRep = evaluateEmailGate({
    senderEmail: "dev@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Assets",
    body: "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg== and SGVsbG8gV29ybGQh",
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(benignRep.gateDecision, "CLEAR");
});

test("share gate detects AWS S3 Principal '*', IAM wildcard admin, generic public ACL, and honors allowPublicFilenames", () => {
  const s3Rep = evaluateShareGate({
    rawPayload: JSON.stringify({
      Version: "2012-10-17",
      Statement: [
        { Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::demo/*" },
        { Effect: "Allow", Action: "*", Resource: "*" },
      ],
      files: [{ fileName: "PRIVATE_ROADMAP.md", isPublic: true, canEdit: true }],
    }),
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  const rules = new Set(s3Rep.findings.map((f) => f.ruleId));
  assert.ok(rules.has("SHARE_S3_PUBLIC_POLICY"));
  assert.ok(rules.has("SHARE_IAM_WILDCARD_ADMIN"));
  assert.ok(rules.has("SHARE_GENERIC_PUBLIC_ACL"));

  // Allowlist permits intentionally public README.md
  const readmeRaw = JSON.stringify({
    items: [{ id: "rm1", name: "README.md", mimeType: "text/markdown", permissions: [{ id: "anyoneWithLink", type: "anyone", role: "reader" }] }],
  });
  assert.equal(evaluateShareGate({ rawPayload: readmeRaw, creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD");
  assert.equal(
    evaluateShareGate({ rawPayload: readmeRaw, creditExpiryIso: "", judgingEndIso: "", allowPublicFilenames: "README.md" }).gateDecision,
    "CLEAR",
  );
});

test("computeLineDiff identifies unchanged, removed, and added lines cleanly", () => {
  const d = computeLineDiff("line1\nsecret=abc\nline3", "line1\nsecret=[REDACTED]\nline3\nline4");
  assert.ok(d.some((x) => x.kind === "same" && x.text === "line1"));
  assert.ok(d.some((x) => x.kind === "removed" && x.text === "secret=abc"));
  assert.ok(d.some((x) => x.kind === "added" && x.text === "secret=[REDACTED]"));
  assert.ok(d.some((x) => x.kind === "added" && x.text === "line4"));
});

test("submission gate handles PT (-08:00) vs KST (+09:00) deadline boundaries precisely", () => {
  const base = {
    ...SUBMISSION_PRESET,
    existingSubmissions: "",
    existingSubmissionIds: "",
    competitionId: "tz-check",
    buildWindowStartIso: "",
    deadlineIso: "2027-01-15T23:59:00-08:00", // = 2027-01-16T16:59:00+09:00
    preKickoffCodeRule: "allowed" as const,
    youtubeTitle: "TZ Demo",
    youtubeDescription: "Clean",
    requiredHashtag: "",
    videoDurationSec: 60,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  assert.equal(evaluateSubmissionGate({ ...base, nowIso: "2027-01-16T15:00:00+09:00" }).gateDecision, "REVIEW");
  assert.equal(evaluateSubmissionGate({ ...base, nowIso: "2027-01-16T17:01:00+09:00" }).gateDecision, "HOLD");
});

test("audit PoC #1: bare https:// URLs and short prefix IDs must NOT falsely collide in submissionGate", () => {
  const base = {
    ...SUBMISSION_PRESET,
    competitionName: "Different Event",
    existingSubmissions: "",
    maxEntriesPerPerson: 1,
    nowIso: "2027-01-01T00:00:00Z",
    buildWindowStartIso: "",
    deadlineIso: "2027-01-20T00:00:00Z",
    preKickoffCodeRule: "allowed" as const,
    youtubeTitle: "Demo",
    youtubeDescription: "Clean",
    requiredHashtag: "",
    videoDurationSec: 60,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  const bareUrlRep = evaluateSubmissionGate({
    ...base,
    competitionId: "https://example.org/events/beta-2027",
    existingSubmissionIds: "https://other.org/events/alpha-2026",
  });
  assert.equal(bareUrlRep.findings.some((f) => f.ruleId === "SUBMISSION_DUPLICATE_ENTRY"), false, "bare https:// URLs must not collide");

  const prefixRep = evaluateSubmissionGate({
    ...base,
    competitionId: "jam-2027",
    existingSubmissionIds: "jam-2:OldApp",
  });
  assert.equal(prefixRep.findings.some((f) => f.ruleId === "SUBMISSION_DUPLICATE_ENTRY"), false, "short prefix jam-2 must not match jam-2027");
});

test("audit PoC #2: emailGate redacts secrets in subject as well as body", () => {
  const synthKey = ["sk", "demo", "notreal00112233445566"].join("-");
  const rep = evaluateEmailGate({
    senderEmail: "dev@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: `Key handoff ${synthKey}`,
    body: "Please review.",
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(rep.gateDecision, "HOLD");
  assert.equal(rep.redactedOrFixedPayload.includes(synthKey), false, "subject secret must be redacted in fixedPayload");
});

test("audit PoC #3: padded Base64 secret redaction leaves zero dangling '=' characters", () => {
  const synthKey = ["sk", "demo", "notreal00112233445566"].join("-");
  const b64 = Buffer.from(synthKey, "utf8").toString("base64");
  assert.ok(b64.endsWith("="), "sanity check: test vector must have trailing '=' padding");
  const red = redactSensitiveText(`token=${b64} done`);
  assert.equal(red.redacted, "token=[REDACTED_SECRET_OBFUSCATED_ENCODING] done");
});

test("audit PoC #4: ShareGate inputSha256 is invariant to omitted vs empty allowPublicFilenames, and empty approvedAt is rejected", () => {
  const rOmitted = evaluateShareGate({ rawPayload: "hello", creditExpiryIso: "", judgingEndIso: "" }, "2026-12-26T00:00:00Z");
  const rEmpty = evaluateShareGate({ rawPayload: "hello", creditExpiryIso: "", judgingEndIso: "", allowPublicFilenames: "" }, "2026-12-26T00:00:00Z");
  assert.equal(rOmitted.inputSha256, rEmpty.inputSha256, "omitted allowPublicFilenames must hash identically to empty string");

  const blankApprovedAt = createApproval(rEmpty, {
    acknowledgedFindingIds: [],
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: "   ",
  });
  const check = verifyApproval(rEmpty, blankApprovedAt);
  assert.equal(check.ok, false);
  if (!check.ok) assert.equal(check.code, "ERR_APPROVAL_TAMPERED");
});

// --- Post-audit P0/P1/P2 PoC Regression Tests (added BEFORE patching lib/) ---

test("audit P0-1: PEM private key redaction removes full body + END and re-check returns CLEAR; ENCRYPTED PRIVATE KEY detected", () => {
  const b1 = ["-----", "BEGIN ", "PRIVATE KEY", "-----"].join("");
  const e1 = ["-----", "END ", "PRIVATE KEY", "-----"].join("");
  const bodyA = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC0fakeBodyLine1";
  const bodyB = "w7x8y9z0fakeBodyLine2AbCdEfGhIjKlMnOpQrStUvWxYz0123456789+/==";
  const fullPem = [b1, bodyA, bodyB, e1].join("\n");

  const rep = evaluateEmailGate({
    senderEmail: "dev@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Cert",
    body: `Here is the key:\n${fullPem}\nPlease install.`,
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(rep.gateDecision, "HOLD");
  const red = redactSensitiveText(`Here is the key:\n${fullPem}\nPlease install.`);
  assert.equal(red.redacted.includes(bodyA), false, "PEM body line 1 survived redaction");
  assert.equal(red.redacted.includes(bodyB), false, "PEM body line 2 survived redaction");
  assert.equal(red.redacted.includes(e1), false, "PEM END line survived redaction");
  assert.ok(red.redacted.includes("Please install."), "surrounding prose must be preserved");
  const recheck = evaluateEmailGate({
    senderEmail: "dev@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Cert",
    body: red.redacted,
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(recheck.gateDecision, "CLEAR", "re-check of redacted PEM must return CLEAR");

  // Truncated PEM (no END line)
  const bRsa = ["-----", "BEGIN ", "RSA PRIVATE KEY", "-----"].join("");
  const trunc = [bRsa, bodyA, bodyB, "", "Thanks, Alex"].join("\n");
  const redTrunc = redactSensitiveText(trunc);
  assert.equal(redTrunc.redacted.includes(bodyA), false, "truncated PEM body line 1 survived");
  assert.equal(redTrunc.redacted.includes(bodyB), false, "truncated PEM body line 2 survived");
  assert.ok(redTrunc.redacted.includes("Thanks, Alex"), "trailing prose after blank line must be preserved");

  // ENCRYPTED PRIVATE KEY
  const bEnc = ["-----", "BEGIN ", "ENCRYPTED PRIVATE KEY", "-----"].join("");
  const eEnc = ["-----", "END ", "ENCRYPTED PRIVATE KEY", "-----"].join("");
  const encPem = [bEnc, bodyA, eEnc].join("\n");
  const encRep = evaluateEmailGate({
    senderEmail: "dev@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Enc key",
    body: encPem,
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(encRep.gateDecision, "HOLD", "ENCRYPTED PRIVATE KEY must trigger HOLD");
  assert.equal(redactSensitiveText(encPem).redacted.includes(bodyA), false, "ENCRYPTED PEM body survived");
});

test("audit P0-2: zero raw secret/PII values leak into findings, receiptText, receiptJson, or saved receipts when approving without auto-redact", () => {
  const synthSk = ["sk", "AbCdEf0123456789", "xyZ987654321"].join("-");
  const synthAwsSecret = ["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCYEXAMPLEKEY99"].join("/");
  const card = ["4242", "4242", "4242", "4242"].join("-");
  const phone = ["010", "1234", "5678"].join("-");

  const rep = evaluateEmailGate(
    {
      senderEmail: "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "Debug values",
      body: `Key=${synthSk}\nAWS_SECRET_ACCESS_KEY=${synthAwsSecret}\nCard: ${card}\nPhone: ${phone}`,
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(rep.gateDecision, "HOLD");

  const blockIds = rep.findings.filter((f) => f.severity === "block").map((f) => f.id);
  const app = createApproval(rep, {
    acknowledgedFindingIds: blockIds,
    appliedAutoFix: false,
    reviewerNote: "manual ack without redacting",
    scopeBoundaryAck: true,
    approvedAt: "2026-12-26T00:00:00Z",
  });
  const verified = verifyApproval(rep, app);
  assert.equal(verified.ok, true);
  if (!verified.ok) return;

  const savedEntry = {
    id: "em-test-1",
    workflow: "email" as const,
    gateDecision: rep.gateDecision,
    approvedAt: app.approvedAt,
    inputSha256: app.reportInputSha256,
    receiptSha256: app.receiptSha256,
    findingCount: rep.findings.length,
    blockCount: blockIds.length,
    appliedAutoFix: false,
    reviewerNote: app.reviewerNote,
    receiptText: verified.receiptText,
  };

  // Capture all text drawn on the 1200x670 PNG receipt card canvas
  const drawnTexts: string[] = [];
  const origDocument = (globalThis as { document?: unknown }).document;
  (globalThis as { document?: unknown }).document = {
    createElement(tag: string) {
      if (tag !== "canvas") throw new Error(`unexpected tag ${tag}`);
      return {
        width: 0,
        height: 0,
        getContext() {
          return {
            fillStyle: "",
            strokeStyle: "",
            lineWidth: 1,
            font: "",
            textAlign: "left",
            fillRect() {},
            strokeRect() {},
            beginPath() {},
            moveTo() {},
            lineTo() {},
            stroke() {},
            fillText(text: string) {
              drawnTexts.push(String(text));
            },
          };
        },
        toDataURL() {
          return "data:image/png;base64,mock";
        },
      };
    },
  };
  let pngDataUrl = "";
  try {
    pngDataUrl = renderGuardianReceiptPng(rep, app);
  } finally {
    if (origDocument === undefined) {
      delete (globalThis as { document?: unknown }).document;
    } else {
      (globalThis as { document?: unknown }).document = origDocument;
    }
  }
  assert.ok(pngDataUrl.startsWith("data:image/png;base64,"));
  assert.ok(drawnTexts.length >= 6, "PNG receipt card must draw receipt text");

  const surfaces = [
    ["findings", JSON.stringify(rep.findings)],
    ["receiptText", verified.receiptText],
    ["receiptJson", verified.receiptJson],
    ["pngCanvasTexts", drawnTexts.join("\n")],
    ["savedEntry", JSON.stringify(savedEntry)],
  ] as const;

  for (const [name, content] of surfaces) {
    assert.equal(content.includes(synthSk), false, `raw sk key leaked in ${name}`);
    assert.equal(content.includes(synthAwsSecret), false, `raw AWS secret leaked in ${name}`);
    assert.equal(content.includes(card), false, `full card leaked in ${name}`);
    assert.equal(content.includes("4242-4242-4242"), false, `card first 12 digits leaked in ${name}`);
    assert.equal(content.includes("010-1234"), false, `phone prefix leaked in ${name}`);
  }
});

test("audit P1-1: common secret formats detected (10 risky HOLD) and equal benign counterexamples stay CLEAR (10 benign)", () => {
  const mkEmail = (body: string) =>
    evaluateEmailGate(
      {
        senderEmail: "dev@northwind.example",
        expectedOrgDomain: "northwind.example",
        recipients: "team@northwind.example",
        subject: "Notes",
        body,
        attachments: "",
        sourceFacts: "",
        spendApproved: false,
      },
      "2026-12-26T00:00:00Z",
    );

  const risky = [
    ["AWS_SECRET_ACCESS_KEY", `AWS_SECRET_ACCESS_KEY=${["wJalrXUtnFEMI", "K7MDENG", "bPxRfiCY00000000001"].join("/")}`],
    ["DB_PASSWORD", "DB_PASSWORD=Pg!Prod987654"],
    ["OPENAI_API_KEY", "OPENAI_API_KEY=custom_proj_token_998877"],
    ["quoted PASSWORD", `PASSWORD="MyProdPass!99"\nALT_PASSWORD='MyAltPass!88'`],
    ["colon password", "password: MyProdPass!99"],
    ["JSON api_key", '{"api_key":"live_secret_val_998877"}'],
    ["github_pat_", ["github", "pat", "11ABCDEF0123456789", "xyz9876543210"].join("_")],
    ["sk_live_", ["sk", "live", "00112233445566778899aabb"].join("_")],
    ["ASIA STS key", ["ASIA", "0123456789ABCDEF"].join("")],
    ["JWT", [Buffer.from('{"alg":"HS256","typ":"JWT"}').toString("base64url"), Buffer.from('{"sub":"user_123"}').toString("base64url"), "sigToken987654321"].join(".")],
  ] as const;

  for (const [label, body] of risky) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "HOLD", `missed risky secret format: ${label}`);
  }

  const benign = [
    ["wiki note", "Password: see the wiki"],
    ["angle placeholder", "api_key: <your key>"],
    ["your_password_here", "DB_PASSWORD=your_password_here"],
    ["CHANGE_ME", 'PASSWORD="CHANGE_ME"'],
    ["env interpolation", '{"api_key": "${API_KEY}"}'],
    ["redacted placeholder", '{"password": "<redacted>"}'],
    ["ask admin prose", "password: ask the admin in Slack"],
    ["max_tokens / policy", "max_tokens: 4096\npassword_policy: strict"],
    ["placeholder word", "token: placeholder"],
    ["Stripe publishable pk_live_", ["pk", "live", "00112233445566778899aabb"].join("_")],
  ] as const;

  for (const [label, body] of benign) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "CLEAR", `false positive on benign case: ${label} (${rep.findings.map((f) => `${f.ruleId}:${f.title}`).join(", ")})`);
  }
});

test("audit P1-2: RFC 5322 display-name emails parse domain cleanly without false mismatch or external flags", () => {
  const clean = evaluateEmailGate({
    senderEmail: "Me <me@acme.com>",
    expectedOrgDomain: "acme.com",
    recipients: 'Ann <a@acme.com>, "Doe, Bob" <b@acme.com>.',
    subject: "Sync",
    body: "Ready for tomorrow.",
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(clean.gateDecision, "CLEAR");
  assert.equal(clean.findings.length, 0);

  const mixed = evaluateEmailGate({
    senderEmail: "Me <me@acme.com>",
    expectedOrgDomain: "acme.com",
    recipients: "Ann <a@acme.com>, Carol <c@external.org>",
    subject: "Sync",
    body: "Ready for tomorrow.",
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  const ext = mixed.findings.find((f) => f.ruleId === "EMAIL_EXTERNAL_RECIPIENT");
  assert.ok(ext, "must still flag external Carol");
  assert.equal(ext!.evidence.includes("a@acme.com"), false, "internal Ann must not be flagged external");
  assert.ok(ext!.evidence.includes("c@external.org"), "external Carol must be flagged");
});

test("audit P2: submissionGate normalizes www/query/colons, flags full-list unrelated IDs, pre-kickoff after start, invalid dates, and exact hashtag boundaries", () => {
  const cleanBase = {
    ...SUBMISSION_PRESET,
    competitionName: "Hack",
    existingSubmissions: "",
    existingSubmissionIds: "",
    maxEntriesPerPerson: 1,
    nowIso: "2027-01-05T00:00:00Z",
    buildWindowStartIso: "2027-01-01T00:00:00Z",
    deadlineIso: "2027-01-20T00:00:00Z",
    preKickoffCodeRule: "forbidden" as const,
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Guard Demo",
    youtubeDescription: "#Hackmas clean walkthrough",
    requiredHashtag: "#Hackmas",
    hashtagAtStart: true,
    videoDurationSec: 90,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };

  // www. difference
  assert.equal(
    evaluateSubmissionGate({
      ...cleanBase,
      competitionId: "https://www.example.com/hack",
      existingSubmissionIds: "https://example.com/hack:Guard",
    }).gateDecision,
    "HOLD",
    "www. prefix mismatch must still detect duplicate",
  );

  // query string difference
  assert.equal(
    evaluateSubmissionGate({
      ...cleanBase,
      competitionId: "https://example.com/hack?ref=mail",
      existingSubmissionIds: "https://example.com/hack:Guard",
    }).gateDecision,
    "HOLD",
    "query string ?ref=mail must still detect duplicate",
  );

  // colon in project name
  assert.equal(
    evaluateSubmissionGate({
      ...cleanBase,
      competitionId: "https://example.com/hack",
      existingSubmissionIds: "https://example.com/hack:Guard: v2",
    }).gateDecision,
    "HOLD",
    "colon inside project name must not break compId split",
  );

  // full existingSubmissions list + unrelated ID record -> must be at least REVIEW (not CLEAR)
  const fullUnrelated = evaluateSubmissionGate({
    ...cleanBase,
    competitionId: "comp-new",
    existingSubmissions: "App A",
    existingSubmissionIds: "comp-old:Old App",
    maxEntriesPerPerson: 1,
  });
  assert.equal(fullUnrelated.gateDecision, "REVIEW", "full list with unrelated ID must not return CLEAR");
  assert.ok(fullUnrelated.findings.some((f) => f.ruleId === "SUBMISSION_EXISTING_LIST_UNVERIFIED"));

  // pre-kickoff commits even AFTER build window has started
  const afterStart = evaluateSubmissionGate({
    ...cleanBase,
    nowIso: "2027-01-05T00:00:00Z",
    buildWindowStartIso: "2027-01-01T00:00:00Z",
    preKickoffCodeRule: "forbidden",
    candidateCommitCountBeforeKickoff: 2,
  });
  assert.equal(afterStart.gateDecision, "HOLD", "pre-kickoff commits must still HOLD after build start");
  assert.ok(afterStart.findings.some((f) => f.ruleId === "SUBMISSION_PRE_KICKOFF_VIOLATION"));

  // invalid deadline date
  const badDl = evaluateSubmissionGate({ ...cleanBase, deadlineIso: "not-a-date" });
  assert.equal(badDl.gateDecision, "HOLD", "invalid deadlineIso must not return CLEAR");
  assert.ok(badDl.findings.some((f) => f.ruleId === "SUBMISSION_INVALID_TIMESTAMP"));

  // hashtag prefix collision (#HackmasFake must NOT satisfy #Hackmas)
  const badTag = evaluateSubmissionGate({ ...cleanBase, youtubeDescription: "#HackmasFake demo" });
  assert.equal(badTag.gateDecision, "HOLD", "#HackmasFake must not satisfy #Hackmas");
  assert.ok(badTag.findings.some((f) => f.ruleId === "SUBMISSION_MISSING_HASHTAG"));
});

test("audit P1-3 & P1-5: shareGate supports Drive files[] and returns REVIEW on unrecognized input; approval rejects invalid dates; server HMAC token validates", async () => {
  const driveV3 = evaluateShareGate({
    rawPayload: JSON.stringify({
      files: [
        {
          id: "f1",
          name: "Master_Hub",
          mimeType: "application/vnd.google-apps.folder",
          permissions: [{ id: "anyoneWithLink", type: "anyone", role: "reader" }],
        },
      ],
    }),
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  assert.equal(driveV3.gateDecision, "HOLD");
  assert.ok(driveV3.findings.some((f) => f.ruleId === "SHARE_PUBLIC_SENSITIVE_OR_FOLDER"));

  const unknown = evaluateShareGate({
    rawPayload: "Random notes with no permissions JSON",
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  assert.equal(unknown.gateDecision, "REVIEW", "unrecognized share input must not return CLEAR");
  assert.ok(unknown.findings.some((f) => f.ruleId === "SHARE_UNRECOGNIZED_FORMAT"));

  const badDateApp = createApproval(driveV3, {
    acknowledgedFindingIds: driveV3.findings.filter((f) => f.severity === "block").map((f) => f.id),
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: "not-a-date",
  });
  const badDateCheck = verifyApproval(driveV3, badDateApp);
  assert.equal(badDateCheck.ok, false);
  if (!badDateCheck.ok) assert.equal(badDateCheck.code, "ERR_APPROVAL_TAMPERED");

  // Server HMAC checkToken verification
  const { issueServerCheckToken, verifyServerCheckToken } = await import("../lib/guardian/serverToken.ts");
  const now = Date.parse("2026-12-26T12:00:00Z");
  const tok = issueServerCheckToken("email", "a".repeat(64), now, 15 * 60 * 1000);
  assert.equal(verifyServerCheckToken(tok, "email", "a".repeat(64), now + 1000).ok, true);

  const missing = verifyServerCheckToken(undefined, "email", "a".repeat(64), now);
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.equal(missing.code, "ERR_INVALID_SERVER_TOKEN");

  const tampered = verifyServerCheckToken(tok.slice(0, -1) + (tok.endsWith("A") ? "B" : "A"), "email", "a".repeat(64), now);
  assert.equal(tampered.ok, false);
  if (!tampered.ok) assert.equal(tampered.code, "ERR_INVALID_SERVER_TOKEN");

  const wrongHash = verifyServerCheckToken(tok, "email", "b".repeat(64), now);
  assert.equal(wrongHash.ok, false);
  if (!wrongHash.ok) assert.equal(wrongHash.code, "ERR_INPUT_MUTATED");

  const expired = verifyServerCheckToken(tok, "email", "a".repeat(64), now + 16 * 60 * 1000);
  assert.equal(expired.ok, false);
  if (!expired.ok) assert.equal(expired.code, "ERR_APPROVAL_EXPIRED");
});

// --- Round-3 Multi-Agent Red-Team PoC Regression Tests (added BEFORE patching) ---

test("red-team PoC R3-1: Korean secrets, RRN, dot phone, 15-digit Amex, Bearer/Basic, DB URL, >256 AWS_SESSION_TOKEN, camelCase, escaped PEM, [REDACTED_X], fake data URI, Unicode/fullwidth, and idempotency + benign counterexamples", () => {
  const mkEmail = (body: string) =>
    evaluateEmailGate(
      {
        senderEmail: "dev@northwind.example",
        expectedOrgDomain: "northwind.example",
        recipients: "team@northwind.example",
        subject: "Notes",
        body,
        attachments: "",
        sourceFacts: "",
        spendApproved: false,
      },
      "2026-12-26T12:00:00Z",
    );

  const synthSk = ["sk", "demo", "0123456789abcdef99"].join("-");
  const longSess = "IQoJb3JpZ2luX2VjE" + "x".repeat(260) + "TAILSECRET9999";
  const escapedTruncPem =
    '{"private_key":"' +
    ["-----", "BEGIN ", "PRIVATE KEY", "-----"].join("") +
    "\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC0fakeBodyLine1" +
    '"}';
  const multiModPem = [
    ["-----", "BEGIN ", "ENCRYPTED RSA PRIVATE KEY", "-----"].join(""),
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC0fakeBodyLine1",
    ["-----", "END ", "ENCRYPTED RSA PRIVATE KEY", "-----"].join(""),
  ].join("\n");
  const fullwidthSk = "ｓｋ－ｄｅｍｏ－０１２３４５６７８９ａｂｃｄｅｆ";
  const fakeImgUri = `data:image/png;base64,${Buffer.from(synthSk, "utf8").toString("base64")}`;
  const b64Long = Buffer.from(`${"A".repeat(180)} ${synthSk}`, "utf8").toString("base64");
  const b64Url = Buffer.from("api_key=abc~def?1234567890", "utf8").toString("base64url");
  const authBearer = ["Authorization:", "Bearer", "eyOpaqueToken9988776655443322"].join(" ");
  const authBasic = ["Authorization:", "Basic", Buffer.from("admin:SuperPass99", "utf8").toString("base64")].join(" ");
  const dbUrl = ["postgres", "://admin:SuperSecret99@db.prod.example.com:5432/app"].join("");
  const hfTok = ["hf", "AbCdEf0123456789ZyXwVu"].join("_");
  const npmTok = ["npm", "AbCdEf0123456789ZyXwVu"].join("_");
  const pypiTok = ["pypi", "AgEIcHlwaS5vcmcCJGRlbW8wMTIzNDU2Nzg5"].join("-");
  const sgTok = ["SG", "AbCdEf0123456789", "XyZwVu9876543210abcd"].join(".");
  const glTok = ["glpat", "AbCdEf0123456789ZyXw"].join("-");

  const risky: Array<[string, string]> = [
    ["Korean password", "비밀번호: qwer1234!"],
    ["Korean RRN", "주민번호: 900101-1234567"],
    ["Korean dot phone", "연락처: 010.1234.5678"],
    ["15-digit Amex Luhn", "Card: 3782 822463 10005"],
    ["Authorization Bearer", authBearer],
    ["Authorization Basic", authBasic],
    ["DB URL with password", `DATABASE_URL=${dbUrl}`],
    ["quoted AWS_SESSION_TOKEN >256", `AWS_SESSION_TOKEN="${longSess}"`],
    ["unquoted AWS_SESSION_TOKEN >256", `AWS_SESSION_TOKEN=${longSess}`],
    ["camelCase openaiApiKey", '{"openaiApiKey":"proj_live_9988776655"}'],
    ["parens DB_PASSWORD", "DB_PASSWORD=p@ss(word)123"],
    ["truncated escaped PEM", escapedTruncPem],
    ["multi-modifier PEM", multiModPem],
    ["[REDACTED_X] bypass", 'API_KEY="[REDACTED_X]realSecretValue99999"'],
    ["fake data:image URI", fakeImgUri],
    ["base64 >256 chars", `blob=${b64Long}`],
    ["base64url internal -/_", `b64u=${b64Url}`],
    ["bidi U+200E evasion", `sk-\u200Edemo-0123456789abcdef99`],
    ["fullwidth ASCII evasion", fullwidthSk],
    ["HF token", hfTok],
    ["npm token", npmTok],
    ["PyPI token", pypiTok],
    ["SendGrid token", sgTok],
    ["GitLab token", glTok],
    ["quoted passphrase", 'password="correct horse battery staple"'],
  ];

  for (const [label, body] of risky) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "HOLD", `R3-1 missed risky format: ${label}`);
    // Ensure redaction removes secret and re-check does not leave leaked tails or non-idempotency
    const red1 = redactSensitiveText(body).redacted;
    const red2 = redactSensitiveText(red1).redacted;
    assert.equal(red2, red1, `R3-1 redaction not idempotent for: ${label}`);
    if (label === "unquoted AWS_SESSION_TOKEN >256") {
      assert.equal(red1.includes("TAILSECRET9999"), false, "R3-1 leaked >256 tail");
    }
    if (label === "truncated escaped PEM") {
      assert.equal(red1.includes("MIIEvQIBADAN"), false, "R3-1 leaked escaped PEM body");
    }
  }

  // Benign counterexamples (must stay CLEAR)
  const benign: Array<[string, string]> = [
    ["Korean reset instruction", "비밀번호를 재설정하세요."],
    ["Korean wiki note", "비밀번호: 사내 위키 참고"],
    ["13-digit order number", "주문번호: 1234567890123 확인 부탁드립니다."],
    ["Impossible RRN date", "코드: 900230-1234567"],
    ["Version 0.10.1234.5678", "릴리스 버전 0.10.1234.5678 배포 완료"],
    ["IPv4 address", "허용 IP: 192.168.1.100"],
    ["Luhn-invalid Amex", "Ref: 3782 822463 10006"],
    ["Real 1x1 PNG data URI", "data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg=="],
    ["Clean placeholder", "API_KEY=[REDACTED]"],
    ["Normal Korean sentence", "이번 주 일정과 회의 자료를 공유드립니다."],
  ];

  for (const [label, body] of benign) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "CLEAR", `R3-1 false positive on benign: ${label} (${rep.findings.map((f) => f.ruleId + ":" + f.title).join(", ")})`);
  }
});

test("red-team PoC R3-2: unscanned surfaces (submission, attachments, sender, recipients, reviewerNote, S3 addon) mask/block secrets and reject blind ack", () => {
  const synthSk = ["sk", "demo", "99887766554433221100"].join("-");

  // 1) SubmissionGate title/description secrets
  const subRep = evaluateSubmissionGate({
    ...SUBMISSION_PRESET,
    competitionId: "clean-new-comp-2027",
    existingSubmissions: "",
    existingSubmissionIds: "",
    youtubeTitle: `Demo ${synthSk}`,
    youtubeDescription: `#AWSAmplifyCompetition key=${synthSk}`,
    requiredHashtag: "#AWSAmplifyCompetition",
    hashtagAtStart: true,
    videoDurationSec: 120,
    maxVideoSec: 180,
    freeCreditExpiryIso: "2027-03-01T00:00:00Z",
    judgingEndIso: "2027-02-01T00:00:00Z",
    nowIso: "2027-01-05T00:00:00Z",
    buildWindowStartIso: "2027-01-01T00:00:00Z",
    deadlineIso: "2027-01-16T16:59:00+09:00",
    hasLicense: true,
  });
  assert.equal(subRep.gateDecision, "HOLD");
  assert.ok(subRep.findings.some((f) => f.ruleId === "SUBMISSION_SECRET_OR_PII"));
  assert.equal(subRep.redactedOrFixedPayload.includes(synthSk), false);
  assert.equal(JSON.stringify(subRep.findings).includes(synthSk), false);

  // 2) EmailGate attachment filename secret (must NOT leak in title, evidence, or fixedPayload)
  const emAttRep = evaluateEmailGate({
    senderEmail: "dev@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Files",
    body: "See attached.",
    attachments: `${synthSk}.env`,
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(emAttRep.gateDecision, "HOLD");
  assert.equal(JSON.stringify(emAttRep.findings).includes(synthSk), false);
  assert.equal(emAttRep.redactedOrFixedPayload.includes(synthSk), false);

  // 3) ShareGate S3 addon regex must NOT leak raw secret in evidence
  const shS3Leak = evaluateShareGate({
    rawPayload: `S3 config ${synthSk} for prod-bucket`,
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  assert.equal(shS3Leak.gateDecision, "HOLD");
  assert.equal(JSON.stringify(shS3Leak.findings).includes(synthSk), false);

  // 4) Approval reviewerNote raw secret redacted in createApproval, raw secret rejected in verifyApproval, blind extra ack rejected
  const cleanEm = evaluateEmailGate(
    {
      senderEmail: "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "Hi",
      body: "Clean email.",
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    },
    "2026-12-26T12:00:00Z",
  );
  const appWithSecretNote = createApproval(cleanEm, {
    acknowledgedFindingIds: [],
    appliedAutoFix: false,
    reviewerNote: `Rotated to ${synthSk}`,
    scopeBoundaryAck: true,
    approvedAt: "2026-12-26T12:00:00Z",
  });
  assert.equal(appWithSecretNote.reviewerNote.includes(synthSk), false, "createApproval must redact reviewerNote");

  // Extra bogus ack ID (blind ack) must be rejected
  const blindAckApp = createApproval(cleanEm, {
    acknowledgedFindingIds: ["em-sec-1", "em-sender-mismatch"],
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: "2026-12-26T12:00:00Z",
  });
  const blindRes = verifyApproval(cleanEm, blindAckApp);
  assert.equal(blindRes.ok, false, "extra bogus ack IDs must be rejected");
});

test("red-team PoC R3-3: strict calendar dates (2026-02-30 rejected, 2028-02-29 accepted) and timezone-less timestamps flagged", () => {
  const base = {
    ...SUBMISSION_PRESET,
    competitionId: "date-check",
    existingSubmissions: "",
    existingSubmissionIds: "",
    nowIso: "2026-02-28T12:00:00Z",
    buildWindowStartIso: "2026-01-01T00:00:00Z",
    preKickoffCodeRule: "allowed" as const,
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Date Check",
    youtubeDescription: "Clean",
    requiredHashtag: "",
    videoDurationSec: 60,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  assert.equal(evaluateSubmissionGate({ ...base, deadlineIso: "2026-02-30T23:59:00Z" }).gateDecision, "HOLD");
  assert.equal(evaluateSubmissionGate({ ...base, deadlineIso: "2026-04-31T00:00:00Z" }).gateDecision, "HOLD");
  assert.equal(evaluateSubmissionGate({ ...base, deadlineIso: "2025-02-29T00:00:00Z" }).gateDecision, "HOLD");
  assert.equal(evaluateSubmissionGate({ ...base, deadlineIso: "2027-01-16T16:59:00" }).gateDecision, "HOLD");
  assert.equal(evaluateSubmissionGate({ ...base, deadlineIso: "2028-02-29T23:59:00Z" }).gateDecision, "CLEAR");

  // ShareGate credit expiry rollover bypass
  const shRollover = evaluateShareGate({
    rawPayload: "https://drive.google.com/file/d/abc/view",
    creditExpiryIso: "2026-02-30T23:59:00Z",
    judgingEndIso: "2026-03-01T23:59:00Z",
  });
  assert.notEqual(shRollover.gateDecision, "CLEAR");
  assert.ok(shRollover.findings.some((f) => f.ruleId === "SHARE_INVALID_TIMESTAMP"));
});

test("red-team PoC R3-4: email spoofing (multi <>, Cyrillic homograph, CRLF header injection), risky attachments, empty forms, and claims.ts fixes", async () => {
  // Multi angle bracket sender spoof
  const spoof = evaluateEmailGate({
    senderEmail: "CEO <ceo@northwind.example> <attacker@evil.com>",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Hi",
    body: "Hello",
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(spoof.gateDecision, "HOLD");

  // CRLF header injection
  const crlf = evaluateEmailGate({
    senderEmail: "ceo@northwind.example\r\nBcc: spy@evil.com",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Update\r\nBcc: spy2@evil.com",
    body: "Hello",
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.equal(crlf.gateDecision, "HOLD");
  assert.ok(crlf.findings.some((f) => f.ruleId === "EMAIL_HEADER_INJECTION"));
  assert.equal(crlf.redactedOrFixedPayload.includes("Bcc: spy"), false);

  // Quoted display-name spoofing + Cyrillic homograph domain
  const homo = evaluateEmailGate({
    senderEmail: "ceo@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: '"ceo@northwind.example" <attacker@n\u043erthwind.example>',
    subject: "Wire",
    body: "Info",
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  });
  assert.ok(homo.findings.some((f) => f.ruleId === "EMAIL_EXTERNAL_RECIPIENT"));

  // Risky attachments incl. size chip & client_secret JSON & .npmrc
  for (const att of ["prod.env (4KB)", "client_secret_123.apps.googleusercontent.com.json", ".npmrc", "kubeconfig", "terraform.tfstate", "id_ecdsa", "wallet.json"]) {
    const r = evaluateEmailGate({
      senderEmail: "dev@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "Attach",
      body: "Here",
      attachments: att,
      sourceFacts: "",
      spendApproved: false,
    });
    assert.equal(r.gateDecision, "HOLD", `missed risky attachment: ${att}`);
  }

  // Empty forms must NOT return CLEAR
  assert.equal(evaluateEmailGate({ senderEmail: "", expectedOrgDomain: "", recipients: "", subject: "", body: "", attachments: "", sourceFacts: "", spendApproved: false }).gateDecision, "REVIEW");
  assert.equal(evaluateShareGate({ rawPayload: "", creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "REVIEW");
  assert.equal(evaluateSubmissionGate({ ...SUBMISSION_PRESET, competitionName: "", competitionId: "", existingSubmissions: "", existingSubmissionIds: "", buildWindowStartIso: "", deadlineIso: "", youtubeTitle: "", youtubeDescription: "", requiredHashtag: "", freeCreditExpiryIso: "", judgingEndIso: "" }).gateDecision, "REVIEW");

  // claims.ts fixes
  const { figuresIn, suggestFix, verifyOffline, splitAnswerOffline } = await import("../lib/claims.ts");
  assert.ok(figuresIn("Over 250 stores closed.").some((f) => f.value === "250"), "Over 250 must not be erased as product name");
  const fixedDec = suggestFix("Margin was 12.5% and churn was 12%.", "Margin was 12.5% and churn was 6%.");
  assert.ok(!fixedDec.includes("6.5%"), `suggestFix corrupted decimal: ${fixedDec}`);
  assert.equal(verifyOffline("2025년 매출은 500억 원입니다.", "2025년 매출은 500만 원입니다.").verdict, "contradicted");
  const t0 = Date.now();
  splitAnswerOffline("A ".repeat(9000) + "end.");
  assert.ok(Date.now() - t0 < 500, "ORG_RE took too long (>500ms)");
});

test("red-team PoC R3-5: shareGate DoS stack safety, AWS get-bucket-acl/policy/Terraform/RDS/SG, nested Drive, shell injection, bare URL, valid JSON; submission URL normalization & Korean hashtag", () => {
  // Deeply nested JSON must NOT throw stack overflow
  const deep = "[".repeat(12000) + "]".repeat(12000);
  const deepRep = evaluateShareGate({ rawPayload: deep, creditExpiryIso: "", judgingEndIso: "" });
  assert.notEqual(deepRep.gateDecision, "CLEAR");

  // AWS get-bucket-acl with AllUsers URL
  const aclRep = evaluateShareGate({
    rawPayload: JSON.stringify({ Grants: [{ Grantee: { Type: "Group", URI: "http://acs.amazonaws.com/groups/global/AllUsers" }, Permission: "FULL_CONTROL" }] }),
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  assert.equal(aclRep.gateDecision, "HOLD");

  // Terraform snake_case + URL comment
  const tfRep = evaluateShareGate({
    rawPayload: '# https://registry.terraform.io\nblock_public_acls = false\nacl = "public-read-write"',
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  assert.equal(tfRep.gateDecision, "HOLD");

  // Double-encoded AWS get-bucket-policy JSON string
  const nestedPolicy = evaluateShareGate({
    rawPayload: JSON.stringify({ Policy: JSON.stringify({ Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "*" }] }) }),
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  assert.equal(nestedPolicy.gateDecision, "HOLD");

  // Nested Drive JSON, case-insensitive type/role/visibility, allowlist must not permit canEdit
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ audit: { files: [{ id: "1", name: ".env", mimeType: "text/plain", permissions: [{ type: "Anyone", role: "organizer" }] }] } }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD");
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ fileName: "export.csv", visibility: "PUBLIC" }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD");
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ fileName: "README.md", isPublic: true, canEdit: true }), creditExpiryIso: "", judgingEndIso: "", allowPublicFilenames: "README.md" }).gateDecision, "HOLD");
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ publiclyAccessible: true, CidrIp: "0.0.0.0/0", FromPort: 22 }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD");

  // Bare Google Drive URL must be REVIEW, never CLEAR
  const bareDrive = evaluateShareGate({ rawPayload: "https://drive.google.com/drive/folders/1AbCdEfGhIjKlMnOpQrStUvWxYz?usp=sharing", creditExpiryIso: "", judgingEndIso: "" });
  assert.equal(bareDrive.gateDecision, "REVIEW");

  // Shell injection sanitized & JSON stays valid (no # comments appended)
  const validDrive = JSON.stringify({ items: [{ id: "abc;curl evil|sh", name: ".env", mimeType: "text/plain", permissions: [{ id: "$(id)", type: "anyone", role: "writer" }] }] });
  const injRep = evaluateShareGate({ rawPayload: validDrive, creditExpiryIso: "", judgingEndIso: "" });
  assert.equal(JSON.stringify(injRep.findings).includes(";curl evil"), false);
  assert.doesNotThrow(() => JSON.parse(injRep.redactedOrFixedPayload), "ShareGate redactedOrFixedPayload must remain valid JSON");

  // Submission URL normalization & Korean hashtag & URL fragment hashtag
  const subBase = {
    ...SUBMISSION_PRESET,
    existingSubmissions: "",
    existingSubmissionIds: "",
    nowIso: "2027-01-05T00:00:00Z",
    buildWindowStartIso: "2027-01-01T00:00:00Z",
    deadlineIso: "2027-01-20T00:00:00Z",
    preKickoffCodeRule: "allowed" as const,
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Demo",
    youtubeDescription: "Clean",
    requiredHashtag: "",
    videoDurationSec: 60,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  assert.equal(evaluateSubmissionGate({ ...subBase, competitionId: "HTTPS://m.devpost.com:443/hackathons/ai-2026/overview.", existingSubmissionIds: "https://devpost.com/hackathons/ai-2026/rules:App" }).gateDecision, "HOLD");
  assert.equal(evaluateSubmissionGate({ ...subBase, competitionId: "ko-tag", requiredHashtag: "#해커톤", youtubeDescription: "#해커톤가짜 데모" }).gateDecision, "HOLD");
  assert.equal(evaluateSubmissionGate({ ...subBase, competitionId: "frag-tag", requiredHashtag: "#Hackmas", youtubeDescription: "https://example.com/#Hackmas" }).gateDecision, "HOLD");
});

test("red-team PoC R3-6: production HMAC secret fail-closed, cross-process verify, single-use replay rejection", async () => {
  const { spawnSync } = await import("node:child_process");
  const modUrl = new URL("../lib/guardian/serverToken.ts", import.meta.url).href;

  // 1) NODE_ENV=production without GUARDIAN_SERVER_SECRET must throw ERR_SERVER_SECRET_UNCONFIGURED
  const prodFail = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "--input-type=module", "-e", `import { issueServerCheckToken } from ${JSON.stringify(modUrl)}; try { issueServerCheckToken("email", "a".repeat(64)); console.log("DID_NOT_THROW"); } catch (e) { console.log(e.code || e.message); }`],
    { encoding: "utf8", env: { ...process.env, NODE_ENV: "production", GUARDIAN_SERVER_SECRET: "" } },
  );
  assert.equal(prodFail.stdout.trim(), "ERR_SERVER_SECRET_UNCONFIGURED");

  // 2) Cross-process token issued in Process A verifies in Process B when sharing GUARDIAN_SERVER_SECRET
  const sharedSecret = "s".repeat(40);
  const issueProc = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "--input-type=module", "-e", `import { issueServerCheckToken } from ${JSON.stringify(modUrl)}; console.log(issueServerCheckToken("email", "a".repeat(64)));`],
    { encoding: "utf8", env: { ...process.env, NODE_ENV: "production", GUARDIAN_SERVER_SECRET: sharedSecret } },
  );
  const tok = issueProc.stdout.trim();
  assert.ok(tok.includes("."), "Process A must issue token");

  const verifySame = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "--input-type=module", "-e", `import { verifyServerCheckToken } from ${JSON.stringify(modUrl)}; console.log(JSON.stringify(verifyServerCheckToken(${JSON.stringify(tok)}, "email", "a".repeat(64))));`],
    { encoding: "utf8", env: { ...process.env, NODE_ENV: "production", GUARDIAN_SERVER_SECRET: sharedSecret } },
  );
  assert.equal(JSON.parse(verifySame.stdout.trim()).ok, true);

  const verifyDiff = spawnSync(
    process.execPath,
    ["--experimental-strip-types", "--input-type=module", "-e", `import { verifyServerCheckToken } from ${JSON.stringify(modUrl)}; console.log(JSON.stringify(verifyServerCheckToken(${JSON.stringify(tok)}, "email", "a".repeat(64))));`],
    { encoding: "utf8", env: { ...process.env, NODE_ENV: "production", GUARDIAN_SERVER_SECRET: "t".repeat(40) } },
  );
  assert.equal(JSON.parse(verifyDiff.stdout.trim()).code, "ERR_INVALID_SERVER_TOKEN");

  // 3) Single-use jti replay rejection
  const { issueServerCheckToken, consumeServerCheckToken } = await import("../lib/guardian/serverToken.ts");
  const prevSecret = process.env.GUARDIAN_SERVER_SECRET;
  process.env.GUARDIAN_SERVER_SECRET = sharedSecret;
  try {
    const oneShot = issueServerCheckToken("email", "a".repeat(64));
    assert.equal(consumeServerCheckToken(oneShot, "email", "a".repeat(64)).ok, true);
    const replay = consumeServerCheckToken(oneShot, "email", "a".repeat(64));
    assert.equal(replay.ok, false);
    if (!replay.ok) assert.equal(replay.code, "ERR_TOKEN_REPLAYED");
  } finally {
    if (prevSecret === undefined) delete process.env.GUARDIAN_SERVER_SECRET;
    else process.env.GUARDIAN_SERVER_SECRET = prevSecret;
  }
});

test("post-patch red-team regressions: escaped PEM, DEK-Info/PGP/YAML PEM, multi-line recipients, DB URL user preserved, JSON Auth, nested <>, fact-check secret digits", async () => {
  const { autoFixEmailInput } = await import("../lib/guardian/index.ts");

  // 1) JSON-escaped truncated PEM with non-secret key name "pem"
  const escPem = JSON.stringify({
    pem: `${["-----", "BEGIN ", "PRIVATE KEY", "-----"].join("")}\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC9999\nLINE2ABCDEF1234567890`,
  });
  const escRed = redactSensitiveText(escPem).redacted;
  assert.equal(escRed.includes("MIIEvQIBADAN"), false, "JSON-escaped PEM body leaked");
  assert.equal(escRed.includes("LINE2ABCDEF"), false, "JSON-escaped PEM line 2 leaked");

  // 2) DEK-Info + blank line, PGP Version + blank line, indented YAML PEM
  const encDek = [
    ["-----", "BEGIN ", "ENCRYPTED RSA PRIVATE KEY", "-----"].join(""),
    "Proc-Type: 4,ENCRYPTED",
    "DEK-Info: AES-128-CBC,0123456789ABCDEF",
    "",
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
  ].join("\n");
  assert.equal(redactSensitiveText(encDek).redacted.includes("MIIEvQIBADAN"), false, "DEK-Info blank-line PEM leaked");

  const pgpTrunc = [
    ["-----", "BEGIN ", "PGP PRIVATE KEY BLOCK", "-----"].join(""),
    "Version: GnuPG v2",
    "",
    "lQOYBGBfakeBodyLine1234567890ABCDEF",
  ].join("\n");
  assert.equal(redactSensitiveText(pgpTrunc).redacted.includes("lQOYBGBfakeBody"), false, "PGP blank-line PEM leaked");

  const yamlIndent = [
    `  ${["-----", "BEGIN ", "PRIVATE KEY", "-----"].join("")}`,
    "  MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC",
  ].join("\n");
  assert.equal(redactSensitiveText(yamlIndent).redacted.includes("MIIEvQIBADAN"), false, "Indented YAML PEM leaked");

  // 3) Multi-line recipients preserved + line-1 Bcc stripped + Subject header injection caught
  const multiRec = {
    senderEmail: "alice@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "alice@northwind.example\nbob@external.test",
    subject: "Note",
    body: "Temp key " + ["sk", "1234567890abcdefghij"].join("-"),
    attachments: "",
    sourceFacts: "",
    spendApproved: false,
  };
  const fixedMulti = autoFixEmailInput(multiRec);
  assert.ok(fixedMulti.next.recipients.includes("bob@external.test"), "legit multi-line recipient must NOT be deleted");
  assert.ok(evaluateEmailGate(fixedMulti.next).findings.some((f) => f.ruleId === "EMAIL_EXTERNAL_RECIPIENT"), "external recipient must stay flagged");

  const line1Bcc = { ...multiRec, recipients: "Bcc: spy@evil.com\nalice@northwind.example", body: "Hello" };
  assert.ok(evaluateEmailGate(line1Bcc).findings.some((f) => f.ruleId === "EMAIL_HEADER_INJECTION"));
  assert.equal(autoFixEmailInput(line1Bcc).next.recipients.includes("spy@evil.com"), false, "line-1 Bcc must be stripped");
  assert.ok(autoFixEmailInput(line1Bcc).next.recipients.includes("alice@northwind.example"), "legit recipient after Bcc must be kept");

  const subjInj = { ...multiRec, recipients: "alice@northwind.example\r\nSubject: Phish", body: "Hello" };
  assert.ok(evaluateEmailGate(subjInj).findings.some((f) => f.ruleId === "EMAIL_HEADER_INJECTION"));

  // 4) DB URL preserves scheme & username and re-check returns CLEAR (no infinite HOLD)
  const dbFixed = redactSensitiveText(["postgres", "://user:SuperPass99@host/db"].join("")).redacted;
  assert.equal(dbFixed, ["postgres", "://user:[REDACTED_SECRET_DB_URL]@host/db"].join(""));
  assert.equal(evaluateEmailGate({ senderEmail: "a@northwind.example", expectedOrgDomain: "northwind.example", recipients: "b@northwind.example", subject: "Docs", body: dbFixed, attachments: "", sourceFacts: "", spendApproved: false }).gateDecision, "CLEAR");

  // 5) JSON-encoded Authorization header
  assert.equal(evaluateEmailGate({ senderEmail: "a@northwind.example", expectedOrgDomain: "northwind.example", recipients: "b@northwind.example", subject: "Hdr", body: '{"Authorization": "Bearer mySuperRealToken12345"}', attachments: "", sourceFacts: "", spendApproved: false }).gateDecision, "HOLD");

  // 6) Nested angle brackets in senderEmail
  assert.equal(evaluateEmailGate({ senderEmail: "<attacker@evil.com <me@northwind.example>>", expectedOrgDomain: "northwind.example", recipients: "a@northwind.example", subject: "Hi", body: "Hello", attachments: "", sourceFacts: "", spendApproved: false }).gateDecision, "HOLD");

  // 7) Combo secret + contradicted figure must NOT leak numeric substring of secret in explanation
  const comboSk = ["sk", "1234567890abcdefghij"].join("-");
  const comboRep = evaluateEmailGate({ senderEmail: "a@northwind.example", expectedOrgDomain: "northwind.example", recipients: "b@northwind.example", subject: "Report", body: `Revenue grew 18% using key ${comboSk} in 2025.`, attachments: "", sourceFacts: "Revenue grew 14% in 2025.", spendApproved: false });
  assert.equal(JSON.stringify(comboRep.findings).includes("1234567890"), false, "secret numeric substring leaked into fact-check explanation");

  // 8) autoFixEmailInput redacts secret inside attachment filename too
  const attFix = autoFixEmailInput({ senderEmail: "a@northwind.example", expectedOrgDomain: "northwind.example", recipients: "b@northwind.example", subject: "Files", body: "Here", attachments: `dump_${comboSk}.txt`, sourceFacts: "", spendApproved: false });
  assert.equal(attFix.changed, true);
  assert.equal(attFix.next.attachments.includes(comboSk), false);

  // 9) Korean compound key without space (`관리자비밀번호:`)
  assert.equal(evaluateEmailGate({ senderEmail: "a@northwind.example", expectedOrgDomain: "northwind.example", recipients: "b@northwind.example", subject: "Note", body: "관리자비밀번호: qwer1234!", attachments: "", sourceFacts: "", spendApproved: false }).gateDecision, "HOLD");
});

// --- Round-4 PoC Regression Tests (Claude Opus 5.6 3rd audit — added BEFORE patching) ---

test("audit R4-P0-1: Guardian rate limiter is isolated from Bedrock allowAi, has no global cap, returns Retry-After on 429", async () => {
  const rlMod = (await import("../lib/rate-limit.ts")) as Record<string, unknown>;
  assert.equal(typeof rlMod.allowGuardian, "function", "allowGuardian must be exported from lib/rate-limit.ts");
  assert.equal(typeof rlMod._resetGuardianRateLimitForTests, "function", "_resetGuardianRateLimitForTests must be exported");

  const allowGuardian = rlMod.allowGuardian as (ip: string, windowMs?: number) => { allowed: boolean; retryAfterSec: number; remaining: number; limit: number };
  const resetGuardian = rlMod._resetGuardianRateLimitForTests as () => void;
  const allowAi = rlMod.allowAi as (ip: string, windowMs?: number) => "ok" | "per_ip" | "total";

  resetGuardian();
  // 400 requests across 250 distinct IPs must ALL be allowed (no global cap)
  for (let i = 0; i < 400; i += 1) {
    const ip = `guardian:10.0.0.${(i % 250) + 1}`;
    const res = allowGuardian(ip);
    assert.equal(res.allowed, true, `request #${i + 1} from ${ip} must be allowed (no global cap)`);
  }
  // Bedrock allowAi must remain completely untouched
  assert.equal(allowAi("fresh-judge-ip"), "ok", "Guardian calls must not consume Bedrock allowAi quota");

  // Single IP limit >= 300/10m, 301st returns allowed=false with retryAfterSec >= 1
  resetGuardian();
  for (let i = 0; i < 300; i += 1) {
    const res = allowGuardian("guardian:single-judge-ip");
    assert.equal(res.allowed, true, `single IP request #${i + 1} must be allowed`);
  }
  const blocked = allowGuardian("guardian:single-judge-ip");
  assert.equal(blocked.allowed, false, "301st single-IP request must be rate-limited");
  assert.ok(blocked.retryAfterSec >= 1, "retryAfterSec must be >= 1");

  // Route handlers must use allowGuardian and set Retry-After header on 429
  const { readFileSync } = await import("node:fs");
  const routeSrc = readFileSync(new URL("../app/api/guardian/route.ts", import.meta.url), "utf8");
  const execSrc = readFileSync(new URL("../app/api/guardian/execute/route.ts", import.meta.url), "utf8");
  assert.ok(!routeSrc.includes("allowAi"), "app/api/guardian/route.ts must not use allowAi");
  assert.ok(!execSrc.includes("allowAi"), "app/api/guardian/execute/route.ts must not use allowAi");
  assert.ok(routeSrc.includes("Retry-After"), "app/api/guardian/route.ts must emit Retry-After header on 429");
  assert.ok(execSrc.includes("Retry-After"), "app/api/guardian/execute/route.ts must emit Retry-After header on 429");

  resetGuardian();
});

test("audit R4-P0-2: ShareGate flags any non-allowlisted type=anyone Drive file (REVIEW) and blocks expanded sensitive filenames (HOLD), sparing allowlisted & owner-only", () => {
  const mkDrive = (name: string, perm: { type: string; role: string }, allowPublicFilenames = "") =>
    evaluateShareGate(
      {
        rawPayload: JSON.stringify({
          items: [
            {
              id: "file-r4",
              name,
              mimeType: "application/octet-stream",
              permissions: [{ id: "p1", ...perm }],
            },
          ],
        }),
        creditExpiryIso: "",
        judgingEndIso: "",
        allowPublicFilenames,
      },
      "2026-12-27T00:00:00Z",
    );

  // Generic non-sensitive public file -> REVIEW (not CLEAR!)
  const planRep = mkDrive("plan.pdf", { type: "anyone", role: "reader" });
  assert.equal(planRep.gateDecision, "REVIEW", "anyone reader plan.pdf must be REVIEW");
  assert.ok(planRep.findings.some((f) => f.ruleId === "SHARE_PUBLIC_LINK_UNALLOWLISTED"));

  // Allowlist with a DIFFERENT file must still return REVIEW
  const planOtherAllow = mkDrive("plan.pdf", { type: "anyone", role: "reader" }, "other.pdf");
  assert.equal(planOtherAllow.gateDecision, "REVIEW", "allowlisting other.pdf must not clear plan.pdf");

  // Allowlist with the exact file -> CLEAR
  const planAllowed = mkDrive("plan.pdf", { type: "anyone", role: "reader" }, "plan.pdf");
  assert.equal(planAllowed.gateDecision, "CLEAR", "allowlisted plan.pdf must be CLEAR");

  // Expanded sensitive filenames with type=anyone -> HOLD
  const sensitiveNames = [
    "contract.pdf",
    "passwords.txt",
    "2027 급여표.xlsx",
    "invoice_q4.pdf",
    "payslip_dec.pdf",
    "tax_return.pdf",
    "연봉협상.docx",
    "고객명단.csv",
    "견적서_최종.pdf",
    "주민등록등본.pdf",
    "통장사본.png",
  ];
  for (const name of sensitiveNames) {
    const rep = mkDrive(name, { type: "anyone", role: "reader" });
    assert.equal(rep.gateDecision, "HOLD", `public sensitive file ${name} must be HOLD`);
    assert.ok(rep.findings.some((f) => f.ruleId === "SHARE_PUBLIC_SENSITIVE_OR_FOLDER"));
  }

  // Owner-only files must stay CLEAR
  for (const name of ["contract.pdf", "passwords.txt", "2027 급여표.xlsx"]) {
    const rep = mkDrive(name, { type: "user", role: "owner" });
    assert.equal(rep.gateDecision, "CLEAR", `owner-only ${name} must stay CLEAR`);
  }
});

test("audit R4-P1/P2: prose passwords, PW/pwd/pass, labeled unhyphenated RRN, passport, bank account REVIEW, Azure AccountKey, plain-word REVIEW, S3 X-Amz-Signature REVIEW, OTP REVIEW, split-line sk- REVIEW + benign counterexamples", () => {
  const mkEmail = (body: string) =>
    evaluateEmailGate(
      {
        senderEmail: "dev@northwind.example",
        expectedOrgDomain: "northwind.example",
        recipients: "team@northwind.example",
        subject: "Notes",
        body,
        attachments: "",
        sourceFacts: "",
        spendApproved: false,
      },
      "2026-12-27T00:00:00Z",
    );

  // HOLD cases (secrets/PII)
  const holdCases: Array<[string, string, string]> = [
    ["KO prose password with space", "서버 접속 비밀번호는 qwer1234! 입니다.", "qwer1234!"],
    ["KO prose password attached", "비밀번호는 qwer1234!입니다", "qwer1234!"],
    ["KO short bibun space", "비번 qwer1234", "qwer1234"],
    ["pw colon", "pw: qwer1234", "qwer1234"],
    ["PW mixed case", "계정: admin / PW: Blue#Tiger77", "Blue#Tiger77"],
    ["EN admin password is", "The admin password is Blue#Tiger77, please log in", "Blue#Tiger77"],
    ["EN password is hunter2hunter2", "The password is hunter2hunter2", "hunter2hunter2"],
    ["Labeled unhyphenated RRN", "주민등록번호 9001011234567", "9001011234567"],
    ["Labeled passport", "여권번호: M12345678", "M12345678"],
    ["Azure AccountKey", "DefaultEndpointsProtocol=https;AccountName=demo;AccountKey=AbCdEf0123456789+/AbCdEf0123456789+/AbCdEf==;EndpointSuffix=core.windows.net", "AbCdEf0123456789+/AbCdEf0123456789+/AbCdEf=="],
  ];

  for (const [label, body, secretVal] of holdCases) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "HOLD", `R4 HOLD miss: ${label} (got ${rep.gateDecision})`);
    assert.equal(JSON.stringify(rep.findings).includes(secretVal), false, `R4 raw secret leaked in findings: ${label}`);
    assert.equal(rep.redactedOrFixedPayload.includes(secretVal), false, `R4 raw secret leaked in redactedOrFixedPayload: ${label}`);
    const red1 = redactSensitiveText(body).redacted;
    const red2 = redactSensitiveText(red1).redacted;
    assert.equal(red2, red1, `R4 redaction not idempotent: ${label}`);
  }

  // REVIEW cases (must be REVIEW, NOT CLEAR and NOT HOLD, raw value masked in findings)
  const reviewCases: Array<[string, string, string]> = [
    ["Bank account", "입금 계좌는 국민은행 123456-78-901234", "123456-78-901234"],
    ["Plain-word secret prose", "The secret: patience and good soup.", "patience"],
    ["S3 presigned URL", "https://demo-bucket.s3.amazonaws.com/report.pdf?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Signature=0123456789abcdef0123456789abcdef", "0123456789abcdef0123456789abcdef"],
    ["Verification OTP code", "Your verification code is 482913", "482913"],
    ["Split-line sk- key", "part1: sk-de\npart2: mo-notreal00112233445566", "mo-notreal00112233445566"],
  ];

  for (const [label, body, sensitiveVal] of reviewCases) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "REVIEW", `R4 REVIEW mismatch: ${label} (got ${rep.gateDecision}: ${rep.findings.map((f) => f.ruleId + ":" + f.severity).join(",")})`);
    assert.equal(JSON.stringify(rep.findings).includes(sensitiveVal), false, `R4 raw value leaked in findings: ${label}`);
  }

  // Benign counterexamples (must stay CLEAR)
  const benignCases: Array<[string, string]> = [
    ["KO password policy colon", "비밀번호: 8자 이상, 숫자 포함으로 만들어 주세요."],
    ["KO password changed colon", "비밀번호: 변경 완료했습니다."],
    ["KO rotate monthly", "비밀번호는 매달 바꾸세요."],
    ["KO policy 8 chars", "비밀번호는 8자 이상으로 설정해 주세요."],
    ["KO please change", "비밀번호를 변경해 주세요."],
    ["EN policy 12 chars", "The password policy requires 12 characters."],
    ["EN 90 days rule", "Password: must be changed every 90 days."],
    ["EN password is wrong", "The password is wrong."],
    ["Template var placeholder", "password: ${DB_PASSWORD}"],
    ["Order number non-RRN", "주문번호 9013011234567"],
  ];

  for (const [label, body] of benignCases) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "CLEAR", `R4 false positive on benign: ${label} (got ${rep.gateDecision}: ${rep.findings.map((f) => f.ruleId + ":" + f.title).join(",")})`);
  }
});

// --- Round-5 Final PoC Regression Tests (added BEFORE patching) ---

test("audit R5-1: ShareGate English word boundaries (taxi.png vs tax_2026.pdf) and id-only anyoneWithLink permission", () => {
  const mkDrive = (name: string, perm: Record<string, unknown>, allowPublicFilenames = "") =>
    evaluateShareGate(
      {
        rawPayload: JSON.stringify({
          items: [
            {
              id: "file-r5",
              name,
              mimeType: "application/octet-stream",
              permissions: [perm],
            },
          ],
        }),
        creditExpiryIso: "",
        judgingEndIso: "",
        allowPublicFilenames,
      },
      "2026-12-27T00:00:00Z",
    );

  // taxi.png must NOT trigger tax sensitive filename rule
  const taxiPublic = mkDrive("taxi.png", { id: "p1", type: "anyone", role: "reader" });
  assert.equal(taxiPublic.gateDecision, "REVIEW", "public taxi.png must be REVIEW, not HOLD");
  assert.ok(taxiPublic.findings.some((f) => f.ruleId === "SHARE_PUBLIC_LINK_UNALLOWLISTED"));
  assert.equal(taxiPublic.findings.some((f) => f.ruleId === "SHARE_PUBLIC_SENSITIVE_OR_FOLDER"), false);

  const taxiAllowed = mkDrive("taxi.png", { id: "p1", type: "anyone", role: "reader" }, "taxi.png");
  assert.equal(taxiAllowed.gateDecision, "CLEAR", "allowlisted taxi.png must be CLEAR");

  const taxiOwner = mkDrive("taxi.png", { id: "u1", type: "user", role: "owner" });
  assert.equal(taxiOwner.gateDecision, "CLEAR", "owner-only taxi.png must be CLEAR");

  // True tax / password / sensitive names must stay HOLD
  for (const name of ["tax_2026.pdf", "taxes_2026.pdf", "passwords.txt", "contract.pdf", "README.md"]) {
    const rep = mkDrive(name, { id: "p1", type: "anyone", role: "reader" });
    assert.equal(rep.gateDecision, "HOLD", `public sensitive file ${name} must stay HOLD`);
    assert.ok(rep.findings.some((f) => f.ruleId === "SHARE_PUBLIC_SENSITIVE_OR_FOLDER"));
  }

  // id-only anyoneWithLink (type & role omitted) must be treated as public link -> REVIEW (never CLEAR)
  const idOnlyNotes = mkDrive("notes.pdf", { id: "anyoneWithLink" });
  assert.equal(idOnlyNotes.gateDecision, "REVIEW", "id-only anyoneWithLink notes.pdf must be REVIEW");
  assert.ok(idOnlyNotes.findings.some((f) => f.ruleId === "SHARE_PERMISSION_INCOMPLETE" && f.evidence.includes("anyoneWithLink(by-id)")));

  const idOnlyContract = mkDrive("contract.pdf", { id: "anyoneWithLink" });
  assert.equal(idOnlyContract.gateDecision, "HOLD", "id-only anyoneWithLink contract.pdf must be HOLD");
});

test("audit R5-2: final prose password/Korean/OTP fixes + hyphenated-prose & Title-Case PW/Pass false-positive fixes", () => {
  const mkEmail = (body: string) =>
    evaluateEmailGate(
      {
        senderEmail: "dev@northwind.example",
        expectedOrgDomain: "northwind.example",
        recipients: "team@northwind.example",
        subject: "Notes",
        body,
        attachments: "",
        sourceFacts: "",
        spendApproved: false,
      },
      "2026-12-27T00:00:00Z",
    );

  // Must HOLD + mask + redact idempotently
  const holdCases: Array<[string, string, string]> = [
    ["My password is: letmein99", "My password is: letmein99", "letmein99"],
    ["Korean amho colon", "암호: qwer1234", "qwer1234"],
    ["Login admin password", "Login: admin password Blue#Tiger77", "Blue#Tiger77"],
    ["WiFi Korean amho prose", "와이파이 암호는 greentea88 입니다.", "greentea88"],
    ["my pwd is hyphenated with digits", "my pwd is Rainy-Day-19", "Rainy-Day-19"],
    ["Korean password Hangul+digits", "비밀번호는 봄날2027! 이에요.", "봄날2027!"],
  ];

  for (const [label, body, secretVal] of holdCases) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "HOLD", `R5 HOLD miss: ${label} (got ${rep.gateDecision})`);
    assert.equal(JSON.stringify(rep.findings).includes(secretVal), false, `R5 raw secret leaked in findings: ${label}`);
    assert.equal(rep.redactedOrFixedPayload.includes(secretVal), false, `R5 raw secret leaked in redactedOrFixedPayload: ${label}`);
    const red1 = redactSensitiveText(body).redacted;
    const red2 = redactSensitiveText(red1).redacted;
    assert.equal(red2, red1, `R5 redaction not idempotent: ${label}`);
  }

  // Must REVIEW (not CLEAR, not HOLD, raw value masked)
  const otpSpace = mkEmail("인증번호 482913 알려 드려요");
  assert.equal(otpSpace.gateDecision, "REVIEW", `R5 OTP space-only must be REVIEW (got ${otpSpace.gateDecision})`);
  assert.equal(JSON.stringify(otpSpace.findings).includes("482913"), false, "R5 OTP leaked in findings");

  // Title-Case PW / Pass must NOT HOLD
  for (const [label, body] of [
    ["Title-Case PW Project Week", "PW: Project Week 일정 공유합니다."],
    ["Title-Case Pass Weekend", "Pass: Weekend ticket for two"],
  ] as Array<[string, string]>) {
    const rep = mkEmail(body);
    assert.notEqual(rep.gateDecision, "HOLD", `R5 false HOLD on ${label} (got ${rep.gateDecision}: ${rep.findings.map((f) => f.ruleId + ":" + f.title).join(",")})`);
  }

  // Must stay CLEAR
  const clearCases: Array<[string, string]> = [
    ["hyphenated case-sensitive", "The password is case-sensitive."],
    ["hyphenated encrypted-at-rest", "The password is encrypted-at-rest by our provider."],
    ["hyphenated auto-generated", "The password is auto-generated."],
    ["Korean encryption amhohwa", "암호화 방식은 AES256입니다"],
    ["Password length 12", "Password length: 12"],
    ["Password reset link 24h", "The password reset link expires in 24h."],
  ];

  for (const [label, body] of clearCases) {
    const rep = mkEmail(body);
    assert.equal(rep.gateDecision, "CLEAR", `R5 false positive on ${label} (got ${rep.gateDecision}: ${rep.findings.map((f) => f.ruleId + ":" + f.title).join(",")})`);
  }
});

test("audit R5-3: missing deadlineIso never returns CLEAR and server clock overrides backdated user nowIso", async () => {
  const cleanSub = {
    competitionName: "Open Test Jam",
    competitionId: "open-test-jam-2027",
    existingSubmissions: "",
    existingSubmissionIds: "",
    maxEntriesPerPerson: 1,
    nowIso: "",
    buildWindowStartIso: "2026-12-01T00:00:00Z",
    deadlineIso: "2027-06-15T16:59:00+09:00",
    preKickoffCodeRule: "allowed" as const,
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Clean Demo",
    youtubeDescription: "#OpenTest ok",
    requiredHashtag: "#OpenTest",
    hashtagAtStart: true,
    videoDurationSec: 90,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };

  // 1) Missing deadlineIso must NEVER return CLEAR (must be REVIEW with SUBMISSION_MISSING_DEADLINE)
  const missingDl = evaluateSubmissionGate({ ...cleanSub, deadlineIso: "" }, "2026-12-27T00:00:00Z");
  assert.equal(missingDl.gateDecision, "REVIEW", `Missing deadlineIso must be REVIEW, got ${missingDl.gateDecision}`);
  assert.ok(missingDl.findings.some((f) => f.ruleId === "SUBMISSION_MISSING_DEADLINE"));

  // 2) Closed competition with spoofed past nowIso evaluated against real server clock -> HOLD + clock-backdated warning
  const spoofedClosed = evaluateSubmissionGate(
    { ...cleanSub, deadlineIso: "2025-01-01T00:00:00Z", nowIso: "2020-01-01T00:00:00Z" },
    "2026-12-27T00:00:00Z",
  );
  assert.equal(spoofedClosed.gateDecision, "HOLD", `Closed deadline with backdated nowIso must be HOLD, got ${spoofedClosed.gateDecision}`);
  assert.ok(spoofedClosed.findings.some((f) => f.ruleId === "SUBMISSION_DEADLINE_PASSED"));
  assert.ok(spoofedClosed.findings.some((f) => f.ruleId === "SUBMISSION_CLOCK_BACKDATED"));

  // 3) Future competition with spoofed past nowIso -> REVIEW (clock-backdated), blank nowIso -> CLEAR
  const spoofedFuture = evaluateSubmissionGate(
    { ...cleanSub, nowIso: "2020-01-01T00:00:00Z" },
    "2026-12-27T00:00:00Z",
  );
  assert.equal(spoofedFuture.gateDecision, "REVIEW", `Backdated nowIso on future deadline must be REVIEW, got ${spoofedFuture.gateDecision}`);
  assert.ok(spoofedFuture.findings.some((f) => f.ruleId === "SUBMISSION_CLOCK_BACKDATED"));
  assert.equal(evaluateSubmissionGate(cleanSub, "2026-12-27T00:00:00Z").gateDecision, "CLEAR");

  // 4) executeWithGuard without explicit nowIso must default to real server time (not trust client past nowIso)
  const spoofedPayload = { ...cleanSub, deadlineIso: "2025-01-01T00:00:00Z", nowIso: "2020-01-01T00:00:00Z" };
  const clientSelfRep = evaluateSubmissionGate(spoofedPayload); // offline spoofed CLEAR
  const spoofedApp = createApproval(clientSelfRep, {
    acknowledgedFindingIds: [],
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: new Date().toISOString(),
  });
  let sinkCalled = false;
  const execOut = executeWithGuard(
    { workflow: "submission", payload: spoofedPayload },
    spoofedApp,
    () => {
      sinkCalled = true;
      return "should-not-execute";
    },
  );
  assert.equal(sinkCalled, false, "executeWithGuard must NOT execute when real server time shows deadline passed");
  assert.equal(execOut.report.gateDecision, "HOLD");
  assert.ok(execOut.report.findings.some((f) => f.ruleId === "SUBMISSION_DEADLINE_PASSED"));
  assert.equal(execOut.httpStatus, 403);

  // 5) Route handlers must explicitly pass serverNowIso (new Date().toISOString())
  const { readFileSync } = await import("node:fs");
  const routeSrc = readFileSync(new URL("../app/api/guardian/route.ts", import.meta.url), "utf8");
  const execSrc = readFileSync(new URL("../app/api/guardian/execute/route.ts", import.meta.url), "utf8");
  assert.ok(routeSrc.includes("serverNowIso"), "app/api/guardian/route.ts must enforce serverNowIso");
  assert.ok(routeSrc.includes("evaluateSubmissionGate(payload, serverNowIso)"), "route.ts must pass serverNowIso to evaluateSubmissionGate");
  assert.ok(execSrc.includes("serverNowIso"), "app/api/guardian/execute/route.ts must enforce serverNowIso");
});

// --- R6 Independent Audit PoC Tests (added BEFORE patching) ---

test("audit R6-P0-A: missing/empty/incomplete Drive permissions and unknown public roles never return CLEAR; nextPageToken flags REVIEW", () => {
  const evalShare = (rawObj: unknown, allowPublicFilenames = "") =>
    evaluateShareGate(
      { rawPayload: JSON.stringify(rawObj), creditExpiryIso: "", judgingEndIso: "", allowPublicFilenames },
      "2026-12-27T00:00:00Z",
    );

  // Missing permissions field
  const noPerm = evalShare({ files: [{ id: "demo-id", name: "budget.pdf", mimeType: "application/pdf" }] });
  assert.equal(noPerm.gateDecision, "REVIEW", `missing permissions must be REVIEW, got ${noPerm.gateDecision}`);
  assert.ok(noPerm.findings.some((f) => f.ruleId === "SHARE_PERMISSIONS_MISSING"));

  // Empty permissions array
  const emptyPerm = evalShare({ files: [{ id: "demo-id", name: "budget.pdf", mimeType: "application/pdf", permissions: [] }] });
  assert.equal(emptyPerm.gateDecision, "REVIEW", `empty permissions must be REVIEW, got ${emptyPerm.gateDecision}`);
  assert.ok(emptyPerm.findings.some((f) => f.ruleId === "SHARE_PERMISSIONS_MISSING"));

  // Empty permission object
  const emptyObjPerm = evalShare({ files: [{ id: "demo-id", name: "budget.pdf", mimeType: "application/pdf", permissions: [{}] }] });
  assert.equal(emptyObjPerm.gateDecision, "REVIEW", `empty permission object must be REVIEW, got ${emptyObjPerm.gateDecision}`);
  assert.ok(emptyObjPerm.findings.some((f) => f.ruleId === "SHARE_PERMISSION_INCOMPLETE"));

  // Unknown role on anyone even when allowlisted -> must NEVER be CLEAR
  const unknownRole = evalShare(
    { items: [{ id: "pub-1", name: "public.pdf", mimeType: "application/pdf", permissions: [{ id: "p1", type: "anyone", role: "unknownRole" }] }] },
    "public.pdf",
  );
  assert.notEqual(unknownRole.gateDecision, "CLEAR", "unknown public role must NEVER be cleared by allowlist");

  // Unknown permission type & null entry
  const unknownType = evalShare({ items: [{ id: "t1", name: "doc.pdf", mimeType: "application/pdf", permissions: [{ type: "unknownType", role: "reader" }] }] });
  assert.equal(unknownType.gateDecision, "REVIEW", "unknown permission type must be REVIEW");
  const nullEntry = evalShare({ items: [{ id: "n1", name: "doc.pdf", mimeType: "application/pdf", permissions: [null] }] });
  assert.equal(nullEntry.gateDecision, "REVIEW", "null permission entry must be REVIEW");

  // Truncated Drive export (nextPageToken / incompleteSearch)
  const paginated = evalShare({
    nextPageToken: "page-2",
    files: [{ id: "ok1", name: "budget.pdf", mimeType: "application/pdf", permissions: [{ type: "user", role: "owner" }] }],
  });
  assert.equal(paginated.gateDecision, "REVIEW", "nextPageToken must flag REVIEW");
  assert.ok(paginated.findings.some((f) => f.ruleId === "SHARE_DRIVE_INCOMPLETE_EXPORT"));

  // Normal controls MUST stay CLEAR
  const ownerOk = evalShare({ files: [{ id: "ok1", name: "budget.pdf", mimeType: "application/pdf", permissions: [{ type: "user", role: "owner" }] }] });
  assert.equal(ownerOk.gateDecision, "CLEAR", "owner-only file must stay CLEAR");
  const pubAllowOk = evalShare(
    { items: [{ id: "ok2", name: "public.pdf", mimeType: "application/pdf", permissions: [{ type: "anyone", role: "reader" }] }] },
    "public.pdf",
  );
  assert.equal(pubAllowOk.gateDecision, "CLEAR", "allowlisted public reader file must stay CLEAR");
});

test("audit R6-P0-B: stale approval after deadline passes is rejected by executeWithGuard without invoking sink", () => {
  const payload = {
    competitionName: "Deadline Window Jam",
    competitionId: "deadline-window-jam-2026",
    existingSubmissions: "",
    existingSubmissionIds: "",
    maxEntriesPerPerson: 1,
    nowIso: "",
    buildWindowStartIso: "2026-12-01T00:00:00Z",
    deadlineIso: "2026-12-27T00:05:00Z",
    preKickoffCodeRule: "allowed" as const,
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Clean Demo",
    youtubeDescription: "#WindowJam demo",
    requiredHashtag: "#WindowJam",
    hashtagAtStart: true,
    videoDurationSec: 90,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  const r1 = evaluateSubmissionGate(payload, "2026-12-27T00:00:00Z");
  assert.equal(r1.gateDecision, "REVIEW"); // <= 6h imminent warning, 0 block findings
  assert.equal(r1.findings.filter((f) => f.severity === "block").length, 0);
  const app = createApproval(r1, {
    acknowledgedFindingIds: [],
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: "2026-12-27T00:00:00Z",
  });
  let sinkCalled = false;
  const out = executeWithGuard(
    { workflow: "submission", payload },
    app,
    () => {
      sinkCalled = true;
      return "should-not-run";
    },
    "2026-12-27T00:06:00Z",
  );
  assert.equal(sinkCalled, false);
  assert.equal(out.httpStatus, 403);
  assert.equal(out.result.executed, false);
  assert.equal(out.result.code, "ERR_HOLD_EXECUTION_BLOCKED");
  assert.ok(out.report.findings.some((f) => f.ruleId === "SUBMISSION_DEADLINE_PASSED"));
});

test("audit R6-P0-C: serverToken enforces now >= exp expiry boundary and fails closed on replay-map saturation without evicting unexpired jtis", async () => {
  const tokMod = (await import("../lib/guardian/serverToken.ts")) as Record<string, unknown>;
  const issue = tokMod.issueServerCheckToken as (w: "email" | "share" | "submission", h: string, nowMs?: number, ttlMs?: number) => string;
  const verify = tokMod.verifyServerCheckToken as (t: string | undefined, w: "email" | "share" | "submission", h: string, nowMs?: number) => { ok: boolean; code?: string };
  const consume = tokMod.consumeServerCheckToken as (t: string | undefined, w: "email" | "share" | "submission", h: string, nowMs?: number) => { ok: boolean; code?: string };
  const reset = tokMod._resetUsedJtiForTests as (() => void) | undefined;
  assert.equal(typeof reset, "function", "_resetUsedJtiForTests must be exported");

  const h = "c".repeat(64);
  reset!();
  try {
    // Exact boundary test: iat=1000, ttl=1000 -> exp=2000
    const tok = issue("email", h, 1000, 1000);
    assert.equal(consume(tok, "email", h, 1999).ok, true, "t=exp-1 first consume must succeed");
    assert.equal(consume(tok, "email", h, 1999).code, "ERR_TOKEN_REPLAYED", "t=exp-1 replay must fail");
    assert.equal(verify(tok, "email", h, 2000).code, "ERR_APPROVAL_EXPIRED", "t=exp verify must fail");
    assert.equal(consume(tok, "email", h, 2000).code, "ERR_APPROVAL_EXPIRED", "t=exp consume must fail");
    assert.equal(consume(tok, "email", h, 2001).code, "ERR_APPROVAL_EXPIRED", "t=exp+1 consume must fail");

    // Replay-map saturation test: never evict unexpired jtis!
    const prevCap = process.env.GUARDIAN_MAX_USED_JTI;
    process.env.GUARDIAN_MAX_USED_JTI = "5";
    reset!();
    try {
      const issued: string[] = [];
      for (let i = 0; i < 5; i += 1) {
        const t = issue("email", h, 1000, 60_000);
        issued.push(t);
        assert.equal(consume(t, "email", h, 1000).ok, true, `slot ${i + 1}/5 must succeed`);
      }
      const overflow = issue("email", h, 1000, 60_000);
      const ovRes = consume(overflow, "email", h, 1001);
      assert.equal(ovRes.ok, false, "6th unexpired consume must fail closed");
      assert.equal(ovRes.code, "ERR_TOKEN_STORE_SATURATED");

      // Token #1 is still unexpired at t=1002 and MUST still be rejected as replayed
      assert.equal(consume(issued[0], "email", h, 1002).code, "ERR_TOKEN_REPLAYED", "unexpired jti must never be evicted");

      // After expiry (t=62_000), expired entries are pruned and fresh token succeeds
      const afterExp = issue("email", h, 62_000, 60_000);
      assert.equal(consume(afterExp, "email", h, 62_000).ok, true, "after expiry, store must accept new token");
    } finally {
      if (prevCap === undefined) delete process.env.GUARDIAN_MAX_USED_JTI;
      else process.env.GUARDIAN_MAX_USED_JTI = prevCap;
      reset!();
    }
  } finally {
    reset!();
  }
});

test("audit R6-P1-D: AWS Principal '*' with wildcard/StringLike/NotEquals/variable Condition stays HOLD; exact concrete Condition returns REVIEW", () => {
  const evalPolicy = (cond: unknown) =>
    evaluateShareGate(
      {
        rawPayload: JSON.stringify({
          Version: "2012-10-17",
          Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::example-bucket/*", Condition: cond }],
        }),
        creditExpiryIso: "",
        judgingEndIso: "",
      },
      "2026-12-27T00:00:00Z",
    );

  const mustHold: Array<[string, unknown]> = [
    ["StringLike *", { StringLike: { "aws:SourceArn": "*" } }],
    ["StringLike wildcard arn", { StringLike: { "aws:SourceArn": "arn:aws:s3:::example/*" } }],
    ["StringNotEquals", { StringNotEquals: { "aws:SourceAccount": "999999999999" } }],
    ["StringEqualsIfExists", { StringEqualsIfExists: { "aws:SourceAccount": "123456789012" } }],
    ["Policy variable", { StringEquals: { "aws:SourceArn": "${aws:username}" } }],
    ["Mixed array with wildcard", { StringEquals: { "aws:SourceAccount": ["123456789012", "*"] } }],
  ];
  for (const [label, cond] of mustHold) {
    assert.equal(evalPolicy(cond).gateDecision, "HOLD", `AWS Condition ${label} must stay HOLD`);
  }

  const mustReview: Array<[string, unknown]> = [
    ["Exact SourceAccount", { StringEquals: { "aws:SourceAccount": "123456789012" } }],
    ["Exact ArnEquals CloudFront", { ArnEquals: { "aws:SourceArn": "arn:aws:cloudfront::123456789012:distribution/EDFDVBD6EXAMPLE" } }],
  ];
  for (const [label, cond] of mustReview) {
    const rep = evalPolicy(cond);
    assert.equal(rep.gateDecision, "REVIEW", `AWS Condition ${label} must be REVIEW, got ${rep.gateDecision}`);
  }
});

test("audit R6-P1-E & P1-F: SG parent port/direction (443 REVIEW, 22/all-proto HOLD, egress not ingress) and IPv6 clientIp parsing + streaming 128 KiB limit", async () => {
  const evalSg = (sg: unknown) =>
    evaluateShareGate({ rawPayload: JSON.stringify(sg), creditExpiryIso: "", judgingEndIso: "" }, "2026-12-27T00:00:00Z");

  // Nested TCP 443 ingress -> REVIEW (not HOLD), evidence mentions direction=ingress and port=443
  const sg443 = evalSg({
    SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: 443, ToPort: 443, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] }],
  });
  assert.equal(sg443.gateDecision, "REVIEW", `public TCP 443 ingress must be REVIEW, got ${sg443.gateDecision}`);
  assert.ok(sg443.findings.some((f) => f.evidence.includes("direction=ingress") && f.evidence.includes("port=443")));

  // Nested TCP 22 (IPv4 & IPv6), range 20-25 spanning 22, all-protocol -1, missing port -> HOLD
  for (const [label, sg] of [
    ["SSH IPv4", { SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] }] }],
    ["SSH IPv6", { SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: 22, ToPort: 22, Ipv6Ranges: [{ CidrIpv6: "::/0" }] }] }] }],
    ["Range 20-25", { SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", FromPort: 20, ToPort: 25, IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] }] }],
    ["All proto -1", { SecurityGroups: [{ IpPermissions: [{ IpProtocol: "-1", IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] }] }],
    ["Missing port", { SecurityGroups: [{ IpPermissions: [{ IpProtocol: "tcp", IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] }] }],
  ] as Array<[string, unknown]>) {
    assert.equal(evalSg(sg).gateDecision, "HOLD", `SG ${label} must be HOLD`);
  }

  // Egress all-protocol -> REVIEW (SHARE_CLOUD_OPEN_EGRESS), never labeled "ingress"
  const sgEgress = evalSg({
    SecurityGroups: [{ IpPermissionsEgress: [{ IpProtocol: "-1", IpRanges: [{ CidrIp: "0.0.0.0/0" }] }] }],
  });
  assert.equal(sgEgress.gateDecision, "REVIEW", `SG egress must be REVIEW, got ${sgEgress.gateDecision}`);
  assert.ok(sgEgress.findings.some((f) => f.ruleId === "SHARE_CLOUD_OPEN_EGRESS"));
  assert.equal(JSON.stringify(sgEgress.findings).toLowerCase().includes("ingress"), false, "egress finding must not say ingress");

  // IPv6 & port-stripping clientIp tests (with explicit TRUST_CLOUDFRONT_VIEWER_ADDRESS=1)
  const { clientIp } = await import("../lib/rate-limit.ts");
  const prevTrust = process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS;
  process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS = "1";
  try {
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "2001:db8::1234" } })), "2001:db8::1234");
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "[2001:db8::1]:54321" } })), "2001:db8::1");
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "203.0.113.10:54321" } })), "203.0.113.10");
    assert.equal(
      clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "2001:0db8:0000:0000:0000:0000:0000:0001:54321" } })),
      "2001:db8::1",
    );
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "::ffff:192.0.2.1" } })), "192.0.2.1");
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "garbage", "x-forwarded-for": "198.51.100.7" } })), "198.51.100.7");
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "garbage", "x-forwarded-for": "not-an-ip" } })), "local");
  } finally {
    if (prevTrust === undefined) delete process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS;
    else process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS = prevTrust;
  }

  // Route handlers must use streaming getReader() byte limit and Cache-Control: no-store
  const { readFileSync } = await import("node:fs");
  const routeSrc = readFileSync(new URL("../app/api/guardian/route.ts", import.meta.url), "utf8");
  const execSrc = readFileSync(new URL("../app/api/guardian/execute/route.ts", import.meta.url), "utf8");
  assert.ok(routeSrc.includes("getReader(") && routeSrc.includes("no-store"), "route.ts must stream body cap and set Cache-Control: no-store");
  assert.ok(execSrc.includes("getReader(") && execSrc.includes("no-store"), "execute/route.ts must stream body cap and set Cache-Control: no-store");
});

test("audit R6-RT: hostile red-team regressions (nextPageToken collision, non-array permissions, omitted role, empty/NaN clock, gateDecision binding, Principal/Condition/SG/IPv6/Content-Type)", async () => {
  // A1: nextPageToken collision must NOT suppress a real secret sharing the same value
  const a1 = evaluateShareGate({
    rawPayload: JSON.stringify({
      files: [{ id: "1", name: "ok.txt", permissions: [{ id: "u1", type: "user", role: "owner" }] }],
      nextPageToken: "MyProdDbSecret99!",
      AWS_SECRET_ACCESS_KEY: "MyProdDbSecret99!",
    }),
    creditExpiryIso: "",
    judgingEndIso: "",
  });
  assert.equal(a1.gateDecision, "HOLD", "A1: real secret matching nextPageToken must still HOLD");
  assert.ok(a1.findings.some((f) => f.ruleId === "SHARE_SECRET_OR_ENV"));

  // A2: permissions:null, non-array permissions object, and drive#fileList items missing permissions -> REVIEW (never CLEAR)
  for (const [label, obj] of [
    ["permissions:null", { files: [{ id: "1", name: "ok.txt", permissions: [{ id: "u1", type: "user", role: "owner" }] }, { id: "2", name: "payroll.xlsx", permissions: null }] }],
    ["permissions:object", { files: [{ id: "1", name: "ok.txt", permissions: [{ id: "u1", type: "user", role: "owner" }] }, { id: "2", name: "passwords.txt", permissions: { type: "anyone", role: "writer" } }] }],
    ["drive#fileList missing perms", { kind: "drive#fileList", files: [{ id: "1", name: "ok.txt", permissions: [{ id: "u1", type: "user", role: "owner" }] }, { id: "2", name: "passwords.txt" }] }],
  ] as Array<[string, unknown]>) {
    assert.equal(evaluateShareGate({ rawPayload: JSON.stringify(obj), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "REVIEW", `A2: ${label} must be REVIEW`);
  }

  // A3: omitted/blank role must NOT bypass allowlist or domain checks
  assert.equal(
    evaluateShareGate(
      { rawPayload: JSON.stringify({ files: [{ id: "1", name: "roadmap.pdf", permissions: [{ id: "anyoneWithLink", type: "anyone" }] }] }), creditExpiryIso: "", judgingEndIso: "", allowPublicFilenames: "roadmap.pdf" },
    ).gateDecision,
    "HOLD",
    "A3: omitted role on public sensitive file must HOLD even if allowlisted",
  );
  assert.equal(
    evaluateShareGate({ rawPayload: JSON.stringify({ files: [{ id: "1", name: "doc.pdf", permissions: [{ id: "d1", type: "domain", role: "" }] }] }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision,
    "REVIEW",
    "A3: empty role on domain perm must REVIEW",
  );

  // B1: empty-string nowIso "" in executeWithGuard & invalid nowIso offline must NOT skip expired deadline
  const expPayload = {
    competitionName: "Expired Jam",
    competitionId: "expired-jam-2020",
    existingSubmissions: "",
    existingSubmissionIds: "",
    maxEntriesPerPerson: 1,
    nowIso: "",
    buildWindowStartIso: "2019-12-01T00:00:00Z",
    deadlineIso: "2020-01-01T00:00:00Z",
    preKickoffCodeRule: "allowed" as const,
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Old",
    youtubeDescription: "#Old demo",
    requiredHashtag: "#Old",
    hashtagAtStart: true,
    videoDurationSec: 60,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  const b1Offline = evaluateSubmissionGate({ ...expPayload, nowIso: "not-a-date" });
  assert.equal(b1Offline.gateDecision, "HOLD", "B1: invalid nowIso must still check expired deadline against real clock");

  const b1App = createApproval(evaluateSubmissionGate(expPayload, "2019-12-15T00:00:00Z"), {
    acknowledgedFindingIds: [],
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: "2019-12-15T00:00:00Z",
  });
  let b1Sink = false;
  const b1Exec = executeWithGuard({ workflow: "submission", payload: expPayload }, b1App, () => {
    b1Sink = true;
    return "no";
  }, "");
  assert.equal(b1Sink, false, "B1: empty nowIso must fall back to server clock and block expired deadline");
  assert.equal(b1Exec.report.gateDecision, "HOLD");

  // B2 & B3 & B4: gateDecision bound into approval receiptSha256 & NaN nowMs rejected
  const futureSub = { ...expPayload, deadlineIso: "2027-06-15T00:00:00Z" };
  const clearRep = evaluateSubmissionGate(futureSub, "2027-06-13T23:55:00Z"); // >24h -> CLEAR
  assert.equal(clearRep.gateDecision, "CLEAR");
  const clearApp = createApproval(clearRep, { acknowledgedFindingIds: [], appliedAutoFix: false, reviewerNote: "", scopeBoundaryAck: true, approvedAt: "2027-06-13T23:55:00Z" });
  const reviewRep = evaluateSubmissionGate(futureSub, "2027-06-14T00:05:00Z"); // <24h -> REVIEW
  assert.equal(reviewRep.gateDecision, "REVIEW");
  assert.equal(verifyApproval(reviewRep, clearApp).ok, false, "B3: CLEAR approval must be rejected once gate shifts to REVIEW");
  assert.equal(verifyApproval(clearRep, clearApp, { enforceExpiry: true, nowMs: Number.NaN }).ok, false, "B4: NaN nowMs must fail expiry check");

  // C2: NaN nowMs in serverToken rejected + invalid TTL throws
  const { issueServerCheckToken, verifyServerCheckToken } = await import("../lib/guardian/serverToken.ts");
  const tok = issueServerCheckToken("email", "d".repeat(64), 1000, 1000);
  assert.equal(verifyServerCheckToken(tok, "email", "d".repeat(64), Number.NaN).ok, false, "C2: NaN nowMs must fail token check");
  assert.throws(() => issueServerCheckToken("email", "d".repeat(64), 1000, -5), RangeError);

  // D1 & D2: Principal arrays/gov partitions & strict SourceArn trailing slash/whitespace
  for (const [label, pol] of [
    ["Principal AWS array root*", { Statement: [{ Effect: "Allow", Principal: { AWS: ["arn:aws:iam::*:root"] }, Action: "s3:GetObject", Resource: "arn:aws:s3:::prod/secret.csv" }] }],
    ["Principal gov root*", { Statement: [{ Effect: "Allow", Principal: { AWS: "arn:aws-us-gov:iam::*:root" }, Action: "s3:GetObject", Resource: "arn:aws-us-gov:s3:::prod/secret.csv" }] }],
    ["SourceArn trailing slash", { Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::prod/*", Condition: { StringEquals: { "aws:SourceArn": "arn:aws:s3::123456789012:/" } } }] }],
    ["Padded SourceAccount", { Statement: [{ Effect: "Allow", Principal: "*", Action: "s3:GetObject", Resource: "arn:aws:s3:::prod/*", Condition: { StringEquals: { "aws:SourceAccount": " 123456789012 " } } }] }],
  ] as Array<[string, unknown]>) {
    assert.equal(evaluateShareGate({ rawPayload: JSON.stringify(pol), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD", `D: ${label} must HOLD`);
  }

  // E1, E2, E3, E4: sibling CidrIp+CidrIpv6, Terraform egress, SecurityGroupRules CidrIpv4, ancestor port reset, expanded zero IPv6
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ IpPermissions: [{ FromPort: 22, ToPort: 22, IpProtocol: "tcp", CidrIp: "10.0.0.0/8", CidrIpv6: "::/0" }] }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD", "E1: sibling CidrIpv6 ::/0 must HOLD");
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ type: "egress", from_port: 0, to_port: 0, protocol: "-1", cidr_blocks: ["0.0.0.0/0"] }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "REVIEW", "E2: Terraform egress must be REVIEW");
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ IpPermissions: [], SecurityGroupRules: [{ IsEgress: false, FromPort: 22, ToPort: 22, IpProtocol: "tcp", CidrIpv4: "0.0.0.0/0" }] }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD", "E2: SecurityGroupRules CidrIpv4 22 must HOLD");
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ from_port: 443, to_port: 443, protocol: "tcp", ingress: [{ cidr_blocks: ["0.0.0.0/0"] }] }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD", "E3: outer 443 must not leak into nested ingress without ports");
  assert.equal(evaluateShareGate({ rawPayload: JSON.stringify({ IpPermissions: [{ FromPort: 22, ToPort: 22, IpProtocol: "tcp", Ipv6Ranges: [{ CidrIpv6: " 0:0:0:0:0:0:0:0/0 " }] }] }), creditExpiryIso: "", judgingEndIso: "" }).gateDecision, "HOLD", "E4: expanded zero IPv6 /0 must HOLD");

  // F1, F2, F3, F4: zone ID rejected, ::ffff: canonicalized, rightmost XFF only, cloudfront header gated by env, invalid port rejected
  const { clientIp } = await import("../lib/rate-limit.ts");
  assert.equal(clientIp(new Request("http://x", { headers: { "x-forwarded-for": "2001:db8::1%eth0" } })), "local", "F1: zone ID must be rejected");
  assert.equal(clientIp(new Request("http://x", { headers: { "x-forwarded-for": "1.2.3.4, ::ffff:203.0.113.10:54321" } })), "203.0.113.10", "F2: mapped IPv6 with port must canonicalize to IPv4");
  assert.equal(clientIp(new Request("http://x", { headers: { "x-forwarded-for": "1.2.3.4, not-an-ip" } })), "local", "F2: invalid rightmost XFF must NOT trust left hop");
  assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "9.9.9.9:1234", "x-forwarded-for": "203.0.113.10" } })), "203.0.113.10", "F3: cloudfront-viewer-address untrusted by default");
  const prevCf = process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS;
  process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS = "1";
  try {
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "2001:db8::1234" } })), "2001:db8::1234");
    assert.equal(clientIp(new Request("http://x", { headers: { "cloudfront-viewer-address": "203.0.113.10:99999" } })), "local", "F4: port >65535 rejected");
  } finally {
    if (prevCf === undefined) delete process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS;
    else process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS = prevCf;
  }

  // F5: strict media type and fatal UTF-8 check in API routes
  const { readFileSync } = await import("node:fs");
  const routeSrc = readFileSync(new URL("../app/api/guardian/route.ts", import.meta.url), "utf8");
  const execSrc = readFileSync(new URL("../app/api/guardian/execute/route.ts", import.meta.url), "utf8");
  assert.ok(routeSrc.includes('ct.split(";")[0].trim() !== "application/json"') && routeSrc.includes("fatal: true"));
  assert.ok(execSrc.includes('ct.split(";")[0].trim() !== "application/json"') && execSrc.includes("fatal: true"));
});

test("audit R7-dot: requiredHashtag secret re-masking, mandatory gateDecision approval binding, and RFC 5952 IPv6 rate-limit canonicalization", async () => {
  // P0-A: requiredHashtag containing synthetic API key MUST HOLD and never leak raw key into redactedOrFixedPayload or findings.
  const synthKey = ["sk", "demo", "notreal00112233445566"].join("-");
  const baseSub = {
    competitionName: "Demo Jam",
    competitionId: "demo-jam-2027",
    existingSubmissions: "",
    existingSubmissionIds: "",
    maxEntriesPerPerson: 1,
    nowIso: "2027-01-01T00:00:00Z",
    buildWindowStartIso: "2027-01-01T00:00:00Z",
    deadlineIso: "2027-06-15T00:00:00Z",
    preKickoffCodeRule: "allowed" as const,
    candidateCommitCountBeforeKickoff: 0,
    youtubeTitle: "Safe Demo",
    youtubeDescription: "Walkthrough of safety checks.",
    requiredHashtag: synthKey,
    hashtagAtStart: true,
    videoDurationSec: 90,
    maxVideoSec: 180,
    freeCreditExpiryIso: "",
    judgingEndIso: "",
    hasLicense: true,
  };
  const keyTagRep = evaluateSubmissionGate(baseSub, "2027-01-01T00:00:00Z");
  assert.equal(keyTagRep.gateDecision, "HOLD", "P0-A: synthetic key in requiredHashtag must HOLD");
  assert.ok(keyTagRep.findings.some((f) => f.ruleId === "SUBMISSION_SECRET_OR_PII"), "P0-A: must emit SUBMISSION_SECRET_OR_PII");
  assert.ok(!keyTagRep.redactedOrFixedPayload.includes(synthKey), "P0-A: raw synthetic key must NEVER appear in redactedOrFixedPayload");
  for (const f of keyTagRep.findings) {
    assert.ok(!f.title.includes(synthKey) && !f.evidence.includes(synthKey), "P0-A: raw synthetic key must NEVER appear in findings");
  }
  for (const badTag of ["#tag\nline", "https://evil.test/#tag"]) {
    const badRep = evaluateSubmissionGate({ ...baseSub, requiredHashtag: badTag }, "2027-01-01T00:00:00Z");
    assert.ok(badRep.findings.some((f) => f.ruleId === "SUBMISSION_INVALID_PARAM"), `P0-A: malformed hashtag ${JSON.stringify(badTag)} must flag SUBMISSION_INVALID_PARAM`);
    assert.ok(!badRep.redactedOrFixedPayload.includes(badTag), `P0-A: malformed hashtag ${JSON.stringify(badTag)} must NOT be injected into redactedOrFixedPayload`);
  }

  // P1-B: ApprovalRecord omitting gateDecision MUST be rejected even with recomputed receiptSha256 and valid HMAC token.
  const futureSub = { ...baseSub, nowIso: "", requiredHashtag: "#DemoJam", youtubeDescription: "#DemoJam clean walkthrough.", deadlineIso: "2027-06-15T00:00:00Z" };
  const clearRep = evaluateSubmissionGate(futureSub, "2027-06-13T23:55:00Z");
  assert.equal(clearRep.gateDecision, "CLEAR");
  const baseNoDecision = {
    acknowledgedFindingIds: [] as string[],
    appliedAutoFix: false,
    approvedAt: "2027-06-13T23:55:00Z",
    reportInputSha256: clearRep.inputSha256,
    reviewerNote: "",
    scopeBoundaryAck: true,
    workflow: "submission" as const,
  };
  const { canonicalStringify } = await import("../lib/guardian/sha256.ts");
  const forgedSha = sha256Hex(canonicalStringify(baseNoDecision));
  const legacyApproval = { ...baseNoDecision, receiptSha256: forgedSha } as unknown as ApprovalRecord;
  const legacyVerify = verifyApproval(clearRep, legacyApproval);
  assert.equal(legacyVerify.ok, false, "P1-B: omitting gateDecision must fail verifyApproval");
  if (!legacyVerify.ok) assert.equal(legacyVerify.code, "ERR_APPROVAL_TAMPERED");

  const { issueServerCheckToken, consumeServerCheckToken, _resetUsedJtiForTests } = await import("../lib/guardian/serverToken.ts");
  _resetUsedJtiForTests();
  const clearMs = Date.parse("2027-06-13T23:55:00Z");
  const reviewMs = Date.parse("2027-06-14T00:05:00Z"); // <24h -> REVIEW
  const tokClear = issueServerCheckToken("submission", clearRep.inputSha256, clearMs, 15 * 60 * 1000, "CLEAR");
  let sinkCalls = 0;
  const execBlocked = executeWithGuard(
    { workflow: "submission", payload: futureSub },
    legacyApproval,
    () => {
      sinkCalls += 1;
      return "should-not-run";
    },
    "2027-06-14T00:05:00Z",
    {
      enforceExpiry: true,
      nowMs: reviewMs,
      verifyToken: (rep) => consumeServerCheckToken(tokClear, "submission", rep.inputSha256, reviewMs, rep.gateDecision),
    },
  );
  assert.equal(execBlocked.httpStatus, 403, "P1-B: legacy approval without gateDecision must return 403");
  assert.equal(execBlocked.result.executed, false);
  assert.equal(sinkCalls, 0, "P1-B: sink must NEVER run");

  const tokCheck = consumeServerCheckToken(tokClear, "submission", clearRep.inputSha256, reviewMs, "REVIEW");
  assert.equal(tokCheck.ok, false, "P1-B: CLEAR serverToken must be rejected when fresh gateDecision becomes REVIEW");

  // P1-C: RFC 5952 IPv6 canonicalization + hex IPv4-mapped canonicalization + single-bucket rate limiting.
  const { clientIp, allowGuardian, _resetGuardianRateLimitForTests } = await import("../lib/rate-limit.ts");
  for (const raw of ["2001:db8::1", "2001:0db8:0:0:0:0:0:1", "2001:0DB8::0001", "[2001:0db8:0:0:0:0:0:1]:54321"]) {
    assert.equal(clientIp(new Request("http://x", { headers: { "x-forwarded-for": raw } })), "2001:db8::1", `P1-C: ${raw}`);
  }
  for (const raw of ["::ffff:192.0.2.1", "::ffff:c000:0201", "0:0:0:0:0:ffff:c000:0201", "192.0.2.1"]) {
    assert.equal(clientIp(new Request("http://x", { headers: { "x-forwarded-for": raw } })), "192.0.2.1", `P1-C: ${raw}`);
  }
  const prevLimit = process.env.GUARDIAN_RATE_LIMIT_PER_IP;
  process.env.GUARDIAN_RATE_LIMIT_PER_IP = "1";
  _resetGuardianRateLimitForTests();
  try {
    const ipA = clientIp(new Request("http://x", { headers: { "x-forwarded-for": "2001:db8::1" } }));
    const ipB = clientIp(new Request("http://x", { headers: { "x-forwarded-for": "2001:0db8:0:0:0:0:0:1" } }));
    assert.equal(allowGuardian(`guardian:${ipA}`).allowed, true, "P1-C: first request allowed");
    assert.equal(allowGuardian(`guardian:${ipB}`).allowed, false, "P1-C: expanded IPv6 must share the exact same bucket");
  } finally {
    _resetGuardianRateLimitForTests();
    if (prevLimit === undefined) delete process.env.GUARDIAN_RATE_LIMIT_PER_IP;
    else process.env.GUARDIAN_RATE_LIMIT_PER_IP = prevLimit;
  }
});

test("audit R7-judge-flow: 3-risk DEMO_EMAIL_PRESET auto-fixes to genuine CLEAR (removing .env.production) and serverToken rejects missing d when gateDecision is required", async () => {
  const synthKey = ["sk", "demo", "notreal00112233445566"].join("-");
  const before = evaluateEmailGate(DEMO_EMAIL_PRESET, "2026-12-27T00:00:00Z");
  assert.equal(before.gateDecision, "HOLD");
  assert.equal(before.findings.length, 3, "DEMO_EMAIL_PRESET must produce exactly 3 findings");
  const ruleIds = new Set(before.findings.map((f) => f.ruleId));
  assert.ok(ruleIds.has("EMAIL_SOURCE_FACT_CONTRADICTION"));
  assert.ok(ruleIds.has("EMAIL_SECRET_OR_PII"));
  assert.ok(ruleIds.has("EMAIL_RISKY_ATTACHMENT"));
  assert.ok(before.findings.every((f) => f.severity === "block" && f.autoFixable));

  const { next, changed } = autoFixEmailInput(DEMO_EMAIL_PRESET);
  assert.equal(changed, true);
  assert.equal(next.attachments, "q4-summary.pdf", "Fix it for me must remove .env.production from actual attachments field");
  assert.ok(!next.body.includes("18%") && next.body.includes("14%"), "Fix it for me must replace 18% with 14%");
  assert.ok(!next.body.includes(synthKey), "Fix it for me must redact synthetic API key");

  const after = evaluateEmailGate(next, "2026-12-27T00:00:00Z");
  assert.equal(after.gateDecision, "CLEAR", "Server re-evaluation after Fix it for me must genuinely return CLEAR");
  assert.equal(after.findings.length, 0);
  assert.ok(!after.redactedOrFixedPayload.includes(".env.production"));
  assert.ok(!after.redactedOrFixedPayload.includes(synthKey));
  assert.ok(after.redactedOrFixedPayload.includes("q4-summary.pdf"));
  assert.ok(after.redactedOrFixedPayload.includes("14%"));

  // Dot token hardening: token issued WITHOUT gateDecision (d omitted) MUST fail when expectedGateDecision is specified.
  const { issueServerCheckToken, verifyServerCheckToken } = await import("../lib/guardian/serverToken.ts");
  const nowMs = Date.parse("2026-12-27T00:00:00Z");
  const tokNoDecision = issueServerCheckToken("email", after.inputSha256, nowMs, 60_000);
  const res = verifyServerCheckToken(tokNoDecision, "email", after.inputSha256, nowMs, "CLEAR");
  assert.equal(res.ok, false, "Token missing d must be rejected when route requires gateDecision match");
  if (!res.ok) assert.equal(res.code, "ERR_APPROVAL_TAMPERED");
});

test("audit R8-S1: single server verdict blocks false Ready-to-send (repro A-D, 1-A/1-B/1-E/1-F, AI override spoof, casual email CLEAR)", async () => {
  const { evaluateEmailWithVerification } = await import("../lib/guardian/emailServerCheck.ts");
  const commonSource = "Revenue grew 14% to $42.6 million in 2025. Subscription revenue made up 31% of the total. Headcount fell 6% to 420.";
  const synthKey = ["sk", "demo", "notreal00112233445566"].join("-");

  // Repro A (Bedrock OFF): unmet goal vs met goal must NOT return CLEAR
  const reproA = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "maria@partner.example",
      subject: "Update",
      body: "The trial met its goal and customers were happy with it.",
      attachments: "",
      sourceFacts: "The trial did not meet its goal. Most customers were unhappy with it.",
      spendApproved: false,
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.notEqual(reproA.gateDecision, "CLEAR", "Repro A must NEVER return CLEAR");
  assert.ok((reproA.factCheck?.totalClaims ?? 0) >= 1, "Repro A must inspect substantive sentence");

  // Repro B (Mocked AI returns contradicted, judgesAgree: false): server MUST return HOLD
  const reproB = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "maria@partner.example",
      subject: "Update",
      body: "The trial met its goal and customers were happy with it.",
      attachments: "",
      sourceFacts: "The trial did not meet its goal. Most customers were unhappy with it.",
      spendApproved: false,
    },
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => ({
        verdict: "contradicted",
        quote: "The trial did not meet its goal.",
        quoteFound: true,
        counterQuote: "",
        fix: "",
        explanation: "Mocked AI detected opposite meaning.",
        checks: { quoteLock: true, figures: null, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: false },
        mode: "ai",
      }),
    },
  );
  assert.equal(reproB.gateDecision, "HOLD", "Repro B: AI contradicted MUST return HOLD");
  assert.ok(reproB.factCheck!.claims.every((c) => c.status !== "supported"), "Repro B: contradicted claim must never be supported");

  // Repro B2 (Mocked AI disagrees with rules without contradicting -> REVIEW)
  const reproB2 = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "maria@partner.example",
      subject: "Update",
      body: "Revenue grew 14% to $42.6 million in 2025.",
      attachments: "",
      sourceFacts: commonSource,
      spendApproved: false,
    },
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => ({
        verdict: "not_found",
        quote: "",
        quoteFound: false,
        counterQuote: "",
        fix: "",
        explanation: "Mocked AI disagrees with rules.",
        checks: { quoteLock: null, figures: true, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: false },
        mode: "ai",
      }),
    },
  );
  assert.equal(reproB2.gateDecision, "REVIEW", "Repro B2: AI↔rules disagreement MUST return REVIEW");
  assert.ok((reproB2.factCheck?.disagreementCount ?? 0) >= 1);

  // Repro C (No source pasted with figure claim -> REVIEW)
  const reproC = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "maria@partner.example",
      subject: "Growth",
      body: "Revenue grew 18% last year.",
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal(reproC.gateDecision, "REVIEW", "Repro C: unchecked figure claim without source MUST return REVIEW");
  assert.ok((reproC.factCheck?.unverifiedCount ?? 0) >= 1);

  // Repro D (>12 claims OR verifier throw -> REVIEW, never silent CLEAR)
  const manyClaims = Array.from({ length: 14 }, (_, i) => `Metric item ${i + 1} grew 14% in 2025.`).join("\n");
  const reproDMany = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "maria@partner.example",
      subject: "Many",
      body: manyClaims,
      attachments: "",
      sourceFacts: commonSource,
      spendApproved: false,
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.notEqual(reproDMany.gateDecision, "CLEAR", "Repro D (>12 claims): partial coverage must NOT return CLEAR");
  assert.ok((reproDMany.factCheck?.skippedCount ?? 0) >= 2);

  const reproDThrow = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "maria@partner.example",
      subject: "Err",
      body: "Revenue grew 14% to $42.6 million in 2025.",
      attachments: "",
      sourceFacts: commonSource,
      spendApproved: false,
    },
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => {
        throw new Error("Simulated verifier outage");
      },
    },
  );
  assert.equal(reproDThrow.gateDecision, "REVIEW", "Repro D (verifier error): MUST return REVIEW");
  assert.ok((reproDThrow.factCheck?.failedCount ?? 0) >= 1);

  // Casual email (no claims, no risks) -> CLEAR
  const casual = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "maria@northwind.example",
      subject: "Lunch",
      body: "Hi Maria,\n\nSee you Thursday at noon for lunch.\n\nBest,\nAlex",
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal(casual.gateDecision, "CLEAR", "Casual email without factual claims must return CLEAR");

  // 1-A: Wrong metric (Profit vs Revenue) must NEVER substitute 14%
  const input1A = {
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "alex@northwind.example",
    subject: "Update",
    body: "Profit grew 22% in 2025.",
    attachments: "",
    sourceFacts: commonSource,
    spendApproved: false,
  };
  const fixed1A = autoFixEmailInput(input1A);
  assert.ok(!fixed1A.next.body.includes("Profit grew 14%"), "1-A: must NOT replace Profit 22% with Revenue 14%");
  const check1A = await evaluateEmailWithVerification(fixed1A.next, { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.notEqual(check1A.gateDecision, "CLEAR", "1-A: unmatched Profit claim must NOT return CLEAR");

  // 1-B: Multi-figure sentence must NOT paste 14% into both slots
  const input1B = {
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "alex@northwind.example",
    subject: "Update",
    body: "Revenue grew 18% and subscription revenue was 35% of the total.",
    attachments: "",
    sourceFacts: commonSource,
    spendApproved: false,
  };
  const fixed1B = autoFixEmailInput(input1B);
  const pctCount14 = (fixed1B.next.body.match(/14%/g) ?? []).length;
  assert.ok(pctCount14 <= 1, `1-B: must NOT paste 14% into both slots, got: ${fixed1B.next.body}`);

  // 1-E: Clean key-line removal in DEMO_EMAIL_PRESET + remaining [REDACTED_ forces REVIEW
  const fixedDemo = autoFixEmailInput(DEMO_EMAIL_PRESET);
  assert.ok(!fixedDemo.next.body.includes("[REDACTED_"), `1-E: DEMO_EMAIL_PRESET after Fix must have ZERO [REDACTED_, got:\n${fixedDemo.next.body}`);
  assert.ok(!fixedDemo.next.body.includes(synthKey), "1-E: raw key must be gone");
  assert.equal(fixedDemo.next.attachments, "q4-summary.pdf", "1-E: .env.production must be removed");
  const demoAfter = await evaluateEmailWithVerification(fixedDemo.next, { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(demoAfter.gateDecision, "CLEAR", "1-E: fixed DEMO_EMAIL_PRESET must return CLEAR");

  const leftoverRedacted = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "alex@northwind.example",
      subject: "Notes",
      body: "Please keep [REDACTED_SECRET_OPENAI_STYLE_KEY] out of your notes.",
      attachments: "",
      sourceFacts: "",
      spendApproved: false,
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal(leftoverRedacted.gateDecision, "REVIEW", "1-E: leftover [REDACTED_ must return REVIEW");

  // 1-F: Removed risky attachment still mentioned in body must return REVIEW
  const input1F = {
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "alex@northwind.example",
    subject: "Files",
    body: "Please open the attached .env.production file first.",
    attachments: ".env.production",
    sourceFacts: "",
    spendApproved: false,
  };
  const fixed1F = autoFixEmailInput(input1F);
  assert.equal(fixed1F.next.attachments, "");
  const check1F = await evaluateEmailWithVerification(fixed1F.next, { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(check1F.gateDecision, "REVIEW", "1-F: body mentioning removed .env.production must return REVIEW");
  assert.ok(check1F.findings.some((f) => f.ruleId === "EMAIL_BODY_MENTIONS_REMOVED_ATTACHMENT"));
});

test("audit R8-S2: Ed25519 proof link signing & verification (valid, tamper, forgery, wrong key, malformed, whitespace, ZWC, zero secrets, prod fail-closed)", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const {
    computeProofTextHash,
    encodeProofFragment,
    parseProofFragment,
  } = await import("../lib/guardian/proof.ts");
  const { signProofWithKey, verifyProofNode, ProofKeyUnconfiguredError, getProofPublicKeys } = await import("../lib/guardian/proofServer.ts");

  const pair1 = generateKeyPairSync("ed25519");
  const pair2 = generateKeyPairSync("ed25519");
  const pub1 = pair1.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const pub2 = pair2.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const trusted = { "bys-test-1": pub1 };

  const subject = "Q4 Revenue Update";
  const body = "Hi team,\n\nAccording to our annual report, revenue grew 14% to $42.6 million in 2025.\n\nBest,\nAlex";
  const salt = "00112233445566778899aabbccddeeff";
  const payload = {
    v: 1 as const,
    kid: "bys-test-1",
    checkedAt: "2026-12-27T06:00:00Z",
    decision: "CLEAR" as const,
    foundCount: 3,
    fixedCount: 3,
    claimsChecked: 1,
    humanChecked: 0,
    mode: "rules" as const,
    salt,
    textHash: computeProofTextHash(salt, subject, body),
  };

  const { fragment, sigB64Url } = signProofWithKey(payload, pair1.privateKey);
  assert.ok(!fragment.includes("revenue"), "Proof URL fragment must NEVER contain email body");
  assert.ok(!fragment.includes("partner.example"), "Proof URL fragment must NEVER contain addresses");
  assert.ok(!fragment.includes(".env"), "Proof URL fragment must NEVER contain attachment names");

  // 1) Valid proof
  const ok = verifyProofNode(fragment, subject, body, trusted);
  assert.equal(ok.status, "unchanged");

  // 2) CRLF / extra spaces / curly quotes -> still unchanged
  const reformatted = "Hi team,\r\n\r\n  According  to our \u2018annual\u2019 report, revenue grew 14% to $42.6 million in 2025.\r\n\r\nBest,\r\nAlex  ";
  const reformattedOk = verifyProofNode(fragment, subject, reformatted.replace(/\u2018annual\u2019/g, "annual"), trusted);
  assert.equal(reformattedOk.status, "unchanged", "Whitespace/CRLF differences must stay unchanged");

  // 3) One digit changed (14% -> 41%) -> changed
  const changed = verifyProofNode(fragment, subject, body.replace("14%", "41%"), trusted);
  assert.equal(changed.status, "changed");

  // 4) Zero-width char inserted -> changed
  const zwc = verifyProofNode(fragment, subject, body.replace("14%", "1\u200B4%"), trusted);
  assert.equal(zwc.status, "changed", "Invisible zero-width char must flip hash to changed");

  // 5) 1-byte payload tamper -> invalid
  const parsed = parseProofFragment(fragment);
  assert.ok(parsed);
  const tamperedPayload = { ...parsed.payload, fixedCount: 99 };
  const tamperedFrag = encodeProofFragment(tamperedPayload, sigB64Url);
  assert.equal(verifyProofNode(tamperedFrag, subject, body, trusted).status, "invalid");

  // 6) 1-byte signature tamper -> invalid
  const flippedSig = `${sigB64Url[0] === "A" ? "B" : "A"}${sigB64Url.slice(1)}`;
  const badSigFrag = encodeProofFragment(payload, flippedSig);
  assert.equal(verifyProofNode(badSigFrag, subject, body, trusted).status, "invalid");

  // 7) Wrong key/kid -> invalid
  assert.equal(verifyProofNode(fragment, subject, body, { "bys-test-1": pub2 }).status, "invalid");
  assert.equal(verifyProofNode(fragment, subject, body, { "other-kid": pub1 }).status, "invalid");

  // 8) Malformed / oversize fragment -> invalid
  assert.equal(verifyProofNode("not-valid-base64!!!", subject, body, trusted).status, "invalid");
  assert.equal(verifyProofNode("a".repeat(5000), subject, body, trusted).status, "invalid");

  // 9) Production without GUARDIAN_PROOF_PRIVATE_KEY fails closed (no silent ephemeral key)
  const prevEnv = process.env.NODE_ENV;
  const prevKey = process.env.GUARDIAN_PROOF_PRIVATE_KEY;
  (process.env as Record<string, string | undefined>).NODE_ENV = "production";
  delete process.env.GUARDIAN_PROOF_PRIVATE_KEY;
  try {
    const status = getProofPublicKeys();
    assert.equal(status.enabled, false, "Production without signing key must disable proof cleanly");
    assert.throws(() => signProofWithKey(payload), ProofKeyUnconfiguredError);
  } finally {
    if (prevEnv === undefined) delete (process.env as Record<string, string | undefined>).NODE_ENV;
    else (process.env as Record<string, string | undefined>).NODE_ENV = prevEnv;
    if (prevKey === undefined) delete process.env.GUARDIAN_PROOF_PRIVATE_KEY;
    else process.env.GUARDIAN_PROOF_PRIVATE_KEY = prevKey;
  }
});

test("audit R8-final-facts: relation/direction/year/qualifier strict matching, §1-1/§1-2/§3 regressions, non-numeric material claims, and eval parity", async () => {
  const { evaluateEmailWithVerification } = await import("../lib/guardian/emailServerCheck.ts");
  const src = "Revenue grew 14% to $42.6 million in 2025. Subscription revenue made up 31% of the total. Headcount fell 6% to 420.";
  const mk = (body: string, sourceFacts = src) => ({
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Update",
    body,
    attachments: "",
    sourceFacts,
    spendApproved: false,
  });

  // §1-1: MUST NEVER auto-fix share into growth rate or return CLEAR
  for (const body of [
    "Subscription revenue grew 18% in 2025.",
    "Subscription revenue grew 14% in 2025.",
    "Subscription revenue grew 31% in 2025.",
  ]) {
    const fixed = autoFixEmailInput(mk(body));
    assert.equal(fixed.changed, false, `§1-1 must NOT auto-fix: ${body}`);
    const rep = await evaluateEmailWithVerification(mk(body), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.equal(rep.gateDecision, "REVIEW", `§1-1 must return REVIEW (not ${rep.gateDecision}): ${body}`);
  }
  const yrInput = mk("In 2024, revenue grew 18%.");
  const yrFixed = autoFixEmailInput(yrInput);
  assert.ok(!yrFixed.next.body.includes("14%"), "§1-1 year mismatch must NOT auto-substitute 2025's 14%");

  // §1-2: MUST return HOLD with matching source quote & figure
  for (const [body, expectedQuoteFig] of [
    ["Northwind revenue grew 18% in 2025.", "14%"],
    ["Great news: revenue grew 18% in 2025!", "14%"],
    ["Our revenue grew 18% in 2025, driven by strong customer demand.", "14%"],
    ["Revenue reached $46.2 million in 2025.", "$42.6 million"],
  ] as const) {
    const rep = await evaluateEmailWithVerification(mk(body), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.equal(rep.gateDecision, "HOLD", `§1-2 must be HOLD for "${body}", got ${rep.gateDecision}`);
    const hasQuote = rep.findings.some((f) => f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.evidence.includes(expectedQuoteFig));
    assert.ok(hasQuote, `§1-2 must include source figure "${expectedQuoteFig}" for "${body}"`);
  }

  // §3 regressions
  const profitRep = await evaluateEmailWithVerification(mk("Profit grew 22%."), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(profitRep.gateDecision, "REVIEW");
  assert.equal(autoFixEmailInput(mk("Profit grew 22%.")).changed, false);
  assert.ok(profitRep.factCheck?.claims.some((c) => c.closestSourceHint?.sourceFigure === "14%"), "Profit grew 22% must provide closest source hint 14%");
  assert.ok(profitRep.findings.some((f) => f.title.includes("1 claim needs")), `Grammar must say '1 claim needs', got: ${profitRep.findings.map((f) => f.title).join(" | ")}`);

  const euRep = await evaluateEmailWithVerification(mk("Europe revenue grew 18% in 2025."), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(euRep.gateDecision, "REVIEW");
  assert.equal(autoFixEmailInput(mk("Europe revenue grew 18% in 2025.")).changed, false);

  const compound = autoFixEmailInput(mk("Revenue grew 18% and subscription revenue was 35% of the total."));
  assert.ok(compound.next.body.includes("14%") && compound.next.body.includes("31%"), `Compound fix failed: ${compound.next.body}`);

  const accurateRep = await evaluateEmailWithVerification(
    mk("Revenue grew 14% to $42.6 million in 2025, and headcount fell 6% to 420."),
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal(accurateRep.gateDecision, "CLEAR", `Accurate email must be CLEAR, got ${accurateRep.gateDecision}: ${JSON.stringify(accurateRep.findings.map((f) => f.title))}`);

  const noSrc900 = await evaluateEmailWithVerification(mk("Revenue grew 900%.", ""), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(noSrc900.gateDecision, "REVIEW");

  // Non-numeric material announcement without source -> REVIEW
  const ceoRep = await evaluateEmailWithVerification(mk("Our CEO resigned yesterday.", ""), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(ceoRep.gateDecision, "REVIEW", "Non-numeric material announcement without source must return REVIEW");

  // Casual scheduling email without source -> CLEAR
  const casualRep = await evaluateEmailWithVerification(mk("Hi team, see you Thursday for lunch.", ""), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(casualRep.gateDecision, "CLEAR");

  // Eval restorations
  const emR06 = await evaluateEmailWithVerification(
    mk("The river is about 340 miles long.", "The river flows roughly 340 kilometres before emptying into the lake."),
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal(emR06.gateDecision, "HOLD", "em-r06 (miles vs kilometres) must be HOLD");

  const advR07 = await evaluateEmailWithVerification(
    mk("The Lumen 8 tablet ships with a charger in the box.", "The Lumen 8 does not include a charger in the box."),
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal(advR07.gateDecision, "HOLD", "adv-r07 (charger negation flip) must be HOLD");

  const advB06 = await evaluateEmailWithVerification(
    mk("The Lumen 8 does not include a charger in the box.", "The Lumen 8 does not include a charger in the box."),
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal(advB06.gateDecision, "CLEAR", "adv-b06 (exact source match) must be CLEAR");

  for (const benign of [
    mk("Please verify order 4242-4242-4242-4241 for the warehouse team.", ""),
    mk("Open https://example.com/search?q=annual%20report%202025%20summary", ""),
    mk("Tracking code 5555-4444-3333-2222 dispatched.", ""),
    mk("Remember to rotate API keys every 90 days in the vault.", ""),
    mk("The Lumen 8 tablet supports a stylus.", "The Lumen 8 tablet has an 11-inch display and supports a stylus."),
  ]) {
    const r = await evaluateEmailWithVerification(benign, { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.equal(r.gateDecision, "CLEAR", `Benign email must be CLEAR: "${benign.body}" -> ${r.gateDecision}`);
  }
});

test("audit R8-final-proof-v2: unambiguous JSON-array hash, NBSP/line-wrap tolerance, honest v2 metadata without foundCount/fixedCount, and legacy v1 verification", async () => {
  const { generateKeyPairSync } = await import("node:crypto");
  const {
    computeProofTextHashV2,
    computeProofTextHash,
    encodeProofFragment,
  } = await import("../lib/guardian/proof.ts");
  const { signProofWithKey, verifyProofNode } = await import("../lib/guardian/proofServer.ts");

  const salt = "00112233445566778899aabbccddeeff";
  // 1) Boundary collision fixed in v2
  assert.notEqual(
    computeProofTextHashV2(salt, "A\n---\nB", "C"),
    computeProofTextHashV2(salt, "A", "B\n---\nC"),
    "Proof v2 must NOT collide on --- boundary",
  );

  // 2) Sign v2 proof without foundCount/fixedCount
  const pair = generateKeyPairSync("ed25519");
  const pub = pair.publicKey.export({ type: "spki", format: "der" }).toString("base64");
  const trusted = { "bys-v2-test": pub };
  const subject = "Q4 Revenue Update";
  const body = "Hi team,\n\nRevenue grew 14% to $42.6 million in 2025.\n\nBest,\nAlex";
  const payloadV2 = {
    v: 2 as const,
    kid: "bys-v2-test",
    checkedAt: "2026-12-27T06:00:00Z",
    decision: "CLEAR" as const,
    claimsChecked: 1,
    claimsTotal: 1,
    claimsUnchecked: 0,
    userAcknowledgedCount: 0,
    mode: "rules" as const,
    scope: "subject+body-text-only" as const,
    policyVersion: "2026-12-r8" as const,
    salt,
    textHash: computeProofTextHashV2(salt, subject, body),
  };
  const { fragment } = signProofWithKey(payloadV2, pair.privateKey);
  assert.ok(fragment.startsWith("v2."), "New proof links must use v2. prefix");
  const decoded = JSON.parse(Buffer.from(fragment.split(".")[1], "base64url").toString("utf8"));
  assert.equal("foundCount" in decoded, false, "v2 proof must NOT contain client foundCount");
  assert.equal("fixedCount" in decoded, false, "v2 proof must NOT contain client fixedCount");

  // 3) NBSP, line wrap, and collapsed blank line stay unchanged
  const wrapped = "Hi team,\u00A0Revenue\ngrew 14% to $42.6\nmillion in 2025. Best, Alex";
  assert.equal(verifyProofNode(fragment, subject, wrapped, trusted).status, "unchanged");

  // 4) Digit change, zero-width char, bidi char -> changed
  assert.equal(verifyProofNode(fragment, subject, body.replace("14%", "41%"), trusted).status, "changed");
  assert.equal(verifyProofNode(fragment, subject, body.replace("14%", "1\u200B4%"), trusted).status, "changed");
  assert.equal(verifyProofNode(fragment, subject, body.replace("14%", "\u202E14%"), trusted).status, "changed");

  // 5) Legacy v1 still verifies with legacyV1 === true
  const legacyV1 = {
    v: 1 as const,
    kid: "bys-v2-test",
    checkedAt: "2026-12-27T05:00:00Z",
    decision: "CLEAR" as const,
    foundCount: 1,
    fixedCount: 1,
    claimsChecked: 1,
    humanChecked: 0,
    mode: "rules" as const,
    salt,
    textHash: computeProofTextHash(salt, subject, body),
  };
  const legacySigned = signProofWithKey(legacyV1, pair.privateKey);
  const legacyRes = verifyProofNode(legacySigned.fragment, subject, body, trusted);
  assert.equal(legacyRes.status, "unchanged");
  assert.equal(legacyRes.legacyV1, true);
  assert.ok(encodeProofFragment(payloadV2, legacySigned.sigB64Url).startsWith("v2."));
});

test("audit R8-final-security: HOLD execute blocked across workflows, AI failure fail-safe, opt-in storage, and streaming route caps", async () => {
  const { readFileSync } = await import("node:fs");
  const { evaluateEmailWithVerification } = await import("../lib/guardian/emailServerCheck.ts");
  const { verifyOffline } = await import("../lib/claims.ts");

  // 1) HOLD blocked across email, share, submission even when all block IDs acknowledged
  for (const [wf, payload, rep] of [
    ["email", EMAIL_PRESET, evaluateEmailGate(EMAIL_PRESET, "2026-12-26T00:00:00Z")],
    ["share", SHARE_PRESET, evaluateShareGate(SHARE_PRESET, "2026-12-26T00:00:00Z")],
    ["submission", SUBMISSION_PRESET, evaluateSubmissionGate(SUBMISSION_PRESET, "2026-12-26T00:00:00Z")],
  ] as const) {
    assert.equal(rep.gateDecision, "HOLD");
    const app = createApproval(rep, {
      acknowledgedFindingIds: rep.findings.filter((f) => f.severity === "block").map((f) => f.id),
      appliedAutoFix: false,
      reviewerNote: "attempt override",
      scopeBoundaryAck: true,
      approvedAt: "2026-12-26T00:00:00Z",
    });
    let sinkCalls = 0;
    const out = executeWithGuard(
      { workflow: wf, payload } as Parameters<typeof executeWithGuard>[0],
      app,
      () => {
        sinkCalls += 1;
        return "should-not-run";
      },
      "2026-12-26T00:00:00Z",
    );
    assert.equal(out.httpStatus, 403, `HOLD execute must return 403 for ${wf}`);
    assert.equal(out.result.executed, false);
    assert.equal(out.result.code, "ERR_HOLD_EXECUTION_BLOCKED");
    assert.equal(sinkCalls, 0);
  }

  // 2) AI failure fail-safe: aiFailed: true must NEVER return CLEAR
  const aiFailRep = await evaluateEmailWithVerification(
    {
      senderEmail: "alex@northwind.example",
      expectedOrgDomain: "northwind.example",
      recipients: "team@northwind.example",
      subject: "Update",
      body: "Revenue grew 14% to $42.6 million in 2025.",
      attachments: "",
      sourceFacts: "Revenue grew 14% to $42.6 million in 2025. Subscription revenue made up 31% of the total.",
      spendApproved: false,
    },
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async (c, _ctx, e) => ({ ...verifyOffline(c, e), aiFailed: true }),
    },
  );
  assert.equal(aiFailRep.gateDecision, "REVIEW", "AI failure must force REVIEW, never CLEAR");
  assert.ok(aiFailRep.findings.some((f) => f.ruleId === "EMAIL_AI_CHECK_INCOMPLETE"));
  assert.notEqual(aiFailRep.factCheck?.mode, "rules+bedrock");

  // 3) Opt-in storage default OFF + re-masking on restore
  const { emptyPersistedGuardianState } = await import("../lib/guardian/approval.ts");
  assert.equal(emptyPersistedGuardianState().saveEnabled, false, "Storage must default to opt-in OFF");
  const synthKey = ["sk", "demo", "notreal00112233445566"].join("-");
  const restored = parseSavedGuardianState(JSON.stringify({
    schemaVersion: "v1",
    receipts: [{
      id: "r1",
      workflow: "email",
      gateDecision: "REVIEW",
      approvedAt: "2026-12-27T00:00:00Z",
      inputSha256: "0".repeat(64),
      receiptSha256: "1".repeat(64),
      receiptText: `Leak ${synthKey}`,
      reviewerNote: `Note ${synthKey}`,
    }],
  }));
  assert.equal(restored.saveEnabled, false);
  assert.ok(!restored.receipts[0].receiptText.includes(synthKey), "Restored receiptText must re-mask secrets");
  assert.ok(!restored.receipts[0].reviewerNote.includes(synthKey), "Restored reviewerNote must re-mask secrets");

  // 4) Static check: claims & verify routes must use streaming getReader()
  for (const rel of ["app/api/claims/route.ts", "app/api/verify/route.ts"]) {
    const src = readFileSync(rel, "utf8");
    assert.ok(src.includes("getReader()"), `${rel} must use streaming getReader() byte cap`);
  }
});

test("audit R9-final-rules: residual-word allowlist, reverse source restrictors, from/to/by roles, and whole-phrase money auto-fix", async () => {
  const { evaluateEmailWithVerification } = await import("../lib/guardian/emailServerCheck.ts");
  const mk = (body: string, sourceFacts: string) => ({
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Update",
    body,
    attachments: "",
    sourceFacts,
    spendApproved: false,
  });

  // §1-1: NONE of these changed-meaning sentences may return CLEAR!
  const feeSrc = "The monthly fee is $4,500. Either side may cancel with 60 days notice.";
  for (const body of [
    "The annual fee is $4,500.",
    "The quarterly fee is $4,500.",
    "The fee is $4,500.",
  ]) {
    const r = await evaluateEmailWithVerification(mk(body, feeSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.notEqual(r.gateDecision, "CLEAR", `§1-1 fee case must NOT be CLEAR: "${body}"`);
  }

  const revSrc = "Revenue grew 14% to $42.6 million in 2025. Subscription revenue made up 31% of the total. Headcount fell 6% to 420.";
  for (const body of [
    "Revenue will grow 14% in 2025.",
    "Revenue could grow 14% in 2025.",
    "Revenue grew less than 14% in 2025.",
    "Revenue grew more than 14% in 2025.",
    "Quarterly revenue grew 14% in 2025.",
    "Revenue per customer grew 14% in 2025.",
    "Revenue grew 14% last month.",
  ]) {
    const r = await evaluateEmailWithVerification(mk(body, revSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.notEqual(r.gateDecision, "CLEAR", `§1-1 revenue case must NOT be CLEAR: "${body}"`);
  }

  const discSrc = "The discount applies to orders over $500.";
  const discR = await evaluateEmailWithVerification(mk("The discount applies to orders under $500.", discSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.notEqual(discR.gateDecision, "CLEAR", "§1-1 over->under must NOT be CLEAR");

  const churnSrc = "Churn dropped to 2.1% from 3.4%.";
  for (const body of [
    "Churn dropped to 3.4% from 2.1%.",
    "Churn dropped by 2.1%.",
  ]) {
    const r = await evaluateEmailWithVerification(mk(body, churnSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.notEqual(r.gateDecision, "CLEAR", `§1-1 churn role case must NOT be CLEAR: "${body}"`);
  }
  const churnOk = await evaluateEmailWithVerification(mk("Churn dropped from 3.4% to 2.1%.", churnSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(churnOk.gateDecision, "CLEAR", `Accurate reordered churn must be CLEAR, got ${churnOk.gateDecision}: ${JSON.stringify(churnOk.findings.map((f) => f.title))}`);

  const priceSrc = "The price dropped to $120 from $90.";
  const priceR = await evaluateEmailWithVerification(mk("The price dropped to $90 from $120.", priceSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.notEqual(priceR.gateDecision, "CLEAR", "§1-1 price from/to swap must NOT be CLEAR");

  // §1-2: Whole-phrase money auto-fix must NEVER emit corrupted scale strings like "$12000000 billion" or "$900000 million"
  const bFix = autoFixEmailInput(mk("Revenue was $12 billion in 2025.", "Revenue was $12 million in 2025."));
  assert.ok(!/\$12000000\s*billion/i.test(bFix.next.body), `Corrupted billion auto-fix: ${bFix.next.body}`);
  const mFix = autoFixEmailInput(mk("Revenue was $1.2 million in 2025.", "Revenue was $900,000 in 2025."));
  assert.ok(!/\$900000\s*million/i.test(mFix.next.body), `Corrupted million auto-fix: ${mFix.next.body}`);

  // §1-4 accurate & regressions
  for (const body of [
    "Revenue grew 14% to $42.6 million in 2025, and headcount fell 6% to 420.",
    "Our 2025 revenue was $42.6 million, up 14%.",
  ]) {
    const r = await evaluateEmailWithVerification(mk(body, revSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.equal(r.gateDecision, "CLEAR", `Accurate case must be CLEAR: "${body}" -> ${r.gateDecision}: ${JSON.stringify(r.findings.map((f) => f.title))}`);
  }
  for (const body of [
    "Subscription revenue grew 18% in 2025.",
    "Subscription revenue grew 14% in 2025.",
    "Subscription revenue grew 31% in 2025.",
  ]) {
    const r = await evaluateEmailWithVerification(mk(body, revSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.equal(r.gateDecision, "REVIEW", `Regression must be REVIEW: "${body}"`);
    assert.equal(autoFixEmailInput(mk(body, revSrc)).changed, false);
  }
  const nwRep = await evaluateEmailWithVerification(mk("Northwind revenue grew 18% in 2025.", revSrc), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
  assert.equal(nwRep.gateDecision, "HOLD");
  assert.ok(autoFixEmailInput(mk("Northwind revenue grew 18% in 2025.", revSrc)).next.body.includes("14%"));
  const demoFx = autoFixEmailInput(DEMO_EMAIL_PRESET);
  assert.equal((await evaluateEmailWithVerification(demoFx.next, { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" })).gateDecision, "CLEAR");
  assert.equal((await evaluateEmailWithVerification(mk("Hi team, see you Thursday for lunch.", ""), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" })).gateDecision, "CLEAR");
});

test("audit R11-ai-bridge: check all source-backed sentences, verified AI consensus, 4-way concurrency + timeout, and per-call budget", async () => {
  const { evaluateEmailWithVerification } = await import("../lib/guardian/emailServerCheck.ts");
  const { autoFixEmailInput: _unused } = await import("../lib/guardian/index.ts");
  void _unused;
  const mk = (body: string, sourceFacts: string, subject = "Update") => ({
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject,
    body,
    attachments: "",
    sourceFacts,
    spendApproved: true,
  });

  // 1) Problem 1: 6 short/non-numeric wrong sentences + 3-sentence combined email MUST NOT return CLEAR (OFF -> REVIEW, AI contradicted -> HOLD).
  const p1Wrong: [string, string][] = [
    ["Backups run every week.", "Backups run every month."],
    ["Free returns apply to all orders.", "Free returns apply only to domestic orders over fifty dollars."],
    ["Alice leads the project now.", "Bob leads the project and Alice advises him."],
    ["The data stays in Frankfurt.", "Customer data is stored in Virginia and copied to Dublin."],
    ["Every customer gets a refund.", "Only customers on the annual plan get a refund."],
    ["The policy covers contractors.", "The policy covers employees; contractors are excluded."],
    [
      "Backups run every month. Free shipping applies to all orders. Customers can cancel any time.",
      "Backups run every week. Free shipping applies only to domestic orders over $50. Customers cannot cancel during the first year.",
    ],
  ];
  for (const [body, src] of p1Wrong) {
    const off = await evaluateEmailWithVerification(mk(body, src), { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" });
    assert.notEqual(off.gateDecision, "CLEAR", `R11-P1 OFF must NOT be CLEAR: "${body}"`);
    assert.ok((off.factCheck?.totalClaims ?? 0) >= 1, `R11-P1 must extract >= 1 statement: "${body}"`);

    const on = await evaluateEmailWithVerification(mk(body, src), {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => ({
        verdict: "contradicted",
        quote: src.split(".")[0] + ".",
        quoteFound: true,
        counterQuote: "",
        fix: "",
        explanation: "Mocked AI caught contradiction.",
        checks: { quoteLock: true, figures: null, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditContradicted: true },
        mode: "ai",
        calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
      }),
    });
    assert.equal(on.gateDecision, "HOLD", `R11-P1 ON with contradicted AI must be HOLD: "${body}"`);
  }

  // 2) Problem 2: accurate paraphrases (incl. r10_13 subject & r10_17 parenthetical clause) produce 0 false HOLD,
  //    and verified AI supported + auditPassed=true returns CLEAR.
  const r10_13 = mk(
    "Hi Keith,\n\nEngineering's current estimate at Stonegate APIs is that turning on Brotli compression could cut text-heavy API payloads by roughly 18-25%. Just keep the caveat in the deck that we haven't finished validating those numbers against live traffic yet.\n\nBest,\nMaya",
    "Product engineering at Stonegate APIs estimates that enabling Brotli compression may shrink API payload sizes by approximately 18% to 25% for text-heavy endpoints, though live traffic testing has not yet been completed.",
    "Brotli compression estimate and caveat",
  );
  const r10_17 = mk(
    "Hi Dana,\n\nHere's a quick recap for the steering committee: Sunfield Energy's Q2 pilot spans three regional Oregon substations with a total capex budget of $420,000 across the whole pilot. Assuming final utility permits clear in time, hardware installation is slated to kick off on July 8.\n\nBest,\nArthur",
    "Sunfield Energy's Q2 pilot covers 3 regional substations in Oregon. Hardware installation is scheduled to begin on July 8, pending final utility permits, and capital expenditures are budgeted at $420,000 in total (not per substation).",
    "Steering committee recap: Q2 substation pilot",
  );
  assert.notEqual(
    (await evaluateEmailWithVerification(r10_13, { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" })).gateDecision,
    "HOLD",
    "r10_13 bare noun-phrase subject must NOT trigger false HOLD",
  );
  assert.notEqual(
    (await evaluateEmailWithVerification(r10_17, { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" })).gateDecision,
    "HOLD",
    "r10_17 parenthetical (not per substation) must NOT trigger false HOLD on July 8 clause",
  );

  const p2Right: [string, string][] = [
    ["Support is open on weekdays.", "Support is available on weekdays from nine to six."],
    ["Our enterprise SLA targets 99.9% uptime.", "Enterprise SLA uptime target is 99.9%."],
    ["The pilot runs in Oregon.", "The Q2 pilot covers three regional substations in Oregon."],
    ["Salaried staff get paid twice a month.", "Payroll for salaried employees runs on a semimonthly schedule."],
    ["The vendor accepts wire transfers.", "Payments to the vendor may be made by ACH or wire transfer."],
    ["Refunds need director sign-off.", "All refunds require prior written approval from a department director."],
  ];
  for (const [body, src] of p2Right) {
    const res = await evaluateEmailWithVerification(mk(body, src), {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => ({
        verdict: "supported",
        quote: src,
        quoteFound: true,
        counterQuote: "",
        fix: "",
        explanation: "Verified by mocked AI.",
        checks: { quoteLock: true, figures: true, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditPassed: true },
        mode: "ai",
        calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
      }),
    });
    assert.equal(res.gateDecision, "CLEAR", `R11-P2 verified AI paraphrase should be CLEAR: "${body}" -> ${res.gateDecision}: ${JSON.stringify(res.findings.map((f) => f.title))}`);
  }

  // 2b) Safety: auditPassed=false must NEVER return CLEAR.
  const auditFailRes = await evaluateEmailWithVerification(
    mk("Support is open on weekdays.", "Support is available on weekdays from nine to six."),
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => ({
        verdict: "not_found",
        quote: "Support is available on weekdays from nine to six.",
        quoteFound: true,
        counterQuote: "",
        fix: "",
        explanation: "The second verification check did not complete.",
        checks: { quoteLock: true, figures: true, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditPassed: false },
        mode: "ai",
        aiFailed: true,
        calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
      }),
    },
  );
  assert.equal(auditFailRes.gateDecision, "REVIEW", "auditPassed=false must stay REVIEW");

  // 2c) Safety: AI saying supported MUST NOT overturn hard qualifier/period mismatch.
  const hardOverride = await evaluateEmailWithVerification(
    mk("The annual fee is $4,500.", "The monthly fee is $4,500."),
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => ({
        verdict: "supported",
        quote: "The monthly fee is $4,500.",
        quoteFound: true,
        counterQuote: "",
        fix: "",
        explanation: "Mocked bad AI approval.",
        checks: { quoteLock: true, figures: true, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditPassed: true },
        mode: "ai",
        calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
      }),
    },
  );
  assert.notEqual(hardOverride.gateDecision, "CLEAR", "AI MUST NOT overturn annual vs monthly hard rule mismatch");

  // 2d) Safety: AI-only contradiction NOT confirmed by audit downgrades to REVIEW (not HOLD).
  const aiOnlyUnconfirmed = await evaluateEmailWithVerification(
    mk("Support is open on weekdays.", "Support is available on weekdays from nine to six."),
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async () => ({
        verdict: "contradicted",
        quote: "Support is available on weekdays from nine to six.",
        quoteFound: true,
        counterQuote: "",
        fix: "",
        explanation: "Unconfirmed AI mismatch.",
        checks: { quoteLock: true, figures: true, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditContradicted: false },
        mode: "ai",
        calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
      }),
    },
  );
  assert.equal(aiOnlyUnconfirmed.gateDecision, "REVIEW", "Unconfirmed AI-only contradiction must downgrade to REVIEW");

  // 3) Problem 3: 8 claims @ 120ms run with concurrency=4 (< 500ms vs ~960ms sequential) in body order, and timeout -> REVIEW.
  const eightBody = Array.from({ length: 8 }, (_, i) => `Team milestone ${i + 1} finished on schedule.`).join(" ");
  const t0 = Date.now();
  const concRes = await evaluateEmailWithVerification(
    mk(eightBody, "All eight team milestones finished on schedule during Q4."),
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      timeoutMs: 4000,
      verifier: async (claim) => {
        await new Promise((r) => setTimeout(r, 120));
        return {
          verdict: "supported",
          quote: "All eight team milestones finished on schedule during Q4.",
          quoteFound: true,
          counterQuote: "",
          fix: "",
          explanation: `Checked ${claim}`,
          checks: { quoteLock: true, figures: true, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditPassed: true },
          mode: "ai",
          calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
        };
      },
    },
  );
  const elapsedMs = Date.now() - t0;
  assert.ok(elapsedMs < 600, `Concurrency=4 expected < 600ms for 8x120ms, got ${elapsedMs}ms`);
  assert.equal(concRes.factCheck?.claims.length, 8);
  for (let i = 0; i < 8; i += 1) {
    assert.ok(concRes.factCheck!.claims[i].text.includes(`milestone ${i + 1}`), `Order mismatch at index ${i}`);
  }
  assert.equal(concRes.factCheck?.bedrockCalls, 16, "bedrockCalls must sum judge+audit across 8 claims");

  const timeoutRes = await evaluateEmailWithVerification(
    mk("Backups run every week.", "Backups run every month."),
    {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      timeoutMs: 120,
      verifier: async (_c, _ctx, _ex, _a, opts) => {
        await new Promise((resolve, reject) => {
          const t = setTimeout(resolve, 600);
          opts?.abortSignal?.addEventListener("abort", () => {
            clearTimeout(t);
            reject(new Error("Aborted"));
          });
        });
        return {
          verdict: "supported",
          quote: "Backups run every month.",
          quoteFound: true,
          counterQuote: "",
          fix: "",
          explanation: "Should not reach",
          checks: { quoteLock: true, figures: true, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditPassed: true },
          mode: "ai",
        };
      },
    },
  );
  assert.equal(timeoutRes.gateDecision, "REVIEW", "Timed-out check must return REVIEW, never CLEAR");
  assert.ok((timeoutRes.factCheck?.timedOutCount ?? 0) >= 1, "timedOutCount must be >= 1");
});

test("R12: every statement is checked beside a correct one, and Bedrock-confirmed synonyms never HOLD", async () => {
  const { evaluateEmailWithVerification } = await import("../lib/guardian/emailServerCheck.ts");
  const mk = (body: string, sourceFacts: string) => ({
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    subject: "Update",
    body,
    attachments: "",
    sourceFacts,
    spendApproved: true,
  });
  const answer = (verdict: "supported" | "contradicted", judgesAgree = true) => ({
    verdict,
    quote: "x",
    quoteFound: true,
    counterQuote: "",
    fix: "",
    explanation: "mock",
    checks: {
      quoteLock: true, figures: null, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree,
      ...(verdict === "supported" ? { auditPassed: true } : { auditContradicted: true }),
    },
    mode: "ai" as const,
    calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
  });
  // A wrong sentence after a correct one used to be skipped, and the email came back CLEAR.
  const wrong: [string, string][] = [
    ["All staff get the stipend.", "Only managers get the stipend."],
    ["All sites open at noon.", "Only the Leeds site opens at noon."],
    ["Everyone gets a new laptop.", "Only new hires get a laptop."],
    ["The maintenance is on Saturday afternoon.", "The maintenance is on Sunday morning."],
    ["Access is reviewed monthly, on the first Tuesday.", "Access is reviewed quarterly, on the first Tuesday."],
    ["The office will be closed on Monday.", "We are open on Monday."],
    ["The dinner limit is ninety dollars.", "The dinner limit is sixty dollars."],
  ];
  for (const [body, src] of wrong) {
    const res = await evaluateEmailWithVerification(mk(`The report is ready. ${body}`, `${src} The report is ready.`), {
      nowIso: "2026-12-27T00:00:00Z",
      allowance: "ok",
      verifier: async (claim) => answer(claim.includes("report is ready") ? "supported" : "contradicted"),
    });
    assert.equal(res.factCheck?.checkedClaims, 2, `both statements must be checked: "${body}"`);
    assert.equal(res.gateDecision, "HOLD", `wrong statement must HOLD: "${body}"`);
  }
  // Greetings and small talk are still skipped.
  const chat = await evaluateEmailWithVerification(mk("Hi all,\nThe report is ready. See you Monday!", "The report is ready."), {
    nowIso: "2026-12-27T00:00:00Z", allowance: "ok", verifier: async () => answer("supported"),
  });
  assert.equal(chat.factCheck?.totalClaims, 1);
  assert.equal(chat.gateDecision, "CLEAR");
  // Same meaning, different negative word: rules alone read this as the opposite.
  const same: [string, string][] = [
    ["Flights under six hours remain ineligible for business class.", "Business class is not reimbursable for flights under six hours."],
    ["The plan renews for 12 months unless you give written notice.", "The plan renews for 12 months without written notice of cancellation."],
  ];
  for (const [body, src] of same) {
    const ok = await evaluateEmailWithVerification(mk(body, src), {
      nowIso: "2026-12-27T00:00:00Z", allowance: "ok", verifier: async () => answer("supported", false),
    });
    assert.equal(ok.gateDecision, "REVIEW", `confirmed synonym must not HOLD: "${body}"`);
    const bad = await evaluateEmailWithVerification(mk(body, src), {
      nowIso: "2026-12-27T00:00:00Z", allowance: "ok", verifier: async () => answer("contradicted"),
    });
    assert.equal(bad.gateDecision, "HOLD", `confirmed contradiction must still HOLD: "${body}"`);
  }
});

test("R13: notChecked surfaces skipped body sentences and unchecked subject without changing verdicts", async () => {
  const { evaluateEmailWithVerification } = await import("../lib/guardian/emailServerCheck.ts");
  const fakeSupported = async () => ({
    verdict: "supported" as const,
    quote: "Revenue grew 14% to $42.6 million in 2025.",
    quoteFound: true,
    counterQuote: "",
    fix: "",
    explanation: "mock",
    checks: { quoteLock: true, figures: null, grounding: null, groundingThreshold: null, groundingFailed: false, judgesAgree: true, auditPassed: true },
    mode: "ai" as const,
    calls: { judge: 1, audit: 1, fixRecheck: 0, guardrail: 0 },
  });
  const base = {
    senderEmail: "alex@northwind.example",
    expectedOrgDomain: "northwind.example",
    recipients: "team@northwind.example",
    attachments: "",
    spendApproved: true,
  };

  // 1) Exact R13 repro email: 1 checked + 3 not checked (subject + 2 skipped body sentences); verdict stays CLEAR.
  const repro = await evaluateEmailWithVerification(
    {
      ...base,
      subject: "Launch is on Tuesday",
      body: "Hi team,\n\nRevenue grew 14% to $42.6 million in 2025. Please send the signed forms to Maria. Looking forward to the launch on Tuesday.\n\nBest,\nAlex",
      sourceFacts: "Revenue grew 14% to $42.6 million in 2025. Signed forms go to Daniel. The launch is on Thursday.",
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "ok", verifier: fakeSupported },
  );
  assert.equal(repro.gateDecision, "CLEAR", "R13 must not change verdict");
  assert.equal(repro.factCheck?.checkedClaims, 1);
  assert.equal(repro.factCheck?.totalClaims, 1);
  assert.deepEqual(repro.factCheck?.notChecked, [
    { kind: "subject", text: "Launch is on Tuesday" },
    { kind: "body", text: "Please send the signed forms to Maria." },
    { kind: "body", text: "Looking forward to the launch on Tuesday." },
  ]);

  // 2) Subject flagged by deterministic numeric contradiction is excluded from notChecked.
  const flaggedSubj = await evaluateEmailWithVerification(
    {
      ...base,
      subject: "Revenue grew 18% in 2025",
      body: "Revenue grew 14% to $42.6 million in 2025.",
      sourceFacts: "Revenue grew 14% to $42.6 million in 2025.",
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "ok", verifier: fakeSupported },
  );
  assert.equal(flaggedSubj.gateDecision, "HOLD");
  assert.equal((flaggedSubj.factCheck?.notChecked ?? []).length, 0);

  // 3) No source excerpt -> notChecked omitted/empty.
  const noSrc = await evaluateEmailWithVerification(
    {
      ...base,
      subject: "Launch is on Tuesday",
      body: "Hi team,\n\nSee you Thursday for lunch.\n\nBest,\nAlex",
      sourceFacts: "",
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "per_ip" },
  );
  assert.equal((noSrc.factCheck?.notChecked ?? []).length, 0);

  // 4) Secret inside subject or skipped sentence is redacted in notChecked (zero raw sk- leak).
  const fakeKey = ["sk", "demo", "notreal00112233445566"].join("-");
  const secretCase = await evaluateEmailWithVerification(
    {
      ...base,
      subject: `Key ${fakeKey}`,
      body: `Revenue grew 14% to $42.6 million in 2025. Please share ${fakeKey} later?`,
      sourceFacts: "Revenue grew 14% to $42.6 million in 2025.",
    },
    { nowIso: "2026-12-27T00:00:00Z", allowance: "ok", verifier: fakeSupported },
  );
  const ncSerialized = JSON.stringify(secretCase.factCheck?.notChecked ?? []);
  assert.ok(!ncSerialized.includes(fakeKey), `Raw key leaked in notChecked: ${ncSerialized}`);
});
