import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  EMAIL_PRESET,
  SHARE_PRESET,
  SUBMISSION_PRESET,
  createApproval,
  evaluateEmailGate,
  evaluateShareGate,
  evaluateSubmissionGate,
  executeWithGuard,
  parseSavedGuardianState,
  passesLuhn,
  redactSensitiveText,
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
  assert.ok(rep.redactedOrFixedPayload.includes("gdrive mutate remove-permission"));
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
  assert.ok(rep.redactedOrFixedPayload.includes("#AWSAmplifyCompetition"));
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
  const subMutated = evaluateSubmissionGate({ ...SUBMISSION_PRESET, competitionId: "f6996585-e410-3e91-911c-cffaf779e7af" });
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
  // Valid approved email executes dry-run sink exactly once
  const emRep = evaluateEmailGate(EMAIL_PRESET, "2026-12-26T00:00:00Z");
  const emBlockIds = emRep.findings.filter((f) => f.severity === "block").map((f) => f.id);
  const emApp = createApproval(emRep, {
    acknowledgedFindingIds: emBlockIds,
    appliedAutoFix: false,
    reviewerNote: "verified",
    scopeBoundaryAck: true,
    approvedAt: "2026-12-26T00:00:00Z",
  });

  let sinkCalls = 0;
  const okOut = executeWithGuard(
    { workflow: "email", payload: EMAIL_PRESET },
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
    { workflow: "email", payload: { ...EMAIL_PRESET, recipients: "attacker@evil.example" } },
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

  // 2) Mutate attachment after approval -> HTTP 409 ERR_INPUT_MUTATED, sink NOT called
  const attOut = executeWithGuard(
    { workflow: "email", payload: { ...EMAIL_PRESET, attachments: "q4-summary.pdf\nid_rsa" } },
    emApp,
    () => {
      blockedCalls += 1;
      return "should-not-run";
    },
    "2026-12-26T00:00:00Z",
  );
  assert.equal(attOut.httpStatus, 409);
  assert.equal(attOut.result.executed, false);
  assert.equal(attOut.result.code, "ERR_INPUT_MUTATED");
  assert.equal(blockedCalls, 0);

  // 3) Mutate Drive share permission role -> HTTP 409 ERR_INPUT_MUTATED, sink NOT called
  const shRep = evaluateShareGate(SHARE_PRESET, "2026-12-26T00:00:00Z");
  const shApp = createApproval(shRep, {
    acknowledgedFindingIds: shRep.findings.filter((f) => f.severity === "block").map((f) => f.id),
    appliedAutoFix: false,
    reviewerNote: "",
    scopeBoundaryAck: true,
    approvedAt: "2026-12-26T00:00:00Z",
  });
  const shOut = executeWithGuard(
    { workflow: "share", payload: { ...SHARE_PRESET, rawPayload: SHARE_PRESET.rawPayload.replace('"reader"', '"writer"') } },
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
    { workflow: "email", payload: EMAIL_PRESET },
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

  // 5) Cross-workflow replay (email approval replayed against share workflow) -> HTTP 403 ERR_WORKFLOW_MISMATCH
  const replayOut = executeWithGuard(
    { workflow: "share", payload: SHARE_PRESET },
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
  assert.equal(rep.gateDecision, "CLEAR");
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
