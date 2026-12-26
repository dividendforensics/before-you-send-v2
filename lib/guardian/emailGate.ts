// Deterministic Pre-Send Email Gate ($0 offline engine).
// Reuses v1's splitOffline + verifyOffline for Quote-Locked numerical/factual checks against sourceFacts.

import { splitOffline, splitSentences, verifyOffline } from "../claims.ts";
import { canonicalStringify, sha256Hex } from "./sha256.ts";
import {
  detectSensitiveItems,
  extractEmailDomain,
  maskSensitiveEvidence,
  parseEmails,
  redactSensitiveText,
} from "./secrets.ts";
import {
  SCOPE_BOUNDARY_NOTICE,
  type EmailGateInput,
  type Finding,
  type GateDecision,
  type GuardianReport,
} from "./types.ts";

const CONSUMER_DOMAINS = new Set([
  "gmail.com",
  "googlemail.com",
  "naver.com",
  "daum.net",
  "hanmail.net",
  "kakao.com",
  "outlook.com",
  "hotmail.com",
  "yahoo.com",
  "icloud.com",
  "example-mail.test",
]);

const RISKY_ATTACHMENT_PATTERN =
  /(\.env(\..+)?$|\.pem$|\.key$|\.p12$|\.pfx$|\.keystore$|self_test_private|credentials|secrets?\.(json|yaml|yml|txt|md)|id_rsa|id_ed25519)/i;

const SPEND_COMMITMENT_PATTERN =
  /\b(auto[- ]?renew|credit card|card registration|billing enabled|overage|mainnet transfer|send \d+(?:\.\d+)?\s*(?:usdt|usdc|eth|bnb|sol|pi)|pay \$\d+)\b|자동\s*결제|카드\s*등록|유료\s*전환|실송금/gi;

function decisionOf(findings: Finding[]): GateDecision {
  if (findings.some((f) => f.severity === "block")) return "HOLD";
  if (findings.some((f) => f.severity === "warn")) return "REVIEW";
  return "CLEAR";
}

function splitLines(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function evaluateEmailGate(input: EmailGateInput, nowIso?: string): GuardianReport {
  const findings: Finding[] = [];
  const uninspectedNotice: string[] = [
    "Does not connect to Gmail, Outlook, or SMTP servers; checks only the pasted draft, recipients, filenames, and source excerpt.",
  ];
  const checkedAt = nowIso ?? new Date().toISOString();
  const inputSha256 = sha256Hex(canonicalStringify(input));

  const expectedDomain = input.expectedOrgDomain.trim().toLowerCase().replace(/^@/, "");
  const senderDomain = extractEmailDomain(input.senderEmail);
  const recipients = parseEmails(input.recipients);

  // 1. Sender domain mismatch
  if (senderDomain && expectedDomain && senderDomain !== expectedDomain) {
    const isConsumer = CONSUMER_DOMAINS.has(senderDomain);
    findings.push({
      id: "em-sender-mismatch",
      workflow: "email",
      ruleId: "EMAIL_SENDER_DOMAIN_MISMATCH",
      severity: "block",
      title: `Sender domain mismatch (${senderDomain} vs ${expectedDomain})`,
      evidence: `sender=${input.senderEmail.trim()} | expected=@${expectedDomain}`,
      explanation: isConsumer
        ? "A personal/consumer email address is selected instead of your configured organization domain."
        : "The sending address domain does not match your expected organization domain.",
      suggestedFix: `Switch the From account to an @${expectedDomain} address before sending.`,
      autoFixable: false,
      fieldPath: "senderEmail",
    });
  } else if (senderDomain && !expectedDomain && CONSUMER_DOMAINS.has(senderDomain)) {
    findings.push({
      id: "em-sender-consumer",
      workflow: "email",
      ruleId: "EMAIL_SENDER_DOMAIN_MISMATCH",
      severity: "warn",
      title: `Sending from consumer email domain (${senderDomain})`,
      evidence: `sender=${input.senderEmail.trim()}`,
      explanation: "No organization domain is configured, so verify this is the intended identity for recipients.",
      suggestedFix: "Confirm the sender account or set your expected organization domain.",
      autoFixable: false,
      fieldPath: "senderEmail",
    });
  }

  // 2. Secrets, PII & confidential strategy markers
  const combinedText = `${input.subject}\n${input.body}`;
  const sensitiveHits = detectSensitiveItems(combinedText);
  const hasSecretOrStrategy = sensitiveHits.some((h) => h.kind === "secret" || h.kind === "pii" || h.kind === "strategy");
  let secIdx = 0;
  for (const hit of sensitiveHits) {
    if (hit.kind === "url_param") continue;
    secIdx += 1;
    findings.push({
      id: `em-sec-${secIdx}`,
      workflow: "email",
      ruleId: "EMAIL_SECRET_OR_PII",
      severity: "block",
      title: hit.label,
      evidence: hit.kind === "secret" || hit.kind === "pii" ? maskSensitiveEvidence(hit) : hit.match,
      explanation:
        hit.kind === "strategy"
          ? "This draft contains an internal or confidential strategy marker."
          : "This draft contains a credential, key, or personal identifier that should not leave in plain email.",
      suggestedFix:
        hit.kind === "strategy"
          ? "Remove internal/confidential content or verify explicit authorization to share externally."
          : "Redact the secret or PII token immediately and rotate it if it was previously shared.",
      autoFixable: hit.kind !== "strategy",
      fieldPath: "body",
    });
  }

  // 3. External recipient escalation
  const externalRecipients = expectedDomain
    ? recipients.filter((r) => extractEmailDomain(r) !== expectedDomain)
    : [];
  if (externalRecipients.length > 0) {
    findings.push({
      id: "em-ext-rec",
      workflow: "email",
      ruleId: "EMAIL_EXTERNAL_RECIPIENT",
      severity: hasSecretOrStrategy ? "block" : "warn",
      title: hasSecretOrStrategy
        ? `External recipient receives sensitive content (${externalRecipients.length})`
        : `External recipient outside @${expectedDomain} (${externalRecipients.length})`,
      evidence: `external=[${externalRecipients.join(", ")}]`,
      explanation: hasSecretOrStrategy
        ? "One or more recipients are outside your organization while secrets, PII, or confidential markers are present."
        : "Verify that external recipients should receive this message before sending.",
      suggestedFix: "Confirm every external recipient address or remove sensitive details before sending.",
      autoFixable: false,
      fieldPath: "recipients",
    });
  }

  // 4. Risky attachments
  const attachments = splitLines(input.attachments);
  const riskyFiles = attachments.filter((f) => RISKY_ATTACHMENT_PATTERN.test(f));
  riskyFiles.forEach((file, idx) => {
    findings.push({
      id: `em-att-${idx}`,
      workflow: "email",
      ruleId: "EMAIL_RISKY_ATTACHMENT",
      severity: "block",
      title: `Sensitive attachment filename detected: ${file}`,
      evidence: file,
      explanation: "This filename matches credentials, environment configs, private keys, or internal test sheets.",
      suggestedFix: `Remove "${file}" from the outgoing draft and send a sanitized export if needed.`,
      autoFixable: false,
      fieldPath: "attachments",
    });
  });

  // 5. Unapproved spend / irreversible financial commitment
  if (!input.spendApproved) {
    const spendMatches = combinedText.match(SPEND_COMMITMENT_PATTERN);
    if (spendMatches && spendMatches.length > 0) {
      findings.push({
        id: "em-spend",
        workflow: "email",
        ruleId: "EMAIL_UNAPPROVED_SPEND_COMMITMENT",
        severity: "warn",
        title: "Billing, auto-renew, or transfer commitment without explicit approval",
        evidence: spendMatches.slice(0, 3).join(" | "),
        explanation: "Messages committing to paid renewals, card registration, or transfers require explicit owner approval.",
        suggestedFix: "Pause until spend or transfer approval is confirmed, then check the explicit approval box.",
        autoFixable: false,
        fieldPath: "body",
      });
    }
  }

  // 6. Quote-Locked factual contradiction check using v1 offline engine
  let fixedSubject = input.subject;
  const redSub = redactSensitiveText(fixedSubject);
  if (redSub.count > 0) {
    fixedSubject = redSub.redacted;
  }
  let fixedBody = input.body;
  const red = redactSensitiveText(fixedBody);
  if (red.count > 0) {
    fixedBody = red.redacted;
  }

  if (input.sourceFacts.trim()) {
    const claims = splitOffline(input.body);
    const seenTexts = new Set(claims.map((c) => c.text));
    const candidates = [
      ...claims.map((c) => c.text),
      ...splitSentences(input.body).filter((s) => !seenTexts.has(s)),
    ];
    let factIdx = 0;
    for (const candidateText of candidates) {
      const res = verifyOffline(candidateText, input.sourceFacts);
      if (res.verdict === "contradicted") {
        factIdx += 1;
        const safeQuote = redactSensitiveText(res.quote || candidateText).redacted;
        const safeClaimText = redactSensitiveText(candidateText).redacted;
        const safeExplanation = redactSensitiveText(res.explanation).redacted;
        const safeFix = res.fix ? redactSensitiveText(res.fix).redacted : "";
        findings.push({
          id: `em-fact-${factIdx}`,
          workflow: "email",
          ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
          severity: "block",
          title: "Email claim contradicts the provided source",
          evidence: safeQuote,
          explanation: `Draft states "${safeClaimText}" — ${safeExplanation}`,
          suggestedFix: safeFix ? `Suggested fix (figures checked): ${safeFix}` : "Align the figure or wording with the source quote above.",
          autoFixable: Boolean(safeFix),
          fieldPath: "body",
        });
        if (res.fix && fixedBody.includes(candidateText)) {
          fixedBody = fixedBody.replace(candidateText, res.fix);
        }
      }
    }
  } else {
    uninspectedNotice.push("No source excerpt provided; numerical/quote contradiction check against v1 engine was skipped.");
  }

  const fixedPayload = [
    `From: ${input.senderEmail}`,
    `To: ${input.recipients}`,
    `Subject: ${fixedSubject}`,
    attachments.filter((f) => !RISKY_ATTACHMENT_PATTERN.test(f)).length > 0
      ? `Safe Attachments: ${attachments.filter((f) => !RISKY_ATTACHMENT_PATTERN.test(f)).join(", ")}`
      : `Safe Attachments: (none)`,
    "",
    fixedBody,
  ].join("\n");

  return {
    workflow: "email",
    gateDecision: decisionOf(findings),
    findings,
    redactedOrFixedPayload: fixedPayload,
    uninspectedNotice,
    checkedAt,
    inputSha256,
    engineMode: "deterministic-offline ($0)",
    scopeNotice: SCOPE_BOUNDARY_NOTICE,
  };
}
