// Deterministic Pre-Send Email Gate ($0 offline engine).
// Reuses v1's splitOffline + verifyOffline for Quote-Locked numerical/factual checks against sourceFacts.

import { financialReview, splitOffline, splitSentences, verifyOffline } from "../claims.ts";
import { canonicalStringify, sha256Hex } from "./sha256.ts";
import {
  analyzeSenderField,
  detectSensitiveItems,
  extractEmailDomain,
  maskSensitiveEvidence,
  normalizeDomain,
  parseRecipientList,
  redactSensitiveText,
  sanitizeFinding,
  stripOuidParams,
  stripZeroWidth,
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
  /(?:^|[\\/._-])(?:\.env(?:\.|$)|[a-z0-9_-]+\.env(?:\.|$)|env\.(?:local|prod|production|dev|staging)|\.?(?:npmrc|netrc|pypirc|dockercfg|pgpass|htpasswd|my\.cnf)|kubeconfig|terraform\.tfstate|terraform\.tfvars|wp-config\.php|service[-_]?account.*\.(?:json|key)|firebase-adminsdk.*\.json|client_secret.*\.json|wallet\.json|keystore(?:\.json|$)|credentials?\.(?:json|ya?ml|yml|txt|md)|secrets?\.(?:json|ya?ml|yml|txt|md)|self_test_private|seed\.txt|mnemonic|id_(?:rsa|ed25519|ecdsa|dsa)(?:_sk)?(?:\.|$))(?!\.pub$)|\.(?:pem|key|p8|p12|pfx|jks|keystore|kdbx|ppk|ovpn|asc|gpg)(?:\.(?:bak|zip|gz|enc|txt))?$/i;

const SPEND_COMMITMENT_PATTERN =
  /\b(?:auto[- ]?renew(?:al)?|credit card|card registration|billing enabled|overage|mainnet transfer|(?:wire|bank|ach)\s+transfer|purchase order|non[- ]?refundable|paid\s+(?:plan|tier|subscription)|send\s+\d+(?:\.\d+)?\s*(?:usdt|usdc|btc|eth|bnb|sol|xrp|trx|pi)|(?:pay(?:ing)?|approve|commit(?:ting)?\s+to|upgrade\s+to)\b[^\r\n]{0,30}(?:\$\s?\d|\b(?:usd|eur|krw|gbp)\s?\d))\b|\$\s?\d[\d,]*(?:\.\d+)?\s*(?:\/|\s+per\s+)\s*(?:mo(?:nth)?|yr|year)\b|자동\s*(?:결제|갱신|연장)|카드\s*등록|유료\s*(?:전환|결제|플랜|구독)|실송금|(?:계좌|은행)\s*이체|(?:해외\s*)?송금|결제\s*승인|청구서\s*승인|정기\s*결제|\d[\d,]*\s*(?:만\s*)?원\s*(?:결제|송금|이체|청구)/gi;

const HEADER_INJECTION_RE =
  /(?:^|[\r\n])\s*(?:bcc|cc|to|from|subject|reply-to|sender|return-path|content-type|mime-version|x-[a-z0-9-]+)\s*:/i;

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

function normalizeAttachmentName(raw: string): string {
  const cleaned = stripZeroWidth(raw)
    .trim()
    .replace(/^["'<>]+|["'<>]+$/g, "")
    .replace(/\s*\(\d+(?:\.\d+)?\s*[KMGT]?B\)\s*$/i, "")
    .trim();
  const base = cleaned.split(/[\\/]/).pop() ?? cleaned;
  return base.trim();
}

function stripHeaderCrlf(raw: string): string {
  // Drop injected header lines after the first CRLF (for single-line fields: From, Subject).
  const firstLine = raw.split(/[\r\n]+/)[0] ?? "";
  return HEADER_INJECTION_RE.test(firstLine) ? "" : firstLine.trim();
}

function sanitizeRecipientsHeader(raw: string): string {
  // Preserve legitimate multi-line recipients while stripping injected SMTP header lines (even on line 1!).
  const lines = raw.split(/[\r\n]+/);
  const kept = lines
    .map((l) => l.trim())
    .filter((l) => l && !HEADER_INJECTION_RE.test(l));
  return kept.join(", ");
}

import { evaluateClauseAgainstSource, safeAutoFixContradictedSentence, splitCompoundClauses } from "./factMatch.ts";
export { safeAutoFixContradictedSentence };

const KEY_LINE_STOPWORDS = new Set([
  "here", "is", "are", "this", "the", "a", "an", "my", "our", "your", "their", "temporary", "temp", "internal",
  "internally", "test", "testing", "sandbox", "demo", "dev", "staging", "local", "api", "secret", "access",
  "auth", "private", "key", "keys", "token", "tokens", "password", "pwd", "pw", "pass", "credential", "credentials",
  "we", "i", "you", "used", "use", "using", "share", "sharing", "shared", "sent", "send", "for", "to", "in",
  "on", "at", "of", "from", "with", "below", "above", "attached", "also", "please", "note", "fyi", "just",
]);

function stripBoilerplateSecretLines(rawBody: string): string {
  const lines = rawBody.split(/\r?\n/);
  const kept: string[] = [];
  for (const line of lines) {
    const hits = detectSensitiveItems(line).filter((h) => h.kind === "secret");
    if (hits.length === 0) {
      kept.push(line);
      continue;
    }
    const redactedLine = redactSensitiveText(line).redacted;
    const withoutTokens = redactedLine.replace(/\[REDACTED_[A-Z0-9_]+\]/g, " ");
    const remainingWords = withoutTokens
      .toLowerCase()
      .replace(/[^a-z0-9가-힣\s]/g, " ")
      .split(/\s+/)
      .filter(Boolean);
    const isBoilerplateOnly = remainingWords.every((w) => KEY_LINE_STOPWORDS.has(w));
    if (isBoilerplateOnly) {
      // Drop the entire standalone key-sharing sentence cleanly (1-E).
      continue;
    }
    kept.push(redactedLine);
  }
  return kept.join("\n").replace(/\n{3,}/g, "\n\n").trim();
}

/** Shared canonical payload shape for deterministic client/server SHA-256 parity. */
export function normalizeEmailInput(input: EmailGateInput): EmailGateInput {
  return {
    senderEmail: input.senderEmail ?? "",
    expectedOrgDomain: input.expectedOrgDomain ?? "",
    recipients: input.recipients ?? "",
    subject: input.subject ?? "",
    body: input.body ?? "",
    attachments: input.attachments ?? "",
    sourceFacts: input.sourceFacts ?? "",
    spendApproved: Boolean(input.spendApproved),
  };
}

/** Applies deterministic safe auto-fixes (secret-line removal/redaction, risky attachment removal, ouid stripping, CRLF cleanup, and unambiguous 1-to-1 fact fixes). */
export function autoFixEmailInput(input: EmailGateInput): { next: EmailGateInput; changed: boolean } {
  const norm = normalizeEmailInput(input);
  let nextSubject = stripOuidParams(redactSensitiveText(stripHeaderCrlf(norm.subject)).redacted).cleaned;
  let nextBody = stripOuidParams(stripBoilerplateSecretLines(norm.body)).cleaned;
  const nextSender = stripOuidParams(redactSensitiveText(stripHeaderCrlf(norm.senderEmail)).redacted).cleaned;
  const nextRecipients = stripOuidParams(redactSensitiveText(sanitizeRecipientsHeader(norm.recipients)).redacted).cleaned;
  const nextAttachments = splitLines(norm.attachments)
    .filter((f) => {
      const normName = normalizeAttachmentName(f);
      return !RISKY_ATTACHMENT_PATTERN.test(normName) && !RISKY_ATTACHMENT_PATTERN.test(stripZeroWidth(f).trim());
    })
    .map((f) => stripOuidParams(redactSensitiveText(f).redacted).cleaned)
    .filter(Boolean)
    .join("\n");

  // Apply ONLY unambiguous 1-to-1 metric/figure fixes (never invent or cross-apply Profit <- Revenue!).
  if (norm.sourceFacts.trim()) {
    const safeSource = redactSensitiveText(norm.sourceFacts).redacted;
    const claims = splitOffline(nextBody);
    const seenTexts = new Set(claims.map((c) => c.text));
    const candidates = [
      ...claims.map((c) => ({ target: "body" as const, text: c.text })),
      ...splitSentences(nextBody)
        .filter((s) => !seenTexts.has(s))
        .map((s) => ({ target: "body" as const, text: s })),
    ].slice(0, 60);

    for (const c of candidates) {
      const res = verifyOffline(c.text, safeSource);
      if (res.verdict !== "contradicted" || financialReview(c.text, safeSource)) continue;
      const strictFix = safeAutoFixContradictedSentence(c.text, safeSource);
      if (!strictFix) continue;
      const safeFix = stripOuidParams(redactSensitiveText(strictFix).redacted).cleaned;
      if (nextBody.includes(c.text)) {
        nextBody = nextBody.replace(c.text, safeFix);
      }
    }

    if (nextSubject.trim().length >= 25 || /[\d"“'‘]/.test(nextSubject)) {
      const sRes = verifyOffline(nextSubject, safeSource);
      if (sRes.verdict === "contradicted" && !financialReview(nextSubject, safeSource)) {
        const strictFix = safeAutoFixContradictedSentence(nextSubject, safeSource);
        if (strictFix) {
          nextSubject = stripOuidParams(redactSensitiveText(stripHeaderCrlf(strictFix)).redacted).cleaned;
        }
      }
    }
  }

  const next: EmailGateInput = {
    ...norm,
    senderEmail: nextSender,
    recipients: nextRecipients,
    subject: nextSubject,
    body: nextBody,
    attachments: nextAttachments,
  };
  const changed = canonicalStringify(next) !== canonicalStringify(norm);
  return { next, changed };
}

export function evaluateEmailGate(rawInput: EmailGateInput, nowIso?: string): GuardianReport {
  const input = normalizeEmailInput(rawInput);
  const findings: Finding[] = [];
  const uninspectedNotice: string[] = [
    "Does not connect to Gmail, Outlook, or SMTP servers; checks only the pasted draft, recipients, filenames, and source excerpt.",
    "Attachment file contents are never uploaded or scanned (filenames only).",
  ];
  const checkedAt = nowIso ?? new Date().toISOString();
  const inputSha256 = sha256Hex(canonicalStringify(input));

  // 0. Empty-form guard (never give green CLEAR on a blank draft)
  if (!input.subject.trim() && !input.body.trim() && !input.recipients.trim() && !input.attachments.trim()) {
    findings.push({
      id: "em-empty",
      workflow: "email",
      ruleId: "EMAIL_EMPTY_INPUT",
      severity: "warn",
      title: "Empty email draft — nothing to inspect",
      evidence: "subject, body, recipients, and attachments are all empty",
      explanation: "Running a check on a blank form cannot verify safety.",
      suggestedFix: "Paste an email draft, recipient list, or click Try synthetic incident.",
      autoFixable: false,
      fieldPath: "body",
    });
    return {
      workflow: "email",
      gateDecision: decisionOf(findings),
      findings: findings.map(sanitizeFinding),
      redactedOrFixedPayload: "",
      uninspectedNotice,
      checkedAt,
      inputSha256,
      engineMode: "server-in-memory-rules (no AI API fee)",
      scopeNotice: SCOPE_BOUNDARY_NOTICE,
    };
  }

  // 1. CRLF / header injection checks
  if (
    /[\r\n]/.test(input.senderEmail) ||
    /[\r\n]/.test(input.subject) ||
    HEADER_INJECTION_RE.test(input.recipients)
  ) {
    findings.push({
      id: "em-hdr-inj",
      workflow: "email",
      ruleId: "EMAIL_HEADER_INJECTION",
      severity: "block",
      title: "Possible email header injection (CRLF or injected header field)",
      evidence: "header control characters or Bcc/Cc/From directive detected",
      explanation: "Line breaks or header names inside sender/subject/recipients can silently inject hidden Bcc/Cc recipients.",
      suggestedFix: "Remove line breaks and embedded header fields from From, To, and Subject.",
      autoFixable: true,
      fieldPath: "subject",
    });
  }

  // 2. Sender domain & multi-address spoofing checks
  const expectedDomain = normalizeDomain(input.expectedOrgDomain);
  const senderInfo = analyzeSenderField(input.senderEmail);
  const senderDomain = senderInfo.domain;

  if (senderInfo.multipleDetected) {
    findings.push({
      id: "em-sender-spoof",
      workflow: "email",
      ruleId: "EMAIL_SENDER_DOMAIN_MISMATCH",
      severity: "block",
      title: "Multiple addresses or angle-bracket blocks in sender field",
      evidence: `reason=${senderInfo.reason}`,
      explanation: "A single From field containing multiple mailboxes or `<...>` segments can spoof sender identity.",
      suggestedFix: "Keep exactly one sender mailbox in the From field.",
      autoFixable: false,
      fieldPath: "senderEmail",
    });
  } else if (input.senderEmail.trim() && !senderInfo.valid) {
    findings.push({
      id: "em-sender-invalid",
      workflow: "email",
      ruleId: "EMAIL_MALFORMED_ADDRESS",
      severity: "warn",
      title: "Sender email address is malformed",
      evidence: `sender=${stripHeaderCrlf(input.senderEmail).slice(0, 80)}`,
      explanation: "Could not parse a valid domain from the From address, so sender checks may be incomplete.",
      suggestedFix: "Enter a valid sender email address (e.g., name@company.com).",
      autoFixable: false,
      fieldPath: "senderEmail",
    });
  } else if (senderDomain && expectedDomain && senderDomain !== expectedDomain) {
    const isConsumer = CONSUMER_DOMAINS.has(senderDomain);
    findings.push({
      id: "em-sender-mismatch",
      workflow: "email",
      ruleId: "EMAIL_SENDER_DOMAIN_MISMATCH",
      severity: "block",
      title: `Sender domain mismatch (${senderDomain} vs ${expectedDomain})`,
      evidence: `sender=${senderInfo.address} | expected=@${expectedDomain}`,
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
      evidence: `sender=${senderInfo.address}`,
      explanation: "No organization domain is configured, so verify this is the intended identity for recipients.",
      suggestedFix: "Confirm the sender account or set your expected organization domain.",
      autoFixable: false,
      fieldPath: "senderEmail",
    });
  }

  // 3. Secrets, PII, ouid & confidential strategy markers across ALL text fields
  const combinedForSecrets = [input.senderEmail, input.recipients, input.subject, input.body, input.attachments].join("\n");
  const sensitiveHits = detectSensitiveItems(combinedForSecrets);
  const hasSecretOrStrategy = sensitiveHits.some(
    (h) => (h.kind === "secret" || h.kind === "pii" || h.kind === "strategy") && h.severity !== "warn",
  );
  let secIdx = 0;
  for (const hit of sensitiveHits) {
    if (hit.kind === "url_param") {
      secIdx += 1;
      findings.push({
        id: `em-ouid-${secIdx}`,
        workflow: "email",
        ruleId: "EMAIL_OUID_PARAM",
        severity: "warn",
        title: hit.label,
        evidence: "ouid query parameter present",
        explanation: "Sharing URLs with ouid query parameters exposes an unnecessary Google account index.",
        suggestedFix: "Remove the ouid query parameter before sending.",
        autoFixable: true,
        fieldPath: "body",
      });
      continue;
    }
    secIdx += 1;
    findings.push({
      id: `em-sec-${secIdx}`,
      workflow: "email",
      ruleId: "EMAIL_SECRET_OR_PII",
      severity: hit.severity ?? "block",
      title: hit.label,
      evidence: hit.kind === "secret" || hit.kind === "pii" ? maskSensitiveEvidence(hit) : hit.match,
      explanation:
        hit.kind === "strategy"
          ? "This draft contains an internal or confidential strategy marker."
          : "This draft contains a common credential, key, or personal identifier format that should not leave in plain email.",
      suggestedFix:
        hit.kind === "strategy"
          ? "Remove internal/confidential content or verify explicit authorization to share externally."
          : "Redact the secret or PII token immediately and rotate it if it was previously shared.",
      autoFixable: hit.kind !== "strategy",
      fieldPath: "body",
    });
  }

  // 4. Recipients parsing, malformed warnings & external escalation (supports quoted display names & IDN/Punycode)
  const parsedRec = parseRecipientList(input.recipients);
  if (input.recipients.trim() && parsedRec.unparseable.length > 0) {
    findings.push({
      id: "em-rec-invalid",
      workflow: "email",
      ruleId: "EMAIL_MALFORMED_ADDRESS",
      severity: "warn",
      title: `Unparseable recipient entry detected (${parsedRec.unparseable.length})`,
      evidence: `count=${parsedRec.unparseable.length}`,
      explanation: "One or more entries in To/CC could not be parsed as a valid email address and may hide typos or extra text.",
      suggestedFix: "Check each recipient address format carefully.",
      autoFixable: false,
      fieldPath: "recipients",
    });
  } else if (!input.recipients.trim()) {
    findings.push({
      id: "em-rec-empty",
      workflow: "email",
      ruleId: "EMAIL_NO_RECIPIENTS",
      severity: "warn",
      title: "No recipients specified",
      evidence: "recipients is empty",
      explanation: "External-recipient escalation cannot be verified without a recipient list.",
      suggestedFix: "Paste To/CC recipient addresses before sending.",
      autoFixable: false,
      fieldPath: "recipients",
    });
  }

  const inferredDomain = expectedDomain || (senderDomain && !CONSUMER_DOMAINS.has(senderDomain) ? senderDomain : "");
  const externalRecipients = inferredDomain
    ? parsedRec.addresses.filter((r) => extractEmailDomain(r) !== inferredDomain)
    : [];
  if (externalRecipients.length > 0) {
    findings.push({
      id: "em-ext-rec",
      workflow: "email",
      ruleId: "EMAIL_EXTERNAL_RECIPIENT",
      severity: hasSecretOrStrategy ? "block" : "warn",
      title: hasSecretOrStrategy
        ? `External recipient receives sensitive content (${externalRecipients.length})`
        : `External recipient outside @${inferredDomain} (${externalRecipients.length})`,
      evidence: `external=[${externalRecipients.join(", ")}]`,
      explanation: hasSecretOrStrategy
        ? "One or more recipients are outside your organization while secrets, PII, or confidential markers are present."
        : "Verify that external recipients should receive this message before sending.",
      suggestedFix: "Confirm every external recipient address or remove sensitive details before sending.",
      autoFixable: false,
      fieldPath: "recipients",
    });
  }

  // 5. Risky attachments (strips quotes & size annotations; checks NFKC/invisible-normalized basenames)
  const attachments = splitLines(input.attachments);
  const riskyFiles = attachments.filter((f) => {
    const normName = normalizeAttachmentName(f);
    return RISKY_ATTACHMENT_PATTERN.test(normName) || RISKY_ATTACHMENT_PATTERN.test(stripZeroWidth(f).trim());
  });
  riskyFiles.forEach((file, idx) => {
    const safeName = redactSensitiveText(file).redacted;
    findings.push({
      id: `em-att-${idx}`,
      workflow: "email",
      ruleId: "EMAIL_RISKY_ATTACHMENT",
      severity: "block",
      title: `Sensitive attachment filename detected: ${safeName}`,
      evidence: safeName,
      explanation: "This filename matches credentials, environment configs, private keys, or internal secret files.",
      suggestedFix: `Remove "${safeName}" from the outgoing draft and send a sanitized export if needed.`,
      autoFixable: true,
      fieldPath: "attachments",
    });
  });

  // 6. Unapproved spend / irreversible financial commitment
  if (!input.spendApproved) {
    const normCombined = stripZeroWidth(`${input.subject}\n${input.body}`).normalize("NFKC");
    const spendMatches = normCombined.match(SPEND_COMMITMENT_PATTERN);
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

  // 7. Quote-Locked factual contradiction check using v1 offline engine (redacted inputs + bounded candidates prevent secret-digit leaks & DoS)
  let fixedSubject = stripOuidParams(redactSensitiveText(stripHeaderCrlf(input.subject)).redacted).cleaned;
  let fixedBody = stripOuidParams(redactSensitiveText(input.body).redacted).cleaned;

  if (input.sourceFacts.trim()) {
    const safeSource = redactSensitiveText(input.sourceFacts).redacted;
    const claims = splitOffline(fixedBody);
    const seenTexts = new Set(claims.map((c) => c.text));
    const subjectCheckable =
      /\d/.test(fixedSubject) ||
      /["“][^"”]{4,}["”]/.test(fixedSubject) ||
      /\b(?:is|are|was|were|has|have|had|will|can|cannot|grew|fell|rose|dropped|increased|decreased|cut|covers?|applies?|runs?|stays?|leads?|includes?|excludes?|met|failed|resigned|acquired|launched|shipped)\b/i.test(
        fixedSubject,
      );
    const candidates = [
      ...(subjectCheckable ? [{ target: "subject" as const, text: fixedSubject }] : []),
      ...claims.map((c) => ({ target: "body" as const, text: c.text })),
      ...splitSentences(fixedBody)
        .filter((s) => !seenTexts.has(s))
        .map((s) => ({ target: "body" as const, text: s })),
    ].slice(0, 60);

    let factIdx = 0;
    for (const c of candidates) {
      const res = verifyOffline(c.text, safeSource);
      const isHardNonFigure =
        res.verdict === "contradicted" &&
        /unit doesn't|says the opposite|quoted words|went up|went down|stayed the same/i.test(res.explanation);
      let isContradicted = res.verdict === "contradicted";
      let evidenceQuote = res.quote || c.text;
      let explanation = res.explanation;

      let downgradedMismatchReason = "";
      let downgradedMismatchQuote = "";
      if (!isHardNonFigure) {
        const subClauses = splitCompoundClauses(c.text);
        const evals = subClauses.map((sc) => evaluateClauseAgainstSource(sc, safeSource));
        const hasStructured = evals.some((ev) => ev.status !== "unknown");
        if (hasStructured) {
          const contra = evals.find((ev) => ev.status === "contradicted");
          if (contra) {
            isContradicted = true;
            evidenceQuote = contra.quote || evidenceQuote;
            explanation = contra.reason || explanation;
          } else {
            // Do NOT hard-contradict relation/qualifier/subject mismatches, but never silently CLEAR a contradicted verdict!
            const mismatchEv = evals.find((ev) => ev.status === "mismatch");
            if (isContradicted && mismatchEv) {
              downgradedMismatchReason = mismatchEv.reason || explanation;
              downgradedMismatchQuote = mismatchEv.quote || evidenceQuote;
            }
            isContradicted = false;
          }
        }
      }

      const financial = financialReview(c.text, safeSource);
      if (financial?.verdict === "not_found") {
        findings.push({
          id: "em-accounting-" + (++factIdx),
          workflow: "email",
          ruleId: "EMAIL_FINANCIAL_CONTEXT_UNVERIFIED",
          severity: "warn",
          title: "Review the reported result against its source",
          evidence: "Reporting context could not be established.",
          explanation: "An amount alone cannot identify the reporting entity, period, metric or profit/loss direction.",
          suggestedFix: "Check the entity, reporting period, unit and polarity manually.",
          autoFixable: false,
          fieldPath: c.target,
        });
        continue;
      }
      if (!isContradicted && downgradedMismatchReason) {
        factIdx += 1;
        const safeQuote = stripOuidParams(redactSensitiveText(downgradedMismatchQuote || res.quote || c.text).redacted).cleaned;
        const safeExplanation = stripOuidParams(redactSensitiveText(downgradedMismatchReason).redacted).cleaned;
        findings.push({
          id: `em-context-${factIdx}`,
          workflow: "email",
          ruleId: "EMAIL_SOURCE_FACT_UNVERIFIED",
          severity: "warn",
          title: "Email claim differs from source context — manual review required",
          evidence: safeQuote,
          explanation: safeExplanation,
          suggestedFix: "Verify the entity, period, metric, and wording manually against the source.",
          autoFixable: false,
          fieldPath: c.target,
        });
        continue;
      }
      if (!isContradicted && res.verdict === "not_found" && res.quote) {
        const isHardContextUnverified =
          /cannot confirm that the named speaker said|is not in the same evidence|isn't in the source|do not appear together in the same source (?:sentence|clause)|reporting period in the claim does not match|differ in certainty or forecast\/hedged wording|source doesn't say|does not establish this property or attribution|financial metric in the claim does not match|source contains conflicting figures or statements|reporting frequency or rate cadence in the claim does not match|bound, inequality, or range qualifier in the claim does not match|cites a starting value from a transition or range|describes a correction, revision, or restatement|attributes this figure to multiple or combined entities/i.test(
            res.explanation,
          );
        if (isHardContextUnverified) {
          factIdx += 1;
          const safeQuote = stripOuidParams(redactSensitiveText(res.quote).redacted).cleaned;
          const safeExplanation = stripOuidParams(redactSensitiveText(res.explanation).redacted).cleaned;
          findings.push({
            id: `em-context-${factIdx}`,
            workflow: "email",
            ruleId: "EMAIL_SOURCE_FACT_UNVERIFIED",
            severity: "warn",
            title: "Email claim context could not be confirmed against the source",
            evidence: safeQuote,
            explanation: safeExplanation,
            suggestedFix: "Verify the entity, speaker, reporting period, metric, or hedged wording manually against the source.",
            autoFixable: false,
            fieldPath: c.target,
          });
          continue;
        }
      }
      if (isContradicted) {
        factIdx += 1;
        const safeQuote = stripOuidParams(redactSensitiveText(evidenceQuote).redacted).cleaned;
        const safeClaimText = stripOuidParams(redactSensitiveText(c.text).redacted).cleaned;
        const safeExplanation = stripOuidParams(redactSensitiveText(explanation).redacted).cleaned;
        const strictFix = financial ? "" : safeAutoFixContradictedSentence(c.text, safeSource);
        const safeFix = strictFix ? stripOuidParams(redactSensitiveText(strictFix).redacted).cleaned : "";
        findings.push({
          id: `em-fact-${factIdx}`,
          workflow: "email",
          ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
          severity: "block",
          title: c.target === "subject" ? "Email subject contradicts the provided source" : "Email claim contradicts the provided source",
          evidence: safeQuote,
          explanation: `Draft states "${safeClaimText}" — ${safeExplanation}`,
          suggestedFix: safeFix ? `Suggested fix (figures checked): ${safeFix}` : "Align the figure or wording with the source quote above (ambiguous or multi-figure claims are not auto-replaced).",
          autoFixable: Boolean(safeFix),
          fieldPath: c.target,
        });
        if (safeFix) {
          if (c.target === "body" && fixedBody.includes(c.text)) {
            fixedBody = fixedBody.replace(c.text, safeFix);
          } else if (c.target === "subject" && fixedSubject.includes(c.text)) {
            fixedSubject = fixedSubject.replace(c.text, stripHeaderCrlf(safeFix));
          }
        }
      }
    }
  } else {
    uninspectedNotice.push("No source excerpt provided; numerical/quote contradiction check was skipped.");
  }

  const safeFrom = redactSensitiveText(stripHeaderCrlf(input.senderEmail)).redacted;
  const safeTo = redactSensitiveText(sanitizeRecipientsHeader(input.recipients)).redacted;
  const safeAttachments = attachments
    .filter((f) => {
      const normName = normalizeAttachmentName(f);
      return !RISKY_ATTACHMENT_PATTERN.test(normName) && !RISKY_ATTACHMENT_PATTERN.test(stripZeroWidth(f).trim());
    })
    .map((f) => redactSensitiveText(f).redacted);

  const fixedPayload = [
    `From: ${safeFrom}`,
    `To: ${safeTo}`,
    `Subject: ${fixedSubject}`,
    safeAttachments.length > 0 ? `Attachments Kept (filenames only): ${safeAttachments.join(", ")}` : `Attachments Kept (filenames only): (none)`,
    "",
    fixedBody,
  ].join("\n");

  return {
    workflow: "email",
    gateDecision: decisionOf(findings),
    findings: findings.map(sanitizeFinding),
    redactedOrFixedPayload: fixedPayload,
    uninspectedNotice,
    checkedAt,
    inputSha256,
    engineMode: "server-in-memory-rules (no AI API fee)",
    scopeNotice: SCOPE_BOUNDARY_NOTICE,
  };
}
