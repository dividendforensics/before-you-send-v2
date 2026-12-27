// Server-only unified email verdict orchestrator (rules + fact-check / optional Bedrock).
// Single source of truth for gateDecision: clients NEVER override or supply AI verdicts.
// Do NOT re-export from lib/guardian/index.ts (keeps server-only AI dependencies out of client bundle).

import { normalize, splitAnswerOffline, splitSentences, verifyOffline } from "../claims.ts";
import type { Allowance } from "../verify.ts";
import type { VerifyResult } from "../types.ts";
import { evaluateEmailGate } from "./emailGate.ts";
import { evaluateClauseAgainstSource, splitCompoundClauses } from "./factMatch.ts";
import { redactSensitiveText, sanitizeFinding } from "./secrets.ts";
import type {
  EmailClaimCheckItem,
  EmailFactCheckSummary,
  EmailGateInput,
  Finding,
  GateDecision,
  GuardianReport,
} from "./types.ts";

const MAX_SERVER_CLAIMS = 12;
const GREETING_OR_SIGNOFF_RE =
  /^(?:hi|hello|hey|dear|thanks|thank you|best|regards|cheers|sincerely|talk soon|see you|have a great|good (?:morning|afternoon|evening)|안녕하세요|감사합니다|수고하세요)\b/i;
const CASUAL_PLAN_RE = /\b(?:lunch|dinner|coffee|breakfast|meet(?:ing)?|call you|see you|catch up|tomorrow|monday|tuesday|wednesday|thursday|friday|saturday|sunday|sprint sync|grab|pickup|점심|저녁|커피|내일|다음주)\b/i;
const FACTUAL_ASSERTION_RE = /\b(?:met|did not|didn't|was|were|is|are|had|has|have|grew|fell|rose|increased|decreased|dropped|happy|unhappy|satisfied|approved|rejected|completed|failed|cancelled|canceled|launched|shipped|resigned|stepped down|fired|terminated|appointed|acquired|acquisition|merged|merger|bankrupt|sued|lawsuit|indicted|fined|layoffs?|breach|hacked|leaked|signed|closed|won|lost)\b|\d/i;
const MATERIAL_EVENT_RE =
  /\b(?:resigned|resignation|stepped down|fired|terminated|appointed|acquired|acquisition|merged|merger|bankrupt(?:cy)?|insolven(?:t|cy)|sued|lawsuit|antitrust|indicted|fined|fine notice|penalty|layoffs?|workforce reduction|restructuring|data breach|hacked|leaked|recall(?:ed)?|closed the deal|signed (?:the|a) (?:deal|contract|agreement)|met its goal|did not meet its goal|failed to meet)\b/i;
const BENIGN_ID_OR_REMINDER_RE =
  /^(?:(?:please )?(?:verify|check|confirm|track|see|open|use|refer to)\s+(?:order|tracking|ticket|invoice|reference|ref|shipment|confirmation)\b|(?:tracking|order|ticket|reference|ref|confirmation)\s+(?:code|id|number|#)\b|(?:remember|don't forget|please remember|make sure)\s+to\b)/i;
const URL_RE = /https?:\/\/\S+/gi;
const REDACTED_TOKEN_RE = /\[REDACTED_[A-Z0-9_]+\]/;
const RISKY_FILE_MENTION_RE =
  /(?:^|[\s"'`(])(?:\.env(?:\.[a-z0-9_-]+)?|id_(?:rsa|ed25519|ecdsa|dsa)|(?:credentials?|secrets?)\.(?:json|ya?ml|yml|txt|md)|wallet\.json|terraform\.tfstate|service[-_]?account[a-z0-9._-]*\.(?:json|key))(?=$|[\s"'`),.:;!?])/i;

function decisionOf(findings: Finding[]): GateDecision {
  if (findings.some((f) => f.severity === "block")) return "HOLD";
  if (findings.some((f) => f.severity === "warn")) return "REVIEW";
  return "CLEAR";
}

function stripUrls(s: string): string {
  return s.replace(URL_RE, " ").replace(/\s+/g, " ").trim();
}

function isBenignNonClaimLine(s: string): boolean {
  const t = stripUrls(s);
  if (!t || t.length < 8) return true;
  if (BENIGN_ID_OR_REMINDER_RE.test(t) && !MATERIAL_EVENT_RE.test(t)) return true;
  if (/^\s*(?:order|tracking)\s*(?:code|id|#)?\s*[:#]?\s*[A-Z0-9-]{4,}\b/i.test(t) && !MATERIAL_EVENT_RE.test(t)) return true;
  if (/^(?:open|visit|see)\s*\.?$/i.test(t)) return true;
  if (CASUAL_PLAN_RE.test(t) && !/\b(?:revenue|profit|margin|sales|cost|trial|customer|goal|headcount|report|contract|acquisition|layoffs?|resigned)\b/i.test(t) && !MATERIAL_EVENT_RE.test(t)) {
    return true;
  }
  return false;
}

function isSubstantiveUncheckableSentence(s: string): boolean {
  const t = stripUrls(s);
  if (t.length < 8 || t.endsWith("?")) return false;
  if (REDACTED_TOKEN_RE.test(t)) return false;
  if (GREETING_OR_SIGNOFF_RE.test(t) && !/\d/.test(t) && !MATERIAL_EVENT_RE.test(t)) return false;
  if (isBenignNonClaimLine(s)) return false;
  const words = t.split(/\s+/).filter(Boolean);
  // Short sentences containing a metric figure ("Profit grew 22%.") MUST still be checked!
  if (/\d/.test(t) && words.length >= 2 && !/^\d[\d.,\s-]*$/.test(t)) return true;
  if (t.length < 18 || words.length < 4) return false;
  if (MATERIAL_EVENT_RE.test(t)) return true;
  if (words.length < 5) return false;
  return FACTUAL_ASSERTION_RE.test(t);
}

function isVerbatimSupportedInSource(claimText: string, safeSource: string): string {
  const normClaim = normalize(claimText).replace(/^["'.\s]+|["'.\s]+$/g, "");
  if (normClaim.length < 12) return "";
  for (const sen of splitSentences(safeSource)) {
    const normSen = normalize(sen);
    if (normSen.includes(normClaim)) return sen;
  }
  // Check exact short non-numeric assertion contained inside one source sentence (e.g. "The Lumen 8 tablet supports a stylus.")
  if (!/\d/.test(normClaim.replace(/\b(?:lumen|iphone|galaxy|pixel|windows|line|model|series|version|gen)\s+\d+\b/gi, ""))) {
    const stop = new Set(["the", "a", "an", "and", "or", "is", "are", "was", "were", "in", "on", "to", "of", "for", "with", "that", "it"]);
    const words = normClaim.replace(/[^a-z가-힣0-9\s]/g, " ").split(/\s+/).filter((w) => w.length >= 3 && !stop.has(w));
    if (words.length >= 3) {
      for (const sen of splitSentences(safeSource)) {
        const sNorm = normalize(sen);
        const sWords = new Set(sNorm.replace(/[^a-z가-힣0-9\s]/g, " ").split(/\s+/));
        const cNeg = /\b(?:not|no|never|without|excludes?)\b/i.test(normClaim);
        const sNeg = /\b(?:not|no|never|without|excludes?)\b/i.test(sNorm);
        if (cNeg === sNeg && words.every((w) => sWords.has(w))) return sen;
      }
    }
  }
  return "";
}

export interface ServerEmailVerifyOptions {
  nowIso?: string;
  allowance?: Allowance;
  viewerIp?: string;
  verifier?: (claim: string, context: string, excerpt: string, allowance: Allowance) => Promise<VerifyResult>;
}

/**
 * Unified authoritative server evaluation for outbound emails.
 * Combines deterministic Guardian checks + redacted claim/fact verification (rules or rules+Bedrock).
 */
export async function evaluateEmailWithVerification(
  payload: EmailGateInput,
  opts: ServerEmailVerifyOptions = {},
): Promise<GuardianReport> {
  const base = evaluateEmailGate(payload, opts.nowIso);
  const findings: Finding[] = [...base.findings];
  let allowance: Allowance = opts.allowance ?? "per_ip";
  const safeSourceCheck = redactSensitiveText(payload.sourceFacts ?? "").redacted.trim();
  if (opts.allowance === undefined && !opts.verifier && safeSourceCheck.length >= 20 && opts.viewerIp) {
    try {
      const [{ aiConfigured }, { allowAi }] = await Promise.all([
        import("../ai.ts"),
        import("../rate-limit.ts"),
      ]);
      allowance = aiConfigured() ? allowAi(opts.viewerIp) : "per_ip";
    } catch {
      allowance = "per_ip";
    }
  }
  const verifier =
    opts.verifier ??
    (async (claim: string, context: string, excerpt: string, allow: Allowance): Promise<VerifyResult> => {
      if (allow === "ok") {
        const mod = await import("../verify.ts");
        return mod.verifyClaim(claim, context, excerpt, allow);
      }
      return verifyOffline(claim, excerpt);
    });

  // 1-E guard: leftover [REDACTED_...] placeholder must NEVER return CLEAR.
  if (REDACTED_TOKEN_RE.test(payload.body ?? "") || REDACTED_TOKEN_RE.test(payload.subject ?? "")) {
    findings.push({
      id: "em-redacted-rem",
      workflow: "email",
      ruleId: "EMAIL_REDACTED_PLACEHOLDER_REMAINING",
      severity: "warn",
      title: "Redacted placeholder remains in draft",
      evidence: "[REDACTED_...] marker present in subject or body",
      explanation: "A redaction marker is still in the email text. Remove or rewrite that sentence before sending it to a recipient.",
      suggestedFix: "Delete or edit the sentence containing [REDACTED_...], then re-check.",
      autoFixable: false,
      fieldPath: "body",
    });
  }

  // 1-F guard: body mentions a sensitive/removed attachment filename (e.g. .env.production).
  const bodySafe = redactSensitiveText(payload.body ?? "").redacted;
  const attMatch = bodySafe.match(RISKY_FILE_MENTION_RE);
  if (attMatch) {
    findings.push({
      id: "em-att-mention",
      workflow: "email",
      ruleId: "EMAIL_BODY_MENTIONS_REMOVED_ATTACHMENT",
      severity: "warn",
      title: `Email body mentions sensitive file: ${attMatch[0].trim()}`,
      evidence: attMatch[0].trim(),
      explanation: "Even after removing the attachment, the body still refers to a sensitive file name.",
      suggestedFix: "Rewrite or remove the sentence referencing this file before sending.",
      autoFixable: false,
      fieldPath: "body",
    });
  }

  // Extract claims strictly from server-side redacted text with URLs stripped so paths/order-IDs aren't treated as claims.
  const safeBody = redactSensitiveText(payload.body ?? "").redacted;
  const safeSource = redactSensitiveText(payload.sourceFacts ?? "").redacted.trim();
  const bodyForClaims = safeBody.replace(URL_RE, " ");
  const split = splitAnswerOffline(bodyForClaims, 25);
  const extracted = split.claims
    .filter((c) => !isBenignNonClaimLine(c.text) && !REDACTED_TOKEN_RE.test(c.text))
    .map((c) => ({ id: c.id, text: c.text, context: c.context }));

  // Inspect substantive non-numeric/material assertions BOTH with and without source (e.g. "Our CEO resigned yesterday.")!
  const seen = new Set(extracted.map((c) => normalize(c.text)));
  for (const s of split.uncheckable) {
    const clean = stripUrls(s);
    if (!seen.has(normalize(clean)) && isSubstantiveUncheckableSentence(clean)) {
      seen.add(normalize(clean));
      extracted.push({ id: `su-${extracted.length + 1}`, text: clean, context: "" });
    }
  }
  for (const s of splitSentences(bodyForClaims)) {
    const clean = stripUrls(s);
    if (!seen.has(normalize(clean)) && (MATERIAL_EVENT_RE.test(clean) || isSubstantiveUncheckableSentence(clean))) {
      if (!REDACTED_TOKEN_RE.test(clean) && !isBenignNonClaimLine(clean)) {
        seen.add(normalize(clean));
        extracted.push({ id: `ss-${extracted.length + 1}`, text: clean, context: "" });
      }
    }
  }

  const claimItems: EmailClaimCheckItem[] = [];
  let supportedCount = 0;
  let contradictedCount = 0;
  let unverifiedCount = 0;
  let disagreementCount = 0;
  let failedCount = 0;
  let skippedCount = 0;
  let usedAi = false;
  let limited = "";
  let aiFailed = false;

  if (extracted.length > 0 && safeSource.length < 20) {
    // Repro C + non-numeric material claims with NO source -> REVIEW ("Needs your eyes"), NEVER silent CLEAR.
    for (const c of extracted) {
      unverifiedCount += 1;
      claimItems.push({
        id: c.id,
        text: c.text,
        status: "unverified",
        quote: "",
        explanation: "No source paragraph provided to verify this claim.",
        judgesAgree: null,
        mode: "none",
      });
    }
    findings.push({
      id: "em-unverified-claims",
      workflow: "email",
      ruleId: "EMAIL_UNVERIFIED_CLAIMS",
      severity: "warn",
      title: `${unverifiedCount} factual claim${unverifiedCount === 1 ? " is" : "s are"} not checked (no source provided)`,
      evidence: claimItems.slice(0, 2).map((c) => c.text).join(" | ").slice(0, 180),
      explanation: "Paste a source excerpt to check these figures or statements, or confirm them manually.",
      suggestedFix: "Add a source paragraph to verify against, or check each item yourself before sending.",
      autoFixable: false,
      fieldPath: "sourceFacts",
    });
  } else if (extracted.length > 0 && safeSource.length >= 20) {
    const toVerify = extracted.slice(0, MAX_SERVER_CLAIMS);
    const skipped = extracted.slice(MAX_SERVER_CLAIMS);

    for (const c of toVerify) {
      try {
        const vr = await verifier(c.text, c.context, safeSource, allowance);
        if (vr.mode === "ai") usedAi = true;
        if (vr.limited) limited = vr.limited;
        if (vr.aiFailed) aiFailed = true;
        if (vr.checks?.judgesAgree === false) disagreementCount += 1;

        const isHardNonFigure =
          vr.verdict === "contradicted" &&
          /unit doesn't|says the opposite|quoted words|went up|went down|stayed the same/i.test(vr.explanation);

        // Exact verbatim/contained sentence match (adv-b06, em-b03)
        const verbatimQuote = isVerbatimSupportedInSource(c.text, safeSource);
        if (verbatimQuote && !isHardNonFigure && vr.verdict !== "contradicted" && vr.checks?.judgesAgree !== false) {
          supportedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "supported",
            quote: verbatimQuote,
            explanation: "Matches the source sentence directly.",
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
          });
          continue;
        }

        // Strict structured clause check against single source sentences (prevents share<->growth or qualifier swaps)
        const subClauses = splitCompoundClauses(c.text);
        const clauseEvals = subClauses.map((sc) => evaluateClauseAgainstSource(sc, safeSource));
        const hasStructured = clauseEvals.some((ev) => ev.status !== "unknown");
        const contraClause = clauseEvals.find((ev) => ev.status === "contradicted");
        const mismatchClause = clauseEvals.find((ev) => ev.status === "mismatch");
        const allStructuredSupported = hasStructured && clauseEvals.every((ev) => ev.status === "supported");

        if (isHardNonFigure) {
          contradictedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "contradicted",
            quote: vr.quote && vr.quoteFound ? vr.quote : "",
            explanation: vr.explanation,
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
          });
          if (!findings.some((f) => f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.explanation.includes(c.text))) {
            findings.push({
              id: `em-fact-srv-${contradictedCount}`,
              workflow: "email",
              ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
              severity: "block",
              title: "Email claim contradicts the provided source",
              evidence: vr.quote && vr.quoteFound ? redactSensitiveText(vr.quote).redacted : redactSensitiveText(c.text).redacted,
              explanation: `Draft states "${redactSensitiveText(c.text).redacted}" — ${redactSensitiveText(vr.explanation).redacted}`,
              suggestedFix: "Review the source quote and correct the claim before sending.",
              autoFixable: false,
              fieldPath: "body",
            });
          }
        } else if (contraClause) {
          contradictedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "contradicted",
            quote: contraClause.quote,
            explanation: contraClause.reason || vr.explanation,
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
            closestSourceHint: contraClause.closestHint,
          });
          if (!findings.some((f) => f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.explanation.includes(c.text))) {
            findings.push({
              id: `em-fact-srv-${contradictedCount}`,
              workflow: "email",
              ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
              severity: "block",
              title: "Email claim contradicts the provided source",
              evidence: redactSensitiveText(contraClause.quote || c.text).redacted,
              explanation: `Draft states "${redactSensitiveText(c.text).redacted}" — ${redactSensitiveText(contraClause.reason || vr.explanation).redacted}`,
              suggestedFix: "Review the source quote and correct the figure before sending.",
              autoFixable: false,
              fieldPath: "body",
            });
          }
        } else if (vr.verdict === "contradicted" && vr.mode === "ai") {
          contradictedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "contradicted",
            quote: vr.quote && vr.quoteFound ? vr.quote : "",
            explanation: vr.explanation,
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
          });
          if (!findings.some((f) => f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.explanation.includes(c.text))) {
            findings.push({
              id: `em-fact-srv-${contradictedCount}`,
              workflow: "email",
              ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
              severity: "block",
              title: "Email claim contradicts the provided source",
              evidence: vr.quote && vr.quoteFound ? redactSensitiveText(vr.quote).redacted : redactSensitiveText(c.text).redacted,
              explanation: `Draft states "${redactSensitiveText(c.text).redacted}" — ${redactSensitiveText(vr.explanation).redacted}`,
              suggestedFix: "Review the source quote and correct the claim before sending.",
              autoFixable: false,
              fieldPath: "body",
            });
          }
        } else if (mismatchClause) {
          unverifiedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "not_found",
            quote: mismatchClause.quote,
            explanation: mismatchClause.reason || "This metric, qualifier, or relation could not be matched exactly in your source.",
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
            closestSourceHint: mismatchClause.closestHint,
          });
        } else if (vr.checks?.judgesAgree === false) {
          unverifiedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "not_found",
            quote: vr.quote && vr.quoteFound ? vr.quote : "",
            explanation: vr.explanation || "AI and built-in rules disagreed on this claim.",
            judgesAgree: false,
            mode: vr.mode,
          });
        } else if (allStructuredSupported || (vr.verdict === "supported" && vr.quoteFound && !hasStructured)) {
          supportedCount += 1;
          const quote = allStructuredSupported
            ? [...new Set(clauseEvals.map((ev) => ev.quote).filter(Boolean))].join(" ")
            : vr.quote;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "supported",
            quote,
            explanation: allStructuredSupported ? "Every figure, metric, relation, and period matches the source sentence." : vr.explanation,
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
          });
        } else {
          unverifiedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "not_found",
            quote: vr.quote && vr.quoteFound ? vr.quote : "",
            explanation: vr.explanation,
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
            closestSourceHint: clauseEvals.find((ev) => ev.closestHint)?.closestHint,
          });
        }
      } catch {
        failedCount += 1;
        aiFailed = true;
        claimItems.push({
          id: c.id,
          text: c.text,
          status: "failed",
          quote: "",
          explanation: "Claim check failed due to a temporary error; verify this sentence manually.",
          judgesAgree: null,
          mode: "none",
        });
      }
    }

    for (const c of skipped) {
      skippedCount += 1;
      claimItems.push({
        id: c.id,
        text: c.text,
        status: "skipped",
        quote: "",
        explanation: `Not checked automatically (server checks up to ${MAX_SERVER_CLAIMS} claims per request).`,
        judgesAgree: null,
        mode: "none",
      });
    }

    // Repro B2: AI↔rules disagreement without contradiction -> REVIEW.
    if (disagreementCount > 0 && contradictedCount === 0) {
      findings.push({
        id: "em-ai-disagree",
        workflow: "email",
        ruleId: "EMAIL_AI_RULES_DISAGREE",
        severity: "warn",
        title: `AI and built-in rules disagree on ${disagreementCount} claim${disagreementCount === 1 ? "" : "s"}`,
        evidence: claimItems.filter((c) => c.judgesAgree === false).map((c) => c.text).join(" | ").slice(0, 180),
        explanation: "Because the two checks reached different conclusions, this draft needs your review against the source.",
        suggestedFix: "Compare the highlighted source quote directly before sending.",
        autoFixable: false,
        fieldPath: "body",
      });
    }

    // AI failure / rate-limit partial check fail-safe: NEVER silently return CLEAR!
    if (aiFailed || limited) {
      findings.push({
        id: "em-ai-incomplete",
        workflow: "email",
        ruleId: "EMAIL_AI_CHECK_INCOMPLETE",
        severity: "warn",
        title: limited ? "AI check limit reached — rules-only fallback used" : "AI check did not complete — review required",
        evidence: limited ? `limit=${limited}` : "aiFailed=true",
        explanation: "An enabled AI check failed or hit a usage limit, so this draft fell back to deterministic rules and needs your review.",
        suggestedFix: "Compare the source quote manually or retry later.",
        autoFixable: false,
        fieldPath: "body",
      });
    }

    const uncheckedTotal = unverifiedCount + failedCount + skippedCount;
    if (uncheckedTotal > 0 && !findings.some((f) => f.id === "em-unverified-claims")) {
      const parts: string[] = [];
      if (unverifiedCount > 0) parts.push(`${unverifiedCount} not confirmed in source`);
      if (failedCount > 0) parts.push(`${failedCount} check failed`);
      if (skippedCount > 0) parts.push(`${skippedCount} skipped (over ${MAX_SERVER_CLAIMS}-claim cap)`);
      const hintClaim = claimItems.find((c) => c.closestSourceHint);
      const hintSuffix = hintClaim?.closestSourceHint
        ? ` Your email: ${hintClaim.closestSourceHint.emailFigure} · Closest source: ${hintClaim.closestSourceHint.sourceFigure}.`
        : "";
      findings.push({
        id: "em-unverified-claims",
        workflow: "email",
        ruleId: "EMAIL_UNVERIFIED_CLAIMS",
        severity: "warn",
        title: `${uncheckedTotal} claim${uncheckedTotal === 1 ? " needs" : "s need"} your eyes (${parts.join(", ")})`,
        evidence: hintClaim?.closestSourceHint?.quote
          ? hintClaim.closestSourceHint.quote.slice(0, 180)
          : claimItems
              .filter((c) => c.status === "not_found" || c.status === "failed" || c.status === "skipped")
              .slice(0, 2)
              .map((c) => c.text)
              .join(" | ")
              .slice(0, 180),
        explanation: `These statements could not be verified automatically from the provided source.${hintSuffix}`,
        suggestedFix: "Confirm each item against your source directly before approving.",
        autoFixable: false,
        fieldPath: "body",
      });
    }
  }

  const mode: EmailFactCheckSummary["mode"] =
    usedAi && !aiFailed && !limited && failedCount === 0 && skippedCount === 0
      ? "rules+bedrock"
      : usedAi || aiFailed || Boolean(limited)
        ? "partial"
        : "rules";

  const factCheck: EmailFactCheckSummary = {
    mode,
    totalClaims: extracted.length,
    checkedClaims: Math.max(0, Math.min(extracted.length, safeSource.length >= 20 ? MAX_SERVER_CLAIMS : 0) - failedCount),
    supportedCount,
    contradictedCount,
    unverifiedCount,
    disagreementCount,
    failedCount,
    skippedCount,
    limited,
    aiFailed,
    claims: claimItems,
  };

  return {
    ...base,
    gateDecision: decisionOf(findings),
    findings: findings.map(sanitizeFinding),
    factCheck,
  };
}
