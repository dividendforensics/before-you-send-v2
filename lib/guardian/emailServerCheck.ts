// Server-only unified email verdict orchestrator (rules + fact-check / optional Bedrock).
// Single source of truth for gateDecision: clients NEVER override or supply AI verdicts.
// Do NOT re-export from lib/guardian/index.ts (keeps server-only AI dependencies out of client bundle).

import { normalize, splitAnswerOffline, splitSentences, verifyOffline } from "../claims.ts";
import type { Allowance } from "../verify.ts";
import type { VerifyResult } from "../types.ts";
import { evaluateEmailGate } from "./emailGate.ts";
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
const CASUAL_PLAN_RE = /\b(?:lunch|dinner|coffee|breakfast|meet(?:ing)?|call you|see you|catch up|tomorrow|monday|tuesday|wednesday|thursday|friday|saturday|sunday|점심|저녁|커피|내일|다음주)\b/i;
const FACTUAL_ASSERTION_RE = /\b(?:met|did not|didn't|was|were|is|are|had|has|have|grew|fell|rose|increased|decreased|dropped|happy|unhappy|satisfied|approved|rejected|completed|failed|cancelled|canceled|launched|shipped|resigned|acquired|passed|won|lost)\b|\d/i;
const REDACTED_TOKEN_RE = /\[REDACTED_[A-Z0-9_]+\]/;
const RISKY_FILE_MENTION_RE =
  /(?:^|[\s"'`(])(?:\.env(?:\.[a-z0-9_-]+)?|id_(?:rsa|ed25519|ecdsa|dsa)|(?:credentials?|secrets?)\.(?:json|ya?ml|yml|txt|md)|wallet\.json|terraform\.tfstate|service[-_]?account[a-z0-9._-]*\.(?:json|key))(?=$|[\s"'`),.:;!?])/i;

function decisionOf(findings: Finding[]): GateDecision {
  if (findings.some((f) => f.severity === "block")) return "HOLD";
  if (findings.some((f) => f.severity === "warn")) return "REVIEW";
  return "CLEAR";
}

function isSubstantiveUncheckableSentence(s: string): boolean {
  const t = s.trim();
  if (t.length < 20 || t.endsWith("?")) return false;
  if (REDACTED_TOKEN_RE.test(t)) return false;
  if (GREETING_OR_SIGNOFF_RE.test(t) && !/\d/.test(t)) return false;
  const words = t.split(/\s+/).filter(Boolean);
  if (words.length < 5) return false;
  if (CASUAL_PLAN_RE.test(t) && !/\d/.test(t) && !/(?:revenue|profit|margin|sales|cost|trial|customer|goal|headcount|report|contract)/i.test(t)) {
    return false;
  }
  return FACTUAL_ASSERTION_RE.test(t);
}

/** Check if a contradicted offline verdict actually mismatched a metric noun absent from source (1-A guard). */
function hasUnmatchedMetricNoun(claimText: string, sourceText: string): boolean {
  const stop = new Set([
    "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "by", "at", "from", "is", "are", "was", "were",
    "it", "its", "this", "that", "as", "our", "your", "my", "we", "they", "total", "year", "last", "next", "grew", "grow",
    "rose", "rise", "increased", "increase", "fell", "fall", "dropped", "drop", "declined", "decline", "decreased", "decrease",
    "made", "up", "percent", "million", "billion", "thousand", "report", "annual", "according", "not", "no", "also",
  ]);
  const nounsOf = (s: string) =>
    normalize(s)
      .replace(/[^a-z가-힣\s]/g, " ")
      .split(/\s+/)
      .map((w) => w.replace(/(?<=[a-z]{4})s$/, ""))
      .filter((w) => w.length >= 4 && !stop.has(w));
  const cNouns = nounsOf(claimText);
  if (cNouns.length === 0) return false;
  const sNouns = new Set(nounsOf(sourceText));
  return cNouns.some((n) => !sNouns.has(n));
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

  // Extract claims strictly from server-side redacted text (raw secrets never reach AI/verifier).
  const safeBody = redactSensitiveText(payload.body ?? "").redacted;
  const safeSource = redactSensitiveText(payload.sourceFacts ?? "").redacted.trim();
  const split = splitAnswerOffline(safeBody, 25);
  const extracted = [...split.claims.map((c) => ({ id: c.id, text: c.text, context: c.context }))];

  // Repro A: when a source IS provided, also inspect substantive non-greeting sentences that splitAnswerOffline set aside.
  if (safeSource.length >= 20) {
    const seen = new Set(extracted.map((c) => normalize(c.text)));
    for (const s of split.uncheckable) {
      if (!seen.has(normalize(s)) && isSubstantiveUncheckableSentence(s)) {
        seen.add(normalize(s));
        extracted.push({ id: `su-${extracted.length + 1}`, text: s, context: "" });
      }
    }
    for (const s of splitSentences(safeBody)) {
      if (!seen.has(normalize(s)) && isSubstantiveUncheckableSentence(s)) {
        seen.add(normalize(s));
        extracted.push({ id: `ss-${extracted.length + 1}`, text: s, context: "" });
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
    // Repro C: concrete claims/figures with NO source pasted -> Needs your eyes (REVIEW), NEVER silent CLEAR.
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
      title: `${unverifiedCount} factual claim${unverifiedCount === 1 ? "" : "s"} not checked (no source provided)`,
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

        const metricMissing = vr.mode === "offline" && vr.verdict === "contradicted" && hasUnmatchedMetricNoun(c.text, safeSource);

        if (vr.checks?.judgesAgree === false) {
          disagreementCount += 1;
        }

        if (metricMissing) {
          unverifiedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "not_found",
            quote: "",
            explanation: "This metric or subject was not found in your source; check it manually.",
            judgesAgree: vr.checks?.judgesAgree ?? null,
            mode: vr.mode,
          });
        } else if (vr.verdict === "contradicted") {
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
        } else if (vr.verdict === "supported" && vr.quoteFound) {
          supportedCount += 1;
          claimItems.push({
            id: c.id,
            text: c.text,
            status: "supported",
            quote: vr.quote,
            explanation: vr.explanation,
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

    // Repro A & D: Any unmatched metric contradiction from offline gate where metric is absent from source -> downgrade to REVIEW instead of wrong substitute!
    for (let i = findings.length - 1; i >= 0; i -= 1) {
      const f = findings[i];
      if (f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION") {
        const m = f.explanation.match(/^Draft states "([^"]+)"/);
        const claimed = m ? m[1] : "";
        if (claimed && hasUnmatchedMetricNoun(claimed, safeSource) && !claimItems.some((c) => c.text === claimed && c.status === "contradicted")) {
          findings.splice(i, 1);
        }
      }
    }

    const uncheckedTotal = unverifiedCount + failedCount + skippedCount;
    if (uncheckedTotal > 0 && !findings.some((f) => f.id === "em-unverified-claims")) {
      const parts: string[] = [];
      if (unverifiedCount > 0) parts.push(`${unverifiedCount} not confirmed in source`);
      if (failedCount > 0) parts.push(`${failedCount} check failed`);
      if (skippedCount > 0) parts.push(`${skippedCount} skipped (over ${MAX_SERVER_CLAIMS}-claim cap)`);
      findings.push({
        id: "em-unverified-claims",
        workflow: "email",
        ruleId: "EMAIL_UNVERIFIED_CLAIMS",
        severity: "warn",
        title: `${uncheckedTotal} claim${uncheckedTotal === 1 ? "" : "s"} need your eyes (${parts.join(", ")})`,
        evidence: claimItems
          .filter((c) => c.status === "not_found" || c.status === "failed" || c.status === "skipped")
          .slice(0, 2)
          .map((c) => c.text)
          .join(" | ")
          .slice(0, 180),
        explanation: "These statements could not be verified automatically from the provided source.",
        suggestedFix: "Confirm each item against your source directly before approving.",
        autoFixable: false,
        fieldPath: "body",
      });
    }
  }

  const factCheck: EmailFactCheckSummary = {
    mode: usedAi ? "rules+bedrock" : "rules",
    totalClaims: extracted.length,
    checkedClaims: Math.min(extracted.length, safeSource.length >= 20 ? MAX_SERVER_CLAIMS : 0) - failedCount,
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
