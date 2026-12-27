// Server-only unified email verdict orchestrator (rules + fact-check / optional Bedrock).
// Single source of truth for gateDecision: clients NEVER override or supply AI verdicts.
// R11 fixes:
//   1) When a source (>=20 chars) is pasted, EVERY body sentence not explicitly a greeting/sign-off/
//      signature/question/scheduling/boilerplate line is checked (no <25-char or non-numeric silent skip).
//   2) Verified AI consensus: rules `not_found` is unknown (not a conflict); AI `supported` + exact quote +
//      code checks + passed `audit` (without hard rule mismatch) returns `supported`. AI-only contradiction
//      requires `audit` confirmation for `HOLD`, else `REVIEW`.
//   3) Concurrency pool = 4 preserving body order, with whole-request 8s AbortController timeout -> REVIEW.
//   4) Per-actual-Bedrock-call rate-limit accounting via `consumeBudget` callback.
// Do NOT re-export from lib/guardian/index.ts (keeps server-only AI dependencies out of client bundle).

import { normalize, splitAnswerOffline, splitSentences, verifyOffline } from "../claims.ts";
import type { Allowance, VerifyClaimOptions } from "../verify.ts";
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
  NotCheckedItem,
} from "./types.ts";

const MAX_SERVER_CLAIMS = 12;
const MAX_CONCURRENCY = 4;
const DEFAULT_TIMEOUT_MS = 8000;

const GREETING_LINE_RE =
  /^(?:hi|hello|hey|dear|good\s+(?:morning|afternoon|evening)|team|everyone|all|folks|안녕하세요)[,!\s]/i;
const SIGNOFF_LINE_RE =
  /^(?:best(?:\s+regards|\s+wishes)?|regards|kind\s+regards|warm\s+regards|thanks|thank\s+you|many\s+thanks|cheers|sincerely|talk\s+soon|see\s+you(?:\s+soon)?|감사합니다|수고하세요|드림|올림)[,.!\s]*$/i;
const BOILERPLATE_REQUEST_RE =
  /^(?:let\s+me\s+know\s+(?:if|when|whether)\b|please\s+(?:let\s+me\s+know|send|share|point\s+me|check\s+on|take\s+a\s+look|review\s+when|adjust\s+the|keep\s+the|feel\s+free\s+to\s+reach\s+out|notify|forward|reply)\b|feel\s+free\s+to\s+(?:reach\s+out|reply|ask|ping|call|email)\b|just\s+(?:bumping\s+this\s+thread|following\s+up|checking\s+in|a\s+quick\s+reminder)\b|could\s+you\s+|can\s+you\s+|would\s+you\s+|hope\s+(?:you(?:'re|\s+are)|this\s+finds\s+you)\b|looking\s+forward\s+to\b|thank\s+you\s+for\b|thanks\s+for\b)/i;
const CASUAL_PLAN_RE =
  /\b(?:lunch|dinner|coffee|breakfast|meet(?:ing)?|call you|see you|catch up|tomorrow|monday|tuesday|wednesday|thursday|friday|saturday|sunday|sprint sync|grab|pickup|1:1|works well on my end|are you free|점심|저녁|커피|내일|다음주)\b/i;
const FACTUAL_BUSINESS_TERM_RE =
  /\b(?:revenue|profit|margin|sales|cost|trial|customer|goal|headcount|report|contract|acquisition|layoffs?|resigned|backup|shipping|return|refund|cancel|policy|contractor|employee|sla|uptime|fee|price|pricing|discount|payroll|migration|failover|data|stored|stays?|lead(?:s|ing)?|grant|budget|pilot|capex|tax|credit|bonus|installment|invoice|payment)\b/i;
const FACTUAL_ASSERTION_RE =
  /\b(?:met|did not|didn't|was|were|is|are|had|has|have|grew|fell|rose|increased|decreased|dropped|happy|unhappy|satisfied|approved|rejected|completed|failed|cancelled|canceled|launched|shipped|resigned|stepped down|fired|terminated|appointed|acquired|acquisition|merged|merger|bankrupt|sued|lawsuit|indicted|fined|layoffs?|breach|hacked|leaked|signed|closed|won|lost)\b|\d/i;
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

function isPureGreetingOrSignoff(s: string): boolean {
  const t = stripUrls(s);
  if (!t) return true;
  if (SIGNOFF_LINE_RE.test(t)) return true;
  // Standalone 1-2 word signature name line (no digits, punctuation only commas/periods, short alphabetic words).
  if (/^[A-Z][a-zA-Z.'-]{1,20}(?:\s+[A-Z][a-zA-Z.'-]{1,20})?$/.test(t) && !FACTUAL_BUSINESS_TERM_RE.test(t)) {
    return true;
  }
  // Short greeting line like "Hi team," or "Dear Maya," with no factual clause attached.
  if (GREETING_LINE_RE.test(t) && t.length <= 42 && !/\d/.test(t) && !/[.!].+\w/.test(t) && !FACTUAL_BUSINESS_TERM_RE.test(t)) {
    return true;
  }
  if (/^(?:hi|hello|hey|dear)\s+[A-Za-z][A-Za-z\s.'-]{0,24}[,!:]?$/i.test(t) && !FACTUAL_BUSINESS_TERM_RE.test(t)) {
    return true;
  }
  return false;
}

function isBenignNonClaimLine(s: string): boolean {
  const t = stripUrls(s);
  if (!t || t.length < 4) return true;
  if (isPureGreetingOrSignoff(t)) return true;
  if (t.endsWith("?")) return true;
  if (BENIGN_ID_OR_REMINDER_RE.test(t) && !MATERIAL_EVENT_RE.test(t) && !FACTUAL_BUSINESS_TERM_RE.test(t)) return true;
  if (/^\s*(?:order|tracking)\s*(?:code|id|#)?\s*[:#]?\s*[A-Z0-9-]{4,}\b/i.test(t) && !MATERIAL_EVENT_RE.test(t)) return true;
  if (/^(?:open|visit|see)\s*\.?$/i.test(t)) return true;
  if (CASUAL_PLAN_RE.test(t) && !FACTUAL_BUSINESS_TERM_RE.test(t) && !MATERIAL_EVENT_RE.test(t)) {
    return true;
  }
  return false;
}

const GREETING_ONLY_RE =
  /^(?:(?:hi|hello|hey|dear|good\s+(?:morning|afternoon|evening))(?:\s+[\p{L}.'-]+){0,3}|team|everyone|all|folks)\s*[,!:.]*$/iu;

/** R12: with a source pasted, only a bare greeting or sign-off is skipped ("Hi all,"), never "All staff get the stipend." */
function isSourceBackedGreeting(t: string): boolean {
  if (SIGNOFF_LINE_RE.test(t) || GREETING_ONLY_RE.test(t)) return true;
  return /^[A-Z][a-zA-Z.'-]{1,20}(?:\s+[A-Z][a-zA-Z.'-]{1,20})?$/.test(t) && !FACTUAL_BUSINESS_TERM_RE.test(t);
}

const WEEKDAY_RE = /\b(?:mon|tues|wednes|thurs|fri|satur|sun)days?\b/i;
const SMALL_TALK_START_RE = /^(?:see you|talk (?:to you|soon)|catch up|let's|looking forward|have a (?:great|good|nice))\b/i;
const FILLER_RE = /^(?:this|that|with|your|have|will|from|then|there|been|about|see|you|the|and|for|are|our|can|let|today|tomorrow)$/;

/** True when a day or meal sentence may state something the source covers, so it must be checked rather than skipped. */
function mayRestateSource(t: string, safeSource: string): boolean {
  if (SMALL_TALK_START_RE.test(t) && !/\d/.test(t)) return false;
  if (WEEKDAY_RE.test(t) && WEEKDAY_RE.test(safeSource)) return true;
  const stems = (s: string) =>
    (normalize(s).match(/[\p{L}\d]{3,}/gu) ?? []).filter((w) => !FILLER_RE.test(w)).map((w) => w.slice(0, 5));
  const src = new Set(stems(safeSource));
  return stems(t).some((w) => src.has(w));
}

/**
 * R11 Problem 1 classifier for source-backed emails:
 * Marks a sentence `non_claim` ONLY for greetings, sign-offs, signature names, questions,
 * scheduling/social lines, or pure closing requests with zero factual assertions.
 * Anything ambiguous is treated as `claim` so Bedrock / REVIEW never skips it!
 */
function isSourceBackedNonClaim(s: string, safeSource: string): boolean {
  const t = stripUrls(s);
  if (!t || t.length < 4) return true;
  if (REDACTED_TOKEN_RE.test(t)) return true;
  if (isSourceBackedGreeting(t)) return true;
  if (t.endsWith("?")) return true;
  // R12: a day or meal word only means small talk when the sentence has nothing in common with the source.
  if (
    CASUAL_PLAN_RE.test(t) &&
    !FACTUAL_BUSINESS_TERM_RE.test(t) &&
    !MATERIAL_EVENT_RE.test(t) &&
    !mayRestateSource(t, safeSource)
  ) {
    return true;
  }
  // Pure polite request / closing prompt without embedded figures or factual claims.
  if (
    BOILERPLATE_REQUEST_RE.test(t) &&
    !/\d/.test(t) &&
    !MATERIAL_EVENT_RE.test(t) &&
    !/\b(?:refund|cancel|warranty|guarantee|free|only|exclude|excluded|deadline|approved|live|completed|costs?|billed|covers?|applies?|runs?|stays?)\b/i.test(t)
  ) {
    return true;
  }
  return false;
}

function isSubstantiveUncheckableSentence(s: string): boolean {
  const t = stripUrls(s);
  if (t.length < 8 || t.endsWith("?")) return false;
  if (REDACTED_TOKEN_RE.test(t)) return false;
  if (isPureGreetingOrSignoff(t)) return false;
  if (isBenignNonClaimLine(s)) return false;
  const words = t.split(/\s+/).filter(Boolean);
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

/** Deterministic non-numeric hard mismatch guard (AI must NOT overturn period/scope/negation swaps). */
const HARD_PERIOD_GROUPS: string[][] = [
  ["weekly", "monthly", "daily", "hourly", "quarterly", "annual", "annually", "biweekly", "semimonthly"],
];
function hasNonNumericHardMismatch(claimText: string, safeSource: string): boolean {
  const cNorm = normalize(claimText);
  const sNorm = normalize(safeSource);
  // Period swap: claim names a cadence absent from source while source names a different cadence in same group.
  for (const group of HARD_PERIOD_GROUPS) {
    const cHits = group.filter((w) => new RegExp(`\\b${w}\\b`).test(cNorm));
    const sHits = group.filter((w) => new RegExp(`\\b${w}\\b`).test(sNorm));
    if (cHits.length > 0 && sHits.length > 0 && cHits.every((w) => !sHits.includes(w))) {
      return true;
    }
  }
  // Negation / exclusion mismatch against single matching source sentence.
  const cWords = new Set(cNorm.replace(/[^a-z0-9\s]/g, " ").split(/\s+/).filter((w) => w.length >= 4));
  for (const sen of splitSentences(safeSource)) {
    const sSen = normalize(sen);
    const sWords = sSen.replace(/[^a-z0-9\s]/g, " ").split(/\s+/).filter((w) => w.length >= 4);
    const shared = sWords.filter((w) => cWords.has(w));
    if (shared.length >= 2) {
      const cNeg = /\b(?:not|no|never|cannot|can't|without|excludes?|excluded)\b/.test(cNorm);
      const sNeg = /\b(?:not|no|never|cannot|can't|without|excludes?|excluded)\b/.test(sSen);
      if (cNeg !== sNeg && !/\b(?:not\s+yet|not\s+per)\b/.test(sSen)) return true;
      // "all/every/any" when source restricts with "only"
      if (/\b(?:all|every|any)\b/.test(cNorm) && /\bonly\b/.test(sSen) && !/\bonly\b/.test(cNorm)) return true;
    }
  }
  return false;
}

export interface ServerEmailVerifyOptions {
  nowIso?: string;
  allowance?: Allowance;
  viewerIp?: string;
  timeoutMs?: number;
  verifier?: (
    claim: string,
    context: string,
    excerpt: string,
    allowance: Allowance,
    opts?: VerifyClaimOptions,
  ) => Promise<VerifyResult>;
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
  let consumeBudget: (() => Allowance) | undefined = undefined;
  const safeSourceCheck = redactSensitiveText(payload.sourceFacts ?? "").redacted.trim();

  if (opts.allowance === undefined && !opts.verifier && safeSourceCheck.length >= 20 && opts.viewerIp) {
    try {
      const [{ aiConfigured }, { allowAi }] = await Promise.all([
        import("../ai.ts"),
        import("../rate-limit.ts"),
      ]);
      if (aiConfigured()) {
        allowance = "ok";
        consumeBudget = () => allowAi(opts.viewerIp!);
      } else {
        allowance = "per_ip";
      }
    } catch {
      allowance = "per_ip";
    }
  }

  const verifier =
    opts.verifier ??
    (async (
      claim: string,
      context: string,
      excerpt: string,
      allow: Allowance,
      vOpts?: VerifyClaimOptions,
    ): Promise<VerifyResult> => {
      if (allow === "ok") {
        const mod = await import("../verify.ts");
        return mod.verifyClaim(claim, context, excerpt, allow, vOpts);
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

  const safeBody = redactSensitiveText(payload.body ?? "").redacted;
  const safeSource = safeSourceCheck;
  const bodyForClaims = safeBody.replace(URL_RE, " ");
  const hasSource = safeSource.length >= 20;

  let extracted: { id: string; text: string; context: string }[] = [];
  let nonClaimCount = 0;
  const notChecked: NotCheckedItem[] = [];
  const seenNotChecked = new Set<string>();

  if (hasSource) {
    // R11 Problem 1: when a source is pasted, preserve body sentence order and NEVER drop <25-char or non-numeric statements!
    const allSentences = splitSentences(bodyForClaims);
    const seen = new Set<string>();
    for (let i = 0; i < allSentences.length; i += 1) {
      const clean = stripUrls(allSentences[i]);
      if (!clean) continue;
      if (isSourceBackedNonClaim(clean, safeSource)) {
        nonClaimCount += 1;
        // R13: surface non-greeting skipped sentences (redacted, deduped, capped at 20) without altering verdicts.
        if (!isSourceBackedGreeting(clean) && clean.length >= 4 && !REDACTED_TOKEN_RE.test(clean) && notChecked.length < 20) {
          const safeText = redactSensitiveText(clean).redacted;
          const ncKey = normalize(safeText);
          if (ncKey && !seenNotChecked.has(ncKey)) {
            seenNotChecked.add(ncKey);
            notChecked.push({ kind: "body", text: safeText });
          }
        }
        continue;
      }
      const key = normalize(clean);
      if (seen.has(key)) continue;
      seen.add(key);
      extracted.push({ id: `s-${extracted.length + 1}`, text: clean, context: "" });
    }
  } else {
    // No source pasted: keep existing substantive-assertion filter so casual/order-ID emails stay CLEAR.
    const split = splitAnswerOffline(bodyForClaims, 25);
    extracted = split.claims
      .filter((c) => !isBenignNonClaimLine(c.text) && !REDACTED_TOKEN_RE.test(c.text))
      .map((c) => ({ id: c.id, text: c.text, context: c.context }));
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
  }

  let claimItems: EmailClaimCheckItem[] = [];
  let supportedCount = 0;
  let contradictedCount = 0;
  let unverifiedCount = 0;
  let disagreementCount = 0;
  let failedCount = 0;
  let skippedCount = 0;
  let timedOutCount = 0;
  let bedrockCalls = 0;
  let usedAi = false;
  let limited = "";
  let aiFailed = false;

  if (hasSource && extracted.length === 0) {
    // Check if there is any non-greeting, non-question text left in the body; if so, NEVER emit green CLEAR.
    const nonGreetingLeft = splitSentences(bodyForClaims).filter((s) => {
      const clean = stripUrls(s);
      return clean && !isPureGreetingOrSignoff(clean) && !clean.endsWith("?") && !REDACTED_TOKEN_RE.test(clean);
    });
    if (nonGreetingLeft.length > 0) {
      findings.push({
        id: "em-no-claims-checked",
        workflow: "email",
        ruleId: "EMAIL_NO_CLAIMS_CHECKED",
        severity: "warn",
        title: "Nothing here was checked against your source",
        evidence: nonGreetingLeft[0].slice(0, 120),
        explanation: "A source excerpt was provided, but no statements were checked automatically. Review the email manually before sending.",
        suggestedFix: "Confirm the wording matches your source directly before approving.",
        autoFixable: false,
        fieldPath: "body",
      });
    }
  } else if (extracted.length > 0 && !hasSource) {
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
  } else if (extracted.length > 0 && hasSource) {
    const toVerify = extracted.slice(0, MAX_SERVER_CLAIMS);
    const skipped = extracted.slice(MAX_SERVER_CLAIMS);

    // R11 Problem 3: concurrency pool = 4 with whole-request AbortController timeout (default 8s), preserving exact body order.
    const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), timeoutMs);
    const outcomes = new Array<{
      item: EmailClaimCheckItem;
      extraFinding?: Finding;
      usedAi?: boolean;
      limited?: string;
      aiFailed?: boolean;
      timedOut?: boolean;
      disagree?: boolean;
      aiConfirmed?: boolean;
      callsCount?: number;
      statusBucket: "supported" | "contradicted" | "unverified" | "failed";
    }>(toVerify.length);

    let nextIdx = 0;
    const runWorker = async () => {
      while (true) {
        const idx = nextIdx;
        nextIdx += 1;
        if (idx >= toVerify.length) return;
        const c = toVerify[idx];

        if (ctrl.signal.aborted) {
          outcomes[idx] = {
            statusBucket: "failed",
            aiFailed: true,
            timedOut: true,
            item: {
              id: c.id,
              text: c.text,
              status: "failed",
              quote: "",
              explanation: "Verification timed out before checking this statement; review manually.",
              judgesAgree: null,
              mode: "none",
            },
          };
          continue;
        }

        try {
          const vr = await verifier(c.text, c.context, safeSource, allowance, {
            abortSignal: ctrl.signal,
            consumeBudget,
          });
          const callsCount =
            (vr.calls?.judge ?? 0) +
            (vr.calls?.audit ?? 0) +
            (vr.calls?.fixRecheck ?? 0) +
            (vr.calls?.guardrail ?? 0);
          const timedOutHere = Boolean(ctrl.signal.aborted && vr.aiFailed);

          const isHardNonFigure =
            vr.verdict === "contradicted" &&
            vr.mode === "offline" &&
            /unit doesn't|says the opposite|quoted words|went up|went down|stayed the same/i.test(vr.explanation);

          const verbatimQuote = isVerbatimSupportedInSource(c.text, safeSource);
          const subClauses = splitCompoundClauses(c.text);
          const clauseEvals = subClauses.map((sc) => evaluateClauseAgainstSource(sc, safeSource));
          const hasStructured = clauseEvals.some((ev) => ev.status !== "unknown");
          const contraClause = clauseEvals.find((ev) => ev.status === "contradicted");
          const mismatchClause = clauseEvals.find((ev) => ev.status === "mismatch");
          const hardClauseMismatch = clauseEvals.some((ev) => ev.status === "mismatch" && ev.hardRuleMismatch !== false);
          const allStructuredSupported = hasStructured && clauseEvals.every((ev) => ev.status === "supported");
          const nonNumHard = hasNonNumericHardMismatch(c.text, safeSource);
          const hardMismatch = hardClauseMismatch || nonNumHard;

          const baseMeta = {
            usedAi: vr.mode === "ai",
            limited: vr.limited || "",
            aiFailed: Boolean(vr.aiFailed),
            timedOut: timedOutHere,
            disagree: vr.checks?.judgesAgree === false,
            aiConfirmed: vr.mode === "ai" && vr.verdict === "supported" && vr.quoteFound && vr.checks?.auditPassed === true,
            callsCount,
          };

          if (verbatimQuote && !isHardNonFigure && vr.verdict !== "contradicted" && vr.checks?.judgesAgree !== false && !nonNumHard) {
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "supported",
              item: {
                id: c.id,
                text: c.text,
                status: "supported",
                quote: verbatimQuote,
                explanation: "Matches the source sentence directly.",
                judgesAgree: vr.checks?.judgesAgree ?? null,
                mode: vr.mode,
              },
            };
            continue;
          }

          if (isHardNonFigure) {
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "contradicted",
              item: {
                id: c.id,
                text: c.text,
                status: "contradicted",
                quote: vr.quote && vr.quoteFound ? vr.quote : "",
                explanation: vr.explanation,
                judgesAgree: vr.checks?.judgesAgree ?? null,
                mode: vr.mode,
              },
              extraFinding: {
                id: `em-fact-srv-${idx + 1}`,
                workflow: "email",
                ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
                severity: "block",
                title: "Email claim contradicts the provided source",
                evidence: vr.quote && vr.quoteFound ? redactSensitiveText(vr.quote).redacted : redactSensitiveText(c.text).redacted,
                explanation: `Draft states "${redactSensitiveText(c.text).redacted}" — ${redactSensitiveText(vr.explanation).redacted}`,
                suggestedFix: "Review the source quote and correct the claim before sending.",
                autoFixable: false,
                fieldPath: "body",
              },
            };
          } else if (contraClause) {
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "contradicted",
              item: {
                id: c.id,
                text: c.text,
                status: "contradicted",
                quote: contraClause.quote,
                explanation: contraClause.reason || vr.explanation,
                judgesAgree: vr.checks?.judgesAgree ?? null,
                mode: vr.mode,
                closestSourceHint: contraClause.closestHint,
              },
              extraFinding: {
                id: `em-fact-srv-${idx + 1}`,
                workflow: "email",
                ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
                severity: "block",
                title: "Email claim contradicts the provided source",
                evidence: redactSensitiveText(contraClause.quote || c.text).redacted,
                explanation: `Draft states "${redactSensitiveText(c.text).redacted}" — ${redactSensitiveText(contraClause.reason || vr.explanation).redacted}`,
                suggestedFix: "Review the source quote and correct the figure before sending.",
                autoFixable: false,
                fieldPath: "body",
              },
            };
          } else if (vr.verdict === "contradicted" && vr.mode === "ai") {
            // R11 Problem 2: AI-only contradiction requires audit confirmation for HOLD; otherwise REVIEW!
            if (vr.checks?.auditContradicted === false) {
              outcomes[idx] = {
                ...baseMeta,
                statusBucket: "unverified",
                item: {
                  id: c.id,
                  text: c.text,
                  status: "not_found",
                  quote: vr.quote && vr.quoteFound ? vr.quote : "",
                  explanation: `Bedrock flagged a possible mismatch, not confirmed by the second check — please confirm against the source.`,
                  judgesAgree: vr.checks?.judgesAgree ?? null,
                  mode: vr.mode,
                },
              };
            } else {
              outcomes[idx] = {
                ...baseMeta,
                statusBucket: "contradicted",
                item: {
                  id: c.id,
                  text: c.text,
                  status: "contradicted",
                  quote: vr.quote && vr.quoteFound ? vr.quote : "",
                  explanation: vr.explanation,
                  judgesAgree: vr.checks?.judgesAgree ?? null,
                  mode: vr.mode,
                },
                extraFinding: {
                  id: `em-fact-srv-${idx + 1}`,
                  workflow: "email",
                  ruleId: "EMAIL_SOURCE_FACT_CONTRADICTION",
                  severity: "block",
                  title: "Email claim contradicts the provided source",
                  evidence: vr.quote && vr.quoteFound ? redactSensitiveText(vr.quote).redacted : redactSensitiveText(c.text).redacted,
                  explanation: `Draft states "${redactSensitiveText(c.text).redacted}" — ${redactSensitiveText(vr.explanation).redacted}`,
                  suggestedFix: "Review the source quote and correct the claim before sending.",
                  autoFixable: false,
                  fieldPath: "body",
                },
              };
            }
          } else if (vr.mode === "ai" && vr.verdict === "supported" && vr.quoteFound && vr.checks?.auditPassed === true && vr.checks?.judgesAgree !== false && !hardMismatch) {
            // R11 Problem 2: Verified AI consensus (exact quote + passed audit + no hard mismatch) -> supported!
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "supported",
              item: {
                id: c.id,
                text: c.text,
                status: "supported",
                quote: vr.quote,
                explanation: vr.explanation || "Verified against the source quote by Bedrock and second-check audit.",
                judgesAgree: vr.checks?.judgesAgree ?? true,
                mode: vr.mode,
              },
            };
          } else if (vr.mode === "ai" && vr.verdict === "supported" && vr.quoteFound && hardMismatch) {
            // Hard rule mismatch (period, direction, role, qualifier, negation): AI cannot overturn -> REVIEW with exact phrasing!
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "unverified",
              item: {
                id: c.id,
                text: c.text,
                status: "not_found",
                quote: vr.quote,
                explanation: "Bedrock found support for this in your source. The wording differs, so please confirm.",
                judgesAgree: vr.checks?.judgesAgree ?? null,
                mode: vr.mode,
                closestSourceHint: mismatchClause?.closestHint,
              },
            };
          } else if (mismatchClause) {
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "unverified",
              item: {
                id: c.id,
                text: c.text,
                status: "not_found",
                quote: mismatchClause.quote,
                explanation: mismatchClause.reason || "This metric, qualifier, or relation could not be matched exactly in your source.",
                judgesAgree: vr.checks?.judgesAgree ?? null,
                mode: vr.mode,
                closestSourceHint: mismatchClause.closestHint,
              },
            };
          } else if (vr.checks?.judgesAgree === false) {
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "unverified",
              item: {
                id: c.id,
                text: c.text,
                status: "not_found",
                quote: vr.quote && vr.quoteFound ? vr.quote : "",
                explanation: vr.explanation || "AI and built-in rules disagreed on this claim.",
                judgesAgree: false,
                mode: vr.mode,
              },
            };
          } else if (allStructuredSupported || (vr.verdict === "supported" && vr.quoteFound && !hasStructured && vr.mode === "offline")) {
            const quote = allStructuredSupported
              ? [...new Set(clauseEvals.map((ev) => ev.quote).filter(Boolean))].join(" ")
              : vr.quote;
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "supported",
              item: {
                id: c.id,
                text: c.text,
                status: "supported",
                quote,
                explanation: allStructuredSupported ? "Every figure, metric, relation, and period matches the source sentence." : vr.explanation,
                judgesAgree: vr.checks?.judgesAgree ?? null,
                mode: vr.mode,
              },
            };
          } else {
            outcomes[idx] = {
              ...baseMeta,
              statusBucket: "unverified",
              item: {
                id: c.id,
                text: c.text,
                status: "not_found",
                quote: vr.quote && vr.quoteFound ? vr.quote : "",
                explanation: vr.explanation,
                judgesAgree: vr.checks?.judgesAgree ?? null,
                mode: vr.mode,
                closestSourceHint: clauseEvals.find((ev) => ev.closestHint)?.closestHint,
              },
            };
          }
        } catch {
          outcomes[idx] = {
            statusBucket: "failed",
            aiFailed: true,
            timedOut: ctrl.signal.aborted,
            item: {
              id: c.id,
              text: c.text,
              status: "failed",
              quote: "",
              explanation: ctrl.signal.aborted
                ? "Verification timed out while checking this statement; review manually."
                : "Claim check failed due to a temporary error; verify this sentence manually.",
              judgesAgree: null,
              mode: "none",
            },
          };
        }
      }
    };

    try {
      const workerCount = Math.min(MAX_CONCURRENCY, toVerify.length);
      await Promise.all(Array.from({ length: workerCount }, () => runWorker()));
    } finally {
      clearTimeout(timer);
    }

    // R12: the word-level "says the opposite" rule can misread synonyms ("ineligible" vs "not reimbursable").
    // When Bedrock found word-for-word support and the second check passed, it asks for review instead of blocking.
    for (const out of outcomes) {
      if (!out.aiConfirmed) continue;
      for (let i = findings.length - 1; i >= 0; i -= 1) {
        const f = findings[i];
        if (
          f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" &&
          f.title === "Email claim contradicts the provided source" &&
          /says the opposite/i.test(f.explanation) &&
          f.explanation.startsWith(`Draft states "${redactSensitiveText(out.item.text).redacted}"`)
        ) {
          findings.splice(i, 1);
        }
      }
    }

    // Aggregate in exact body sentence order.
    for (const out of outcomes) {
      claimItems.push(out.item);
      if (out.statusBucket === "supported") supportedCount += 1;
      else if (out.statusBucket === "contradicted") contradictedCount += 1;
      else if (out.statusBucket === "failed") failedCount += 1;
      else unverifiedCount += 1;
      if (out.usedAi) usedAi = true;
      if (out.limited) limited = out.limited;
      if (out.aiFailed) aiFailed = true;
      if (out.timedOut) timedOutCount += 1;
      if (out.disagree) disagreementCount += 1;
      bedrockCalls += out.callsCount ?? 0;
      if (
        out.extraFinding &&
        !findings.some((f) => f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.explanation.includes(out.item.text))
      ) {
        findings.push(out.extraFinding);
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

    if (aiFailed || limited || timedOutCount > 0) {
      findings.push({
        id: "em-ai-incomplete",
        workflow: "email",
        ruleId: "EMAIL_AI_CHECK_INCOMPLETE",
        severity: "warn",
        title: limited
          ? "AI call limit reached — rules-only fallback used"
          : timedOutCount > 0
            ? `AI check timed out on ${timedOutCount} statement${timedOutCount === 1 ? "" : "s"} — review required`
            : "AI check did not complete — review required",
        evidence: limited ? `limit=${limited}` : timedOutCount > 0 ? `timedOut=${timedOutCount}` : "aiFailed=true",
        explanation: "An enabled AI check failed, timed out, or hit its per-call budget, so this draft needs your review.",
        suggestedFix: "Compare the source quote manually or retry shortly.",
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

  const uncheckedCount = unverifiedCount + failedCount + skippedCount;
  const checkedClaims = Math.max(0, Math.min(extracted.length, hasSource ? MAX_SERVER_CLAIMS : 0) - failedCount);

  // R13: prepend subject line to notChecked when source is present and rules did not flag the subject.
  if (hasSource) {
    const safeSubject = redactSensitiveText(payload.subject ?? "").redacted.replace(/[\r\n]+/g, " ").trim();
    const subjectFlaggedByRules = findings.some(
      (f) => f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.fieldPath === "subject",
    );
    if (safeSubject && !subjectFlaggedByRules) {
      notChecked.unshift({ kind: "subject", text: safeSubject });
    }
  }

  const factCheck: EmailFactCheckSummary = {
    mode,
    totalClaims: extracted.length,
    checkedClaims,
    supportedCount,
    contradictedCount,
    unverifiedCount,
    disagreementCount,
    failedCount,
    skippedCount,
    limited,
    aiFailed,
    nonClaimCount,
    uncheckedCount,
    timedOutCount,
    bedrockCalls,
    ...(notChecked.length > 0 ? { notChecked } : {}),
    claims: claimItems,
  };

  return {
    ...base,
    gateDecision: decisionOf(findings),
    findings: findings.map(sanitizeFinding),
    factCheck,
  };
}
