// Shared pure-TS structured fact matcher used identically by emailGate.ts and emailServerCheck.ts.
// Client-safe (zero node:* imports).
// R9 rule-freeze design:
//   1) Tiny NEUTRAL_ALLOWLIST instead of broad STOPWORDS — any residual word in the email absent from the
//      matched source sentence (or any meaning-bearing restrictor in the source missing from the email)
//      routes to REVIEW rather than silent CLEAR or unsafe auto-fix.
//   2) Per-figure `from` / `to` / `by` role binding and level-vs-delta separation.
//   3) Whole-phrase currency/scale replacement so "$12 billion" -> "$12 million" never corrupts units.

import { financialReview, figuresIn, normalize, splitSentences, type Figure } from "../claims.ts";

export type FigureRelation = "change_rate" | "share" | "amount" | "level" | "unknown";
export type FigureDirection = "up" | "down" | "steady" | "unknown";
export type FigureRole = "from" | "to" | "by" | "none";

export interface StructuredFigure extends Figure {
  rawToken: string;
  surface: string; // exact phrase as written in the sentence (e.g. "$12 million", "14%", "42 ms")
  relation: FigureRelation;
  direction: FigureDirection;
  role: FigureRole;
}

export interface ClosestSourceHint {
  emailFigure: string;
  sourceFigure: string;
  quote: string;
}

const YEAR_RE = /\b(1[5-9]\d{2}|20\d{2})\b/g;
const YEAR_NUM_RE = /^(1[5-9]\d{2}|20\d{2})$/;

const LEAD_PREFIX_RE =
  /^(?:(?:great|good|big|exciting|quick|brief|important|fyi|update|note|heads[- ]up|reminder|follow[- ]?up|hi|hello|hey|dear)\b[^:!\n]{0,30}[:!]\s+|(?:to confirm|per the [^,]+,|as (?:a |an )?(?:quick )?(?:follow[- ]?up|recap|note)[^,]*,|according to [^,]+,|for [^,]+ review,)\s+)/i;

const CAUSAL_TAIL_RE =
  /,\s*(?:driven|caused|led|fueled|boosted|hurt|supported|offset|reflecting|owing|due|thanks|because|as a result|which|keeping|giving)\b.*$/i;

const UP_WORDS = new Set(["grew", "grow", "grows", "growth", "rose", "rise", "rises", "increased", "increase", "increases", "climbed", "climb", "jumped", "jump", "expanded", "expand", "up", "higher", "surged", "doubled", "tripled", "accelerated"]);
const DOWN_WORDS = new Set(["fell", "fall", "falls", "dropped", "drop", "drops", "declined", "decline", "declines", "decreased", "decrease", "decreases", "shrank", "shrunk", "cut", "lower", "reduced", "reduction", "dipped", "dip", "down", "slid", "halved"]);
const STEADY_WORDS = new Set(["unchanged", "steady", "flat", "held", "kept", "maintained", "stayed", "constant"]);
const SHARE_WORDS_RE = /\b(?:made up|make up|accounted for|account for|accounts for|of the total|of total|share of|portion of|percent of|percentage of|represented|constituted|composed|split|mix|was\s+\d+(?:\.\d+)?%\s+of)\b/i;
const AMOUNT_VERBS = new Set(["reached", "reach", "totaled", "totalled", "totaling", "stood", "came", "ended"]);

const UP_WORDS_RE = /\b(?:grew|grow|grows|growth|rose|rise|rises|increased|increase|increases|climbed|climb|jumped|jump|expanded|expand|up|higher|surged|doubled|tripled|accelerated)\b/i;
const DOWN_WORDS_RE = /\b(?:fell|fall|falls|dropped|drop|drops|declined|decline|declines|decreased|decrease|decreases|shrank|shrunk|cut|lower|reduced|reduction|dipped|dip|down|slid|halved)\b/i;
const STEADY_WORDS_RE = /\b(?:unchanged|steady|flat|held|kept|maintained|stayed|constant)\b/i;

const CURRENCY_UNITS = new Set(["$", "€", "£", "¥", "₩"]);

// Deliberately tiny allowlist — NEVER add period, modality, comparator, negation, or scope words here!
const NEUTRAL_ALLOWLIST = new Set([
  "the", "a", "an", "our", "your", "my", "we", "they", "it", "its", "their", "this", "that", "these", "those",
  "is", "are", "was", "were", "be", "been", "being", "and", "or", "of", "in", "on", "at", "for", "with", "as", "also",
  "to", "from", "by", "million", "billion", "thousand", "trillion", "percent", "cent", "usd", "eur", "gbp", "krw", "jpy",
]);

// Meaning-bearing restrictors checked in REVERSE (source -> email): if the source carries one, the email must too.
const SOURCE_RESTRICTORS = new Set([
  "monthly", "annual", "annually", "quarterly", "weekly", "daily", "hourly",
  "not", "no", "never", "without", "only", "except", "excluding", "excludes", "unless",
  "over", "under", "above", "below", "more", "less", "minimum", "maximum", "least", "most",
  "expected", "projected", "estimated", "forecast", "planned", "target", "tentative", "pending",
  "may", "might", "could", "would", "will", "should", "conditional",
  "before", "after", "per", "nearly", "almost", "roughly", "approximately", "around", "about",
]);

const NON_ORG_LEADING_WORDS = new Set([
  "monthly", "annual", "annually", "quarterly", "weekly", "daily", "hourly",
  "expected", "projected", "estimated", "forecast", "planned", "target", "total", "overall", "global", "regional",
  "domestic", "international", "europe", "european", "emea", "apac", "asia", "asian", "north", "south", "america",
  "subscription", "recurring", "enterprise", "consumer", "commercial", "hardware", "software", "cloud", "services",
  "gross", "net", "operating", "adjusted", "retail", "wholesale", "online", "offline", "digital",
  "first", "second", "third", "fourth", "last", "next", "current", "prior", "previous", "new", "average", "median",
  "the", "our", "your", "their", "its", "this", "that", "revenue", "sales", "profit", "margin", "income", "headcount",
  "cost", "costs", "churn", "growth", "market", "company", "business", "unit", "customer", "customers", "fee", "price",
  "discount", "orders", "order",
]);

const QUALIFIER_WORDS = new Set([
  "subscription", "recurring", "enterprise", "consumer", "mid-market", "smb", "commercial",
  "europe", "european", "emea", "apac", "asia", "asian", "north", "america", "american", "latam", "domestic", "international", "global", "regional",
  "hardware", "software", "cloud", "services", "service", "retail", "wholesale", "online", "offline", "digital",
  "gross", "net", "operating", "adjusted", "ebitda", "profit", "margin", "income", "earnings", "cost", "costs", "expense", "expenses",
  "capex", "churn", "retention", "arr", "mrr", "bookings", "backlog", "headcount", "employee", "employees", "workforce",
  "unit", "manufacturing", "market", "store", "stores", "warehouse", "engineering", "sales",
]);

function stem(w: string): string {
  return w.replace(/(?<=[a-z]{4})s$/, "");
}

export function stripLeadAndTail(raw: string): { core: string; hadPrefix: boolean; causalTail: string } {
  let core = raw.trim().replace(/!+$/, ".").trim();
  let hadPrefix = false;
  for (let i = 0; i < 2; i += 1) {
    const next = core.replace(LEAD_PREFIX_RE, "").trim();
    if (next !== core) {
      hadPrefix = true;
      core = next;
    }
  }
  let causalTail = "";
  const m = core.match(CAUSAL_TAIL_RE);
  if (m && m.index && m.index >= 18) {
    causalTail = m[0];
    core = core.slice(0, m.index).trim();
  }
  return { core, hadPrefix, causalTail };
}

export function yearsIn(text: string): string[] {
  const cleaned = text.replace(/\bFY\s*(1[5-9]\d{2}|20\d{2})\b/gi, "$1");
  const matches = cleaned.match(YEAR_RE) ?? [];
  return [...new Set(matches)];
}

export function extractLeadingOrgName(rawClause: string): string {
  const { core } = stripLeadAndTail(rawClause);
  const m = core.match(/^([A-Z][a-zA-Z0-9&'-]+)(?:'s)?\s+(?:revenue|sales|profit|margin|income|headcount|arr|mrr|bookings|churn|growth|cost|costs|operating|gross|net|subscription|enterprise|market)\b/i);
  if (!m) return "";
  const word = m[1].toLowerCase();
  if (NEUTRAL_ALLOWLIST.has(word) || NON_ORG_LEADING_WORDS.has(word) || QUALIFIER_WORDS.has(word)) return "";
  if (!/^[A-Z]/.test(m[1])) return "";
  return word;
}

/** Finds the exact surface text, local position, and `from`/`to`/`by` role of a figure inside `rawText`. */
function locateFigureInText(rawText: string, fig: Figure): { surface: string; pos: number; role: FigureRole } {
  const norm = rawText.normalize("NFKC");
  const num = Number(fig.value);
  const patterns: string[] = [];

  if (Number.isFinite(num)) {
    if (num >= 1e9) patterns.push(`${num / 1e9}\\s*(?:billion|bn|b)`);
    if (num >= 1e6) patterns.push(`${num / 1e6}\\s*(?:million|m)`);
    if (num >= 1e3) {
      patterns.push(`${num / 1e3}\\s*(?:thousand|k)`);
      const comma = fig.value.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
      patterns.push(comma.replace(/\./g, "\\."));
    }
  }
  patterns.push(fig.value.replace(/\./g, "\\."));

  const currEsc = CURRENCY_UNITS.has(fig.unit) ? `[${fig.unit}]\\s?` : "";
  const unitTailEsc = fig.unit === "%" ? "\\s?(?:%|percent|per cent)" : fig.unit && !CURRENCY_UNITS.has(fig.unit) ? `\\s?${fig.unit.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}s?` : "";

  for (const numPat of patterns) {
    const re = new RegExp(`(${currEsc}${numPat}${unitTailEsc})(?![\\d])`, "i");
    const m = norm.match(re);
    if (m && typeof m.index === "number") {
      const before = norm.slice(Math.max(0, m.index - 12), m.index).toLowerCase();
      let role: FigureRole = "none";
      if (/\bfrom\s*$/.test(before)) role = "from";
      else if (/\bto\s*$/.test(before)) role = "to";
      else if (/\bby\s*$/.test(before)) role = "by";
      return { surface: m[1].trim(), pos: m.index, role };
    }
  }
  return { surface: formatFigureForDisplay(fig), pos: -1, role: "none" };
}

function classifyRelationNear(text: string, value: string, unit: string, role: FigureRole, pos: number): { relation: FigureRelation; direction: FigureDirection } {
  const normText = normalize(text);
  const effPos = pos >= 0 ? pos : normText.indexOf(value.toLowerCase());
  const before = effPos >= 0 ? normText.slice(Math.max(0, effPos - 42), effPos) : normText;
  const after = effPos >= 0 ? normText.slice(effPos, Math.min(normText.length, effPos + value.length + 34)) : "";
  const local = `${before} ${after}`;

  // Currency or concrete non-% measure units are amounts/levels.
  if (CURRENCY_UNITS.has(unit)) {
    return { relation: role === "from" || role === "to" ? "level" : "amount", direction: "unknown" };
  }
  if (unit && unit !== "%") {
    return { relation: "amount", direction: "unknown" };
  }

  if (unit === "%") {
    // "dropped to 2.1% from 3.4%" -> endpoints are LEVELS, NOT deltas!
    if (role === "from" || role === "to") {
      return { relation: "level", direction: "unknown" };
    }
    const afterHasShare = /\b(?:of the total|of total|share|portion|split|mix)\b/i.test(after);
    const localHasShare = SHARE_WORDS_RE.test(local) || /\bof\s+(?:the\s+)?(?:total|all|revenue|sales|headcount|workforce|market|customers|users)\b/i.test(after);
    const localUp = UP_WORDS_RE.test(before);
    const localDown = DOWN_WORDS_RE.test(before);
    const localSteady = STEADY_WORDS_RE.test(before);
    const hasMarginWord = /\b(?:gross|net|operating)\s+margin\b|\bmarket\s+share\b|\bretention\b|\brenewal\s+rate\b|\bcsat\b/i.test(before);

    if (afterHasShare || (localHasShare && !localUp && !localDown)) {
      return { relation: "share", direction: "unknown" };
    }
    if (hasMarginWord && !localUp && !localDown) {
      return { relation: "share", direction: "unknown" };
    }
    if (localUp && !localDown) return { relation: "change_rate", direction: "up" };
    if (localDown && !localUp) return { relation: "change_rate", direction: "down" };
    if (localSteady && !localUp && !localDown) return { relation: "change_rate", direction: "steady" };
    if (SHARE_WORDS_RE.test(normText) && !UP_WORDS_RE.test(normText) && !DOWN_WORDS_RE.test(normText)) {
      return { relation: "share", direction: "unknown" };
    }
    return { relation: "unknown", direction: "unknown" };
  }

  if (role === "from" || role === "to") return { relation: "level", direction: "unknown" };
  if (UP_WORDS_RE.test(before)) return { relation: "amount", direction: "up" };
  if (DOWN_WORDS_RE.test(before)) return { relation: "amount", direction: "down" };
  return { relation: "amount", direction: "unknown" };
}

export function formatFigureForDisplay(fig: Figure): string {
  const num = Number(fig.value);
  if (fig.unit === "%") return `${fig.value}%`;
  if (CURRENCY_UNITS.has(fig.unit)) {
    const sign = num < 0 ? "-" : "";
    const magnitude = Math.abs(num);
    if (Number.isFinite(num) && magnitude >= 1e9) return `${sign}${fig.unit}${(magnitude / 1e9).toString().replace(/\.0$/, "")} billion`;
    if (Number.isFinite(num) && magnitude >= 1e6) return `${sign}${fig.unit}${(magnitude / 1e6).toString().replace(/\.0$/, "")} million`;
    if (Number.isFinite(num) && magnitude >= 1e3) return `${sign}${fig.unit}${magnitude.toLocaleString("en-US")}`;
    return `${sign}${fig.unit}${fig.value.replace(/^-/, "")}`;
  }
  if (fig.unit) return `${fig.value} ${fig.unit}`;
  return fig.value;
}

export function extractStructuredFigures(clause: string): StructuredFigure[] {
  return figuresIn(clause)
    .filter((f) => !YEAR_NUM_RE.test(f.value))
    .map((f) => {
      const loc = locateFigureInText(clause, f);
      const { relation, direction } = classifyRelationNear(clause, f.value, f.unit, loc.role, loc.pos);
      return {
        ...f,
        rawToken: formatFigureForDisplay(f),
        surface: loc.surface,
        relation,
        direction,
        role: loc.role,
      };
    });
}

function contentWordsOf(rawClause: string, dropOrg = ""): string[] {
  return normalize(rawClause)
    .replace(/[$€£¥₩%]/g, " ")
    .replace(/\d[\d,]*(?:\.\d+)?\s*(?:조|억|만|천)?\s*(?:원|달러|유로|분기|월|일|년)(?:은|는|이|가|을|를|의|이다|이었다|입니다|에|에서|으로|로)?/g, " ")
    .replace(/\b(?:first|second|third|fourth)[ -]quarter\b|\bq[1-4]\b/gi, " ")
    .replace(/\b\d[\d,]*(?:\.\d+)?\b/g, " ")
    .replace(/[^a-z가-힣\s-]/g, " ")
    .split(/\s+/)
    .map((w) => w.replace(/^-+|-+$/g, ""))
    .filter((w) => w.length >= 2)
    .map(stem)
    .filter((w) => w !== dropOrg && !NEUTRAL_ALLOWLIST.has(w));
}

function relationCanonicalToken(w: string): string {
  if (UP_WORDS.has(w)) return "__REL_UP__";
  if (DOWN_WORDS.has(w)) return "__REL_DOWN__";
  if (STEADY_WORDS.has(w)) return "__REL_STEADY__";
  if (AMOUNT_VERBS.has(w)) return "__REL_AMT__";
  return w;
}

export function extractMetricSignature(rawClause: string): {
  nouns: string[];
  qualifiers: string[];
  residualWords: string[];
  org: string;
  years: string[];
} {
  const { core } = stripLeadAndTail(rawClause);
  const org = extractLeadingOrgName(rawClause);
  const years = yearsIn(core);
  const rawWords = contentWordsOf(core, org);
  const residualWords = [...new Set(rawWords.filter((w) => w.length >= 2))];
  const nouns = [
    ...new Set(
      rawWords.filter(
        (w) =>
          w.length >= 3 &&
          !UP_WORDS.has(w) &&
          !DOWN_WORDS.has(w) &&
          !STEADY_WORDS.has(w) &&
          !AMOUNT_VERBS.has(w) &&
          !SOURCE_RESTRICTORS.has(w),
      ),
    ),
  ];
  const qualifiers = nouns.filter((w) => QUALIFIER_WORDS.has(w));
  return { nouns, qualifiers, residualWords, org, years };
}

/** Checks forward residual words (email -> source) and reverse source restrictors (source -> email). */
function hasMeaningWordGap(emailClause: string, sourceSentence: string, emailOrg: string): { ok: boolean; reason?: string } {
  const eWords = contentWordsOf(emailClause, emailOrg).map(relationCanonicalToken);
  const sWordsRaw = contentWordsOf(sourceSentence);
  const sWords = new Set(sWordsRaw.map(relationCanonicalToken));
  const sRawSet = new Set(sWordsRaw);
  const eRawSet = new Set(contentWordsOf(emailClause, emailOrg));

  // Forward check: ANY non-neutral word in the email absent from the matched source sentence blocks CLEAR & auto-fix.
  const extraEmail = [...new Set(eWords.filter((w) => w !== "__REL_AMT__" && !sWords.has(w)))];
  if (extraEmail.length > 0) {
    return { ok: false, reason: `Draft adds wording not confirmed in the source sentence: "${extraEmail.slice(0, 4).join('", "')}".` };
  }

  // Reverse check: meaning-bearing restrictors in the source missing from the email block CLEAR & auto-fix.
  const missingRestrictors = [...new Set(sWordsRaw.filter((w) => SOURCE_RESTRICTORS.has(w) && !eRawSet.has(w)))];
  // Ignore bare "about"/"around" if the email still matches exact digits, wait: no, per R9 rule #4 flag restrictors strictly!
  if (missingRestrictors.length > 0 && sRawSet.size > 0) {
    return { ok: false, reason: `Source qualifier missing from draft: "${missingRestrictors.slice(0, 4).join('", "')}".` };
  }

  return { ok: true };
}

export function splitCompoundClauses(sentence: string): string[] {
  return sentence
    .split(/\s+and\s+|\s+while\s+|\s+whereas\s+|;\s+/i)
    .map((s) => s.trim())
    .filter(Boolean);
}

/** Whole-phrase replacement so "$12 billion" -> "$12 million" and "$1.2 million" -> "$900,000" never corrupt scales. */
function replaceWholeFigurePhrase(text: string, oldFig: StructuredFigure, newFig: StructuredFigure): { text: string; replaced: boolean } {
  const esc = oldFig.surface.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  const pattern = new RegExp(`(^|[^\\w$€£¥₩])${esc}(?![\\d.,])`, "i");
  const replacement = newFig.surface || formatFigureForDisplay(newFig);
  if (!pattern.test(text)) return { text, replaced: false };
  return {
    text: text.replace(pattern, (_m, pre: string) => `${pre}${replacement}`),
    replaced: true,
  };
}

function yearsCompatible(claimYears: string[], sourceYears: string[]): boolean {
  if (claimYears.length === 0 || sourceYears.length === 0) return true;
  return claimYears.every((y) => sourceYears.includes(y));
}

function rolesCompatible(cFig: StructuredFigure, sFig: StructuredFigure, sourceFigs: StructuredFigure[]): boolean {
  if (cFig.role === "from") return sFig.role === "from";
  if (cFig.role === "by") return sFig.role !== "from" && sFig.role !== "to";
  if (cFig.role === "to") {
    if (sFig.role === "to") return true;
    const sourceHasFrom = sourceFigs.some((x) => x.unit === cFig.unit && x.role === "from");
    return sFig.role === "none" && !sourceHasFrom;
  }
  // cFig.role === "none": compatible with "none", or "to" when source has no "from" pair of same unit.
  if (sFig.role === "from") return false;
  if (sFig.role === "to") {
    const sourceHasFrom = sourceFigs.some((x) => x.unit === cFig.unit && x.role === "from");
    return !sourceHasFrom;
  }
  return true;
}

function figuresRelationCompatible(cFig: StructuredFigure, sFig: StructuredFigure, sourceFigs: StructuredFigure[]): boolean {
  if (cFig.unit !== sFig.unit) return false;
  if (cFig.relation === "unknown" || sFig.relation === "unknown") return false;
  // Level ("to 2.1% from 3.4%") can match amount ("$42.6 million"), never delta ("by 2.1%" / "grew 14%").
  const levelOrAmt = (r: FigureRelation) => r === "level" || r === "amount";
  const relOk = cFig.relation === sFig.relation || (levelOrAmt(cFig.relation) && levelOrAmt(sFig.relation));
  if (!relOk) return false;
  if (cFig.relation === "change_rate" && cFig.direction !== "unknown" && sFig.direction !== "unknown" && cFig.direction !== sFig.direction) {
    return false;
  }
  return rolesCompatible(cFig, sFig, sourceFigs);
}

export interface ClauseMatchResult {
  status: "supported" | "contradicted" | "mismatch" | "unknown";
  quote: string;
  closestHint?: ClosestSourceHint;
  reason?: string;
  hardRuleMismatch?: boolean;
}

/**
 * Evaluates a single figure-bearing email clause strictly against individual source sentences.
 * - Never equates share% with growth%, 2024 with 2025, `from` with `to`, `by` with `to`, or ignores extra/missing modifiers.
 */
export function evaluateClauseAgainstSource(rawClause: string, safeSource: string): ClauseMatchResult {
  const review = financialReview(rawClause, safeSource);
  const profitLoss = review?.quote;
  if (profitLoss) return { status: "contradicted", quote: profitLoss, reason: "The identical reported monetary quantity and context have conflicting profit/loss polarity." };
  const sourceSentences = splitSentences(safeSource);
  if (sourceSentences.length === 0) return { status: "unknown", quote: "" };

  const { core, causalTail } = stripLeadAndTail(rawClause);
  const cFigs = extractStructuredFigures(core);
  if (cFigs.length === 0) return { status: "unknown", quote: "" };

  const cSig = extractMetricSignature(core);
  if (cSig.nouns.length === 0) return { status: "unknown", quote: "" };

  const scoredAll = sourceSentences.map((sen) => {
    const sSig = extractMetricSignature(sen);
    const sNounSet = new Set(sSig.nouns);
    const sQualSet = new Set(sSig.qualifiers);
    const matchedNouns = cSig.nouns.filter((n) => sNounSet.has(n));
    const missingNouns = cSig.nouns.filter((n) => !sNounSet.has(n));
    const missingQuals = cSig.qualifiers.filter((q) => !sQualSet.has(q));
    const extraQuals = sSig.qualifiers.filter((q) => !cSig.qualifiers.includes(q));
    const sFigs = extractStructuredFigures(sen);
    const yearsOk = yearsCompatible(cSig.years, sSig.years);
    const orgMismatch = Boolean(cSig.org && sSig.org && cSig.org !== sSig.org);
    const spec = matchedNouns.length / Math.max(1, sSig.nouns.length);
    return { sen, sSig, sFigs, matchedNouns, missingNouns, missingQuals, extraQuals, yearsOk, orgMismatch, spec };
  });

  const exactSubjectMatches = scoredAll
    .filter((x) => x.missingNouns.length === 0 && x.missingQuals.length === 0 && x.extraQuals.length === 0 && !x.orgMismatch)
    .sort((a, b) => b.spec - a.spec || Number(b.yearsOk) - Number(a.yearsOk));

  const findHint = (): ClosestSourceHint | undefined => {
    for (const cFig of cFigs) {
      const sameUnitBest = scoredAll
        .filter((x) => x.sFigs.some((sf) => sf.unit === cFig.unit && sf.value !== cFig.value))
        .map((x) => {
          const sameRelCand = x.sFigs.find((sf) => sf.value !== cFig.value && figuresRelationCompatible(cFig, sf, x.sFigs));
          const fallbackCand = x.sFigs.find((sf) => sf.unit === cFig.unit && sf.value !== cFig.value)!;
          return { x, cand: sameRelCand ?? fallbackCand, relScore: sameRelCand ? 1 : 0 };
        })
        .sort((a, b) => b.x.matchedNouns.length - a.x.matchedNouns.length || b.relScore - a.relScore || b.x.spec - a.x.spec)[0];
      if (sameUnitBest) {
        return { emailFigure: cFig.rawToken, sourceFigure: sameUnitBest.cand.rawToken, quote: sameUnitBest.x.sen };
      }
    }
    return undefined;
  };

  if (exactSubjectMatches.length === 0) {
    // Hard mismatch only when a source sentence shares the same core noun but conflicts on org or QUALIFIER_WORDS.
    const hardSubjectClash = scoredAll.some(
      (x) =>
        x.matchedNouns.length > 0 &&
        (x.orgMismatch || x.missingQuals.length > 0 || x.extraQuals.length > 0),
    );
    return {
      status: "mismatch",
      quote: findHint()?.quote ?? "",
      closestHint: findHint(),
      reason: "Metric, qualifier, or subject does not match any single source sentence.",
      hardRuleMismatch: hardSubjectClash,
    };
  }

  const best = exactSubjectMatches[0];

  if (!best.yearsOk) {
    const cFig = cFigs[0];
    const sSameRel = best.sFigs.find((sf) => figuresRelationCompatible(cFig, sf, best.sFigs));
    return {
      status: "contradicted",
      quote: best.sen,
      closestHint: sSameRel ? { emailFigure: cFig.rawToken, sourceFigure: sSameRel.rawToken, quote: best.sen } : findHint(),
      reason: `Year mismatch: draft states ${cSig.years.join(", ")}, source states ${best.sSig.years.join(", ")}.`,
    };
  }

  // Check figure value + relation + direction + from/to/by role compatibility FIRST so clear swaps still trigger HOLD.
  let anyMismatchRelation = false;
  let hardRelationClash = false;
  for (const cFig of cFigs) {
    const exactMatch = best.sFigs.find((sf) => sf.value === cFig.value && sf.unit === cFig.unit && figuresRelationCompatible(cFig, sf, best.sFigs));
    if (exactMatch) continue;

    // Swapped `from`/`to` pair using source's exact figures -> clear contradiction/mismatch (never CLEAR!).
    const wrongRoleSameVal = best.sFigs.find((sf) => sf.value === cFig.value && sf.unit === cFig.unit && !rolesCompatible(cFig, sf, best.sFigs));
    if (wrongRoleSameVal) {
      anyMismatchRelation = true;
      hardRelationClash = true;
      continue;
    }

    const sameRelSwap = best.sFigs.find((sf) => sf.value !== cFig.value && figuresRelationCompatible(cFig, sf, best.sFigs));
    if (sameRelSwap) {
      return {
        status: "contradicted",
        quote: best.sen,
        closestHint: { emailFigure: cFig.rawToken, sourceFigure: sameRelSwap.rawToken, quote: best.sen },
        reason: `Draft says ${cFig.surface}, but source states ${sameRelSwap.surface} for the same metric and relation.`,
      };
    }

    const oppDir = best.sFigs.find((sf) => sf.unit === cFig.unit && cFig.relation === "change_rate" && sf.relation === "change_rate" && cFig.direction !== sf.direction);
    if (oppDir) {
      return {
        status: "contradicted",
        quote: best.sen,
        closestHint: { emailFigure: cFig.rawToken, sourceFigure: oppDir.rawToken, quote: best.sen },
        reason: `Direction mismatch: draft says ${cFig.direction}, source says ${oppDir.direction}.`,
      };
    }
    const knownIncompatible = best.sFigs.some(
      (sf) => sf.unit === cFig.unit && cFig.relation !== "unknown" && sf.relation !== "unknown" && !figuresRelationCompatible(cFig, sf, best.sFigs),
    );
    if (knownIncompatible) hardRelationClash = true;
    anyMismatchRelation = true;
  }

  if (anyMismatchRelation) {
    return {
      status: "mismatch",
      quote: best.sen,
      closestHint: findHint(),
      reason: "Figure relation, direction, or from/to/by position does not match the source sentence.",
      hardRuleMismatch: hardRelationClash,
    };
  }

  // R9 inverted residual-word check (forward email->source + reverse source restrictors + causal tail).
  if (causalTail) {
    return {
      status: "mismatch",
      quote: best.sen,
      closestHint: findHint(),
      reason: "Draft includes an extra causal or explanatory clause not confirmed by the source sentence.",
      hardRuleMismatch: true,
    };
  }
  const wordGap = hasMeaningWordGap(core, best.sen, cSig.org);
  if (!wordGap.ok) {
    const gapTokens = (wordGap.reason?.match(/"([^"]+)"/g) ?? []).map((t) => t.replace(/"/g, "").toLowerCase());
    const hardWord = gapTokens.some((w) => SOURCE_RESTRICTORS.has(w) || QUALIFIER_WORDS.has(w));
    return {
      status: "mismatch",
      quote: best.sen,
      closestHint: findHint(),
      reason: wordGap.reason,
      hardRuleMismatch: hardWord,
    };
  }

  if (review?.verdict === "not_found") return { status: "mismatch", quote: review.quote, reason: "Review the reporting entity, metric, period and polarity.", hardRuleMismatch: true };
  return { status: "supported", quote: best.sen };
}

/**
 * Strict unambiguous whole-phrase figure auto-fix.
 * Replaces a figure ONLY when:
 *   1) metric + qualifiers + relation + direction + unit + year + from/to/by role ALL match ONE source sentence,
 *   2) ZERO extra residual words and ZERO missing source restrictors (no causal tail), and
 *   3) there is EXACTLY ONE unused compatible candidate figure in that matched source sentence.
 */
export function safeAutoFixContradictedSentence(sentence: string, safeSource: string): string {
  const sourceSentences = splitSentences(safeSource);
  if (sourceSentences.length === 0) return "";
  const usedSrcFigs = new Set<string>();

  const parts = sentence.split(/(\s+and\s+|\s+while\s+|\s+whereas\s+|;\s+)/i);
  let out = "";
  let changed = false;

  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i];
    if (i % 2 === 1) {
      out += part;
      continue;
    }
    const { core, causalTail } = stripLeadAndTail(part);
    if (causalTail) {
      out += part;
      continue;
    }
    const cFigs = extractStructuredFigures(core);
    if (cFigs.length === 0) {
      out += part;
      continue;
    }
    const cSig = extractMetricSignature(core);
    if (cSig.nouns.length === 0) {
      out += part;
      continue;
    }

    const candidatesSent = sourceSentences
      .map((sen) => {
        const sSig = extractMetricSignature(sen);
        const sNounSet = new Set(sSig.nouns);
        const sQualSet = new Set(sSig.qualifiers);
        const missingNouns = cSig.nouns.filter((n) => !sNounSet.has(n));
        const missingQuals = cSig.qualifiers.filter((q) => !sQualSet.has(q));
        const extraQuals = sSig.qualifiers.filter((q) => !cSig.qualifiers.includes(q));
        const orgMismatch = Boolean(cSig.org && sSig.org && cSig.org !== sSig.org);
        const yearsOk = yearsCompatible(cSig.years, sSig.years);
        const gapOk = hasMeaningWordGap(core, sen, cSig.org).ok;
        return { sen, missingNouns, missingQuals, extraQuals, orgMismatch, yearsOk, gapOk };
      })
      .filter(
        (x) =>
          x.missingNouns.length === 0 &&
          x.missingQuals.length === 0 &&
          x.extraQuals.length === 0 &&
          !x.orgMismatch &&
          x.yearsOk &&
          x.gapOk,
      );

    if (candidatesSent.length !== 1) {
      out += part;
      continue;
    }

    const targetSentence = candidatesSent[0].sen;
    const sFigs = extractStructuredFigures(targetSentence);
    const missingFigs = cFigs.filter(
      (cf) => !sFigs.some((sf) => sf.value === cf.value && sf.unit === cf.unit && figuresRelationCompatible(cf, sf, sFigs)),
    );

    if (missingFigs.length !== 1) {
      out += part;
      continue;
    }

    const fig = missingFigs[0];
    if (fig.relation === "unknown" || fig.unit === "quarter" || fig.unit === "month" || fig.unit === "year" || fig.unit === "day" || fig.unit === "week") {
      out += part;
      continue;
    }
    const swaps = sFigs.filter(
      (sf) =>
        sf.value !== fig.value &&
        figuresRelationCompatible(fig, sf, sFigs) &&
        !usedSrcFigs.has(`${targetSentence}|${sf.value}|${sf.unit}|${sf.role}`),
    );
    if (swaps.length !== 1) {
      out += part;
      continue;
    }

    const cand = swaps[0];
    if (Number(fig.value) < 0 || Number(cand.value) < 0) {
      out += part;
      continue;
    }
    const rep = replaceWholeFigurePhrase(part, fig, cand);
    if (rep.replaced) {
      out += rep.text;
      usedSrcFigs.add(`${targetSentence}|${cand.value}|${cand.unit}|${cand.role}`);
      changed = true;
    } else {
      out += part;
    }
  }

  return changed ? out : "";
}
