// Shared pure-TS structured fact matcher used identically by emailGate.ts and emailServerCheck.ts.
// Client-safe (zero node:* imports). Prevents false auto-fixes across relation (growth vs share vs amount),
// direction (up vs down vs steady), year, unit, or segment/region qualifiers.

import { figuresIn, normalize, splitSentences, type Figure } from "../claims.ts";

export type FigureRelation = "change_rate" | "share" | "amount" | "unknown";
export type FigureDirection = "up" | "down" | "steady" | "unknown";

export interface StructuredFigure extends Figure {
  rawToken: string;
  relation: FigureRelation;
  direction: FigureDirection;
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

const UP_WORDS_RE = /\b(?:grew|grow|grows|growth|rose|rise|rises|increased|increase|increases|climbed|climb|jumped|jump|expanded|expand|up|higher|surged|doubled|tripled|accelerated)\b/i;
const DOWN_WORDS_RE = /\b(?:fell|fall|falls|dropped|drop|drops|declined|decline|declines|decreased|decrease|decreases|shrank|shrunk|cut|lower|reduced|reduction|dipped|dip|down|slid|halved)\b/i;
const STEADY_WORDS_RE = /\b(?:unchanged|steady|flat|held|kept|maintained|stayed|constant)\b/i;
const SHARE_WORDS_RE = /\b(?:made up|make up|accounted for|account for|accounts for|of the total|of total|share of|portion of|percent of|percentage of|represented|constituted|composed|split|mix|was\s+\d+(?:\.\d+)?%\s+of)\b/i;
const AMOUNT_WORDS_RE = /\b(?:reached|reach|totaled|totalled|totaling|stood at|came in at|ended at|at|to|was|were|is|are|cost|price|revenue of|sales of|fee)\b/i;

const CURRENCY_UNITS = new Set(["$", "€", "£", "¥", "₩"]);

const STOPWORDS = new Set([
  "the", "a", "an", "and", "or", "of", "to", "in", "on", "for", "with", "by", "at", "from", "is", "are", "was", "were",
  "be", "been", "being", "it", "its", "this", "that", "as", "their", "our", "your", "my", "we", "they", "he", "she",
  "according", "report", "annual", "quarterly", "made", "make", "up", "accounted", "account", "represented", "total",
  "totals", "totaled", "totalled", "year", "years", "last", "next", "more", "less", "than", "about", "roughly", "around",
  "nearly", "almost", "over", "under", "grew", "grow", "grows", "growth", "rose", "rise", "rises", "increased", "increase",
  "increases", "fell", "fall", "falls", "dropped", "drop", "drops", "declined", "decline", "declines", "decreased",
  "decrease", "decreases", "climbed", "jumped", "dipped", "dip", "expanded", "reached", "came", "stood", "ended",
  "changed", "stayed", "held", "kept", "flat", "steady", "maintained", "million", "billion", "thousand", "percent",
  "per", "cent", "not", "no", "also", "while", "whereas", "but", "yet", "during", "between", "after", "before", "into",
  "have", "has", "had", "did", "does", "do", "will", "would", "could", "should", "may", "might", "news", "great", "good",
  "quick", "note", "update", "fyi", "highlights", "highlight", "financial", "summary", "company", "wide", "share", "portion",
  "percentage", "rate", "figure", "figures", "number", "numbers", "over-year", "yoy", "actually", "just", "only", "still",
  "really", "very", "strongly", "strong", "driven", "customer", "demand", "discipline", "comfortably", "ahead", "plan",
  "across", "among", "within", "around", "about", "per", "latest", "fiscal", "full", "quarter", "half", "months", "month",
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
  if (STOPWORDS.has(word) || QUALIFIER_WORDS.has(word)) return "";
  // Only treat as org name if the original starts capitalized and is not a common descriptor.
  if (!/^[A-Z]/.test(m[1])) return "";
  return word;
}

function classifyRelationNear(text: string, value: string, unit: string): { relation: FigureRelation; direction: FigureDirection } {
  const normText = normalize(text);
  const idx = normText.indexOf(value.toLowerCase());
  const numFallback = (() => {
    const num = Number(value);
    if (!Number.isFinite(num)) return -1;
    if (num >= 1e9 && normText.includes(`${num / 1e9} billion`)) return normText.indexOf(`${num / 1e9} billion`);
    if (num >= 1e6 && normText.includes(`${num / 1e6} million`)) return normText.indexOf(`${num / 1e6} million`);
    if (num >= 1e3 && normText.includes(`${num / 1e3} thousand`)) return normText.indexOf(`${num / 1e3} thousand`);
    const comma = value.replace(/\B(?=(\d{3})+(?!\d))/g, ",");
    return normText.indexOf(comma);
  })();
  const pos = idx >= 0 ? idx : numFallback;
  const before = pos >= 0 ? normText.slice(Math.max(0, pos - 42), pos) : normText;
  const after = pos >= 0 ? normText.slice(pos, Math.min(normText.length, pos + value.length + 34)) : "";
  const local = `${before} ${after}`;

  // Currency or concrete non-% measure units are almost always amounts/levels.
  if (CURRENCY_UNITS.has(unit)) {
    return { relation: "amount", direction: "unknown" };
  }
  if (unit && unit !== "%") {
    return { relation: "amount", direction: "unknown" };
  }

  // Percentage figures MUST distinguish share vs change_rate vs unknown!
  if (unit === "%") {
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
    if (localUp && !localDown) {
      return { relation: "change_rate", direction: "up" };
    }
    if (localDown && !localUp) {
      return { relation: "change_rate", direction: "down" };
    }
    if (localSteady && !localUp && !localDown) {
      return { relation: "change_rate", direction: "steady" };
    }
    // Check full clause fallback only when unambiguous
    if (SHARE_WORDS_RE.test(normText) && !UP_WORDS_RE.test(normText) && !DOWN_WORDS_RE.test(normText)) {
      return { relation: "share", direction: "unknown" };
    }
    return { relation: "unknown", direction: "unknown" };
  }

  // Bare count (e.g., 420 headcount, 58 stores)
  if (AMOUNT_WORDS_RE.test(before) || UP_WORDS_RE.test(before) || DOWN_WORDS_RE.test(before)) {
    const dir: FigureDirection = UP_WORDS_RE.test(before) ? "up" : DOWN_WORDS_RE.test(before) ? "down" : "unknown";
    return { relation: "amount", direction: dir };
  }
  return { relation: "unknown", direction: "unknown" };
}

export function formatFigureForDisplay(fig: Figure): string {
  const num = Number(fig.value);
  if (fig.unit === "%") return `${fig.value}%`;
  if (CURRENCY_UNITS.has(fig.unit)) {
    if (Number.isFinite(num) && num >= 1e9) return `${fig.unit}${(num / 1e9).toString().replace(/\.0$/, "")} billion`;
    if (Number.isFinite(num) && num >= 1e6) return `${fig.unit}${(num / 1e6).toString().replace(/\.0$/, "")} million`;
    if (Number.isFinite(num) && num >= 1e3) return `${fig.unit}${num.toLocaleString("en-US")}`;
    return `${fig.unit}${fig.value}`;
  }
  if (fig.unit) return `${fig.value} ${fig.unit}`;
  return fig.value;
}

export function extractStructuredFigures(clause: string): StructuredFigure[] {
  return figuresIn(clause)
    .filter((f) => !YEAR_NUM_RE.test(f.value))
    .map((f) => {
      const { relation, direction } = classifyRelationNear(clause, f.value, f.unit);
      return {
        ...f,
        rawToken: formatFigureForDisplay(f),
        relation,
        direction,
      };
    });
}

export function extractMetricSignature(rawClause: string): { nouns: string[]; qualifiers: string[]; org: string; years: string[] } {
  const { core } = stripLeadAndTail(rawClause);
  const org = extractLeadingOrgName(rawClause);
  const years = yearsIn(core);
  const words = normalize(core)
    .replace(/[$€£¥₩%]/g, " ")
    .replace(/\b(1[5-9]\d{2}|20\d{2})\b/g, " ")
    .replace(/[^a-z가-힣\s-]/g, " ")
    .split(/\s+/)
    .map((w) => w.replace(/^-+|-+$/g, ""))
    .filter((w) => w.length >= 2)
    .map(stem)
    .filter((w) => w !== org && !STOPWORDS.has(w) && w.length >= 3);

  const nouns = [...new Set(words)];
  const qualifiers = nouns.filter((w) => QUALIFIER_WORDS.has(w));
  return { nouns, qualifiers, org, years };
}

export function splitCompoundClauses(sentence: string): string[] {
  return sentence
    .split(/\s+and\s+|\s+while\s+|\s+whereas\s+|;\s+/i)
    .map((s) => s.trim())
    .filter(Boolean);
}

function replaceFirstFigureToken(text: string, oldVal: string, newVal: string, unit: string): { text: string; replaced: boolean } {
  const formatSwap = (val: string): string => {
    const n = Number(val);
    if (CURRENCY_UNITS.has(unit) && Number.isFinite(n)) {
      if (n >= 1e9 && /\bbillion\b/i.test(text)) return String(n / 1e9);
      if (n >= 1e6 && /\bmillion\b/i.test(text)) return String(n / 1e6);
      if (n >= 1e3 && /\bthousand\b/i.test(text)) return String(n / 1e3);
    }
    return val;
  };
  const numOld = Number(oldVal);
  const variants: string[] = [oldVal];
  if (Number.isFinite(numOld) && numOld >= 1e6 && /\bmillion\b/i.test(text)) variants.unshift(String(numOld / 1e6));
  if (Number.isFinite(numOld) && numOld >= 1e9 && /\bbillion\b/i.test(text)) variants.unshift(String(numOld / 1e9));
  if (Number.isFinite(numOld) && numOld >= 1e3 && /\bthousand\b/i.test(text)) variants.unshift(String(numOld / 1e3));

  const targetVal = formatSwap(newVal);
  for (const v of variants) {
    const escaped = v.replace(/[.]/g, "\\.").replace(/^(\d+)(\.\d+)?$/, (_m, intPart: string, frac?: string) => {
      const grouped = intPart.length > 3 ? `${intPart}|${intPart.replace(/\B(?=(\d{3})+(?!\d))/g, ",")}` : intPart;
      return `(?:${grouped})${frac ?? ""}`;
    });
    const pattern = new RegExp(`(^|[^\\d.,])${escaped}(?![\\d.,])`);
    if (pattern.test(text)) {
      return { text: text.replace(pattern, (_m, pre: string) => `${pre}${targetVal}`), replaced: true };
    }
  }
  return { text, replaced: false };
}

function yearsCompatible(claimYears: string[], sourceYears: string[]): boolean {
  if (claimYears.length === 0 || sourceYears.length === 0) return true;
  return claimYears.every((y) => sourceYears.includes(y));
}

function figuresRelationCompatible(cFig: StructuredFigure, sFig: StructuredFigure): boolean {
  if (cFig.unit !== sFig.unit) return false;
  if (cFig.relation === "unknown" || sFig.relation === "unknown") return false;
  if (cFig.relation !== sFig.relation) return false;
  if (cFig.relation === "change_rate" && cFig.direction !== "unknown" && sFig.direction !== "unknown" && cFig.direction !== sFig.direction) {
    return false;
  }
  return true;
}

export interface ClauseMatchResult {
  status: "supported" | "contradicted" | "mismatch" | "unknown";
  quote: string;
  closestHint?: ClosestSourceHint;
  reason?: string;
}

/**
 * Evaluates a single figure-bearing email clause strictly against individual source sentences.
 * - Never equates share% with growth% or 2024 with 2025 or "subscription revenue" with general "revenue".
 * - Allows leading greeting prefixes ("Great news:") and company-name subjects ("Northwind revenue")
 *   plus trailing causal tails (", driven by ...") when the core metric/relation/year matches ONE source sentence.
 */
export function evaluateClauseAgainstSource(rawClause: string, safeSource: string): ClauseMatchResult {
  const sourceSentences = splitSentences(safeSource);
  if (sourceSentences.length === 0) return { status: "unknown", quote: "" };

  const { core } = stripLeadAndTail(rawClause);
  const cFigs = extractStructuredFigures(core);
  if (cFigs.length === 0) return { status: "unknown", quote: "" };

  const cSig = extractMetricSignature(core);
  if (cSig.nouns.length === 0) return { status: "unknown", quote: "" };

  // Score source sentences by metric noun coverage (exact qualifiers required!).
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

  // Strict match candidates: every claim metric noun & qualifier appears in ONE source sentence,
  // and no extra segment qualifier differentiates the source sentence (so "revenue" does NOT match "subscription revenue").
  const exactSubjectMatches = scoredAll
    .filter((x) => x.missingNouns.length === 0 && x.missingQuals.length === 0 && x.extraQuals.length === 0 && !x.orgMismatch)
    .sort((a, b) => b.spec - a.spec || Number(b.yearsOk) - Number(a.yearsOk));

  const findHint = (): ClosestSourceHint | undefined => {
    for (const cFig of cFigs) {
      const sameUnitBest = scoredAll
        .filter((x) => x.sFigs.some((sf) => sf.unit === cFig.unit && sf.value !== cFig.value))
        .map((x) => {
          const sameRelCand = x.sFigs.find((sf) => sf.value !== cFig.value && figuresRelationCompatible(cFig, sf));
          const fallbackCand = x.sFigs.find((sf) => sf.unit === cFig.unit && sf.value !== cFig.value)!;
          return {
            x,
            cand: sameRelCand ?? fallbackCand,
            relScore: sameRelCand ? 1 : 0,
          };
        })
        .sort((a, b) => b.x.matchedNouns.length - a.x.matchedNouns.length || b.relScore - a.relScore || b.x.spec - a.x.spec)[0];
      if (sameUnitBest) {
        return {
          emailFigure: cFig.rawToken,
          sourceFigure: sameUnitBest.cand.rawToken,
          quote: sameUnitBest.x.sen,
        };
      }
    }
    return undefined;
  };

  if (exactSubjectMatches.length === 0) {
    return {
      status: "mismatch",
      quote: findHint()?.quote ?? "",
      closestHint: findHint(),
      reason: "Metric, qualifier, or subject does not match any single source sentence.",
    };
  }

  const best = exactSubjectMatches[0];

  // Check year mismatch first: if claim states a year absent from the matched source sentence -> HOLD contradiction?
  // Note: Per §1-1, "In 2024, revenue grew 18%." stays HOLD if contradicted figure, or NEVER auto-fixes.
  if (!best.yearsOk) {
    const cFig = cFigs[0];
    const sSameRel = best.sFigs.find((sf) => figuresRelationCompatible(cFig, sf));
    return {
      status: "contradicted",
      quote: best.sen,
      closestHint: sSameRel ? { emailFigure: cFig.rawToken, sourceFigure: sSameRel.rawToken, quote: best.sen } : findHint(),
      reason: `Year mismatch: draft states ${cSig.years.join(", ")}, source states ${best.sSig.years.join(", ")}.`,
    };
  }

  // Every claim figure must match a source figure with COMPATIBLE relation + direction + unit!
  let anyMismatchRelation = false;
  for (const cFig of cFigs) {
    const exactMatch = best.sFigs.find((sf) => sf.value === cFig.value && sf.unit === cFig.unit && figuresRelationCompatible(cFig, sf));
    if (exactMatch) continue;

    // Different figure with SAME relation/direction/unit -> TRUE contradiction (HOLD)!
    const sameRelSwap = best.sFigs.find((sf) => sf.value !== cFig.value && figuresRelationCompatible(cFig, sf));
    if (sameRelSwap) {
      return {
        status: "contradicted",
        quote: best.sen,
        closestHint: {
          emailFigure: cFig.rawToken,
          sourceFigure: sameRelSwap.rawToken,
          quote: best.sen,
        },
        reason: `Draft says ${cFig.rawToken}, but source states ${sameRelSwap.rawToken} for the same metric and relation.`,
      };
    }

    // Same figure or unit exists in source, but relation/direction differs (e.g. share 31% claimed as grew 31%!)
    const relConflict = best.sFigs.find((sf) => sf.unit === cFig.unit && !figuresRelationCompatible(cFig, sf));
    if (relConflict) {
      anyMismatchRelation = true;
    } else {
      // No compatible figure at all in the matched sentence -> check if another source sentence has opposite direction
      const oppDir = best.sFigs.find((sf) => sf.unit === cFig.unit && cFig.relation === "change_rate" && sf.relation === "change_rate" && cFig.direction !== sf.direction);
      if (oppDir) {
        return {
          status: "contradicted",
          quote: best.sen,
          closestHint: { emailFigure: cFig.rawToken, sourceFigure: oppDir.rawToken, quote: best.sen },
          reason: `Direction mismatch: draft says ${cFig.direction}, source says ${oppDir.direction}.`,
        };
      }
      anyMismatchRelation = true;
    }
  }

  if (anyMismatchRelation) {
    return {
      status: "mismatch",
      quote: best.sen,
      closestHint: findHint(),
      reason: "Figure relation or direction (e.g., growth rate vs. share of total) does not match the source sentence.",
    };
  }

  return { status: "supported", quote: best.sen };
}

/**
 * Strict unambiguous figure auto-fix (shared between emailGate.ts & autoFixEmailInput).
 * Replaces a figure ONLY when:
 *   1) metric + segment/region qualifiers + relation (non-unknown) + direction + unit + year ALL match ONE source sentence,
 *   2) there is NO extra qualifier distinguishing the source sentence, and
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
    const { core } = stripLeadAndTail(part);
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
        return { sen, sSig, missingNouns, missingQuals, extraQuals, orgMismatch, yearsOk };
      })
      .filter(
        (x) =>
          x.missingNouns.length === 0 &&
          x.missingQuals.length === 0 &&
          x.extraQuals.length === 0 &&
          !x.orgMismatch &&
          x.yearsOk,
      );

    if (candidatesSent.length !== 1) {
      out += part;
      continue;
    }

    const targetSentence = candidatesSent[0].sen;
    const sFigs = extractStructuredFigures(targetSentence);
    const missingFigs = cFigs.filter(
      (cf) => !sFigs.some((sf) => sf.value === cf.value && sf.unit === cf.unit && figuresRelationCompatible(cf, sf)),
    );

    if (missingFigs.length !== 1) {
      out += part;
      continue;
    }

    const fig = missingFigs[0];
    if (fig.relation === "unknown") {
      out += part;
      continue;
    }
    const swaps = sFigs.filter(
      (sf) =>
        sf.value !== fig.value &&
        figuresRelationCompatible(fig, sf) &&
        !usedSrcFigs.has(`${targetSentence}|${sf.value}|${sf.unit}`),
    );
    if (swaps.length !== 1) {
      out += part;
      continue;
    }

    const cand = swaps[0];
    const rep = replaceFirstFigureToken(part, fig.value, cand.value, fig.unit);
    if (rep.replaced) {
      out += rep.text;
      usedSrcFigs.add(`${targetSentence}|${cand.value}|${cand.unit}`);
      changed = true;
    } else {
      out += part;
    }
  }

  return changed ? out : "";
}
