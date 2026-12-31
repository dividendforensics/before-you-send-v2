// Deterministic Contest Submission, Duplicate-Entry & Deadline Gate ($0 offline engine).

import { canonicalStringify, sha256Hex } from "./sha256.ts";
import {
  detectSensitiveItems,
  maskSensitiveEvidence,
  redactSensitiveText,
  sanitizeFinding,
  stripOuidParams,
  stripZeroWidth,
} from "./secrets.ts";
import { parseStrictIsoTimestamp } from "./time.ts";
import { SCOPE_BOUNDARY_NOTICE, type Finding, type GateDecision, type GuardianReport, type SubmissionGateInput } from "./types.ts";

const GENERIC_PATH_SEGMENTS = new Set([
  "hackathons",
  "hackathon",
  "contests",
  "contest",
  "challenges",
  "challenge",
  "events",
  "event",
  "bounties",
  "projects",
  "project",
  "build",
  "overview",
  "rules",
  "resources",
  "submissions",
  "project-gallery",
  "details",
  "prizes",
  "discussions",
  "updates",
  "schedule",
]);

function decisionOf(findings: Finding[]): GateDecision {
  if (findings.some((f) => f.severity === "block")) return "HOLD";
  if (findings.some((f) => f.severity === "warn")) return "REVIEW";
  return "CLEAR";
}

function splitList(raw: string): string[] {
  const sep = /[\n,;]+/;
  return raw
    .split(sep)
    .map((s) => s.trim())
    .filter(Boolean);
}

function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9가-힣]+/g, " ").trim();
}

function normalizeCompId(raw: string): string {
  let s = stripZeroWidth(raw)
    .trim()
    .replace(/^["'<(\s]+|[>"'.,;)\s]+$/g, "");

  // URLs have case-insensitive hosts but potentially case-sensitive path and ID
  // query values. Parse before decoding so %3A and ":" compare equally without
  // turning encoded "&" into a new query parameter.
  const looksLikeUrl = /^(?:https?:)?\/\//i.test(s) ||
    /^(?:[^/?#\s.]+\.)+[^/?#\s.:]+(?::\d+)?(?:[/?#]|$)/.test(s);
  if (looksLikeUrl) {
    try {
      const u = new URL(/^https?:\/\//i.test(s) ? s : `https://${s.replace(/^\/\//, "")}`);
      const host = u.hostname.toLowerCase().replace(/^(?:www|m|mobile)\./, "");
      const port = u.port && !["80", "443"].includes(u.port) ? `:${u.port}` : "";
      const cleanedPath = u.pathname
        .replace(/%[\da-f]{2}/gi, (esc) => {
          const c = String.fromCharCode(parseInt(esc.slice(1), 16));
          return /[a-z0-9._~-]/i.test(c) ? c : esc.toUpperCase();
        })
        .replace(/\/+/g, "/")
        .replace(/\/+$/, "");
      // Canonicalize only recognized Devpost child routes. Slugs such as
      // "rules" and "projects" may themselves be valid competition IDs.
      const devpost = host === "devpost.com" || host.endsWith(".devpost.com");
      const event = host === "devpost.com"
        ? cleanedPath.match(/^\/hackathons?\/[^/]+(?=\/|$)/)?.[0]
        : devpost ? "" : undefined;
      const section = /^(?:\/(?:submissions|project-gallery|projects|entries|teams)(?:\/.*)?|\/(?:overview|rules|resources|details|prizes|discussions|updates|schedule))$/;
      const path = event !== undefined && section.test(cleanedPath.slice(event.length))
        ? event
        : devpost ? cleanedPath : cleanedPath.replace(/\/(?:overview|rules|resources|submissions|project-gallery|projects|details|prizes|discussions|updates|schedule)$/i, "");
      const idParams = [...u.searchParams]
        .filter(([k]) => /^(?:id|competition|event|hack|slug)$/i.test(k))
        .map(([k, v]) => [k.toLowerCase(), v] as [string, string])
        .sort(([ak, av], [bk, bv]) => ak === bk ? av < bv ? -1 : av > bv ? 1 : 0 : ak < bk ? -1 : 1);
      const query = new URLSearchParams(idParams).toString();
      return `${host}${port}${path}${query ? `?${query}` : ""}`;
    } catch {
      // Malformed URL-like data remains a literal ID rather than throwing.
    }
  }
  try {
    s = decodeURIComponent(s);
  } catch {
    // keep raw if malformed percent-encoding
  }
  return s.toLowerCase();
}

function findRecordSeparatorColon(entry: string): number {
  let start = 0;
  const protoMatch = entry.match(/^https?:\/\//i);
  if (protoMatch) start = protoMatch[0].length;
  for (let i = start; i < entry.length; i += 1) {
    if (entry[i] !== ":") continue;
    const after = entry.slice(i + 1);
    // Skip URL port numbers (e.g. https://host:443/path or https://host:8080:Proj)
    if (/^\d+(?:\/|$|\?|:)/.test(after)) continue;
    return i;
  }
  return -1;
}

function parseExistingIdRecords(raw: string, targetCompId: string): Array<{ compId: string; project: string; raw: string; ambiguous?: boolean }> {
  return splitList(raw).map((entry) => {
    const trimmed = entry.trim();
    if (targetCompId && normalizeCompId(trimmed) === targetCompId) {
      return { compId: targetCompId, project: "", raw: entry };
    }
    if (/^urn:/i.test(trimmed)) {
      const lastColon = trimmed.lastIndexOf(":");
      if (lastColon > 4 && !/^\d+$/.test(trimmed.slice(lastColon + 1))) {
        return {
          compId: normalizeCompId(trimmed.slice(0, lastColon)),
          project: trimmed.slice(lastColon + 1).trim(),
          raw: entry,
        };
      }
      return { compId: normalizeCompId(trimmed), project: "", raw: entry };
    }
    // ": " is unambiguous when a URL itself contains literal colons.
    const firstColon = findRecordSeparatorColon(trimmed);
    const queryColon = firstColon > 0 && trimmed.slice(0, firstColon).includes("?");
    const explicit = queryColon ? /:\s+(?=\S)/.exec(trimmed) : null;
    const colon = explicit?.index ?? firstColon;
    if (colon > 0) {
      return {
        compId: normalizeCompId(trimmed.slice(0, colon)),
        project: trimmed.slice(colon + 1).trim(),
        raw: entry,
        ambiguous: !explicit && /^(?:https?:)?\/\//i.test(trimmed) && trimmed.slice(0, colon).includes("?"),
      };
    }
    return { compId: normalizeCompId(trimmed), project: "", raw: entry };
  });
}

function idsMatch(targetCompId: string, existingCompId: string): boolean {
  if (!targetCompId || !existingCompId) return false;
  if (targetCompId === existingCompId) return true;
  const uuidRe = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
  const u1 = targetCompId.match(uuidRe)?.[0];
  const u2 = existingCompId.match(uuidRe)?.[0];
  if (u1 && u2) return u1.toLowerCase() === u2.toLowerCase();

  const tail = (id: string) => id.split("?")[0].split("/").filter((seg) => seg.length >= 4 && !GENERIC_PATH_SEGMENTS.has(seg)).at(-1);
  if (targetCompId.includes("/") && !existingCompId.includes("/") && tail(targetCompId) === existingCompId) return true;
  if (existingCompId.includes("/") && !targetCompId.includes("/") && tail(existingCompId) === targetCompId) return true;
  // Two different URLs are not proof of a duplicate merely because they share
  // a parent directory or event series. Canonical equality or UUIDs are used.
  return false;
}

/** Shared canonical payload shape for deterministic client/server SHA-256 parity. */
export function normalizeSubmissionInput(input: SubmissionGateInput): SubmissionGateInput {
  return {
    competitionName: input.competitionName ?? "",
    competitionId: input.competitionId ?? "",
    existingSubmissions: input.existingSubmissions ?? "",
    existingSubmissionIds: input.existingSubmissionIds ?? "",
    maxEntriesPerPerson: input.maxEntriesPerPerson,
    nowIso: input.nowIso ?? "",
    buildWindowStartIso: input.buildWindowStartIso ?? "",
    deadlineIso: input.deadlineIso ?? "",
    preKickoffCodeRule: input.preKickoffCodeRule ?? "unknown",
    candidateCommitCountBeforeKickoff: input.candidateCommitCountBeforeKickoff,
    youtubeTitle: input.youtubeTitle ?? "",
    youtubeDescription: input.youtubeDescription ?? "",
    requiredHashtag: input.requiredHashtag ?? "",
    hashtagAtStart: Boolean(input.hashtagAtStart),
    videoDurationSec: input.videoDurationSec,
    maxVideoSec: input.maxVideoSec,
    freeCreditExpiryIso: input.freeCreditExpiryIso ?? "",
    judgingEndIso: input.judgingEndIso ?? "",
    hasLicense: Boolean(input.hasLicense),
  };
}

export function evaluateSubmissionGate(rawInput: SubmissionGateInput, nowOverrideIso?: string): GuardianReport {
  const input = normalizeSubmissionInput(rawInput);
  const findings: Finding[] = [];
  const uninspectedNotice: string[] = [
    "Does not log into Devpost, HackQuest, Builder Center, or YouTube; checks only the rules and metadata provided here.",
  ];
  const inputSha256 = sha256Hex(canonicalStringify(input));

  // 0. Empty-form guard
  if (
    !input.competitionName.trim() &&
    !input.competitionId.trim() &&
    !input.deadlineIso.trim() &&
    !input.youtubeTitle.trim() &&
    !input.youtubeDescription.trim()
  ) {
    findings.push({
      id: "sub-empty",
      workflow: "submission",
      ruleId: "SUBMISSION_EMPTY_INPUT",
      severity: "warn",
      title: "Empty submission form — nothing to inspect",
      evidence: "competitionName, competitionId, deadlineIso, youtubeTitle, and youtubeDescription are empty",
      explanation: "Running a check on a blank submission form cannot confirm eligibility or deadline safety.",
      suggestedFix: "Fill in competition metadata or click Try synthetic incident.",
      autoFixable: false,
      fieldPath: "competitionId",
    });
    return {
      workflow: "submission",
      gateDecision: decisionOf(findings),
      findings: findings.map(sanitizeFinding),
      redactedOrFixedPayload: "",
      uninspectedNotice,
      checkedAt: nowOverrideIso ?? new Date().toISOString(),
      inputSha256,
      engineMode: "server-in-memory-rules (no AI API fee)",
      scopeNotice: SCOPE_BOUNDARY_NOTICE,
    };
  }

  const effectiveNowRaw = nowOverrideIso?.trim() || input.nowIso.trim() || new Date().toISOString();
  const parsedEffective = parseStrictIsoTimestamp(effectiveNowRaw);
  const nowParsed = parsedEffective.ok ? parsedEffective : parseStrictIsoTimestamp(new Date().toISOString());
  const checkedAt = parsedEffective.ok ? effectiveNowRaw : new Date().toISOString();

  let fixedTitle = input.youtubeTitle;
  let fixedDesc = input.youtubeDescription;

  // 0.5 Scan ALL text fields for leaked secrets, PII, strategy markers & ouid params
  const allText = [
    input.competitionName,
    input.competitionId,
    input.existingSubmissions,
    input.existingSubmissionIds,
    input.youtubeTitle,
    input.youtubeDescription,
    input.requiredHashtag,
  ].join("\n");
  const sensHits = detectSensitiveItems(allText);
  let secIdx = 0;
  for (const hit of sensHits) {
    secIdx += 1;
    if (hit.kind === "url_param") {
      findings.push({
        id: `sub-ouid-${secIdx}`,
        workflow: "submission",
        ruleId: "SUBMISSION_OUID_PARAM",
        severity: "warn",
        title: hit.label,
        evidence: "ouid query parameter present",
        explanation: "Submission URLs or descriptions contain an unnecessary Google account identifier parameter.",
        suggestedFix: "Remove the ouid query parameter before publishing.",
        autoFixable: true,
        fieldPath: "youtubeDescription",
      });
      continue;
    }
    findings.push({
      id: `sub-sec-${secIdx}`,
      workflow: "submission",
      ruleId: "SUBMISSION_SECRET_OR_PII",
      severity: hit.severity ?? "block",
      title: hit.label,
      evidence: hit.kind === "secret" || hit.kind === "pii" ? maskSensitiveEvidence(hit) : hit.match,
      explanation: "Submission titles, descriptions, or metadata must not contain credentials, API keys, PII, or internal markers.",
      suggestedFix: "Redact the secret or personal identifier immediately and rotate it if published.",
      autoFixable: hit.kind !== "strategy",
      fieldPath: "youtubeDescription",
    });
  }
  fixedTitle = stripOuidParams(redactSensitiveText(fixedTitle).redacted).cleaned;
  fixedDesc = stripOuidParams(redactSensitiveText(fixedDesc).redacted).cleaned;

  // 1. Numeric parameter sanity checks
  const maxEntriesValid = Number.isFinite(input.maxEntriesPerPerson) && input.maxEntriesPerPerson >= 1;
  const maxEntries = maxEntriesValid ? Math.floor(input.maxEntriesPerPerson) : 1;
  if (!maxEntriesValid) {
    findings.push({
      id: "sub-bad-max-entries",
      workflow: "submission",
      ruleId: "SUBMISSION_INVALID_PARAM",
      severity: "warn",
      title: "Invalid maxEntriesPerPerson value — defaulting to 1",
      evidence: `maxEntriesPerPerson=${String(input.maxEntriesPerPerson)}`,
      explanation: "Entry cap must be a finite integer >= 1.",
      suggestedFix: "Set maxEntriesPerPerson to a positive integer.",
      autoFixable: false,
      fieldPath: "maxEntriesPerPerson",
    });
  }

  // 2. Duplicate entry check
  const existing = splitList(input.existingSubmissions);
  const targetCompId = normalizeCompId(input.competitionId || "");
  const idRecords = parseExistingIdRecords(input.existingSubmissionIds || "", targetCompId);
  const possibleIdRecords = targetCompId ? idRecords.filter((rec) => idsMatch(targetCompId, rec.compId)) : [];
  const matchedIdRecords = possibleIdRecords.filter((rec) => !rec.ambiguous);

  if (possibleIdRecords.some((rec) => rec.ambiguous)) {
    findings.push({
      id: "sub-id-colon-ambiguous",
      workflow: "submission",
      ruleId: "SUBMISSION_EXISTING_LIST_UNVERIFIED",
      severity: "warn",
      title: "Potential duplicate: colon in a competition ID URL is ambiguous",
      evidence: "A URL query contains ':' which can be an ID character or the project-name separator.",
      explanation: "The existing record may belong to this event. The gate cannot safely distinguish a bare ID URL from an id:project record.",
      suggestedFix: "Use percent-encoding for colons inside URLs and ': ' before the project name, or enter a bare official ID URL.",
      autoFixable: false,
      fieldPath: "existingSubmissionIds",
    });
  }

  if (matchedIdRecords.length > 0 && matchedIdRecords.length >= maxEntries) {
    findings.push({
      id: "sub-dup-id",
      workflow: "submission",
      ruleId: "SUBMISSION_DUPLICATE_ENTRY",
      severity: "block",
      title: `Duplicate competition ID detected (${targetCompId})`,
      evidence: `competitionId=${targetCompId} | matched=[${matchedIdRecords.map((m) => m.raw).join(", ")}] | max=${maxEntries}`,
      explanation:
        "Even if the display name differs, this official competition unique ID already appears in your submission history and hits the entry cap.",
      suggestedFix: "Update the existing submission for this competition ID instead of creating or submitting a second project.",
      autoFixable: false,
      fieldPath: "competitionId",
    });
  } else if (!targetCompId && idRecords.length > 0) {
    findings.push({
      id: "sub-id-missing",
      workflow: "submission",
      ruleId: "SUBMISSION_COMPETITION_ID_MISSING",
      severity: "warn",
      title: "Competition ID omitted while prior submission IDs exist",
      evidence: `existingIdsCount=${idRecords.length}`,
      explanation: "Duplicate-entry deduplication cannot compare competition IDs when competitionId is blank.",
      suggestedFix: "Enter the official competition URL, UUID, or slug.",
      autoFixable: false,
      fieldPath: "competitionId",
    });
  } else if (!(targetCompId && idRecords.length > 0) && existing.length >= maxEntries) {
    findings.push({
      id: "sub-dup",
      workflow: "submission",
      ruleId: "SUBMISSION_DUPLICATE_ENTRY",
      severity: "block",
      title: `Entry limit reached for ${input.competitionName || "competition"} (${existing.length}/${maxEntries})`,
      evidence: `competition=${normalizeName(input.competitionName)} | existing=[${existing.join(", ")}] | max=${maxEntries}`,
      explanation: "Submitting another project to the same competition risks disqualifying both entries under single-entry rules.",
      suggestedFix: "Update the existing submission only, and save any second concept for a different competition.",
      autoFixable: false,
      fieldPath: "existingSubmissions",
    });
  } else if (targetCompId && idRecords.length > 0 && existing.length >= maxEntries) {
    findings.push({
      id: "sub-dup-unverified",
      workflow: "submission",
      ruleId: "SUBMISSION_EXISTING_LIST_UNVERIFIED",
      severity: "warn",
      title: `Existing submission list at cap (${existing.length}/${maxEntries}) with other competition IDs`,
      evidence: `competitionId=${targetCompId} | existing=[${existing.join(", ")}] | existingIds=[${idRecords.map((r) => r.compId).join(", ")}]`,
      explanation:
        "No ID match was found for this competition ID, but the existing submission list has already reached maxEntriesPerPerson. Confirm manually that none of those entries belong to this competition.",
      suggestedFix: "Verify every item in Existing Submissions has its own distinct competition ID before submitting.",
      autoFixable: false,
      fieldPath: "existingSubmissions",
    });
  }

  // 3. Strict ISO-8601 calendar & timezone validation + deadline checks
  const checkStrictTs = (field: string, value: string, severity: "block" | "warn") => {
    if (!value.trim()) return { ok: false as const, reason: "empty" as const };
    const p = parseStrictIsoTimestamp(value);
    if (!p.ok) {
      findings.push({
        id: `sub-bad-ts-${field}`,
        workflow: "submission",
        ruleId: p.reason === "missing_timezone" ? "SUBMISSION_AMBIGUOUS_TIMEZONE" : "SUBMISSION_INVALID_TIMESTAMP",
        severity,
        title: `Invalid or ambiguous timestamp in ${field} (${p.reason})`,
        evidence: `${field}="${value}"`,
        explanation:
          p.reason === "missing_timezone"
            ? "Timestamp lacks an explicit timezone (Z or ±HH:MM), which causes 9-hour drift between KST browsers and UTC servers."
            : "An invalid or impossible calendar date (e.g., 2026-02-30) disables deadline verification and cannot safely return CLEAR.",
        suggestedFix: "Use a valid ISO-8601 timestamp including timezone (e.g., 2027-01-16T16:59:00+09:00).",
        autoFixable: false,
        fieldPath: field,
      });
    }
    return p;
  };

  const dlParsed = checkStrictTs("deadlineIso", input.deadlineIso, "block");
  if (!input.deadlineIso.trim()) {
    findings.push({
      id: "sub-dl-missing",
      workflow: "submission",
      ruleId: "SUBMISSION_MISSING_DEADLINE",
      severity: "warn",
      title: "Official submission deadline is missing",
      evidence: "deadlineIso is empty",
      explanation: "Without an official deadline timestamp, the gate cannot confirm whether the competition is still open or inside the final freeze window.",
      suggestedFix: "Enter the official deadline with explicit timezone (e.g., 2027-06-15T16:59:00+09:00).",
      autoFixable: false,
      fieldPath: "deadlineIso",
    });
  }
  if (!nowOverrideIso && input.nowIso.trim()) {
    checkStrictTs("nowIso", input.nowIso, "warn");
  } else if (nowOverrideIso && input.nowIso.trim()) {
    const clientNow = parseStrictIsoTimestamp(input.nowIso);
    if (clientNow.ok && nowParsed.ok && nowParsed.ms - clientNow.ms > 5 * 60 * 1000) {
      findings.push({
        id: "sub-clock-backdated",
        workflow: "submission",
        ruleId: "SUBMISSION_CLOCK_BACKDATED",
        severity: "warn",
        title: "Client evaluation time is in the past; real server clock was enforced",
        evidence: `clientNow=${input.nowIso} | serverNow=${checkedAt}`,
        explanation: "Deadlines are always checked against real server time so past dates cannot mask a closed competition.",
        suggestedFix: "Leave Evaluation time blank; the server clock is enforced automatically.",
        autoFixable: false,
        fieldPath: "nowIso",
      });
    }
  }
  const startParsed = checkStrictTs("buildWindowStartIso", input.buildWindowStartIso, "warn");
  const expParsed = checkStrictTs("freeCreditExpiryIso", input.freeCreditExpiryIso, "warn");
  const endParsed = checkStrictTs("judgingEndIso", input.judgingEndIso, "warn");

  if (startParsed.ok && dlParsed.ok && startParsed.ms >= dlParsed.ms) {
    findings.push({
      id: "sub-inverted-window",
      workflow: "submission",
      ruleId: "SUBMISSION_INVALID_TIMESTAMP",
      severity: "warn",
      title: "Build window start is at or after deadline",
      evidence: `buildStart=${input.buildWindowStartIso} >= deadline=${input.deadlineIso}`,
      explanation: "Check that build start and submission deadline dates/timezones were not swapped.",
      suggestedFix: "Verify official kickoff and deadline timestamps.",
      autoFixable: false,
      fieldPath: "buildWindowStartIso",
    });
  }

  if (dlParsed.ok && nowParsed.ok) {
    const hoursLeft = (dlParsed.ms - nowParsed.ms) / 3600000;
    if (hoursLeft < 0) {
      findings.push({
        id: "sub-dl-past",
        workflow: "submission",
        ruleId: "SUBMISSION_DEADLINE_PASSED",
        severity: "block",
        title: "Submission deadline has already passed",
        evidence: `now=${checkedAt} > deadline=${input.deadlineIso}`,
        explanation: "Late submissions are rejected or disqualified by competition rules.",
        suggestedFix: "Verify the official timezone conversion (UTC/PT/ET → KST) or target the next eligible event.",
        autoFixable: false,
        fieldPath: "deadlineIso",
      });
    } else if (hoursLeft <= 6) {
      findings.push({
        id: "sub-dl-6h",
        workflow: "submission",
        ruleId: "SUBMISSION_DEADLINE_IMMINENT",
        severity: "warn",
        title: `Less than 6 hours until deadline (${hoursLeft.toFixed(1)}h left)`,
        evidence: `now=${checkedAt} | deadline=${input.deadlineIso}`,
        explanation: "Final submittable build should already be locked and uploaded.",
        suggestedFix: "Freeze code immediately, submit the verified package, and keep confirmation evidence.",
        autoFixable: false,
        fieldPath: "deadlineIso",
      });
    } else if (hoursLeft <= 24) {
      findings.push({
        id: "sub-dl-24h",
        workflow: "submission",
        ruleId: "SUBMISSION_DEADLINE_IMMINENT",
        severity: "warn",
        title: `Less than 24 hours until deadline (${hoursLeft.toFixed(1)}h left)`,
        evidence: `now=${checkedAt} | deadline=${input.deadlineIso}`,
        explanation: "Adding new features inside the last 24 hours increases regression and broken-demo risk.",
        suggestedFix: "Freeze new features and focus exclusively on critical defect fixes and submission assets.",
        autoFixable: false,
        fieldPath: "deadlineIso",
      });
    }
  }

  // 4. Pre-kickoff code prohibition (applies ALWAYS when rule is forbidden OR unknown and commits > 0)
  if (!Number.isFinite(input.candidateCommitCountBeforeKickoff) || input.candidateCommitCountBeforeKickoff < 0) {
    findings.push({
      id: "sub-bad-commits",
      workflow: "submission",
      ruleId: "SUBMISSION_INVALID_PARAM",
      severity: "warn",
      title: "Invalid candidateCommitCountBeforeKickoff value",
      evidence: `commits=${String(input.candidateCommitCountBeforeKickoff)}`,
      explanation: "Pre-kickoff commit count must be a non-negative finite number.",
      suggestedFix: "Enter 0 or the exact count of commits prior to kickoff.",
      autoFixable: false,
      fieldPath: "candidateCommitCountBeforeKickoff",
    });
  } else if (input.preKickoffCodeRule !== "allowed" && input.candidateCommitCountBeforeKickoff > 0) {
    findings.push({
      id: "sub-pre-kickoff",
      workflow: "submission",
      ruleId: "SUBMISSION_PRE_KICKOFF_VIOLATION",
      severity: "block",
      title: `Pre-kickoff code activity detected (rule=${input.preKickoffCodeRule})`,
      evidence: `now=${checkedAt} | buildStart=${input.buildWindowStartIso || "(unset)"} | commits=${input.candidateCommitCountBeforeKickoff}`,
      explanation:
        input.preKickoffCodeRule === "unknown"
          ? "Because the official pre-build code rule is still unconfirmed, pre-kickoff commits risk disqualification."
          : "This competition prohibits writing code or committing before the official build window opens.",
      suggestedFix: "Wait until the official kickoff timestamp or rebuild cleanly using only commits created inside the build window.",
      autoFixable: false,
      fieldPath: "candidateCommitCountBeforeKickoff",
    });
  }

  // 5. YouTube angle brackets (< or >) check (evidence redacted via sanitizeFinding)
  const titleBad = /[<>]/.test(input.youtubeTitle);
  const descBad = /[<>]/.test(input.youtubeDescription);
  if (titleBad || descBad) {
    const sample = (titleBad ? fixedTitle : fixedDesc).match(/.{0,15}[<>].{0,15}/)?.[0] ?? "< or >";
    findings.push({
      id: "sub-yt-angle",
      workflow: "submission",
      ruleId: "SUBMISSION_YT_ANGLE_BRACKETS",
      severity: "block",
      title: "YouTube title or description contains angle brackets (< or >)",
      evidence: sample,
      explanation: "YouTube rejects titles/descriptions containing angle brackets, which can silently break upload scripts.",
      suggestedFix: "Replace arrows (->) with → and remove < or > characters.",
      autoFixable: true,
      fieldPath: titleBad ? "youtubeTitle" : "youtubeDescription",
    });
    const sanitizeAngles = (s: string) => s.replace(/->/g, "→").replace(/[<>]/g, "");
    fixedTitle = sanitizeAngles(fixedTitle);
    fixedDesc = sanitizeAngles(fixedDesc);
  }

  // 6. Required hashtag check (Unicode-aware boundary + ignores URL anchor fragments like https://example.com/#Tag)
  const VALID_HASHTAG_RE = /^#?[\p{L}\p{N}_-]{1,64}$/u;
  const rawTag = input.requiredHashtag.trim();
  if (rawTag && (!VALID_HASHTAG_RE.test(rawTag) || detectSensitiveItems(rawTag).length > 0)) {
    const safeTagEvidence = redactSensitiveText(rawTag).redacted.replace(/[\r\n\t]+/g, " ").slice(0, 80);
    findings.push({
      id: "sub-tag-invalid",
      workflow: "submission",
      ruleId: "SUBMISSION_INVALID_PARAM",
      severity: "warn",
      title: "Invalid or sensitive requiredHashtag — skipped auto-insertion",
      evidence: `requiredHashtag="${safeTagEvidence}"`,
      explanation: "Required hashtag must be a single clean token (letters, digits, _, or -, up to 64 chars) without URLs, whitespace, control characters, or secrets.",
      suggestedFix: "Enter a plain hashtag such as #CityDataJam.",
      autoFixable: false,
      fieldPath: "requiredHashtag",
    });
  } else if (rawTag) {
    const tag = rawTag.startsWith("#") ? rawTag : `#${rawTag}`;
    const trimmedDesc = fixedDesc.trim();
    const descNoUrls = trimmedDesc.replace(/https?:\/\/\S+/gi, " ");
    const escapedTag = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const exactTagRe = new RegExp(`(?<![\\p{L}\\p{N}_#-])${escapedTag}(?![\\p{L}\\p{N}_-])`, "iu");
    const startTagRe = new RegExp(`^${escapedTag}(?![\\p{L}\\p{N}_-])`, "iu");
    if (!exactTagRe.test(descNoUrls)) {
      findings.push({
        id: "sub-tag-missing",
        workflow: "submission",
        ruleId: "SUBMISSION_MISSING_HASHTAG",
        severity: "block",
        title: `Required hashtag missing: ${tag}`,
        evidence: `description missing exact standalone hashtag "${tag}" (URL fragments ignored)`,
        explanation: "Automated competition intake scanners check for the exact standalone hashtag in the video description.",
        suggestedFix: input.hashtagAtStart ? `Place ${tag} at the very start of the description.` : `Add ${tag} to the description.`,
        autoFixable: true,
        fieldPath: "youtubeDescription",
      });
      fixedDesc = input.hashtagAtStart ? `${tag}\n${fixedDesc}` : `${fixedDesc}\n${tag}`;
    } else if (input.hashtagAtStart && !startTagRe.test(trimmedDesc)) {
      findings.push({
        id: "sub-tag-pos",
        workflow: "submission",
        ruleId: "SUBMISSION_MISSING_HASHTAG",
        severity: "block",
        title: `Required hashtag must be at the start: ${tag}`,
        evidence: `description must begin with ${tag}`,
        explanation: "Rules specify the required hashtag must appear at the beginning of the description.",
        suggestedFix: `Move ${tag} to the very first characters of the description.`,
        autoFixable: true,
        fieldPath: "youtubeDescription",
      });
      const stripped = fixedDesc.replace(new RegExp(`(?<![\\p{L}\\p{N}_#-])${escapedTag}(?![\\p{L}\\p{N}_-])`, "giu"), "").trim();
      fixedDesc = `${tag}\n${stripped}`;
    }
  }

  // 7. Video duration & numeric checks
  if (!Number.isFinite(input.videoDurationSec) || input.videoDurationSec < 0 || !Number.isFinite(input.maxVideoSec) || input.maxVideoSec < 0) {
    findings.push({
      id: "sub-vid-invalid",
      workflow: "submission",
      ruleId: "SUBMISSION_INVALID_PARAM",
      severity: "warn",
      title: "Invalid video duration parameter",
      evidence: `videoDurationSec=${String(input.videoDurationSec)}, maxVideoSec=${String(input.maxVideoSec)}`,
      explanation: "Video duration and maximum duration must be non-negative finite numbers.",
      suggestedFix: "Enter valid duration values in seconds.",
      autoFixable: false,
      fieldPath: "videoDurationSec",
    });
  } else if (input.maxVideoSec === 0 && input.videoDurationSec > 0) {
    findings.push({
      id: "sub-vid-uncapped",
      workflow: "submission",
      ruleId: "SUBMISSION_VIDEO_CAP_UNSET",
      severity: "warn",
      title: "Max video length is 0 — duration limit check skipped",
      evidence: `videoDurationSec=${input.videoDurationSec}, maxVideoSec=0`,
      explanation: "Setting maxVideoSec to 0 disables automated duration checking.",
      suggestedFix: "Enter the official max video duration in seconds (e.g., 180).",
      autoFixable: false,
      fieldPath: "maxVideoSec",
    });
  } else if (input.maxVideoSec > 0 && input.videoDurationSec > input.maxVideoSec) {
    findings.push({
      id: "sub-vid-len",
      workflow: "submission",
      ruleId: "SUBMISSION_VIDEO_TOO_LONG",
      severity: "block",
      title: `Demo video exceeds limit (${input.videoDurationSec}s > ${input.maxVideoSec}s)`,
      evidence: `videoDurationSec=${input.videoDurationSec} > maxVideoSec=${input.maxVideoSec}`,
      explanation: "Exceeding the official duration cap can lead to truncated review or disqualification.",
      suggestedFix: `Trim or tighten pacing to stay at or under ${input.maxVideoSec} seconds.`,
      autoFixable: false,
      fieldPath: "videoDurationSec",
    });
  }

  // 8. Credit expiry vs judging end check (strict timestamps)
  if (expParsed.ok && endParsed.ok && expParsed.ms < endParsed.ms) {
    findings.push({
      id: "sub-credit-exp",
      workflow: "submission",
      ruleId: "SUBMISSION_CREDIT_EXPIRY_CONFLICT",
      severity: "block",
      title: "Free credit expires before judging finishes",
      evidence: `freeCreditExpiry=${input.freeCreditExpiryIso} < judgingEnd=${input.judgingEndIso}`,
      explanation: "Reviewers testing the live link after expiry may encounter a suspended app or trigger unexpected charges.",
      suggestedFix: "Complete a self-contained demo video before expiry and verify hosting continuity or spend approval.",
      autoFixable: false,
      fieldPath: "freeCreditExpiryIso",
    });
  }

  // 9. OSI license check
  if (!input.hasLicense) {
    findings.push({
      id: "sub-lic",
      workflow: "submission",
      ruleId: "SUBMISSION_NO_OSI_LICENSE",
      severity: "warn",
      title: "Repository lacks an OSI-approved license",
      evidence: "hasLicense=false",
      explanation: "Many public hackathons require an explicit license (e.g., MIT or Apache-2.0) to evaluate or feature submissions.",
      suggestedFix: "Add a LICENSE file (MIT or Apache-2.0) at the repository root.",
      autoFixable: false,
      fieldPath: "hasLicense",
    });
  }

  fixedTitle = stripOuidParams(redactSensitiveText(fixedTitle).redacted).cleaned;
  fixedDesc = stripOuidParams(redactSensitiveText(fixedDesc).redacted).cleaned;
  const fixedPayload = `Title: ${fixedTitle}\n\nDescription:\n${fixedDesc}`;

  return {
    workflow: "submission",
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
