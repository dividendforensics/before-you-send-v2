// Deterministic Contest Submission, Duplicate-Entry & Deadline Gate ($0 offline engine).

import { canonicalStringify, sha256Hex } from "./sha256.ts";
import { SCOPE_BOUNDARY_NOTICE, type Finding, type GateDecision, type GuardianReport, type SubmissionGateInput } from "./types.ts";

function decisionOf(findings: Finding[]): GateDecision {
  if (findings.some((f) => f.severity === "block")) return "HOLD";
  if (findings.some((f) => f.severity === "warn")) return "REVIEW";
  return "CLEAR";
}

function splitList(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function normalizeName(name: string): string {
  return name.toLowerCase().replace(/[^a-z0-9가-힣]+/g, " ").trim();
}

function normalizeCompId(raw: string): string {
  return raw
    .trim()
    .toLowerCase()
    .replace(/^https?:\/\//, "")
    .replace(/^www\./, "")
    .replace(/[?#].*$/, "")
    .replace(/\/+$/, "");
}

function findRecordSeparatorColon(entry: string): number {
  let start = 0;
  const protoMatch = entry.match(/^https?:\/\//i);
  if (protoMatch) start = protoMatch[0].length;
  for (let i = start; i < entry.length; i += 1) {
    if (entry[i] !== ":") continue;
    // Skip URL port numbers (e.g., https://host:8080/path)
    const after = entry.slice(i + 1);
    if (/^\d+(?:\/|$|\?)/.test(after)) continue;
    return i;
  }
  return -1;
}

function parseExistingIdRecords(raw: string): Array<{ compId: string; project: string; raw: string }> {
  return splitList(raw).map((entry) => {
    const colon = findRecordSeparatorColon(entry);
    if (colon > 0) {
      return {
        compId: normalizeCompId(entry.slice(0, colon)),
        project: entry.slice(colon + 1).trim(),
        raw: entry,
      };
    }
    return { compId: normalizeCompId(entry), project: "", raw: entry };
  });
}

function idsMatch(targetCompId: string, existingCompId: string): boolean {
  if (!targetCompId || !existingCompId) return false;
  if (targetCompId === existingCompId) return true;
  // Extract exact UUID tokens if present in URLs/slugs
  const uuidRe = /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i;
  const u1 = targetCompId.match(uuidRe)?.[0];
  const u2 = existingCompId.match(uuidRe)?.[0];
  if (u1 && u2) return u1 === u2;
  // Match exact path segment equality ONLY when one is a URL and the other is a full slug/UUID token
  const segs1 = targetCompId.split("/").filter((s) => s.length >= 8);
  const segs2 = existingCompId.split("/").filter((s) => s.length >= 8);
  if (targetCompId.includes("/") && !existingCompId.includes("/") && segs1.includes(existingCompId)) return true;
  if (existingCompId.includes("/") && !targetCompId.includes("/") && segs2.includes(targetCompId)) return true;
  return false;
}

export function evaluateSubmissionGate(input: SubmissionGateInput, nowOverrideIso?: string): GuardianReport {
  const findings: Finding[] = [];
  const uninspectedNotice: string[] = [
    "Does not log into Devpost, HackQuest, Builder Center, or YouTube; checks only the rules and metadata provided here.",
  ];
  const checkedAt = nowOverrideIso ?? (input.nowIso.trim() || new Date().toISOString());
  const nowMs = Date.parse(checkedAt);
  const inputSha256 = sha256Hex(canonicalStringify(input));

  let fixedTitle = input.youtubeTitle;
  let fixedDesc = input.youtubeDescription;

  // 1. Duplicate entry check (matches by exact unique competition ID/URL/UUID segment even if display name differs, OR count >= max)
  const existing = splitList(input.existingSubmissions);
  const maxEntries = Number.isFinite(input.maxEntriesPerPerson) && input.maxEntriesPerPerson >= 1 ? Math.floor(input.maxEntriesPerPerson) : 1;
  const targetCompId = normalizeCompId(input.competitionId || "");
  const idRecords = parseExistingIdRecords(input.existingSubmissionIds || "");
  const matchedIdRecords = targetCompId
    ? idRecords.filter((rec) => idsMatch(targetCompId, rec.compId))
    : [];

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

  // 2. Timestamp validation & deadline checks
  const checkInvalidTs = (field: string, value: string, severity: "block" | "warn") => {
    if (!value.trim()) return;
    if (Number.isNaN(Date.parse(value))) {
      findings.push({
        id: `sub-bad-ts-${field}`,
        workflow: "submission",
        ruleId: "SUBMISSION_INVALID_TIMESTAMP",
        severity,
        title: `Invalid timestamp format in ${field}`,
        evidence: `${field}="${value}"`,
        explanation: "An unparseable date disables automated deadline or window verification and cannot safely return CLEAR.",
        suggestedFix: "Replace with a valid ISO-8601 timestamp including timezone (e.g., 2027-01-16T16:59:00+09:00).",
        autoFixable: false,
        fieldPath: field,
      });
    }
  };
  checkInvalidTs("deadlineIso", input.deadlineIso, "block");
  checkInvalidTs("nowIso", input.nowIso, "warn");
  checkInvalidTs("buildWindowStartIso", input.buildWindowStartIso, "warn");
  checkInvalidTs("freeCreditExpiryIso", input.freeCreditExpiryIso, "warn");
  checkInvalidTs("judgingEndIso", input.judgingEndIso, "warn");

  if (input.deadlineIso.trim()) {
    const dlMs = Date.parse(input.deadlineIso);
    if (Number.isNaN(dlMs) || Number.isNaN(nowMs)) {
      uninspectedNotice.push("Deadline or evaluation timestamp could not be parsed; deadline timing check skipped.");
    } else {
      const hoursLeft = (dlMs - nowMs) / 3600000;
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
  }

  // 3. Pre-kickoff code prohibition (applies ALWAYS when rule is forbidden OR unknown and pre-kickoff commits > 0)
  if (input.preKickoffCodeRule !== "allowed" && input.candidateCommitCountBeforeKickoff > 0) {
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

  // 4. YouTube angle brackets (< or >) check
  const titleBad = /[<>]/.test(input.youtubeTitle);
  const descBad = /[<>]/.test(input.youtubeDescription);
  if (titleBad || descBad) {
    const sample = (titleBad ? input.youtubeTitle : input.youtubeDescription).match(/.{0,15}[<>].{0,15}/)?.[0] ?? "< or >";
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
    const sanitize = (s: string) => s.replace(/->/g, "→").replace(/[<>]/g, "");
    fixedTitle = sanitize(fixedTitle);
    fixedDesc = sanitize(fixedDesc);
  }

  // 5. Required hashtag check (exact token boundary so #HackmasFake never satisfies #Hackmas)
  const tag = input.requiredHashtag.trim();
  if (tag) {
    const trimmedDesc = input.youtubeDescription.trim();
    const escapedTag = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const exactTagRe = new RegExp(`(?<![A-Za-z0-9_])${escapedTag}(?![A-Za-z0-9_])`, "i");
    const startTagRe = new RegExp(`^${escapedTag}(?![A-Za-z0-9_])`, "i");
    if (!exactTagRe.test(trimmedDesc)) {
      findings.push({
        id: "sub-tag-missing",
        workflow: "submission",
        ruleId: "SUBMISSION_MISSING_HASHTAG",
        severity: "block",
        title: `Required hashtag missing: ${tag}`,
        evidence: `description missing exact token "${tag}"`,
        explanation: "Automated competition intake scanners check for the exact required hashtag in the video description.",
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
        evidence: `description starts with "${trimmedDesc.slice(0, 32)}"`,
        explanation: "Rules specify the required hashtag must appear at the beginning of the description.",
        suggestedFix: `Move ${tag} to the very first characters of the description.`,
        autoFixable: true,
        fieldPath: "youtubeDescription",
      });
      const stripped = fixedDesc.replace(new RegExp(`(?<![A-Za-z0-9_])${escapedTag}(?![A-Za-z0-9_])`, "ig"), "").trim();
      fixedDesc = `${tag}\n${stripped}`;
    }
  }

  // 6. Video duration check
  if (input.maxVideoSec > 0 && input.videoDurationSec > input.maxVideoSec) {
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

  // 7. Credit expiry vs judging end check
  if (input.freeCreditExpiryIso.trim() && input.judgingEndIso.trim()) {
    const expMs = Date.parse(input.freeCreditExpiryIso);
    const endMs = Date.parse(input.judgingEndIso);
    if (!Number.isNaN(expMs) && !Number.isNaN(endMs) && expMs < endMs) {
      findings.push({
        id: "sub-credit-exp",
        workflow: "submission",
        ruleId: "SUBMISSION_CREDIT_EXPIRY_CONFLICT",
        severity: "block",
        title: "Free credit expires before judging finishes",
        evidence: `freeCreditExpiry=${input.freeCreditExpiryIso} < judgingEnd=${input.judgingEndIso}`,
        explanation: "Reviewers testing the live link after expiry may encounter a suspended app or trigger unexpected charges.",
        suggestedFix: "Complete a self-contained demo video before expiry and confirm hosting continuity or budget approval.",
        autoFixable: false,
        fieldPath: "freeCreditExpiryIso",
      });
    }
  }

  // 8. OSI license check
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

  const fixedPayload = `Title: ${fixedTitle}\n\nDescription:\n${fixedDesc}`;

  return {
    workflow: "submission",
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
