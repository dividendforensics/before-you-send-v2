// Input-hash-bound approval verification, receipt generation, and defensive persistence parser.

import { canonicalStringify, sha256Hex } from "./sha256.ts";
import { detectSensitiveItems, redactSensitiveText } from "./secrets.ts";
import { parseStrictIsoTimestamp } from "./time.ts";
import type {
  ApprovalErrorCode,
  ApprovalRecord,
  GuardianReport,
  GuardianWorkflow,
  PersistedGuardianState,
  SavedGuardianReceipt,
} from "./types.ts";

export interface ApprovalOptions {
  acknowledgedFindingIds: string[];
  appliedAutoFix: boolean;
  reviewerNote: string;
  scopeBoundaryAck: boolean;
  approvedAt?: string;
}

export type VerifyApprovalResult =
  | {
      ok: true;
      record: ApprovalRecord;
      receiptText: string;
      receiptJson: string;
      receiptSha256: string;
    }
  | {
      ok: false;
      code: ApprovalErrorCode;
      message: string;
    };

function buildReceiptText(report: GuardianReport, record: ApprovalRecord): string {
  const lines: string[] = [
    `Before You Send 2.0 — Pre-Action Audit Receipt`,
    `Workflow: ${report.workflow.toUpperCase()} | Gate: ${report.gateDecision} | Engine: ${report.engineMode}`,
    `Input SHA-256: ${record.reportInputSha256}`,
    `Receipt SHA-256: ${record.receiptSha256}`,
    `Checked At: ${report.checkedAt}`,
    `Approved At: ${record.approvedAt}`,
    `Auto-Fix Applied: ${record.appliedAutoFix ? "yes" : "no"}`,
    `Findings: ${report.findings.length} (${report.findings.filter((f) => f.severity === "block").length} block, ${report.findings.filter((f) => f.severity === "warn").length} warn)`,
    "",
  ];
  for (const f of report.findings) {
    const ack = record.acknowledgedFindingIds.includes(f.id) ? " [acknowledged]" : "";
    lines.push(`[${f.severity.toUpperCase()}] ${f.ruleId}: ${f.title}${ack}`);
    lines.push(`  Evidence: ${f.evidence}`);
    lines.push(`  Suggested fix: ${f.suggestedFix}`);
  }
  if (record.reviewerNote.trim()) {
    lines.push("", `Reviewer note: ${record.reviewerNote.trim()}`);
  }
  lines.push("", `Scope boundary: ${report.scopeNotice}`);
  return lines.join("\n");
}

/** Creates an approval record bound strictly to the current report's inputSha256 (reviewerNote redacted before hashing). */
export function createApproval(report: GuardianReport, options: ApprovalOptions): ApprovalRecord {
  const approvedAt = options.approvedAt ?? new Date().toISOString();
  const safeNote = redactSensitiveText(options.reviewerNote.slice(0, 500)).redacted.slice(0, 500);
  const base = {
    workflow: report.workflow,
    gateDecision: report.gateDecision,
    reportInputSha256: report.inputSha256,
    approvedAt,
    acknowledgedFindingIds: [...new Set(options.acknowledgedFindingIds)].sort(),
    appliedAutoFix: Boolean(options.appliedAutoFix),
    reviewerNote: safeNote,
    scopeBoundaryAck: Boolean(options.scopeBoundaryAck),
  };
  const receiptSha256 = sha256Hex(canonicalStringify(base));
  return { ...base, receiptSha256 };
}

export interface VerifyApprovalOptions {
  enforceExpiry?: boolean;
  nowMs?: number;
  maxAgeMs?: number;
}

const DEFAULT_APPROVAL_MAX_AGE_MS = 15 * 60 * 1000;
const MAX_APPROVAL_FUTURE_SKEW_MS = 2 * 60 * 1000;

/** Verifies approval integrity, canonicalization, strict date, expiry, and exact block-ID set against a freshly evaluated report. */
export function verifyApproval(
  report: GuardianReport,
  approval: ApprovalRecord,
  options?: VerifyApprovalOptions,
): VerifyApprovalResult {
  if (
    !approval ||
    typeof approval !== "object" ||
    !Array.isArray(approval.acknowledgedFindingIds) ||
    !approval.acknowledgedFindingIds.every((id) => typeof id === "string") ||
    typeof approval.reviewerNote !== "string"
  ) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: "Approval record structure is invalid.",
    };
  }

  if (approval.reviewerNote.length > 500) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: "Approval reviewerNote exceeds maximum allowed length (500 characters).",
    };
  }

  const noteHits = detectSensitiveItems(approval.reviewerNote).filter(
    (h) => h.kind === "secret" || h.kind === "pii",
  );
  if (noteHits.length > 0) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: "Approval reviewerNote contains raw secret or PII content; remove/redact before approving.",
    };
  }

  if (approval.workflow !== report.workflow) {
    return {
      ok: false,
      code: "ERR_WORKFLOW_MISMATCH",
      message: `Approval workflow (${approval.workflow}) does not match target workflow (${report.workflow}).`,
    };
  }

  if (typeof approval.approvedAt !== "string" || !approval.approvedAt.trim()) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: "Approval record is missing a valid approvedAt timestamp.",
    };
  }

  const approvedParsed = parseStrictIsoTimestamp(approval.approvedAt);
  if (!approvedParsed.ok) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: `Approval record approvedAt timestamp is invalid (${approvedParsed.reason}).`,
    };
  }
  const approvedMs = approvedParsed.ms;

  const canonicalAckIds = [...new Set(approval.acknowledgedFindingIds)].sort();
  if (
    approval.acknowledgedFindingIds.length !== canonicalAckIds.length ||
    approval.acknowledgedFindingIds.some((id, idx) => id !== canonicalAckIds[idx])
  ) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: "Approval acknowledgedFindingIds must be sorted and deduplicated.",
    };
  }

  if (approval.gateDecision !== "HOLD" && approval.gateDecision !== "REVIEW" && approval.gateDecision !== "CLEAR") {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: "Approval record is missing a valid gateDecision.",
    };
  }

  const expectedBase = {
    workflow: approval.workflow,
    gateDecision: approval.gateDecision,
    reportInputSha256: approval.reportInputSha256,
    approvedAt: approval.approvedAt,
    acknowledgedFindingIds: canonicalAckIds,
    appliedAutoFix: Boolean(approval.appliedAutoFix),
    reviewerNote: approval.reviewerNote,
    scopeBoundaryAck: Boolean(approval.scopeBoundaryAck),
  };
  const recomputedReceiptSha = sha256Hex(canonicalStringify(expectedBase));
  if (approval.receiptSha256 !== recomputedReceiptSha) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: "Approval record integrity check failed (receiptSha256 mismatch).",
    };
  }

  if (options?.enforceExpiry) {
    const nowMs = options.nowMs ?? Date.now();
    const maxAgeMs = options.maxAgeMs ?? DEFAULT_APPROVAL_MAX_AGE_MS;
    if (
      !Number.isFinite(nowMs) ||
      !Number.isFinite(maxAgeMs) ||
      maxAgeMs <= 0 ||
      nowMs - approvedMs > maxAgeMs ||
      approvedMs - nowMs > MAX_APPROVAL_FUTURE_SKEW_MS
    ) {
      return {
        ok: false,
        code: "ERR_APPROVAL_EXPIRED",
        message: "Approval timestamp expired or is outside the allowed clock skew (15-minute window). Re-approve and try again.",
      };
    }
  }

  if (!approval.scopeBoundaryAck) {
    return {
      ok: false,
      code: "ERR_SCOPE_ACK_REQUIRED",
      message: "You must acknowledge the app scope boundary before unlocking execution or copying the receipt.",
    };
  }

  if (report.inputSha256 !== approval.reportInputSha256) {
    return {
      ok: false,
      code: "ERR_INPUT_MUTATED",
      message: "Input changed after approval. Re-run the safety check and approve the updated payload.",
    };
  }

  const blockIds = report.findings.filter((f) => f.severity === "block").map((f) => f.id);
  const blockSet = new Set(blockIds);
  const ackSet = new Set(canonicalAckIds);
  const missingBlocks = blockIds.filter((id) => !ackSet.has(id));
  if (missingBlocks.length > 0) {
    return {
      ok: false,
      code: "ERR_UNACKNOWLEDGED_BLOCK",
      message: `Unacknowledged blocking finding(s): ${missingBlocks.join(", ")}`,
    };
  }
  const extraIds = canonicalAckIds.filter((id) => !blockSet.has(id));
  if (extraIds.length > 0) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: `Unexpected/unmatched acknowledgement ID(s): ${extraIds.join(", ")}`,
    };
  }

  if (approval.gateDecision !== report.gateDecision) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: `Gate decision changed since approval (${approval.gateDecision} → ${report.gateDecision}). Re-run check and re-approve.`,
    };
  }

  const canonicalRecord: ApprovalRecord = { ...expectedBase, receiptSha256: recomputedReceiptSha };
  const receiptText = buildReceiptText(report, canonicalRecord);
  const receiptJson = JSON.stringify(
    {
      schemaVersion: "v1",
      report: {
        workflow: report.workflow,
        gateDecision: report.gateDecision,
        engineMode: report.engineMode,
        checkedAt: report.checkedAt,
        inputSha256: report.inputSha256,
        findings: report.findings,
        uninspectedNotice: report.uninspectedNotice,
        scopeNotice: report.scopeNotice,
      },
      approval: canonicalRecord,
    },
    null,
    2,
  );

  return {
    ok: true,
    record: canonicalRecord,
    receiptText,
    receiptJson,
    receiptSha256: recomputedReceiptSha,
  };
}

export function emptyPersistedGuardianState(): PersistedGuardianState {
  return { schemaVersion: "v1", saveEnabled: false, receipts: [] };
}

const VALID_WORKFLOWS = new Set<GuardianWorkflow>(["email", "share", "submission"]);
const VALID_DECISIONS = new Set(["HOLD", "REVIEW", "CLEAR"]);
const DANGEROUS_KEYS = new Set(["__proto__", "constructor", "prototype"]);

function hasOwn(obj: Record<string, unknown>, key: string): boolean {
  return Object.prototype.hasOwnProperty.call(obj, key);
}

/**
 * Defensive localStorage parser for saved receipts.
 * Never throws, strips/rejects prototype-pollution keys, and preserves valid entries losslessly.
 */
export function parseSavedGuardianState(raw: string | null | undefined): PersistedGuardianState {
  if (typeof raw !== "string" || !raw.trim()) return emptyPersistedGuardianState();
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return emptyPersistedGuardianState();
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return emptyPersistedGuardianState();
  }
  const obj = parsed as Record<string, unknown>;
  for (const key of Object.keys(obj)) {
    if (DANGEROUS_KEYS.has(key)) return emptyPersistedGuardianState();
  }
  if (obj.schemaVersion !== "v1") return emptyPersistedGuardianState();

  const saveEnabled = typeof obj.saveEnabled === "boolean" ? obj.saveEnabled : false;
  const receipts: SavedGuardianReceipt[] = [];
  if (Array.isArray(obj.receipts)) {
    for (const entry of obj.receipts.slice(0, 25)) {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) continue;
      const r = entry as Record<string, unknown>;
      if (Object.keys(r).some((k) => DANGEROUS_KEYS.has(k))) continue;
      if (
        !hasOwn(r, "id") ||
        typeof r.id !== "string" ||
        typeof r.workflow !== "string" ||
        !VALID_WORKFLOWS.has(r.workflow as GuardianWorkflow) ||
        typeof r.gateDecision !== "string" ||
        !VALID_DECISIONS.has(r.gateDecision) ||
        typeof r.approvedAt !== "string" ||
        typeof r.inputSha256 !== "string" ||
        typeof r.receiptSha256 !== "string" ||
        typeof r.receiptText !== "string"
      ) {
        continue;
      }
      receipts.push({
        id: r.id.slice(0, 80),
        workflow: r.workflow as GuardianWorkflow,
        gateDecision: r.gateDecision as "HOLD" | "REVIEW" | "CLEAR",
        approvedAt: r.approvedAt.slice(0, 64),
        inputSha256: r.inputSha256.slice(0, 64),
        receiptSha256: r.receiptSha256.slice(0, 64),
        findingCount: typeof r.findingCount === "number" && Number.isFinite(r.findingCount) ? Math.max(0, Math.floor(r.findingCount)) : 0,
        blockCount: typeof r.blockCount === "number" && Number.isFinite(r.blockCount) ? Math.max(0, Math.floor(r.blockCount)) : 0,
        appliedAutoFix: Boolean(r.appliedAutoFix),
        reviewerNote: typeof r.reviewerNote === "string" ? redactSensitiveText(r.reviewerNote.slice(0, 500)).redacted.slice(0, 500) : "",
        receiptText: redactSensitiveText(r.receiptText.slice(0, 20000)).redacted.slice(0, 20000),
      });
    }
  }

  return { schemaVersion: "v1", saveEnabled, receipts };
}
