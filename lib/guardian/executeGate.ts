// Server-side / execution-path safety gate.
// Always re-evaluates raw payload fresh (never trusts client-supplied report or gateDecision),
// verifies approval integrity and exact inputSha256 binding, and invokes the side-effect sink ONLY when verified.

import { verifyApproval, type VerifyApprovalOptions } from "./approval.ts";
import { parseStrictIsoTimestamp } from "./time.ts";
import { evaluateEmailGate } from "./emailGate.ts";
import { evaluateShareGate } from "./shareGate.ts";
import { evaluateSubmissionGate } from "./submissionGate.ts";
import type {
  ApprovalErrorCode,
  ApprovalRecord,
  EmailGateInput,
  ExecutionResult,
  GuardianReport,
  GuardianWorkflow,
  ShareGateInput,
  SubmissionGateInput,
} from "./types.ts";

export type GuardedRequest =
  | { workflow: "email"; payload: EmailGateInput }
  | { workflow: "share"; payload: ShareGateInput }
  | { workflow: "submission"; payload: SubmissionGateInput };

export interface ExecuteOutcome {
  httpStatus: 200 | 403 | 409 | 503;
  result: ExecutionResult;
  report: GuardianReport;
}

export function evaluateFresh(req: GuardedRequest, nowIso?: string): GuardianReport {
  if (req.workflow === "email") return evaluateEmailGate(req.payload, nowIso);
  if (req.workflow === "share") return evaluateShareGate(req.payload, nowIso);
  return evaluateSubmissionGate(req.payload, nowIso);
}

export interface ExecuteWithGuardOptions {
  enforceExpiry?: boolean;
  nowMs?: number;
  maxAgeMs?: number;
  verifyToken?: (report: GuardianReport) => { ok: true } | { ok: false; code: ApprovalErrorCode; message: string };
}

/**
 * Executes `sink` ONLY if the freshly evaluated report passes strict approval integrity,
 * exact inputSha256 binding, optional timestamp expiry, and optional server HMAC token check.
 * Any tamper, mismatch, expiry, missing token, or missing acknowledgement aborts BEFORE `sink`.
 */
export function executeWithGuard(
  req: GuardedRequest,
  approval: ApprovalRecord,
  sink: (report: GuardianReport, approved: ApprovalRecord) => string,
  nowIso?: string,
  options?: ExecuteWithGuardOptions,
): ExecuteOutcome {
  const trimmedNow = nowIso?.trim() ?? "";
  const parsedNow = trimmedNow ? parseStrictIsoTimestamp(trimmedNow) : { ok: false as const, reason: "empty" as const };
  const effectiveNowIso = parsedNow.ok ? trimmedNow : new Date().toISOString();
  const effectiveNowMs =
    typeof options?.nowMs === "number" && Number.isFinite(options.nowMs)
      ? options.nowMs
      : parsedNow.ok
        ? parsedNow.ms
        : Date.now();
  const freshReport = evaluateFresh(req, effectiveNowIso);
  const executionMode = "dry-run-local (no external SMTP/Drive/portal call)" as const;

  if (freshReport.gateDecision === "HOLD") {
    return {
      httpStatus: 403,
      report: freshReport,
      result: {
        ok: false,
        executed: false,
        executionMode,
        workflow: req.workflow as GuardianWorkflow,
        code: "ERR_HOLD_EXECUTION_BLOCKED",
        message: "Execution is blocked while HOLD-level risks remain. Fix or remove the blocking issues first.",
        expectedInputSha256: approval.reportInputSha256,
        actualInputSha256: freshReport.inputSha256,
      },
    };
  }

  const verifyOpts: VerifyApprovalOptions | undefined = options?.enforceExpiry
    ? { enforceExpiry: true, nowMs: effectiveNowMs, maxAgeMs: options.maxAgeMs }
    : undefined;
  const check = verifyApproval(freshReport, approval, verifyOpts);

  if (!check.ok) {
    const httpStatus: 403 | 409 = check.code === "ERR_INPUT_MUTATED" ? 409 : 403;
    return {
      httpStatus,
      report: freshReport,
      result: {
        ok: false,
        executed: false,
        executionMode,
        workflow: req.workflow as GuardianWorkflow,
        code: check.code,
        message: check.message,
        expectedInputSha256: approval.reportInputSha256,
        actualInputSha256: freshReport.inputSha256,
      },
    };
  }

  if (options?.verifyToken) {
    const tokRes = options.verifyToken(freshReport);
    if (!tokRes.ok) {
      const httpStatus: 403 | 409 | 503 =
        tokRes.code === "ERR_INPUT_MUTATED"
          ? 409
          : tokRes.code === "ERR_TOKEN_STORE_SATURATED"
            ? 503
            : 403;
      return {
        httpStatus,
        report: freshReport,
        result: {
          ok: false,
          executed: false,
          executionMode,
          workflow: req.workflow as GuardianWorkflow,
          code: tokRes.code,
          message: tokRes.message,
          expectedInputSha256: approval.reportInputSha256,
          actualInputSha256: freshReport.inputSha256,
        },
      };
    }
  }

  const actionSummary = sink(freshReport, check.record);
  return {
    httpStatus: 200,
    report: freshReport,
    result: {
      ok: true,
      executed: true,
      executionMode,
      workflow: req.workflow as GuardianWorkflow,
      message: "Approval verified against freshly re-evaluated payload. Executed in dry-run-local mode.",
      expectedInputSha256: approval.reportInputSha256,
      actualInputSha256: freshReport.inputSha256,
      receiptSha256: check.receiptSha256,
      executedAt: effectiveNowIso,
      actionSummary,
    },
  };
}
