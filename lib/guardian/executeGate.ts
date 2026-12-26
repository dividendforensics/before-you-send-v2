// Server-side / execution-path safety gate.
// Always re-evaluates raw payload fresh (never trusts client-supplied report or gateDecision),
// verifies approval integrity and exact inputSha256 binding, and invokes the side-effect sink ONLY when verified.

import { verifyApproval } from "./approval.ts";
import { evaluateEmailGate } from "./emailGate.ts";
import { evaluateShareGate } from "./shareGate.ts";
import { evaluateSubmissionGate } from "./submissionGate.ts";
import type {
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
  httpStatus: 200 | 403 | 409;
  result: ExecutionResult;
  report: GuardianReport;
}

export function evaluateFresh(req: GuardedRequest, nowIso?: string): GuardianReport {
  if (req.workflow === "email") return evaluateEmailGate(req.payload, nowIso);
  if (req.workflow === "share") return evaluateShareGate(req.payload, nowIso);
  return evaluateSubmissionGate(req.payload, nowIso);
}

/**
 * Executes `sink` ONLY if the freshly evaluated report passes strict approval integrity
 * and exact inputSha256 binding. Any tamper, mismatch, or missing acknowledgement aborts BEFORE `sink`.
 */
export function executeWithGuard(
  req: GuardedRequest,
  approval: ApprovalRecord,
  sink: (report: GuardianReport, approved: ApprovalRecord) => string,
  nowIso?: string,
): ExecuteOutcome {
  const freshReport = evaluateFresh(req, nowIso);
  const check = verifyApproval(freshReport, approval);
  const executionMode = "dry-run-local (no external SMTP/Drive/portal call)" as const;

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
      executedAt: nowIso ?? new Date().toISOString(),
      actionSummary,
    },
  };
}
