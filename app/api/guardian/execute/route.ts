import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { canonicalStringify, evaluateEmailGate, executeWithGuard, normalizeEmailInput, sha256Hex, verifyApproval } from "@/lib/guardian/index.ts";
import { evaluateEmailWithVerification } from "@/lib/guardian/emailServerCheck.ts";
import {
  consumeServerCheckToken,
  EMAIL_CACHE_TTL_MS,
  ServerSecretUnconfiguredError,
  verifyServerCheckToken,
} from "@/lib/guardian/serverToken.ts";
import type { GuardianReport } from "@/lib/guardian/types.ts";
import { allowGuardian, clientIp } from "@/lib/rate-limit.ts";

const MAX_BODY_BYTES = 128 * 1024;

const EmailSchema = z.object({
  senderEmail: z.string().max(320),
  expectedOrgDomain: z.string().max(255),
  recipients: z.string().max(4000),
  subject: z.string().max(500),
  body: z.string().max(20000),
  attachments: z.string().max(4000),
  sourceFacts: z.string().max(12000),
  spendApproved: z.boolean(),
});

const ShareSchema = z.object({
  rawPayload: z.string().max(40000),
  creditExpiryIso: z.string().max(64),
  judgingEndIso: z.string().max(64),
  allowPublicFilenames: z.string().max(2000).optional().default(""),
});

const SubmissionSchema = z.object({
  competitionName: z.string().max(200),
  competitionId: z.string().max(500),
  existingSubmissions: z.string().max(4000),
  existingSubmissionIds: z.string().max(8000),
  maxEntriesPerPerson: z.number().int().min(1).max(100),
  nowIso: z.string().max(64),
  buildWindowStartIso: z.string().max(64),
  deadlineIso: z.string().max(64),
  preKickoffCodeRule: z.enum(["forbidden", "unknown", "allowed"]),
  candidateCommitCountBeforeKickoff: z.number().int().min(0).max(1000000),
  youtubeTitle: z.string().max(300),
  youtubeDescription: z.string().max(8000),
  requiredHashtag: z.string().max(100),
  hashtagAtStart: z.boolean(),
  videoDurationSec: z.number().min(0).max(86400),
  maxVideoSec: z.number().min(0).max(86400),
  freeCreditExpiryIso: z.string().max(64),
  judgingEndIso: z.string().max(64),
  hasLicense: z.boolean(),
});

const ApprovalSchema = z.object({
  workflow: z.enum(["email", "share", "submission"]),
  gateDecision: z.enum(["HOLD", "REVIEW", "CLEAR"]),
  reportInputSha256: z.string().length(64),
  approvedAt: z.string().max(64),
  acknowledgedFindingIds: z.array(z.string().max(120)).max(200),
  appliedAutoFix: z.boolean(),
  reviewerNote: z.string().max(500),
  scopeBoundaryAck: z.boolean(),
  receiptSha256: z.string().length(64),
});

// Intentionally ignores any client-supplied `report` or `gateDecision` fields.
const ExecuteSchema = z.discriminatedUnion("workflow", [
  z.object({ workflow: z.literal("email"), payload: EmailSchema, approval: ApprovalSchema, checkToken: z.string().max(1024).optional() }),
  z.object({ workflow: z.literal("share"), payload: ShareSchema, approval: ApprovalSchema, checkToken: z.string().max(1024).optional() }),
  z.object({ workflow: z.literal("submission"), payload: SubmissionSchema, approval: ApprovalSchema, checkToken: z.string().max(1024).optional() }),
]);

const NO_STORE_HEADERS = { "Cache-Control": "no-store" } as const;

async function readBoundedJson(req: NextRequest): Promise<{ ok: true; data: unknown } | { ok: false; status: number; message: string }> {
  const ct = (req.headers.get("content-type") ?? "").toLowerCase();
  if (ct.split(";")[0].trim() !== "application/json") {
    return { ok: false, status: 415, message: "Content-Type must be application/json." };
  }
  const declaredLen = Number(req.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > MAX_BODY_BYTES) {
    return { ok: false, status: 413, message: `Request body exceeds ${MAX_BODY_BYTES} bytes.` };
  }
  let text = "";
  try {
    if (req.body) {
      const reader = req.body.getReader();
      const decoder = new TextDecoder("utf-8", { fatal: true });
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_BODY_BYTES) {
          await reader.cancel();
          return { ok: false, status: 413, message: `Request body exceeds ${MAX_BODY_BYTES} bytes.` };
        }
        text += decoder.decode(value, { stream: true });
      }
      text += decoder.decode();
    } else {
      text = await req.text();
      if (Buffer.byteLength(text, "utf8") > MAX_BODY_BYTES) {
        return { ok: false, status: 413, message: `Request body exceeds ${MAX_BODY_BYTES} bytes.` };
      }
    }
  } catch {
    return { ok: false, status: 400, message: "Failed to read valid UTF-8 request body." };
  }
  try {
    return { ok: true, data: JSON.parse(text) };
  } catch {
    return { ok: false, status: 400, message: "Invalid JSON body." };
  }
}

export async function POST(req: NextRequest) {
  try {
    const ip = clientIp(req);
    const rl = allowGuardian(`guardian-exec:${ip}`);
    if (!rl.allowed) {
      const msg = `Too many execution checks from this IP. Try again in ${rl.retryAfterSec}s.`;
      return NextResponse.json(
        { ok: false, executed: false, code: "ERR_RATE_LIMITED", retryAfterSec: rl.retryAfterSec, error: msg, message: msg },
        { status: 429, headers: { ...NO_STORE_HEADERS, "Retry-After": String(rl.retryAfterSec) } },
      );
    }

    const raw = await readBoundedJson(req);
    if (!raw.ok) {
      return NextResponse.json({ ok: false, executed: false, error: raw.message, message: raw.message }, { status: raw.status, headers: NO_STORE_HEADERS });
    }

    const parsed = ExecuteSchema.safeParse(raw.data);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0]?.message ?? "Invalid execute payload";
      return NextResponse.json(
        { ok: false, executed: false, error: firstIssue, message: firstIssue, issues: parsed.error.issues.slice(0, 5) },
        { status: 400, headers: NO_STORE_HEADERS },
      );
    }

    const reqObj =
      parsed.data.workflow === "email"
        ? { workflow: "email" as const, payload: parsed.data.payload }
        : parsed.data.workflow === "share"
          ? { workflow: "share" as const, payload: parsed.data.payload }
          : { workflow: "submission" as const, payload: parsed.data.payload };

    const serverNowMs = Date.now();
    const serverNowIso = new Date(serverNowMs).toISOString();
    let outcome;
    if (reqObj.workflow === "email") {
      // Reuse server-signed checkToken verdict when unchanged within 10m (0 duplicate Bedrock calls),
      // always running the fast deterministic gate so HOLD can NEVER be bypassed.
      const freshInputSha256 = sha256Hex(canonicalStringify(normalizeEmailInput(reqObj.payload)));
      const detReport = evaluateEmailGate(reqObj.payload, serverNowIso);
      const tokPeek = verifyServerCheckToken(parsed.data.checkToken, "email", freshInputSha256, serverNowMs);
      let freshReport: GuardianReport;
      if (
        detReport.gateDecision !== "HOLD" &&
        tokPeek.ok &&
        serverNowMs - tokPeek.payload.iat <= EMAIL_CACHE_TTL_MS &&
        tokPeek.payload.d &&
        tokPeek.payload.es
      ) {
        const es = tokPeek.payload.es;
        freshReport = {
          ...detReport,
          gateDecision: tokPeek.payload.d,
          findings: es.w.map((id) => ({
            id,
            workflow: "email" as const,
            ruleId: "EMAIL_UNVERIFIED_CLAIMS",
            severity: "warn" as const,
            title: "Item requires review",
            evidence: "",
            explanation: "Carried forward from server-signed checkToken.",
            suggestedFix: "Confirm manually.",
            autoFixable: false,
          })),
        };
      } else {
        freshReport = await evaluateEmailWithVerification(reqObj.payload, { nowIso: serverNowIso, viewerIp: ip });
      }
      const executionMode = "dry-run-local (no external SMTP/Drive/portal call)" as const;
      if (freshReport.gateDecision === "HOLD") {
        outcome = {
          httpStatus: 403,
          result: {
            ok: false,
            executed: false,
            executionMode,
            workflow: "email" as const,
            code: "ERR_HOLD_EXECUTION_BLOCKED",
            message: "Execution is blocked while HOLD-level risks remain. Fix or remove the blocking issues first.",
            expectedInputSha256: parsed.data.approval.reportInputSha256,
            actualInputSha256: freshReport.inputSha256,
          },
        };
      } else {
        const check = verifyApproval(freshReport, parsed.data.approval, { enforceExpiry: true, nowMs: serverNowMs });
        if (!check.ok) {
          const httpStatus = check.code === "ERR_INPUT_MUTATED" ? 409 : 403;
          outcome = {
            httpStatus,
            result: {
              ok: false,
              executed: false,
              executionMode,
              workflow: "email" as const,
              code: check.code,
              message: check.message,
              expectedInputSha256: parsed.data.approval.reportInputSha256,
              actualInputSha256: freshReport.inputSha256,
            },
          };
        } else {
          const tokRes = consumeServerCheckToken(parsed.data.checkToken, "email", freshReport.inputSha256, serverNowMs, freshReport.gateDecision);
          if (!tokRes.ok) {
            const httpStatus = tokRes.code === "ERR_INPUT_MUTATED" ? 409 : tokRes.code === "ERR_TOKEN_STORE_SATURATED" ? 503 : 403;
            outcome = {
              httpStatus,
              result: {
                ok: false,
                executed: false,
                executionMode,
                workflow: "email" as const,
                code: tokRes.code,
                message: tokRes.message,
                expectedInputSha256: parsed.data.approval.reportInputSha256,
                actualInputSha256: freshReport.inputSha256,
              },
            };
          } else {
            const reviewTag = freshReport.gateDecision === "REVIEW" ? "REVIEW (User acknowledged — not independent verification)" : "CLEAR";
            outcome = {
              httpStatus: 200,
              result: {
                ok: true,
                executed: true,
                executionMode,
                workflow: "email" as const,
                message: freshReport.gateDecision === "REVIEW"
                  ? "User-acknowledged REVIEW payload verified in dry-run-local mode (not independent verification)."
                  : "Approval verified against freshly re-evaluated payload. Executed in dry-run-local mode.",
                expectedInputSha256: parsed.data.approval.reportInputSha256,
                actualInputSha256: freshReport.inputSha256,
                receiptSha256: check.receiptSha256,
                executedAt: serverNowIso,
                actionSummary: `Dry-run accepted EMAIL (${reviewTag}) input=${freshReport.inputSha256.slice(0, 12)} receipt=${check.receiptSha256.slice(0, 12)}`,
              },
            };
          }
        }
      }
    } else {
      outcome = executeWithGuard(
        reqObj,
        parsed.data.approval,
        (report, record) => {
          return `Dry-run accepted ${report.workflow.toUpperCase()} (${report.gateDecision}) input=${report.inputSha256.slice(0, 12)} receipt=${record.receiptSha256.slice(0, 12)}`;
        },
        serverNowIso,
        {
          enforceExpiry: true,
          nowMs: serverNowMs,
          verifyToken: (report) =>
            consumeServerCheckToken(parsed.data.checkToken, reqObj.workflow, report.inputSha256, serverNowMs, report.gateDecision),
        },
      );
    }

    return NextResponse.json(outcome.result, { status: outcome.httpStatus, headers: NO_STORE_HEADERS });
  } catch (err) {
    if (err instanceof ServerSecretUnconfiguredError) {
      return NextResponse.json(
        { ok: false, executed: false, code: err.code, error: err.message, message: err.message },
        { status: 503, headers: NO_STORE_HEADERS },
      );
    }
    return NextResponse.json({ ok: false, executed: false, error: "Execution gate error.", message: "Execution gate error." }, { status: 500, headers: NO_STORE_HEADERS });
  }
}
