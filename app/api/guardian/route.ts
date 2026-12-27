import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  evaluateShareGate,
  evaluateSubmissionGate,
} from "@/lib/guardian/index.ts";
import { evaluateEmailWithVerification } from "@/lib/guardian/emailServerCheck.ts";
import { issueServerCheckToken, ServerSecretUnconfiguredError } from "@/lib/guardian/serverToken.ts";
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

const RequestSchema = z.discriminatedUnion("workflow", [
  z.object({ workflow: z.literal("email"), payload: EmailSchema }),
  z.object({ workflow: z.literal("share"), payload: ShareSchema }),
  z.object({ workflow: z.literal("submission"), payload: SubmissionSchema }),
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
    const rl = allowGuardian(`guardian:${ip}`);
    if (!rl.allowed) {
      const msg = `Too many safety checks from this IP. Try again in ${rl.retryAfterSec}s.`;
      return NextResponse.json(
        { error: msg, message: msg, code: "ERR_RATE_LIMITED", retryAfterSec: rl.retryAfterSec },
        { status: 429, headers: { ...NO_STORE_HEADERS, "Retry-After": String(rl.retryAfterSec) } },
      );
    }

    const raw = await readBoundedJson(req);
    if (!raw.ok) {
      return NextResponse.json({ error: raw.message, message: raw.message }, { status: raw.status, headers: NO_STORE_HEADERS });
    }

    const parsed = RequestSchema.safeParse(raw.data);
    if (!parsed.success) {
      const firstIssue = parsed.error.issues[0]?.message ?? "Invalid request payload";
      return NextResponse.json(
        { error: firstIssue, message: firstIssue, issues: parsed.error.issues.slice(0, 5) },
        { status: 400, headers: NO_STORE_HEADERS },
      );
    }

    const { workflow, payload } = parsed.data;
    const serverNowIso = new Date().toISOString();
    const report =
      workflow === "email"
        ? await evaluateEmailWithVerification(payload, { nowIso: serverNowIso, viewerIp: ip })
        : workflow === "share"
          ? evaluateShareGate(payload, serverNowIso)
          : evaluateSubmissionGate(payload, serverNowIso);
    const checkToken = issueServerCheckToken(workflow, report.inputSha256, Date.now(), undefined, report.gateDecision);
    return NextResponse.json({ ...report, checkToken }, { status: 200, headers: NO_STORE_HEADERS });
  } catch (err) {
    if (err instanceof ServerSecretUnconfiguredError) {
      return NextResponse.json(
        { error: err.message, message: err.message, code: err.code },
        { status: 503, headers: NO_STORE_HEADERS },
      );
    }
    const msg = err instanceof Error ? err.message : "Evaluation error";
    return NextResponse.json({ error: msg, message: msg }, { status: 500, headers: NO_STORE_HEADERS });
  }
}
