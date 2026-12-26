import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import {
  evaluateEmailGate,
  evaluateShareGate,
  evaluateSubmissionGate,
} from "@/lib/guardian/index.ts";
import { issueServerCheckToken } from "@/lib/guardian/serverToken.ts";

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

export async function POST(req: NextRequest) {
  let body: unknown;
  try {
    body = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON body" }, { status: 400 });
  }

  const parsed = RequestSchema.safeParse(body);
  if (!parsed.success) {
    return NextResponse.json(
      { error: "Invalid request payload", issues: parsed.error.issues.slice(0, 5) },
      { status: 400 },
    );
  }

  try {
    const { workflow, payload } = parsed.data;
    const report =
      workflow === "email"
        ? evaluateEmailGate(payload)
        : workflow === "share"
          ? evaluateShareGate(payload)
          : evaluateSubmissionGate(payload);
    const checkToken = issueServerCheckToken(workflow, report.inputSha256);
    return NextResponse.json({ ...report, checkToken }, { status: 200 });
  } catch (err) {
    const msg = err instanceof Error ? err.message : "Evaluation error";
    return NextResponse.json({ error: msg }, { status: 500 });
  }
}
