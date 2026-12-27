import { NextRequest, NextResponse } from "next/server";
import { z } from "zod";
import { canonicalStringify, evaluateEmailGate, normalizeEmailInput, sha256Hex, verifyApproval } from "@/lib/guardian/index.ts";
import { evaluateEmailWithVerification } from "@/lib/guardian/emailServerCheck.ts";
import {
  computeProofTextHashV2,
  PROOF_POLICY_VERSION,
  PROOF_SCOPE,
} from "@/lib/guardian/proof.ts";
import {
  getProofPublicKeys,
  mintProofSalt,
  ProofKeyUnconfiguredError,
  signProofWithKey,
} from "@/lib/guardian/proofServer.ts";
import {
  consumeServerCheckToken,
  EMAIL_CACHE_TTL_MS,
  ServerSecretUnconfiguredError,
  verifyServerCheckToken,
} from "@/lib/guardian/serverToken.ts";
import type { GuardianReport } from "@/lib/guardian/types.ts";
import { allowGuardian, clientIp } from "@/lib/rate-limit.ts";

const MAX_BODY_BYTES = 128 * 1024;
const NO_STORE_HEADERS = { "Cache-Control": "no-store" } as const;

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

const ApprovalSchema = z.object({
  workflow: z.literal("email"),
  gateDecision: z.enum(["HOLD", "REVIEW", "CLEAR"]),
  reportInputSha256: z.string().length(64),
  approvedAt: z.string().max(64),
  acknowledgedFindingIds: z.array(z.string().max(120)).max(200),
  appliedAutoFix: z.boolean(),
  reviewerNote: z.string().max(500),
  scopeBoundaryAck: z.boolean(),
  receiptSha256: z.string().length(64),
});

// Intentionally ignores any client-supplied foundCount / fixedCount so forged counts can NEVER be signed.
const SignSchema = z.object({
  workflow: z.literal("email"),
  payload: EmailSchema,
  approval: ApprovalSchema,
  checkToken: z.string().max(1024),
  humanCheckedIds: z.array(z.string().max(120)).max(100).optional().default([]),
});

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
    const rl = allowGuardian(`proof-sign:${ip}`);
    if (!rl.allowed) {
      return NextResponse.json(
        { ok: false, code: "ERR_RATE_LIMITED", retryAfterSec: rl.retryAfterSec, message: `Too many requests. Try again in ${rl.retryAfterSec}s.` },
        { status: 429, headers: { ...NO_STORE_HEADERS, "Retry-After": String(rl.retryAfterSec) } },
      );
    }

    const keyStatus = getProofPublicKeys();
    if (!keyStatus.enabled || !keyStatus.activeKid) {
      return NextResponse.json(
        {
          ok: false,
          disabled: true,
          code: "ERR_PROOF_KEY_UNCONFIGURED",
          message: "Proof links are turned off because GUARDIAN_PROOF_PRIVATE_KEY is not configured.",
        },
        { status: 503, headers: NO_STORE_HEADERS },
      );
    }

    const raw = await readBoundedJson(req);
    if (!raw.ok) {
      return NextResponse.json({ ok: false, message: raw.message }, { status: raw.status, headers: NO_STORE_HEADERS });
    }

    const parsed = SignSchema.safeParse(raw.data);
    if (!parsed.success) {
      return NextResponse.json(
        { ok: false, message: parsed.error.issues[0]?.message ?? "Invalid proof sign payload." },
        { status: 400, headers: NO_STORE_HEADERS },
      );
    }

    const serverNowMs = Date.now();
    const serverNowIso = new Date(serverNowMs).toISOString();
    const { payload, approval, checkToken, humanCheckedIds } = parsed.data;

    // 1) Reuse server-signed checkToken verdict when unchanged within 10m (0 duplicate Bedrock calls),
    //    always re-running the fast deterministic gate so HOLD can NEVER be bypassed.
    const freshInputSha256 = sha256Hex(canonicalStringify(normalizeEmailInput(payload)));
    const detReport = evaluateEmailGate(payload, serverNowIso);
    const tokPeek = verifyServerCheckToken(checkToken, "email", freshInputSha256, serverNowMs);
    let freshReport: GuardianReport;
    if (
      detReport.gateDecision !== "HOLD" &&
      tokPeek.ok &&
      serverNowMs - tokPeek.payload.iat <= EMAIL_CACHE_TTL_MS &&
      tokPeek.payload.d &&
      tokPeek.payload.es
    ) {
      const es = tokPeek.payload.es;
      const warnFindings = es.w.map((id) => ({
        id,
        workflow: "email" as const,
        ruleId: "EMAIL_UNVERIFIED_CLAIMS",
        severity: "warn" as const,
        title: "Item requires review",
        evidence: "",
        explanation: "Carried forward from server-signed checkToken.",
        suggestedFix: "Confirm manually.",
        autoFixable: false,
      }));
      freshReport = {
        ...detReport,
        gateDecision: tokPeek.payload.d,
        findings: warnFindings,
        factCheck: {
          mode: es.m,
          totalClaims: es.ct,
          checkedClaims: es.cc,
          supportedCount: Math.max(0, es.cc - es.cu),
          contradictedCount: 0,
          unverifiedCount: es.cu,
          disagreementCount: 0,
          failedCount: 0,
          skippedCount: 0,
          limited: "",
          aiFailed: false,
          uncheckedCount: es.cu,
          bedrockCalls: 0,
          cachedFromToken: true,
          claims: [],
        },
      };
    } else {
      freshReport = await evaluateEmailWithVerification(payload, { nowIso: serverNowIso, viewerIp: ip });
    }

    // 2) Refuse proof signing for HOLD drafts (zero signatures issued).
    if (freshReport.gateDecision === "HOLD") {
      return NextResponse.json(
        {
          ok: false,
          code: "ERR_PROOF_HOLD_BLOCKED",
          message: "Proof links cannot be created while blocking risks remain (HOLD). Fix or remove the blocking issues first.",
        },
        { status: 403, headers: NO_STORE_HEADERS },
      );
    }

    // 3) For REVIEW ("Needs your eyes"), require explicit human confirmation of every warning/unverified item.
    const warnIds = freshReport.findings.filter((f) => f.severity === "warn").map((f) => f.id);
    const humanSet = new Set(humanCheckedIds);
    const unconfirmed = warnIds.filter((id) => !humanSet.has(id));
    if (freshReport.gateDecision === "REVIEW" && unconfirmed.length > 0) {
      return NextResponse.json(
        {
          ok: false,
          code: "ERR_UNCONFIRMED_REVIEW",
          message: "Confirm every item marked Needs your eyes before creating a proof link.",
        },
        { status: 403, headers: NO_STORE_HEADERS },
      );
    }

    // 4) Verify approval record integrity & exact inputSha256 + gateDecision binding.
    const appCheck = verifyApproval(freshReport, approval, { enforceExpiry: true, nowMs: serverNowMs });
    if (!appCheck.ok) {
      return NextResponse.json(
        { ok: false, code: appCheck.code, message: appCheck.message },
        { status: appCheck.code === "ERR_INPUT_MUTATED" ? 409 : 403, headers: NO_STORE_HEADERS },
      );
    }

    // 5) Verify & consume single-use server HMAC checkToken bound to fresh gateDecision.
    const tokRes = consumeServerCheckToken(checkToken, "email", freshReport.inputSha256, serverNowMs, freshReport.gateDecision);
    if (!tokRes.ok) {
      return NextResponse.json(
        { ok: false, code: tokRes.code, message: tokRes.message },
        { status: tokRes.code === "ERR_INPUT_MUTATED" ? 409 : tokRes.code === "ERR_TOKEN_STORE_SATURATED" ? 503 : 403, headers: NO_STORE_HEADERS },
      );
    }

    // 6) Sign ONLY server-computed minimal hash + metadata (NEVER body, addresses, filenames, secrets, or client foundCount/fixedCount).
    const salt = mintProofSalt();
    const claimsTotal = freshReport.factCheck?.totalClaims ?? 0;
    const claimsChecked = freshReport.factCheck?.checkedClaims ?? 0;
    const claimsUnchecked =
      (freshReport.factCheck?.unverifiedCount ?? 0) +
      (freshReport.factCheck?.failedCount ?? 0) +
      (freshReport.factCheck?.skippedCount ?? 0);
    const proofPayload = {
      v: 2 as const,
      kid: keyStatus.activeKid,
      checkedAt: serverNowIso,
      decision: freshReport.gateDecision,
      claimsChecked,
      claimsTotal,
      claimsUnchecked,
      userAcknowledgedCount: freshReport.gateDecision === "REVIEW" ? warnIds.length : 0,
      mode: freshReport.factCheck?.mode ?? "rules",
      scope: PROOF_SCOPE,
      policyVersion: PROOF_POLICY_VERSION,
      salt,
      textHash: computeProofTextHashV2(salt, payload.subject, payload.body),
    };

    const signed = signProofWithKey(proofPayload);
    return NextResponse.json(
      {
        ok: true,
        proofPath: `/proof#${signed.fragment}`,
        fragment: signed.fragment,
        kid: signed.kid,
        payload: { ...proofPayload, kid: signed.kid },
      },
      { status: 200, headers: NO_STORE_HEADERS },
    );
  } catch (err) {
    if (err instanceof ServerSecretUnconfiguredError || err instanceof ProofKeyUnconfiguredError) {
      return NextResponse.json({ ok: false, code: err.code, message: err.message }, { status: 503, headers: NO_STORE_HEADERS });
    }
    return NextResponse.json({ ok: false, message: "Internal proof signing error." }, { status: 500, headers: NO_STORE_HEADERS });
  }
}
