// Server-only HMAC-SHA256 execution gate token issuer & verifier.
// Detects missing, forged, expired, or cross-workflow/mutated direct calls to /api/guardian/execute.
// Note: tamper/gate verification only — not user identity authentication or a legal digital signature.
// Do NOT re-export from lib/guardian/index.ts (keeps node:crypto strictly out of the client bundle).

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { ApprovalErrorCode, GuardianWorkflow } from "./types.ts";

const DEFAULT_TTL_MS = 15 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 2 * 60 * 1000;

interface TokenPayload {
  w: GuardianWorkflow;
  h: string;
  iat: number;
  exp: number;
}

const g = globalThis as typeof globalThis & { __bysGuardianHmacSecret?: string };

function getServerSecret(): string {
  const envSecret = process.env.GUARDIAN_SERVER_SECRET;
  if (typeof envSecret === "string" && envSecret.trim().length >= 16) {
    return envSecret.trim();
  }
  if (!g.__bysGuardianHmacSecret) {
    g.__bysGuardianHmacSecret = randomBytes(32).toString("hex");
  }
  return g.__bysGuardianHmacSecret;
}

function sign(payloadB64: string): string {
  return createHmac("sha256", getServerSecret()).update(payloadB64, "utf8").digest("base64url");
}

/** Issues a short-lived server-signed HMAC token bound to `{ workflow, inputSha256 }`. */
export function issueServerCheckToken(
  workflow: GuardianWorkflow,
  inputSha256: string,
  nowMs: number = Date.now(),
  ttlMs: number = DEFAULT_TTL_MS,
): string {
  const payload: TokenPayload = {
    w: workflow,
    h: inputSha256,
    iat: nowMs,
    exp: nowMs + ttlMs,
  };
  const payloadB64 = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const sigB64 = sign(payloadB64);
  return `${payloadB64}.${sigB64}`;
}

export type ServerTokenVerifyResult =
  | { ok: true; payload: TokenPayload }
  | {
      ok: false;
      code: Extract<
        ApprovalErrorCode,
        "ERR_INVALID_SERVER_TOKEN" | "ERR_APPROVAL_EXPIRED" | "ERR_INPUT_MUTATED" | "ERR_WORKFLOW_MISMATCH"
      >;
      message: string;
    };

/** Verifies HMAC signature (timing-safe), TTL expiry, workflow match, and inputSha256 binding. */
export function verifyServerCheckToken(
  token: string | undefined,
  workflow: GuardianWorkflow,
  inputSha256: string,
  nowMs: number = Date.now(),
): ServerTokenVerifyResult {
  if (typeof token !== "string" || !token.includes(".")) {
    return {
      ok: false,
      code: "ERR_INVALID_SERVER_TOKEN",
      message: "Missing server-issued checkToken. Run /api/guardian safety check before executing.",
    };
  }
  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return {
      ok: false,
      code: "ERR_INVALID_SERVER_TOKEN",
      message: "Malformed server checkToken format.",
    };
  }

  const [payloadB64, providedSig] = parts;
  const expectedSig = sign(payloadB64);
  const a = Buffer.from(providedSig, "utf8");
  const b = Buffer.from(expectedSig, "utf8");
  if (a.length !== b.length || !timingSafeEqual(a, b)) {
    return {
      ok: false,
      code: "ERR_INVALID_SERVER_TOKEN",
      message: "Server checkToken HMAC verification failed.",
    };
  }

  let parsed: TokenPayload;
  try {
    parsed = JSON.parse(Buffer.from(payloadB64, "base64url").toString("utf8")) as TokenPayload;
  } catch {
    return {
      ok: false,
      code: "ERR_INVALID_SERVER_TOKEN",
      message: "Server checkToken payload could not be decoded.",
    };
  }

  if (
    !parsed ||
    (parsed.w !== "email" && parsed.w !== "share" && parsed.w !== "submission") ||
    typeof parsed.h !== "string" ||
    parsed.h.length !== 64 ||
    typeof parsed.iat !== "number" ||
    typeof parsed.exp !== "number"
  ) {
    return {
      ok: false,
      code: "ERR_INVALID_SERVER_TOKEN",
      message: "Server checkToken payload is incomplete.",
    };
  }

  if (nowMs > parsed.exp || parsed.iat > nowMs + MAX_FUTURE_SKEW_MS) {
    return {
      ok: false,
      code: "ERR_APPROVAL_EXPIRED",
      message: "Server checkToken expired (15-minute TTL). Re-run the safety check to obtain a fresh token.",
    };
  }

  if (parsed.w !== workflow) {
    return {
      ok: false,
      code: "ERR_WORKFLOW_MISMATCH",
      message: `Server checkToken workflow (${parsed.w}) does not match target workflow (${workflow}).`,
    };
  }

  if (parsed.h !== inputSha256) {
    return {
      ok: false,
      code: "ERR_INPUT_MUTATED",
      message: "Server checkToken input hash does not match the freshly evaluated payload.",
    };
  }

  return { ok: true, payload: parsed };
}
