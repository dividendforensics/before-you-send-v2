// Server-only HMAC-SHA256 execution gate token issuer & verifier.
// Proves ONLY that this server route evaluated `{ workflow, inputSha256 }` and issued a short-lived token.
// Does NOT prove human browser clicks without user login/OAuth, user identity authentication, or a legal digital signature.
// Note: in-memory jti replay map is per-instance; multi-instance strict single-use replay protection requires Redis/DynamoDB.
// Do NOT re-export from lib/guardian/index.ts (keeps node:crypto strictly out of the client bundle).

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { ApprovalErrorCode, GuardianWorkflow } from "./types.ts";

const DEFAULT_TTL_MS = 15 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 2 * 60 * 1000;
const MIN_ENV_SECRET_LEN = 32;
const DOMAIN_PREFIX = "bys-v2:check-token:v1:";
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const MAX_USED_JTI = 10_000;

interface TokenPayload {
  w: GuardianWorkflow;
  h: string;
  jti: string;
  iat: number;
  exp: number;
}

export class ServerSecretUnconfiguredError extends Error {
  readonly code = "ERR_SERVER_SECRET_UNCONFIGURED" as const;
  constructor(message: string) {
    super(message);
    this.name = "ServerSecretUnconfiguredError";
  }
}

const g = globalThis as typeof globalThis & {
  __bysGuardianHmacSecret?: string;
  __bysGuardianUsedJti?: Map<string, number>;
};

function getUsedJtiMap(): Map<string, number> {
  if (!g.__bysGuardianUsedJti) {
    g.__bysGuardianUsedJti = new Map<string, number>();
  }
  return g.__bysGuardianUsedJti;
}

function pruneUsedJti(map: Map<string, number>, nowMs: number) {
  for (const [jti, exp] of map.entries()) {
    if (exp <= nowMs) map.delete(jti);
  }
  if (map.size > MAX_USED_JTI) {
    const oldestKeys = [...map.keys()].slice(0, map.size - MAX_USED_JTI);
    for (const k of oldestKeys) map.delete(k);
  }
}

function getServerSecret(): string {
  const raw = process.env.GUARDIAN_SERVER_SECRET;
  const trimmed = typeof raw === "string" ? raw.trim() : "";

  // If set in ANY environment, reject weak/short secrets fail-closed.
  if (trimmed.length > 0 && trimmed.length < MIN_ENV_SECRET_LEN) {
    throw new ServerSecretUnconfiguredError(
      `GUARDIAN_SERVER_SECRET must be at least ${MIN_ENV_SECRET_LEN} characters.`,
    );
  }
  if (trimmed.length >= MIN_ENV_SECRET_LEN) {
    return trimmed;
  }

  // Production MUST configure an explicit shared secret so multi-instance Lambdas verify consistently.
  if (process.env.NODE_ENV === "production") {
    throw new ServerSecretUnconfiguredError(
      "GUARDIAN_SERVER_SECRET is not configured. Set a 32+ char random value in deployment environment variables.",
    );
  }

  // Development / test ephemeral fallback (non-production only).
  if (!g.__bysGuardianHmacSecret) {
    g.__bysGuardianHmacSecret = randomBytes(32).toString("hex");
  }
  return g.__bysGuardianHmacSecret;
}

function sign(payloadB64: string): string {
  return createHmac("sha256", getServerSecret())
    .update(`${DOMAIN_PREFIX}${payloadB64}`, "utf8")
    .digest("base64url");
}

/** Issues a short-lived server-signed HMAC token bound to `{ workflow, inputSha256, jti }`. */
export function issueServerCheckToken(
  workflow: GuardianWorkflow,
  inputSha256: string,
  nowMs: number = Date.now(),
  ttlMs: number = DEFAULT_TTL_MS,
): string {
  const payload: TokenPayload = {
    w: workflow,
    h: inputSha256,
    jti: randomBytes(16).toString("base64url"),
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
        | "ERR_INVALID_SERVER_TOKEN"
        | "ERR_APPROVAL_EXPIRED"
        | "ERR_INPUT_MUTATED"
        | "ERR_WORKFLOW_MISMATCH"
        | "ERR_TOKEN_REPLAYED"
      >;
      message: string;
    };

/** Verifies HMAC signature (timing-safe), TTL expiry, workflow match, and inputSha256 binding (without consuming jti). */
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
  if (parts.length !== 2 || !parts[0] || !parts[1] || !B64URL_RE.test(parts[0]) || !B64URL_RE.test(parts[1])) {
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
    !HEX64_RE.test(parsed.h) ||
    typeof parsed.jti !== "string" ||
    parsed.jti.length < 16 ||
    typeof parsed.iat !== "number" ||
    !Number.isFinite(parsed.iat) ||
    typeof parsed.exp !== "number" ||
    !Number.isFinite(parsed.exp)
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

/** Verifies AND atomically marks the token's jti as consumed (single-use per server instance). */
export function consumeServerCheckToken(
  token: string | undefined,
  workflow: GuardianWorkflow,
  inputSha256: string,
  nowMs: number = Date.now(),
): ServerTokenVerifyResult {
  const res = verifyServerCheckToken(token, workflow, inputSha256, nowMs);
  if (!res.ok) return res;
  const used = getUsedJtiMap();
  pruneUsedJti(used, nowMs);
  if (used.has(res.payload.jti)) {
    return {
      ok: false,
      code: "ERR_TOKEN_REPLAYED",
      message: "Server checkToken has already been consumed. Re-run the safety check to issue a fresh single-use token.",
    };
  }
  used.set(res.payload.jti, res.payload.exp);
  return res;
}
