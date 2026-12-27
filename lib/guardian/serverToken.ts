// Server-only HMAC-SHA256 execution gate token issuer & verifier.
// Proves ONLY that this server route evaluated `{ workflow, inputSha256 }` and issued a short-lived token.
// Does NOT prove human browser clicks without user login/OAuth, user identity authentication, or a legal digital signature.
// Note: in-memory jti replay map is per-instance; multi-instance strict single-use replay protection requires Redis/DynamoDB.
// Do NOT re-export from lib/guardian/index.ts (keeps node:crypto strictly out of the client bundle).

import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { ApprovalErrorCode, GateDecision, GuardianWorkflow } from "./types.ts";

const DEFAULT_TTL_MS = 15 * 60 * 1000;
const MAX_TTL_MS = 60 * 60 * 1000;
const MAX_FUTURE_SKEW_MS = 2 * 60 * 1000;
const MIN_ENV_SECRET_LEN = 32;
const DOMAIN_PREFIX = "bys-v2:check-token:v1:";
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const DEFAULT_MAX_USED_JTI = 10_000;
const MAX_CACHED_REPORTS = 256;
export const EMAIL_CACHE_TTL_MS = 10 * 60 * 1000;

export interface SignedEmailSummary {
  m: "rules" | "rules+bedrock" | "partial";
  ct: number; // totalClaims
  cc: number; // checkedClaims
  cu: number; // uncheckedCount
  w: string[]; // warning finding IDs requiring human confirmation on REVIEW
}

function maxUsedJti(): number {
  const n = Number(process.env.GUARDIAN_MAX_USED_JTI);
  if (!Number.isFinite(n) || n < 1) return DEFAULT_MAX_USED_JTI;
  return Math.min(100_000, Math.floor(n));
}

interface TokenPayload {
  w: GuardianWorkflow;
  h: string;
  d?: GateDecision;
  es?: SignedEmailSummary;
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
  __bysGuardianEmailCache?: Map<string, { expiresAt: number; report: unknown }>;
};

function getEmailCacheMap(): Map<string, { expiresAt: number; report: unknown }> {
  if (!g.__bysGuardianEmailCache) {
    g.__bysGuardianEmailCache = new Map();
  }
  return g.__bysGuardianEmailCache;
}

export function getCachedEmailReport<T>(cacheKey: string, nowMs: number = Date.now()): T | null {
  const map = getEmailCacheMap();
  const entry = map.get(cacheKey);
  if (!entry) return null;
  if (entry.expiresAt <= nowMs) {
    map.delete(cacheKey);
    return null;
  }
  return entry.report as T;
}

export function setCachedEmailReport<T>(cacheKey: string, report: T, nowMs: number = Date.now()): void {
  const map = getEmailCacheMap();
  for (const [k, v] of map.entries()) {
    if (v.expiresAt <= nowMs) map.delete(k);
  }
  while (map.size >= MAX_CACHED_REPORTS) {
    const oldestKey = map.keys().next().value;
    if (oldestKey === undefined) break;
    map.delete(oldestKey);
  }
  map.set(cacheKey, { expiresAt: nowMs + EMAIL_CACHE_TTL_MS, report });
}

export function _resetEmailReportCacheForTests(): void {
  getEmailCacheMap().clear();
}

function getUsedJtiMap(): Map<string, number> {
  if (!g.__bysGuardianUsedJti) {
    g.__bysGuardianUsedJti = new Map<string, number>();
  }
  return g.__bysGuardianUsedJti;
}

/** Removes ONLY expired jti records; never evicts unexpired consumed tokens. */
function pruneUsedJti(map: Map<string, number>, nowMs: number) {
  for (const [jti, exp] of map.entries()) {
    if (exp <= nowMs) map.delete(jti);
  }
}

export function _resetUsedJtiForTests(): void {
  getUsedJtiMap().clear();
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
  gateDecision?: GateDecision,
  emailSummary?: SignedEmailSummary,
): string {
  if (!Number.isFinite(nowMs) || !Number.isFinite(ttlMs) || ttlMs <= 0 || ttlMs > MAX_TTL_MS) {
    throw new RangeError("Invalid server checkToken timestamp or TTL.");
  }
  const payload: TokenPayload = {
    w: workflow,
    h: inputSha256,
    ...(gateDecision !== undefined ? { d: gateDecision } : {}),
    ...(emailSummary !== undefined ? { es: emailSummary } : {}),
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
        | "ERR_APPROVAL_TAMPERED"
        | "ERR_TOKEN_REPLAYED"
        | "ERR_TOKEN_STORE_SATURATED"
      >;
      message: string;
    };

/** Verifies HMAC signature (timing-safe), TTL expiry, workflow match, and inputSha256 binding (without consuming jti). */
export function verifyServerCheckToken(
  token: string | undefined,
  workflow: GuardianWorkflow,
  inputSha256: string,
  nowMs: number = Date.now(),
  expectedGateDecision?: GateDecision,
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
    !Number.isFinite(parsed.exp) ||
    (parsed.d !== undefined && parsed.d !== "HOLD" && parsed.d !== "REVIEW" && parsed.d !== "CLEAR")
  ) {
    return {
      ok: false,
      code: "ERR_INVALID_SERVER_TOKEN",
      message: "Server checkToken payload is incomplete.",
    };
  }

  if (
    !Number.isFinite(nowMs) ||
    parsed.exp <= parsed.iat ||
    parsed.exp - parsed.iat > MAX_TTL_MS ||
    nowMs >= parsed.exp ||
    parsed.iat > nowMs + MAX_FUTURE_SKEW_MS
  ) {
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

  if (expectedGateDecision !== undefined && parsed.d !== expectedGateDecision) {
    return {
      ok: false,
      code: "ERR_APPROVAL_TAMPERED",
      message: `Server checkToken gateDecision (${parsed.d ?? "missing"}) does not match fresh gateDecision (${expectedGateDecision}). Re-run the safety check.`,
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
  expectedGateDecision?: GateDecision,
): ServerTokenVerifyResult {
  const res = verifyServerCheckToken(token, workflow, inputSha256, nowMs, expectedGateDecision);
  if (!res.ok) return res;
  const used = getUsedJtiMap();
  pruneUsedJti(used, nowMs);
  if (used.has(res.payload.jti)) {
    return {
      ok: false,
      code: "ERR_TOKEN_REPLAYED",
      message: "Server checkToken has already been consumed. Re-run the safety check to issue a fresh single-use token (per server instance).",
    };
  }
  if (used.size >= maxUsedJti()) {
    return {
      ok: false,
      code: "ERR_TOKEN_STORE_SATURATED",
      message: "Per-instance token replay store is at capacity; retry shortly after active tokens expire.",
    };
  }
  used.set(res.payload.jti, res.payload.exp);
  return res;
}
