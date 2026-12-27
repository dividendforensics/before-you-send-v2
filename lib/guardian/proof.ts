// Client-safe Ed25519 proof payload canonicalization, encoding, and WebCrypto verifier.
// ZERO node:crypto imports so this module is safe inside browser bundles.

import { sha256Hex } from "./sha256.ts";

export const PROOF_VERSION = 1 as const;
export const MAX_PROOF_FRAGMENT_BYTES = 4096;
const B64URL_RE = /^[A-Za-z0-9_-]+$/;
const HEX64_RE = /^[0-9a-f]{64}$/;
const HEX32_RE = /^[0-9a-f]{32}$/;

export interface ProofPayloadV1 {
  v: 1;
  kid: string;
  checkedAt: string;
  decision: "CLEAR" | "REVIEW";
  foundCount: number;
  fixedCount: number;
  claimsChecked: number;
  humanChecked: number;
  mode: "rules" | "rules+bedrock";
  salt: string;
  textHash: string;
}

export interface ParsedProof {
  payloadB64: string;
  sigB64Url: string;
  payload: ProofPayloadV1;
}

export type ProofVerifyStatus = "unchanged" | "changed" | "invalid" | "unsupported";

export interface ProofVerifyResult {
  status: ProofVerifyStatus;
  reason: string;
  payload?: ProofPayloadV1;
}

export function utf8ToBase64Url(str: string): string {
  const bytes = new TextEncoder().encode(str);
  let bin = "";
  for (let i = 0; i < bytes.length; i += 1) bin += String.fromCharCode(bytes[i]);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlToBytes(b64u: string): Uint8Array | null {
  if (!b64u || !B64URL_RE.test(b64u)) return null;
  const padded = b64u.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (b64u.length % 4)) % 4);
  try {
    const bin = atob(padded);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

function base64ToBytes(b64: string): Uint8Array | null {
  try {
    const bin = atob(b64.replace(/\s+/g, ""));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i += 1) out[i] = bin.charCodeAt(i);
    return out;
  } catch {
    return null;
  }
}

/**
 * Canonicalizes email text for proof hashing:
 * - Tolerates ONLY line-ending style (CRLF/CR -> LF), repeated spaces/tabs, and curly/straight quotes.
 * - Preserves digits, words, letter case, punctuation, and invisible zero-width/bidi characters strictly
 *   so inserting a hidden character flips the hash to "Changed after the check".
 */
export function canonicalizeEmailForProof(subject: string, body: string): string {
  const normOne = (s: string) =>
    s
      .replace(/\r\n?/g, "\n")
      .replace(/[\u2018\u2019]/g, "'")
      .replace(/[\u201C\u201D]/g, '"')
      .split("\n")
      .map((line) => line.replace(/[ \t]+/g, " ").replace(/^ +| +$/g, ""))
      .join("\n")
      .replace(/^\n+|\n+$/g, "")
      .replace(/\n{3,}/g, "\n\n");
  return `${normOne(subject)}\n---\n${normOne(body)}`;
}

export function computeProofTextHash(salt: string, subject: string, body: string): string {
  return sha256Hex(`${salt}\n${canonicalizeEmailForProof(subject, body)}`);
}

export function isValidProofPayload(raw: unknown): raw is ProofPayloadV1 {
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return false;
  const p = raw as Record<string, unknown>;
  const isNonNegInt = (v: unknown) => typeof v === "number" && Number.isInteger(v) && v >= 0 && v <= 10000;
  return (
    p.v === PROOF_VERSION &&
    typeof p.kid === "string" &&
    p.kid.length >= 1 &&
    p.kid.length <= 64 &&
    typeof p.checkedAt === "string" &&
    p.checkedAt.length >= 10 &&
    p.checkedAt.length <= 64 &&
    Number.isFinite(Date.parse(p.checkedAt)) &&
    (p.decision === "CLEAR" || p.decision === "REVIEW") &&
    isNonNegInt(p.foundCount) &&
    isNonNegInt(p.fixedCount) &&
    isNonNegInt(p.claimsChecked) &&
    isNonNegInt(p.humanChecked) &&
    (p.mode === "rules" || p.mode === "rules+bedrock") &&
    typeof p.salt === "string" &&
    HEX32_RE.test(p.salt) &&
    typeof p.textHash === "string" &&
    HEX64_RE.test(p.textHash)
  );
}

export function encodeProofFragment(payload: ProofPayloadV1, sigB64Url: string): string {
  const payloadB64 = utf8ToBase64Url(JSON.stringify(payload));
  return `v1.${payloadB64}.${sigB64Url}`;
}

export function parseProofFragment(hashOrFragment: string): ParsedProof | null {
  const raw = hashOrFragment.replace(/^#/, "").trim();
  if (!raw || raw.length > MAX_PROOF_FRAGMENT_BYTES) return null;
  const parts = raw.split(".");
  if (parts.length !== 3 || parts[0] !== "v1") return null;
  const [, payloadB64, sigB64Url] = parts;
  if (!payloadB64 || !sigB64Url || !B64URL_RE.test(payloadB64) || !B64URL_RE.test(sigB64Url)) return null;
  const sigBytes = base64UrlToBytes(sigB64Url);
  if (!sigBytes || sigBytes.length !== 64) return null;
  const payloadBytes = base64UrlToBytes(payloadB64);
  if (!payloadBytes) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(payloadBytes));
  } catch {
    return null;
  }
  if (!isValidProofPayload(parsed)) return null;
  return { payloadB64, sigB64Url, payload: parsed };
}

/** Verifies an Ed25519 proof fragment entirely inside the recipient's browser (zero pasted text leaves the browser). */
export async function verifyProofInBrowser(
  hashOrFragment: string,
  subject: string,
  body: string,
  trustedKeys: Record<string, string>,
): Promise<ProofVerifyResult> {
  const parsed = parseProofFragment(hashOrFragment);
  if (!parsed) {
    return { status: "invalid", reason: "Proof link is malformed, incomplete, or exceeds maximum size." };
  }
  const spkiB64 = trustedKeys[parsed.payload.kid];
  if (!spkiB64) {
    return { status: "invalid", reason: `Signing key "${parsed.payload.kid}" is not trusted or has been retired.` };
  }
  const spkiBytes = base64ToBytes(spkiB64);
  const sigBytes = base64UrlToBytes(parsed.sigB64Url);
  if (!spkiBytes || !sigBytes) {
    return { status: "invalid", reason: "Proof signature or public key encoding is invalid." };
  }
  if (typeof globalThis.crypto?.subtle?.importKey !== "function") {
    return { status: "unsupported", reason: "This browser does not support WebCrypto Ed25519 verification.", payload: parsed.payload };
  }

  let cryptoKey: CryptoKey;
  try {
    cryptoKey = await globalThis.crypto.subtle.importKey(
      "spki",
      spkiBytes as BufferSource,
      { name: "Ed25519" },
      false,
      ["verify"],
    );
  } catch {
    return { status: "unsupported", reason: "This browser cannot verify Ed25519 proofs locally.", payload: parsed.payload };
  }

  let sigOk = false;
  try {
    const data = new TextEncoder().encode(parsed.payloadB64);
    sigOk = await globalThis.crypto.subtle.verify({ name: "Ed25519" }, cryptoKey, sigBytes as BufferSource, data);
  } catch {
    return { status: "invalid", reason: "Ed25519 signature verification failed.", payload: parsed.payload };
  }

  if (!sigOk) {
    return { status: "invalid", reason: "Ed25519 signature does not match this proof payload." };
  }

  const expectedHash = computeProofTextHash(parsed.payload.salt, subject, body);
  if (expectedHash !== parsed.payload.textHash) {
    return {
      status: "changed",
      reason: "The email text you pasted differs from the text that was checked.",
      payload: parsed.payload,
    };
  }

  return {
    status: "unchanged",
    reason: "Signature is valid and the pasted text matches the checked draft.",
    payload: parsed.payload,
  };
}
