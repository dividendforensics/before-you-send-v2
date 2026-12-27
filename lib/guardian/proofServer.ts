// Server-only Ed25519 proof signing & Node verification helpers.
// Production fails closed when GUARDIAN_PROOF_PRIVATE_KEY is unset (no silent ephemeral keys in production).
// Do NOT re-export from lib/guardian/index.ts.

import {
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomBytes,
  sign,
  verify,
  type KeyObject,
} from "node:crypto";
import {
  computeProofTextHash,
  computeProofTextHashV2,
  encodeProofFragment,
  parseProofFragment,
  utf8ToBase64Url,
  type AnyProofPayload,
  type ProofVerifyResult,
} from "./proof.ts";

export class ProofKeyUnconfiguredError extends Error {
  readonly code = "ERR_PROOF_KEY_UNCONFIGURED" as const;
  constructor(message: string) {
    super(message);
    this.name = "ProofKeyUnconfiguredError";
  }
}

interface LoadedKeyState {
  enabled: boolean;
  activeKid: string | null;
  privateKey: KeyObject | null;
  keys: Record<string, string>;
}

const g = globalThis as typeof globalThis & {
  __bysDevEd25519?: { kid: string; privateKey: KeyObject; publicSpkiB64: string };
};

function parsePrivateKeyFromEnv(raw: string): KeyObject | null {
  const trimmed = raw.trim();
  if (!trimmed) return null;
  try {
    // Support literal "\n" escaped PEM strings from hosting env consoles.
    if (trimmed.includes("BEGIN PRIVATE KEY")) {
      return createPrivateKey(trimmed.replace(/\\n/g, "\n"));
    }
    const der = Buffer.from(trimmed.replace(/-/g, "+").replace(/_/g, "/"), "base64");
    return createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  } catch {
    return null;
  }
}

function loadActiveKeyState(): LoadedKeyState {
  const extraKeys: Record<string, string> = {};
  const extraRaw = process.env.GUARDIAN_PROOF_PUBLIC_KEYS_JSON;
  if (extraRaw && extraRaw.trim()) {
    try {
      const parsed = JSON.parse(extraRaw) as Record<string, unknown>;
      if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
        for (const [k, v] of Object.entries(parsed)) {
          if (typeof v === "string" && v.trim()) extraKeys[k] = v.trim();
        }
      }
    } catch {
      // Ignore malformed optional extra key JSON; never fall back to unsafe key.
    }
  }

  const rawPriv = process.env.GUARDIAN_PROOF_PRIVATE_KEY ?? "";
  if (rawPriv.trim()) {
    const privateKey = parsePrivateKeyFromEnv(rawPriv);
    if (!privateKey || privateKey.asymmetricKeyType !== "ed25519") {
      return { enabled: false, activeKid: null, privateKey: null, keys: extraKeys };
    }
    const activeKid = (process.env.GUARDIAN_PROOF_KEY_ID ?? "").trim() || "bys-k1";
    const publicSpkiB64 = createPublicKey(privateKey).export({ type: "spki", format: "der" }).toString("base64");
    return {
      enabled: true,
      activeKid,
      privateKey,
      keys: { ...extraKeys, [activeKid]: publicSpkiB64 },
    };
  }

  // Production MUST configure an explicit Ed25519 private key (fail closed).
  if (process.env.NODE_ENV === "production") {
    return { enabled: false, activeKid: null, privateKey: null, keys: extraKeys };
  }

  // Non-production dev/test fallback key (clearly labeled kid).
  if (!g.__bysDevEd25519) {
    const pair = generateKeyPairSync("ed25519");
    g.__bysDevEd25519 = {
      kid: "bys-dev-ephemeral",
      privateKey: pair.privateKey,
      publicSpkiB64: pair.publicKey.export({ type: "spki", format: "der" }).toString("base64"),
    };
  }
  return {
    enabled: true,
    activeKid: g.__bysDevEd25519.kid,
    privateKey: g.__bysDevEd25519.privateKey,
    keys: { ...extraKeys, [g.__bysDevEd25519.kid]: g.__bysDevEd25519.publicSpkiB64 },
  };
}

export function getProofPublicKeys(): { enabled: boolean; activeKid: string | null; keys: Record<string, string> } {
  const st = loadActiveKeyState();
  return { enabled: st.enabled, activeKid: st.activeKid, keys: st.keys };
}

export function mintProofSalt(): string {
  return randomBytes(16).toString("hex");
}

export function signProofWithKey(
  payload: AnyProofPayload,
  explicitPrivateKey?: KeyObject,
): { fragment: string; payloadB64: string; sigB64Url: string; kid: string } {
  let priv = explicitPrivateKey ?? null;
  let kid = payload.kid;
  if (!priv) {
    const st = loadActiveKeyState();
    if (!st.enabled || !st.privateKey || !st.activeKid) {
      throw new ProofKeyUnconfiguredError(
        "Proof links are disabled because GUARDIAN_PROOF_PRIVATE_KEY is not configured.",
      );
    }
    priv = st.privateKey;
    kid = st.activeKid;
  }
  const finalPayload: AnyProofPayload = { ...payload, kid };
  const payloadB64 = utf8ToBase64Url(JSON.stringify(finalPayload));
  const sigBuf = sign(null, Buffer.from(payloadB64, "utf8"), priv);
  const sigB64Url = sigBuf.toString("base64url");
  return {
    fragment: encodeProofFragment(finalPayload, sigB64Url),
    payloadB64,
    sigB64Url,
    kid,
  };
}

export function verifyProofNode(
  hashOrFragment: string,
  subject: string,
  body: string,
  trustedKeys: Record<string, string>,
): ProofVerifyResult {
  const parsed = parseProofFragment(hashOrFragment);
  if (!parsed) {
    return { status: "invalid", reason: "Proof link is malformed, incomplete, or exceeds maximum size." };
  }
  const spkiB64 = trustedKeys[parsed.payload.kid];
  if (!spkiB64) {
    return { status: "invalid", reason: `Signing key "${parsed.payload.kid}" is not trusted.` };
  }
  let sigOk = false;
  try {
    const pubKey = createPublicKey({
      key: Buffer.from(spkiB64, "base64"),
      format: "der",
      type: "spki",
    });
    const sigBuf = Buffer.from(parsed.sigB64Url, "base64url");
    sigOk = verify(null, Buffer.from(parsed.payloadB64, "utf8"), pubKey, sigBuf);
  } catch {
    return { status: "invalid", reason: "Ed25519 signature verification failed." };
  }
  if (!sigOk) {
    return { status: "invalid", reason: "Ed25519 signature does not match this proof payload." };
  }
  const expectedHash =
    parsed.version === 2
      ? computeProofTextHashV2(parsed.payload.salt, subject, body)
      : computeProofTextHash(parsed.payload.salt, subject, body);
  if (expectedHash !== parsed.payload.textHash) {
    return {
      status: "changed",
      reason: "The email text differs from the checked draft. Paste only the message text, without an added signature.",
      payload: parsed.payload,
      legacyV1: parsed.version === 1,
    };
  }
  return {
    status: "unchanged",
    reason:
      parsed.version === 2
        ? "Signature is valid and the pasted subject/body matches the checked draft (normalizing line breaks, spacing, NBSP, and quote marks)."
        : "Legacy v1 proof signature is valid and the pasted text matches the checked draft.",
    payload: parsed.payload,
    legacyV1: parsed.version === 1,
  };
}
