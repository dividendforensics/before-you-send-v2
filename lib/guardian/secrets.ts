// Deterministic secret, credential, PII, obfuscated token, and sensitive-strategy detectors.

export interface SensitiveHit {
  ruleId: string;
  label: string;
  match: string;
  kind: "secret" | "pii" | "strategy" | "url_param";
}

const ZERO_WIDTH_RE = /[\u200B\u200C\u200D\u2060\uFEFF\u00AD]/g;

/** Strips invisible zero-width Unicode characters used to evade naive string scanners. */
export function stripZeroWidth(text: string): string {
  return text.replace(ZERO_WIDTH_RE, "");
}

const API_KEY_PATTERNS: Array<{ ruleId: string; label: string; regex: RegExp }> = [
  {
    ruleId: "SECRET_OPENAI_STYLE_KEY",
    label: "API key (sk- prefix)",
    regex: /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    ruleId: "SECRET_GITHUB_TOKEN",
    label: "GitHub token",
    regex: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}\b/g,
  },
  {
    ruleId: "SECRET_GOOGLE_API_KEY",
    label: "Google API key",
    regex: /\bAIza[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    ruleId: "SECRET_AWS_ACCESS_KEY",
    label: "AWS access key ID",
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
  },
  {
    ruleId: "SECRET_SLACK_TOKEN",
    label: "Slack token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
  },
  {
    ruleId: "SECRET_PEM_KEY",
    label: "PEM private key block",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  },
  {
    ruleId: "SECRET_ENV_ASSIGNMENT",
    label: "Credential / env assignment",
    regex: /\b(?:API_KEY|SECRET_KEY|ACCESS_TOKEN|AUTH_TOKEN|PRIVATE_KEY|PASSWORD|CLIENT_SECRET)\s*=\s*[^\s"']{6,}/gi,
  },
];

const STRATEGY_MARKERS: RegExp[] = [
  /\bCONFIDENTIAL\b/gi,
  /\bDO NOT SHARE\b/gi,
  /\bINTERNAL ONLY\b/gi,
  /\bSELF_TEST_PRIVATE\b/gi,
  /미출시\s*전략/g,
  /비공개\s*설계/g,
  /사전\s*설계/g,
];

const OUID_PATTERN = /[?&]ouid=[A-Za-z0-9_-]+/gi;
const PHONE_PATTERN = /\b(?:\+?82[- ]?10|01[016789])[- ]?\d{3,4}[- ]?\d{4}\b/g;
const CARD_CANDIDATE_PATTERN = /\b(?:\d{4}[ -]?){3}\d{4}\b/g;
const BASE64_CANDIDATE_RE = /(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{24,256}={0,2}(?![A-Za-z0-9+/=])/g;
const URL_ENC_CANDIDATE_RE = /(?:[A-Za-z0-9_.~-]|%[0-9A-Fa-f]{2}){20,256}/g;

/** Standard Luhn checksum for payment card candidate validation. */
export function passesLuhn(digitsOnly: string): boolean {
  if (!/^\d{13,19}$/.test(digitsOnly)) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digitsOnly.length - 1; i >= 0; i -= 1) {
    let digit = Number(digitsOnly[i]);
    if (shouldDouble) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

function safeDecodeBase64(token: string): string | null {
  try {
    if (typeof atob === "function") {
      const bin = atob(token);
      const bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i);
      return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
    }
    if (typeof Buffer !== "undefined") {
      return Buffer.from(token, "base64").toString("utf8");
    }
  } catch {
    return null;
  }
  return null;
}

function isPrintableAsciiOrUtf8(s: string): boolean {
  if (!s || s.length < 16) return false;
  let printable = 0;
  for (let i = 0; i < s.length; i += 1) {
    const c = s.charCodeAt(i);
    if ((c >= 32 && c <= 126) || c === 9 || c === 10 || c === 13) printable += 1;
  }
  return printable / s.length >= 0.9;
}

function matchesRawSecretOrCard(decoded: string): string | null {
  for (const p of API_KEY_PATTERNS) {
    p.regex.lastIndex = 0;
    if (p.regex.test(decoded)) return p.label;
  }
  CARD_CANDIDATE_PATTERN.lastIndex = 0;
  let cm: RegExpExecArray | null;
  while ((cm = CARD_CANDIDATE_PATTERN.exec(decoded)) !== null) {
    if (passesLuhn(cm[0].replace(/[ -]/g, ""))) return "Payment card number (Luhn valid)";
  }
  return null;
}

/** Detects Base64- and URL-encoded secrets while ignoring data:image/ URIs and ordinary text. */
function detectObfuscatedSecrets(text: string): SensitiveHit[] {
  const hits: SensitiveHit[] = [];
  const seen = new Set<string>();
  const cleaned = text.replace(/data:image\/[a-zA-Z0-9+.-]+;base64,[A-Za-z0-9+/=]+/gi, " ");

  BASE64_CANDIDATE_RE.lastIndex = 0;
  let bm: RegExpExecArray | null;
  while ((bm = BASE64_CANDIDATE_RE.exec(cleaned)) !== null) {
    const token = bm[0];
    if (seen.has(token)) continue;
    const decoded = safeDecodeBase64(token);
    if (!decoded || !isPrintableAsciiOrUtf8(decoded)) continue;
    const found = matchesRawSecretOrCard(stripZeroWidth(decoded));
    if (found) {
      seen.add(token);
      hits.push({
        ruleId: "SECRET_OBFUSCATED_ENCODING",
        label: `Base64-encoded secret (${found})`,
        match: token,
        kind: "secret",
      });
    }
  }

  URL_ENC_CANDIDATE_RE.lastIndex = 0;
  let um: RegExpExecArray | null;
  while ((um = URL_ENC_CANDIDATE_RE.exec(cleaned)) !== null) {
    const token = um[0];
    if (!token.includes("%") || seen.has(token)) continue;
    try {
      const decoded = decodeURIComponent(token);
      const found = matchesRawSecretOrCard(stripZeroWidth(decoded));
      if (found) {
        seen.add(token);
        hits.push({
          ruleId: "SECRET_OBFUSCATED_ENCODING",
          label: `URL-encoded secret (${found})`,
          match: token,
          kind: "secret",
        });
      }
    } catch {
      // Ignore malformed percent-encoding.
    }
  }

  return hits;
}

/** Scans text for verbatim secrets, obfuscated tokens, Luhn-validated cards, phones, and confidential markers. */
export function detectSensitiveItems(text: string): SensitiveHit[] {
  const hits: SensitiveHit[] = [];
  if (!text) return hits;

  const normalized = stripZeroWidth(text);
  const seen = new Set<string>();
  const pushUnique = (hit: SensitiveHit) => {
    const key = `${hit.ruleId}:${hit.match}`;
    if (seen.has(key)) return;
    seen.add(key);
    hits.push(hit);
  };

  for (const p of API_KEY_PATTERNS) {
    p.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = p.regex.exec(normalized)) !== null) {
      pushUnique({ ruleId: p.ruleId, label: p.label, match: m[0], kind: "secret" });
    }
  }

  for (const ob of detectObfuscatedSecrets(normalized)) {
    pushUnique(ob);
  }

  CARD_CANDIDATE_PATTERN.lastIndex = 0;
  let cm: RegExpExecArray | null;
  while ((cm = CARD_CANDIDATE_PATTERN.exec(normalized)) !== null) {
    const digits = cm[0].replace(/[ -]/g, "");
    if (passesLuhn(digits)) {
      pushUnique({ ruleId: "PII_CARD_NUMBER", label: "Payment card number (Luhn valid)", match: cm[0], kind: "pii" });
    }
  }

  PHONE_PATTERN.lastIndex = 0;
  let pm: RegExpExecArray | null;
  while ((pm = PHONE_PATTERN.exec(normalized)) !== null) {
    pushUnique({ ruleId: "PII_PHONE_NUMBER", label: "Personal mobile phone number", match: pm[0], kind: "pii" });
  }

  for (const rx of STRATEGY_MARKERS) {
    rx.lastIndex = 0;
    let sm: RegExpExecArray | null;
    while ((sm = rx.exec(normalized)) !== null) {
      pushUnique({ ruleId: "STRATEGY_CONFIDENTIAL_MARKER", label: "Confidential / unreleased strategy marker", match: sm[0], kind: "strategy" });
    }
  }

  OUID_PATTERN.lastIndex = 0;
  let om: RegExpExecArray | null;
  while ((om = OUID_PATTERN.exec(normalized)) !== null) {
    pushUnique({ ruleId: "URL_OUID_PARAM", label: "Google account identifier parameter (ouid)", match: om[0], kind: "url_param" });
  }

  return hits;
}

/** Strips Google Drive ouid query parameters cleanly. */
export function stripOuidParams(text: string): { cleaned: string; removedCount: number } {
  let removedCount = 0;
  const cleaned = text.replace(/([?&])ouid=[A-Za-z0-9_-]+(&)?/gi, (_full, sep: string, trailingAmp: string) => {
    removedCount += 1;
    if (sep === "?" && trailingAmp === "&") return "?";
    if (sep === "&" && trailingAmp === "&") return "&";
    return "";
  });
  return { cleaned, removedCount };
}

/** Replaces detected secrets, obfuscated tokens, and PII tokens with deterministic redaction placeholders. */
export function redactSensitiveText(text: string): { redacted: string; count: number } {
  let out = stripZeroWidth(text);
  let count = 0;

  for (const p of API_KEY_PATTERNS) {
    p.regex.lastIndex = 0;
    out = out.replace(p.regex, () => {
      count += 1;
      return `[REDACTED_${p.ruleId}]`;
    });
  }

  for (const ob of detectObfuscatedSecrets(out)) {
    if (out.includes(ob.match)) {
      out = out.split(ob.match).join("[REDACTED_SECRET_OBFUSCATED_ENCODING]");
      count += 1;
    }
  }

  CARD_CANDIDATE_PATTERN.lastIndex = 0;
  out = out.replace(CARD_CANDIDATE_PATTERN, (candidate) => {
    const digits = candidate.replace(/[ -]/g, "");
    if (!passesLuhn(digits)) return candidate;
    count += 1;
    return "[REDACTED_CARD_NUMBER]";
  });

  PHONE_PATTERN.lastIndex = 0;
  out = out.replace(PHONE_PATTERN, () => {
    count += 1;
    return "[REDACTED_PHONE]";
  });

  return { redacted: out, count };
}

/** Masks an email address lightly for safe logs when needed. */
export function extractEmailDomain(email: string): string {
  const trimmed = email.trim().toLowerCase();
  const at = trimmed.lastIndexOf("@");
  if (at === -1 || at === trimmed.length - 1) return "";
  return trimmed.slice(at + 1);
}

/** Extracts email addresses from free text (comma, semicolon, newline separated). */
export function parseEmails(raw: string): string[] {
  return raw
    .split(/[\s,;]+/)
    .map((s) => s.trim())
    .filter((s) => s.includes("@") && s.includes("."));
}
