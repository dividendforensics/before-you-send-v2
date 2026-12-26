// Deterministic secret, credential, PII, obfuscated token, and sensitive-strategy detectors.
// Note: detects common secret/credential formats; cannot guarantee catching every possible secret.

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

// PEM private key full-block regex:
// 1) Matches BEGIN ... through matching END ... across multiple lines.
// 2) If END is missing, consumes optional inline base64 and subsequent PEM header/base64 lines only
//    (stops before blank lines or ordinary prose lines like "Thanks, Alex").
const PEM_BEGIN =
  "-----BEGIN (?:ENCRYPTED |RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----";
const PEM_END =
  "-----END (?:ENCRYPTED |RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY(?: BLOCK)?-----";
const PEM_BODY_LINE =
  "(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash):[^\\r\\n]*|[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]{2,}={1,2}|(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]{4,}={0,2})";

const PEM_BLOCK_RE = new RegExp(
  `${PEM_BEGIN}(?:[\\s\\S]*?${PEM_END}|(?:[ \\t]+[A-Za-z0-9+/]{16,}={0,2})?(?:\\r?\\n${PEM_BODY_LINE})*)`,
  "g",
);
const PEM_END_ORPHAN_RE = new RegExp(PEM_END, "g");

const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;

const API_KEY_PATTERNS: Array<{ ruleId: string; label: string; regex: RegExp; validate?: (match: string) => boolean }> = [
  {
    ruleId: "SECRET_PEM_KEY",
    label: "PEM private key block",
    regex: PEM_BLOCK_RE,
  },
  {
    ruleId: "SECRET_PEM_KEY",
    label: "PEM private key footer marker",
    regex: PEM_END_ORPHAN_RE,
  },
  {
    ruleId: "SECRET_OPENAI_STYLE_KEY",
    label: "API key (sk- prefix)",
    regex: /\bsk-[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    ruleId: "SECRET_STRIPE_KEY",
    label: "Stripe secret / webhook key",
    regex: /\b(?:(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})\b/g,
  },
  {
    ruleId: "SECRET_GITHUB_TOKEN",
    label: "GitHub token",
    regex: /\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})\b/g,
  },
  {
    ruleId: "SECRET_GOOGLE_API_KEY",
    label: "Google API key",
    regex: /\bAIza[A-Za-z0-9_-]{16,}\b/g,
  },
  {
    ruleId: "SECRET_AWS_ACCESS_KEY",
    label: "AWS access key ID (AKIA/ASIA)",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    ruleId: "SECRET_SLACK_TOKEN",
    label: "Slack token",
    regex: /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/g,
  },
  {
    ruleId: "SECRET_JWT_TOKEN",
    label: "JSON Web Token (JWT)",
    regex: JWT_RE,
    validate: isValidJwtHeader,
  },
];

// Matches env vars, colon-separated credentials, and JSON key-value pairs (including underscore-prefixed names
// such as AWS_SECRET_ACCESS_KEY, DB_PASSWORD, OPENAI_API_KEY, and quoted values PASSWORD="...").
const CRED_ASSIGNMENT_RE =
  /(?<![A-Za-z0-9_])(["']?)((?:[A-Za-z][A-Za-z0-9_-]{0,30}_)?(?:api[_-]?key|secret[_-]?access[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|bearer[_-]?token|private[_-]?key|client[_-]?secret|signing[_-]?secret|app[_-]?secret|webhook[_-]?secret|db[_-]?pass(?:word)?|passwd|password|secret|token))\1([ \t]*[:=][ \t]*)(?:"([^"\r\n]{6,256})"|'([^'\r\n]{6,256})'|([^\s"'`,;{}[\]()<>]{6,256}))/gi;

const PLACEHOLDER_EXACT = new Set([
  "placeholder",
  "changeme",
  "change_me",
  "change-me",
  "your_key",
  "your_api_key",
  "your_secret",
  "your_password",
  "your_password_here",
  "your_token",
  "your_token_here",
  "my_secret",
  "my_password",
  "my_token",
  "insert_key",
  "insert_secret",
  "insert_password",
  "enter_password",
  "replace_me",
  "replace_with_key",
  "example",
  "example_key",
  "example_secret",
  "example_password",
  "redacted",
  "masked",
  "hidden",
  "encrypted",
  "none",
  "null",
  "true",
  "false",
  "required",
  "optional",
  "enabled",
  "disabled",
  "unknown",
  "missing",
  "invalid",
  "expired",
  "rotated",
  "unset",
  "undefined",
  "default",
  "public",
  "private",
  "strict",
  "ask_admin",
  "see_wiki",
  "tbd",
  "todo",
]);

const INSTRUCTION_PROSE_RE =
  /^(?:see|check|ask|get|find|stored|kept|managed|configured|reset|use|refer|contact|please|not\s+set|no\s+password|your\s+own|from\s+the)\b/i;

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

function decodeBase64Url(segment: string): string | null {
  try {
    const norm = segment.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
    return safeDecodeBase64(norm + pad);
  } catch {
    return null;
  }
}

function isValidJwtHeader(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const header = decodeBase64Url(parts[0]);
  const payload = decodeBase64Url(parts[1]);
  if (!header || !payload) return false;
  return header.trimStart().startsWith("{") && payload.trimStart().startsWith("{");
}

function isPlaceholderSecretValue(
  value: string,
  separator: string,
  trailingRestOfLine: string,
  wasQuoted: boolean,
): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 6) return true;
  if (/^REDACTED$/i.test(trimmed) || /\[REDACTED_/i.test(trimmed)) return true;
  if (/^[xX*•#._-]+$/.test(trimmed)) return true;
  if (
    /^<[^>]*>$/.test(trimmed) ||
    /^\[[^\]]*\]$/.test(trimmed) ||
    /^\([^)]*\)$/.test(trimmed) ||
    /^\$\{[^}]+\}$/.test(trimmed) ||
    /^\{\{[^}]+\}\}$/.test(trimmed) ||
    /^\$[A-Z_][A-Z0-9_]*$/.test(trimmed) ||
    /^%[A-Z_][A-Z0-9_]*%$/.test(trimmed)
  ) {
    return true;
  }
  const lower = trimmed.toLowerCase();
  if (PLACEHOLDER_EXACT.has(lower)) return true;
  if (/^(?:your|my|insert|enter|replace)[_-]/i.test(trimmed)) return true;
  if (INSTRUCTION_PROSE_RE.test(trimmed)) return true;
  if (wasQuoted) {
    // Plain instructional sentence with >= 3 space-separated words and no digits or secret symbols
    const words = trimmed.split(/\s+/);
    if (words.length >= 3 && words.every((w) => /^[A-Za-z]+$/.test(w))) return true;
  } else if (separator.includes(":")) {
    // Unquoted colon prose like "Password: see the wiki" or "password: ask the admin in Slack"
    const startsWithProseTail = /^[ \t]+[A-Za-z가-힣]/.test(trailingRestOfLine);
    const plainWord = /^[A-Za-z]+$/.test(trimmed);
    if (startsWithProseTail && plainWord) return true;
  }
  return false;
}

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

function findCredentialAssignments(text: string): Array<{ full: string; value: string }> {
  const out: Array<{ full: string; value: string }> = [];
  CRED_ASSIGNMENT_RE.lastIndex = 0;
  let m: RegExpExecArray | null;
  while ((m = CRED_ASSIGNMENT_RE.exec(text)) !== null) {
    const sep = m[3];
    const dq = m[4];
    const sq = m[5];
    const bare = m[6];
    const wasQuoted = dq !== undefined || sq !== undefined;
    const value = dq ?? sq ?? bare ?? "";
    const endIdx = m.index + m[0].length;
    const nlIdx = text.indexOf("\n", endIdx);
    const trailing = text.slice(endIdx, nlIdx === -1 ? text.length : nlIdx);
    if (isPlaceholderSecretValue(value, sep, trailing, wasQuoted)) continue;
    out.push({ full: m[0], value });
  }
  return out;
}

function matchesRawSecretOrCard(decoded: string): string | null {
  for (const p of API_KEY_PATTERNS) {
    p.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = p.regex.exec(decoded)) !== null) {
      if (!p.validate || p.validate(m[0])) return p.label;
    }
  }
  if (findCredentialAssignments(decoded).length > 0) {
    return "Credential / env assignment";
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

/** Masks secret and PII evidence so raw credentials/numbers never enter receipts, UI quotes, or localStorage. */
export function maskSensitiveEvidence(hit: SensitiveHit): string {
  if (hit.ruleId === "PII_CARD_NUMBER") {
    const digits = hit.match.replace(/\D/g, "");
    const tail = digits.slice(-2);
    return `card ****-****-****-**${tail} (${digits.length} digits)`;
  }
  if (hit.ruleId === "PII_PHONE_NUMBER") {
    const digits = hit.match.replace(/\D/g, "");
    const tail = digits.slice(-2);
    return `phone ***-****-**${tail} (${digits.length} digits)`;
  }
  if (hit.kind === "secret") {
    const len = hit.match.length;
    if (len <= 6) return `***(${len} chars)`;
    return `${hit.match.slice(0, 4)}…(${len} chars)`;
  }
  return hit.match;
}

/** Scans text for common secrets, obfuscated tokens, Luhn-validated cards, phones, and confidential markers. */
export function detectSensitiveItems(text: string): SensitiveHit[] {
  const hits: SensitiveHit[] = [];
  if (!text) return hits;

  const normalized = stripZeroWidth(text);
  const seen = new Set<string>();
  const matchedValues = new Set<string>();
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
      if (p.validate && !p.validate(m[0])) continue;
      matchedValues.add(m[0]);
      pushUnique({ ruleId: p.ruleId, label: p.label, match: m[0], kind: "secret" });
    }
  }

  for (const ob of detectObfuscatedSecrets(normalized)) {
    matchedValues.add(ob.match);
    pushUnique(ob);
  }

  // Mask-out already matched PEM blocks before running credential assignment regex to avoid double-hits inside keys.
  const withoutPem = normalized.replace(PEM_BLOCK_RE, " ");
  for (const ca of findCredentialAssignments(withoutPem)) {
    if (matchedValues.has(ca.value)) continue;
    pushUnique({
      ruleId: "SECRET_ENV_ASSIGNMENT",
      label: "Credential / env assignment",
      match: ca.value,
      kind: "secret",
    });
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

/** Replaces detected secrets, obfuscated tokens, credential values, and PII tokens with deterministic placeholders. */
export function redactSensitiveText(text: string): { redacted: string; count: number } {
  let out = stripZeroWidth(text);
  let count = 0;

  // 1. Specific token & full-block PEM patterns first
  for (const p of API_KEY_PATTERNS) {
    p.regex.lastIndex = 0;
    out = out.replace(p.regex, (match) => {
      if (p.validate && !p.validate(match)) return match;
      count += 1;
      return `[REDACTED_${p.ruleId}]`;
    });
  }

  // 2. Obfuscated Base64 / URL-encoded secrets BEFORE generic assignment replacement
  //    so `token=<b64>` collapses cleanly without dangling '=' padding.
  for (const ob of detectObfuscatedSecrets(out)) {
    if (out.includes(ob.match)) {
      out = out.split(ob.match).join("[REDACTED_SECRET_OBFUSCATED_ENCODING]");
      count += 1;
    }
  }

  // 3. Credential key-value / env / JSON assignments (replaces ONLY the value, preserving quotes & structure)
  CRED_ASSIGNMENT_RE.lastIndex = 0;
  out = out.replace(
    CRED_ASSIGNMENT_RE,
    (
      full: string,
      keyQuote: string,
      keyName: string,
      sep: string,
      dqVal: string | undefined,
      sqVal: string | undefined,
      bareVal: string | undefined,
      offset: number,
      source: string,
    ) => {
      const wasQuoted = dqVal !== undefined || sqVal !== undefined;
      const value = dqVal ?? sqVal ?? bareVal ?? "";
      const endIdx = offset + full.length;
      const nlIdx = source.indexOf("\n", endIdx);
      const trailing = source.slice(endIdx, nlIdx === -1 ? source.length : nlIdx);
      if (isPlaceholderSecretValue(value, sep, trailing, wasQuoted)) return full;
      count += 1;
      const valQuote = dqVal !== undefined ? '"' : sqVal !== undefined ? "'" : "";
      return `${keyQuote}${keyName}${keyQuote}${sep}${valQuote}[REDACTED_SECRET_ENV_ASSIGNMENT]${valQuote}`;
    },
  );

  // 4. Luhn-valid payment card numbers
  CARD_CANDIDATE_PATTERN.lastIndex = 0;
  out = out.replace(CARD_CANDIDATE_PATTERN, (candidate) => {
    const digits = candidate.replace(/[ -]/g, "");
    if (!passesLuhn(digits)) return candidate;
    count += 1;
    return "[REDACTED_CARD_NUMBER]";
  });

  // 5. Personal mobile phone numbers
  PHONE_PATTERN.lastIndex = 0;
  out = out.replace(PHONE_PATTERN, () => {
    count += 1;
    return "[REDACTED_PHONE]";
  });

  return { redacted: out, count };
}

/** Extracts a bare email address from raw text or RFC 5322 display-name form (`Me <me@acme.com>`). */
export function extractEmailAddress(raw: string): string {
  const trimmed = raw.trim();
  const angleMatch = trimmed.match(/<([^<>\s]+@[^<>\s]+)>/);
  const candidate = (angleMatch ? angleMatch[1] : trimmed)
    .replace(/^["'<(\s]+/, "")
    .replace(/[>"'.,;)\s]+$/, "")
    .toLowerCase();
  const addrMatch = candidate.match(/[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}/);
  return addrMatch ? addrMatch[0] : candidate;
}

/** Extracts normalized lowercase domain from plain or RFC 5322 display-name email addresses. */
export function extractEmailDomain(email: string): string {
  const addr = extractEmailAddress(email);
  const at = addr.lastIndexOf("@");
  if (at === -1 || at === addr.length - 1) return "";
  return addr.slice(at + 1).replace(/[>"'.,;)\s]+$/, "");
}

/** Extracts all normalized email addresses from comma, semicolon, newline, or RFC 5322 display-name lists. */
export function parseEmails(raw: string): string[] {
  const matches = raw.match(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g);
  if (!matches) return [];
  const seen = new Set<string>();
  const out: string[] = [];
  for (const m of matches) {
    const clean = m.toLowerCase().replace(/[>"'.,;)\s]+$/, "");
    if (seen.has(clean)) continue;
    seen.add(clean);
    out.push(clean);
  }
  return out;
}
