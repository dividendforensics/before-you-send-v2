// Deterministic secret, credential, PII, obfuscated token, and sensitive-strategy detectors.
// Note: detects common secret/credential formats; cannot guarantee catching every possible secret.

import type { Finding } from "./types.ts";

export interface SensitiveHit {
  ruleId: string;
  label: string;
  match: string;
  kind: "secret" | "pii" | "strategy" | "url_param";
}

// Strips zero-width, bidi control, soft hyphen, variation selector, and Unicode format characters.
const ZERO_WIDTH_RE = /[\u00AD\u034F\u061C\u180E\u200B-\u200F\u202A-\u202E\u2060-\u2069\uFE00-\uFE0F\uFEFF]/g;

/** Strips invisible zero-width and bidi Unicode characters used to evade naive string scanners. */
export function stripZeroWidth(text: string): string {
  return text.replace(ZERO_WIDTH_RE, "");
}

/** Strips invisible controls and applies NFKC normalization (catches fullwidth ASCII evasions like ｓｋ－...). */
export function normalizeForScan(text: string): string {
  return stripZeroWidth(text).normalize("NFKC");
}

// PEM private key full-block regex (O(N)-bounded, supports multi-modifier headers & escaped JSON \n):
// - Closed blocks match BEGIN...END (up to 16 KB, never crossing another BEGIN header).
// - Truncated blocks (no END) consume optional inline base64 and subsequent PEM header/base64 lines
//   across both real newlines and JSON-escaped "\\n" (incl. RFC 1421 blank line after DEK-Info).
const PEM_MODIFIERS = "(?:(?:ENCRYPTED|RSA|EC|OPENSSH|DSA|PGP|PKCS8|SSH2) ){0,3}";
const PEM_BEGIN_SRC = `-----BEGIN ${PEM_MODIFIERS}PRIVATE KEY(?: BLOCK)?-----`;
const PEM_END_SRC = `-----END ${PEM_MODIFIERS}PRIVATE KEY(?: BLOCK)?-----`;
const PEM_NL_SRC = "(?:(?:\\\\r)?\\\\n|\\r?\\n)";
const PEM_BODY_LINE_SRC =
  "(?:(?:Proc-Type|DEK-Info|Version|Comment|Hash):[^\\r\\n\"\\\\]*|[A-Za-z0-9+/]{16,}={0,2}|[A-Za-z0-9+/]{2,}={1,2}|(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]{4,}={0,2})";

const PEM_CLOSED_RE = new RegExp(
  `${PEM_BEGIN_SRC}(?:(?!-----BEGIN )[\\s\\S]){0,16384}?${PEM_END_SRC}`,
  "g",
);
const PEM_TRUNC_RE = new RegExp(
  `${PEM_BEGIN_SRC}(?:[ \\t]+[A-Za-z0-9+/]{16,}={0,2})?(?:${PEM_NL_SRC}(?:[ \\t]*${PEM_NL_SRC})?[ \\t]*${PEM_BODY_LINE_SRC})*`,
  "g",
);
const PEM_END_ORPHAN_RE = new RegExp(PEM_END_SRC, "g");

// Broadened JWT detector (allows numeric/whitespace payload starts beyond eyJ; still verified by JSON decode).
const JWT_RE = /(?<![A-Za-z0-9_-])ey[A-Za-z0-9_-]{8,}\.ey[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}(?![A-Za-z0-9_-])/g;

const API_KEY_PATTERNS: Array<{
  ruleId: string;
  label: string;
  regex: RegExp;
  validate?: (match: string) => boolean;
  replaceValueOnly?: (match: string) => string;
}> = [
  {
    ruleId: "SECRET_PEM_KEY",
    label: "PEM private key block",
    regex: PEM_CLOSED_RE,
  },
  {
    ruleId: "SECRET_PEM_KEY",
    label: "PEM private key block (truncated)",
    regex: PEM_TRUNC_RE,
  },
  {
    ruleId: "SECRET_PEM_KEY",
    label: "PEM private key footer marker",
    regex: PEM_END_ORPHAN_RE,
  },
  {
    ruleId: "SECRET_OPENAI_STYLE_KEY",
    label: "API key (sk- prefix)",
    regex: /(?<![A-Za-z0-9-])sk-[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_STRIPE_KEY",
    label: "Stripe secret / webhook key",
    regex: /(?<![A-Za-z0-9-])(?:(?:sk|rk)_live_[A-Za-z0-9]{16,}|whsec_[A-Za-z0-9]{16,})(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_GITHUB_TOKEN",
    label: "GitHub token",
    regex: /(?<![A-Za-z0-9-])(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{20,})(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_GITLAB_TOKEN",
    label: "GitLab token",
    regex: /(?<![A-Za-z0-9-])glpat-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_GOOGLE_API_KEY",
    label: "Google API key",
    regex: /(?<![A-Za-z0-9-])AIza[A-Za-z0-9_-]{16,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_AWS_ACCESS_KEY",
    label: "AWS access key ID (AKIA/ASIA)",
    regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g,
  },
  {
    ruleId: "SECRET_SLACK_TOKEN",
    label: "Slack token",
    regex: /(?<![A-Za-z0-9-])xox[baprs]-[A-Za-z0-9-]{12,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_HUGGINGFACE_TOKEN",
    label: "HuggingFace token",
    regex: /(?<![A-Za-z0-9-])hf_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_NPM_TOKEN",
    label: "npm access token",
    regex: /(?<![A-Za-z0-9-])npm_[A-Za-z0-9]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_PYPI_TOKEN",
    label: "PyPI API token",
    regex: /(?<![A-Za-z0-9-])pypi-[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_SENDGRID_KEY",
    label: "SendGrid API key",
    regex: /(?<![A-Za-z0-9-])SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_DATABRICKS_TOKEN",
    label: "Databricks access token",
    regex: /(?<![A-Za-z0-9-])dapi[a-f0-9]{32}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_SUPABASE_TOKEN",
    label: "Supabase access / secret key",
    regex: /(?<![A-Za-z0-9-])(?:sbp_[a-f0-9]{40}|sb_secret_[A-Za-z0-9_-]{20,})(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_TELEGRAM_BOT_TOKEN",
    label: "Telegram bot token",
    regex: /(?<!\d)\d{8,12}:AA[A-Za-z0-9_-]{30,}(?![A-Za-z0-9_-])/g,
  },
  {
    ruleId: "SECRET_WEBHOOK_URL",
    label: "Discord / Slack webhook URL",
    regex: /https:\/\/(?:hooks\.slack\.com\/services\/T[A-Za-z0-9]+\/B[A-Za-z0-9]+\/[A-Za-z0-9]+|(?:ptb\.|canary\.)?discord(?:app)?\.com\/api\/webhooks\/\d+\/[A-Za-z0-9_-]+)/gi,
  },
  {
    ruleId: "SECRET_DB_URL",
    label: "Database/broker URL with embedded password",
    regex: /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql|clickhouse):\/\/[^/\s:@"'`]*:[^@\s"'`]{4,256}@[^\s"'`]+/gi,
    validate: (m) => {
      const pm = m.match(/:\/\/[^/\s:@"'`]*:([^@\s"'`]+)@/);
      return Boolean(pm && !EXACT_REDACTED_RE.test(pm[1]));
    },
    replaceValueOnly: (m) =>
      m.replace(/^([a-z+]+:\/\/[^/\s:@"'`]*:)([^@\s"'`]{4,256})(@)/i, "$1[REDACTED_SECRET_DB_URL]$3"),
  },
  {
    ruleId: "SECRET_AUTH_HEADER",
    label: "Authorization header token",
    regex: /(["']?)Authorization\1[ \t]*[:=][ \t]*["']?(?:Bearer|Basic|Token|ApiKey)[ \t]+[^\s"'`,;]{8,2048}/gi,
    validate: (m) => {
      const val = m.replace(/^(?:["']?Authorization["']?)[ \t]*[:=][ \t]*["']?(?:Bearer|Basic|Token|ApiKey)[ \t]+/i, "");
      return !isExactPlaceholder(val);
    },
    replaceValueOnly: (m) =>
      m.replace(
        /^((?:["']?Authorization["']?)[ \t]*[:=][ \t]*["']?(?:Bearer|Basic|Token|ApiKey)[ \t]+)[^\s"'`,;]{8,2048}/i,
        "$1[REDACTED_SECRET_AUTH_HEADER]",
      ),
  },
  {
    ruleId: "SECRET_JWT_TOKEN",
    label: "JSON Web Token (JWT)",
    regex: JWT_RE,
    validate: isValidJwtHeader,
  },
];

// Unified credential key-value / env / JSON detector (supports underscore prefixes up to 64 chars,
// camelCase stems like openaiApiKey / jwtSecret / adminPassword, AWS_SESSION_TOKEN, and values up to 4096 chars).
const CRED_ASSIGNMENT_RE =
  /(?<![A-Za-z0-9_])(["']?)((?:[A-Za-z][A-Za-z0-9_-]{0,63}[_-]?){0,1}(?:api[_-]?key|apikey|secret[_-]?access[_-]?key|secret[_-]?key|secretkey|access[_-]?token|accesstoken|auth[_-]?token|authtoken|refresh[_-]?token|refreshtoken|bearer[_-]?token|session[_-]?token|sessiontoken|private[_-]?key|privatekey|client[_-]?secret|clientsecret|signing[_-]?secret|app[_-]?secret|webhook[_-]?secret|database[_-]?url|connection[_-]?string|db[_-]?pass(?:word)?|passwd|password|secret|token))\1([ \t]*[:=][ \t]*)(?:"([^"\r\n]{6,4096})"|'([^'\r\n]{6,4096})'|([^\s"'`,;]{6,4096}))/gi;

// Korean credential assignment detector (supports compound prefixes like `관리자비밀번호: qwer1234!`)
const KO_CRED_ASSIGNMENT_RE =
  /(?<![가-힣A-Za-z0-9_])(["']?)((?:[가-힣]{0,8})?(?:비밀번호|비번|패스워드|비밀키|인증키|시크릿키?|액세스\s*키|토큰))\1([ \t]*[:=][ \t]*)(?:"([^"\r\n]{6,4096})"|'([^'\r\n]{6,4096})'|([^\s"'`,;]{6,4096}))/g;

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
  /^(?:see|check|ask|get|find|stored|kept|managed|configured|reset|use|refer|contact|please|not\s+set|no\s+password|your\s+own|from\s+the|rotated\s+weekly)\b/i;
const KO_PLACEHOLDER_RE =
  /(?:관리자|문의|위키|참고|없음|미설정|재설정|보관함|금고|입력하|발급받|변경하|안내|문서|슬랙|예시|플레이스홀더)/;
const SAFE_ANGLE_PLACEHOLDER_RE =
  /^<(?:your|my|insert|enter|replace|redacted|masked|secret|api|key|token|pass|password|set|none|placeholder|example|value|env|todo|tbd)[^>]*>$/i;
const EXACT_REDACTED_RE = /^\[REDACTED_[A-Z0-9_]+\]$/i;
const PROSE_FIRST_WORD_RE =
  /^(?:see|check|ask|get|find|stored|kept|managed|configured|reset|use|refer|contact|please|not|none|unknown|pending|rotated|hidden|masked|encrypted|placeholder|example|default|public|private|strict|internal|external|available|provided|required|optional|shared|saved|located|read|follow|visit|open)$/i;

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
// Supports hyphen, space, and dot separators (e.g. 010.1234.5678, +82 10 9876 5432); allows trailing sentence period, rejects IPv4 & version numbers like 0.10.1234.5678.
const PHONE_PATTERN = /(?<![.\d])(?:\+?82[- .]?10|01[016789])[- .]?\d{3,4}[- .]?\d{4}(?!\d|\.\d)/g;
// Korean Resident Registration Number (RRN) with strict YYMMDD + valid century digit (1-8) check.
const RRN_PATTERN = /(?<!\d)(\d{2})(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])-([1-8])\d{6}(?!\d)/g;
// 16-digit payment cards AND 15-digit Amex format (all Luhn-validated).
const CARD_CANDIDATE_PATTERN = /(?<!\d)(?:\d{4}[ -]?\d{4}[ -]?\d{4}[ -]?\d{4}|3[47]\d{2}[ -]?\d{6}[ -]?\d{5}|3[47]\d{2}[ -]?\d{4}[ -]?\d{4}[ -]?\d{3})(?!\d)/g;
const BASE64_CANDIDATE_RE = /(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,4096}={0,2}(?![A-Za-z0-9+/_=-])/g;
const URL_ENC_CANDIDATE_RE = /(?:[A-Za-z0-9_.~-]|%[0-9A-Fa-f]{2}){12,4096}/g;

function isExactPlaceholder(trimmed: string): boolean {
  if (EXACT_REDACTED_RE.test(trimmed)) return true;
  if (/^[xX*•#._-]+$/.test(trimmed)) return true;
  if (
    SAFE_ANGLE_PLACEHOLDER_RE.test(trimmed) ||
    /^\$\{[^}]+\}$/.test(trimmed) ||
    /^\{\{[^}]+\}\}$/.test(trimmed) ||
    /^\$[A-Z_][A-Z0-9_]*$/.test(trimmed) ||
    /^%[A-Z_][A-Z0-9_]*%$/.test(trimmed)
  ) {
    return true;
  }
  return PLACEHOLDER_EXACT.has(trimmed.toLowerCase());
}

function isValidRrnDate(yy: number, mm: number, dd: number, genderDigit: number): boolean {
  let century = 1900;
  if (genderDigit === 3 || genderDigit === 4 || genderDigit === 7 || genderDigit === 8) {
    century = 2000;
  } else if (genderDigit === 9 || genderDigit === 0) {
    century = 1800;
  }
  const year = century + yy;
  const d = new Date(Date.UTC(year, mm - 1, dd));
  return d.getUTCFullYear() === year && d.getUTCMonth() === mm - 1 && d.getUTCDate() === dd;
}

function decodeBase64Flexible(token: string): string | null {
  try {
    const norm = token.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm.length % 4 === 0 ? "" : "=".repeat(4 - (norm.length % 4));
    return safeDecodeBase64(norm + pad);
  } catch {
    return null;
  }
}

function isValidJwtHeader(token: string): boolean {
  const parts = token.split(".");
  if (parts.length !== 3) return false;
  const header = decodeBase64Flexible(parts[0]);
  const payload = decodeBase64Flexible(parts[1]);
  if (!header || !payload) return false;
  return header.trimStart().startsWith("{") && payload.trimStart().startsWith("{");
}

function isGenuineImageDataUri(fullUri: string): boolean {
  const comma = fullUri.indexOf(",");
  if (comma === -1) return false;
  const b64Head = fullUri.slice(comma + 1, comma + 64);
  const decoded = decodeBase64Flexible(b64Head);
  if (!decoded) return false;
  // Verify binary magic bytes (PNG, JPEG, GIF, RIFF/WEBP) or SVG markup
  const b0 = decoded.charCodeAt(0);
  const b1 = decoded.charCodeAt(1);
  const b2 = decoded.charCodeAt(2);
  const b3 = decoded.charCodeAt(3);
  if (b0 === 0x89 && b1 === 0x50 && b2 === 0x4e && b3 === 0x47) return true; // PNG
  if (b0 === 0xff && b1 === 0xd8 && b2 === 0xff) return true; // JPEG
  if (decoded.startsWith("GIF8")) return true; // GIF
  if (decoded.startsWith("RIFF") && decoded.slice(8, 12) === "WEBP") return true; // WEBP
  if (/^\s*(?:<\?xml|<svg)/i.test(decoded)) return true; // SVG
  return false;
}

function isPlaceholderSecretValue(
  value: string,
  separator: string,
  trailingRestOfLine: string,
  wasQuoted: boolean,
  isKoreanKey = false,
): boolean {
  const trimmed = value.trim();
  if (trimmed.length < 6) return true;
  if (EXACT_REDACTED_RE.test(trimmed)) return true;
  if (/^[xX*•#._-]+$/.test(trimmed)) return true;
  if (
    SAFE_ANGLE_PLACEHOLDER_RE.test(trimmed) ||
    /^\[(?:REDACTED|MASKED|HIDDEN|YOUR[ _-][^\]\r\n]*|PLACEHOLDER|EXAMPLE|SET[ _-][^\]\r\n]*|TODO|TBD)\]$/i.test(trimmed) ||
    /^\((?:ask|see|rotated|hidden|masked|redacted|none|unset|optional|required|your\b)[^)\r\n]*\)$/i.test(trimmed) ||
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
  if (isKoreanKey && KO_PLACEHOLDER_RE.test(trimmed)) return true;

  if (!wasQuoted && separator.includes(":")) {
    // Only treat unquoted colon tail as prose if the captured word itself is a known instruction/prose word
    // (NOT arbitrary high-entropy alphabetic passwords like "SuperSecretAlphaPass for staging").
    const startsWithProseTail = /^[ \t]+[A-Za-z가-힣]/.test(trailingRestOfLine);
    if (startsWithProseTail && (PROSE_FIRST_WORD_RE.test(trimmed) || (isKoreanKey && /[가-힣]/.test(trimmed)))) {
      return true;
    }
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

function runPemPatterns(text: string): boolean {
  if (text.includes("-----END ")) {
    PEM_CLOSED_RE.lastIndex = 0;
    if (PEM_CLOSED_RE.test(text)) return true;
  }
  PEM_TRUNC_RE.lastIndex = 0;
  if (PEM_TRUNC_RE.test(text)) return true;
  PEM_END_ORPHAN_RE.lastIndex = 0;
  return PEM_END_ORPHAN_RE.test(text);
}

function findCredentialAssignments(text: string): Array<{ full: string; value: string; isKorean: boolean }> {
  const out: Array<{ full: string; value: string; isKorean: boolean }> = [];

  const scan = (re: RegExp, isKorean: boolean) => {
    re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = re.exec(text)) !== null) {
      const sep = m[3];
      const dq = m[4];
      const sq = m[5];
      const bare = m[6];
      const wasQuoted = dq !== undefined || sq !== undefined;
      const value = dq ?? sq ?? bare ?? "";
      const endIdx = m.index + m[0].length;
      const trailing = text.slice(endIdx, endIdx + 32);
      if (isPlaceholderSecretValue(value, sep, trailing, wasQuoted, isKorean)) continue;
      out.push({ full: m[0], value, isKorean });
    }
  };

  scan(CRED_ASSIGNMENT_RE, false);
  scan(KO_CRED_ASSIGNMENT_RE, true);
  return out;
}

function matchesRawSecretOrCard(decoded: string): string | null {
  for (const p of API_KEY_PATTERNS) {
    if (p.regex === PEM_CLOSED_RE && !decoded.includes("-----END ")) continue;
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

/** Detects Base64-, Base64URL-, and URL-encoded secrets while ignoring genuine image data URIs. */
function detectObfuscatedSecrets(text: string): SensitiveHit[] {
  const hits: SensitiveHit[] = [];
  const seen = new Set<string>();
  const cleaned = text.replace(/data:image\/[a-zA-Z0-9+.-]+;base64,[A-Za-z0-9+/=_-]+/gi, (uri) =>
    isGenuineImageDataUri(uri) ? " " : uri.slice(uri.indexOf(",") + 1),
  );

  BASE64_CANDIDATE_RE.lastIndex = 0;
  let bm: RegExpExecArray | null;
  while ((bm = BASE64_CANDIDATE_RE.exec(cleaned)) !== null) {
    const token = bm[0];
    if (seen.has(token)) continue;
    const decoded = decodeBase64Flexible(token);
    if (!decoded || !isPrintableAsciiOrUtf8(decoded)) continue;
    const found = matchesRawSecretOrCard(normalizeForScan(decoded));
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
    if (!/%[0-9A-Fa-f]{2}/.test(token) || seen.has(token)) continue;
    try {
      const decoded = decodeURIComponent(token);
      const found = matchesRawSecretOrCard(normalizeForScan(decoded));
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
  if (hit.ruleId === "PII_KOREAN_RRN") {
    const digits = hit.match.replace(/\D/g, "");
    const tail = digits.slice(-2);
    return `rrn ******-*****${tail} (${digits.length} digits)`;
  }
  if (hit.kind === "secret") {
    const len = hit.match.length;
    if (len <= 6) return `***(${len} chars)`;
    return `${hit.match.slice(0, 4)}…(${len} chars)`;
  }
  return hit.match;
}

/** Scans text for common secrets, obfuscated tokens, Luhn-validated cards, phones, RRNs, and confidential markers. */
export function detectSensitiveItems(text: string): SensitiveHit[] {
  const hits: SensitiveHit[] = [];
  if (!text) return hits;

  const normalized = normalizeForScan(text);
  const seen = new Set<string>();
  const matchedValues = new Set<string>();
  const pushUnique = (hit: SensitiveHit) => {
    const key = `${hit.ruleId}:${hit.match}`;
    if (seen.has(key)) return;
    seen.add(key);
    hits.push(hit);
  };

  for (const p of API_KEY_PATTERNS) {
    if (p.regex === PEM_CLOSED_RE && !normalized.includes("-----END ")) continue;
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

  // Strip already matched PEM blocks before running credential assignment regex to avoid double-hits inside keys.
  const withoutPem = runPemPatterns(normalized)
    ? normalized.replace(PEM_CLOSED_RE, " ").replace(PEM_TRUNC_RE, " ")
    : normalized;
  for (const ca of findCredentialAssignments(withoutPem)) {
    if (matchedValues.has(ca.value) || matchedValues.has(ca.full)) continue;
    pushUnique({
      ruleId: "SECRET_ENV_ASSIGNMENT",
      label: ca.isKorean ? "Korean credential assignment" : "Credential / env assignment",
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

  RRN_PATTERN.lastIndex = 0;
  let rm: RegExpExecArray | null;
  while ((rm = RRN_PATTERN.exec(normalized)) !== null) {
    const yy = Number(rm[1]);
    const mm = Number(rm[2]);
    const dd = Number(rm[3]);
    const gd = Number(rm[4]);
    if (isValidRrnDate(yy, mm, dd, gd)) {
      pushUnique({ ruleId: "PII_KOREAN_RRN", label: "Korean Resident Registration Number (RRN format)", match: rm[0], kind: "pii" });
    }
  }

  PHONE_PATTERN.lastIndex = 0;
  let pm: RegExpExecArray | null;
  while ((pm = PHONE_PATTERN.exec(normalized)) !== null) {
    pushUnique({ ruleId: "PII_PHONE_NUMBER", label: "Korean mobile phone number", match: pm[0], kind: "pii" });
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

function redactOnePass(input: string): { redacted: string; count: number } {
  let out = normalizeForScan(input);
  let count = 0;

  // 1. Specific token & full-block PEM patterns first
  for (const p of API_KEY_PATTERNS) {
    if (p.regex === PEM_CLOSED_RE && !out.includes("-----END ")) continue;
    p.regex.lastIndex = 0;
    out = out.replace(p.regex, (match) => {
      if (p.validate && !p.validate(match)) return match;
      count += 1;
      return p.replaceValueOnly ? p.replaceValueOnly(match) : `[REDACTED_${p.ruleId}]`;
    });
  }

  // 2. Obfuscated Base64 / Base64URL / URL-encoded secrets (single-pass replacement, O(N))
  const obHits = detectObfuscatedSecrets(out);
  if (obHits.length > 0) {
    const obSet = new Set(obHits.map((h) => h.match));
    const replacer = (tok: string) => {
      if (!obSet.has(tok)) return tok;
      count += 1;
      return "[REDACTED_SECRET_OBFUSCATED_ENCODING]";
    };
    out = out.replace(BASE64_CANDIDATE_RE, replacer);
    out = out.replace(URL_ENC_CANDIDATE_RE, (tok) => {
      if (!obSet.has(tok)) return tok;
      count += 1;
      return "[REDACTED_SECRET_OBFUSCATED_ENCODING]";
    });
  }

  // 3. Credential key-value / env / JSON / Korean assignments (replaces ONLY the value, preserving quotes & structure)
  const replaceAssign = (re: RegExp, isKorean: boolean) => {
    re.lastIndex = 0;
    out = out.replace(
      re,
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
        const trailing = source.slice(endIdx, endIdx + 32);
        if (isPlaceholderSecretValue(value, sep, trailing, wasQuoted, isKorean)) return full;
        count += 1;
        const valQuote = dqVal !== undefined ? '"' : sqVal !== undefined ? "'" : "";
        return `${keyQuote}${keyName}${keyQuote}${sep}${valQuote}[REDACTED_SECRET_ENV_ASSIGNMENT]${valQuote}`;
      },
    );
  };
  replaceAssign(CRED_ASSIGNMENT_RE, false);
  replaceAssign(KO_CRED_ASSIGNMENT_RE, true);

  // 4. Luhn-valid payment card numbers
  CARD_CANDIDATE_PATTERN.lastIndex = 0;
  out = out.replace(CARD_CANDIDATE_PATTERN, (candidate) => {
    const digits = candidate.replace(/[ -]/g, "");
    if (!passesLuhn(digits)) return candidate;
    count += 1;
    return "[REDACTED_CARD_NUMBER]";
  });

  // 5. Korean Resident Registration Numbers (RRN)
  RRN_PATTERN.lastIndex = 0;
  out = out.replace(RRN_PATTERN, (match, yy, mm, dd, gd) => {
    if (!isValidRrnDate(Number(yy), Number(mm), Number(dd), Number(gd))) return match;
    count += 1;
    return "[REDACTED_KOREAN_RRN]";
  });

  // 6. Korean mobile phone numbers
  PHONE_PATTERN.lastIndex = 0;
  out = out.replace(PHONE_PATTERN, () => {
    count += 1;
    return "[REDACTED_PHONE]";
  });

  return { redacted: out, count };
}

/** Replaces detected secrets, obfuscated tokens, credential values, and PII tokens idempotently (bounded fixed-point). */
export function redactSensitiveText(text: string): { redacted: string; count: number } {
  let current = text;
  let total = 0;
  for (let pass = 0; pass < 3; pass += 1) {
    const res = redactOnePass(current);
    total += res.count;
    if (res.count === 0 || res.redacted === current) {
      return { redacted: res.redacted, count: total };
    }
    current = res.redacted;
  }
  return { redacted: current, count: total };
}

/** Sanitizes every user-visible field of a Finding so no raw secret/PII/ouid ever enters receipts, PNG cards, or localStorage. */
export function sanitizeFinding(f: Finding): Finding {
  const clean = (s: string) => stripOuidParams(redactSensitiveText(s).redacted).cleaned;
  return {
    ...f,
    title: clean(f.title),
    evidence: clean(f.evidence),
    explanation: clean(f.explanation),
    suggestedFix: clean(f.suggestedFix),
  };
}

function canonicalDomain(domain: string): string {
  const trimmed = domain.trim().replace(/^[.]+|[>"'.,;)\s]+$/g, "").toLowerCase();
  if (!trimmed) return "";
  try {
    return new URL(`http://${trimmed}`).hostname.toLowerCase();
  } catch {
    return trimmed;
  }
}

/** Normalizes an org domain (strips scheme, local-part, path, trailing punctuation; converts IDN to Punycode ASCII). */
export function normalizeDomain(raw: string): string {
  const cleaned = stripZeroWidth(raw)
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/^.*@/, "")
    .split(/[/?#]/)[0];
  return canonicalDomain(cleaned);
}

/** Extracts a bare email address from raw text or RFC 5322 display-name form (`Me <me@acme.com>`). */
export function extractEmailAddress(raw: string): string {
  const cleaned = stripZeroWidth(raw).trim();
  const angleMatches = [...cleaned.matchAll(/<([^<>\s]+@[^<>\s]+)>/g)];
  const candidate = (angleMatches.length > 0 ? angleMatches[angleMatches.length - 1][1] : cleaned)
    .replace(/^["'<(\s]+/, "")
    .replace(/[>"'.,;)\s]+$/, "");
  const addrMatch = candidate.match(/[^\s"'<>@,;:]+@[^\s"'<>@,;:]+/);
  if (!addrMatch) return "";
  const at = addrMatch[0].lastIndexOf("@");
  const local = addrMatch[0].slice(0, at);
  const dom = canonicalDomain(addrMatch[0].slice(at + 1));
  return dom ? `${local.toLowerCase()}@${dom}` : "";
}

/** Extracts normalized lowercase Punycode domain from plain or RFC 5322 display-name email addresses. */
export function extractEmailDomain(email: string): string {
  const addr = extractEmailAddress(email);
  const at = addr.lastIndexOf("@");
  if (at === -1 || at === addr.length - 1) return "";
  return canonicalDomain(addr.slice(at + 1));
}

export interface SenderAnalysis {
  valid: boolean;
  address: string;
  domain: string;
  multipleDetected: boolean;
  reason?: string;
}

/** Strict single-mailbox analyzer for From/sender field (blocks multi-`<>` & multi-address spoofing). */
export function analyzeSenderField(raw: string): SenderAnalysis {
  const cleaned = stripZeroWidth(raw).trim();
  if (!cleaned) return { valid: false, address: "", domain: "", multipleDetected: false, reason: "empty" };
  const openAngles = (cleaned.match(/</g) ?? []).length;
  const closeAngles = (cleaned.match(/>/g) ?? []).length;
  const angleBlocks = [...cleaned.matchAll(/<([^<>]+)>/g)];
  if (angleBlocks.length > 1 || openAngles > 1 || closeAngles > 1 || openAngles !== closeAngles) {
    return { valid: false, address: "", domain: "", multipleDetected: true, reason: "multiple or nested angle-bracket blocks" };
  }
  const parsed = parseRecipientList(cleaned);
  if (parsed.addresses.length > 1) {
    return { valid: false, address: "", domain: "", multipleDetected: true, reason: "multiple addresses in sender" };
  }
  if (parsed.addresses.length === 0 || parsed.unparseable.length > 0) {
    return { valid: false, address: "", domain: "", multipleDetected: false, reason: "invalid mailbox syntax" };
  }
  const addr = parsed.addresses[0];
  const dom = extractEmailDomain(addr);
  return { valid: Boolean(dom && dom.includes(".")), address: addr, domain: dom, multipleDetected: false };
}

function splitMailboxTokens(raw: string): string[] {
  const out: string[] = [];
  let cur = "";
  let inQuotes = false;
  let angleDepth = 0;
  for (let i = 0; i < raw.length; i += 1) {
    const ch = raw[i];
    if (ch === '"' && raw[i - 1] !== "\\") {
      inQuotes = !inQuotes;
      cur += ch;
    } else if (!inQuotes && ch === "<") {
      angleDepth += 1;
      cur += ch;
    } else if (!inQuotes && ch === ">") {
      angleDepth = Math.max(0, angleDepth - 1);
      cur += ch;
    } else if (!inQuotes && angleDepth === 0 && (ch === "," || ch === ";" || ch === "\n" || ch === "\r")) {
      const t = cur.trim();
      if (t) out.push(t);
      cur = "";
    } else {
      cur += ch;
    }
  }
  const tail = cur.trim();
  if (tail) out.push(tail);
  return out;
}

export interface ParsedRecipients {
  addresses: string[];
  unparseable: string[];
}

/**
 * RFC 5322-aware recipient parser supporting quoted display names (`"ceo@northwind.example" <attacker@evil.com>`),
 * Unicode/IDN domains (converted to Punycode ASCII), and reporting unparseable entries instead of silently dropping them.
 */
export function parseRecipientList(raw: string): ParsedRecipients {
  const cleaned = stripZeroWidth(raw);
  const tokens = splitMailboxTokens(cleaned);
  const addresses: string[] = [];
  const unparseable: string[] = [];
  const seen = new Set<string>();

  for (const tok of tokens) {
    const angleMatches = [...tok.matchAll(/<([^<>]+)>/g)];
    let target = "";
    if (angleMatches.length > 1) {
      unparseable.push(tok);
      continue;
    } else if (angleMatches.length === 1) {
      target = angleMatches[0][1].trim();
    } else {
      // Strip leading quoted display name ONLY if followed by whitespace + mailbox
      const withoutLeadingQuoted = tok.replace(/^"(?:[^"\\]|\\.)*"\s+/, "").trim();
      // If whitespace-separated bare addresses remain, treat each separately
      const subParts = withoutLeadingQuoted.split(/\s+/).filter(Boolean);
      if (subParts.length > 1 && subParts.every((s) => s.includes("@"))) {
        for (const sp of subParts) {
          const cleanSp = sp.replace(/^["'<(\s]+|[>"'.,;)\s]+$/g, "");
          const at = cleanSp.lastIndexOf("@");
          if (at <= 0 || at === cleanSp.length - 1) {
            unparseable.push(sp);
            continue;
          }
          const dom = canonicalDomain(cleanSp.slice(at + 1));
          if (!dom || !dom.includes(".")) {
            unparseable.push(sp);
            continue;
          }
          const addr = `${cleanSp.slice(0, at).toLowerCase()}@${dom}`;
          if (!seen.has(addr)) {
            seen.add(addr);
            addresses.push(addr);
          }
        }
        continue;
      }
      target = withoutLeadingQuoted.replace(/^["'<(\s]+|[>"'.,;)\s]+$/g, "");
    }

    const at = target.lastIndexOf("@");
    if (at <= 0 || at === target.length - 1 || /\s/.test(target.slice(at + 1))) {
      unparseable.push(tok);
      continue;
    }
    const local = target.slice(0, at).trim();
    const dom = canonicalDomain(target.slice(at + 1));
    if (!local || !dom || !dom.includes(".")) {
      unparseable.push(tok);
      continue;
    }
    const addr = `${local.toLowerCase()}@${dom}`;
    if (!seen.has(addr)) {
      seen.add(addr);
      addresses.push(addr);
    }
  }

  return { addresses, unparseable };
}

/** Backwards-compatible wrapper returning normalized parsed email addresses. */
export function parseEmails(raw: string): string[] {
  return parseRecipientList(raw).addresses;
}
