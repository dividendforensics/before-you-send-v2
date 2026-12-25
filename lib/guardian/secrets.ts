// Deterministic secret, credential, PII, and sensitive-strategy detectors.

export interface SensitiveHit {
  ruleId: string;
  label: string;
  match: string;
  kind: "secret" | "pii" | "strategy" | "url_param";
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

/** Scans text for verbatim secrets, Luhn-validated cards, phone numbers, and confidential markers. */
export function detectSensitiveItems(text: string): SensitiveHit[] {
  const hits: SensitiveHit[] = [];
  if (!text) return hits;

  for (const p of API_KEY_PATTERNS) {
    p.regex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = p.regex.exec(text)) !== null) {
      hits.push({ ruleId: p.ruleId, label: p.label, match: m[0], kind: "secret" });
    }
  }

  CARD_CANDIDATE_PATTERN.lastIndex = 0;
  let cm: RegExpExecArray | null;
  while ((cm = CARD_CANDIDATE_PATTERN.exec(text)) !== null) {
    const digits = cm[0].replace(/[ -]/g, "");
    if (passesLuhn(digits)) {
      hits.push({ ruleId: "PII_CARD_NUMBER", label: "Payment card number (Luhn valid)", match: cm[0], kind: "pii" });
    }
  }

  PHONE_PATTERN.lastIndex = 0;
  let pm: RegExpExecArray | null;
  while ((pm = PHONE_PATTERN.exec(text)) !== null) {
    hits.push({ ruleId: "PII_PHONE_NUMBER", label: "Personal mobile phone number", match: pm[0], kind: "pii" });
  }

  for (const rx of STRATEGY_MARKERS) {
    rx.lastIndex = 0;
    let sm: RegExpExecArray | null;
    while ((sm = rx.exec(text)) !== null) {
      hits.push({ ruleId: "STRATEGY_CONFIDENTIAL_MARKER", label: "Confidential / unreleased strategy marker", match: sm[0], kind: "strategy" });
    }
  }

  OUID_PATTERN.lastIndex = 0;
  let om: RegExpExecArray | null;
  while ((om = OUID_PATTERN.exec(text)) !== null) {
    hits.push({ ruleId: "URL_OUID_PARAM", label: "Google account identifier parameter (ouid)", match: om[0], kind: "url_param" });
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

/** Replaces detected secrets and PII tokens with deterministic redaction placeholders. */
export function redactSensitiveText(text: string): { redacted: string; count: number } {
  let out = text;
  let count = 0;

  for (const p of API_KEY_PATTERNS) {
    p.regex.lastIndex = 0;
    out = out.replace(p.regex, () => {
      count += 1;
      return `[REDACTED_${p.ruleId}]`;
    });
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
