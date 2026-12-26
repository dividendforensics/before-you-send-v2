// Strict ISO-8601 calendar & timezone timestamp validator.
// Prevents V8 Date.parse rollover bugs (e.g. 2026-02-30 -> 2026-03-02, 2026-04-31 -> 2026-05-01)
// and catches timezone-less strings that shift 9 hours between KST browsers and UTC servers.

export type StrictIsoResult =
  | { ok: true; ms: number }
  | { ok: false; reason: "empty" | "invalid_format" | "impossible_calendar_date" | "missing_timezone" };

const STRICT_ISO_RE =
  /^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2})(?:\.(\d{1,9}))?)?(Z|[+-]\d{2}:?\d{2})?)?$/i;

/**
 * Parses an ISO-8601 timestamp strictly:
 * - Rejects non-ISO garbage ("not-a-date", "1")
 * - Rejects impossible calendar dates (2026-02-30, 2025-02-29, 2026-04-31)
 * - Accepts leap day 2028-02-29
 * - Rejects date-only or offset-less timestamps (missing explicit Z / ±HH:MM timezone)
 */
export function parseStrictIsoTimestamp(raw: string): StrictIsoResult {
  if (typeof raw !== "string") return { ok: false, reason: "invalid_format" };
  const s = raw.trim();
  if (!s) return { ok: false, reason: "empty" };

  const m = s.match(STRICT_ISO_RE);
  if (!m) return { ok: false, reason: "invalid_format" };

  const year = Number(m[1]);
  const month = Number(m[2]);
  const day = Number(m[3]);
  const hasTime = m[4] !== undefined;
  const hour = hasTime ? Number(m[4]) : 0;
  const minute = hasTime ? Number(m[5]) : 0;
  const second = m[6] !== undefined ? Number(m[6]) : 0;
  const fracStr = m[7] ?? "";
  const tz = m[8];

  if (month < 1 || month > 12 || day < 1 || day > 31) {
    return { ok: false, reason: "impossible_calendar_date" };
  }

  // Calendar round-trip verification (rejects Feb 30, non-leap Feb 29, Apr 31, etc.)
  const calCheck = new Date(Date.UTC(year, month - 1, day));
  if (
    calCheck.getUTCFullYear() !== year ||
    calCheck.getUTCMonth() !== month - 1 ||
    calCheck.getUTCDate() !== day
  ) {
    return { ok: false, reason: "impossible_calendar_date" };
  }

  if (hour > 23 || minute > 59 || second > 59) {
    return { ok: false, reason: "invalid_format" };
  }

  if (!hasTime || !tz) {
    return { ok: false, reason: "missing_timezone" };
  }

  let offsetMs = 0;
  if (tz.toUpperCase() !== "Z") {
    const sign = tz[0] === "-" ? -1 : 1;
    const digits = tz.slice(1).replace(":", "");
    const oh = Number(digits.slice(0, 2));
    const om = Number(digits.slice(2, 4));
    if (oh > 14 || om > 59 || (oh === 14 && om > 0)) {
      return { ok: false, reason: "invalid_format" };
    }
    offsetMs = sign * (oh * 60 + om) * 60 * 1000;
  }

  const fracMs = fracStr ? Math.floor(Number(`0.${fracStr}`) * 1000) : 0;
  const utcMs = Date.UTC(year, month - 1, day, hour, minute, second, fracMs) - offsetMs;
  if (!Number.isFinite(utcMs)) return { ok: false, reason: "invalid_format" };

  return { ok: true, ms: utcMs };
}
