import { isIP } from "node:net";

// Best-effort limits so a public URL can't run up the Bedrock bill.
// They live in one server instance's memory, so a restart resets them and several instances each keep their own count:
// a speed bump, not a hard quota. An AWS Budgets alert only emails you; it does not stop spending (see README "Cost safety").
// When a limit is reached the app does not refuse: it answers with the built-in rules, which cost nothing,
// so the app keeps working for everyone (including judges) while Bedrock calls stop.
const hits = new Map<string, number[]>();
let all: number[] = [];

const WINDOW_MS = 10 * 60 * 1000;
function num(name: string, fallback: number): number {
  const n = Number(process.env[name]);
  return Number.isFinite(n) && n > 0 ? n : fallback;
}
// Per connection and for everyone together. Raise them only for a private measuring run (see eval/RESULTS.md).
const PER_IP = () => num("RATE_LIMIT_PER_IP", 30);
const TOTAL = () => num("RATE_LIMIT_TOTAL", 300);

/** "ok" when this call may use Bedrock; otherwise which limit was reached. */
export type Allowance = "ok" | "per_ip" | "total";

export function allowAi(ip: string, windowMs = WINDOW_MS): Allowance {
  const now = Date.now();
  all = all.filter((t) => now - t < windowMs);
  const recent = (hits.get(ip) ?? []).filter((t) => now - t < windowMs);
  hits.set(ip, recent);
  if (recent.length >= PER_IP()) return "per_ip";
  if (all.length >= TOTAL()) return "total";
  recent.push(now);
  all.push(now);
  if (hits.size > 5000) hits.clear();
  return "ok";
}

// Keep for tests and callers that only need yes or no.
export function allow(ip: string): boolean {
  return allowAi(ip) === "ok";
}

// Dedicated in-memory rate limiter for deterministic $0 Guardian routes.
// Isolated from Bedrock's allowAi() store and intentionally has NO global/total cap,
// so traffic from many visitors/judges never blocks a new visitor or drains Bedrock quota.
const guardianHits = new Map<string, number[]>();
const GUARDIAN_PER_IP = () => num("GUARDIAN_RATE_LIMIT_PER_IP", 300);

export interface GuardianRateResult {
  allowed: boolean;
  retryAfterSec: number;
  remaining: number;
  limit: number;
}

export function allowGuardian(ip: string, windowMs = WINDOW_MS): GuardianRateResult {
  const now = Date.now();
  const limit = GUARDIAN_PER_IP();
  const recent = (guardianHits.get(ip) ?? []).filter((t) => now - t < windowMs);
  if (recent.length >= limit) {
    guardianHits.set(ip, recent);
    const oldest = recent[0] ?? now;
    const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
    return { allowed: false, retryAfterSec, remaining: 0, limit };
  }
  recent.push(now);
  guardianHits.set(ip, recent);
  if (guardianHits.size > 10000) {
    for (const [k, times] of guardianHits) {
      const pruned = times.filter((t) => now - t < windowMs);
      if (pruned.length === 0) guardianHits.delete(k);
      else guardianHits.set(k, pruned);
    }
    if (guardianHits.size > 20000) {
      const excess = guardianHits.size - 20000;
      let removed = 0;
      for (const k of guardianHits.keys()) {
        guardianHits.delete(k);
        removed += 1;
        if (removed >= excess) break;
      }
    }
  }
  return { allowed: true, retryAfterSec: 0, remaining: Math.max(0, limit - recent.length), limit };
}

export function _resetGuardianRateLimitForTests(): void {
  guardianHits.clear();
}

function isValidPort(p: string): boolean {
  const n = Number(p);
  return Number.isInteger(n) && n >= 1 && n <= 65535;
}

function canonicalizeIp(ip: string): string {
  const lower = ip.toLowerCase();
  const mapped = lower.match(/^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/);
  if (mapped && isIP(mapped[1]) === 4) return mapped[1];
  return lower;
}

function normalizeClientIp(raw: string | null | undefined): string {
  if (!raw) return "";
  const s = raw.replace(/^[\s"']+|[\s"']+$/g, "");
  if (!s || s.includes("%")) return ""; // Reject IPv6 zone IDs to prevent bucket splitting.
  // Bare IPv4 or IPv6 (preserves bare 2001:db8::1234 without stripping last segment!)
  if (isIP(s) !== 0) return canonicalizeIp(s);
  // Bracketed IPv6 with optional port: [2001:db8::1]:54321
  const bracketed = s.match(/^\[([^\]]+)\](?::(\d{1,5}))?$/);
  if (bracketed && !bracketed[1].includes("%") && isIP(bracketed[1]) === 6 && (!bracketed[2] || isValidPort(bracketed[2]))) {
    return canonicalizeIp(bracketed[1]);
  }
  // IPv4 with port: 203.0.113.10:54321
  const v4Port = s.match(/^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/);
  if (v4Port && isIP(v4Port[1]) === 4 && isValidPort(v4Port[2])) return v4Port[1];
  // CloudFront IPv6 (incl. IPv4-mapped) with port
  const v6Port = s.match(/^([0-9a-fA-F:.]+):(\d{1,5})$/);
  if (v6Port && isIP(v6Port[1]) === 6 && isValidPort(v6Port[2])) return canonicalizeIp(v6Port[1]);
  return "";
}

/**
 * The caller's address. The left end of X-Forwarded-For is whatever the caller chose to send,
 * so it is never used. The right end is the address the last proxy in front of the app saw.
 * Only trust cloudfront-viewer-address when explicitly enabled via TRUST_CLOUDFRONT_VIEWER_ADDRESS=1.
 */
export function clientIp(req: Request): string {
  if (process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS === "1") {
    const viewer = normalizeClientIp(req.headers.get("cloudfront-viewer-address"));
    if (viewer) return viewer;
  }
  const chain = (req.headers.get("x-forwarded-for") ?? "")
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean);
  if (chain.length > 0) {
    // Only trust the rightmost proxy-appended hop; never fall back to attacker-controlled left entries!
    const last = normalizeClientIp(chain[chain.length - 1]);
    return last || "local";
  }
  const realIp = normalizeClientIp(req.headers.get("x-real-ip"));
  return realIp || "local";
}
