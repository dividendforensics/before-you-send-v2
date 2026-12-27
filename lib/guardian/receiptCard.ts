// 2x HiDPI browser Canvas PNG renderer for Before You Send 2.0 Pre-Action Audit Receipts.
// Safe to import in SSR (returns "" when document is unavailable).

import { redactSensitiveText } from "./secrets.ts";
import type { ApprovalRecord, GuardianReport } from "./types.ts";

function sanitizeLine(raw: string): string {
  return redactSensitiveText(String(raw).replace(/[\r\n\t]+/g, " ")).redacted;
}

function truncateToWidth(ctx: CanvasRenderingContext2D, text: string, maxWidthPx: number): string {
  const safe = sanitizeLine(text);
  if (typeof ctx.measureText !== "function") {
    const approxMax = Math.max(20, Math.floor(maxWidthPx / 10));
    return safe.length > approxMax ? `${safe.slice(0, approxMax - 1)}…` : safe;
  }
  if (ctx.measureText(safe).width <= maxWidthPx) return safe;
  let lo = 0;
  let hi = safe.length;
  while (lo < hi) {
    const mid = Math.ceil((lo + hi) / 2);
    if (ctx.measureText(`${safe.slice(0, mid)}…`).width <= maxWidthPx) lo = mid;
    else hi = mid - 1;
  }
  return lo <= 1 ? "…" : `${safe.slice(0, lo)}…`;
}

/** Renders a crisp 2x HiDPI (1200x670 logical) PNG data URL summarizing an approved audit receipt (no raw secret evidence). */
export function renderGuardianReceiptPng(report: GuardianReport, record: ApprovalRecord): string {
  if (typeof document === "undefined") return "";
  const logicalW = 1200;
  const logicalH = 670;
  const scale = 2;
  const canvas = document.createElement("canvas");
  canvas.width = logicalW * scale;
  canvas.height = logicalH * scale;
  const ctx = canvas.getContext("2d");
  if (!ctx) return "";
  if (typeof ctx.scale === "function") {
    ctx.scale(scale, scale);
  }

  const accent =
    report.gateDecision === "HOLD"
      ? "#dc2626"
      : report.gateDecision === "REVIEW"
        ? "#d97706"
        : "#15803d";

  // Background
  ctx.fillStyle = "#0f172a";
  ctx.fillRect(0, 0, logicalW, logicalH);

  // Subtle card surface
  ctx.fillStyle = "#111c33";
  ctx.fillRect(40, 40, 1120, 590);
  ctx.strokeStyle = "#334155";
  ctx.lineWidth = 2;
  ctx.strokeRect(40, 40, 1120, 590);

  // Top accent bar
  ctx.fillStyle = accent;
  ctx.fillRect(40, 40, 1120, 10);

  // Eyebrow
  ctx.fillStyle = "#93c5fd";
  ctx.font = "bold 18px system-ui, -apple-system, Segoe UI, sans-serif";
  ctx.fillText("BEFORE YOU SEND 2.0  ·  PRE-ACTION AUDIT RECEIPT", 84, 100);

  // Decision badge
  ctx.fillStyle = accent;
  ctx.fillRect(910, 74, 206, 44);
  ctx.fillStyle = "#ffffff";
  ctx.font = "bold 20px system-ui, -apple-system, Segoe UI, sans-serif";
  ctx.textAlign = "center";
  ctx.fillText(`GATE: ${report.gateDecision}`, 1013, 103);
  ctx.textAlign = "left";

  // Workflow headline
  ctx.fillStyle = "#f8fafc";
  ctx.font = "bold 36px system-ui, -apple-system, Segoe UI, sans-serif";
  const wfLabel =
    report.workflow === "email"
      ? "Outbound Email Pre-Send Gate"
      : report.workflow === "share"
        ? "Share, Cloud ACL & Billing Gate"
        : "Submission Unique-ID & Deadline Gate";
  ctx.fillText(wfLabel, 84, 162);

  // Metadata strip (explicitly marks HOLD overrides so exported cards cannot look like clean passes)
  const blocks = report.findings.filter((f) => f.severity === "block").length;
  const warns = report.findings.filter((f) => f.severity === "warn").length;
  const overrideSuffix =
    report.gateDecision === "HOLD" && record.acknowledgedFindingIds.length > 0
      ? ` · OVERRIDE: ${record.acknowledgedFindingIds.length} BLOCK(S) ACKED`
      : "";

  ctx.fillStyle = "#cbd5e1";
  ctx.font = "18px ui-monospace, SFMono-Regular, Menlo, monospace";
  ctx.fillText(`INPUT SHA-256 : ${record.reportInputSha256.slice(0, 32)}…`, 84, 214);
  ctx.fillText(`RECEIPT SHA256: ${record.receiptSha256.slice(0, 32)}…`, 84, 244);
  ctx.fillText(
    truncateToWidth(
      ctx,
      `FINDINGS      : ${report.findings.length} total (${blocks} block, ${warns} warn) · Auto-fix: ${record.appliedAutoFix ? "yes" : "no"}${overrideSuffix}`,
      1030,
    ),
    84,
    274,
  );
  ctx.fillText(
    truncateToWidth(ctx, `ENGINE        : ${report.engineMode} · Approved: ${record.approvedAt}`, 1030),
    84,
    304,
  );

  // Divider
  ctx.strokeStyle = "#334155";
  ctx.beginPath();
  ctx.moveTo(84, 330);
  ctx.lineTo(1116, 330);
  ctx.stroke();

  // Top findings summary
  ctx.fillStyle = "#94a3b8";
  ctx.font = "bold 16px system-ui, -apple-system, Segoe UI, sans-serif";
  ctx.fillText("SUMMARY OF VERIFIED FINDINGS", 84, 364);

  const visible = report.findings.slice(0, 5);
  if (visible.length === 0) {
    ctx.fillStyle = "#86efac";
    ctx.font = "20px system-ui, -apple-system, Segoe UI, sans-serif";
    ctx.fillText("No blocking or warning rules fired for supplied data (common formats only; not guaranteed safe).", 84, 408);
  } else {
    visible.forEach((f, i) => {
      const y = 400 + i * 32;
      ctx.fillStyle = f.severity === "block" ? "#fca5a5" : "#fde68a";
      ctx.font = "bold 16px ui-monospace, SFMono-Regular, Menlo, monospace";
      ctx.fillText(`[${f.severity.toUpperCase()}]`, 84, y);
      ctx.fillStyle = "#e2e8f0";
      ctx.font = "17px system-ui, -apple-system, Segoe UI, sans-serif";
      const line = truncateToWidth(ctx, `${f.title} (${f.ruleId})`, 948);
      ctx.fillText(line, 164, y, 948);
    });
    if (report.findings.length > 5) {
      ctx.fillStyle = "#94a3b8";
      ctx.font = "15px system-ui, -apple-system, Segoe UI, sans-serif";
      ctx.fillText(`+ ${report.findings.length - 5} additional finding(s) recorded in JSON audit log.`, 84, 562);
    }
  }

  // Scope boundary footer
  ctx.fillStyle = "#94a3b8";
  ctx.font = "14px system-ui, -apple-system, Segoe UI, sans-serif";
  const footer = truncateToWidth(ctx, `Scope: ${report.scopeNotice}`, 1030);
  ctx.fillText(footer, 84, 602, 1030);

  return canvas.toDataURL("image/png");
}
