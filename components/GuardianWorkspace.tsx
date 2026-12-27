"use client";

import { useEffect, useMemo, useState } from "react";
import Checker from "@/components/Checker";
import { findSpan, pieces, type Span } from "@/lib/highlight.ts";
import {
  DEMO_EMAIL_PRESET,
  EMAIL_PRESET,
  SCOPE_BOUNDARY_NOTICE,
  SHARE_PRESET,
  SUBMISSION_PRESET,
  autoFixEmailInput,
  canonicalStringify,
  computeLineDiff,
  createApproval,
  detectSensitiveItems,
  emptyPersistedGuardianState,
  normalizeEmailInput,
  normalizeShareInput,
  normalizeSubmissionInput,
  parseSavedGuardianState,
  redactSensitiveText,
  renderGuardianReceiptPng,
  sha256Hex,
  stripOuidParams,
  verifyApproval,
  type ApprovalRecord,
  type EmailGateInput,
  type ExecutionResult,
  type Finding,
  type GuardianReport,
  type GuardianWorkflow,
  type PersistedGuardianState,
  type SavedGuardianReceipt,
  type ShareGateInput,
  type SubmissionGateInput,
} from "@/lib/guardian/index.ts";
import type { SplitResult, VerifyResult } from "@/lib/types.ts";

type TabId = GuardianWorkflow | "factcheck";

const STORAGE_KEY = "bys_v2_state_v1";

const EMPTY_EMAIL: EmailGateInput = {
  senderEmail: "",
  expectedOrgDomain: "",
  recipients: "",
  subject: "",
  body: "",
  attachments: "",
  sourceFacts: "",
  spendApproved: false,
};

const EMPTY_SHARE: ShareGateInput = {
  rawPayload: "",
  creditExpiryIso: "",
  judgingEndIso: "",
  allowPublicFilenames: "",
};

const EMPTY_SUBMISSION: SubmissionGateInput = {
  competitionName: "",
  competitionId: "",
  existingSubmissions: "",
  existingSubmissionIds: "",
  maxEntriesPerPerson: 1,
  nowIso: "",
  buildWindowStartIso: "",
  deadlineIso: "",
  preKickoffCodeRule: "unknown",
  candidateCommitCountBeforeKickoff: 0,
  youtubeTitle: "",
  youtubeDescription: "",
  requiredHashtag: "",
  hashtagAtStart: false,
  videoDurationSec: 0,
  maxVideoSec: 180,
  freeCreditExpiryIso: "",
  judgingEndIso: "",
  hasLicense: false,
};

interface EmailFactState {
  mode: "ai" | "offline" | "unavailable";
  limited: string;
  aiFailed: boolean;
  disagreements: number;
  quotes: string[];
  claimTexts: string[];
  verifications: VerifyResult[];
}

function currentInputHash(
  tab: GuardianWorkflow,
  email: EmailGateInput,
  share: ShareGateInput,
  submission: SubmissionGateInput,
): string {
  const payload =
    tab === "email"
      ? normalizeEmailInput(email)
      : tab === "share"
        ? normalizeShareInput(share)
        : normalizeSubmissionInput(submission);
  return sha256Hex(canonicalStringify(payload));
}

async function safeReadJson(res: Response): Promise<Record<string, unknown> | null> {
  const text = await res.text();
  if (!text) return null;
  try {
    return JSON.parse(text) as Record<string, unknown>;
  } catch {
    return null;
  }
}

function decisionLabel(decision: GuardianReport["gateDecision"]): string {
  if (decision === "HOLD") return "HOLD — Blocking risk detected";
  if (decision === "REVIEW") return "REVIEW — Warnings to inspect";
  return "CLEAR — No issues detected in supplied data";
}

function copyToClipboard(text: string, onDone: (msg: string) => void) {
  if (typeof navigator !== "undefined" && navigator.clipboard?.writeText) {
    navigator.clipboard
      .writeText(text)
      .then(() => onDone("Copied to clipboard."))
      .catch(() => onDone("Copy failed — select and copy manually."));
  } else {
    onDone("Clipboard unavailable — select and copy manually.");
  }
}

function findingPriority(f: Finding): number {
  if (f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION") return 0;
  if (f.ruleId === "EMAIL_SECRET_OR_PII" && f.severity === "block") return 1;
  if (f.ruleId === "EMAIL_RISKY_ATTACHMENT") return 2;
  if (f.severity === "block") return 3;
  if (f.severity === "warn") return 4;
  return 5;
}

function plainEmailSummary(f: Finding): { title: string; why: string; action: string } {
  if (f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION") {
    return {
      title: "Wrong number compared to your source",
      why: "A figure in your email disagrees with the source paragraph you pasted.",
      action: f.autoFixable ? "Fix it for me: replaces it with the source figure." : "Needs your review against the source.",
    };
  }
  if (f.ruleId === "EMAIL_SECRET_OR_PII") {
    return {
      title: f.title.includes("key") || f.title.includes("API") ? "API key in email body" : f.title,
      why: "Sending keys, passwords, or private details in plain email exposes them.",
      action: f.autoFixable ? "Fix it for me: removes and masks it in the draft." : "Needs your review before sending.",
    };
  }
  if (f.ruleId === "EMAIL_RISKY_ATTACHMENT") {
    return {
      title: f.title.replace("Sensitive attachment filename detected: ", "Risky attachment: "),
      why: "This file often stores private credentials, tokens, or internal settings.",
      action: f.autoFixable ? "Fix it for me: removes this file from your attachments." : "Remove this file before sending.",
    };
  }
  return {
    title: f.title,
    why: f.explanation,
    action: f.autoFixable ? `Fix it for me: ${f.suggestedFix}` : `Needs your review: ${f.suggestedFix}`,
  };
}

function parseAttachments(raw: string): string[] {
  return raw
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function extractClaimFromExplanation(explanation: string): string {
  const m = explanation.match(/^Draft states "([^"]+)"/);
  return m ? m[1] : "";
}

export default function GuardianWorkspace() {
  const [tab, setTab] = useState<TabId>("email");
  const [email, setEmail] = useState<EmailGateInput>(EMPTY_EMAIL);
  const [share, setShare] = useState<ShareGateInput>(EMPTY_SHARE);
  const [submission, setSubmission] = useState<SubmissionGateInput>(EMPTY_SUBMISSION);

  const [reports, setReports] = useState<Partial<Record<GuardianWorkflow, GuardianReport>>>({});
  const [emailFacts, setEmailFacts] = useState<EmailFactState | null>(null);
  const [approvals, setApprovals] = useState<Partial<Record<GuardianWorkflow, ApprovalRecord>>>({});
  const [execResults, setExecResults] = useState<Partial<Record<GuardianWorkflow, { status: number; body: ExecutionResult }>>>({});
  const [revokedNotice, setRevokedNotice] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
  const [appliedAutoFix, setAppliedAutoFix] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
  const [lastFixedCount, setLastFixedCount] = useState<number>(0);
  const [showAllFindings, setShowAllFindings] = useState(false);
  const [ackIds, setAckIds] = useState<Partial<Record<GuardianWorkflow, string[]>>>({});
  const [scopeAck, setScopeAck] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
  const [reviewerNotes, setReviewerNotes] = useState<Partial<Record<GuardianWorkflow, string>>>({});
  const [busy, setBusy] = useState(false);
  const [execBusy, setExecBusy] = useState(false);
  const [error, setError] = useState("");
  const [toast, setToast] = useState("");
  const [savedState, setSavedState] = useState<PersistedGuardianState>(emptyPersistedGuardianState);
  const [hydrated, setHydrated] = useState(false);

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      setSavedState(parseSavedGuardianState(raw));
    } catch {
      setSavedState(emptyPersistedGuardianState());
    } finally {
      setHydrated(true);
    }
  }, []);

  useEffect(() => {
    if (!hydrated) return;
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify(savedState));
    } catch {
      // Ignore storage errors silently.
    }
  }, [savedState, hydrated]);

  function flash(msg: string) {
    setToast(msg);
    window.setTimeout(() => setToast((cur) => (cur === msg ? "" : cur)), 2500);
  }

  function invalidateApproval(wf: GuardianWorkflow) {
    setApprovals((prev) => {
      if (!prev[wf]) return prev;
      const next = { ...prev };
      delete next[wf];
      return next;
    });
    setExecResults((prev) => {
      if (!prev[wf]) return prev;
      const next = { ...prev };
      delete next[wf];
      return next;
    });
    setRevokedNotice((prev) => ({ ...prev, [wf]: Boolean(prev[wf] || approvals[wf]) }));
    setAckIds((prev) => ({ ...prev, [wf]: [] }));
    setScopeAck((prev) => ({ ...prev, [wf]: false }));
  }

  function clearApprovalOnly(wf: GuardianWorkflow) {
    setApprovals((prev) => {
      if (!prev[wf]) return prev;
      const next = { ...prev };
      delete next[wf];
      return next;
    });
    setExecResults((prev) => {
      if (!prev[wf]) return prev;
      const next = { ...prev };
      delete next[wf];
      return next;
    });
  }

  function updateEmail(patch: Partial<EmailGateInput>) {
    setEmail((prev) => ({ ...prev, ...patch }));
    setAppliedAutoFix((prev) => ({ ...prev, email: false }));
    invalidateApproval("email");
  }

  function updateShare(patch: Partial<ShareGateInput>) {
    setShare((prev) => ({ ...prev, ...patch }));
    setAppliedAutoFix((prev) => ({ ...prev, share: false }));
    invalidateApproval("share");
  }

  function updateSubmission(patch: Partial<SubmissionGateInput>) {
    setSubmission((prev) => ({ ...prev, ...patch }));
    setAppliedAutoFix((prev) => ({ ...prev, submission: false }));
    invalidateApproval("submission");
  }

  async function runUnifiedEmailFactCheck(payload: EmailGateInput): Promise<EmailFactState | null> {
    const safeBody = redactSensitiveText(payload.body).redacted.trim();
    const safeSource = redactSensitiveText(payload.sourceFacts).redacted.trim();
    if (safeBody.length < 20 || safeSource.length < 20) return null;
    try {
      const splitRes = await fetch("/api/claims", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ answer: safeBody }),
      });
      if (!splitRes.ok) {
        return { mode: "unavailable", limited: "", aiFailed: true, disagreements: 0, quotes: [], claimTexts: [], verifications: [] };
      }
      const splitData = (await splitRes.json()) as SplitResult;
      const targets = (splitData.claims ?? []).slice(0, 3);
      const verifications: VerifyResult[] = [];
      let limited = splitData.limited ?? "";
      let aiFailed = false;
      let usedAi = splitData.mode === "ai";
      let disagreements = 0;
      const quotes: string[] = [];
      const claimTexts: string[] = [];

      for (const c of targets) {
        const vRes = await fetch("/api/verify", {
          method: "POST",
          cache: "no-store",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ claim: c.text, context: c.context, excerpt: safeSource }),
        });
        if (!vRes.ok) continue;
        const vr = (await vRes.json()) as VerifyResult;
        verifications.push(vr);
        if (vr.mode === "ai") usedAi = true;
        if (vr.limited) limited = vr.limited;
        if (vr.aiFailed) aiFailed = true;
        if (vr.checks?.judgesAgree === false) disagreements += 1;
        if (vr.quote && vr.quoteFound) quotes.push(vr.quote);
        if (vr.counterQuote) quotes.push(vr.counterQuote);
        if (vr.verdict === "contradicted" || vr.verdict === "supported") claimTexts.push(c.text);
      }

      return {
        mode: usedAi ? "ai" : "offline",
        limited,
        aiFailed,
        disagreements,
        quotes,
        claimTexts,
        verifications,
      };
    } catch {
      return { mode: "unavailable", limited: "", aiFailed: true, disagreements: 0, quotes: [], claimTexts: [], verifications: [] };
    }
  }

  async function runCheck(
    wf: GuardianWorkflow,
    override?: EmailGateInput | ShareGateInput | SubmissionGateInput,
    preserveAutoFixFlag = false,
  ): Promise<GuardianReport | null> {
    setBusy(true);
    setError("");
    const payload = override ?? (wf === "email" ? email : wf === "share" ? share : submission);
    try {
      const factPromise =
        wf === "email" ? runUnifiedEmailFactCheck(payload as EmailGateInput) : Promise.resolve(null);
      const guardianPromise = fetch("/api/guardian", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workflow: wf, payload }),
      });

      const [res, factData] = await Promise.all([guardianPromise, factPromise]);
      const data = await safeReadJson(res);
      if (!res.ok || !data) {
        if (res.status === 429) {
          const hdrRetry = Number(res.headers.get("Retry-After") ?? "0");
          const bodyRetry = Number(data?.retryAfterSec ?? 0);
          const sec = Number.isFinite(bodyRetry) && bodyRetry > 0 ? Math.ceil(bodyRetry) : Number.isFinite(hdrRetry) && hdrRetry > 0 ? Math.ceil(hdrRetry) : 0;
          setError(
            sec > 0
              ? `Too many safety checks from this IP. Try again in ${sec}s.`
              : (data?.message as string) || (data?.error as string) || "Too many safety checks. Try again shortly.",
          );
          return null;
        }
        const msg =
          (data?.message as string) ||
          (data?.error as string) ||
          `Safety check failed (HTTP ${res.status}).`;
        setError(msg);
        return null;
      }
      const rep = data as unknown as GuardianReport;
      setReports((prev) => ({ ...prev, [wf]: rep }));
      if (wf === "email") setEmailFacts(factData);
      clearApprovalOnly(wf);
      setRevokedNotice((prev) => ({ ...prev, [wf]: false }));
      if (!preserveAutoFixFlag) {
        setAppliedAutoFix((prev) => ({ ...prev, [wf]: false }));
        setShowAllFindings(false);
      }
      setAckIds((prev) => ({ ...prev, [wf]: [] }));
      setScopeAck((prev) => ({ ...prev, [wf]: false }));
      return rep;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error while running safety check.");
      return null;
    } finally {
      setBusy(false);
    }
  }

  async function loadPreset(wf: GuardianWorkflow) {
    setAppliedAutoFix((prev) => ({ ...prev, [wf]: false }));
    setLastFixedCount(0);
    setShowAllFindings(false);
    if (wf === "email") {
      setEmail(DEMO_EMAIL_PRESET);
      await runCheck("email", DEMO_EMAIL_PRESET);
    } else if (wf === "share") {
      setShare(SHARE_PRESET);
      await runCheck("share", SHARE_PRESET);
    } else {
      setSubmission(SUBMISSION_PRESET);
      await runCheck("submission", SUBMISSION_PRESET);
    }
  }

  function startOverEmail() {
    setEmail(EMPTY_EMAIL);
    setEmailFacts(null);
    setReports((prev) => {
      const next = { ...prev };
      delete next.email;
      return next;
    });
    clearApprovalOnly("email");
    setRevokedNotice((prev) => ({ ...prev, email: false }));
    setAppliedAutoFix((prev) => ({ ...prev, email: false }));
    setLastFixedCount(0);
    setShowAllFindings(false);
    setAckIds((prev) => ({ ...prev, email: [] }));
    setScopeAck((prev) => ({ ...prev, email: false }));
    setError("");
  }

  async function applyAutoFix(wf: GuardianWorkflow) {
    if (wf === "email") {
      const priorIssues = reports.email?.findings.length ?? 0;
      const { next, changed } = autoFixEmailInput(email);
      if (!changed) {
        flash("No additional auto-fixable changes remaining.");
        return;
      }
      setEmail(next);
      const rep = await runCheck("email", next, true);
      if (rep) {
        const fixedNow = Math.max(0, priorIssues - rep.findings.length);
        setLastFixedCount(fixedNow > 0 ? fixedNow : priorIssues);
        setAppliedAutoFix((prev) => ({ ...prev, email: true }));
        flash(rep.gateDecision === "CLEAR" ? "Fixed and re-checked: ready to send." : "Fixes applied and re-checked.");
      }
    } else if (wf === "share") {
      const stripped = stripOuidParams(share.rawPayload).cleaned;
      const nextPayload = redactSensitiveText(stripped).redacted;
      const nextAllow = redactSensitiveText(share.allowPublicFilenames ?? "").redacted;
      const changed = nextPayload !== share.rawPayload || nextAllow !== (share.allowPublicFilenames ?? "");
      if (!changed) {
        flash("No additional auto-fixable changes remaining (cloud permissions must be updated directly).");
        return;
      }
      const nextShare: ShareGateInput = { ...share, rawPayload: nextPayload, allowPublicFilenames: nextAllow };
      setShare(nextShare);
      const rep = await runCheck("share", nextShare, true);
      if (rep) {
        setAppliedAutoFix((prev) => ({ ...prev, share: true }));
        flash("Cleaned ouid/secrets and re-ran check.");
      }
    } else {
      const sanitize = (s: string) => stripOuidParams(redactSensitiveText(s.replace(/->/g, "→").replace(/[<>]/g, "")).redacted).cleaned;
      let nextTitle = sanitize(submission.youtubeTitle);
      let nextDesc = sanitize(submission.youtubeDescription);
      const rawTag = submission.requiredHashtag.trim();
      const validHashtagRe = /^#?[\p{L}\p{N}_-]{1,64}$/u;
      if (rawTag && validHashtagRe.test(rawTag) && detectSensitiveItems(rawTag).length === 0) {
        const tag = rawTag.startsWith("#") ? rawTag : `#${rawTag}`;
        const trimmed = nextDesc.trim();
        const descNoUrls = trimmed.replace(/https?:\/\/\S+/gi, " ");
        const escapedTag = tag.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
        const exactRe = new RegExp(`(?<![\\p{L}\\p{N}_#-])${escapedTag}(?![\\p{L}\\p{N}_-])`, "iu");
        const startRe = new RegExp(`^${escapedTag}(?![\\p{L}\\p{N}_-])`, "iu");
        if (!exactRe.test(descNoUrls)) {
          nextDesc = submission.hashtagAtStart ? `${tag}\n${nextDesc}` : `${nextDesc}\n${tag}`;
        } else if (submission.hashtagAtStart && !startRe.test(trimmed)) {
          const stripped = nextDesc.replace(new RegExp(`(?<![\\p{L}\\p{N}_#-])${escapedTag}(?![\\p{L}\\p{N}_-])`, "giu"), "").trim();
          nextDesc = `${tag}\n${stripped}`;
        }
      }
      nextTitle = sanitize(nextTitle);
      nextDesc = sanitize(nextDesc);
      const changed = nextTitle !== submission.youtubeTitle || nextDesc !== submission.youtubeDescription;
      if (!changed) {
        flash("No additional auto-fixable changes remaining.");
        return;
      }
      const nextSub: SubmissionGateInput = { ...submission, youtubeTitle: nextTitle, youtubeDescription: nextDesc };
      setSubmission(nextSub);
      const rep = await runCheck("submission", nextSub, true);
      if (rep) {
        setAppliedAutoFix((prev) => ({ ...prev, submission: true }));
        flash("Fixed secrets, angle brackets & hashtag and re-ran check.");
      }
    }
  }

  const activeWf: GuardianWorkflow | null = tab === "factcheck" ? null : tab;
  const activeReport = activeWf ? reports[activeWf] : undefined;
  const activeApproval = activeWf ? approvals[activeWf] : undefined;

  const liveHash = useMemo(() => {
    if (!activeWf) return "";
    return currentInputHash(activeWf, email, share, submission);
  }, [activeWf, email, share, submission]);

  const inputMutatedSinceCheck = Boolean(activeReport && liveHash && activeReport.inputSha256 !== liveHash);

  const verifiedReceipt = useMemo(() => {
    if (!activeReport || !activeApproval || inputMutatedSinceCheck) return null;
    const res = verifyApproval(activeReport, activeApproval);
    return res.ok ? res : null;
  }, [activeReport, activeApproval, inputMutatedSinceCheck]);

  const receiptPngUrl = useMemo(() => {
    if (!verifiedReceipt || !activeReport || !activeApproval) return "";
    return renderGuardianReceiptPng(activeReport, activeApproval);
  }, [verifiedReceipt, activeReport, activeApproval]);

  const diffLines = useMemo(() => {
    if (!activeReport || !activeWf) return [];
    const safeAtts = parseAttachments(email.attachments).join(", ");
    const before =
      activeWf === "email"
        ? [
            `From: ${email.senderEmail}`,
            `To: ${email.recipients}`,
            `Subject: ${email.subject}`,
            safeAtts ? `Attachments Kept (filenames only): ${safeAtts}` : `Attachments Kept (filenames only): (none)`,
            "",
            email.body,
          ].join("\n")
        : activeWf === "share"
          ? share.rawPayload
          : `Title: ${submission.youtubeTitle}\n\nDescription:\n${submission.youtubeDescription}`;
    return computeLineDiff(before, activeReport.redactedOrFixedPayload);
  }, [
    activeReport,
    activeWf,
    email.senderEmail,
    email.recipients,
    email.subject,
    email.attachments,
    email.body,
    share.rawPayload,
    submission.youtubeTitle,
    submission.youtubeDescription,
  ]);

  const hasDiffChanges = diffLines.some((l) => l.kind !== "same");

  function handleApprove(wf: GuardianWorkflow, autoAckScopeOnClear = false) {
    const rep = reports[wf];
    if (!rep) return;
    const currentHash = currentInputHash(wf, email, share, submission);
    if (rep.inputSha256 !== currentHash) {
      setError("Input changed since the last check. Re-check the draft first.");
      return;
    }
    const effectiveScopeAck = autoAckScopeOnClear && rep.gateDecision === "CLEAR" ? true : Boolean(scopeAck[wf]);
    if (autoAckScopeOnClear && rep.gateDecision === "CLEAR") {
      setScopeAck((prev) => ({ ...prev, [wf]: true }));
    }
    const rec = createApproval(rep, {
      acknowledgedFindingIds: ackIds[wf] ?? [],
      appliedAutoFix: Boolean(appliedAutoFix[wf]),
      reviewerNote: reviewerNotes[wf] ?? "",
      scopeBoundaryAck: effectiveScopeAck,
    });
    const res = verifyApproval(rep, rec);
    if (!res.ok) {
      setError(res.message);
      return;
    }
    setError("");
    setApprovals((prev) => ({ ...prev, [wf]: rec }));
    setRevokedNotice((prev) => ({ ...prev, [wf]: false }));

    if (savedState.saveEnabled) {
      const entry: SavedGuardianReceipt = {
        id: `${wf}-${Date.now().toString(36)}`,
        workflow: wf,
        gateDecision: rep.gateDecision,
        approvedAt: rec.approvedAt,
        inputSha256: rec.reportInputSha256,
        receiptSha256: rec.receiptSha256,
        findingCount: rep.findings.length,
        blockCount: rep.findings.filter((f) => f.severity === "block").length,
        appliedAutoFix: rec.appliedAutoFix,
        reviewerNote: rec.reviewerNote,
        receiptText: res.receiptText,
      };
      setSavedState((prev) => ({
        ...prev,
        receipts: [entry, ...prev.receipts].slice(0, 15),
      }));
    }
    flash("Approval recorded and audit receipt issued.");
  }

  function downloadJson(name: string, content: string) {
    const blob = new Blob([content], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = name;
    a.click();
    URL.revokeObjectURL(url);
  }

  function clearHistory() {
    setSavedState((prev) => ({ ...prev, receipts: [] }));
    try {
      window.localStorage.setItem(STORAGE_KEY, JSON.stringify({ ...savedState, receipts: [] }));
    } catch {
      // Ignore storage errors.
    }
    flash("Saved audit history deleted.");
  }

  async function runServerExecution(wf: GuardianWorkflow, tamper: boolean) {
    const app = approvals[wf];
    if (!app) return;
    const basePayload = wf === "email" ? email : wf === "share" ? share : submission;
    const payload = tamper
      ? wf === "email"
        ? { ...email, recipients: "tampered@evil.example" }
        : wf === "share"
          ? { ...share, rawPayload: share.rawPayload.replace('"reader"', '"writer"') + " " }
          : { ...submission, competitionId: `${submission.competitionId}-tampered` }
      : basePayload;
    setExecBusy(true);
    setError("");
    try {
      const res = await fetch("/api/guardian/execute", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workflow: wf,
          payload,
          approval: app,
          checkToken: reports[wf]?.checkToken,
        }),
      });
      const parsed = await safeReadJson(res);
      const retryHdr = Number(res.headers.get("Retry-After") ?? "0");
      const retryBody = Number(parsed?.retryAfterSec ?? 0);
      const retrySec = Number.isFinite(retryBody) && retryBody > 0 ? Math.ceil(retryBody) : Number.isFinite(retryHdr) && retryHdr > 0 ? Math.ceil(retryHdr) : 0;
      const body: ExecutionResult = parsed
        ? {
            ok: Boolean(parsed.ok),
            executed: Boolean(parsed.executed),
            executionMode: "dry-run-local (no external SMTP/Drive/portal call)",
            workflow: wf,
            code: parsed.code as ExecutionResult["code"],
            message:
              res.status === 429 && retrySec > 0
                ? `Too many execution checks from this IP. Try again in ${retrySec}s.`
                : String(parsed.message || parsed.error || `HTTP ${res.status}`),
            expectedInputSha256: parsed.expectedInputSha256 as string | undefined,
            actualInputSha256: parsed.actualInputSha256 as string | undefined,
            receiptSha256: parsed.receiptSha256 as string | undefined,
            executedAt: parsed.executedAt as string | undefined,
            actionSummary: parsed.actionSummary as string | undefined,
          }
        : {
            ok: false,
            executed: false,
            executionMode: "dry-run-local (no external SMTP/Drive/portal call)",
            workflow: wf,
            message:
              res.status === 429 && retrySec > 0
                ? `Too many execution checks from this IP. Try again in ${retrySec}s.`
                : `Server returned non-JSON response (HTTP ${res.status}).`,
          };
      setExecResults((prev) => ({ ...prev, [wf]: { status: res.status, body } }));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Server execution check failed.");
    } finally {
      setExecBusy(false);
    }
  }

  const blockFindings = activeReport ? activeReport.findings.filter((f) => f.severity === "block") : [];
  const activeAckIds = activeWf ? ackIds[activeWf] ?? [] : [];
  const allBlocksAcked = blockFindings.every((f) => activeAckIds.includes(f.id));
  const activeScopeAck = activeWf ? Boolean(scopeAck[activeWf]) : false;
  const canApprove = Boolean(activeReport && !inputMutatedSinceCheck && allBlocksAcked && activeScopeAck);

  const isEmailHome = tab === "email" && !reports.email;
  const isEmailResult = tab === "email" && Boolean(reports.email);
  const emailReport = reports.email;
  const emailSortedFindings = useMemo(() => {
    if (!emailReport) return [];
    return [...emailReport.findings].sort((a, b) => findingPriority(a) - findingPriority(b));
  }, [emailReport]);
  const visibleEmailFindings = showAllFindings ? emailSortedFindings : emailSortedFindings.slice(0, 3);

  const sourceSpans: Span[] = useMemo(() => {
    const src = email.sourceFacts;
    if (!src.trim()) return [];
    const quotes = new Set<string>();
    for (const f of emailReport?.findings ?? []) {
      if (f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.evidence.trim()) quotes.add(f.evidence.trim());
    }
    for (const q of emailFacts?.quotes ?? []) {
      if (q.trim()) quotes.add(q.trim());
    }
    const spans: Span[] = [];
    for (const q of quotes) {
      const sp = findSpan(src, q);
      if (sp) spans.push({ ...sp, tone: "for" });
    }
    return spans;
  }, [email.sourceFacts, emailReport, emailFacts]);

  const safePreviewBody = useMemo(() => redactSensitiveText(email.body).redacted, [email.body]);
  const draftSpans: Span[] = useMemo(() => {
    if (!safePreviewBody.trim()) return [];
    const spans: Span[] = [];
    if (emailReport?.gateDecision === "HOLD" || emailReport?.gateDecision === "REVIEW") {
      for (const f of emailReport.findings) {
        if (f.ruleId !== "EMAIL_SOURCE_FACT_CONTRADICTION") continue;
        const claimTxt = extractClaimFromExplanation(f.explanation);
        if (!claimTxt) continue;
        const sp = findSpan(safePreviewBody, claimTxt);
        if (sp) spans.push({ ...sp, tone: "against" });
      }
    } else if (emailReport?.gateDecision === "CLEAR") {
      for (const ct of emailFacts?.claimTexts ?? []) {
        const sp = findSpan(safePreviewBody, ct);
        if (sp) spans.push({ ...sp, tone: "for" });
      }
      if (spans.length === 0) {
        for (const q of emailFacts?.quotes ?? []) {
          const sp = findSpan(safePreviewBody, q);
          if (sp) spans.push({ ...sp, tone: "for" });
        }
      }
    }
    return spans;
  }, [safePreviewBody, emailReport, emailFacts]);

  const emailAttachmentsList = parseAttachments(email.attachments);
  const emailHasRiskyAttachment = Boolean(emailReport?.findings.some((f) => f.ruleId === "EMAIL_RISKY_ATTACHMENT"));

  const engineChip = (() => {
    if (!emailFacts) return { label: "Built-in rules (no source check)", cls: "" };
    if (emailFacts.mode === "ai") return { label: "Amazon Bedrock + Quote Lock", cls: "ec-ai" };
    if (emailFacts.limited) return { label: "Bedrock limit reached — built-in rules", cls: "ec-warn" };
    if (emailFacts.aiFailed) return { label: "Built-in rules (Bedrock unavailable)", cls: "ec-warn" };
    return { label: "Built-in rules (Amazon Bedrock off)", cls: "" };
  })();

  const containerClass = isEmailResult ? "bys-container is-wide" : tab === "email" ? "bys-container" : "bys-container is-tool";

  return (
    <div className={containerClass}>
      <header className="topbar">
        <button
          type="button"
          className="brand-btn"
          onClick={() => {
            setTab("email");
            setError("");
          }}
        >
          <span className="brand-dot" aria-hidden="true" />
          Before You Send
        </button>
        <nav className="top-nav" aria-label="Top navigation">
          {tab !== "email" && (
            <button
              type="button"
              className="ghost back-btn"
              onClick={() => {
                setTab("email");
                setError("");
              }}
            >
              &larr; Back to Email check
            </button>
          )}
          <details className="how-details" data-testid="how-it-works">
            <summary>How it works &#9662;</summary>
            <div className="how-panel">
              <p role="note" data-testid="scope-banner">
                <strong>Scope boundary:</strong> {SCOPE_BOUNDARY_NOTICE}
              </p>
              <p>
                <strong>Outcomes:</strong> HOLD = blocking risk detected &middot; REVIEW = warning or unverified input
                &middot; CLEAR = no issues detected in supplied data (common formats only; not guaranteed safe).
              </p>
              <p>
                <strong>How checks work:</strong> Deterministic rules run in memory on this server with no database and
                no per-check AI API fee. When a source paragraph is pasted, claims are checked with exact Quote Lock
                (and optional Amazon Bedrock meaning review when configured).
              </p>
            </div>
          </details>
        </nav>
      </header>

      {toast && (
        <div className="toast" role="status" style={{ marginTop: 12 }}>
          {toast}
        </div>
      )}

      {/* --- OPTION A: CALM SINGLE-COLUMN FIRST SCREEN --- */}
      {isEmailHome && (
        <section className="guardian-shell">
          <div className="hero-a">
            <h1>AI wrote it. Your name is on it.</h1>
            <p className="lede">
              Paste an AI-drafted email to catch wrong numbers, leaked keys, and risky attachments&mdash;then fix them
              before sending.
            </p>
            <div className="cta-stack">
              <button
                type="button"
                className="hero-cta-primary"
                disabled={busy}
                data-testid="load-preset-email"
                onClick={() => void loadPreset("email")}
              >
                {busy ? "Checking sample..." : "Try the risky email"}
              </button>
              <span className="cta-caption">No login &middot; synthetic client email with 3 realistic mistakes</span>
            </div>
          </div>

          <ol className="steps" aria-label="Workflow steps">
            <li className="on">1. Paste draft</li>
            <li>2. Fix 3 risks</li>
            <li>3. Ready &amp; receipt</li>
          </ol>

          <div className="card" style={{ marginBottom: 0 }}>
            <div className="meta-row-3">
              <div>
                <label htmlFor="em-recipients">To</label>
                <input
                  id="em-recipients"
                  value={email.recipients}
                  placeholder="client@partner.example"
                  onChange={(e) => updateEmail({ recipients: e.target.value })}
                />
              </div>
              <div>
                <label htmlFor="em-subject">Subject</label>
                <input
                  id="em-subject"
                  value={email.subject}
                  placeholder="Q4 Revenue Update"
                  onChange={(e) => updateEmail({ subject: e.target.value })}
                />
              </div>
              <div>
                <label htmlFor="em-attachments">Attachments (filenames)</label>
                <input
                  id="em-attachments"
                  value={email.attachments}
                  placeholder="q4-summary.pdf"
                  onChange={(e) => updateEmail({ attachments: e.target.value })}
                />
              </div>
            </div>

            <label htmlFor="em-body">Email draft</label>
            <textarea
              id="em-body"
              rows={4}
              value={email.body}
              placeholder="Paste the email an AI wrote for you..."
              onChange={(e) => updateEmail({ body: e.target.value })}
            />

            <label htmlFor="em-source">Source to check numbers against (optional)</label>
            <p className="source-hint">Paste the report paragraph to highlight exact quotes that support or contradict your figures.</p>
            <textarea
              id="em-source"
              rows={2}
              value={email.sourceFacts}
              placeholder="e.g. Revenue grew 14% to $42.6 million in 2025."
              onChange={(e) => updateEmail({ sourceFacts: e.target.value })}
            />

            <details className="more-fields">
              <summary>More email fields (From, expected domain, spend approval)</summary>
              <div className="two-col">
                <div>
                  <label htmlFor="em-sender">From</label>
                  <input
                    id="em-sender"
                    value={email.senderEmail}
                    placeholder="you@company.example"
                    onChange={(e) => updateEmail({ senderEmail: e.target.value })}
                  />
                </div>
                <div>
                  <label htmlFor="em-domain">Expected org domain</label>
                  <input
                    id="em-domain"
                    value={email.expectedOrgDomain}
                    placeholder="company.example"
                    onChange={(e) => updateEmail({ expectedOrgDomain: e.target.value })}
                  />
                </div>
              </div>
              <label className="toggle">
                <input
                  type="checkbox"
                  checked={email.spendApproved}
                  onChange={(e) => updateEmail({ spendApproved: e.target.checked })}
                />
                Explicit spend / billing approval granted for commitments in this email
              </label>
            </details>

            {error && <p className="error small" role="alert">{error}</p>}

            <div className="card-actions-split">
              <span className="muted small">Runs in memory &middot; nothing saved on our server</span>
              <button
                type="button"
                className="ghost"
                disabled={busy}
                data-testid="run-check-email"
                onClick={() => void runCheck("email")}
              >
                {busy ? "Checking..." : "Check before sending"}
              </button>
            </div>
          </div>

          <section className="also-check" aria-label="Also check" data-testid="also-check">
            <p className="also-check-title">Also check</p>
            <div className="also-grid">
              <button
                type="button"
                className="also-card"
                data-testid="tab-share"
                onClick={() => {
                  setTab("share");
                  setError("");
                }}
              >
                <strong>Share &amp; cloud permissions</strong>
                <span>Public cloud drive folders, open storage policies &amp; credit cliffs</span>
              </button>
              <button
                type="button"
                className="also-card"
                data-testid="tab-submission"
                onClick={() => {
                  setTab("submission");
                  setError("");
                }}
              >
                <strong>Submission &amp; deadlines</strong>
                <span>Duplicate entries, timezone drift &amp; video length limits</span>
              </button>
              <button
                type="button"
                className="also-card"
                data-testid="tab-factcheck"
                onClick={() => {
                  setTab("factcheck");
                  setError("");
                }}
              >
                <strong>Claim-by-claim fact check</strong>
                <span>Split long AI answers and lock every verdict to exact quotes</span>
              </button>
            </div>
          </section>
        </section>
      )}

      {/* --- OPTION B: SIDE-BY-SIDE COMPARISON RESULT SCREEN (DESKTOP 2-COL, MOBILE 1-COL) --- */}
      {isEmailResult && emailReport && (
        <section className="guardian-shell">
          <div className="result-head-bar">
            <div>
              <h1 className="result-title-compact">
                {inputMutatedSinceCheck
                  ? "Draft changed — re-check before sending"
                  : emailReport.gateDecision === "CLEAR"
                    ? "Ready to send"
                    : "Review before you send"}
              </h1>
            </div>
            <div className="row gap wrap">
              <ol className="steps result-steps" aria-label="Progress">
                <li className="done">1. Checked</li>
                <li className={emailReport.gateDecision === "CLEAR" && !inputMutatedSinceCheck ? "done" : "on"}>
                  {emailReport.gateDecision === "CLEAR" && !inputMutatedSinceCheck ? "2. Fixed" : `2. Fix ${emailReport.findings.length} risk${emailReport.findings.length === 1 ? "" : "s"}`}
                </li>
                <li className={emailReport.gateDecision === "CLEAR" && !inputMutatedSinceCheck ? "on" : ""}>
                  3. Ready &amp; receipt
                </li>
              </ol>
              <button type="button" className="ghost back-btn" onClick={startOverEmail}>
                &larr; Start over
              </button>
            </div>
          </div>

          {(inputMutatedSinceCheck || revokedNotice.email) && (
            <div className="revoked-banner" role="alert" data-testid="approval-revoked">
              <strong>HOLD re-engaged:</strong> Input changed after the last check or approval. Re-check the draft
              before issuing a receipt.
            </div>
          )}

          <div className="workbench">
            {/* LEFT PANEL: SOURCE QUOTE LOCK */}
            <aside className="wb-panel wb-source" aria-label="Source quote check" data-testid="source-panel">
              <div className="panel-head">
                <h2 className="panel-title">Your source</h2>
                <span className={`engine-chip ${engineChip.cls}`} data-testid="fact-engine-badge">
                  {engineChip.label}
                </span>
              </div>

              {email.sourceFacts.trim() ? (
                <>
                  <div className="source-view" aria-label="Source text with deciding quote highlighted" data-testid="source-highlight">
                    {sourceSpans.length > 0
                      ? pieces(email.sourceFacts, sourceSpans).map((p, i) =>
                          p.tone ? (
                            <mark key={i} className={`m-${p.tone}`}>
                              {p.text}
                            </mark>
                          ) : (
                            <span key={i}>{p.text}</span>
                          ),
                        )
                      : email.sourceFacts}
                  </div>
                  <p className="muted small" style={{ margin: "10px 0 0" }}>
                    Green highlight marks the exact quote checked against your email figures (Quote Lock).
                  </p>
                </>
              ) : (
                <p className="note small">
                  No source paragraph was pasted. Add one in the draft fields below to verify numbers and quotes.
                </p>
              )}

              {emailFacts && emailFacts.disagreements > 0 && (
                <div className="disagree-banner" role="status" data-testid="judges-disagree">
                  AI and rules disagree on {emailFacts.disagreements} claim(s) — inspect the highlighted source yourself.
                </div>
              )}

              {emailReport.uninspectedNotice.length > 0 && (
                <p className="muted small" style={{ margin: "12px 0 0" }}>
                  <strong>Not inspected:</strong> {emailReport.uninspectedNotice.join(" ")}
                </p>
              )}
            </aside>

            {/* RIGHT PANEL: EMAIL DRAFT HIGHLIGHT + URGENT ISSUES + FIX IT FOR ME -> READY TO SEND */}
            <div
              className={`wb-panel wb-right ${
                inputMutatedSinceCheck || emailReport.gateDecision === "HOLD"
                  ? "wb-hold"
                  : emailReport.gateDecision === "REVIEW"
                    ? "wb-review"
                    : "wb-clear"
              }`}
              role="region"
              aria-live="polite"
              aria-label="Safety check result"
              data-testid="gate-status-email"
            >
              <div className="draft-compare-box" data-testid="draft-preview">
                <div className="draft-meta-compact">
                  <div><strong>To:</strong> {redactSensitiveText(email.recipients).redacted || "(none)"}</div>
                  <div><strong>Subject:</strong> {redactSensitiveText(email.subject).redacted || "(none)"}</div>
                </div>
                <div className="draft-body-preview" data-testid="draft-highlight">
                  {draftSpans.length > 0
                    ? pieces(safePreviewBody, draftSpans).map((p, i) =>
                        p.tone ? (
                          <mark key={i} className={`m-${p.tone}`}>
                            {p.text}
                          </mark>
                        ) : (
                          <span key={i}>{p.text}</span>
                        ),
                      )
                    : safePreviewBody || "(empty draft)"}
                </div>
                <div className="att-pills" data-testid="draft-attachments-pills">
                  {emailAttachmentsList.length === 0 ? (
                    <span className="att-pill">No attachments</span>
                  ) : (
                    emailAttachmentsList.map((att, idx) => {
                      const risky = emailHasRiskyAttachment && /\.env|secret|credential|wallet|\.pem|\.key|id_rsa/i.test(att);
                      return (
                        <span key={`${att}-${idx}`} className={`att-pill${risky ? " att-danger" : ""}`}>
                          {redactSensitiveText(att).redacted}
                        </span>
                      );
                    })
                  )}
                </div>
              </div>

              {emailReport.gateDecision === "CLEAR" && !inputMutatedSinceCheck ? (
                <div className="ready-card" data-testid="ready-to-send">
                  <span className="ready-badge">&#10003; Ready to send</span>
                  <h3>No issues detected in this draft</h3>
                  <p>
                    {appliedAutoFix.email && lastFixedCount > 0
                      ? `Fixed ${lastFixedCount} issue${lastFixedCount === 1 ? "" : "s"} and re-checked on the server. Your draft inputs, preview, and outgoing copy now match.`
                      : "Server rules check found no blocking risks or warnings in the supplied text."}
                  </p>
                  <button
                    type="button"
                    className="primary ready-cta"
                    disabled={Boolean(verifiedReceipt)}
                    data-testid="approve-email"
                    onClick={() => handleApprove("email", true)}
                  >
                    {verifiedReceipt ? "Receipt issued" : "Approve & issue receipt"}
                  </button>
                  <p className="muted small" style={{ margin: "8px 0 0" }}>
                    Guards drafts checked here only; does not inspect attachment file contents or send email externally.
                  </p>
                </div>
              ) : (
                <>
                  <div className="panel-head" style={{ marginBottom: 6 }}>
                    <span className={`gate-pill gp-${inputMutatedSinceCheck ? "HOLD" : emailReport.gateDecision}`}>
                      {inputMutatedSinceCheck
                        ? "HOLD — Input changed"
                        : emailReport.gateDecision === "HOLD"
                          ? `Hold · ${emailReport.findings.length} issue${emailReport.findings.length === 1 ? "" : "s"} to fix`
                          : `Review · ${emailReport.findings.length} item${emailReport.findings.length === 1 ? "" : "s"}`}
                    </span>
                    {!inputMutatedSinceCheck && emailReport.findings.some((f) => f.autoFixable) && (
                      <button
                        type="button"
                        className="btn-fix-primary"
                        disabled={busy}
                        data-testid="autofix-email"
                        onClick={() => void applyAutoFix("email")}
                      >
                        {busy ? "Fixing..." : "Fix it for me"}
                      </button>
                    )}
                  </div>

                  <ul className="urgent-list">
                    {visibleEmailFindings.map((f, idx) => {
                      const plain = plainEmailSummary(f);
                      return (
                        <li
                          key={f.id}
                          className={`urgent-card${f.severity === "warn" ? " u-warn" : ""}`}
                          data-testid={`finding-${f.ruleId}`}
                        >
                          <div className="urgent-top">
                            <strong>{plain.title}</strong>
                            <span className="urgent-idx">{idx + 1} of {emailSortedFindings.length}</span>
                          </div>
                          <p>{plain.why}</p>
                          <div className={`urgent-fix-note${f.autoFixable ? "" : " needs-human"}`}>{plain.action}</div>
                        </li>
                      );
                    })}
                  </ul>

                  {emailSortedFindings.length > 3 && (
                    <button
                      type="button"
                      className="ghost chip"
                      onClick={() => setShowAllFindings((v) => !v)}
                    >
                      {showAllFindings ? "Show top 3" : `Show all (${emailSortedFindings.length})`}
                    </button>
                  )}

                  <details className="payload-preview" data-testid="details-email">
                    <summary className="small">
                      <strong>Details &amp; Before/After diff &#9662;</strong>
                    </summary>
                    <p className="muted small" style={{ margin: "6px 0" }}>
                      Checked hash: <code>{emailReport.inputSha256.slice(0, 16)}</code> &middot; Engine: {emailReport.engineMode}
                    </p>
                    <ul className="plain" style={{ marginBottom: 10 }}>
                      {emailSortedFindings.map((f) => (
                        <li key={`det-${f.id}`}>
                          <code className="rule-id">{f.ruleId}</code> {f.evidence}
                        </li>
                      ))}
                    </ul>
                    {hasDiffChanges ? (
                      <pre className="diff-view" data-testid="diff-view">
                        {diffLines.slice(0, 60).map((line, i) => (
                          <div key={i} className={`diff-line dl-${line.kind}`}>
                            <span className="diff-mark">{line.kind === "removed" ? "-" : line.kind === "added" ? "+" : " "}</span>
                            {line.kind === "removed" ? redactSensitiveText(line.text).redacted || " " : line.text || " "}
                          </div>
                        ))}
                      </pre>
                    ) : (
                      <pre className="receipt-text light">{emailReport.redactedOrFixedPayload}</pre>
                    )}
                  </details>

                  <details className="approve-panel" open={blockFindings.length > 0 && !inputMutatedSinceCheck}>
                    <summary className="small" style={{ cursor: "pointer", fontWeight: 700, minHeight: 44, display: "flex", alignItems: "center" }}>
                      Manual override (acknowledge risks &amp; approve)
                    </summary>
                    {blockFindings.map((f) => (
                      <label key={f.id} className="toggle small">
                        <input
                          type="checkbox"
                          data-testid={`ack-${f.id}`}
                          checked={activeAckIds.includes(f.id)}
                          onChange={(e) => {
                            const checked = e.target.checked;
                            clearApprovalOnly("email");
                            setAckIds((prev) => {
                              const cur = new Set(prev.email ?? []);
                              if (checked) cur.add(f.id);
                              else cur.delete(f.id);
                              return { ...prev, email: [...cur] };
                            });
                          }}
                        />
                        I reviewed blocking risk: <strong>{f.title}</strong>
                      </label>
                    ))}
                    <label className="toggle small">
                      <input
                        type="checkbox"
                        data-testid="ack-scope-boundary"
                        checked={activeScopeAck}
                        onChange={(e) => {
                          clearApprovalOnly("email");
                          setScopeAck((prev) => ({ ...prev, email: e.target.checked }));
                        }}
                      />
                      I understand this check only guards drafts routed here (not external email/cloud apps directly).
                    </label>
                    <label htmlFor="note-email">Optional reviewer note</label>
                    <input
                      id="note-email"
                      maxLength={500}
                      value={reviewerNotes.email ?? ""}
                      placeholder="Why this action is approved or deferred..."
                      onChange={(e) => {
                        clearApprovalOnly("email");
                        setReviewerNotes((prev) => ({ ...prev, email: e.target.value }));
                      }}
                    />
                    {error && <p className="error small" role="alert">{error}</p>}
                    <button
                      type="button"
                      className="primary"
                      disabled={!canApprove || Boolean(verifiedReceipt)}
                      data-testid="approve-email"
                      onClick={() => handleApprove("email")}
                    >
                      {verifiedReceipt ? "Receipt Issued (Re-check to Modify)" : "Approve & Issue Audit Receipt"}
                    </button>
                  </details>
                </>
              )}

              {error && emailReport.gateDecision === "CLEAR" && <p className="error small" role="alert" style={{ marginTop: 8 }}>{error}</p>}
            </div>
          </div>

          {verifiedReceipt && (
            <div className="card receipt-card" data-testid="receipt-email">
              <div className="row gap wrap">
                <h3>Audit Receipt Issued</h3>
                <code className="rule-id">receipt: {verifiedReceipt.receiptSha256.slice(0, 16)}</code>
              </div>
              <p className="note small" style={{ margin: "0 0 10px" }}>
                This receipt records that the checked draft was inspected at the time shown (unsigned local receipt;
                server gate verifies a 15-minute token in dry-run mode only with no real email sent).
              </p>
              <pre className="receipt-text">{verifiedReceipt.receiptText}</pre>
              {receiptPngUrl && (
                <div className="receipt-png-wrap" data-testid="receipt-png-preview">
                  <img src={receiptPngUrl} alt="Pre-Action Audit Receipt Card" className="receipt-png-img" />
                </div>
              )}
              <div className="row gap wrap actions-row">
                {receiptPngUrl && (
                  <a
                    href={receiptPngUrl}
                    download={`bys-email-receipt-${verifiedReceipt.receiptSha256.slice(0, 8)}.png`}
                    className="link primary-link"
                  >
                    Download PNG Receipt Card
                  </a>
                )}
                <button
                  type="button"
                  className="primary"
                  onClick={() => copyToClipboard(emailReport.redactedOrFixedPayload, flash)}
                >
                  Copy Redacted / Sanitized Draft
                </button>
                <button
                  type="button"
                  className="ghost"
                  onClick={() => copyToClipboard(verifiedReceipt.receiptText, flash)}
                >
                  Copy Text Receipt
                </button>
                <button
                  type="button"
                  className="ghost"
                  disabled={execBusy}
                  data-testid="exec-ok-email"
                  onClick={() => void runServerExecution("email", false)}
                >
                  {execBusy ? "Verifying..." : "Execute Dry-Run via Server Gate"}
                </button>
                <button
                  type="button"
                  className="ghost"
                  disabled={execBusy}
                  data-testid="exec-tamper-email"
                  onClick={() => void runServerExecution("email", true)}
                >
                  Simulate Post-Approval Tamper
                </button>
                <button
                  type="button"
                  className="ghost"
                  onClick={() =>
                    downloadJson(`bys-email-receipt-${verifiedReceipt.receiptSha256.slice(0, 8)}.json`, verifiedReceipt.receiptJson)
                  }
                >
                  Download JSON Audit Log
                </button>
              </div>
              {execResults.email && (
                <div
                  role={execResults.email.body.executed ? "status" : "alert"}
                  className={`note small exec-result ${execResults.email.body.executed ? "er-ok" : "er-block"}`}
                  data-testid="exec-result-email"
                >
                  <strong>
                    Server Gate HTTP {execResults.email.status} · executed={String(execResults.email.body.executed)}
                    {execResults.email.body.code ? ` · ${execResults.email.body.code}` : ""}
                  </strong>
                  <div>{execResults.email.body.message}</div>
                  {execResults.email.body.actionSummary && <div>{execResults.email.body.actionSummary}</div>}
                </div>
              )}
            </div>
          )}

          {/* Live synced draft inputs so edits & Fix-it-for-me updates are always inspectable */}
          <div className="card" data-testid="live-draft-fields">
            <div className="row gap wrap" style={{ marginBottom: 8 }}>
              <h2 className="panel-title">Live draft fields (synced with checks &amp; fixes)</h2>
              <button
                type="button"
                className="ghost"
                disabled={busy}
                data-testid="run-check-email"
                onClick={() => void runCheck("email")}
              >
                {busy ? "Checking..." : "Re-check draft"}
              </button>
            </div>
            <div className="meta-row-3">
              <div>
                <label htmlFor="em-recipients">To</label>
                <input
                  id="em-recipients"
                  value={email.recipients}
                  onChange={(e) => updateEmail({ recipients: e.target.value })}
                />
              </div>
              <div>
                <label htmlFor="em-subject">Subject</label>
                <input
                  id="em-subject"
                  value={email.subject}
                  onChange={(e) => updateEmail({ subject: e.target.value })}
                />
              </div>
              <div>
                <label htmlFor="em-attachments">Attachments (filenames)</label>
                <textarea
                  id="em-attachments"
                  rows={1}
                  value={email.attachments}
                  onChange={(e) => updateEmail({ attachments: e.target.value })}
                />
              </div>
            </div>
            <div className="two-col">
              <div>
                <label htmlFor="em-body">Email draft</label>
                <textarea
                  id="em-body"
                  rows={5}
                  value={email.body}
                  onChange={(e) => updateEmail({ body: e.target.value })}
                />
              </div>
              <div>
                <label htmlFor="em-source">Source excerpt</label>
                <textarea
                  id="em-source"
                  rows={5}
                  value={email.sourceFacts}
                  onChange={(e) => updateEmail({ sourceFacts: e.target.value })}
                />
              </div>
            </div>
          </div>

          <section className="also-check" aria-label="Also check" data-testid="also-check">
            <p className="also-check-title">Also check</p>
            <div className="also-grid">
              <button type="button" className="also-card" data-testid="tab-share" onClick={() => { setTab("share"); setError(""); }}>
                <strong>Share &amp; cloud permissions</strong>
                <span>Public cloud drive folders, open policies &amp; credit cliffs</span>
              </button>
              <button type="button" className="also-card" data-testid="tab-submission" onClick={() => { setTab("submission"); setError(""); }}>
                <strong>Submission &amp; deadlines</strong>
                <span>Duplicate entries, timezone drift &amp; video limits</span>
              </button>
              <button type="button" className="also-card" data-testid="tab-factcheck" onClick={() => { setTab("factcheck"); setError(""); }}>
                <strong>Claim-by-claim fact check</strong>
                <span>Split long AI answers and verify quotes one by one</span>
              </button>
            </div>
          </section>
        </section>
      )}

      {/* --- ALSO CHECK TOOLS: FACT-CHECK, SHARE, SUBMISSION --- */}
      {tab === "factcheck" && (
        <section className="guardian-shell" style={{ marginTop: 14 }}>
          <div className="card tool-wrap">
            <Checker />
          </div>
        </section>
      )}

      {(tab === "share" || tab === "submission") && (
        <section className="guardian-shell" style={{ marginTop: 14 }}>
          <div className="card">
            <div className="row gap wrap">
              <div>
                <h2>
                  {tab === "share"
                    ? "Share, Cloud Drive & Billing Gate"
                    : "Submission, Unique-ID & Deadline Gate"}
                </h2>
                <p className="muted small">
                  {tab === "share"
                    ? "Checks pasted cloud drive permissions JSON, AWS policies, URLs, and credit expiry dates."
                    : "Checks duplicate competition IDs, deadline timezones, hashtags, and video length limits."}
                </p>
              </div>
              <button
                type="button"
                className="chip chip-on"
                disabled={busy}
                data-testid={`load-preset-${tab}`}
                onClick={() => void loadPreset(tab)}
              >
                Try synthetic incident
              </button>
            </div>

            {tab === "share" && (
              <div className="form-grid">
                <label htmlFor="sh-payload">Cloud drive permissions JSON, share URLs, or policy snippet</label>
                <textarea
                  id="sh-payload"
                  rows={10}
                  value={share.rawPayload}
                  placeholder="Paste permissions audit JSON, a share URL, or cloud policy snippet..."
                  onChange={(e) => updateShare({ rawPayload: e.target.value })}
                />
                <div className="two-col">
                  <div>
                    <label htmlFor="sh-exp">Free credit expiry (ISO / KST, optional)</label>
                    <input
                      id="sh-exp"
                      value={share.creditExpiryIso}
                      placeholder="2026-12-31T23:59:00Z"
                      onChange={(e) => updateShare({ creditExpiryIso: e.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sh-end">Judging / review end (ISO / KST, optional)</label>
                    <input
                      id="sh-end"
                      value={share.judgingEndIso}
                      placeholder="2027-01-07T23:59:00Z"
                      onChange={(e) => updateShare({ judgingEndIso: e.target.value })}
                    />
                  </div>
                </div>
                <label htmlFor="sh-allow">Allowlisted intentionally public filenames (optional, comma-separated)</label>
                <input
                  id="sh-allow"
                  value={share.allowPublicFilenames ?? ""}
                  placeholder="README.md, LICENSE"
                  onChange={(e) => updateShare({ allowPublicFilenames: e.target.value })}
                />
              </div>
            )}

            {tab === "submission" && (
              <div className="form-grid">
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-name">Competition name</label>
                    <input
                      id="sub-name"
                      value={submission.competitionName}
                      placeholder="City Data Jam (sample)"
                      onChange={(e) => updateSubmission({ competitionName: e.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sub-id">Competition unique ID / URL / slug</label>
                    <input
                      id="sub-id"
                      value={submission.competitionId}
                      placeholder="https://citydatajam.example/2027"
                      onChange={(e) => updateSubmission({ competitionId: e.target.value })}
                    />
                  </div>
                </div>
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-existing">Existing submissions (by name)</label>
                    <textarea
                      id="sub-existing"
                      rows={2}
                      value={submission.existingSubmissions}
                      placeholder="Street Map Helper"
                      onChange={(e) => updateSubmission({ existingSubmissions: e.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sub-existing-ids">Existing submission IDs (id:project)</label>
                    <textarea
                      id="sub-existing-ids"
                      rows={2}
                      value={submission.existingSubmissionIds}
                      placeholder="https://citydatajam.example/2027:Street Map Helper"
                      onChange={(e) => updateSubmission({ existingSubmissionIds: e.target.value })}
                    />
                  </div>
                </div>
                <div className="three-col">
                  <div>
                    <label htmlFor="sub-max">Max entries / person</label>
                    <input
                      id="sub-max"
                      type="number"
                      min={1}
                      value={submission.maxEntriesPerPerson}
                      onChange={(e) => updateSubmission({ maxEntriesPerPerson: Math.max(1, Number(e.target.value) || 1) })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sub-rule">Pre-kickoff code rule</label>
                    <select
                      id="sub-rule"
                      value={submission.preKickoffCodeRule}
                      onChange={(e) =>
                        updateSubmission({ preKickoffCodeRule: e.target.value as SubmissionGateInput["preKickoffCodeRule"] })
                      }
                    >
                      <option value="forbidden">Forbidden</option>
                      <option value="unknown">Unknown (unconfirmed)</option>
                      <option value="allowed">Allowed</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="sub-commits">Commits before kickoff</label>
                    <input
                      id="sub-commits"
                      type="number"
                      min={0}
                      value={submission.candidateCommitCountBeforeKickoff}
                      onChange={(e) =>
                        updateSubmission({ candidateCommitCountBeforeKickoff: Math.max(0, Number(e.target.value) || 0) })
                      }
                    />
                  </div>
                </div>
                <div className="three-col">
                  <div>
                    <span className="label-text" id="sub-now-lbl" style={{ display: "block", fontSize: 13.5, fontWeight: 600, marginTop: 8 }}>
                      Evaluation time (server clock)
                    </span>
                    <div id="sub-now" className="note small" role="status" aria-labelledby="sub-now-lbl" style={{ margin: "6px 0 10px" }}>
                      {reports.submission?.checkedAt ? `${reports.submission.checkedAt} (server)` : "Server clock enforced (UTC)"}
                    </div>
                  </div>
                  <div>
                    <label htmlFor="sub-start">Build window start (ISO with timezone)</label>
                    <input
                      id="sub-start"
                      value={submission.buildWindowStartIso}
                      placeholder="2027-05-01T00:00:00+09:00"
                      onChange={(e) => updateSubmission({ buildWindowStartIso: e.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sub-deadline">Official deadline (ISO with timezone)</label>
                    <input
                      id="sub-deadline"
                      value={submission.deadlineIso}
                      placeholder="2027-06-15T16:59:00+09:00"
                      onChange={(e) => updateSubmission({ deadlineIso: e.target.value })}
                    />
                  </div>
                </div>
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-yt-title">Video title</label>
                    <input
                      id="sub-yt-title"
                      value={submission.youtubeTitle}
                      onChange={(e) => updateSubmission({ youtubeTitle: e.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sub-tag">Required hashtag</label>
                    <input
                      id="sub-tag"
                      value={submission.requiredHashtag}
                      placeholder="#CityDataJam"
                      onChange={(e) => updateSubmission({ requiredHashtag: e.target.value })}
                    />
                  </div>
                </div>
                <label htmlFor="sub-yt-desc">Video description</label>
                <textarea
                  id="sub-yt-desc"
                  rows={3}
                  value={submission.youtubeDescription}
                  onChange={(e) => updateSubmission({ youtubeDescription: e.target.value })}
                />
                <div className="three-col">
                  <div>
                    <label htmlFor="sub-vid">Video length (sec)</label>
                    <input
                      id="sub-vid"
                      type="number"
                      min={0}
                      value={submission.videoDurationSec}
                      onChange={(e) => updateSubmission({ videoDurationSec: Math.max(0, Number(e.target.value) || 0) })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sub-vid-max">Max video length (sec)</label>
                    <input
                      id="sub-vid-max"
                      type="number"
                      min={0}
                      value={submission.maxVideoSec}
                      onChange={(e) => updateSubmission({ maxVideoSec: Math.max(0, Number(e.target.value) || 0) })}
                    />
                  </div>
                  <div>
                    <label htmlFor="sub-exp">Credit expiry (ISO with timezone)</label>
                    <input
                      id="sub-exp"
                      value={submission.freeCreditExpiryIso}
                      placeholder="2027-05-31T23:59:00Z"
                      onChange={(e) => updateSubmission({ freeCreditExpiryIso: e.target.value })}
                    />
                  </div>
                </div>
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-end">Judging end (ISO with timezone)</label>
                    <input
                      id="sub-end"
                      value={submission.judgingEndIso}
                      placeholder="2027-07-01T23:59:00Z"
                      onChange={(e) => updateSubmission({ judgingEndIso: e.target.value })}
                    />
                  </div>
                  <div className="checkbox-col">
                    <label className="toggle">
                      <input
                        type="checkbox"
                        checked={submission.hashtagAtStart}
                        onChange={(e) => updateSubmission({ hashtagAtStart: e.target.checked })}
                      />
                      Hashtag required at start
                    </label>
                    <label className="toggle">
                      <input
                        type="checkbox"
                        checked={submission.hasLicense}
                        onChange={(e) => updateSubmission({ hasLicense: e.target.checked })}
                      />
                      OSI license present in repo
                    </label>
                  </div>
                </div>
              </div>
            )}

            {error && <p className="error" role="alert">{error}</p>}

            <div className="row gap wrap actions-row">
              <button
                type="button"
                className="primary"
                disabled={busy}
                data-testid={`run-check-${tab}`}
                onClick={() => void runCheck(tab)}
              >
                {busy ? "Checking..." : "Run Safety Check"}
              </button>
              {activeReport && activeReport.findings.some((f) => f.autoFixable) && (
                <button
                  type="button"
                  className="ghost"
                  disabled={busy}
                  data-testid={`autofix-${tab}`}
                  onClick={() => void applyAutoFix(tab)}
                >
                  Fix it for me &amp; Re-Check
                </button>
              )}
            </div>
          </div>

          {(inputMutatedSinceCheck || revokedNotice[tab]) && (
            <div className="revoked-banner" role="alert" data-testid="approval-revoked">
              <strong>HOLD re-engaged:</strong> Input changed after the last check or approval. Re-run the safety check
              before approving.
            </div>
          )}

          {activeReport && (
            <div
              className={`card gate-card gate-${inputMutatedSinceCheck ? "HOLD" : activeReport.gateDecision}`}
              role="region"
              aria-live="polite"
              data-testid={`gate-status-${tab}`}
            >
              <span className={`gate-pill gp-${inputMutatedSinceCheck ? "HOLD" : activeReport.gateDecision}`}>
                {inputMutatedSinceCheck ? "HOLD — Input changed" : decisionLabel(activeReport.gateDecision)}
              </span>
              {activeReport.findings.length === 0 ? (
                <p className="note">No rule triggers fired for this input.</p>
              ) : (
                <ul className="findings-list">
                  {activeReport.findings.map((f) => (
                    <li key={f.id} className={`finding f-${f.severity}`} data-testid={`finding-${f.ruleId}`}>
                      <div className="row gap wrap">
                        <strong>
                          <span className={`sev-pill sp-${f.severity}`}>{f.severity.toUpperCase()}</span> {f.title}
                        </strong>
                        <code className="rule-id">{f.ruleId}</code>
                      </div>
                      <blockquote className="ev-quote">{f.evidence}</blockquote>
                      <p className="small">{f.explanation}</p>
                      <p className="small fix-line"><strong>Suggested fix:</strong> {f.suggestedFix}</p>
                    </li>
                  ))}
                </ul>
              )}

              <div className="approve-panel">
                <h3>Hold-to-Approve Gate</h3>
                {blockFindings.map((f) => (
                  <label key={f.id} className="toggle small">
                    <input
                      type="checkbox"
                      data-testid={`ack-${f.id}`}
                      checked={activeAckIds.includes(f.id)}
                      onChange={(e) => {
                        const checked = e.target.checked;
                        clearApprovalOnly(tab);
                        setAckIds((prev) => {
                          const cur = new Set(prev[tab] ?? []);
                          if (checked) cur.add(f.id);
                          else cur.delete(f.id);
                          return { ...prev, [tab]: [...cur] };
                        });
                      }}
                    />
                    I reviewed blocking risk: <strong>{f.title}</strong>
                  </label>
                ))}
                <label className="toggle small">
                  <input
                    type="checkbox"
                    data-testid="ack-scope-boundary"
                    checked={activeScopeAck}
                    onChange={(e) => {
                      clearApprovalOnly(tab);
                      setScopeAck((prev) => ({ ...prev, [tab]: e.target.checked }));
                    }}
                  />
                  I understand this check only guards drafts/configs routed here (not external apps directly).
                </label>
                <button
                  type="button"
                  className="primary"
                  disabled={!canApprove || Boolean(verifiedReceipt)}
                  data-testid={`approve-${tab}`}
                  onClick={() => handleApprove(tab)}
                >
                  {verifiedReceipt ? "Receipt Issued" : "Approve & Issue Audit Receipt"}
                </button>
              </div>
            </div>
          )}

          {verifiedReceipt && activeReport && (
            <div className="card receipt-card" data-testid={`receipt-${tab}`}>
              <h3>Audit Receipt Issued</h3>
              <pre className="receipt-text">{verifiedReceipt.receiptText}</pre>
            </div>
          )}
        </section>
      )}

      {/* --- SAVED LOCAL RECEIPTS --- */}
      <div className="card history-card" data-testid="history-panel" style={{ marginTop: 18 }}>
        <div className="row gap wrap">
          <h3 style={{ margin: 0 }}>Saved Local Audit Receipts ({savedState.receipts.length})</h3>
          <div className="row gap wrap">
            <label className="toggle small inline-toggle">
              <input
                type="checkbox"
                checked={savedState.saveEnabled}
                onChange={(e) => setSavedState((prev) => ({ ...prev, saveEnabled: e.target.checked }))}
              />
              Save in browser
            </label>
            <button
              type="button"
              className="ghost"
              data-testid="clear-history"
              disabled={savedState.receipts.length === 0}
              onClick={clearHistory}
            >
              Delete all saved history
            </button>
          </div>
        </div>
        {savedState.receipts.length === 0 ? (
          <p className="muted small" style={{ marginBottom: 0 }}>No saved receipts yet. Approve a checked draft to store a local audit entry.</p>
        ) : (
          <ul className="history" style={{ marginTop: 8 }}>
            {savedState.receipts.map((r) => (
              <li key={r.id}>
                <span>
                  <strong>{r.workflow.toUpperCase()}</strong> &middot;{" "}
                  <span className={`sev-pill sp-${r.gateDecision === "HOLD" ? "block" : r.gateDecision === "REVIEW" ? "warn" : "info"}`}>
                    {r.gateDecision}
                  </span>{" "}
                  &middot; {r.findingCount} finding(s)
                </span>
                <span className="muted small">
                  <code>{r.receiptSha256.slice(0, 10)}</code> &middot; {new Date(r.approvedAt).toLocaleString()}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
