"use client";

import Link from "next/link";
import { useEffect, useMemo, useRef, useState } from "react";
import Checker from "@/components/Checker";
import { findSpan, pieces, type Span } from "@/lib/highlight.ts";
import {
  DEMO_EMAIL_PRESET,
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

type TabId = GuardianWorkflow | "factcheck";

const STORAGE_KEY = "bys_v2_state_v1";
const DEMO_DRAFT_KEY = "bys_proof_demo_draft";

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

interface ProofLinkState {
  status: "idle" | "creating" | "ready" | "disabled" | "error";
  proofPath: string;
  kid: string;
  message: string;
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
  if (decision === "REVIEW") return "Needs your eyes";
  return "Ready for your review";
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
  if (f.ruleId === "EMAIL_AI_RULES_DISAGREE") return 3;
  if (f.ruleId === "EMAIL_REDACTED_PLACEHOLDER_REMAINING" || f.ruleId === "EMAIL_BODY_MENTIONS_REMOVED_ATTACHMENT") return 4;
  if (f.severity === "block") return 5;
  if (f.severity === "warn") return 6;
  return 7;
}

function plainEmailSummary(f: Finding, sourceFacts: string): { title: string; why: string; action: string; preview?: string } {
  if (f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION") {
    const pctClaim = f.explanation.match(/Draft states "[^"]*?(\d+(?:\.\d+)?%)/)?.[1];
    const pctSrc = f.evidence.match(/(\d+(?:\.\d+)?%)/)?.[1];
    const preview = pctClaim && pctSrc && pctClaim !== pctSrc
      ? `Email ${pctClaim} → Source ${pctSrc}`
      : sourceFacts.trim()
        ? `Source: ${f.evidence.slice(0, 120)}`
        : undefined;
    return {
      title: pctClaim && pctSrc && pctClaim !== pctSrc ? `Wrong number: ${pctClaim} vs ${pctSrc}` : "Number disagrees with source",
      why: "A claim in your email disagrees with the source paragraph you pasted.",
      action: f.autoFixable ? "Fix it for me: replaces it with the matching source figure." : "Check the source quote and update this figure manually.",
      preview,
    };
  }
  if (f.ruleId === "EMAIL_SECRET_OR_PII") {
    return {
      title: f.title.includes("key") || f.title.includes("API") ? "API key in email body" : f.title,
      why: "Sending keys, passwords, or private details in plain email exposes them.",
      action: f.autoFixable ? "Fix it for me: removes the key line cleanly from your draft." : "Remove or edit this line before sending.",
      preview: f.autoFixable ? "Key line will be removed" : undefined,
    };
  }
  if (f.ruleId === "EMAIL_RISKY_ATTACHMENT") {
    const fname = f.evidence.trim();
    return {
      title: `Risky attachment: ${fname}`,
      why: "This file often stores private credentials, tokens, or internal settings.",
      action: f.autoFixable ? `Fix it for me: removes ${fname} from your attachments.` : `Remove ${fname} before sending.`,
      preview: f.autoFixable ? `${fname} will be removed` : undefined,
    };
  }
  if (f.ruleId === "EMAIL_REDACTED_PLACEHOLDER_REMAINING") {
    return {
      title: "Redacted placeholder remains",
      why: "A [REDACTED_...] marker is still in the email text and should not go to a recipient.",
      action: "Delete or rewrite that sentence before sending.",
    };
  }
  if (f.ruleId === "EMAIL_BODY_MENTIONS_REMOVED_ATTACHMENT") {
    return {
      title: f.title,
      why: "The email text still mentions a sensitive file name.",
      action: "Delete or rewrite that reference before sending.",
    };
  }
  if (f.ruleId === "EMAIL_AI_RULES_DISAGREE") {
    return {
      title: f.title,
      why: "AI review and built-in rules reached different conclusions.",
      action: "Compare the highlighted source quote yourself before sending.",
    };
  }
  if (f.ruleId === "EMAIL_UNVERIFIED_CLAIMS") {
    return {
      title: f.title,
      why: "No blocking contradiction was found, but these statements were not fully verified.",
      action: "Paste a source or check each item yourself before sending.",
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

function formatCleanOutgoingEmail(email: EmailGateInput): string {
  const atts = parseAttachments(email.attachments);
  return [
    `Subject: ${email.subject}`,
    atts.length > 0 ? `Attachments: ${atts.join(", ")}` : "",
    "",
    email.body,
  ]
    .filter((l, idx) => idx !== 1 || l !== "")
    .join("\n")
    .trim();
}

function maskFriendlyText(raw: string): string {
  return redactSensitiveText(raw)
    .redacted
    .replace(/\[REDACTED_SECRET_OPENAI_STYLE_KEY\]/g, "sk-•••• (masked)")
    .replace(/\[REDACTED_SECRET_GITHUB_TOKEN\]/g, "ghp-•••• (masked)")
    .replace(/\[REDACTED_SECRET_AWS_ACCESS_KEY\]/g, "AKIA•••• (masked)")
    .replace(/\[REDACTED_SECRET_[A-Z0-9_]+\]/g, "•••• (key masked)");
}

export default function GuardianWorkspace() {
  const [tab, setTab] = useState<TabId>("email");
  const [email, setEmail] = useState<EmailGateInput>(EMPTY_EMAIL);
  const [undoEmailSnapshot, setUndoEmailSnapshot] = useState<EmailGateInput | null>(null);
  const [share, setShare] = useState<ShareGateInput>(EMPTY_SHARE);
  const [submission, setSubmission] = useState<SubmissionGateInput>(EMPTY_SUBMISSION);

  const [reports, setReports] = useState<Partial<Record<GuardianWorkflow, GuardianReport>>>({});
  const [approvals, setApprovals] = useState<Partial<Record<GuardianWorkflow, ApprovalRecord>>>({});
  const [proofState, setProofState] = useState<ProofLinkState>({ status: "idle", proofPath: "", kid: "", message: "" });
  const [execResults, setExecResults] = useState<Partial<Record<GuardianWorkflow, { status: number; body: ExecutionResult }>>>({});
  const [revokedNotice, setRevokedNotice] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
  const [appliedAutoFix, setAppliedAutoFix] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
  const [lastFixedCount, setLastFixedCount] = useState<number>(0);
  const [showAllFindings, setShowAllFindings] = useState(false);
  const [ackIds, setAckIds] = useState<Partial<Record<GuardianWorkflow, string[]>>>({});
  const [humanCheckedIds, setHumanCheckedIds] = useState<string[]>([]);
  const [scopeAck, setScopeAck] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
  const [reviewerNotes, setReviewerNotes] = useState<Partial<Record<GuardianWorkflow, string>>>({});
  const [busy, setBusy] = useState(false);
  const [aiEnabled, setAiEnabled] = useState(false);
  const [checkingWithSource, setCheckingWithSource] = useState(false);
  const [execBusy, setExecBusy] = useState(false);
  const [error, setError] = useState("");
  const [toast, setToast] = useState("");
  const [savedState, setSavedState] = useState<PersistedGuardianState>(emptyPersistedGuardianState);
  const [hydrated, setHydrated] = useState(false);

  const reqSeqRef = useRef(0);
  const abortRef = useRef<AbortController | null>(null);
  const resultHeadingRef = useRef<HTMLHeadingElement | null>(null);
  const proofHeadingRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    try {
      const raw = window.localStorage.getItem(STORAGE_KEY);
      setSavedState(parseSavedGuardianState(raw));
    } catch {
      setSavedState(emptyPersistedGuardianState());
    } finally {
      setHydrated(true);
    }
    fetch("/api/status", { cache: "no-store" })
      .then((r) => (r.ok ? r.json() : null))
      .then((d: { ai?: boolean } | null) => {
        if (d && typeof d.ai === "boolean") setAiEnabled(d.ai);
      })
      .catch(() => {
        // Keep aiEnabled=false on status failure.
      });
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
    if (wf === "email") {
      setProofState({ status: "idle", proofPath: "", kid: "", message: "" });
      setHumanCheckedIds([]);
    }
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
    if (wf === "email") {
      setProofState({ status: "idle", proofPath: "", kid: "", message: "" });
    }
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

  async function runCheck(
    wf: GuardianWorkflow,
    override?: EmailGateInput | ShareGateInput | SubmissionGateInput,
    preserveAutoFixFlag = false,
    focusResult = true,
  ): Promise<GuardianReport | null> {
    abortRef.current?.abort();
    const ctrl = new AbortController();
    abortRef.current = ctrl;
    const seq = ++reqSeqRef.current;

    setBusy(true);
    setError("");
    const payload = override ?? (wf === "email" ? email : wf === "share" ? share : submission);
    const hasSrcNow = wf === "email" && ((payload as EmailGateInput).sourceFacts ?? "").trim().length >= 20;
    if (wf === "email") setCheckingWithSource(hasSrcNow);
    try {
      const bodyObj =
        wf === "email"
          ? { workflow: wf, payload, ...(reports.email?.checkToken ? { previousCheckToken: reports.email.checkToken } : {}) }
          : { workflow: wf, payload };
      const res = await fetch("/api/guardian", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(bodyObj),
        signal: ctrl.signal,
      });
      if (seq !== reqSeqRef.current) return null;
      const data = await safeReadJson(res);
      if (seq !== reqSeqRef.current) return null;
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
      clearApprovalOnly(wf);
      setRevokedNotice((prev) => ({ ...prev, [wf]: false }));
      if (!preserveAutoFixFlag) {
        setAppliedAutoFix((prev) => ({ ...prev, [wf]: false }));
        setShowAllFindings(false);
        if (wf === "email") setLastFixedCount(0);
      }
      if (wf === "email") setHumanCheckedIds([]);
      setAckIds((prev) => ({ ...prev, [wf]: [] }));
      setScopeAck((prev) => ({ ...prev, [wf]: false }));
      if (wf === "email" && focusResult) {
        window.setTimeout(() => resultHeadingRef.current?.focus(), 40);
      }
      return rep;
    } catch (err) {
      if (ctrl.signal.aborted || seq !== reqSeqRef.current) return null;
      setError(err instanceof Error ? err.message : "Network error while running safety check.");
      return null;
    } finally {
      if (seq === reqSeqRef.current) {
        setBusy(false);
        setCheckingWithSource(false);
      }
    }
  }

  async function loadPreset(wf: GuardianWorkflow) {
    setAppliedAutoFix((prev) => ({ ...prev, [wf]: false }));
    setLastFixedCount(0);
    setUndoEmailSnapshot(null);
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
    abortRef.current?.abort();
    reqSeqRef.current += 1;
    setEmail(EMPTY_EMAIL);
    setUndoEmailSnapshot(null);
    setReports((prev) => {
      const next = { ...prev };
      delete next.email;
      return next;
    });
    clearApprovalOnly("email");
    setRevokedNotice((prev) => ({ ...prev, email: false }));
    setAppliedAutoFix((prev) => ({ ...prev, email: false }));
    setLastFixedCount(0);
    setHumanCheckedIds([]);
    setShowAllFindings(false);
    setAckIds((prev) => ({ ...prev, email: [] }));
    setScopeAck((prev) => ({ ...prev, email: false }));
    setError("");
  }

  async function applyAutoFix(wf: GuardianWorkflow) {
    if (wf === "email") {
      const priorIds = new Set((reports.email?.findings ?? []).map((f) => `${f.ruleId}:${f.fieldPath ?? ""}:${f.evidence.slice(0, 40)}`));
      const priorSnapshot = { ...email };
      const { next, changed } = autoFixEmailInput(email);
      if (!changed) {
        flash("Nothing safe to auto-fix — review remaining items manually.");
        return;
      }
      setUndoEmailSnapshot(priorSnapshot);
      setEmail(next);
      const rep = await runCheck("email", next, true);
      if (rep) {
        const afterIds = new Set(rep.findings.map((f) => `${f.ruleId}:${f.fieldPath ?? ""}:${f.evidence.slice(0, 40)}`));
        let resolvedCount = 0;
        for (const id of priorIds) {
          if (!afterIds.has(id)) resolvedCount += 1;
        }
        setLastFixedCount(resolvedCount);
        setAppliedAutoFix((prev) => ({ ...prev, email: resolvedCount > 0 || changed }));
        flash(
          rep.gateDecision === "CLEAR"
            ? "Fixed and re-checked: ready for your review."
            : rep.gateDecision === "REVIEW"
              ? "Applied safe fixes — review remaining items."
              : "Applied safe fixes — blocking issues remain.",
        );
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

  async function handleUndoEmail() {
    if (!undoEmailSnapshot) return;
    const prev = undoEmailSnapshot;
    setUndoEmailSnapshot(null);
    setEmail(prev);
    setAppliedAutoFix((p) => ({ ...p, email: false }));
    setLastFixedCount(0);
    await runCheck("email", prev, false);
    flash("Restored draft before auto-fix.");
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

  function persistReceipt(wf: GuardianWorkflow, rep: GuardianReport, rec: ApprovalRecord, receiptText: string) {
    if (!savedState.saveEnabled) return;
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
      receiptText,
    };
    setSavedState((prev) => ({
      ...prev,
      receipts: [entry, ...prev.receipts].slice(0, 15),
    }));
  }

  function handleApprove(wf: GuardianWorkflow) {
    const rep = reports[wf];
    if (!rep) return;
    const currentHash = currentInputHash(wf, email, share, submission);
    if (rep.inputSha256 !== currentHash) {
      setError("Input changed since the last check. Re-check the draft first.");
      return;
    }
    const rec = createApproval(rep, {
      acknowledgedFindingIds: ackIds[wf] ?? [],
      appliedAutoFix: Boolean(appliedAutoFix[wf]),
      reviewerNote: reviewerNotes[wf] ?? "",
      scopeBoundaryAck: Boolean(scopeAck[wf]),
    });
    const res = verifyApproval(rep, rec);
    if (!res.ok) {
      setError(res.message);
      return;
    }
    setError("");
    setApprovals((prev) => ({ ...prev, [wf]: rec }));
    setRevokedNotice((prev) => ({ ...prev, [wf]: false }));
    persistReceipt(wf, rep, rec, res.receiptText);
    flash("Approval recorded and audit receipt issued.");
  }

  async function handleApproveAndCreateProof() {
    const rep = reports.email;
    if (!rep) return;
    const currentHash = currentInputHash("email", email, share, submission);
    if (rep.inputSha256 !== currentHash) {
      setError("Draft changed since the last check. Re-check first.");
      return;
    }
    if (rep.gateDecision === "HOLD") {
      setError("Fix blocking issues before creating a proof link.");
      return;
    }
    const warnIds = rep.findings.filter((f) => f.severity === "warn").map((f) => f.id);
    if (rep.gateDecision === "REVIEW" && !warnIds.every((id) => humanCheckedIds.includes(id))) {
      setError("Confirm every item marked Needs your eyes before creating a proof link.");
      return;
    }
    // User clicked explicit "Approve & create proof link" button directly adjacent to scope disclosure.
    setScopeAck((prev) => ({ ...prev, email: true }));
    const rec = createApproval(rep, {
      acknowledgedFindingIds: [],
      appliedAutoFix: Boolean(appliedAutoFix.email),
      reviewerNote: reviewerNotes.email ?? "",
      scopeBoundaryAck: true,
    });
    const res = verifyApproval(rep, rec);
    if (!res.ok) {
      setError(res.message);
      return;
    }
    setError("");
    setApprovals((prev) => ({ ...prev, email: rec }));
    setRevokedNotice((prev) => ({ ...prev, email: false }));
    persistReceipt("email", rep, rec, res.receiptText);

    setProofState({ status: "creating", proofPath: "", kid: "", message: "" });
    try {
      const signRes = await fetch("/api/proof/sign", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          workflow: "email",
          payload: email,
          approval: rec,
          checkToken: rep.checkToken,
          humanCheckedIds,
          foundCount: rep.findings.length + lastFixedCount,
          fixedCount: lastFixedCount,
        }),
      });
      const signData = await safeReadJson(signRes);
      if (signRes.status === 503 && signData?.disabled) {
        setProofState({
          status: "disabled",
          proofPath: "",
          kid: "",
          message: String(signData.message || "Proof links are turned off (signing key not configured)."),
        });
      } else if (!signRes.ok || !signData?.proofPath) {
        setProofState({
          status: "error",
          proofPath: "",
          kid: "",
          message: String(signData?.message || `Could not create proof link (HTTP ${signRes.status}).`),
        });
      } else {
        setProofState({
          status: "ready",
          proofPath: String(signData.proofPath),
          kid: String(signData.kid || ""),
          message: "Proof link created. Anyone with this link can verify inside their browser that the text did not change.",
        });
        flash("Receipt & proof link ready.");
      }
    } catch {
      setProofState({
        status: "error",
        proofPath: "",
        kid: "",
        message: "Network error while creating proof link.",
      });
    } finally {
      window.setTimeout(() => {
        proofHeadingRef.current?.focus();
        proofHeadingRef.current?.scrollIntoView({ block: "nearest", behavior: "smooth" });
      }, 40);
    }
  }

  function prepareDemoProofHandoff() {
    try {
      window.sessionStorage.setItem(DEMO_DRAFT_KEY, JSON.stringify({ subject: email.subject, body: email.body }));
    } catch {
      // Ignore storage errors silently.
    }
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
            message: `Server returned non-JSON response (HTTP ${res.status}).`,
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
  const emailFactCheck = emailReport?.factCheck;
  const notCheckedList = useMemo(
    () => (email.sourceFacts.trim().length >= 20 ? emailFactCheck?.notChecked ?? [] : []),
    [email.sourceFacts, emailFactCheck],
  );
  const emailWarnFindings = emailReport ? emailReport.findings.filter((f) => f.severity === "warn") : [];
  const allEmailWarnsHumanChecked = emailWarnFindings.every((f) => humanCheckedIds.includes(f.id));

  const emailSortedFindings = useMemo(() => {
    if (!emailReport) return [];
    return [...emailReport.findings].sort((a, b) => findingPriority(a) - findingPriority(b));
  }, [emailReport]);
  const visibleEmailFindings = showAllFindings ? emailSortedFindings : emailSortedFindings.slice(0, 3);

  // Source highlights: ONLY quote-verified quotes from server report (never fabricated substrings).
  const sourceSpans: Span[] = useMemo(() => {
    const src = email.sourceFacts;
    if (!src.trim()) return [];
    const quotes = new Set<string>();
    for (const f of emailReport?.findings ?? []) {
      if (f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION" && f.evidence.trim()) quotes.add(f.evidence.trim());
    }
    for (const c of emailFactCheck?.claims ?? []) {
      if ((c.status === "supported" || c.status === "contradicted") && c.quote.trim()) quotes.add(c.quote.trim());
    }
    const spans: Span[] = [];
    for (const q of quotes) {
      const sp = findSpan(src, q);
      if (sp) spans.push({ ...sp, tone: "for" });
    }
    return spans;
  }, [email.sourceFacts, emailReport, emailFactCheck]);

  // Friendly visual mask for secret tokens in preview ONLY (raw secrets never enter preview, DOM, receipt, or storage).
  const safePreviewBody = useMemo(() => maskFriendlyText(email.body), [email.body]);
  const draftSpans: Span[] = useMemo(() => {
    if (!safePreviewBody.trim()) return [];
    const spans: Span[] = [];
    // Highlight contradicted claims strictly in red.
    for (const f of emailReport?.findings ?? []) {
      if (f.ruleId !== "EMAIL_SOURCE_FACT_CONTRADICTION") continue;
      const claimTxt = extractClaimFromExplanation(f.explanation);
      if (!claimTxt) continue;
      const sp = findSpan(safePreviewBody, claimTxt);
      if (sp) spans.push({ ...sp, tone: "against" });
    }
    for (const c of emailFactCheck?.claims ?? []) {
      if (c.status === "contradicted") {
        const sp = findSpan(safePreviewBody, c.text);
        if (sp) spans.push({ ...sp, tone: "against" });
      } else if (c.status === "supported") {
        const sp = findSpan(safePreviewBody, c.text);
        if (sp) spans.push({ ...sp, tone: "for" });
      }
    }
    // Highlight redacted secret masks in red so judges see what Fix-it-for-me will remove!
    for (const m of safePreviewBody.matchAll(/(?:sk-•••• \(masked\)|ghp-•••• \(masked\)|AKIA•••• \(masked\)|•••• \(key masked\)|\[REDACTED_[A-Z0-9_]+\])/g)) {
      if (typeof m.index === "number") {
        spans.push({ start: m.index, end: m.index + m[0].length, tone: "against" });
      }
    }
    // R13: mark skipped body sentences with gray dashed underline (never <mark>, preserving existing selectors).
    for (const item of notCheckedList) {
      if (item.kind !== "body") continue;
      const sp = findSpan(safePreviewBody, maskFriendlyText(item.text));
      if (sp) spans.push({ ...sp, tone: "unchecked" });
    }
    return spans;
  }, [safePreviewBody, emailReport, emailFactCheck, notCheckedList]);

  const emailAttachmentsList = parseAttachments(email.attachments);
  const emailHasRiskyAttachment = Boolean(emailReport?.findings.some((f) => f.ruleId === "EMAIL_RISKY_ATTACHMENT"));

  const firstSourceQuote = useMemo(() => {
    if (!email.sourceFacts.trim() || sourceSpans.length === 0) return "";
    return email.sourceFacts.slice(sourceSpans[0].start, sourceSpans[0].end);
  }, [email.sourceFacts, sourceSpans]);

  const engineChip = (() => {
    if (!emailFactCheck) return { label: "Deterministic check", cls: "" };
    if (emailFactCheck.mode === "rules+bedrock") return { label: "Rules + Amazon Bedrock", cls: "ec-ai" };
    if (emailFactCheck.mode === "partial" || emailFactCheck.limited || emailFactCheck.aiFailed) {
      return { label: "Partial AI check — review", cls: "ec-warn" };
    }
    return { label: "Deterministic check", cls: "" };
  })();

  const fullProofUrl = proofState.proofPath && typeof window !== "undefined"
    ? `${window.location.origin}${proofState.proofPath}`
    : proofState.proofPath;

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
          <Link href="/proof" className="nav-link-clean">
            Verify a proof link
          </Link>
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
                <strong>Outcomes:</strong> Hold = blocking risk detected &middot; Needs your eyes = warning, missing
                source, or disagreement &middot; Ready for your review = no issues detected within the checked scope
                (not guaranteed true or safe).
              </p>
              <p>
                <strong>How checks work:</strong> One server check runs deterministic rules and Quote Lock.{" "}
                {aiEnabled
                  ? "Amazon Bedrock is enabled on this deployment to review meaning against your source with a per-call budget and 8-second deadline."
                  : "Amazon Bedrock is off on this deployment (when enabled, it adds meaning-level review with a per-call budget)."}{" "}
                No email body or secret is stored on our server. Approved drafts can include a recipient proof
                link signed with Ed25519 (v2) in the URL fragment, verified locally in the recipient&apos;s browser.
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
              Paste an AI-drafted email to catch wrong numbers, leaked keys, and risky files before you send.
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
              <span className="cta-caption">No login &middot; sample client email with 3 common mistakes</span>
            </div>
          </div>

          <ol className="steps" aria-label="Workflow steps">
            <li className="on">1. Paste draft</li>
            <li>2. Fix risks</li>
            <li>3. Ready &amp; proof link</li>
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
            <p className="source-hint">Paste the report paragraph to highlight exact quotes that back up or contradict your figures.</p>
            <textarea
              id="em-source"
              rows={2}
              value={email.sourceFacts}
              placeholder="e.g. Revenue grew 14% to $42.6 million in 2025."
              onChange={(e) => updateEmail({ sourceFacts: e.target.value })}
            />

            <details className="more-fields">
              <summary>More email fields (From, expected domain, spend approval) &#9662;</summary>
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
              <label className="toggle-row-clean">
                <input
                  type="checkbox"
                  checked={email.spendApproved}
                  onChange={(e) => updateEmail({ spendApproved: e.target.checked })}
                />
                <span>Explicit spend / billing approval granted for commitments in this email</span>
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
              <button type="button" className="also-card" data-testid="tab-share" onClick={() => { setTab("share"); setError(""); }}>
                <strong>Share &amp; cloud permissions</strong>
                <span>Public cloud drive folders, open storage policies &amp; credit cliffs</span>
              </button>
              <button type="button" className="also-card" data-testid="tab-submission" onClick={() => { setTab("submission"); setError(""); }}>
                <strong>Submission &amp; deadlines</strong>
                <span>Duplicate entries, timezone drift &amp; video length limits</span>
              </button>
              <button type="button" className="also-card" data-testid="tab-factcheck" onClick={() => { setTab("factcheck"); setError(""); }}>
                <strong>Claim-by-claim fact check</strong>
                <span>Split long AI answers and lock every verdict to exact quotes</span>
              </button>
            </div>
          </section>
        </section>
      )}

      {/* --- OPTION B: SIDE-BY-SIDE COMPARISON RESULT SCREEN --- */}
      {isEmailResult && emailReport && (
        <section className="guardian-shell">
          <div className="result-head-bar">
            <h1
              ref={resultHeadingRef}
              tabIndex={-1}
              className="result-title-compact"
            >
              {inputMutatedSinceCheck
                ? "Draft changed — re-check before sending"
                : emailReport.gateDecision === "CLEAR"
                  ? "Ready for your review"
                  : emailReport.gateDecision === "REVIEW"
                    ? "Needs your eyes"
                    : "Review before you send"}
            </h1>
            <div className="row gap wrap">
              <ol className="steps result-steps" aria-label="Progress">
                <li className="done">1. Checked</li>
                <li className={emailReport.gateDecision === "CLEAR" && !inputMutatedSinceCheck ? "done" : "on"}>
                  {emailReport.gateDecision === "CLEAR" && !inputMutatedSinceCheck
                    ? appliedAutoFix.email && lastFixedCount > 0
                      ? "2. Fixed"
                      : notCheckedList.length > 0
                        ? "2. No issues in checked statements"
                        : "2. Nothing to fix"
                    : emailReport.gateDecision === "REVIEW"
                      ? "2. Check items"
                      : `2. Fix ${emailReport.findings.length} risk${emailReport.findings.length === 1 ? "" : "s"}`}
                </li>
                <li className={emailReport.gateDecision === "CLEAR" && !inputMutatedSinceCheck ? "on" : ""}>
                  3. Proof link
                </li>
              </ol>
              {undoEmailSnapshot && (
                <button type="button" className="ghost back-btn" data-testid="undo-fix" onClick={() => void handleUndoEmail()}>
                  Undo
                </button>
              )}
              <button type="button" className="ghost back-btn" onClick={startOverEmail}>
                &larr; Start over
              </button>
            </div>
          </div>

          {(inputMutatedSinceCheck || revokedNotice.email) && (
            <div className="revoked-banner" role="alert" data-testid="approval-revoked">
              <strong>HOLD re-engaged:</strong> Input changed after the last check or approval. Re-check the draft
              before issuing a receipt or proof link.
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
                    Green highlight marks the exact source quote checked against your draft.
                  </p>
                </>
              ) : (
                <p className="note small">
                  No source paragraph was pasted. Claims and numbers cannot be checked against a source.
                </p>
              )}

              {emailFactCheck && emailFactCheck.disagreementCount > 0 && (
                <div className="disagree-banner" role="status" data-testid="judges-disagree">
                  AI and built-in rules disagreed on {emailFactCheck.disagreementCount} claim(s). Check the source yourself.
                </div>
              )}

              {emailFactCheck && email.sourceFacts.trim().length >= 20 && (
                <p
                  className={emailFactCheck.checkedClaims === 0 ? "note small" : "muted small"}
                  style={{ marginTop: 10, fontWeight: emailFactCheck.checkedClaims === 0 ? 700 : 400 }}
                  data-testid="statement-check-count"
                >
                  {emailFactCheck.checkedClaims === 0
                    ? "Nothing here was checked against your source"
                    : notCheckedList.length > 0
                      ? `Checked ${emailFactCheck.checkedClaims} of ${emailFactCheck.totalClaims + notCheckedList.length}. ${notCheckedList.length} not checked against your source.`
                      : `Checked ${emailFactCheck.checkedClaims} of ${emailFactCheck.totalClaims} statement${emailFactCheck.totalClaims === 1 ? "" : "s"} against your source`}
                  {emailFactCheck.skippedCount > 0 ? ` (${emailFactCheck.skippedCount} skipped)` : ""}
                  {emailFactCheck.failedCount > 0 ? ` (${emailFactCheck.failedCount} failed)` : ""}
                  {emailFactCheck.cachedFromToken ? " · reused recent check" : ""}
                </p>
              )}

              {emailReport.uninspectedNotice.length > 0 && (
                <p className="muted small" style={{ margin: "12px 0 0" }}>
                  <strong>Not inspected:</strong> {emailReport.uninspectedNotice.join(" ")}
                </p>
              )}
            </aside>

            {/* RIGHT PANEL: EMAIL DRAFT HIGHLIGHT + ISSUES + FIX / READY / IN-PLACE PROOF */}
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
                        p.tone === "unchecked" ? (
                          <span key={i} className="m-unchecked" data-testid="unchecked-sentence">
                            {p.text}
                          </span>
                        ) : p.tone ? (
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

              {/* Mobile-only inline source quote so 18% vs 14% sit right next to each other on 390x844 */}
              {firstSourceQuote && (
                <div className="inline-source-mobile" data-testid="mobile-inline-source">
                  <strong>Source quote</strong>
                  {firstSourceQuote}
                </div>
              )}

              {/* STATE 0: CHECKING IN PROGRESS (never show green Ready before final server verdict!) */}
              {busy && checkingWithSource ? (
                <div className="note small" role="status" data-testid="bedrock-checking-banner" style={{ padding: "14px 16px" }}>
                  <strong>{aiEnabled ? "Checking meaning with Amazon Bedrock…" : "Checking statements against your source…"}</strong>
                  <p className="muted small" style={{ margin: "6px 0 0" }}>
                    Final verdict and proof link stay paused until the server check finishes (8s limit).
                  </p>
                </div>
              ) : emailReport.gateDecision === "CLEAR" &&
                !inputMutatedSinceCheck &&
                !(email.sourceFacts.trim().length >= 20 && (emailFactCheck?.checkedClaims ?? 0) === 0) ? (
                /* STATE 1: CLEAR (Genuine server CLEAR only!) */
                <div className="ready-card" data-testid="ready-to-send">
                  <span className="ready-badge">&#10003; Ready for your review</span>
                  <h3>{notCheckedList.length > 0 ? "No issues in checked statements" : "No issues detected within checked scope"}</h3>
                  <p>
                    {appliedAutoFix.email && lastFixedCount > 0
                      ? `Fixed ${lastFixedCount} issue${lastFixedCount === 1 ? "" : "s"} and re-checked on the server. Checks only pasted text and filenames; does not send email or guarantee truth.`
                      : "Server check found no blocking risks or warnings in the pasted text and filenames. Does not send email or guarantee truth."}
                  </p>
                  {notCheckedList.length > 0 && (
                    <div className="not-checked-box" data-testid="not-checked-list">
                      <p className="not-checked-title">Not checked: please read these yourself</p>
                      <ul className="not-checked-items">
                        {notCheckedList.map((item, idx) => (
                          <li key={`${item.kind}-${idx}`}>
                            {item.kind === "subject" ? `Subject: ${maskFriendlyText(item.text)}` : maskFriendlyText(item.text)}
                          </li>
                        ))}
                      </ul>
                    </div>
                  )}
                  <div className="row gap wrap">
                    <button
                      type="button"
                      className="primary ready-cta"
                      data-testid="copy-clean-email"
                      onClick={() => copyToClipboard(formatCleanOutgoingEmail(email), flash)}
                    >
                      Copy clean email
                    </button>
                    <button
                      type="button"
                      className="ghost ready-cta"
                      disabled={proofState.status === "creating" || proofState.status === "ready"}
                      data-testid="approve-email"
                      onClick={() => void handleApproveAndCreateProof()}
                    >
                      {proofState.status === "creating"
                        ? "Creating link..."
                        : proofState.status === "ready"
                          ? "Proof link created"
                          : "Approve & create proof link"}
                    </button>
                  </div>
                  <p className="muted small" style={{ margin: "8px 0 0" }}>
                    By creating a proof link, you confirm this check only covers drafts pasted here (does not check attachment file contents, guarantee truth, or send email externally).
                  </p>
                </div>
              ) : emailReport.gateDecision === "REVIEW" && !inputMutatedSinceCheck ? (
                /* STATE 2: REVIEW ("Needs your eyes") */
                <>
                  <div className="panel-head" style={{ marginBottom: 6 }}>
                    <span className="gate-pill gp-REVIEW" data-testid="needs-eyes-badge">
                      Needs your eyes &middot; {emailWarnFindings.length} item{emailWarnFindings.length === 1 ? "" : "s"}
                    </span>
                    {emailReport.findings.some((f) => f.autoFixable) && (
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
                    {emailWarnFindings.map((f) => {
                      const plain = plainEmailSummary(f, email.sourceFacts);
                      const checked = humanCheckedIds.includes(f.id);
                      const hintItem =
                        f.ruleId === "EMAIL_UNVERIFIED_CLAIMS"
                          ? emailFactCheck?.claims.find((c) => c.closestSourceHint)?.closestSourceHint
                          : undefined;
                      return (
                        <li key={f.id} className="urgent-card u-warn" data-testid={`finding-${f.ruleId}`}>
                          <div className="urgent-top">
                            <strong>{plain.title}</strong>
                            <span className="urgent-idx">Review</span>
                          </div>
                          {hintItem && (
                            <p style={{ fontWeight: 700, color: "#0f172a", marginTop: 4 }} data-testid="closest-source-hint">
                              Your email: {hintItem.emailFigure} &middot; Closest source: {hintItem.sourceFigure}
                              <span style={{ display: "block", fontWeight: 400, color: "#334155", marginTop: 2 }}>
                                &ldquo;{hintItem.quote}&rdquo;
                              </span>
                            </p>
                          )}
                          <p>{plain.why}</p>
                          <label className="toggle-row-clean" style={{ marginTop: 8 }}>
                            <input
                              type="checkbox"
                              data-testid={`human-check-${f.id}`}
                              checked={checked}
                              onChange={(e) => {
                                const on = e.target.checked;
                                clearApprovalOnly("email");
                                setHumanCheckedIds((prev) =>
                                  on ? [...new Set([...prev, f.id])] : prev.filter((id) => id !== f.id),
                                );
                              }}
                            />
                            <span>I checked this myself</span>
                          </label>
                        </li>
                      );
                    })}
                  </ul>

                  <div className="row gap wrap" style={{ marginTop: 10 }}>
                    <button
                      type="button"
                      className="primary ready-cta"
                      disabled={!allEmailWarnsHumanChecked || proofState.status === "creating" || proofState.status === "ready"}
                      data-testid="approve-email"
                      onClick={() => void handleApproveAndCreateProof()}
                    >
                      {proofState.status === "creating" ? "Creating link..." : "Approve & create proof link"}
                    </button>
                    <button
                      type="button"
                      className="ghost"
                      data-testid="copy-clean-email"
                      onClick={() => copyToClipboard(formatCleanOutgoingEmail(email), flash)}
                    >
                      Copy email
                    </button>
                  </div>
                </>
              ) : (
                /* STATE 3: HOLD */
                <>
                  <div className="panel-head" style={{ marginBottom: 6 }}>
                    <span className="gate-pill gp-HOLD">
                      {inputMutatedSinceCheck
                        ? "HOLD — Input changed"
                        : `Hold · ${emailReport.findings.length} issue${emailReport.findings.length === 1 ? "" : "s"} to fix`}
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
                      const plain = plainEmailSummary(f, email.sourceFacts);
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
                          {plain.preview && (
                            <p style={{ fontWeight: 700, color: "#0f172a", marginTop: 4 }}>{plain.preview}</p>
                          )}
                          <p>{plain.why}</p>
                          <div className={`urgent-fix-note${f.autoFixable ? "" : " needs-human"}`}>{plain.action}</div>
                        </li>
                      );
                    })}
                  </ul>

                  {emailSortedFindings.length > 3 && (
                    <button type="button" className="ghost chip" onClick={() => setShowAllFindings((v) => !v)}>
                      {showAllFindings ? "Show top 3" : `Show all (${emailSortedFindings.length})`}
                    </button>
                  )}

                  <p className="muted small" style={{ margin: "10px 0 0" }} data-testid="hold-no-override-note">
                    Fix or remove the blocking issues above before creating a proof link or running a dry-run. (HOLD drafts are blocked on the server with HTTP 403.)
                  </p>
                </>
              )}

              {/* IN-PLACE PROOF LINK & RECEIPT RESULT (Click #3 visible right where the user clicked!) */}
              {(verifiedReceipt || proofState.status !== "idle") && (
                <div
                  ref={proofHeadingRef}
                  tabIndex={-1}
                  data-testid="receipt-email"
                  className={`proof-inline-box${proofState.status === "disabled" || proofState.status === "error" ? " is-disabled" : ""}`}
                >
                  <div className="row gap wrap" style={{ marginBottom: 6 }}>
                    <strong>
                      {proofState.status === "ready"
                        ? "✓ Proof link ready"
                        : proofState.status === "disabled"
                          ? "Receipt issued (proof links turned off)"
                          : proofState.status === "error"
                            ? "Receipt issued (proof link failed)"
                            : "✓ Receipt issued"}
                    </strong>
                  </div>
                  {proofState.message && <p className="small" style={{ margin: "0 0 8px" }}>{proofState.message}</p>}

                  {proofState.status === "ready" && (
                    <>
                      <div className="row gap wrap">
                        <button
                          type="button"
                          className="primary"
                          data-testid="copy-proof-link"
                          onClick={() => copyToClipboard(fullProofUrl, flash)}
                        >
                          Copy proof link
                        </button>
                        <Link
                          href={proofState.proofPath}
                          className="ghost link"
                          data-testid="open-proof-link"
                          onClick={prepareDemoProofHandoff}
                        >
                          Open proof page &rarr;
                        </Link>
                      </div>
                      <details className="payload-preview" data-testid="proof-url-details" style={{ marginTop: 8 }}>
                        <summary className="small">Show link &#9662;</summary>
                        <p className="proof-url-preview" data-testid="proof-url-text">{fullProofUrl}</p>
                      </details>
                    </>
                  )}

                  {verifiedReceipt && (
                    <details className="payload-preview" data-testid="technical-details" style={{ marginTop: 10 }}>
                      <summary className="small"><strong>Technical details &#9662;</strong></summary>
                      <p className="muted small" style={{ margin: "6px 0" }}>
                        Input hash: <code>{verifiedReceipt.record.reportInputSha256.slice(0, 16)}</code> &middot; Receipt hash:{" "}
                        <code>{verifiedReceipt.receiptSha256.slice(0, 16)}</code>
                      </p>
                      {proofState.status === "ready" && (
                        <p className="muted small" style={{ margin: "0 0 8px" }}>
                          Creating the proof link consumed this single-use check token. Trying Dry-Run now will be rejected (HTTP 403 replay guard).
                        </p>
                      )}
                      {receiptPngUrl && (
                        <div className="receipt-png-wrap" data-testid="receipt-png-preview" style={{ marginBottom: 10 }}>
                          <img src={receiptPngUrl} alt="Pre-Action Audit Receipt Card" className="receipt-png-img" />
                        </div>
                      )}
                      <div className="row gap wrap actions-row" style={{ marginTop: 6 }}>
                        <button type="button" className="ghost" disabled={execBusy} data-testid="exec-ok-email" onClick={() => void runServerExecution("email", false)}>
                          {execBusy ? "Verifying..." : "Execute Dry-Run via Server Gate"}
                        </button>
                        <button type="button" className="ghost" disabled={execBusy} data-testid="exec-tamper-email" onClick={() => void runServerExecution("email", true)}>
                          Simulate Post-Approval Tamper
                        </button>
                        <button type="button" className="ghost" onClick={() => downloadJson(`bys-email-receipt-${verifiedReceipt.receiptSha256.slice(0, 8)}.json`, verifiedReceipt.receiptJson)}>
                          Download JSON Audit Log
                        </button>
                        {receiptPngUrl && (
                          <a href={receiptPngUrl} download={`bys-email-receipt-${verifiedReceipt.receiptSha256.slice(0, 8)}.png`} className="link ghost">
                            Download PNG card
                          </a>
                        )}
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
                        </div>
                      )}
                    </details>
                  )}
                </div>
              )}

              {/* Collapsed Before/After diff & rule codes */}
              <details className="payload-preview" data-testid="details-email" style={{ marginTop: 12 }}>
                <summary className="small"><strong>Details &amp; Before/After diff &#9662;</strong></summary>
                <p className="muted small" style={{ margin: "6px 0" }}>
                  Checked hash: <code>{emailReport.inputSha256.slice(0, 16)}</code> &middot; Engine: {emailReport.engineMode}
                </p>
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

              {error && <p className="error small" role="alert" style={{ marginTop: 8 }}>{error}</p>}
            </div>
          </div>

          {/* Live synced draft inputs */}
          <div className="card" data-testid="live-draft-fields">
            <div className="row gap wrap" style={{ marginBottom: 8 }}>
              <h2 className="panel-title">Live draft fields (synced with checks &amp; fixes)</h2>
              <button type="button" className="ghost" disabled={busy} data-testid="run-check-email" onClick={() => void runCheck("email")}>
                {busy ? "Checking..." : "Re-check draft"}
              </button>
            </div>
            <div className="meta-row-3">
              <div>
                <label htmlFor="em-recipients">To</label>
                <input id="em-recipients" value={email.recipients} onChange={(e) => updateEmail({ recipients: e.target.value })} />
              </div>
              <div>
                <label htmlFor="em-subject">Subject</label>
                <input id="em-subject" value={email.subject} onChange={(e) => updateEmail({ subject: e.target.value })} />
              </div>
              <div>
                <label htmlFor="em-attachments">Attachments (filenames)</label>
                <textarea id="em-attachments" rows={1} value={email.attachments} onChange={(e) => updateEmail({ attachments: e.target.value })} />
              </div>
            </div>
            <div className="two-col">
              <div>
                <label htmlFor="em-body">Email draft</label>
                <textarea id="em-body" rows={5} value={email.body} onChange={(e) => updateEmail({ body: e.target.value })} />
              </div>
              <div>
                <label htmlFor="em-source">Source excerpt</label>
                <textarea id="em-source" rows={5} value={email.sourceFacts} onChange={(e) => updateEmail({ sourceFacts: e.target.value })} />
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

      {/* --- ALSO CHECK TOOLS --- */}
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
                  {tab === "share" ? "Share, Cloud Drive & Billing Gate" : "Submission, Unique-ID & Deadline Gate"}
                </h2>
                <p className="muted small">
                  {tab === "share"
                    ? "Checks pasted cloud drive permissions JSON, AWS policies, URLs, and credit expiry dates."
                    : "Checks duplicate competition IDs, deadline timezones, hashtags, and video length limits."}
                </p>
              </div>
              <button type="button" className="chip chip-on" disabled={busy} data-testid={`load-preset-${tab}`} onClick={() => void loadPreset(tab)}>
                Try sample incident
              </button>
            </div>

            {tab === "share" && (
              <div className="form-grid">
                <label htmlFor="sh-payload">Cloud drive permissions JSON, share URLs, or policy snippet</label>
                <textarea id="sh-payload" rows={10} value={share.rawPayload} onChange={(e) => updateShare({ rawPayload: e.target.value })} />
                <div className="two-col">
                  <div>
                    <label htmlFor="sh-exp">Free credit expiry (ISO / KST, optional)</label>
                    <input id="sh-exp" value={share.creditExpiryIso} placeholder="2026-12-31T23:59:00Z" onChange={(e) => updateShare({ creditExpiryIso: e.target.value })} />
                  </div>
                  <div>
                    <label htmlFor="sh-end">Judging / review end (ISO / KST, optional)</label>
                    <input id="sh-end" value={share.judgingEndIso} placeholder="2027-01-07T23:59:00Z" onChange={(e) => updateShare({ judgingEndIso: e.target.value })} />
                  </div>
                </div>
                <label htmlFor="sh-allow">Allowlisted intentionally public filenames (optional, comma-separated)</label>
                <input id="sh-allow" value={share.allowPublicFilenames ?? ""} placeholder="README.md, LICENSE" onChange={(e) => updateShare({ allowPublicFilenames: e.target.value })} />
              </div>
            )}

            {tab === "submission" && (
              <div className="form-grid">
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-name">Competition name</label>
                    <input id="sub-name" value={submission.competitionName} placeholder="City Data Jam (sample)" onChange={(e) => updateSubmission({ competitionName: e.target.value })} />
                  </div>
                  <div>
                    <label htmlFor="sub-id">Competition unique ID / URL / slug</label>
                    <input id="sub-id" value={submission.competitionId} placeholder="https://citydatajam.example/2027" onChange={(e) => updateSubmission({ competitionId: e.target.value })} />
                  </div>
                </div>
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-existing">Existing submissions (comma or newline-separated)</label>
                    <textarea id="sub-existing" rows={2} value={submission.existingSubmissions} onChange={(e) => updateSubmission({ existingSubmissions: e.target.value })} />
                  </div>
                  <div>
                    <label htmlFor="sub-existing-ids">Existing submission IDs (ID or ID: project, one per line)</label>
                    <textarea id="sub-existing-ids" rows={2} value={submission.existingSubmissionIds} onChange={(e) => updateSubmission({ existingSubmissionIds: e.target.value })} />
                  </div>
                </div>
                <div className="three-col">
                  <div>
                    <label htmlFor="sub-max">Max entries / person</label>
                    <input id="sub-max" type="number" min={1} value={submission.maxEntriesPerPerson} onChange={(e) => updateSubmission({ maxEntriesPerPerson: Math.max(1, Number(e.target.value) || 1) })} />
                  </div>
                  <div>
                    <label htmlFor="sub-rule">Pre-kickoff code rule</label>
                    <select id="sub-rule" value={submission.preKickoffCodeRule} onChange={(e) => updateSubmission({ preKickoffCodeRule: e.target.value as SubmissionGateInput["preKickoffCodeRule"] })}>
                      <option value="forbidden">Forbidden</option>
                      <option value="unknown">Unknown (unconfirmed)</option>
                      <option value="allowed">Allowed</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="sub-commits">Commits before kickoff</label>
                    <input id="sub-commits" type="number" min={0} value={submission.candidateCommitCountBeforeKickoff} onChange={(e) => updateSubmission({ candidateCommitCountBeforeKickoff: Math.max(0, Number(e.target.value) || 0) })} />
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
                    <input id="sub-start" value={submission.buildWindowStartIso} placeholder="2027-05-01T00:00:00+09:00" onChange={(e) => updateSubmission({ buildWindowStartIso: e.target.value })} />
                  </div>
                  <div>
                    <label htmlFor="sub-deadline">Official deadline (ISO with timezone)</label>
                    <input id="sub-deadline" value={submission.deadlineIso} placeholder="2027-06-15T16:59:00+09:00" onChange={(e) => updateSubmission({ deadlineIso: e.target.value })} />
                  </div>
                </div>
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-yt-title">Video title</label>
                    <input id="sub-yt-title" value={submission.youtubeTitle} onChange={(e) => updateSubmission({ youtubeTitle: e.target.value })} />
                  </div>
                  <div>
                    <label htmlFor="sub-tag">Required hashtag</label>
                    <input id="sub-tag" value={submission.requiredHashtag} placeholder="#CityDataJam" onChange={(e) => updateSubmission({ requiredHashtag: e.target.value })} />
                  </div>
                </div>
                <label htmlFor="sub-yt-desc">Video description</label>
                <textarea id="sub-yt-desc" rows={3} value={submission.youtubeDescription} onChange={(e) => updateSubmission({ youtubeDescription: e.target.value })} />
                <div className="three-col">
                  <div>
                    <label htmlFor="sub-vid">Video length (sec)</label>
                    <input id="sub-vid" type="number" min={0} value={submission.videoDurationSec} onChange={(e) => updateSubmission({ videoDurationSec: Math.max(0, Number(e.target.value) || 0) })} />
                  </div>
                  <div>
                    <label htmlFor="sub-vid-max">Max video length (sec)</label>
                    <input id="sub-vid-max" type="number" min={0} value={submission.maxVideoSec} onChange={(e) => updateSubmission({ maxVideoSec: Math.max(0, Number(e.target.value) || 0) })} />
                  </div>
                  <div>
                    <label htmlFor="sub-exp">Credit expiry (ISO with timezone)</label>
                    <input id="sub-exp" value={submission.freeCreditExpiryIso} placeholder="2027-05-31T23:59:00Z" onChange={(e) => updateSubmission({ freeCreditExpiryIso: e.target.value })} />
                  </div>
                </div>
                <div className="two-col">
                  <div>
                    <label htmlFor="sub-end">Judging end (ISO with timezone)</label>
                    <input id="sub-end" value={submission.judgingEndIso} placeholder="2027-07-01T23:59:00Z" onChange={(e) => updateSubmission({ judgingEndIso: e.target.value })} />
                  </div>
                  <div className="checkbox-col">
                    <label className="toggle-row-clean">
                      <input type="checkbox" checked={submission.hashtagAtStart} onChange={(e) => updateSubmission({ hashtagAtStart: e.target.checked })} />
                      <span>Hashtag required at start</span>
                    </label>
                    <label className="toggle-row-clean">
                      <input type="checkbox" checked={submission.hasLicense} onChange={(e) => updateSubmission({ hasLicense: e.target.checked })} />
                      <span>OSI license present in repo</span>
                    </label>
                  </div>
                </div>
              </div>
            )}

            {error && <p className="error" role="alert">{error}</p>}

            <div className="row gap wrap actions-row">
              <button type="button" className="primary" disabled={busy} data-testid={`run-check-${tab}`} onClick={() => void runCheck(tab)}>
                {busy ? "Checking..." : "Run Safety Check"}
              </button>
              {activeReport && activeReport.findings.some((f) => f.autoFixable) && (
                <button type="button" className="ghost" disabled={busy} data-testid={`autofix-${tab}`} onClick={() => void applyAutoFix(tab)}>
                  Fix it for me &amp; Re-Check
                </button>
              )}
            </div>
          </div>

          {(inputMutatedSinceCheck || revokedNotice[tab]) && (
            <div className="revoked-banner" role="alert" data-testid="approval-revoked">
              <strong>HOLD re-engaged:</strong> Input changed after the last check or approval. Re-run the safety check before approving.
            </div>
          )}

          {activeReport && (
            <div className={`card gate-card gate-${inputMutatedSinceCheck ? "HOLD" : activeReport.gateDecision}`} role="region" aria-live="polite" data-testid={`gate-status-${tab}`}>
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
                  <label key={f.id} className="toggle-row-clean">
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
                    <span>I reviewed blocking risk: <strong>{f.title}</strong></span>
                  </label>
                ))}
                <label className="toggle-row-clean">
                  <input
                    type="checkbox"
                    data-testid="ack-scope-boundary"
                    checked={activeScopeAck}
                    onChange={(e) => {
                      clearApprovalOnly(tab);
                      setScopeAck((prev) => ({ ...prev, [tab]: e.target.checked }));
                    }}
                  />
                  <span>I understand this check only guards drafts/configs routed here (not external apps directly).</span>
                </label>
                <button type="button" className="primary" disabled={!canApprove || Boolean(verifiedReceipt)} data-testid={`approve-${tab}`} onClick={() => handleApprove(tab)}>
                  {verifiedReceipt ? "Receipt Issued" : "Approve & Issue Audit Receipt"}
                </button>
              </div>
            </div>
          )}

          {verifiedReceipt && (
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
            <label className="toggle inline-toggle small">
              <input
                type="checkbox"
                checked={savedState.saveEnabled}
                onChange={(e) => setSavedState((prev) => ({ ...prev, saveEnabled: e.target.checked }))}
              />
              Save in browser
            </label>
            <button type="button" className="ghost" data-testid="clear-history" disabled={savedState.receipts.length === 0} onClick={clearHistory}>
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
