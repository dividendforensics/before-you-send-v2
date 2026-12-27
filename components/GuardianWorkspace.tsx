"use client";

import { useEffect, useMemo, useState } from "react";
import Checker from "@/components/Checker";
import {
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
  type GuardianReport,
  type GuardianWorkflow,
  type PersistedGuardianState,
  type SavedGuardianReceipt,
  type ShareGateInput,
  type SubmissionGateInput,
} from "@/lib/guardian/index.ts";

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
  return "CLEAR — No issues detected in supplied data (common formats only; not guaranteed safe)";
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

export default function GuardianWorkspace() {
  const [tab, setTab] = useState<TabId>("email");
  const [email, setEmail] = useState<EmailGateInput>(EMPTY_EMAIL);
  const [share, setShare] = useState<ShareGateInput>(EMPTY_SHARE);
  const [submission, setSubmission] = useState<SubmissionGateInput>(EMPTY_SUBMISSION);

  const [reports, setReports] = useState<Partial<Record<GuardianWorkflow, GuardianReport>>>({});
  const [approvals, setApprovals] = useState<Partial<Record<GuardianWorkflow, ApprovalRecord>>>({});
  const [execResults, setExecResults] = useState<Partial<Record<GuardianWorkflow, { status: number; body: ExecutionResult }>>>({});
  const [revokedNotice, setRevokedNotice] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
  const [appliedAutoFix, setAppliedAutoFix] = useState<Partial<Record<GuardianWorkflow, boolean>>>({});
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
      // Ignore quota / storage-disabled errors silently.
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

  async function runCheck(
    wf: GuardianWorkflow,
    override?: EmailGateInput | ShareGateInput | SubmissionGateInput,
    preserveAutoFixFlag = false,
  ): Promise<boolean> {
    setBusy(true);
    setError("");
    const payload = override ?? (wf === "email" ? email : wf === "share" ? share : submission);
    try {
      const res = await fetch("/api/guardian", {
        method: "POST",
        cache: "no-store",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ workflow: wf, payload }),
      });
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
          return false;
        }
        const msg =
          (data?.message as string) ||
          (data?.error as string) ||
          `Safety check failed (HTTP ${res.status}).`;
        setError(msg);
        return false;
      }
      setReports((prev) => ({ ...prev, [wf]: data as unknown as GuardianReport }));
      clearApprovalOnly(wf);
      setRevokedNotice((prev) => ({ ...prev, [wf]: false }));
      if (!preserveAutoFixFlag) {
        setAppliedAutoFix((prev) => ({ ...prev, [wf]: false }));
      }
      setAckIds((prev) => ({ ...prev, [wf]: [] }));
      setScopeAck((prev) => ({ ...prev, [wf]: false }));
      return true;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Network error while running safety check.");
      return false;
    } finally {
      setBusy(false);
    }
  }

  async function loadPreset(wf: GuardianWorkflow) {
    setAppliedAutoFix((prev) => ({ ...prev, [wf]: false }));
    if (wf === "email") {
      setEmail(EMAIL_PRESET);
      await runCheck("email", EMAIL_PRESET);
    } else if (wf === "share") {
      setShare(SHARE_PRESET);
      await runCheck("share", SHARE_PRESET);
    } else {
      setSubmission(SUBMISSION_PRESET);
      await runCheck("submission", SUBMISSION_PRESET);
    }
  }

  async function applyAutoFix(wf: GuardianWorkflow) {
    if (wf === "email") {
      const { next, changed } = autoFixEmailInput(email);
      if (!changed) {
        flash("No additional auto-fixable changes remaining.");
        return;
      }
      setEmail(next);
      const ok = await runCheck("email", next, true);
      if (ok) {
        setAppliedAutoFix((prev) => ({ ...prev, email: true }));
        flash("Applied secret/PII redaction, CRLF cleanup & fact fixes and re-ran check.");
      }
    } else if (wf === "share") {
      const stripped = stripOuidParams(share.rawPayload).cleaned;
      const nextPayload = redactSensitiveText(stripped).redacted;
      const nextAllow = redactSensitiveText(share.allowPublicFilenames ?? "").redacted;
      const changed = nextPayload !== share.rawPayload || nextAllow !== (share.allowPublicFilenames ?? "");
      if (!changed) {
        flash("No additional auto-fixable changes remaining (Drive/AWS permissions must be updated directly).");
        return;
      }
      const nextShare: ShareGateInput = { ...share, rawPayload: nextPayload, allowPublicFilenames: nextAllow };
      setShare(nextShare);
      const ok = await runCheck("share", nextShare, true);
      if (ok) {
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
      const ok = await runCheck("submission", nextSub, true);
      if (ok) {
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
    const safeAtts = email.attachments
      .split(/[\n,;]+/)
      .map((s) => s.trim())
      .filter(Boolean)
      .join(", ");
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

  function handleApprove(wf: GuardianWorkflow) {
    const rep = reports[wf];
    if (!rep) return;
    const currentHash = currentInputHash(wf, email, share, submission);
    if (rep.inputSha256 !== currentHash) {
      setError("Input changed since the last check. Click Run Safety Check (No AI Fee) first.");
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

  return (
    <section className="guardian-shell">
      <div className="scope-banner" role="note" data-testid="scope-banner">
        <strong>Scope boundary:</strong> {SCOPE_BOUNDARY_NOTICE}
      </div>
      <p className="muted small" style={{ margin: "-6px 0 0" }}>
        <strong>Outcomes:</strong> HOLD = blocking risk detected · REVIEW = warning or unverified input · CLEAR = no
        issues detected in supplied data (common formats only; not guaranteed safe).
      </p>

      <div className="tabs" role="tablist" aria-label="Safety workflows">
        {(
          [
            { id: "email", label: "Pre-Send Email", sub: "Sender, secrets & facts" },
            { id: "share", label: "Share & Exposure", sub: "Drive JSON & billing" },
            { id: "submission", label: "Submission Gate", sub: "Unique ID & deadlines" },
            { id: "factcheck", label: "AI Fact-Check (v1)", sub: "Quote-locked claims" },
          ] as Array<{ id: TabId; label: string; sub: string }>
        ).map((t, idx, arr) => (
          <button
            key={t.id}
            id={`tab-btn-${t.id}`}
            type="button"
            role="tab"
            aria-selected={tab === t.id}
            aria-controls={`panel-${t.id}`}
            tabIndex={tab === t.id ? 0 : -1}
            data-testid={`tab-${t.id}`}
            className={`tab-btn${tab === t.id ? " tab-on" : ""}`}
            onClick={() => {
              setTab(t.id);
              setError("");
            }}
            onKeyDown={(e) => {
              if (!["ArrowLeft", "ArrowRight", "Home", "End"].includes(e.key)) return;
              e.preventDefault();
              const nextIdx =
                e.key === "Home"
                  ? 0
                  : e.key === "End"
                    ? arr.length - 1
                    : e.key === "ArrowRight"
                      ? (idx + 1) % arr.length
                      : (idx - 1 + arr.length) % arr.length;
              const nextTab = arr[nextIdx].id;
              setTab(nextTab);
              setError("");
              window.setTimeout(() => document.getElementById(`tab-btn-${nextTab}`)?.focus(), 0);
            }}
          >
            <span className="tab-title">{t.label}</span>
            <span className="tab-sub">{t.sub}</span>
          </button>
        ))}
      </div>

      {toast && (
        <div className="toast" role="status">
          {toast}
        </div>
      )}

      <div role="tabpanel" id={`panel-${tab}`} aria-labelledby={`tab-btn-${tab}`}>
      {tab === "factcheck" ? (
        <div className="card v1-wrap">
          <p className="note small">
            Preserved <strong>Before You Send v1</strong> core: splits an AI answer into checkable claims, enforces
            exact Quote Lock, checks figures by deterministic code, and generates a sendable receipt.
          </p>
          <Checker />
        </div>
      ) : (
        <>
          <div className="card">
            <div className="row gap wrap">
              <div>
                <h2>
                  {tab === "email"
                    ? "Pre-Send Email Safety Gate"
                    : tab === "share"
                      ? "Share, Drive Exposure & Billing Gate"
                      : "Submission, Unique-ID & Deadline Gate"}
                </h2>
                <p className="muted small">
                  Checks run on this app&apos;s server in memory (no database, no external send, no per-check AI API
                  charge for rules). Use synthetic or redacted data.{" "}
                  {tab === "email"
                    ? "Not inspected: Gmail/SMTP state or attachment file contents (filenames only)."
                    : tab === "share"
                      ? "Not inspected: live Google Drive or AWS API state beyond pasted JSON/text."
                      : "Not inspected: live portal submission state or latest web rules."}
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

            {tab === "email" && (
              <div className="form-grid">
                <div className="two-col">
                  <div>
                    <label htmlFor="em-sender">Sender email (From)</label>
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
                      placeholder="northwind.example"
                      onChange={(e) => updateEmail({ expectedOrgDomain: e.target.value })}
                    />
                  </div>
                </div>
                <label htmlFor="em-recipients">Recipients (To / CC, comma or newline separated)</label>
                <input
                  id="em-recipients"
                  value={email.recipients}
                  placeholder="partner@external.example"
                  onChange={(e) => updateEmail({ recipients: e.target.value })}
                />
                <label htmlFor="em-subject">Subject</label>
                <input
                  id="em-subject"
                  value={email.subject}
                  placeholder="Q4 update..."
                  onChange={(e) => updateEmail({ subject: e.target.value })}
                />
                <label htmlFor="em-body">Draft email body</label>
                <textarea
                  id="em-body"
                  rows={6}
                  value={email.body}
                  placeholder="Paste the email draft before sending..."
                  onChange={(e) => updateEmail({ body: e.target.value })}
                />
                <div className="two-col">
                  <div>
                    <label htmlFor="em-att">Attachment filenames (one per line)</label>
                    <textarea
                      id="em-att"
                      rows={3}
                      value={email.attachments}
                      placeholder="report.pdf"
                      onChange={(e) => updateEmail({ attachments: e.target.value })}
                    />
                  </div>
                  <div>
                    <label htmlFor="em-src">Source excerpt for v1 fact-check (optional)</label>
                    <textarea
                      id="em-src"
                      rows={3}
                      value={email.sourceFacts}
                      placeholder="Paste original report snippet to catch figure contradictions..."
                      onChange={(e) => updateEmail({ sourceFacts: e.target.value })}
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
              </div>
            )}

            {tab === "share" && (
              <div className="form-grid">
                <label htmlFor="sh-payload">Google Drive permissions/audit JSON, share URLs, or config snippet</label>
                <textarea
                  id="sh-payload"
                  rows={10}
                  value={share.rawPayload}
                  placeholder='Paste JSON from gdrive readonly audit-permissions, a Drive URL, or config snippet...'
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
                  placeholder="HARNESS_CORE_v3.2.md, LICENSE"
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
                    <span className="label-text" id="sub-now-lbl" style={{ display: "block", fontSize: 14, fontWeight: 600, marginTop: 10 }}>
                      Evaluation time (server clock)
                    </span>
                    <div
                      id="sub-now"
                      className="note small"
                      role="status"
                      aria-labelledby="sub-now-lbl"
                      style={{ margin: "6px 0 12px" }}
                    >
                      {reports.submission?.checkedAt
                        ? `${reports.submission.checkedAt} (server)`
                        : "Server clock enforced (UTC)"}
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
                    <label htmlFor="sub-yt-title">YouTube title</label>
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
                <label htmlFor="sub-yt-desc">YouTube description</label>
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
                {busy ? "Checking..." : "Run Safety Check (No AI Fee)"}
              </button>
              {activeReport && activeReport.findings.some((f) => f.autoFixable) && (
                <button
                  type="button"
                  className="ghost"
                  disabled={busy}
                  data-testid={`autofix-${tab}`}
                  onClick={() => void applyAutoFix(tab)}
                >
                  Apply Auto-Fix / Redact &amp; Re-Check
                </button>
              )}
              <span className="muted small hash-chip">Live hash: {liveHash.slice(0, 12)}</span>
            </div>
          </div>

          {(inputMutatedSinceCheck || (activeWf && revokedNotice[activeWf])) && (
            <div className="revoked-banner" role="alert" data-testid="approval-revoked">
              <strong>HOLD re-engaged:</strong> Input changed after the last check or approval. Re-run the safety check
              and approve the updated payload before copying or sending.
            </div>
          )}

          {activeReport && activeWf && (
            <div
              className={`card gate-card gate-${inputMutatedSinceCheck ? "HOLD" : activeReport.gateDecision}`}
              role="region"
              aria-live="polite"
              aria-label="Safety gate decision"
              data-testid={`gate-status-${activeWf}`}
            >
              <div className="row gap wrap">
                <div>
                  <span className={`gate-pill gp-${inputMutatedSinceCheck ? "HOLD" : activeReport.gateDecision}`}>
                    {inputMutatedSinceCheck ? "HOLD — Input changed" : decisionLabel(activeReport.gateDecision)}
                  </span>
                  <p className="muted small gate-meta">
                    {activeReport.findings.length} finding(s) · {blockFindings.length} blocking · Checked hash:{" "}
                    <code>{activeReport.inputSha256.slice(0, 16)}</code> · Engine: {activeReport.engineMode}
                  </p>
                </div>
              </div>

              {activeReport.findings.length === 0 ? (
                <p className="note">No rule triggers fired for this input. Review the scope boundary below before proceeding.</p>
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
                      <p className="small fix-line">
                        <strong>Suggested fix:</strong> {f.suggestedFix}
                      </p>
                    </li>
                  ))}
                </ul>
              )}

              {activeReport.uninspectedNotice.length > 0 && (
                <div className="note small">
                  <strong>Not inspected:</strong> {activeReport.uninspectedNotice.join(" ")}
                </div>
              )}

              <details className="payload-preview" open={activeReport.findings.some((f) => f.autoFixable)}>
                <summary className="small">
                  <strong>Preview redacted / sanitized payload{hasDiffChanges ? " (Before / After diff)" : ""}</strong>
                </summary>
                {hasDiffChanges ? (
                  <pre className="diff-view" data-testid="diff-view">
                    {diffLines.slice(0, 60).map((line, i) => (
                      <div
                        key={i}
                        className={`diff-line dl-${line.kind}`}
                        aria-label={
                          line.kind === "removed"
                            ? "Removed line"
                            : line.kind === "added"
                              ? "Added line"
                              : undefined
                        }
                      >
                        <span className="diff-mark">{line.kind === "removed" ? "-" : line.kind === "added" ? "+" : " "}</span>
                        {line.kind === "removed" ? redactSensitiveText(line.text).redacted || " " : line.text || " "}
                      </div>
                    ))}
                    {diffLines.length > 60 && (
                      <div className="diff-line dl-same">+{diffLines.length - 60} more line(s) omitted from preview</div>
                    )}
                  </pre>
                ) : (
                  <pre className="receipt-text light">{activeReport.redactedOrFixedPayload}</pre>
                )}
              </details>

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
                        clearApprovalOnly(activeWf);
                        setAckIds((prev) => {
                          const cur = new Set(prev[activeWf] ?? []);
                          if (checked) cur.add(f.id);
                          else cur.delete(f.id);
                          return { ...prev, [activeWf]: [...cur] };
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
                      clearApprovalOnly(activeWf);
                      setScopeAck((prev) => ({ ...prev, [activeWf]: e.target.checked }));
                    }}
                  />
                  I understand this check only guards drafts/actions routed here (not external Gmail/Drive apps directly).
                </label>
                <label htmlFor={`note-${activeWf}`}>Optional reviewer note</label>
                <input
                  id={`note-${activeWf}`}
                  maxLength={500}
                  value={reviewerNotes[activeWf] ?? ""}
                  placeholder="Why this action is approved or deferred..."
                  onChange={(e) => {
                    clearApprovalOnly(activeWf);
                    setReviewerNotes((prev) => ({ ...prev, [activeWf]: e.target.value }));
                  }}
                />
                {error && <p className="error small" role="alert" style={{ marginTop: 8 }}>{error}</p>}
                <button
                  type="button"
                  className="primary"
                  disabled={!canApprove || Boolean(verifiedReceipt)}
                  data-testid={`approve-${activeWf}`}
                  onClick={() => handleApprove(activeWf)}
                >
                  {verifiedReceipt ? "Receipt Issued (Re-check to Modify)" : "Approve & Issue Audit Receipt"}
                </button>
              </div>
            </div>
          )}

          {verifiedReceipt && activeReport && activeWf && (
            <div className="card receipt-card" data-testid={`receipt-${activeWf}`}>
              <div className="row gap wrap">
                <h3>Audit Receipt Issued</h3>
                <code className="rule-id">receipt: {verifiedReceipt.receiptSha256.slice(0, 16)}</code>
              </div>
              <p className="note small" style={{ margin: "0 0 10px" }}>
                <strong>Verification model:</strong> Input SHA-256 hashes the checked draft; Receipt SHA-256 hashes
                this local browser approval (unsigned; no user login or legal signature). Server Gate
                (<code>/api/guardian/execute</code>) checks a 15-min per-instance HMAC <code>checkToken</code> and
                re-runs rules in dry-run mode only (no real email, Drive, or portal send).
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
                    download={`bys-v2-${activeWf}-receipt-${verifiedReceipt.receiptSha256.slice(0, 8)}.png`}
                    className="link primary-link"
                  >
                    Download PNG Receipt Card
                  </a>
                )}
                <button
                  type="button"
                  className="primary"
                  onClick={() => copyToClipboard(activeReport.redactedOrFixedPayload, flash)}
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
                  data-testid={`exec-ok-${activeWf}`}
                  onClick={() => void runServerExecution(activeWf, false)}
                >
                  {execBusy ? "Verifying..." : "Execute Dry-Run via Server Gate"}
                </button>
                <button
                  type="button"
                  className="ghost"
                  disabled={execBusy}
                  data-testid={`exec-tamper-${activeWf}`}
                  onClick={() => void runServerExecution(activeWf, true)}
                >
                  Simulate Post-Approval Tamper
                </button>
                <button
                  type="button"
                  className="ghost"
                  onClick={() =>
                    downloadJson(`bys-v2-${activeWf}-receipt-${verifiedReceipt.receiptSha256.slice(0, 8)}.json`, verifiedReceipt.receiptJson)
                  }
                >
                  Download JSON Audit Log
                </button>
              </div>
              {error && <p className="error small" role="alert" style={{ marginTop: 8 }}>{error}</p>}
              {execResults[activeWf] && (
                <div
                  role={execResults[activeWf]!.body.executed ? "status" : "alert"}
                  className={`note small exec-result ${execResults[activeWf]!.body.executed ? "er-ok" : "er-block"}`}
                  data-testid={`exec-result-${activeWf}`}
                >
                  <strong>
                    Server Gate HTTP {execResults[activeWf]!.status} · executed={String(execResults[activeWf]!.body.executed)}
                    {execResults[activeWf]!.body.code ? ` · ${execResults[activeWf]!.body.code}` : ""}
                  </strong>
                  <div>{execResults[activeWf]!.body.message}</div>
                  {execResults[activeWf]!.body.actionSummary && <div>{execResults[activeWf]!.body.actionSummary}</div>}
                </div>
              )}
            </div>
          )}
        </>
      )}
      </div>

      <div className="card history-card" data-testid="history-panel">
        <div className="row gap wrap">
          <h3>Saved Local Audit Receipts ({savedState.receipts.length})</h3>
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
          <p className="muted small">No saved receipts yet. Approve a checked draft to store a local audit entry.</p>
        ) : (
          <ul className="history">
            {savedState.receipts.map((r) => (
              <li key={r.id}>
                <span>
                  <strong>{r.workflow.toUpperCase()}</strong> · <span className={`sev-pill sp-${r.gateDecision === "HOLD" ? "block" : r.gateDecision === "REVIEW" ? "warn" : "info"}`}>{r.gateDecision}</span> · {r.findingCount} finding(s)
                </span>
                <span className="muted small">
                  <code>{r.receiptSha256.slice(0, 10)}</code> · {new Date(r.approvedAt).toLocaleString()}
                </span>
              </li>
            ))}
          </ul>
        )}
      </div>
    </section>
  );
}
