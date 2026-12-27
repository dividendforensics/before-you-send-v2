"use client";

import Link from "next/link";
import { useEffect, useRef, useState } from "react";
import { parseProofFragment, verifyProofInBrowser, type ProofVerifyResult } from "@/lib/guardian/proof.ts";

const DEMO_DRAFT_KEY = "bys_proof_demo_draft";

export default function ProofVerifier() {
  const [fragment, setFragment] = useState("");
  const [subject, setSubject] = useState("");
  const [body, setBody] = useState("");
  const [keys, setKeys] = useState<Record<string, string> | null>(null);
  const [keysError, setKeysError] = useState("");
  const [result, setResult] = useState<ProofVerifyResult | null>(null);
  const [checking, setChecking] = useState(false);
  const verifySeqRef = useRef(0);

  useEffect(() => {
    const readHash = () => {
      verifySeqRef.current += 1;
      setResult(null);
      setFragment(window.location.hash.replace(/^#/, ""));
    };
    readHash();
    window.addEventListener("hashchange", readHash);

    // Optional one-time same-browser draft handoff (deleted immediately; never placed in URL).
    try {
      const raw = window.sessionStorage.getItem(DEMO_DRAFT_KEY);
      if (raw) {
        window.sessionStorage.removeItem(DEMO_DRAFT_KEY);
        const draft = JSON.parse(raw) as { subject?: string; body?: string };
        if (typeof draft.subject === "string") setSubject(draft.subject);
        if (typeof draft.body === "string") setBody(draft.body);
      }
    } catch {
      // Ignore storage errors silently.
    }

    fetch("/api/proof/keys", { cache: "no-store" })
      .then((r) => r.json())
      .then((d: { keys?: Record<string, string> }) => setKeys(d.keys ?? {}))
      .catch(() => {
        setResult(null);
        setKeys({});
        setKeysError("Could not load public verification keys right now.");
      });

    return () => window.removeEventListener("hashchange", readHash);
  }, []);

  useEffect(() => {
    // Immediately clear any prior verified/green status while inputs or URL change.
    const seq = ++verifySeqRef.current;
    setResult(null);
    if (!fragment || keys === null || keysError) {
      setChecking(false);
      return;
    }
    if (!subject && !body) {
      const parsed = parseProofFragment(fragment);
      if (!parsed) {
        setResult({ status: "invalid", reason: "Proof link is malformed, incomplete, or exceeds maximum size." });
      } else if (!keys[parsed.payload.kid]) {
        setResult({ status: "invalid", reason: `Signing key "${parsed.payload.kid}" is not trusted or has been retired.` });
      }
      setChecking(false);
      return;
    }

    setChecking(true);
    verifyProofInBrowser(fragment, subject, body, keys)
      .then((res) => {
        if (verifySeqRef.current === seq) setResult(res);
      })
      .finally(() => {
        if (verifySeqRef.current === seq) setChecking(false);
      });
  }, [fragment, subject, body, keys, keysError]);

  function handleTryTamper() {
    if (body.includes("14%")) {
      setBody(body.replace("14%", "41%"));
    } else if (/\d/.test(body)) {
      setBody(body.replace(/\d/, (d) => (d === "9" ? "8" : String(Number(d) + 1))));
    } else {
      setBody(`${body} (edited)`);
    }
  }

  // Only expose metadata when signature verification actually succeeded (unchanged or changed).
  const verifiedPayload =
    result && (result.status === "unchanged" || result.status === "changed") ? result.payload : undefined;

  return (
    <div className="bys-container is-tool">
      <header className="topbar">
        <Link href="/" className="brand-btn" style={{ textDecoration: "none" }}>
          <span className="brand-dot" aria-hidden="true" />
          Before You Send
        </Link>
        <Link href="/" className="ghost link back-btn">
          &larr; Check an email
        </Link>
      </header>

      <section className="guardian-shell" style={{ marginTop: 12 }}>
        <div>
          <h1 style={{ fontSize: "clamp(24px, 3.8vw, 34px)", marginBottom: 4 }}>Verify a checked email</h1>
          <p className="lede" style={{ fontSize: 14.5, marginTop: 2 }}>
            Check inside your browser whether the subject and body changed after the draft check. Nothing you paste here is sent to our server.
          </p>
        </div>

        {keysError && <p className="error small" role="alert">{keysError}</p>}

        {/* Place live verification banner ABOVE the form so mobile (390x844) sees the verdict immediately */}
        {checking && <p className="muted small" role="status" style={{ margin: "4px 0" }}>Verifying signature and text inside your browser...</p>}

        {result && (
          <div
            role="status"
            aria-live="polite"
            data-testid="proof-result"
            data-status={result.status}
            className={`card ${
              result.status === "unchanged"
                ? "wb-clear"
                : result.status === "unsupported"
                  ? "wb-review"
                  : "wb-hold"
            }`}
            style={{
              borderTopWidth: 5,
              borderTopStyle: "solid",
              padding: "12px 16px",
              marginBottom: 10,
              background:
                result.status === "unchanged"
                  ? "#f0fdf4"
                  : result.status === "unsupported"
                    ? "#fffbeb"
                    : "#fef2f2",
            }}
          >
            <span
              className={`gate-pill ${
                result.status === "unchanged"
                  ? "gp-CLEAR"
                  : result.status === "unsupported"
                    ? "gp-REVIEW"
                    : "gp-HOLD"
              }`}
              data-testid="proof-status-badge"
            >
              {result.status === "unchanged"
                ? "✓ Unchanged since the check"
                : result.status === "changed"
                  ? "✗ Changed after the check"
                  : result.status === "unsupported"
                    ? "! Cannot verify in this browser"
                    : "✗ This proof is not valid"}
            </span>
            <p style={{ margin: "6px 0 0", fontSize: 14 }}>{result.reason}</p>
            {result.status === "unchanged" && (
              <p className="small" style={{ margin: "6px 0 0", color: "#14532d" }}>
                <strong>This proves the text has not changed since the check. It does not prove every statement is true.</strong>{" "}
                Scope: subject and body text only (does not cover sender, recipients, or attachment contents).
              </p>
            )}
          </div>
        )}

        {!fragment ? (
          <div className="card" role="status" data-testid="proof-missing">
            <strong>No proof link data found</strong>
            <p className="muted small" style={{ marginBottom: 0 }}>
              Open the full proof URL (including everything after <code>#</code>) from the sender.
            </p>
          </div>
        ) : (
          <div className="card" style={{ padding: "14px 16px", marginBottom: 10 }}>
            <label htmlFor="proof-subject" style={{ marginTop: 2 }}>Subject you received</label>
            <input
              id="proof-subject"
              data-testid="proof-subject"
              value={subject}
              placeholder="Q4 Revenue Update"
              onChange={(e) => setSubject(e.target.value)}
            />
            <label htmlFor="proof-body" style={{ marginTop: 2 }}>Email body you received</label>
            <textarea
              id="proof-body"
              data-testid="proof-body"
              rows={7}
              value={body}
              placeholder="Paste the exact email text you received..."
              onChange={(e) => setBody(e.target.value)}
            />
            <div className="row gap wrap" style={{ marginTop: 4 }}>
              <button
                type="button"
                className="ghost"
                data-testid="try-tamper-proof"
                disabled={!body}
                onClick={handleTryTamper}
              >
                Try changing one number
              </button>
              <span className="muted small">
                Paste only the message text, without an added signature. Normalizes line breaks, spacing, NBSP, and quote marks; digits, words, and hidden characters stay strict.
              </span>
            </div>
          </div>
        )}

        {verifiedPayload && (
          <div className="card" data-testid="proof-metadata" style={{ padding: "14px 16px" }}>
            <h2 className="panel-title" style={{ marginBottom: 8 }}>
              Signed check summary {verifiedPayload.v === 1 ? "(legacy v1)" : "(v2)"}
            </h2>
            <div className="two-col small">
              <div><strong>Checked at:</strong> {new Date(verifiedPayload.checkedAt).toLocaleString()}</div>
              <div><strong>Decision:</strong> {verifiedPayload.decision}</div>
              {verifiedPayload.v === 2 ? (
                <>
                  <div>
                    <strong>Claims checked:</strong> {verifiedPayload.claimsChecked} of {verifiedPayload.claimsTotal}
                    {verifiedPayload.claimsUnchecked > 0 ? ` (${verifiedPayload.claimsUnchecked} unchecked)` : ""}
                  </div>
                  <div>
                    <strong>User acknowledged:</strong> {verifiedPayload.userAcknowledgedCount} (self-reported, not independent verification)
                  </div>
                  <div><strong>Scope:</strong> {verifiedPayload.scope}</div>
                  <div><strong>Policy version:</strong> {verifiedPayload.policyVersion}</div>
                </>
              ) : (
                <>
                  <div><strong>Claims checked (legacy v1):</strong> {verifiedPayload.claimsChecked}</div>
                  <div><strong>User acknowledged (legacy v1):</strong> {verifiedPayload.humanChecked} (self-reported)</div>
                </>
              )}
              <div>
                <strong>Check mode:</strong>{" "}
                {verifiedPayload.mode === "rules+bedrock"
                  ? "Rules + Amazon Bedrock"
                  : verifiedPayload.mode === "partial"
                    ? "Partial check (fallback/incomplete)"
                    : "Deterministic rules only"}
              </div>
            </div>
            <details className="payload-preview" style={{ marginTop: 10 }}>
              <summary className="small"><strong>Technical details &#9662;</strong></summary>
              <p className="muted small" style={{ margin: "6px 0 0" }}>
                Key ID: <code>{verifiedPayload.kid}</code> &middot; Schema v{verifiedPayload.v} &middot; Ed25519 signature verified
                locally in your browser. Proof links contain no email text, addresses, filenames, or keys.
              </p>
            </details>
          </div>
        )}
      </section>
    </div>
  );
}
