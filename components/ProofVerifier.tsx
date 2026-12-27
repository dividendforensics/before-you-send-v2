"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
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

  useEffect(() => {
    const readHash = () => setFragment(window.location.hash.replace(/^#/, ""));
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
        setKeys({});
        setKeysError("Could not load public verification keys right now.");
      });

    return () => window.removeEventListener("hashchange", readHash);
  }, []);

  useEffect(() => {
    if (!fragment || keys === null) return;
    if (!subject && !body) {
      const parsed = parseProofFragment(fragment);
      if (!parsed) {
        setResult({ status: "invalid", reason: "Proof link is malformed, incomplete, or exceeds maximum size." });
      } else if (!keys[parsed.payload.kid]) {
        setResult({ status: "invalid", reason: `Signing key "${parsed.payload.kid}" is not trusted or has been retired.` });
      } else {
        setResult(null);
      }
      return;
    }
    let cancelled = false;
    setChecking(true);
    verifyProofInBrowser(fragment, subject, body, keys)
      .then((res) => {
        if (!cancelled) setResult(res);
      })
      .finally(() => {
        if (!cancelled) setChecking(false);
      });
    return () => {
      cancelled = true;
    };
  }, [fragment, subject, body, keys]);

  function handleTryTamper() {
    if (body.includes("14%")) {
      setBody(body.replace("14%", "41%"));
    } else if (/\d/.test(body)) {
      setBody(body.replace(/\d/, (d) => (d === "9" ? "8" : String(Number(d) + 1))));
    } else {
      setBody(`${body} (edited)`);
    }
  }

  const parsedMeta = fragment ? parseProofFragment(fragment)?.payload : undefined;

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

      <section className="guardian-shell" style={{ marginTop: 18 }}>
        <div>
          <h1 style={{ fontSize: "clamp(26px, 4vw, 36px)" }}>Verify a checked email</h1>
          <p className="lede" style={{ marginTop: 6 }}>
            Paste the subject and email you received to check inside your browser whether the text changed after it was checked.
          </p>
          <p className="note small" style={{ marginTop: 10 }}>
            <strong>This proves the text has not changed since the check. It does not prove every statement is true.</strong>{" "}
            Nothing you paste here is sent to our server.
          </p>
        </div>

        {keysError && <p className="error small" role="alert">{keysError}</p>}

        {!fragment ? (
          <div className="card" role="status" data-testid="proof-missing">
            <strong>No proof link data found</strong>
            <p className="muted small" style={{ marginBottom: 0 }}>
              Open the full proof URL (including everything after <code>#</code>) from the sender.
            </p>
          </div>
        ) : (
          <div className="card">
            <label htmlFor="proof-subject">Subject you received</label>
            <input
              id="proof-subject"
              data-testid="proof-subject"
              value={subject}
              placeholder="Q4 Revenue Update"
              onChange={(e) => setSubject(e.target.value)}
            />
            <label htmlFor="proof-body">Email body you received</label>
            <textarea
              id="proof-body"
              data-testid="proof-body"
              rows={8}
              value={body}
              placeholder="Paste the exact email text you received..."
              onChange={(e) => setBody(e.target.value)}
            />
            <div className="row gap wrap" style={{ marginTop: 6 }}>
              <button
                type="button"
                className="ghost"
                data-testid="try-tamper-proof"
                disabled={!body}
                onClick={handleTryTamper}
              >
                Try changing one number
              </button>
              <span className="muted small">Checks line breaks, spacing, and quotes; any number, word, or hidden character change triggers a warning.</span>
            </div>
          </div>
        )}

        {checking && <p className="muted small" role="status">Verifying inside your browser...</p>}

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
            <p style={{ margin: "10px 0 0", fontSize: 15 }}>{result.reason}</p>
          </div>
        )}

        {parsedMeta && (result?.status === "unchanged" || result?.status === "changed" || result?.status === "unsupported") && (
          <div className="card" data-testid="proof-metadata">
            <h2 className="panel-title" style={{ marginBottom: 10 }}>Signed check summary</h2>
            <div className="two-col small">
              <div><strong>Checked at:</strong> {new Date(parsedMeta.checkedAt).toLocaleString()}</div>
              <div><strong>Decision:</strong> {parsedMeta.decision}</div>
              <div><strong>Issues found / fixed:</strong> {parsedMeta.foundCount} found &middot; {parsedMeta.fixedCount} fixed</div>
              <div><strong>Claims checked:</strong> {parsedMeta.claimsChecked}</div>
              <div><strong>Human-checked items:</strong> {parsedMeta.humanChecked}</div>
              <div><strong>Check mode:</strong> {parsedMeta.mode === "rules+bedrock" ? "Rules + Amazon Bedrock" : "Built-in rules only"}</div>
            </div>
            <details className="payload-preview" style={{ marginTop: 10 }}>
              <summary className="small"><strong>Technical details &#9662;</strong></summary>
              <p className="muted small" style={{ margin: "6px 0 0" }}>
                Key ID: <code>{parsedMeta.kid}</code> &middot; Schema v{parsedMeta.v} &middot; Ed25519 signature verified
                locally in your browser. Proof links contain no email text, addresses, filenames, or keys.
              </p>
            </details>
          </div>
        )}
      </section>
    </div>
  );
}
