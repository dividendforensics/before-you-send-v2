import GuardianWorkspace from "@/components/GuardianWorkspace";

export default function Home() {
  return (
    <main>
      <header className="hero">
        <p className="eyebrow">Before You Send 2.0 · Personal AI Safety Brake</p>
        <h1>Review before action — not after the mistake.</h1>
        <p className="lede">
          For AI-assisted solo builders preparing an email, sharing a file, or submitting a project. Catch
          contradicted figures, common secret leaks, unverified Drive permissions, and deadline mistakes before you
          send, share, or submit — backed by a SHA-256 receipt and server-issued HMAC check token.
        </p>
        <div className="trust-strip" aria-label="Architecture summary">
          <span className="trust-pill">Rules Engine: No per-check AI fee</span>
          <span className="trust-pill">Masked Receipts (Common Formats)</span>
          <span className="trust-pill">Server Gate: HMAC + SHA-256</span>
          <span className="trust-pill">Synthetic Self-Checks: 100 + 20 Cases</span>
          <span className="trust-pill">Zero Login Required</span>
        </div>
      </header>
      <GuardianWorkspace />
      <footer className="foot">
        <p>
          Checks run on this app&apos;s server in memory (no database storage, no external send, zero login, no
          per-check AI API charge for rules). Use synthetic or redacted data. Optional Amazon Bedrock AI
          fact-checking from v1 stays preserved on the fourth tab when configured.
        </p>
      </footer>
    </main>
  );
}
