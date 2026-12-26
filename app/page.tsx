import GuardianWorkspace from "@/components/GuardianWorkspace";

export default function Home() {
  return (
    <main>
      <header className="hero">
        <p className="eyebrow">Before You Send 2.0 · Personal AI Safety Brake</p>
        <h1>Catch wrong numbers and leaked keys before your AI sends it.</h1>
        <p className="lede">
          Paste an AI-drafted email to catch factual contradictions and common secret leaks before sending — plus
          companion gates for Google Drive &amp; AWS S3/IAM sharing exposure, billing cliffs, and competition
          unique-ID deadlines. Approve with a SHA-256 receipt and server-issued HMAC check token.
        </p>
        <div className="trust-strip" aria-label="Architecture summary">
          <span className="trust-pill">Engine: $0 Deterministic</span>
          <span className="trust-pill">Masked Receipts (No Raw Keys)</span>
          <span className="trust-pill">Server Gate: HMAC + SHA-256</span>
          <span className="trust-pill">Eval: 100-Case + Fresh-20</span>
          <span className="trust-pill">Zero Login Required</span>
        </div>
      </header>
      <GuardianWorkspace />
      <footer className="foot">
        <p>
          Deterministic $0 safety checks run locally by default. Optional Amazon Bedrock AI fact-checking from v1
          stays preserved on the fourth tab when configured. Nothing you paste is stored on a server.
        </p>
      </footer>
    </main>
  );
}
