import GuardianWorkspace from "@/components/GuardianWorkspace";

export default function Home() {
  return (
    <main>
      <header className="hero">
        <p className="eyebrow">Before You Send 2.0 · Personal AI Safety Brake</p>
        <h1>Verify before your AI assistant sends, shares, or submits.</h1>
        <p className="lede">
          Check outbound emails, Google Drive sharing JSON, billing cliffs, contest unique IDs and deadlines, and AI
          factual claims against original evidence — then approve with an auditable receipt. Zero login required.
        </p>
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
