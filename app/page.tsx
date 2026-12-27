import GuardianWorkspace from "@/components/GuardianWorkspace";

export default function Home() {
  return (
    <main className="app-root">
      <GuardianWorkspace />
      <footer className="foot app-foot">
        <p>
          Checks run on this app&apos;s server in memory (no database, no external send, zero login). Use synthetic or
          redacted data.
        </p>
      </footer>
    </main>
  );
}
