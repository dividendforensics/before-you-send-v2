import type { Metadata, Viewport } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "Before You Send 2.0 · Pre-Action Safety Brake for Solo Builders",
  description:
    "Deterministic pre-action safety checks (no per-check AI API fee) for outbound emails, Drive sharing permissions, billing cliffs, contest duplicate IDs/deadlines, and Quote-Locked AI fact-checking.",
};

export const viewport: Viewport = { width: "device-width", initialScale: 1, themeColor: "#0f172a" };

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
