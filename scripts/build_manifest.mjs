// Generates and verifies a complete SHA-256 manifest of all built Next.js static & app server assets.
// Enforces HARNESS_CORE_v3.2.md §4 (never rely on index.html hash alone).

import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { join } from "node:path";

const ROOT = process.cwd();
const TARGET_DIRS = [".next/static", ".next/server/app"];
const MANIFEST_PATH = join(ROOT, ".next", "asset-manifest-sha256.json");

function walk(dir, out) {
  for (const entry of readdirSync(dir)) {
    const full = join(dir, entry);
    const st = statSync(full);
    if (st.isDirectory()) walk(full, out);
    else out.push(full);
  }
}

function sha256File(filePath) {
  const buf = readFileSync(filePath);
  return { sha256: createHash("sha256").update(buf).digest("hex"), bytes: buf.length };
}

const files = [];
for (const rel of TARGET_DIRS) {
  const abs = join(ROOT, rel);
  try {
    if (statSync(abs).isDirectory()) walk(abs, files);
  } catch {
    console.error(`FAIL: missing build directory ${rel}`);
    process.exit(1);
  }
}
files.sort();

if (files.length === 0) {
  console.error("FAIL: 0 built assets found in .next");
  process.exit(1);
}

const entries = {};
let totalBytes = 0;
for (const f of files) {
  const rel = f.slice(ROOT.length + 1).replace(/\\/g, "/");
  const info = sha256File(f);
  entries[rel] = info;
  totalBytes += info.bytes;
}

const manifest = {
  generatedAt: new Date().toISOString(),
  totalFiles: files.length,
  totalBytes,
  entries,
};
writeFileSync(MANIFEST_PATH, `${JSON.stringify(manifest, null, 2)}\n`, "utf8");

// Re-read and verify 100% parity against disk
const loaded = JSON.parse(readFileSync(MANIFEST_PATH, "utf8"));
let mismatches = 0;
for (const [rel, meta] of Object.entries(loaded.entries)) {
  const now = sha256File(join(ROOT, rel));
  if (now.sha256 !== meta.sha256 || now.bytes !== meta.bytes) {
    console.error(`MISMATCH: ${rel}`);
    mismatches += 1;
  }
}

console.log(`ASSET_MANIFEST totalFiles=${loaded.totalFiles} totalBytes=${loaded.totalBytes} mismatches=${mismatches}`);
if (mismatches > 0) process.exit(1);
console.log("ASSET_MANIFEST_VERIFY=PASS");
