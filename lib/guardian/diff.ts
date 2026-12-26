// Pure zero-dependency line-level diff helper for visual Before / After inspection.

export interface DiffLine {
  kind: "same" | "removed" | "added";
  text: string;
}

/**
 * Computes a compact, deterministic LCS-based line diff (bounded to 240 lines per side).
 */
export function computeLineDiff(before: string, after: string): DiffLine[] {
  const a = before.replace(/\r/g, "").split("\n").slice(0, 240);
  const b = after.replace(/\r/g, "").split("\n").slice(0, 240);
  const n = a.length;
  const m = b.length;

  // Fast path: identical
  if (n === m && a.every((line, i) => line === b[i])) {
    return a.map((text) => ({ kind: "same", text }));
  }

  // Build DP table for LCS
  const dp: Uint16Array[] = Array.from({ length: n + 1 }, () => new Uint16Array(m + 1));
  for (let i = n - 1; i >= 0; i -= 1) {
    for (let j = m - 1; j >= 0; j -= 1) {
      if (a[i] === b[j]) dp[i][j] = dp[i + 1][j + 1] + 1;
      else dp[i][j] = dp[i + 1][j] >= dp[i][j + 1] ? dp[i + 1][j] : dp[i][j + 1];
    }
  }

  const out: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) {
      out.push({ kind: "same", text: a[i] });
      i += 1;
      j += 1;
    } else if (dp[i + 1][j] >= dp[i][j + 1]) {
      out.push({ kind: "removed", text: a[i] });
      i += 1;
    } else {
      out.push({ kind: "added", text: b[j] });
      j += 1;
    }
  }
  while (i < n) {
    out.push({ kind: "removed", text: a[i] });
    i += 1;
  }
  while (j < m) {
    out.push({ kind: "added", text: b[j] });
    j += 1;
  }
  return out;
}
