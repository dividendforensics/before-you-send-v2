# Before You Send 2.0 — Personal AI Pre-Action Safety Brake

Check outbound emails, Google Drive sharing permissions & billing cliffs, contest unique IDs/deadlines, and AI factual claims **before** you send, share, or submit.

> **Isolated v2 development workspace:** Built separately from the preserved v1 baseline (`v1.0-aws-baseline`, commit `0c91791`) so the existing AWS Amplify submission remains untouched until you choose to deploy.

## Honest Scope Boundary

**Guards drafts and actions routed through this app (deterministic `$0` engine). Cannot block actions taken directly inside external apps such as Gmail or Google Drive web UI.** No login or OAuth is required to use any workflow.

## Four Integrated Workflows

1. **Pre-Send Email Gate (`lib/guardian/emailGate.ts`)**
   - Sender domain mismatch (supports RFC 5322 `Name <email@domain>` addresses)
   - External recipient escalation when sensitive/confidential content is present
   - Detects **common secret and credential formats** (e.g., `sk-`/`sk_live_`, GitHub tokens, Google API keys, AWS `AKIA`/`ASIA` keys, Slack tokens, JWTs, full-block PEM private keys including `ENCRYPTED PRIVATE KEY`, env/colon/JSON assignments, obfuscated Base64/URL-encoded tokens), Luhn-validated payment cards, phone numbers, and confidential strategy markers — with 1-click auto-redaction and masked evidence (never exposes raw secrets in receipts, PNG cards, or `localStorage`). **Does not guarantee catching every possible secret format.**
   - Risky attachment filenames (`.env`, `.pem`, `.key`, `SELF_TEST_PRIVATE`, etc.)
   - Unapproved billing / auto-renew / transfer commitments
   - Quote-Locked numerical & factual contradiction checks reusing **Before You Send v1** (`splitOffline` + `verifyOffline`) when a source excerpt is provided
2. **Share, Drive Exposure & Billing Gate (`lib/guardian/shareGate.ts`)**
   - Parses Google Drive permissions/audit JSON (`items[]` and Drive API v3 `files[]`) and AWS S3/IAM policies (`Principal: "*"`, `BlockPublicAcls: false`, wildcard `Action: "*"` / `Resource: "*"`) and returns `REVIEW` on unrecognized non-empty inputs
   - Strips `ouid=` query parameters from Drive URLs
   - Detects common secrets/credentials and billing cliff warnings (`overage: true`, whole-month cliffs, separately billed add-ons, inactivity auto-pause, credit expiry before judging end)
3. **Submission, Unique-ID & Deadline Gate (`lib/guardian/submissionGate.ts`)**
   - Duplicate entry detection by **normalized official competition unique ID / URL / slug** (strips `www.` and query strings, handles colons inside project names, flags `REVIEW` when existing submission list is at cap with unrelated IDs)
   - Past deadline, invalid timestamp (`HOLD`/`REVIEW`), `< 6h`, and `< 24h` freeze warnings
   - Pre-kickoff code/commit block when rules are `forbidden` OR `unknown` (even after the build window has started)
   - YouTube angle bracket (`<` / `>`) auto-sanitization, exact token-boundary hashtag presence/start-position check, video duration limit, credit expiry vs judging end, and OSI license check
4. **AI Answer Fact-Check (`v1` core preserved on Tab 4)**
   - Claim decomposition, exact Quote Lock, deterministic code figure checks, and sendable receipts.

## Cost & Verification Model

- **Default engine:** `$0.00` deterministic offline TypeScript rules (`POST /api/guardian`). No Bedrock calls, no paid AWS add-ons, and no database are required locally.
- **Input-hash-bound approval + server HMAC execution gate:** Editing any field after a check or approval immediately revokes approval (`ERR_INPUT_MUTATED`). `POST /api/guardian/execute` re-evaluates raw input fresh and verifies a short-lived (`15m` TTL) server-issued HMAC `checkToken` (`ERR_INVALID_SERVER_TOKEN` / `ERR_APPROVAL_EXPIRED`). Note: this provides post-check tamper detection and execution gating — it is **not** user identity authentication or a legal digital signature.
- **Optional Bedrock mode (not enabled locally):** Existing `v1` Bedrock integration and `eval/blind2.json` plan are preserved for an explicit future deployment with a budget cap.

## Local Commands

```bash
npm test                      # v1 + v2 unit, mutation & 1,000-case fuzz tests
node scripts/verify_v2.mjs    # Anti-False-Green TAP check (0 fail, 0 skip) + hygiene scan
npm run build                 # Next.js production build
node scripts/build_manifest.mjs   # Full .next asset manifest SHA-256 verification
node scripts/qa_browser.mjs   # Real Chromium desktop/mobile/reload QA
```

## License

MIT (see [LICENSE](LICENSE))
