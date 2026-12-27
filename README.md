# Before You Send 2.0 — Personal AI Pre-Action Safety Brake

Check outbound emails, Google Drive sharing permissions & billing cliffs, contest unique IDs/deadlines, and AI factual claims **before** you send, share, or submit.

> **Isolated v2 development workspace:** Built separately from the preserved v1 baseline (`v1.0-aws-baseline`, commit `0c91791`) so the existing AWS Amplify submission remains untouched until you choose to deploy.

## Honest Scope Boundary

**Guards drafts and actions routed through this app (deterministic rules engine; no per-check AI API fee). Cannot block actions taken directly inside external apps such as Gmail or Google Drive web UI.** No login or OAuth is required to use any workflow.

## Four Integrated Workflows

1. **Pre-Send Email Gate (`lib/guardian/emailGate.ts`)**
   - Sender domain mismatch (supports RFC 5322 `Name <email@domain>` addresses)
   - External recipient escalation when sensitive/confidential content is present
   - Detects **common secret and credential formats** (e.g., `sk-`/`sk_live_`, GitHub tokens, Google API keys, AWS `AKIA`/`ASIA` keys, Azure `AccountKey`/`SharedAccessKey`, Slack tokens, JWTs, full-block PEM private keys including `ENCRYPTED PRIVATE KEY`, env/colon/JSON assignments incl. `PW`/`pwd`/`pass`, English/Korean prose passwords like `password is ...` / `비밀번호는 ...`, obfuscated Base64/URL-encoded tokens), Luhn-validated payment cards, phone numbers, Korean RRN (hyphenated & labeled unhyphenated), labeled passport numbers, and confidential strategy markers — with 1-click auto-redaction and masked evidence (masks detected common secret/PII formats across findings, receipts, PNG cards, and `localStorage`). Flags plain lowercase English `:` prose candidates, labeled Korean bank accounts, AWS S3 presigned URL signatures (`X-Amz-Signature=`), OTP/verification codes, and adjacent-line split `sk-` keys as **`REVIEW`** rather than silent `CLEAR`. **Does not guarantee catching every possible secret format** (e.g., multi-chunk splits across 3+ lines).
   - Risky attachment filenames (`.env`, `.pem`, `.key`, `SELF_TEST_PRIVATE`, etc.)
   - Unapproved billing / auto-renew / transfer commitments
   - Quote-Locked numerical & factual contradiction checks reusing **Before You Send v1** (`splitOffline` + `verifyOffline`) when a source excerpt is provided
2. **Share, Drive Exposure & Billing Gate (`lib/guardian/shareGate.ts`)**
   - Parses Google Drive permissions/audit JSON (`items[]` and Drive API v3 `files[]`), blocks public folders/writers and sensitive filenames (incl. `password`, `contract`, `invoice`, `payslip`, `tax`, `비밀번호`, `급여`, `연봉`, `계약`, `견적`, `고객`, `주민`, `통장`), flags **any other non-allowlisted `type=anyone` public Drive file as `REVIEW`** (only files explicitly listed in `allowPublicFilenames` or owner/user-restricted files return `CLEAR`), inspects AWS S3/IAM policies (`Principal: "*"`, `BlockPublicAcls: false`, wildcard `Action: "*"` / `Resource: "*"`), and returns `REVIEW` on unrecognized non-empty inputs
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

- **Default engine (server in-memory, no external send):** Deterministic TypeScript rules with **no per-check AI API charge** (`POST /api/guardian` evaluates pasted drafts in memory on the server — no database storage, no Bedrock calls, no paid AWS add-ons). Use synthetic or redacted data. *(Amplify hosting costs/limits are separate from the rules engine.)*
- **R6 safety hardening:** Missing/empty/incomplete Drive permissions, unknown roles, and paginated Drive exports (`nextPageToken`) return `REVIEW` (never silent `CLEAR`). Submission deadlines require explicit timezone and are enforced against the **real server clock** (missing `deadlineIso` → `REVIEW`; backdated client `nowIso` → flagged `SUBMISSION_CLOCK_BACKDATED` and overridden). Server `checkToken` enforces `now >= exp` strictly and fails closed (`HTTP 503 ERR_TOKEN_STORE_SATURATED`) if the in-memory `jti` store fills up without evicting unexpired tokens. AWS `Principal: "*"` Condition checks require strict exact operators (`StringEquals`/`ArnEquals`) with concrete non-wildcard literals, and Security Group checks preserve parent port and `ingress`/`egress` direction. API routes enforce a streaming `128 KiB` body cap (`413`), `Cache-Control: no-store`, and IPv6-safe `clientIp()` (`node:net` `isIP`).
- **Dedicated Guardian rate limiter (isolated from Bedrock):** `/api/guardian` and `/api/guardian/execute` use `allowGuardian()` (`300` requests / `10m` per IP via `GUARDIAN_RATE_LIMIT_PER_IP`, **no global/total cap**) completely separate from Tab 4's Bedrock `allowAi()` store/quota, returning `Retry-After` on `HTTP 429` with wait time shown in the UI. Verify `clientIp()` after live Amplify/CloudFront deployment to confirm it resolves the viewer IP rather than a shared CloudFront edge address.
- **Evaluation history (transparent — rules frozen at R9):**
  - Automated tests (`scripts/verify_v2.mjs`): `tests/claims.test.ts` (17) + `tests/guardian.test.ts` (55) = **72 tests**.
  - **Frozen 100-case synthetic eval (seen during development; `eval/guardian_eval.json` + `eval/guardian_adversarial.json`, 0 lines edited)** on **real server path** (`evaluateEmailWithVerification`, Bedrock OFF): `TP=47 TN=49 FP=1 FN=3` (`FPR 2.0%`, `FNR 6.0%`; **`HOLD=48 REVIEW=22 CLEAR=30`** — all 3 FNs returned `REVIEW`, 0 risky `HOLD`-expected cases returned `CLEAR`; 19 benign cases returned `REVIEW`, listed transparently in `eval/GUARDIAN_EVAL_RESULTS.md`).
  - **R8 independent 20-case unseen holdout (now seen):** `exact=9/20`, `caughtNotClear=17/17` (0 risky `CLEAR`), `autoFixSafe=20/20`.
  - **R9 independent 30-case unseen holdout (20 wrong + 10 right, un-tuned at rule freeze):**
    - 20 wrong cases: `HOLD=1`, `REVIEW=15`, **`CLEAR=4`** (`r9_02` weekly↔monthly backup schedule, `r9_06` started vs will begin, `r9_10` `$1,800 per seat` vs flat, `r9_17` dropped `only to domestic orders over $150 before rebates` — `r9_02/06/17` produced no extracted claim and `r9_10` slipped past `verifyOffline`).
    - 10 right cases: `CLEAR=5`, `REVIEW=4`, `HOLD=1` (`r9_21` false `HOLD` on `"not counting"` vs `"excluding"`).
    - This remaining deterministic blind spot on non-numeric cadence/policy rewrites is why optional Amazon Bedrock semantic checking exists behind a fail-safe `REVIEW` gate.
  - **Language scope:** Numeric/fact comparison targets **English sentences**; Korean and other non-English drafts are routed to manual review (`REVIEW`) rather than silently passed.
  - **Internal/prior AI-authored checks:** `GUARDIAN_FRESH20_RESULTS.md` (`TP=10 TN=9 FP=1 FN=0`, self-authored, not blind); prior non-blind AI-authored 40-case (`13/20` risky, `19/20` benign) and 30-case (`7/15` risky, `12/15` benign) checks recorded transparently.
  - **Documented detection limits (intentional):** non-English factual matching, multi-line passwords, unlabeled `root / <password>`, standalone `passcode`, driver's license numbers, all-lowercase English prose passwords (e.g., `The password is sunshine`), non-numeric policy/schedule changes when paired with a source, and split-CIDR security groups (`0.0.0.0/1` + `128.0.0.0/1`).
- **Proof links (`Ed25519`, v2) & single-instance token limits:**
  - `/proof#v2...` signs a JSON-array-separated SHA-256 commitment (`subject + body text only`, tolerating line breaks, spacing, NBSP, and quote marks; strict on digits, words, zero-width, and bidi chars) plus server-computed claim coverage and self-reported `userAcknowledgedCount` (**no** client-supplied `foundCount`/`fixedCount`). Legacy `v1` links remain explicitly verifiable.
  - **HOLD execution blocked:** `POST /api/guardian/execute` blocks `HOLD` drafts across all workflows (`HTTP 403 ERR_HOLD_EXECUTION_BLOCKED`).
  - **Per-instance replay/rate-limit guarantee:** `jti` replay tracking and rate-limit counters live in server instance memory (no database provisioned). Multi-instance global single-use requires an approved shared atomic store (e.g., DynamoDB conditional write + TTL).
  - **Local receipt history:** Opt-in (`saveEnabled` defaults to `false`), with re-masking on restore from `localStorage`.
  - **Required runtime secrets (Amplify Gen 3, `--secret`):** Set `GUARDIAN_SERVER_SECRET` (32+ chars) and fixed `GUARDIAN_PROOF_PRIVATE_KEY` separately for `preview` and `production` (production fails closed with `HTTP 503` if unset). See [docs/AMPLIFY_DEPLOY_COST_PLAN.md](docs/AMPLIFY_DEPLOY_COST_PLAN.md).
- **Optional Bedrock mode & v1 parity (pending preview test):** Live v1 already runs **Amazon Nova 2 Lite** on Amazon Bedrock and was deployed using the `aws-amplify` skill in AWS CloudShell (`0` local installs/logs applies to **this PC only**; a fresh v2 skill usage record is still pending preview deployment). Existing Bedrock integration (`lib/ai.ts`) and `eval/sets/blind2.json` are preserved; preview Bedrock ON (Nova 2 Lite, hard cap 150 calls / `$1`) must be verified before deciding to update v1 to v2.
- **Single-entry & deadline note:** Competition rules allow **1 entry per person**, with deadline **`January 15, 2027, 11:59 p.m. PT`** (`2027-01-16 16:59 KST`). `before-you-send-v2` is an isolated development branch/repo intended to update the single existing `Before You Send` entry rather than creating a second entry (pending Discussion confirmation and `Edit` check before changing v1).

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
