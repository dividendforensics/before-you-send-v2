# Local review branch

This snapshot is for offline evaluation of the deterministic checks. The server
cannot instantiate an AI model or a Bedrock guardrail. Model and guardrail
environment variables do not enable them. Remote evaluation via BYS_URL is
refused. The HTTP smoke helper exits with status 64 before any request, even
for local URLs. Use synthetic data and run npm test with dependencies already installed.
A missing AI score means that check was not run. It is not evidence of safety.

The project description below documents the competition version. Its deployment
and live-service instructions do not apply to this branch. No production site,
billing setting or competition submission has been changed by this patch.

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
- **Dedicated Guardian rate limiter (isolated from Bedrock):** `/api/guardian` and `/api/guardian/execute` use `allowGuardian()` (`300` requests / `10m` per IP via `GUARDIAN_RATE_LIMIT_PER_IP`, **no global/total cap**) completely separate from Tab 4's Bedrock `allowAi()` store/quota (`allowAi()` counts **actual Bedrock model calls**, repo defaults `RATE_LIMIT_PER_IP=60` and `RATE_LIMIT_TOTAL=300` per 10m; live preview is configured at `RATE_LIMIT_PER_IP=120` / `RATE_LIMIT_TOTAL=300` after R12; unchanged re-checks reuse a 10-minute per-instance signed `checkToken` with `0` Bedrock calls), returning `Retry-After` on `HTTP 429` with wait time shown in the UI. Live preview currently leaves `TRUST_CLOUDFRONT_VIEWER_ADDRESS` unset (`0`), so `clientIp()` resolves the rotating CloudFront edge PoP IP — per-IP limiting is **not** yet reliable as a per-user limit on preview.
- **Evaluation history (transparent — rules frozen at R12, commit `696c46f`):**
  - Automated tests (`scripts/verify_v2.mjs`): `tests/claims.test.ts` (17) + `tests/guardian.test.ts` (58) = **75 tests**.
  - **Frozen 100-case synthetic eval (seen during development; `eval/guardian_eval.json` + `eval/guardian_adversarial.json`, 0 lines edited)** on **real server path** (`evaluateEmailWithVerification`, Bedrock OFF): `TP=47 TN=49 FP=1 FN=3` (`FPR 2.0%`, `FNR 6.0%`; **`HOLD=48 REVIEW=22 CLEAR=30`** — identical before and after R12; all 3 FNs returned `REVIEW`, 0 risky `HOLD`-expected cases returned `CLEAR`; 19 benign cases returned `REVIEW`, listed transparently in `eval/GUARDIAN_EVAL_RESULTS.md`).
  - **R8 independent 20-case unseen holdout (now seen):** `exact=9/20`, `caughtNotClear=17/17` (0 risky `CLEAR`), `autoFixSafe=20/20`.
  - **R9 independent 30-case unseen holdout (20 wrong + 10 right, un-tuned):**
    - 20 wrong cases: `HOLD=1`, `REVIEW=15`, **`CLEAR=4`** (`r9_02` weekly↔monthly backup schedule, `r9_06` started vs will begin, `r9_10` `$1,800 per seat` vs flat, `r9_17` dropped `only to domestic orders over $150 before rebates` — `r9_02/06/17` produced no extracted claim and `r9_10` slipped past `verifyOffline`).
    - 10 right cases: `CLEAR=5`, `REVIEW=4`, `HOLD=1` (`r9_21` false `HOLD` on `"not counting"` vs `"excluding"`).
  - **R10 preview 24-case eval (`Nova 2 Lite`, un-tuned):** OFF wrong `CLEAR=5/14`, right `CLEAR=1/10`; ON wrong `CLEAR=4/14` (`HOLD=8, REVIEW=2`), right `CLEAR=1/10` (`REVIEW=7, HOLD=2`: `r10_13` bare noun-phrase subject & `r10_17` parenthetical `polarityClash`, both fixed in R11). `r9_10` flipped `CLEAR → HOLD`.
  - **R11 blind 40-case eval (frozen at `1ddae83`, un-tuned; 20 wrong + 20 right — kept verbatim):**
    - OFF (`rules`): wrong `CLEAR=0/20` (`HOLD=1, REVIEW=19`), `zeroCheckedCLEAR=0`, right `CLEAR=0/20` (`REVIEW=17, HOLD=3`).
    - ON (`global.amazon.nova-2-lite-v1:0`, preview Deploy #3 `yklm8xy0la`): wrong **`CLEAR=0/20`** (`HOLD=14, REVIEW=6`), `zeroCheckedCLEAR=0/40` *(R12 found and fixed exceptions outside the 40 cases: bare `All`/`Everyone`/`Team` lines treated as greetings and weekday/meal lines skipped beside a checked sentence)*, right **`CLEAR=6/20`** (`REVIEW=11`, **`HOLD=3`**: `r11_32`, `r11_34`, `r11_37`), multi-sentence latency **`median 3,534 ms / max 5,085 ms`** (`timedOut=0, aiFailed=0, limited=0`, `277` cumulative reported calls).
    - **Honest gaps:** `rightCLEAR=6/20` (below `>=14/20` target) and `rightHOLD=3/20` (above `0~1/20` target) because deterministic `polarityClash` blocked synonymous negation/exception wording (`r11_32` `ineligible`/`not reimbursable`, `r11_34` `do not apply`/`override`, `r11_37` `unless written non-renewal`/`without written opt-out`) even though Bedrock reported `contradictedCount=0`. `r11_04`, `r11_10`, and `r11_24` matched `CASUAL_PLAN_RE` (`saturday`/`tuesday`/`dinner`) and safely returned `REVIEW` (`EMAIL_NO_CLAIMS_CHECKED`, `0/0` checked, never `CLEAR`).
  - **R12 blind 30-case eval (frozen at `696c46f`, un-tuned; 15 wrong multi-sentence + 15 right incl. 7 synonym-negation):**
    - OFF (`rules`): wrong `CLEAR=0/15` (`HOLD=3, REVIEW=12`), `zeroCheckedCLEAR=0`, right `CLEAR=0/15` (`REVIEW=8, HOLD=7`: `r12_16`, `r12_18`, `r12_19`, `r12_20`, `r12_21`, `r12_22`, `r12_29`).
    - ON (`global.amazon.nova-2-lite-v1:0`, preview Deploy #4 `hcsixbvj1j`): wrong **`CLEAR=0/15`** (**`HOLD=14, REVIEW=1`**), `zeroCheckedCLEAR=0/30`, skipped non-greeting `CLEAR=0`, right **`CLEAR=3/15`** (`REVIEW=10`, **`HOLD=2`**: `r12_20`, `r12_22` — downgraded `5` of `7` OFF false `HOLD`s to `REVIEW`), multi-sentence latency **`median 2,285 ms / max 3,494 ms`** (`timedOut=0, aiFailed=1 [r12_15 partial, still HOLD], limited=0`, `199` cumulative reported calls).
    - Repro email (`Revenue grew 14%... kickoff meeting is on Tuesday... warehouse closes on Saturday.` vs Thursday/Sunday): **`HOLD`** (`3/3` checked, `contradicted=2`, `3,247 ms`). Catching wrong emails comes first; uncertain statements are routed to human review rather than forced green.
  - **Language scope:** Numeric/fact comparison targets **English sentences**; Korean and other non-English drafts are routed to manual review (`REVIEW`) rather than silently passed.
  - **Internal/prior AI-authored checks:** `GUARDIAN_FRESH20_RESULTS.md` (`TP=10 TN=9 FP=1 FN=0`, self-authored, not blind); prior non-blind AI-authored 40-case (`13/20` risky, `19/20` benign) and 30-case (`7/15` risky, `12/15` benign) checks recorded transparently.
  - **Documented detection limits (intentional):** Requests, thanks, questions and the subject line are not fact-checked by Bedrock. The app lists them as "Not checked". Also: non-English factual matching, multi-line passwords, unlabeled `root / <password>`, standalone `passcode`, driver's license numbers, all-lowercase English prose passwords (e.g., `The password is sunshine`), non-numeric policy/schedule changes when paired with a source, and split-CIDR security groups (`0.0.0.0/1` + `128.0.0.0/1`).
- **Proof links (`Ed25519`, v2) & single-instance token limits:**
  - `/proof#v2...` signs a JSON-array-separated SHA-256 commitment (`subject + body text only`, tolerating line breaks, spacing, NBSP, and quote marks; strict on digits, words, zero-width, and bidi chars) plus server-computed claim coverage and self-reported `userAcknowledgedCount` (**no** client-supplied `foundCount`/`fixedCount`). Legacy `v1` links remain explicitly verifiable.
  - **HOLD execution blocked:** `POST /api/guardian/execute` blocks `HOLD` drafts across all workflows (`HTTP 403 ERR_HOLD_EXECUTION_BLOCKED`).
  - **Per-instance replay/rate-limit guarantee:** `jti` replay tracking and rate-limit counters live in server instance memory (no database provisioned). Multi-instance global single-use requires an approved shared atomic store (e.g., DynamoDB conditional write + TTL).
  - **Local receipt history:** Opt-in (`saveEnabled` defaults to `false`), with re-masking on restore from `localStorage`.
  - **Required runtime secrets (Amplify Gen 3, `--secret`):** Set `GUARDIAN_SERVER_SECRET` (32+ chars) and fixed `GUARDIAN_PROOF_PRIVATE_KEY` separately for `preview` and `production` (production fails closed with `HTTP 503` if unset). See [docs/AMPLIFY_DEPLOY_COST_PLAN.md](docs/AMPLIFY_DEPLOY_COST_PLAN.md).
- **Live production deployment & Bedrock parity:** Isolated `before-you-send-v2` **`production`** (`https://before-you-send-v2.amplify.app`, `ap-southeast-2`, Deploy `xsnej447pi`, `RATE_LIMIT_PER_IP=120 / RATE_LIMIT_TOTAL=300`) runs pinned **Amazon Nova 2 Lite** (`bys_v2_prod_ai`) with fresh production secrets and official `aws-amplify` skill (v3) usage logged at [docs/AWS_AMPLIFY_SKILL_USAGE_LOG.md](docs/AWS_AMPLIFY_SKILL_USAGE_LOG.md) (raw preview subdomain redacted). Existing v1 (`https://before-you-send.amplify.app/`) remains preserved untouched (`HTTP 200`).
- **Single-entry & deadline note:** Competition rules allow **1 entry per person**, with deadline **`January 15, 2027, 11:59 p.m. PT`** (`2027-01-16 16:59 KST`). Update the single existing `Before You Send` entry (`3Nb98LORdMNyQGafwJ0x1Jg6BXS`) rather than creating a second entry.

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
