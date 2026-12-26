# Building Before You Send 2.0 on AWS Amplify: A $0 Pre-Action Safety Brake for Solo Builders

*(Draft article for AWS Builder Center — sections `(a)` through `(g)`. Replace `<LIVE_URL>` and `<YOUTUBE_URL>` only after owner-approved deployment and upload.)*

## (a) Problem & Motivation

Modern AI assistants sound equally confident whether they are summarizing real quarterly earnings or inventing a number, attaching an `.env` file, pasting an API key into a draft email, or pointing a Google Drive link at a folder full of private notes. Enterprise platforms such as Microsoft Purview and Amazon Bedrock AgentCore Policy address organization-wide governance, yet solo founders, indie developers, and everyday knowledge workers rarely have IT teams to configure them.

Before You Send started as a Quote-Locked fact-checker built on AWS Amplify and Amazon Bedrock (`v1.0-aws-baseline`, preserved intact). While using AI agents in real daily workflows — preparing hackathon submissions, checking Drive sharing audits, reviewing cloud billing rules, and drafting emails — the same failure modes kept showing up:

1. Outbound drafts sent from the wrong email domain, containing credentials, or contradicting source figures.
2. Public link permissions (`anyoneWithLink`) left on parent folders, private checklists, or AWS S3 bucket policies (`Principal: "*"`).
3. Duplicate entries prepared for the same single-entry competition under a different display name, or YouTube descriptions broken by literal angle brackets (`->`).
4. Surprise cloud billing cliffs (`overage: true`, separate add-ons, or free credits expiring before judging ends).

**Before You Send 2.0** expands the original fact-checker into a **zero-login, `$0` deterministic pre-action safety brake** that intercepts risky drafts and configurations *before* they are approved, copied, or passed to a connected execution path.

## (b) How It Works & Architecture

Before You Send 2.0 organizes safety checks into four zero-login tabs backed by pure, zero-dependency TypeScript modules under `lib/guardian/`:

1. **Pre-Send Email Gate (`lib/guardian/emailGate.ts`):** Flags consumer-vs-organization sender mismatches (handling RFC 5322 `Name <email@domain>` addresses), escalates external recipients when high-severity sensitive content is present, detects **common secret and credential formats** (API keys, AWS `AKIA`/`ASIA` keys, Azure `AccountKey`, GitHub tokens, Stripe secret keys, JWTs, full-block PEM private keys including `ENCRYPTED PRIVATE KEY`, env/colon/JSON assignments incl. `PW`/`pwd`/`pass`, English/Korean prose passwords, Luhn-validated cards, Korean phone numbers, RRNs incl. labeled unhyphenated, labeled passport numbers, confidential strategy markers), flags bank accounts / plain-word prose candidates / S3 presigned URLs (`X-Amz-Signature=`) / OTP codes / adjacent-line split `sk-` keys as **`REVIEW`**, masks evidence in receipts and UI, strips invisible zero-width Unicode evasions, decodes bounded Base64 and URL-encoded tokens (while ignoring genuine `data:image/` URIs), blocks risky attachment filenames (`.env`, `.pem`, `id_rsa`), flags unapproved spend commitments, and calls the preserved **v1 Quote-Locked fact-checker** when a source excerpt is pasted.
2. **Share, Cloud ACL & Billing Gate (`lib/guardian/shareGate.ts`):** Parses Google Drive permission/audit JSON (`items[]` and Drive API v3 `files[]`), strips `ouid=` query parameters, blocks public folders/writers and sensitive filenames (incl. `password`, `contract`, `invoice`, `payslip`, `tax`, Korean payroll/contract/ID terms), flags any other non-allowlisted `type=anyone` Drive file as **`REVIEW`** (only explicitly allowlisted or owner/user-restricted files return `CLEAR`), inspects AWS S3/IAM JSON policies for `Principal: "*"`, `BlockPublicAcls: false`, and wildcard `Action: "*"` / `Resource: "*"` statements, catches generic `{ isPublic: true, canEdit: true }` ACLs, flags unrecognized non-empty input as `REVIEW`, and flags overage/whole-month billing cliffs or credit expiry conflicts.
3. **Submission, Unique-ID & Deadline Gate (`lib/guardian/submissionGate.ts`):** Blocks duplicate entries by **normalized official competition unique ID / URL / slug** (strips `www.` and query strings, handles colons in project names, flags `REVIEW` when existing submissions hit cap with unrelated IDs), enforces pre-kickoff code rules when `forbidden` or `unknown` even after build start, checks invalid timestamps and PT/KST timezone deadlines (`< 24h` freeze / `< 6h` lock / past deadline), sanitizes YouTube angle brackets, enforces exact token-boundary hashtag placement, and checks video duration and OSI license flags.
4. **AI Answer Fact-Check (`v1` core preserved):** Splits pasted AI answers into risk-ranked claims with exact Quote Lock, code-based unit/scale figure verification, coverage reporting, and optional Amazon Bedrock grounding checks.

Every Guardian workflow outputs a **`HOLD` / `REVIEW` / `CLEAR`** decision, a line-level Before/After diff viewer (`lib/guardian/diff.ts`), masked evidence quotes (raw secrets and full card/phone numbers are never written to receipts or `localStorage`), a high-DPI `1200×670` PNG audit receipt card (`lib/guardian/receiptCard.ts`), text receipt, and JSON audit log.

Crucially, approval is **bound to the exact input snapshot (`inputSha256`) and receipt digest (`receiptSha256`)**, and the server endpoint **`POST /api/guardian/execute`** (`lib/guardian/executeGate.ts` + `lib/guardian/serverToken.ts`) never trusts client-supplied `report` or `gateDecision` fields: it re-evaluates the raw payload fresh, rejects tampered inputs (`HTTP 409 ERR_INPUT_MUTATED`), rejects forged approvals (`HTTP 403 ERR_APPROVAL_TAMPERED`), blocks cross-workflow replays (`HTTP 403 ERR_WORKFLOW_MISMATCH`), and requires a short-lived (`15m` TTL) server-issued HMAC `checkToken` (`HTTP 403 ERR_INVALID_SERVER_TOKEN` / `ERR_APPROVAL_EXPIRED`). This provides tamper detection and execution gating — it is **not** user identity authentication or a legal digital signature.

## (c) AWS Amplify Gen 3 & `$0` Cost-Safety Design

- **Zero-surprise hosting:** `amplify.jsonc` is configured for an isolated app (`before-you-send-v2`) targeting Next.js `16.5.3` via `@aws-amplifygen3/adapter-nextjs` *(pending live Amplify Gen 3 deploy)*. Operators must configure a random 32+ character **`GUARDIAN_SERVER_SECRET`** in Amplify Console environment variables (`preview` and `production`); production fails closed with `HTTP 503 ERR_SERVER_SECRET_UNCONFIGURED` if unset or short so multi-instance Lambdas never silently drift with random per-process keys.
- **Deterministic `$0` default:** All three Guardian gates, diffing, SHA-256 hashing, and receipt generation run with **zero external API calls, zero databases, and zero Bedrock spend**. Guardian routes use an isolated per-IP rate limiter (`allowGuardian()`, `300/10m` per IP, **no global cap**, `Retry-After` on `429`) so traffic never blocks other visitors or consumes Tab 4's Bedrock `allowAi()` quota. Post-deploy check: confirm `clientIp()` resolves the real viewer IP behind CloudFront.
- **Optional Bedrock path preserved:** The v1 Amazon Bedrock integration remains optional and disabled until an owner explicitly pins `AI_MODEL_ID` with a budget cap. Even when enabled, in-app rate limits gracefully fall back to `$0` deterministic rules rather than refusing users or causing runaway bills.

## (d) Verification & Honest 100-Case Benchmark

Every check is verified mechanically with non-zero exit enforcement (`scripts/verify_v2.mjs` asserts `tests > 0`, `fail === 0`, `skipped === 0`, and scans dynamically for secrets, personal emails, and exaggerated claims):

- **Unit, evasion, mutation & fuzzing tests:** covers pure-TS SHA-256 ≡ `node:crypto`, encoded/zero-width secrets, AWS S3/IAM policies, allowlists, PT/KST boundaries, `computeLineDiff`, server execution attack rejections, and `1,000` corrupted/prototype-pollution `localStorage` inputs.
- **100-case balanced synthetic FP/FN benchmark (`eval/GUARDIAN_EVAL_RESULTS.md`):** combines `60` base cases and `40` adversarial/tricky-benign cases (`50` benign + `50` risky). Hard failures (such as split-line secrets across newlines and paraphrased semantic contradictions without lexical overlap) are kept intentionally inside the suite so real limits appear transparently rather than hiding behind a cherry-picked score.
- **Full asset manifest SHA-256 (`scripts/build_manifest.mjs`):** hashes every file under `.next/static` and `.next/server/app` instead of checking `index.html` alone.
- **Real-browser Playwright QA (`scripts/qa_browser.mjs`):** verifies Desktop `1440×900` and Mobile `390×844` (`>= 44px` touch targets, zero horizontal overflow), live `HTTP 200` / `409` / `403` server gate responses, approval revocation after single-field mutation, and full `page.reload()` persistence.
- **Ubuntu Linux CI:** automated on every push via `.github/workflows/ci.yml`.

## (e) Honest Scope Boundaries & Limitations

- **Common-format secret detection only:** The `$0` deterministic scanner detects common secret and credential formats; it does not guarantee catching every possible secret or custom token format.
- **Tamper detection vs. human-click/identity auth:** SHA-256 input binding and server-issued HMAC `checkToken` (`15m` TTL, single-use `jti` per instance) prove server-side evaluation and block post-check mutation/replay/uninspected direct calls. They do **not** prove human browser clicks without user login/OAuth, user identity authentication, or legal digital signatures; an automated script can call `/api/guardian`, receive a token, and submit a self-computed approval.
- **Internal 20-case post-freeze check (`eval/GUARDIAN_FRESH20_RESULTS.md`):** Self-authored in the same session (email secrets only); **not** a blind or independent external evaluation.
- **External AI 40-case check (pre-fix baseline):** An external AI authored 40 cases after reading part of the secret-detection code (**not blind**) and scored the pre-Round-4 build once: `13/20` risky caught, `19/20` benign passed. Results after fixing those cases are regression checks, **not** an independent evaluation.
- **Split-line and OTP limits:** Adjacent-line `sk-` splits and labeled OTP/verification codes trigger `REVIEW`, not guaranteed `HOLD`; splits across 3+ lines remain out of scope for deterministic `$0` scanning.
- **Pending external competition items:** AWS Agent Toolkit `aws-amplify` skill installation evidence, live Amplify Gen 3 URL (`<LIVE_URL>`), category tag `#workplace-efficiency`, single-entry v1-update verification under official rules, demo video re-recording from live URL mentioning `"AWS Amplify Your Ideas Competition"`, and YouTube upload (`<YOUTUBE_URL>`).
- **App-path boundary:** Before You Send 2.0 protects drafts and actions routed through this app (and connected execution handlers calling `executeWithGuard`). It **cannot** intercept manual clicks made directly inside external Gmail or Google Drive web interfaces.
- **Dry-run execution endpoint:** `POST /api/guardian/execute` currently runs in `dry-run-local` mode without live SMTP, Google Drive, or contest-portal write tokens.
- **Self-authored synthetic evaluation:** The 100-case benchmark was written alongside the engine; independent external red-teaming and a 5–10 person usability study remain planned next steps.
- **Semantic gaps:** Paraphrased meaning errors and cross-line obfuscated tokens require pairing the deterministic gate with optional Bedrock AI verification under an approved budget cap.

## (f) Try It Locally & Links

```bash
git clone https://github.com/dividendforensics/before-you-send-v2.git
cd before-you-send-v2
npm ci
node scripts/verify_v2.mjs
node --experimental-strip-types scripts/eval_guardian.mjs
npm run build
node scripts/build_manifest.mjs
```

- GitHub Repository: https://github.com/dividendforensics/before-you-send-v2
- Preserved v1 Baseline Tag: `v1.0-aws-baseline` (original repo: https://github.com/dividendforensics/before-you-send)
- Live Amplify Preview URL: `<LIVE_URL>` *(pending owner `aws login` deploy)*
- Demo Video (`< 3 min`): `<YOUTUBE_URL>`

### YouTube Description Template (0 angle brackets)

```text
#AWSAmplifyCompetition Before You Send 2.0 is a deterministic $0 pre-action safety brake built for AWS Amplify Gen 3. Check outbound emails, Google Drive and AWS S3/IAM sharing policies, billing cliffs, contest unique IDs and deadlines, and Quote-Locked AI claims before you send, share, or submit. Repo: https://github.com/dividendforensics/before-you-send-v2
```

## (g) License

Released under the **MIT License** (see `LICENSE` in the repository).
