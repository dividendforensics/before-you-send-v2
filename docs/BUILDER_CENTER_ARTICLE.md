# Building Before You Send 2.0 on AWS Amplify: A No-AI-Fee Pre-Action Safety Brake for Solo Builders

*(Draft article for AWS Builder Center — 500+ words. Replace `<LIVE_URL>` and `<YOUTUBE_URL>` only after owner-approved deployment and upload.)*

## Problem & Build Journey

AI assistants write polished drafts whether the content is safe or not. While preparing hackathon submissions, reviewing Google Drive sharing audits, checking cloud billing rules, and sending work emails, the same concrete failure modes kept repeating: sending a draft from a personal domain, pasting credentials or `.env` files, leaving a folder or S3 bucket set to public access, or accidentally preparing a duplicate entry for a single-entry contest.

Before You Send started as a Quote-Locked fact-checker (`v1.0-aws-baseline`, preserved intact) on AWS Amplify and Amazon Bedrock. Enterprise governance tools like Microsoft Purview and Amazon Bedrock AgentCore Policy focus on company-wide deployments. **Before You Send 2.0** takes the opposite angle: a **zero-login, deterministic pre-action safety brake (no per-check AI API fee; Amplify hosting separate)** for solo builders and everyday AI users, split into four tabs:

1. **Pre-Send Email Gate** — sender domain checks, external recipient escalation, secret/PII detection and redaction, risky attachment blocking, unapproved spend warnings, and v1 Quote-Locked fact checks against a pasted source excerpt.
2. **Share, Drive & Cloud ACL Gate** — Google Drive permission JSON checks (defaulting non-allowlisted `type=anyone` links to `REVIEW`, blocking sensitive filenames and folders), AWS S3/IAM/RDS/SG policy checks, `ouid=` cleanup, and billing cliff detection.
3. **Submission, Unique-ID & Deadline Gate** — normalized competition unique-ID deduplication, pre-kickoff code rules, timezone-aware deadline checks, YouTube angle-bracket cleanup, hashtag boundary checks, video duration limits, and OSI license flags.
4. **AI Answer Fact-Check (`v1` core preserved)** — claim splitting, exact Quote Lock, deterministic unit/scale checks, and optional Bedrock grounding.

Every Guardian approval is bound to the exact input SHA-256 and receipt SHA-256, and `POST /api/guardian/execute` re-evaluates the raw payload server-side with a short-lived (`15m` TTL), single-use (`jti`, per instance) HMAC `checkToken` read from `GUARDIAN_SERVER_SECRET` (failing closed with `HTTP 503` in production if unset or shorter than 32 characters). That detects post-check tampering and replay within one instance; it does **not** prove human browser clicks without user login/OAuth, user identity auth, or a legal digital signature.

## Challenges & "Aha" Moments

Three real bugs surfaced during review cycles and reshaped how we built the engine:

1. **The Rate-Limiter Coupling Trap:** To guard optional Bedrock spend, the app already had `allowAi()` with a 30-per-IP and **300-total-across-everyone** cap per 10 minutes. Reusing it on the free rules-engine Guardian routes passed all 52 unit tests that existed in Round 2 cleanly — until an external AI reviewer simulated 400 requests from 250 distinct IP addresses. Requests failed after #262, locking out a brand-new visitor and draining Tab 4's Bedrock quota. We separated Guardian routes onto an isolated `allowGuardian()` limiter (`300/10m` per IP, **no global cap**, `Retry-After` on `HTTP 429`) and added a live 250-IP / 400-request check to Playwright QA.
2. **The Default-Green Trap on Public Drive Files:** Originally, Drive items with `type=anyone, role=reader` only triggered warnings if their filename matched a hardcoded keyword list. That meant `plan.pdf`, `contract.pdf`, `passwords.txt`, and Korean payroll files quietly returned `CLEAR`. Flipping the rule to **default `REVIEW`** for any non-allowlisted public link — and adding word boundaries so `taxi.png` is not blocked by `tax` — fixed the blind spot immediately.
3. **The Receipt Leakage Paradox:** Rendering raw matched secrets inside finding evidence quotes meant that approving a `HOLD` draft without auto-redacting accidentally copied the raw secret straight into the `1200×670` PNG receipt card and `localStorage`. Masking every finding field (`title`, `evidence`, `explanation`, `suggestedFix`) before rendering or persistence closed the leak.

## Practical Tips & Resources

- **Write the failing test before the fix:** Every round of hardening started with a concrete failing PoC test in `tests/guardian.test.ts` before changing detection code.
- **Never share rate-limit counters between no-AI-fee and paid endpoints:** Paid LLM guards need global caps; deterministic rules endpoints should fail open across distinct visitors and only limit abusive single IPs with clear `Retry-After` guidance.
- **Freeze your benchmark:** Keeping `eval/guardian_eval.json` (60) and `eval/guardian_adversarial.json` (40) untouched across patches keeps regressions visible instead of letting rules chase scores.
- **Check proxy IP headers after deploying:** Behind CloudFront, verify `clientIp()` resolves the viewer IP rather than a shared edge address.
- **Key modules to explore:** `lib/guardian/` (pure zero-dependency TypeScript), `lib/rate-limit.ts`, and `scripts/verify_v2.mjs` (full details in [README.md](https://github.com/dividendforensics/before-you-send-v2)).

## Verification Summary

| Check | Result | Notes |
| --- | --- | --- |
| Automated unit, PoC & fuzz tests (`scripts/verify_v2.mjs`) | **71/71 pass**, 0 fail, 0 skip (`claims` 17 + `guardian` 54) | Hygiene scan: 0 secrets, 0 personal emails, 0 local paths |
| Frozen 100-case synthetic eval (0 lines edited, real server path, Bedrock OFF) | `TP=47 TN=49 FP=1 FN=3` (`FPR 2.0%`, `FNR 6.0%`; `HOLD=48 REVIEW=21 CLEAR=31`) | All 3 FNs returned `REVIEW` (0 risky `CLEAR`); 18 benign `REVIEW` listed in `eval/GUARDIAN_EVAL_RESULTS.md` |
| Internal 20-case post-freeze check | `TP=10 TN=9 FP=1 FN=0` | Self-authored; **not** blind or independent |
| External AI 40-case check (pre-Round-4, non-blind) | `13/20` risky caught, `19/20` benign passed | Author read part of secret code; scored once before fixes |
| External AI 30-case check (on `0571b5d`, non-blind) | `7/15` risky caught, `12/15` benign passed | Author read prior secret code; scored once before Round 5 |
| Real Chromium Playwright QA + live HTTP guards | `PASS` | 250-IP 400/400 `200`, 301st single-IP `429` + `Retry-After`, `413` streaming cap, `no-store`, deadline guards, 320px/390px mobile |

Full commands, architecture details, and CI logs live in the repository [README.md](https://github.com/dividendforensics/before-you-send-v2).

## Lessons Learned & Known Limits

- **Scope honestly:** Deterministic rules catch common formats, not everything. Known gaps intentionally left documented rather than over-fitted include: passwords split across multiple lines, unlabeled pairs like `root / <password>`, standalone `passcode` hints, driver's license numbers, and all-lowercase dictionary passwords in prose (e.g., `The password is sunshine`).
- **App-path boundary:** Before You Send 2.0 protects drafts and payloads routed through this app; it cannot intercept clicks inside external Gmail or Google Drive web interfaces.
- **Dry-run execution & pending external items:** `POST /api/guardian/execute` runs in `dry-run-local` mode without live SMTP/Drive writes. AWS Amplify Gen 3 deployment (`<LIVE_URL>`), `aws-amplify` skill usage logs, optional Bedrock runs on `eval/sets/blind2.json`, and independent blind usability testing remain pending owner steps.

## Operating Cost (No Per-Check AI API Fee)

All three Guardian gates, hashing, diffing, and PNG receipt rendering run in memory on the app server with **no per-check AI API charge**, no database storage, no external send, and no Bedrock calls (`amplify.jsonc` targets AWS Amplify Gen 3 hosting once deployed; hosting tier limits/charges are separate from the rules engine). Use synthetic or redacted data when trying the public demo. The optional v1 Bedrock integration stays off unless an owner explicitly configures `AI_MODEL_ID` with a budget cap.

## Links & License

- Repository (MIT License): https://github.com/dividendforensics/before-you-send-v2
- Preserved v1 Baseline Tag: `v1.0-aws-baseline` (https://github.com/dividendforensics/before-you-send)
- Live Amplify Preview URL: `<LIVE_URL>` *(pending owner deploy)*
- Demo Video (`< 3 min`): `<YOUTUBE_URL>`

### YouTube Description Template (0 angle brackets)

```text
#AWSAmplifyCompetition Before You Send 2.0 is a deterministic pre-action safety brake (no per-check AI API fee) built for AWS Amplify Gen 3. Check outbound emails, Google Drive and AWS S3/IAM sharing policies, billing cliffs, contest unique IDs and deadlines, and Quote-Locked AI claims before you send, share, or submit. Repo: https://github.com/dividendforensics/before-you-send-v2
```
