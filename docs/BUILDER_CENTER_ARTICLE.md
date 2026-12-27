# Building Before You Send 2.0 on AWS Amplify Gen 3: Stopping AI Send Accidents Before They Leave Your Draft

*(Draft article for AWS Builder Center — 500+ words. Replace `<LIVE_URL>` and `<YOUTUBE_URL>` only after owner-approved preview/production deployment and upload.)*

## Ten Seconds Before an Expensive Mistake

An AI assistant drafts a polished Q4 client email in seconds. It looks ready to send — except **revenue growth says `18%` instead of `14%`**, a **temporary API key** is still pasted inside the body, and **`.env.production`** is listed as an attachment.

One click sends all three to a partner inbox. **AI wrote it. Your name is on it.**

While enterprise platforms like Microsoft Purview and Amazon Bedrock AgentCore Policy target organization-wide deployments, solo builders, freelancers, and everyday AI users rarely have a lightweight safety brake right before hitting Send. **Before You Send 2.0** solves that gap on **AWS Amplify Gen 3** (Node.js 24 SSR) with **zero login** and **no per-check AI API fee** for its deterministic rules layer:

1. **Try the risky email** (Click 1): Instantly flags all three risks side by side against your pasted source quote — highlighting `18%` vs `14%`, showing a friendly masked key (`sk-••••`), and flagging `.env.production`.
2. **Fix it for me** (Click 2): Safely swaps the unambiguous `18% → 14%` figure, strips the standalone key-sharing line cleanly (no leftover `[REDACTED_...]` text), removes `.env.production`, and re-runs the authoritative server check to reach **Ready for your review** (`No issues detected within checked scope`).
3. **Approve & create proof link** (Click 3): Issues a stateless **Ed25519 (v2)** URL-fragment proof link (`/proof#v2...`). Open it in an incognito window: paste the email and it verifies **Unchanged since the check** locally in the recipient's browser (zero email text leaves their device). Flip `14% → 41%`, insert an invisible zero-width character, or alter one byte of the signature, and verification immediately switches to **Changed** or **Invalid**.

Alongside the hero email workflow, three companion tabs reuse the same safety discipline: **Share & Cloud ACL Gate** (Google Drive JSON + AWS S3/IAM/SG + billing cliffs), **Submission & Deadline Gate** (normalized competition unique IDs, pre-kickoff commit rules, timezone-aware server clock), and **Claim-by-Claim Fact Check** (v1 Quote Lock core preserved).

## Why Rules First + Optional Amazon Bedrock Beats LLM-Only Wrappers

When an outbound draft carries a wrong number or secret, latency and silent fallbacks hurt trust. Our architecture puts deterministic TypeScript checks in front of optional AI review:

- **Strict single-source server verdict (`lib/guardian/emailServerCheck.ts` + `lib/guardian/factMatch.ts`):** Clients never override verdicts. A tiny residual-word allowlist flags added wording (`annual`, `quarterly`, `will`, `could`, `less than`, `per customer`), dropped source restrictors (`monthly`, `excluding`, `only`), and swapped `from`/`to`/`by` roles to **Needs your eyes** rather than returning silent `CLEAR`.
- **Whole-phrase safe auto-fix:** Substitutes a figure only when metric, qualifiers, relation, direction, unit, year, and role match one source sentence cleanly — refusing to invent `Subscription revenue grew 31%` from a `31%` revenue share, or to corrupt `$12 billion` into `$12000000 billion`.
- **Honest fail-safe Amazon Bedrock hybrid:** Optional Bedrock integration (`BEDROCK_REGION` + `BEDROCK_MODEL_ID` via Amplify Gen 3, pinned to `global.amazon.nova-2-lite-v1:0` in preview) runs only when configured and inside its isolated per-actual-call quota (`allowAi()`, repo defaults `60/10m` per IP and `300/10m` total). Unchanged re-checks reuse a 10-minute per-instance signed `checkToken` (`0` Bedrock calls). When a source (`>= 20` chars) is pasted, every non-greeting/non-boilerplate body sentence is checked (emitting `EMAIL_NO_CLAIMS_CHECKED` `REVIEW` if `0` were checked), calls run with concurrency `4` under an `8s` whole-request timeout, and any failure or timeout routes to **Needs your eyes** (`EMAIL_AI_CHECK_INCOMPLETE`), never silent `CLEAR`.
- **Server-enforced `HOLD` block & honest Ed25519 v2 proofs:** Both `/api/proof/sign` and `/api/guardian/execute` reject `HOLD` drafts with `HTTP 403 ERR_HOLD_EXECUTION_BLOCKED`. `/proof#v2...` commits via a JSON-array SHA-256 hash (eliminating delimiter collisions), omits untrusted client-supplied `foundCount`/`fixedCount`, and never renders `"signature verified"` in browsers without WebCrypto Ed25519 support.

## Three "Aha" Bugs That Hardened the App

1. **The Rate-Limiter Coupling Trap:** Sharing Bedrock's 300-total cap across free deterministic routes locked out brand-new visitors after simulated 250-IP bursts. Splitting Guardian onto its own `allowGuardian()` limiter (`300/10m` per IP, no global cap, `Retry-After` on `HTTP 429`) kept free checks resilient while guarding paid AI calls.
2. **The `STOPWORDS` Meaning-Inversion Bug:** Ignoring words like `annual`, `will`, `under`, or `monthly` allowed `"The annual fee is $4,500"` to pass against `"The monthly fee is $4,500"`. Flipping from a broad stopword list to a tiny neutral allowlist plus reverse restrictor checks closed that entire class of errors.
3. **The Base64url Trailing-Bits Tamper Surprise:** Flipping the last character of an 86-character base64url Ed25519 signature left unused padding bits unchanged. Our browser QA caught that immediately and now flips a non-padding signature byte in incognito verification on Ubuntu Chromium CI.

## Honest Verification & Known Limits (Rules Frozen at R12)

Catching wrong emails comes first: when the app is unsure about a paraphrase or nuance, it asks a human to review rather than forcing a green verdict.

| Evaluation / Gate | Measured Result | Transparency Note |
| --- | --- | --- |
| Automated unit, PoC & fuzz tests (`scripts/verify_v2.mjs`) | **75/75 pass**, 0 fail, 0 skip | Hygiene scan: 0 secrets, 0 personal emails, 0 local paths, 0 hype |
| Frozen 100-case eval (seen during dev, real server path, Bedrock OFF) | `TP=47 TN=49 FP=1 FN=3` (`FPR 2.0%`, `FNR 6.0%`; **`HOLD=48 REVIEW=22 CLEAR=30`**) | Identical before and after R12; all 3 FNs returned `REVIEW` (0 risky `CLEAR`); 19 benign `REVIEW` listed in `eval/GUARDIAN_EVAL_RESULTS.md` |
| R8 independent 20-case holdout (now seen) | `exact=9/20`, `caughtNotClear=17/17`, `autoFixSafe=20/20` | Prior unseen set; no risky unseen email returned `CLEAR` |
| R9 independent 30-case unseen holdout (20 wrong + 10 right, un-tuned) | Wrong 20: `HOLD=1 / REVIEW=15 / CLEAR=4` · Right 10: `CLEAR=5 / REVIEW=4 / HOLD=1` | Disclosed verbatim without tuning; non-numeric cadence/policy rewrites (`r9_02/06/17`) & `$1,800 per seat` (`r9_10`) motivated Bedrock semantic review |
| R10 preview 24-case eval (`Nova 2 Lite`, un-tuned) | OFF: wrong `CLEAR=5/14`, right `CLEAR=1/10` · ON: wrong `CLEAR=4/14` (`HOLD=8, REVIEW=2`), right **`CLEAR=1 / REVIEW=7 / HOLD=2`** | `r9_10` moved `CLEAR → HOLD`; `r10_13` & `r10_17` right `HOLD`s came from bare noun-phrase subject & whole-sentence parenthetical `polarityClash` (fixed in R11); 4 wrong `CLEAR`s occurred because 0 claims were extracted |
| R11 blind 40-case eval (frozen at `1ddae83`, un-tuned; 20 wrong + 20 right — kept verbatim) | OFF: wrong `CLEAR=0/20` (`HOLD=1, REVIEW=19`), right `CLEAR=0/20` (`REVIEW=17, HOLD=3`) · **ON (`Nova 2 Lite`)**: wrong **`CLEAR=0/20`** (`HOLD=14, REVIEW=6`), `zeroCheckedCLEAR=0/40`, right **`CLEAR=6/20`** (`REVIEW=11, HOLD=3`) | Multi-sentence (4–8 sentences) latency: `3,534 ms` median / `5,085 ms` max. **R12 found and fixed exceptions outside the 40 cases** (`All`/`Everyone`/`Team` lines treated as greetings and weekday/meal lines skipped beside a checked sentence). `r11_32/34/37` hit deterministic `polarityClash` despite Bedrock `contradictedCount=0` |
| **R12 blind 30-case eval (frozen at `696c46f`, un-tuned; 15 wrong multi-sentence + 15 right incl. 7 synonym-negation)** | OFF: wrong `CLEAR=0/15` (`HOLD=3, REVIEW=12`), right `CLEAR=0/15` (`REVIEW=8, HOLD=7`) · **ON (`Nova 2 Lite`)**: wrong **`CLEAR=0/15`** (`HOLD=14, REVIEW=1`), `zeroCheckedCLEAR=0/30`, skipped non-greeting `CLEAR=0`, right **`CLEAR=3/15`** (`REVIEW=10, HOLD=2`) | Multi-sentence latency: **`2,285 ms` median / `3,494 ms` max** (`timedOut=0, aiFailed=1 [r12_15 partial, still HOLD]`). Downgraded `5` of `7` OFF false `HOLD`s (`r12_16/18/19/21/29`) to `REVIEW`; `r12_20` & `r12_22` stayed `HOLD` due to an unconfirmed secondary sentence. Mixed weekday repro (`Tuesday`/`Saturday` vs `Thursday`/`Sunday`) now returns **`HOLD` (`3/3` checked)** |
| Node 22 / Node 24 + Ubuntu Chromium CI | `verify-and-build (22)` + `verify-and-build (24)` + `browser-qa` **pass** | Real browser checks for 3-click flow, v2 proof incognito/NBSP/tamper, `403`/`409`/`413`/`429`, mobile `390px` & `320px` |

**Explicit scope boundaries:**
- Requests, thanks, questions and the subject line are not fact-checked by Bedrock. The app lists them as "Not checked".
- Numeric/fact comparison targets **English sentences**; Korean and other non-English drafts are routed to manual review (`REVIEW`).
- Guards only drafts and payloads routed through this app (cannot block clicks inside Gmail or Drive web UI; attachment contents are never uploaded or scanned).
- Single-instance memory stores `jti` replay tokens and rate limits (`per-instance` guarantee only; multi-instance strict single-use requires an approved shared store such as DynamoDB conditional write + TTL).
- Local audit receipt history defaults to **opt-in OFF** (`saveEnabled: false`), with re-masking on restore from `localStorage`.

## AWS Amplify Gen 3 Cost & Security Model

- Amplify Gen 3 Basic (`$0/mo`) shares a monthly account-wide pool (5 vCPU-hours and 400 GB-hours compute including builds, 1M CDN requests, 100 GB transfer; exceeding compute pauses the server and blocks builds). Deployments are batched rather than auto-triggered on every push.
- Runtime secrets (`GUARDIAN_SERVER_SECRET`, fixed `GUARDIAN_PROOF_PRIVATE_KEY`) are set strictly with `--secret` separately for `preview` and `production` (never committed; production fails closed with `HTTP 503` if unset).
- Full deploy/cost plan: [docs/AMPLIFY_DEPLOY_COST_PLAN.md](https://github.com/dividendforensics/before-you-send-v2/blob/final/judge-flow/docs/AMPLIFY_DEPLOY_COST_PLAN.md)

## Links & License

- **Official `aws-amplify` Skill Usage Evidence (completed on preview):** Installed `aws agent-toolkit add-skill --skill-name aws-amplify` (v3) and actively used it across five isolated `before-you-send-v2` preview deployments (`ap-southeast-2`, Bedrock OFF → ON `Nova 2 Lite` → R11 `yklm8xy0la` → R12 `hcsixbvj1j` → `120/300` cap `rlgbqojrxr`). Sanitized CLI logs and exact CloudWatch token/cost telemetry (`~$0.45–$0.49` total across Dec 27 R10+R11+R12) are recorded in [docs/AWS_AMPLIFY_SKILL_USAGE_LOG.md](https://github.com/dividendforensics/before-you-send-v2/blob/final/judge-flow/docs/AWS_AMPLIFY_SKILL_USAGE_LOG.md). *(Raw preview subdomain is intentionally redacted in public docs.)*
- **Single-Entry & Bedrock Parity Policy:** Official rules allow **1 entry per person** (deadline: `January 15, 2027, 11:59 p.m. PT` / `2027-01-16 16:59 KST`). Do not publish v2 as a separate second entry. Production deploy, `main` merge, and updating the live v1 entry remain pending owner approval.
- Repository (MIT License): https://github.com/dividendforensics/before-you-send-v2
- Preserved v1 Baseline Tag: `v1.0-aws-baseline` (https://github.com/dividendforensics/before-you-send)
- Live Amplify Preview URL: `https://preview-<redacted>--before-you-send-v2.amplify.app` *(redacted in public docs)* / Production URL: `<PRODUCTION_URL>` *(pending owner approval)*
- Demo Video (`< 2m35s`): `<YOUTUBE_URL>`

### YouTube Description Template (0 angle brackets)

```text
#AWSAmplifyCompetition Before You Send 2.0 is a zero-login pre-action safety brake built on AWS Amplify Gen 3 (Node.js 24). Catch wrong numbers, leaked keys, and risky attachments in 3 clicks, then hand recipients a stateless Ed25519 v2 proof link that flags even a single altered digit or hidden character inside their browser. Deterministic rules run at zero per-check AI API fee with optional fail-safe Amazon Bedrock review. Repo: https://github.com/dividendforensics/before-you-send-v2
```
