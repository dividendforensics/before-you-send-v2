# AWS Amplify Gen 3 Skill & Preview Deployment Usage Log (`before-you-send-v2`)

> **Scope:** Sanitized evidence of installing and actively using the official `aws-amplify` skill (v3) via AWS CLI v2 for the isolated `before-you-send-v2` **preview** environment (`ap-southeast-2`).
> **Sanitization:** AWS account IDs, credentials, runtime secret values, personal emails, and local absolute filesystem paths are excluded or masked. Live **v1** (`before-you-send`, `https://before-you-send.amplify.app/`) and its `checker_ai` integration were left untouched. No `production` deploy was executed.

## 1. Environment & Skill Installation

- **AWS CLI v2:** Installed from the official signed Windows MSI (`AWSCLIV2.msi`, Authenticode `Valid`, Amazon Web Services, Inc.).
  - `aws --version` → `aws-cli/2.44.8 Python/3.14.10 Windows/10 exe/AMD64`
- **Skill installation:**
  - `aws agent-toolkit add-skill --skill-name aws-amplify`
  - `aws agent-toolkit list-installed-skills` → `name: "aws-amplify"`, `agent: "Universal (Codex, Devin, Gemini CLI, OpenCode, Windsurf)"`, `SKILL.md` (`version: 3`).
  - *(Note: On Windows `cp949` consoles, `add-skill` wrote the skill files completely and then exited `255` on a Unicode em-dash print; subsequent CLI commands ran with `PYTHONUTF8=1` and `list-installed-skills` exited `0`.)*
- **References actively consulted before deployment:** `SKILL.md`, `references/getting-started.md`, `references/deployment-deploy.md`, `references/core-var.md`, `references/integration-aws.md`, `references/metrics.md`, `references/logs.md`, `references/troubleshooting-errors.md`.

## 2. Isolated Preview App, Secrets & Deploy #1 (`Bedrock OFF`)

- **App isolation check (`ap-southeast-2`):**
  - `aws amplifygen3 app list --region ap-southeast-2` → confirmed only `before-you-send` (v1) existed.
  - `aws amplifygen3 create --name before-you-send-v2 --region ap-southeast-2` → `OK App 'before-you-send-v2' created successfully.` (`amplify.jsonc` unchanged; environments: `preview`, `production`).
- **Runtime secrets & config (`preview` only, values piped on stdin, never printed or committed):**
  - `GUARDIAN_SERVER_SECRET` (`SENSITIVE`, 64-char random hex)
  - `GUARDIAN_PROOF_PRIVATE_KEY` (`SENSITIVE`, fixed Ed25519 PKCS#8 DER base64url)
  - `GUARDIAN_PROOF_KEY_ID=bys-v2-preview-2026-12`
  - `RATE_LIMIT_PER_IP=30`
  - `RATE_LIMIT_TOTAL=60`
- **Deploy #1 (`Bedrock OFF`):**
  - `aws amplifygen3 deploy --app before-you-send-v2 -e preview --logs --region ap-southeast-2`
  - `DeploymentID`: `781n2udfnu`
  - Result: `Built in 19s`, `Deployed in 10s`, `Deployment succeeded! (31s)`
  - Preview URL (HTTP `200` after `2s`, raw subdomain redacted to avoid unsolicited bot traffic/cost): `https://preview-<redacted>--before-you-send-v2.amplify.app`
  - Live OFF verification: 3-click Chromium flow PASS (`loadMs=1839`, `consoleError=0`, `pageError=0`), incognito `/proof#v2` (`Unchanged` / `Changed` / `Invalid` all PASS), HTTP guards (`403 ERR_HOLD_EXECUTION_BLOCKED`, `403 ERR_PROOF_HOLD_BLOCKED`, `415`, `400`, `413`, `Cache-Control: no-store`).
  - Runtime logs (`aws amplifygen3 logs get --app before-you-send-v2 -e preview --since 20m --region ap-southeast-2`): only Next.js startup lines; 0 email bodies, 0 secrets, 0 personal data.

## 3. Pinned Amazon Bedrock Integration (`Nova 2 Lite`) & Deploy #2 (`Bedrock ON`)

- **Least-privilege pinned integration (`preview` only; v1 `checker_ai` untouched):**
  - `aws amplifygen3 integration connect bedrock --name bys_v2_preview_ai --app before-you-send-v2 -e preview --arn arn:aws:bedrock:ap-southeast-2:****REDACTED****:inference-profile/global.amazon.nova-2-lite-v1:0 --region ap-southeast-2`
  - Result: `OK Created Bedrock integration 'bys_v2_preview_ai'` (`Model: global.amazon.nova-2-lite-v1:0`, `OK Connected to preview`).
  - Injected env vars confirmed via `var list --all -e preview`: `BEDROCK_MODEL_ID=global.amazon.nova-2-lite-v1:0`, `BEDROCK_REGION=ap-southeast-2`.
- **Deploy #2 (`Bedrock ON`):**
  - `aws amplifygen3 deploy --app before-you-send-v2 -e preview --logs --region ap-southeast-2`
  - `DeploymentID`: `09fk2oy9mo`
  - Result: `Built in 11s` (cached `node_modules`), `Deployed in 8.1s`, `Deployment succeeded! (21s)`, HTTP `200` after `1s`.
- **Re-deploy `/proof#v2` persistence:** Earlier Deploy #1 proof link opened in fresh incognito against Deploy #2 → `Unchanged since the check` (`PASS`).
- **Runtime logs after Deploy #2:** only Next.js startup lines; 0 email bodies, 0 secrets, 0 personal data.

## 4. R10 §4 Blind 24-Case Evaluation (OFF vs ON, Un-tuned Rules)

| Metric | Bedrock OFF (`rules`) | Bedrock ON (`global.amazon.nova-2-lite-v1:0`) |
| --- | ---: | ---: |
| Wrong cases returning `CLEAR` (out of 14) | **5** (`r9_02`, `r9_06`, `r9_10`, `r9_17`, `r10_10`) | **4** (`r9_02`, `r9_06`, `r9_17`, `r10_10`) |
| Wrong cases returning `HOLD` / `REVIEW` | `2` / `7` | **`8`** / `2` |
| Right cases returning `CLEAR` (out of 10) | `1` (`r10_20`) | `1` (`r10_20`) |
| Latency median / max | `187 ms` / `263 ms` | `2,306 ms` / `6,600 ms` (all `< 8,000 ms`) |
| Estimated Bedrock cost (all 48 invocations in window) | `$0` | **`~$0.042–$0.046` total** (`89,161` in / `6,178` out tokens; well under `$1` cap) |

- **Verified Bedrock catch:** `r9_10` (`$1,800 per seat` vs flat annual fee) moved from `CLEAR` (OFF) → **`HOLD`** (`rules+bedrock`, `2,313 ms`, `EMAIL_SOURCE_FACT_CONTRADICTION`).
- **Remaining un-tuned gap (honest note):** `r9_02`, `r9_06`, `r9_17`, and `r10_10` remained `CLEAR` with `mode=rules` even when Bedrock was ON because deterministic claim extraction extracted `0` claims from those sentences, so Bedrock was never invoked for them.
- **Deliberate Bedrock error fail-safe check (direct function call, NOT live preview URL):** Calling `evaluateEmailWithVerification` directly with an invalid model ID (`invalid.nonexistent.nova-model-v0`) produced `aiFailed: true`, `mode: "partial"`, `EMAIL_AI_CHECK_INCOMPLETE`, and `gateDecision: "REVIEW"` (never `CLEAR`).
- **R10 live rate-limit note:** Across `18 + 15 = 33` live requests on a single preview Lambda instance, `allowAi()` did not trip because `TRUST_CLOUDFRONT_VIEWER_ADDRESS` remained unset (`0`), so `clientIp()` used the rightmost `X-Forwarded-For` CloudFront edge PoP IP, which rotates per request.
- **Preserved v1 liveness check:** `https://before-you-send.amplify.app/` returned HTTP `200` (`7,993` bytes).
- **Shared monthly compute telemetry (`AWS/AmplifyGen3 ComputeCpuTime`, `ap-southeast-2`, Dec 2026, after Deploy #2):**
  - `before-you-send` (v1 runtime, Dec 17–27): `72,588 ms` (`~0.0202 vCPU-hours`)
  - `before-you-send-v2` (runtime, Dec 27 after Deploy #2): `2,441 ms` (`~0.0007 vCPU-hours`, `46` invocations)
  - Build wall time across first two v2 preview deploys: `19s + 11s = 30s` (estimated well below `0.1 vCPU-hours`; majority of monthly `5 vCPU-hours` shared pool remains, resetting Jan 1, 2027).

## 5. R11 Deploy #3 (`yklm8xy0la`, Bedrock ON) & Un-tuned Blind 40-Case Evaluation

- **Frozen code commit:** `1ddae839a1291e95763661d3b3da1c60b84e69ef` (`final/judge-flow`, zero code edits after freeze; Ubuntu CI run `52090168086` passed 3/3 jobs: `verify-and-build (22)`, `verify-and-build (24)`, `browser-qa`).
- **R11 architectural changes:**
  - Source-backed emails (`>= 20` chars) evaluate all non-greeting/non-boilerplate body sentences rather than silently skipping `< 25`-char or non-numeric sentences; `0` checked sentences emits `EMAIL_NO_CLAIMS_CHECKED` (`REVIEW`, never `CLEAR`).
  - Verified AI consensus (`supported` + exact quote + code checks + passed `audit`, with no hard rule mismatch); AI-only contradictions require `audit` confirmation for `HOLD`, else `REVIEW`.
  - Concurrency pool = `4` preserving body order, whole-request `8s` `AbortController` timeout (`EMAIL_AI_CHECK_INCOMPLETE` `REVIEW`).
  - `allowAi()` counts **actual Bedrock model calls** (repo defaults `60/10m` per IP, `300/10m` total; temporary preview eval caps `RATE_LIMIT_PER_IP=380`, `RATE_LIMIT_TOTAL=380`).
  - 10-minute per-instance signed `checkToken` reuse (`0` Bedrock calls on unchanged re-check; fast deterministic `HOLD` pre-gate always runs first).
- **Deploy #3 (`Bedrock ON`, `ap-southeast-2`):**
  - `DeploymentID`: `yklm8xy0la` (`Built in 15s`, `Deployed in 8.3s`, `25s` total, HTTP `200` after `1s`).
  - Preview URL remains redacted (`https://preview-<redacted>--before-you-send-v2.amplify.app`); `production` remains undeployed (`-`).
- **Un-tuned blind 40-case evaluation (`r11_blind_eval_40.json`: 10 wrong single, 10 wrong multi 4–8 sentences, 10 right single, 10 right multi 4–8 sentences; authored after freeze by code-blind subagent, zero early stop, zero post-hoc tuning):**

| Metric | R11 Target | Bedrock OFF (`rules`) | Bedrock ON (`global.amazon.nova-2-lite-v1:0`) |
| --- | --- | ---: | ---: |
| Wrong cases returning `CLEAR` (out of 20) | `0–1 / 20` | **`0`** (`HOLD=1, REVIEW=19`) | **`0`** (`HOLD=14, REVIEW=6`) — MET |
| `0`-checked sentences returning `CLEAR` (out of 40) | `0` | **`0`** | **`0`** — MET |
| Right cases returning `CLEAR` (out of 20) | `>= 14 / 20` | `0` (`REVIEW=17, HOLD=3`) | **`6`** (`REVIEW=11, HOLD=3`) — **MISSED** |
| Right cases returning `HOLD` (out of 20) | `0–1 / 20` | `3` (`r11_32`, `r11_34`, `r11_37`) | **`3`** (`r11_32`, `r11_34`, `r11_37`) — **MISSED** |
| Multi-sentence (4–8 sentences) latency median / max | `<= 4s / <= 8s` | — | **`3,534 ms` / `5,085 ms`** — MET |
| All 40 cases latency median / max | — | — | `2,747 ms` / `5,085 ms` (`timedOut=0, aiFailed=0, limited=0`) |
| Cumulative reported `bedrockCalls` (eval + `r9_10` + cache) | `<= 400` | `0` | `277` |

- **Honest root-cause findings (no post-hoc tuning applied):**
  - **`r11_32`, `r11_34`, `r11_37` (right `HOLD` in both OFF and ON, Bedrock `contradictedCount=0`):** Deterministic `polarityClash` fired `block:EMAIL_SOURCE_FACT_CONTRADICTION` on synonymous negation/exception phrasing (`"remain ineligible"` vs `"are not reimbursable"` in `r11_32`; `"do not apply"` vs `"override"` in `r11_34`; `"unless written non-renewal"` vs `"without written opt-out"` in `r11_37`, plus `EMAIL_UNAPPROVED_SPEND_COMMITMENT` warning on `"Auto-renewal"`).
  - **`r11_04`, `r11_10`, `r11_24` (`0/0` checked, `REVIEW`, `EMAIL_NO_CLAIMS_CHECKED`):** `CASUAL_PLAN_RE` in `lib/guardian/emailServerCheck.ts` matched `"saturday"`, `"tuesday"`, and `"dinner"` without matching `FACTUAL_BUSINESS_TERM_RE`, so `isSourceBackedNonClaim` skipped them; the R11 safety net caught all 3 as `REVIEW` (never `CLEAR`).
  - **Representative `rightREVIEW` cases (`r11_22`, `r11_26`, `r11_29`, `r11_31`):** `r11_22` tripped `hardRuleMismatch: true`; `r11_26`/`r11_29`/`r11_31` stayed `unverified` (`hardRuleMismatch: false` or `unknown`), leaving `EMAIL_UNVERIFIED_CLAIMS` (`REVIEW`).
- **Live preview verification checks (Deploy #3):**
  - `r9_10` re-confirmed **`HOLD`** (`rules+bedrock`, `3` calls, `3,134 ms`, `EMAIL_SOURCE_FACT_CONTRADICTION`).
  - 3-sentence repro email (`Backups run every month. Free shipping applies to all orders. Customers can cancel any time.`) returned **`Review before you send`** (not green, `Rules + Amazon Bedrock`, `Checked 3 of 3 statements against your source`, `4,962 ms`).
  - 3-click hero flow: **`PASS`** (`Checked 1 of 1 statement against your source`, `consoleErrors=0`, `pageErrors=0`).
  - Cross-deploy `/proof#v2` persistence: Deploy #1 proof link still verified **`Unchanged`** against Deploy #3.
  - Signed `checkToken` cache: 1st request `CLEAR` (`2` calls, `2,224 ms`) → 2nd identical request `CLEAR` (**`0` calls**, `cachedFromToken: true`, `176 ms`).
  - Preserved v1 liveness: `https://before-you-send.amplify.app/` returned HTTP `200` (`7,993` bytes).
  - Runtime logs: only Next.js startup lines; 0 email bodies, 0 secrets, 0 personal data.
- **Exact CloudWatch telemetry (`ap-southeast-2`, Dec 27, 2026):**
  - Bedrock R11 window (`09:50Z` onward): **`290`** invocations, **`524,473`** input tokens, **`27,970`** output tokens (estimated **`~$0.23–$0.25`** at Nova 2 Lite rates `$0.30–$0.33/1M` input, `$2.50–$2.75/1M` output).
  - Bedrock total Dec 27 (R10 + R11 combined): **`372`** invocations, **`673,514`** input tokens, **`36,618`** output tokens (estimated **`~$0.29–$0.32`**).
  - Amplify `before-you-send-v2` `ComputeCpuTime` (Dec 27 cumulative): **`7,699 ms`** (`~0.00214 vCPU-hours` of monthly `5 vCPU-hours` shared pool; `ComputeInvocations = 106`).
  - Build wall time across all 3 preview deploys: `19s + 11s + 15s = 45s` (`~0.0125` wall-hours, far below monthly `5 vCPU-hours` cap).
  - Remaining account credits (`freetier`): **`$137.39 USD`** (`PAID`, `ACTIVE`).

## 6. R12 Patch (`696c46f`), Deploy #4 (`hcsixbvj1j`), Blind 30-Case Eval & `120/300` Limit Apply (`rlgbqojrxr`)

- **Frozen code commit:** `696c46f57a6e0043e916e1db9abe982efcddb63e` (`final/judge-flow`, exact `BYS_v2_R12.patch` touching only `lib/guardian/emailServerCheck.ts` and `tests/guardian.test.ts`; Ubuntu CI run `52093111833` passed 3/3 jobs: `verify-and-build (22)`, `verify-and-build (24)`, `browser-qa`).
- **Pre-patch failing-first proof:** `73 pass, 1 fail` (`"All staff get the stipend."` returned `checkedClaims=1` instead of `2` on `eee9fe9`). Post-patch: `tsc --noEmit` exit `0`, `74/74` pass, hygiene `0`, 100-case eval unchanged (`TP=47 TN=49 FP=1 FN=3 HOLD=48 REVIEW=22 CLEAR=30`, `FPR 2.0%`, `FNR 6.0%`), `build_manifest` `119` files `0` mismatches, `qa_browser.mjs` PASS.
- **Deploy #4 (`hcsixbvj1j`, Bedrock ON, eval caps `380/380`):** `Built in 10s`, `Deployed in 10s`, `22s` total, HTTP `200` after `1s`.
- **R12 blind 30-case evaluation (`r12_blind_eval_30.json`: 15 wrong `2–5` sentences + 15 right `1–5` sentences incl. 7 `synonym_negation`; authored after freeze by code-blind subagent, zero tuning):**

| Metric | R12 Target | Bedrock OFF (`rules`) | Bedrock ON (`global.amazon.nova-2-lite-v1:0`) |
| --- | --- | ---: | ---: |
| Wrong cases returning `CLEAR` (out of 15) | `0–1 / 15` | **`0`** (`HOLD=3, REVIEW=12`) | **`0`** (`HOLD=14, REVIEW=1`) — MET |
| Right cases returning `HOLD` (out of 15) | `0–1 / 15` | `7` (`r12_16/18/19/20/21/22/29`) | **`2`** (`r12_20`, `r12_22`) — **1 above target** |
| Non-greeting/non-question skipped returning `CLEAR` | `0` | **`0`** | **`0`** — MET |
| Right cases returning `CLEAR` (report only) | *(no target)* | `0` (`REVIEW=8`) | **`3`** (`r12_23`, `r12_24`, `r12_28`; `REVIEW=10`) |
| Multi-sentence (`>= 2`) latency median / max | `<= 4s / <= 8s` | — | **`2,285 ms` / `3,494 ms`** — MET |
| All 30 cases latency median / max | — | — | `2,180 ms` / `3,494 ms` (`timedOut=0, aiFailed=1 [r12_15 partial, HOLD], limited=0`) |
| Cumulative reported `bedrockCalls` (repro + `r9_10` + 30 cases) | `< 300` | `0` | `199` |

- **Live checks on Deploy #4:**
  - Mixed weekday repro (`Revenue grew 14% to $42.6 million in 2025. The kickoff meeting is on Tuesday. The warehouse closes on Saturday.` vs Thursday/Sunday): **`HOLD`** (`rules+bedrock`, `checkedClaims=3/3`, `supported=1`, `contradicted=2`, `8` calls, `3,247 ms`).
  - `r9_10`: **`HOLD`** (`rules+bedrock`, `3` calls, `2,723 ms`, `EMAIL_SOURCE_FACT_CONTRADICTION`).
  - Deploy #1 `/proof#v2` link opened against Deploy #4: **`Unchanged`**.
  - 3-click hero flow: **`PASS`** (`consoleErrors=0`, `pageErrors=0`).
  - Runtime logs: startup lines + 1 transient `AI_NoObjectGeneratedError` on `r12_15` (`10:16:03.492Z`); 0 email bodies, 0 secrets, 0 personal data.
- **Preview rate-limit reduction & Deploy #5 (`rlgbqojrxr`, Bedrock ON kept):**
  - `aws amplifygen3 var set RATE_LIMIT_PER_IP 120 --app before-you-send-v2 -e preview --region ap-southeast-2`
  - `aws amplifygen3 var set RATE_LIMIT_TOTAL 300 --app before-you-send-v2 -e preview --region ap-southeast-2`
  - Verified via `var list --all`: `RATE_LIMIT_PER_IP=120`, `RATE_LIMIT_TOTAL=300`, `BEDROCK_MODEL_ID=global.amazon.nova-2-lite-v1:0`, `BEDROCK_REGION=ap-southeast-2`.
  - Redeployed per `references/core-var.md` (`DeploymentID: rlgbqojrxr`, `Built in 12s`, HTTP `200` after `1s`); `/api/status` returned `ai: true`, `model: "global.amazon.nova-2-lite-v1:0"`. Preserved v1 returned HTTP `200` (`7,993` bytes).
  - *Caveat:* `TRUST_CLOUDFRONT_VIEWER_ADDRESS` remains unset (`0`), so per-IP limiting counts rotating CloudFront edge PoP IPs rather than individual end-user IPs.
- **Exact CloudWatch telemetry (`ap-southeast-2`, Dec 27, 2026):**
  - Bedrock R12 window (`10:14Z` onward): **`201`** invocations, **`359,221`** input tokens, **`18,055`** output tokens (estimated **`~$0.15–$0.17`**, well under `$0.50` cap).
  - Bedrock total Dec 27 (R10 + R11 + R12 combined): **`575`** invocations, **`1,036,202`** input tokens, **`54,810`** output tokens (estimated **`~$0.45–$0.49`**).
  - Build wall time across all 5 preview deploys: `19s + 11s + 15s + 10s + 12s = 67s` (well below monthly `5 vCPU-hours` pool; prior Dec 27 `ComputeCpuTime` before Deploy #4/#5 read `7,699 ms` / `106` invocations; latest `Period=86400` query right after Deploy #5 returned empty pending metric flush).
  - Remaining account credits (`freetier`): **`$137.39 USD`** (`PAID`, `ACTIVE`).

## 7. R13 Display-Only `Not checked` Update (`d6680de`) & Deploy #6 (`ka8f2ddwxw`)

- **Frozen judging logic:** Zero verdict/rule changes (`100`-case eval identical: `TP=47 TN=49 FP=1 FN=3 HOLD=48 REVIEW=22 CLEAR=30`, `FPR 2.0%`, `FNR 6.0%`; `75/75` unit tests pass, hygiene `0` issues).
- **UI/API display addition:** Added redacted `notChecked` list (non-greeting skipped body sentences + unchecked subject line) when a source (`>= 20` chars) is pasted; renders `Checked X of Y. Z not checked against your source.`, uncollapsed `Not checked: please read these yourself` box above buttons in the green card, `No issues in checked statements`, and gray dashed underline in draft preview.
- **Deploy #6 (`ka8f2ddwxw`, `ap-southeast-2`, Bedrock ON, `120/300` caps kept):** `Built in 14s`, `Deployed in 8.2s`, `24s` total, HTTP `200` after `1s`.
- **Live verification (`<= 30` Bedrock cap):**
  - R13 repro (`Subject: Launch is on Tuesday`, `Revenue grew 14%... Please send the signed forms to Maria. Looking forward to the launch on Tuesday.` vs Thursday/Daniel):
    - Desktop `1440x900`: `ready=true`, `Rules + Amazon Bedrock`, `Checked 1 of 4. 3 not checked against your source.`, 3 exact items above buttons (`ncBottom=583 <= btnTop=595`), 2 gray dashed-underlined body sentences, `overflow=false`, `consoleErrors=0`, `pageErrors=0`.
    - Mobile `390x844`: `ready=true`, 3 exact items above buttons (`ncBottom=720 <= btnTop=728`, `btnBottom=772/844`), 2 gray dashed-underlined body sentences, `overflow=false`, `consoleErrors=0`, `pageErrors=0`.
  - Live 3-click hero flow: `PASS` (`presetNcCount=1`, `Checked 1 of 2. 1 not checked against your source.`, `consoleErrors=0`, `pageErrors=0`).
  - Deploy #1 `/proof#v2` link opened against Deploy #6: **`Unchanged`**.
  - Preserved v1 liveness: `https://before-you-send.amplify.app/` HTTP `200` (`7,993` bytes).
  - Runtime logs: startup lines only; 0 email bodies, 0 secrets, 0 personal data.
- **CloudWatch Bedrock R13 window (`10:45Z` onward):** **`8`** invocations, **`14,453`** input / **`670`** output tokens (estimated **`~$0.006`**; well under `30`-call cap).
- **Mobile CSS CI fix:** Tightened `@media (max-width: 720px)` padding slightly in `app/globals.css` after Ubuntu CI `browser-qa` reported `Mobile 07 Ready CTA outside 844px fold: bottom=847/844` (`3px` Linux font delta on `d6680de`). No logic or verdict changed.

## 8. `main` Merge (`653783d`) & `production` Deployment (`xsnej447pi`)

- **`main` merge & CI:** Fast-forwarded `main` to `653783d3a3226d98a05865d80e2c3fab5f8b01ae`; Ubuntu CI run `52099307267` passed 3/3 jobs (`verify-and-build (22)`, `verify-and-build (24)`, `browser-qa`).
- **Dedicated pinned production Bedrock integration (`v1` `checker_ai` untouched):**
  - `aws amplifygen3 integration connect bedrock --name bys_v2_prod_ai --app before-you-send-v2 -e production --arn arn:aws:bedrock:ap-southeast-2:****REDACTED****:inference-profile/global.amazon.nova-2-lite-v1:0 --region ap-southeast-2`
  - Separate fresh `production` secrets piped via stdin (never printed/stored): `GUARDIAN_SERVER_SECRET` (`--secret`), `GUARDIAN_PROOF_PRIVATE_KEY` (`--secret`, Ed25519 PKCS#8 DER base64url), `GUARDIAN_PROOF_KEY_ID=bys-v2-prod-2026-12`, `RATE_LIMIT_PER_IP=120`, `RATE_LIMIT_TOTAL=300`.
- **Production deploy (`ap-southeast-2`):**
  - `DeploymentID`: `xsnej447pi` (`Built in 25s`, `Deployed in 10s`, `38s` total)
  - Live URL: `https://before-you-send-v2.amplify.app` (HTTP `200` after `1s`; `/api/status` → `ai: true`, `model: "global.amazon.nova-2-lite-v1:0"`).
- **Production smoke verification (`PROD_SMOKE_EXIT=0`):**
  - 3-click hero flow: `PASS` (`cErr=0`, `pErr=0`).
  - Fresh incognito `/proof#v2`: `Unchanged=true`, `Changed=true`, `Invalid=true`, `noMeta=true`, `isV2=true`.
  - `r9_10`: **`HOLD`** (`rules+bedrock`, `3` calls).
  - R13 repro (`Subject: Launch is on Tuesday`): **`CLEAR`** (`rules+bedrock`, `checked=1`, `notCheckedLen=3`).
  - Preserved v1 liveness: `https://before-you-send.amplify.app/` HTTP `200` (`7,993` bytes).
  - Runtime logs: startup lines only; 0 email bodies, 0 secrets, 0 personal data.
- **CloudWatch Bedrock production window (`11:13Z` onward, smoke + demo video capture):** **`18`** invocations, **`32,816`** input / **`1,666`** output tokens (estimated **`~$0.014`**). Remaining account credits (`freetier`): **`$137.39 USD`** (`PAID`, `ACTIVE`).
- **Narrated demo MP4:** `1920x1080`, `30fps`, `h264+aac`, **`120.43s`** (`2:00.4`, `< 180s`), `max_volume=-5.7 dB`, `mean_volume=-23.8 dB`, spoken competition name included (`AWS Amplify your Ideas Competition`).
