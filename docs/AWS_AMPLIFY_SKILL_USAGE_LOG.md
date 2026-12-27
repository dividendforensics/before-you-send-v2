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
  - Preview URL (HTTP `200` after `2s`): `https://preview-r6n5--before-you-send-v2.amplify.app`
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
- **Deliberate Bedrock error fail-safe check:** Calling `evaluateEmailWithVerification` with an invalid model ID produced `aiFailed: true`, `mode: "partial"`, `EMAIL_AI_CHECK_INCOMPLETE`, and `gateDecision: "REVIEW"` (never `CLEAR`).
- **Preserved v1 liveness check:** `https://before-you-send.amplify.app/` returned HTTP `200` (`7,993` bytes).
- **Shared monthly compute telemetry (`AWS/AmplifyGen3 ComputeCpuTime`, `ap-southeast-2`, Dec 2026):**
  - `before-you-send` (v1 runtime, Dec 17–27): `72,588 ms` (`~0.0202 vCPU-hours`)
  - `before-you-send-v2` (runtime, Dec 27): `2,441 ms` (`~0.0007 vCPU-hours`, `46` invocations)
  - Build wall time across both v2 preview deploys: `19s + 11s = 30s` (estimated well below `0.1 vCPU-hours`; majority of monthly `5 vCPU-hours` shared pool remains, resetting Jan 1, 2027).
