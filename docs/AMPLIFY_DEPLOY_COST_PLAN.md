# AWS Amplify Gen 3 Preview / Production Deploy & Cost Safety Plan

> **Status:** Draft prepared for owner review (**no AWS login, deploy, or paid resource created yet**).
> Target stack: **AWS Amplify Gen 3** (`amplify.jsonc`, Node.js 24 runtime, `@aws-amplifygen3/adapter-nextjs`). Do **not** mix legacy Gen 1/2 Amplify Hosting settings or console guides.

## 1. Amplify Gen 3 Basic Plan Limits (Official Warning)

- Basic tier is **$0 / month**, **NOT unlimited**:
  - Account-wide monthly pool (resets on the **1st** of each month, **shared across all apps in the AWS account, including the existing live v1 app `before-you-send`**):
    - **Compute (including builds!):** `5 vCPU-hours` and `400 GB-hours`
    - **CDN requests:** `1,000,000`
    - **Data transfer:** `100 GB`
  - **Hard limit behavior:** Exceeding compute limits **stops the live server and blocks new builds** until the next monthly reset (or upgrading to Pro at `$20 / month` — **never upgrade without explicit owner approval**).
- Operational discipline:
  - Disable automatic deploy on every git push; **batch deploys**.
  - After the first preview deploy, check the **Amplify Gen 3 usage screen** to record 1-build compute cost and estimate remaining judging-window runway.
  - Note: **Preview URLs are public by URL** (anyone who has the link can open them). Do **not** post preview URLs in public posts or articles.

## 2. Node 24 Runtime & Preview Secrets (CLI)

- Amplify Gen 3 builds and runs on **Node.js 24**. GitHub CI verifies both Node `22` and Node `24`, plus Chromium `browser-qa` on Node `24`.
- Install AWS CLI v2 on Windows using the **official AWS Windows MSI installer** (`https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html` / `AWSCLIV2.msi`), not piped remote scripts (`irm ... | iex`).
- Set secrets strictly with `--secret` (**never** print, commit, or paste secret values into logs or reports). Use **separate keys** for `preview` and `production`:

```powershell
# Run ONLY after owner finishes `aws login` and confirms app name != preserved v1 app
aws sts get-caller-identity
aws amplifygen3 help

aws amplifygen3 var set GUARDIAN_SERVER_SECRET --secret --env preview
aws amplifygen3 var set GUARDIAN_PROOF_PRIVATE_KEY --secret --env preview
aws amplifygen3 var set GUARDIAN_PROOF_KEY_ID bys-preview-2026-12 --env preview
```

*(Variables take effect on the next deploy. For key rotation, keep old public SPKI keys in `GUARDIAN_PROOF_PUBLIC_KEYS_JSON` so previously issued `/proof#v2...` links stay verifiable.)*

| Variable | Required | Scope | Purpose |
| --- | --- | --- | --- |
| `GUARDIAN_SERVER_SECRET` | Yes | `--secret` | 32+ random chars for server HMAC `checkToken` (`HTTP 503` fail-closed if missing/short in production). |
| `GUARDIAN_PROOF_PRIVATE_KEY` | Yes (for `/proof`) | `--secret` | Fixed Ed25519 PKCS#8 private key (PEM with `\n` or base64url DER). Missing in production disables proof signing (`503`). |
| `GUARDIAN_PROOF_KEY_ID` | Recommended | Runtime config | Rotation ID (e.g., `bys-preview-2026-12`). |
| `GUARDIAN_PROOF_PUBLIC_KEYS_JSON` | Optional | Runtime config | Map of retired trusted SPKI public keys (`{"old-kid":"<spki-b64>"}`). |
| `TRUST_CLOUDFRONT_VIEWER_ADDRESS` | Conditional | Runtime config | Set to `"1"` **only after verifying** CloudFront overwrites forged client headers on the live preview URL. |
| `GUARDIAN_RATE_LIMIT_PER_IP` | Optional | Runtime config | Default `300` checks / `10m` per IP (isolated from Bedrock quota). |
| `BEDROCK_REGION` + `BEDROCK_MODEL_ID` (or `AI_MODEL_ID`) | Optional (`preview` test approved under R10) | Runtime config | Connect via Amplify Gen 3 Bedrock integration on `preview` only, starting with **Amazon Nova 2 Lite** (matching live v1). Hard R10 test cap: **150 calls and $1**. Stop and report if latency > 8s or cap approaches. Bedrock is billed **separately** from Amplify. |

## 3. Preview Deploy Sequence (Bedrock OFF → Same Preview ON)

### Step 0 — Mandatory Competition Gate: `aws-amplify` Skill Installation & Real Usage Evidence (P0)

Official Amplify Your Ideas rules require **both** installing the `aws-amplify` skill **and** showing real development/deployment usage evidence — an install-only screenshot is **not** sufficient.

*(Audit on **this PC only** prior to `aws login`: `0` existing `aws-amplify` skill installs/logs found here, and `aws` CLI is not yet installed on this machine. The existing **v1 app was already deployed using the `aws-amplify` skill in AWS CloudShell**, with screenshots published in the v1 Builder Center article. A fresh `aws-amplify` skill usage record is still required for v2.)*

**v1 Bedrock Parity Gate:** Live v1 currently has **Amazon Bedrock enabled (Amazon Nova 2 Lite)**. Do **not** replace v1 with v2 until v2 preview **Bedrock ON** is verified — switching v1 to a Bedrock-OFF build would reduce visible AWS usage compared to v1.

1. Immediately after owner installs AWS CLI v2 (official MSI) and runs `aws login`, install the official skill:
   ```powershell
   aws agent-toolkit add-skill --skill-name aws-amplify
   ```
   Restart the coding agent session so the newly installed skill is loaded.
2. **Actually use the `aws-amplify` skill** for the preview deployment, configuration review, and any deployment fix/iteration (never install it after finishing all work).
3. Record sanitized real command outputs and agent session evidence (zero secrets, zero personal emails, zero local paths) in `docs/AWS_AMPLIFY_SKILL_USAGE_LOG.md` before final Builder Center submission.
4. Official guide: https://docs.aws.amazon.com/amplify/latest/userguide/deploy-with-ai-agents.html

### Steps 1–6 — Preview Deploy & R10 §3/§4 Verification (STOP Before Production/v1)

1. Confirm `aws` CLI + `aws login`, install `aws agent-toolkit add-skill --skill-name aws-amplify`, restart the agent session, and actively invoke the skill for deployment.
2. Confirm `aws amplifygen3` target app name is **NOT** the preserved v1 app (`before-you-send`); set `GUARDIAN_SERVER_SECRET`, fixed `GUARDIAN_PROOF_PRIVATE_KEY`, and `GUARDIAN_PROOF_KEY_ID` via `--secret --env preview`.
3. Deploy **Bedrock OFF** once to `preview` (`aws amplifygen3 deploy --logs`); verify the 3-click flow, `/proof#v2` (`Unchanged` / 1-digit `Changed` / 1-byte sig `Invalid`), runtime logs contain **zero** email bodies/keys/personal data, forged `cloudfront-viewer-address` header behavior (only set `TRUST_CLOUDFRONT_VIEWER_ADDRESS=1` after verifying CloudFront overwrites it), and record **1-build compute usage + remaining monthly `5 vCPU-hours` (shared with v1)**.
4. Connect Amazon Bedrock on the **same `preview` environment** via the Amplify Gen 3 Bedrock integration (matching v1), starting with **Amazon Nova 2 Lite**. Enforce the R10 hard test cap: **150 calls and $1** (stop and report immediately if latency > 8s or cap approaches).
5. Re-deploy once and confirm the previously issued `/proof#v2` link still verifies `Unchanged`; run the **R10 §4 OFF vs ON 24-case evaluation** (`r9_02`, `r9_06`, `r9_10`, `r9_17` + 10 new wrong + 10 new right; report wrong-as-`CLEAR`, right-as-`CLEAR`, median/max latency, per-check cost — never edit results or rules) plus **1 deliberate AI failure/timeout check** confirming it never returns `CLEAR`.
6. Confirm preserved v1 URL (`https://before-you-send.amplify.app/`) remains untouched and loads normally. **STOP and report** before any `production` deploy, `main` merge, v1 replacement, YouTube upload, or Builder Center edit.

## 4. Documented Operational Limits

- **Single-instance in-memory state:** `jti` replay protection and rate limiting live inside server instance memory (`per-instance` guarantee only). Multi-instance global single-use requires an approved shared atomic store (e.g., DynamoDB conditional write + TTL), which is **not provisioned** without separate approval.
- **No external send / no attachment content scan:** Guards only pasted drafts, headers, and filenames routed through this app.
- **Proof link scope & short-text commitment:** `/proof#v2...` verifies subject + body text only (with 16-byte random salt + JSON-array SHA-256 commitment). Very short/predictable emails can still be guessed by someone holding the link.
- **Official Docs:**
  - Pricing & limits: https://docs.aws.amazon.com/amplify/latest/userguide/pricing.md
  - Deploy, secrets & Node 24: https://docs.aws.amazon.com/amplify/latest/userguide/migrate-app.md
  - Config: https://docs.aws.amazon.com/amplify/latest/userguide/build-settings-configuration.md
  - AI agent skill setup: https://docs.aws.amazon.com/amplify/latest/userguide/deploy-with-ai-agents.html
