# AWS Amplify Preview / Production Deploy & Cost Safety Plan

> **Status:** Draft prepared for approval (**no AWS login, deploy, or paid resource created yet**).

## 1. Environment Variables (Set in Amplify Console — NEVER Commit Values)

| Variable | Required | Scope | Purpose |
| --- | --- | --- | --- |
| `GUARDIAN_SERVER_SECRET` | Yes | Runtime secret | 32+ random chars for server HMAC `checkToken` (`HTTP 503` fail-closed if unset/short in production). |
| `GUARDIAN_PROOF_PRIVATE_KEY` | Yes (for `/proof`) | Runtime secret | Fixed Ed25519 PKCS#8 private key (PEM with `\n` or base64url DER). If unset in production, `/proof` link creation fails closed (`503`) while core checking keeps working. |
| `GUARDIAN_PROOF_KEY_ID` | Recommended | Runtime config | Key rotation identifier (e.g., `bys-2027-01`). |
| `GUARDIAN_PROOF_PUBLIC_KEYS_JSON` | Optional | Runtime config | JSON map of retired/previous trusted public SPKI keys (`{"old-kid":"<spki-b64>"}`) so older `/proof` links remain verifiable after key rotation. |
| `TRUST_CLOUDFRONT_VIEWER_ADDRESS` | Conditional | Runtime config | Set to `"1"` **only after verifying** CloudFront overwrites forged client `cloudfront-viewer-address` headers on the live preview URL. |
| `GUARDIAN_RATE_LIMIT_PER_IP` | Optional | Runtime config | Default `300` checks / `10m` per IP (isolated from Bedrock quota). |
| `BEDROCK_MODEL_ID` | Optional | Runtime config | Single approved model ID for optional meaning checks (when unset, app stays in built-in rules mode). |
| `RATE_LIMIT_PER_IP` / `RATE_LIMIT_TOTAL` | Optional | Runtime config | Default `30` / `300` Bedrock calls per `10m`. |

## 2. Minimal IAM Policy (Only If Bedrock Is Enabled)

- Attach **one** scoped policy allowing `bedrock:InvokeModel` on **the single chosen model ARN** in one region (no wildcard `*` resources, no admin/S3/DynamoDB write permissions unless later approved).

## 3. Expected Cost Table (Judging Window: Dec 2026 – Feb 2027)

| Service | Usage Assumption | Estimated Cost | Notes |
| --- | --- | --- | --- |
| AWS Amplify Hosting (SSR Next.js) | Free tier / low judge traffic (<1,000 requests) | **$0** (within free tier) | Confirm free-tier allowance & billing status in AWS Console before deploying. |
| Built-in Rules + Ed25519 `/proof` | Server in-memory rules + URL `#fragment` proofs (no DB) | **$0** per check | No database pause risk during 4-week judging window. |
| Optional Amazon Bedrock | Low-traffic capped testing (`RATE_LIMIT_TOTAL`) | **~$0.10 – $2.00** (est.) | Only incurred if explicitly enabled and approved; AWS Budgets alerts email only (do not hard-stop spending). |

## 4. Documented Operational Limits

- **Single-instance memory state:** `jti` replay protection and rate limiting live in server instance memory. Multi-instance strict single-use replay prevention requires a shared atomic store (e.g., DynamoDB conditional write with TTL), which is **not provisioned** without separate approval.
- **Proof link privacy & short-text commitment:** Each `/proof#...` link includes a 16-byte random `salt` and SHA-256 commitment of canonicalized subject + body (no raw text, addresses, filenames, or secrets). Anyone possessing a proof link can still test guesses against very short/predictable emails.
- **Rollback plan:** Retain the preserved v1 deployment (`https://before-you-send.amplify.app/`) untouched. Deploy v2 first to a separate preview branch/URL and verify CloudFront headers, Bedrock ON/OFF fallback, and `/proof` verification before requesting production approval.
