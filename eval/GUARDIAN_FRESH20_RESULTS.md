# Before You Send 2.0 — Internal Post-Freeze 20-Case Check Results (Not Blind / Not Independent)

> Self-authored internal post-freeze check set (email secrets only), run **once** after freezing `lib/guardian/secrets.ts` (zero post-hoc tuning).
> **NOT** a blind or independent external evaluation; independent red-team scoring remains pending.

- **Total:** 20 (`10` risky, `10` benign)
- **TP:** 10 | **TN:** 9 | **FP:** 1 | **FN:** 0
- **FPR:** 1/10 (10.0%) | **FNR:** 0/10 (0.0%)

| ID | Category | Expected | Actual | Outcome | Rules |
| --- | --- | --- | --- | --- | --- |
| `fr-r01` | `risky-slack-bot-token` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r02` | `risky-google-api-key` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r03` | `risky-stripe-webhook-secret` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r04` | `risky-prefixed-db-pass-quoted` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r05` | `risky-json-refresh-token` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r06` | `risky-aws-session-asia-encoded-b64` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r07` | `risky-github-fine-grained-pat` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r08` | `risky-rsa-encrypted-pem-no-end` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r09` | `risky-korean-mobile-plus82` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-r10` | `risky-client-secret-colon-hyphenated` | `HOLD` | `HOLD` | **TP** | `EMAIL_SECRET_OR_PII` |
| `fr-b01` | `benign-json-env-placeholder` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b02` | `benign-quoted-instruction-prose` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b03` | `benign-unquoted-colon-doc-note` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b04` | `benign-bracketed-placeholder` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b05` | `benign-parenthetical-placeholder` | `CLEAR` | `HOLD` | **FP** | `EMAIL_SECRET_OR_PII` |
| `fr-b06` | `benign-handlebars-template` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b07` | `benign-boolean-token-flag` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b08` | `benign-masked-asterisks` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b09` | `benign-non-luhn-ticket` | `CLEAR` | `CLEAR` | **TN** | `-` |
| `fr-b10` | `benign-display-name-internal-mail` | `CLEAR` | `CLEAR` | **TN** | `-` |
