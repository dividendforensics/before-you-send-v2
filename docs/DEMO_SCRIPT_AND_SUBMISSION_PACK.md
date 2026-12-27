# Before You Send 2.0 — Judge-First Demo Script, 5-User Test Protocol & Submission Pack

> **Status:** Ready for live-URL recording after owner `aws login` and Amplify Gen 3 preview/production verification.
> All placeholders (`<LIVE_URL>`, `<YOUTUBE_URL>`, tester table rows) stay blank until real execution — **no fabricated metrics or quotes**.

---

## 0. P0 Disqualification Gate — Mandatory `aws-amplify` Skill Real-Usage Evidence

Do **not** submit to AWS Builder Center until **both** items below are complete (an install-only screenshot is **not** enough under official rules):

- [ ] Install official skill right after `aws login`: `aws agent-toolkit add-skill --skill-name aws-amplify` *(current audit: `aws` CLI not installed, `0` existing `aws-amplify` skill installs/logs found).*
- [ ] Restart the coding agent session, actively invoke the `aws-amplify` skill during the Amplify Gen 3 preview deploy and post-deploy checks, and save sanitized real transcripts (0 secrets, 0 personal emails, 0 local paths) to `docs/AWS_AMPLIFY_SKILL_USAGE_LOG.md`.
- [ ] Confirm Builder Center v1 → v2 update eligibility (see §3 below) before replacing or publishing an entry.

---

## 1. Timecoded Demo Video Script (`2:30` / `150s`, `< 3:00` limit)

- **Recording resolution:** `1920x1080`, `30fps`, `h264 + aac`, recorded on the **live Amplify Gen 3 URL** (never `127.0.0.1`).
- **Narration tone:** Crisp, factual, calm engineer-builder voice (zero hype words).

| Time | On-Screen Action | Exact Voiceover Narration |
| --- | --- | --- |
| `0:00–0:12` | Open `<LIVE_URL>` (`1440x900`). Hold on `AI wrote it. Your name is on it.` | "AI drafts a client email in seconds, but when it gets a number wrong, leaves a key in the body, or attaches `.env.production`, your name is on it. This is Before You Send 2.0, built on AWS Amplify Gen 3." |
| `0:12–0:26` | **Click 1:** `Try the risky email`. Left `Your source` highlights `14%`, right draft highlights `18%`, `sk-•••• (masked)`, `.env.production`, `Hold · 3 issues to fix`, `3 of 3` visible. | "Zero login, zero setup. One click checks the draft against your pasted source. It holds the email for three real issues: revenue growth says 18 percent instead of 14, a secret key is masked in place, and `.env.production` is attached." |
| `0:26–0:40` | **Click 2:** `Fix it for me`. Show green `14%`, clean body (no key line, no `[REDACTED_...]`), `.env.production` gone, `Ready for your review`. | "Click two fixes all three safely on the server: 18 becomes 14, the standalone key line is removed cleanly, `.env.production` is dropped, and the fresh server re-check updates the status to Ready for your review." |
| `0:40–0:52` | **Click 3:** `Approve & create proof link`. Show in-place `Proof link ready` card (`Copy proof link`, `Open proof page →`). | "Click three creates a stateless Ed25519 v2 proof link directly in the URL fragment. No email text, addresses, or filenames are stored on the server." |
| `0:52–1:14` | Switch to **fresh incognito window**, paste proof URL + clean email → `✓ Unchanged since the check`. Click `Try changing one number` (`14% → 41%`) → `✗ Changed after the check`. Flip 1 byte in URL sig → `✗ This proof is not valid` (no metadata shown). | "When the recipient opens the link in a fresh browser, verification runs locally with WebCrypto—nothing leaves their device. Unchanged since the check. Change a single digit from 14 to 41, and it immediately flags Changed. Tamper with one byte of the signature, and the proof is rejected as invalid with no metadata shown." |
| `1:14–1:42` | Return to app. Quickly show **nuance**: paste `"The annual fee is $4,500."` vs `"The monthly fee is $4,500."` → `Needs your eyes` (not CLEAR). Show `"Subscription revenue grew 18%"` vs `"made up 31%"` → refuses to invent `31% growth`. | "Deterministic checks stay strict instead of guessing. Swap monthly to annual, and it routes to Needs your eyes instead of passing. Say subscription revenue grew 18 percent when the source only gives a 31 percent revenue share, and it refuses to fabricate a wrong auto-fix. On Amplify Gen 3, optional Amazon Bedrock review plugs in behind a fail-safe gate so AI failures never pass silently as clear." |
| `1:42–2:12` | Quick cuts: `Share & cloud permissions` tab, `Submission & deadlines` tab, GitHub Actions CI run (`verify-and-build 22`, `24`, `browser-qa` green). | "The same pre-action brake covers Drive and AWS IAM sharing policies plus contest unique IDs and deadlines. All changes are backed by 72 automated tests, Node 22 and 24 plus Chromium CI, a frozen 100-case eval, and un-tuned independent holdout sets whose remaining blind spots we publish openly." |
| `2:12–2:30` | End card: Live Amplify Gen 3 URL, GitHub MIT repo URL, scope line. | "Before You Send 2.0 guards only drafts routed through this app, runs its rules layer with no per-check AI API fee, and lets you try the full flow in three clicks. Thanks for watching." |

---

## 2. Blind 5-User Usability Test Protocol (Complete After Preview Deploy)

Give 5 first-time testers **only** the live preview URL (no hints or walkthroughs). Ask them to:
1. Find and test a risky email draft.
2. Fix the draft and explain in their own words what `"Ready for your review"` guarantees vs does **not** guarantee.
3. Open the proof link in a second/incognito tab and verify what happens when one digit is changed.
4. Try pasting a real-feeling email of their own (synthetic data only).

| Tester # | Role / Background | Completed 3 Clicks? | Time to First Proof | Confusing Point / Friction | Fix or Action Taken |
| --- | --- | --- | --- | --- | --- |
| 1 | *(pending)* | *(pending)* | *(pending)* | *(pending)* | *(pending)* |
| 2 | *(pending)* | *(pending)* | *(pending)* | *(pending)* | *(pending)* |
| 3 | *(pending)* | *(pending)* | *(pending)* | *(pending)* | *(pending)* |
| 4 | *(pending)* | *(pending)* | *(pending)* | *(pending)* | *(pending)* |
| 5 | *(pending)* | *(pending)* | *(pending)* | *(pending)* | *(pending)* |

---

## 3. Copy-Paste English AWS Builder Center Discussion Question (v1 → v2 Update Eligibility)

Post this on the official competition Discussion tab **before** submitting or replacing the v1 entry:

```text
Subject: Question on updating an existing hackathon entry (Before You Send v1 -> v2)

Hi organizers,

I previously published an initial version of "Before You Send" on AWS Builder Center for the Amplify Your Ideas competition (link: https://builder.aws.com/project/3Nb98LORdMNyQGafwJ0x1Jg6BXS).

I have since built a major ground-up upgrade (Before You Send 2.0) in a separate repository with pre-send safety gates, stateless Ed25519 recipient proof links, Node 24 Amplify Gen 3 compatibility, and expanded automated testing.

To follow the single-entry and original-work rules strictly:
1. Am I allowed to update my existing Builder Center entry before the January 16 deadline (preserving 1 entry total), or should the v1 submission remain frozen as originally submitted?
2. Does deploying the updated v2 build to a new Amplify Gen 3 app and linking it inside the existing entry satisfy the "must not have been previously published" requirement?

Thank you for clarifying!
```

---

## 4. Target Schedule (KST)

- **By Jan 5, 2027:** AWS CLI install + `aws login` → confirm v1-separate app name → 1× preview deploy (Bedrock OFF) → live smoke, re-deploy `/proof#v2` persistence check, `cloudfront-viewer-address` header check, Amplify Basic 1-build vCPU usage measurement, 5-user blind test.
- **By Jan 8, 2027:** Optional Bedrock ON 1–2 call test (only if approved) → final `main` merge & production deploy → record `< 2m35s` demo video from **live URL**.
- **By Jan 10, 2027:** Final Builder Center article polish + submission (leaving 6-day buffer).
- **Hard deadline:** `2027-01-16 16:59 KST`.
