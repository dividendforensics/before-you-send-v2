# Before You Send 2.0 — Judge-First Demo Script, 5-User Test Protocol & Submission Pack

> **Status:** Ready for live-URL recording after owner `aws login` and Amplify Gen 3 preview/production verification.
> All placeholders (`<LIVE_URL>`, `<YOUTUBE_URL>`, tester table rows) stay blank until real execution — **no fabricated metrics or quotes**.

---

## 0. P0 Disqualification Gate — Skill, Single-Entry, Bedrock Parity & Video Rules

Do **not** submit or replace the entry on AWS Builder Center until **all** items below are complete (an install-only screenshot is **not** enough under official rules):

- [ ] Install official skill right after `aws login` (install AWS CLI v2 via official AWS Windows MSI): `aws agent-toolkit add-skill --skill-name aws-amplify` *(audit applies to **this PC only**: `aws` CLI not installed, `0` local installs/logs here. Live v1 was already deployed using `aws-amplify` in AWS CloudShell, with screenshots in the v1 article; v2 still needs its own fresh `aws-amplify` skill usage record).*
- [ ] Restart the coding agent session, actively invoke the `aws-amplify` skill during the Amplify Gen 3 preview deploy and post-deploy checks, and save sanitized real transcripts (0 secrets, 0 personal emails, 0 local paths) to `docs/AWS_AMPLIFY_SKILL_USAGE_LOG.md`.
- [ ] **Single-entry rule (1 entry per person):** Never submit v2 as a second entry. Confirm Builder Center v1 → v2 update eligibility (see §3 below) before replacing the existing entry.
- [ ] **v1 Bedrock parity gate:** Live v1 currently has **Amazon Bedrock enabled (Amazon Nova 2 Lite)**. Verify preview **Bedrock ON** (Nova 2 Lite, hard cap 150 calls / $1) before deciding whether to update v1 to v2.
- [ ] **Video qualification:** Spoken competition name (`AWS Amplify your Ideas Competition`) in audio, `#AWSAmplifyCompetition` at **character 0** of YouTube description, `< 3:00` runtime, public YouTube visibility, and **no unlicensed music or trademarks**.

---

## 1. Timecoded Demo Video Script (`2:30` / `150s`, `< 3:00` limit)

- **Recording resolution:** `1920x1080`, `30fps`, `h264 + aac`, recorded on the **live Amplify Gen 3 URL** (never `127.0.0.1`).
- **Eligibility checks:** `< 3:00` total duration · **public YouTube** · **no unlicensed music or trademarks** · **spoken competition name** in narration · YouTube description starts at **character 0** with `#AWSAmplifyCompetition`.
- **Narration tone:** Crisp, factual, calm engineer-builder voice (zero hype words).

| Time | On-Screen Action | Exact Voiceover Narration |
| --- | --- | --- |
| `0:00–0:12` | Open `<LIVE_URL>` (`1440x900`). Hold on `AI wrote it. Your name is on it.` | "AI drafts a client email in seconds, but when it gets a number wrong, leaves a key in the body, or attaches `.env.production`, your name is on it. I made this for the AWS Amplify your Ideas Competition. This is Before You Send 2.0, built on AWS Amplify Gen 3." |
| `0:12–0:26` | **Click 1:** `Try the risky email`. Left `Your source` highlights `14%`, right draft highlights `18%`, `sk-•••• (masked)`, `.env.production`, `Hold · 3 issues to fix`, `3 of 3` visible. | "Zero login, zero setup. One click checks the draft against your pasted source. It holds the email for three real issues: revenue growth says 18 percent instead of 14, a secret key is masked in place, and `.env.production` is attached." |
| `0:26–0:40` | **Click 2:** `Fix it for me`. Show green `14%`, clean body (no key line, no `[REDACTED_...]`), `.env.production` gone, `Ready for your review`. | "Click two fixes all three safely on the server: 18 becomes 14, the standalone key line is removed cleanly, `.env.production` is dropped, and the fresh server re-check updates the status to Ready for your review." |
| `0:40–0:52` | **Click 3:** `Approve & create proof link`. Show in-place `Proof link ready` card (`Copy proof link`, `Open proof page →`). | "Click three creates a stateless Ed25519 v2 proof link directly in the URL fragment. No email text, addresses, or filenames are stored on the server." |
| `0:52–1:14` | Switch to **fresh incognito window**, paste proof URL + clean email → `✓ Unchanged since the check`. Click `Try changing one number` (`14% → 41%`) → `✗ Changed after the check`. Flip 1 byte in URL sig → `✗ This proof is not valid` (no metadata shown). | "When the recipient opens the link in a fresh browser, verification runs locally with WebCrypto—nothing leaves their device. Unchanged since the check. Change a single digit from 14 to 41, and it immediately flags Changed. Tamper with one byte of the signature, and the proof is rejected as invalid with no metadata shown." |
| `1:14–1:42` | Return to app. Quickly show **nuance**: paste `"The annual fee is $4,500."` vs `"The monthly fee is $4,500."` → `Needs your eyes` (not CLEAR). Show `"Subscription revenue grew 18%"` vs `"made up 31%"` → refuses to invent `31% growth`. | "Deterministic checks stay strict instead of guessing. Swap monthly to annual, and it routes to Needs your eyes instead of passing. Say subscription revenue grew 18 percent when the source only gives a 31 percent revenue share, and it refuses to fabricate a wrong auto-fix. On Amplify Gen 3, optional Amazon Bedrock review plugs in behind a fail-safe gate so AI failures never pass silently as clear." |
| `1:42–2:12` | **`[PENDING PREVIEW BEDROCK ON TEST — only film a sentence actually caught during R10 §4 preview ON testing; never script an unverified catch]`** Show one real wrong sentence that rules alone missed being caught with **Amazon Bedrock ON** (Nova 2 Lite) → flagged for review. Then brief 6–8s cut across `Share & cloud permissions`, `Submission & deadlines`, and green CI status. | "Where deterministic rules stop, optional Amazon Bedrock review catches subtler meaning mismatches—failing safe to review whenever AI is unavailable. `[Insert exact sentence actually caught in R10 §4 preview ON test.]` The same pre-action brake also covers Drive/IAM policies and submission deadlines, backed by 72 tests, Node 22/24 and Chromium CI, and open holdout reporting." |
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
Title: Can I update my submitted project before the deadline?

Hi organizers,

I submitted "Before You Send" on December 17. I have kept improving
the same app and would like to update my existing project (article, app
link, repo link and video) before January 15, 11:59 p.m. PT.

It would stay a single entry. Is this allowed, and will judging use the
version that is live at the deadline?

Thank you!
```

---

## 4. Target Schedule

- **Preview deploy & parity check:** AWS CLI v2 install (official Windows MSI) + `aws login` → `aws-amplify` skill install/use → confirm v1-separate app name → **Bedrock OFF** preview deploy → same preview **Bedrock ON (Nova 2 Lite, hard cap 150 calls / $1)** + 24-case OFF vs ON table + deliberate AI failure check + `/proof#v2` re-deploy persistence + 1-build vCPU usage (shared with v1) → stop and review with owner.
- **Blind 5-user usability test:** Run on preview URL with zero walkthroughs (table in §2).
- **Jan 8, 2027:** Decide whether to update v1 to v2 (check Discussion reply + Builder Center `Edit` button + preview Bedrock ON results).
- **Jan 9, 2027:** Record `< 3:00` public YouTube demo video from live URL (spoken competition name, `#AWSAmplifyCompetition` at character 0 of description, verified Bedrock catch, no unlicensed music/trademarks).
- **Jan 10, 2027:** Update Builder Center article (6-day buffer).
- **Official deadline:** **`January 15, 2027, 11:59 p.m. PT`** (`2027-01-16 16:59 KST`).
