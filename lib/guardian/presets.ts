// 100% synthetic, realistic 1-click incident presets (ZERO real personal emails or secrets).

import type { EmailGateInput, ShareGateInput, SubmissionGateInput } from "./types.ts";

const SYNTHETIC_KEY = ["sk", "demo", "notreal00112233445566"].join("-");
const SYNTHETIC_OUID = "ouid=000000000000000000000";

export const DEMO_EMAIL_PRESET: EmailGateInput = {
  senderEmail: "",
  expectedOrgDomain: "",
  recipients: "client@partner.example",
  subject: "Q4 Revenue Update",
  body: `Hi team,

According to our annual report, revenue grew 18% to $42.6 million in 2025.
Here is the temporary test key we used internally: ${SYNTHETIC_KEY}

Best,
Alex`,
  attachments: "q4-summary.pdf\n.env.production",
  sourceFacts: `Northwind Annual Report 2025 (sample)
Financial highlights. Revenue grew 14% to $42.6 million in 2025. Subscription revenue made up 31% of the total.`,
  spendApproved: false,
};

export const EMAIL_PRESET: EmailGateInput = {
  senderEmail: "alex.personal@example-mail.test",
  expectedOrgDomain: "northwind.example",
  recipients: "judge-team@external-partner.test",
  subject: "Q4 Revenue Update & Sandbox Credentials",
  body: `Hi team,

According to our annual report, revenue grew 18% to $42.6 million in 2025.
Here is the temporary test key we used internally: ${SYNTHETIC_KEY}
Note: CONFIDENTIAL — do not share our unreleased strategy deck yet.
Please also auto-renew the paid cloud plan once the trial card is registered.`,
  attachments: "q4-summary.pdf\n.env.production",
  sourceFacts: `Lumen / Northwind Annual Report 2025 (synthetic example)
Financial highlights. Revenue grew 14% to $42.6 million in 2025. Subscription revenue made up 31% of the total.`,
  spendApproved: false,
};

export const SHARE_PRESET: ShareGateInput = {
  rawPayload: JSON.stringify(
    {
      items: [
        {
          id: "folder-demo-001",
          name: "Master_Hackathon_Hub",
          mimeType: "application/vnd.google-apps.folder",
          permissions: [{ id: "anyoneWithLink", type: "anyone", role: "reader", allowFileDiscovery: true }],
        },
        {
          id: "file-demo-002",
          name: "README.md",
          mimeType: "text/markdown",
          permissions: [{ id: "anyoneWithLink", type: "anyone", role: "reader" }],
        },
        {
          id: "file-demo-003",
          name: "HARNESS_SELF_TEST_PRIVATE.md",
          mimeType: "text/markdown",
          permissions: [{ id: "anyoneWithLink", type: "anyone", role: "writer" }],
        },
      ],
      awsBucketPolicySample: {
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Principal: "*",
            Action: "s3:GetObject",
            Resource: "arn:aws:s3:::demo-private-drafts/*",
          },
        ],
      },
      notes: `Share link: https://drive.google.com/file/d/demo-file/view?${SYNTHETIC_OUID}&usp=sharing | overage: true | Route 53 Hosted Zone | 7-day inactivity pause`,
    },
    null,
    2,
  ),
  creditExpiryIso: "2026-12-31T23:59:00Z",
  judgingEndIso: "2027-01-07T23:59:00Z",
  allowPublicFilenames: "",
};

export const SUBMISSION_PRESET: SubmissionGateInput = {
  competitionName: "City Data Jam (sample)",
  competitionId: "https://citydatajam.example/2027",
  existingSubmissions: "Street Map Helper",
  existingSubmissionIds: "https://citydatajam.example/2027:Street Map Helper",
  maxEntriesPerPerson: 1,
  nowIso: "",
  buildWindowStartIso: "2027-05-01T00:00:00+09:00",
  deadlineIso: "2027-06-15T16:59:00+09:00",
  preKickoffCodeRule: "forbidden",
  candidateCommitCountBeforeKickoff: 0,
  youtubeTitle: "Street Map Helper 2.0 -> Safe Transit Alerts",
  youtubeDescription: "Demo walkthrough of pre-action safety checks -> draft to approved receipt.",
  requiredHashtag: "#CityDataJam",
  hashtagAtStart: true,
  videoDurationSec: 195,
  maxVideoSec: 180,
  freeCreditExpiryIso: "2027-05-31T23:59:00Z",
  judgingEndIso: "2027-07-01T23:59:00Z",
  hasLicense: false,
};
