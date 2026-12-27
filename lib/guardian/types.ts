// Shared types for Before You Send 2.0 Pre-Action Guardian.

export type GuardianWorkflow = "email" | "share" | "submission";

export type Severity = "block" | "warn" | "info";

export type GateDecision = "HOLD" | "REVIEW" | "CLEAR";

export interface Finding {
  id: string;
  workflow: GuardianWorkflow;
  ruleId: string;
  severity: Severity;
  title: string;
  evidence: string; // verbatim span from input or structured field summary
  explanation: string;
  suggestedFix: string;
  autoFixable: boolean;
  fieldPath?: string;
}

export type ClaimCheckStatus = "supported" | "contradicted" | "not_found" | "unverified" | "failed" | "skipped";

export interface EmailClaimCheckItem {
  id: string;
  text: string;
  status: ClaimCheckStatus;
  quote: string;
  explanation: string;
  judgesAgree: boolean | null;
  mode: "ai" | "offline" | "none";
  closestSourceHint?: {
    emailFigure: string;
    sourceFigure: string;
    quote: string;
  };
}

export interface NotCheckedItem {
  kind: "subject" | "body";
  text: string;
}

export interface EmailFactCheckSummary {
  mode: "rules" | "rules+bedrock" | "partial";
  totalClaims: number;
  checkedClaims: number;
  supportedCount: number;
  contradictedCount: number;
  unverifiedCount: number;
  disagreementCount: number;
  failedCount: number;
  skippedCount: number;
  limited: string;
  aiFailed: boolean;
  nonClaimCount?: number;
  uncheckedCount?: number;
  timedOutCount?: number;
  bedrockCalls?: number;
  cachedFromToken?: boolean;
  notChecked?: NotCheckedItem[];
  claims: EmailClaimCheckItem[];
}

export interface GuardianReport {
  workflow: GuardianWorkflow;
  gateDecision: GateDecision;
  findings: Finding[];
  redactedOrFixedPayload: string;
  uninspectedNotice: string[];
  checkedAt: string;
  inputSha256: string;
  checkToken?: string;
  factCheck?: EmailFactCheckSummary;
  engineMode: "server-in-memory-rules (no AI API fee)";
  scopeNotice: string;
}

export type ApprovalErrorCode =
  | "ERR_INPUT_MUTATED"
  | "ERR_UNACKNOWLEDGED_BLOCK"
  | "ERR_SCOPE_ACK_REQUIRED"
  | "ERR_APPROVAL_TAMPERED"
  | "ERR_WORKFLOW_MISMATCH"
  | "ERR_INVALID_SERVER_TOKEN"
  | "ERR_APPROVAL_EXPIRED"
  | "ERR_SERVER_SECRET_UNCONFIGURED"
  | "ERR_TOKEN_REPLAYED"
  | "ERR_TOKEN_STORE_SATURATED"
  | "ERR_PROOF_KEY_UNCONFIGURED"
  | "ERR_PROOF_HOLD_BLOCKED"
  | "ERR_UNCONFIRMED_REVIEW"
  | "ERR_HOLD_EXECUTION_BLOCKED";

export interface ExecutionResult {
  ok: boolean;
  executed: boolean;
  executionMode: "dry-run-local (no external SMTP/Drive/portal call)";
  workflow: GuardianWorkflow;
  code?: ApprovalErrorCode;
  message: string;
  expectedInputSha256?: string;
  actualInputSha256?: string;
  receiptSha256?: string;
  executedAt?: string;
  actionSummary?: string;
}

export interface ApprovalRecord {
  workflow: GuardianWorkflow;
  gateDecision: GateDecision;
  reportInputSha256: string;
  approvedAt: string;
  acknowledgedFindingIds: string[];
  appliedAutoFix: boolean;
  reviewerNote: string;
  scopeBoundaryAck: boolean;
  receiptSha256: string;
}

export interface EmailGateInput {
  senderEmail: string;
  expectedOrgDomain: string;
  recipients: string; // comma or semicolon separated emails
  subject: string;
  body: string;
  attachments: string; // comma or newline separated filenames
  sourceFacts: string; // optional ground-truth excerpt checked via v1 fact checker
  spendApproved: boolean;
}

export interface ShareGateInput {
  rawPayload: string; // Drive permissions/audit JSON, AWS policy JSON, URL list, or config snippet
  creditExpiryIso: string; // optional free credit expiry timestamp (ISO / KST)
  judgingEndIso: string; // optional judging/production end timestamp (ISO / KST)
  allowPublicFilenames?: string; // optional comma/newline separated intentionally public filenames
}

export type PreKickoffCodeRule = "forbidden" | "unknown" | "allowed";

export interface SubmissionGateInput {
  competitionName: string;
  competitionId: string; // official URL, UUID, or platform slug
  existingSubmissions: string; // newline or comma separated already-submitted entries
  existingSubmissionIds: string; // newline or comma separated "competitionId:projectName" records
  maxEntriesPerPerson: number;
  nowIso: string; // evaluation time (ISO / KST)
  buildWindowStartIso: string; // optional official kickoff time
  deadlineIso: string; // official deadline
  preKickoffCodeRule: PreKickoffCodeRule;
  candidateCommitCountBeforeKickoff: number;
  youtubeTitle: string;
  youtubeDescription: string;
  requiredHashtag: string;
  hashtagAtStart: boolean;
  videoDurationSec: number;
  maxVideoSec: number;
  freeCreditExpiryIso: string;
  judgingEndIso: string;
  hasLicense: boolean;
}

export interface SavedGuardianReceipt {
  id: string;
  workflow: GuardianWorkflow;
  gateDecision: GateDecision;
  approvedAt: string;
  inputSha256: string;
  receiptSha256: string;
  findingCount: number;
  blockCount: number;
  appliedAutoFix: boolean;
  reviewerNote: string;
  receiptText: string;
}

export interface PersistedGuardianState {
  schemaVersion: "v1";
  saveEnabled: boolean;
  receipts: SavedGuardianReceipt[];
}

export const SCOPE_BOUNDARY_NOTICE =
  "Guards drafts and actions routed through this app (deterministic rules engine; no per-check AI API fee). Cannot block actions taken directly inside external apps such as Gmail or Google Drive web UI.";
