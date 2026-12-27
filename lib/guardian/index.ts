// Barrel exports for Before You Send 2.0 Pre-Action Guardian.

export * from "./types.ts";
export { sha256Hex, canonicalStringify } from "./sha256.ts";
export {
  detectSensitiveItems,
  maskSensitiveEvidence,
  redactSensitiveText,
  sanitizeFinding,
  stripOuidParams,
  stripZeroWidth,
  normalizeForScan,
  normalizeDomain,
  analyzeSenderField,
  parseRecipientList,
  extractEmailAddress,
  extractEmailDomain,
  parseEmails,
  passesLuhn,
} from "./secrets.ts";
export { parseStrictIsoTimestamp } from "./time.ts";
export { computeLineDiff } from "./diff.ts";
export { renderGuardianReceiptPng } from "./receiptCard.ts";
export { evaluateEmailGate, normalizeEmailInput, autoFixEmailInput } from "./emailGate.ts";
export { evaluateShareGate, normalizeShareInput } from "./shareGate.ts";
export { evaluateSubmissionGate, normalizeSubmissionInput } from "./submissionGate.ts";
export { createApproval, verifyApproval, parseSavedGuardianState, emptyPersistedGuardianState } from "./approval.ts";
export { executeWithGuard, evaluateFresh } from "./executeGate.ts";
export { DEMO_EMAIL_PRESET, EMAIL_PRESET, SHARE_PRESET, SUBMISSION_PRESET } from "./presets.ts";
