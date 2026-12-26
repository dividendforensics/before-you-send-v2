// Barrel exports for Before You Send 2.0 Pre-Action Guardian.

export * from "./types.ts";
export { sha256Hex, canonicalStringify } from "./sha256.ts";
export { detectSensitiveItems, maskSensitiveEvidence, redactSensitiveText, stripOuidParams, stripZeroWidth, extractEmailAddress, extractEmailDomain, parseEmails, passesLuhn } from "./secrets.ts";
export { computeLineDiff } from "./diff.ts";
export { renderGuardianReceiptPng } from "./receiptCard.ts";
export { evaluateEmailGate } from "./emailGate.ts";
export { evaluateShareGate } from "./shareGate.ts";
export { evaluateSubmissionGate } from "./submissionGate.ts";
export { createApproval, verifyApproval, parseSavedGuardianState, emptyPersistedGuardianState } from "./approval.ts";
export { executeWithGuard, evaluateFresh } from "./executeGate.ts";
export { EMAIL_PRESET, SHARE_PRESET, SUBMISSION_PRESET } from "./presets.ts";
