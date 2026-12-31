import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateSubmissionGate, SUBMISSION_PRESET, evaluateEmailGate, autoFixEmailInput } from "../lib/guardian/index.ts";

const base = {...SUBMISSION_PRESET, competitionName:"Synthetic Demo", competitionId:"jam-2027", existingSubmissions:"", existingSubmissionIds:"", maxEntriesPerPerson:1, nowIso:"2027-01-01T00:00:00Z",buildWindowStartIso:"", deadlineIso:"2027-02-01T00:00:00Z", preKickoffCodeRule:"allowed" as const, candidateCommitCountBeforeKickoff:0, youtubeTitle:"Demo", youtubeDescription:"Demo", requiredHashtag:"", hashtagAtStart:false, videoDurationSec:10,maxVideoSec:20,freeCreditExpiryIso:"",judgingEndIso:"",hasLicense:true};

test("two comma-separated prior entries at a two-entry cap cannot return CLEAR", () => {
  const r = evaluateSubmissionGate({...base, existingSubmissions:"First App, Second App", maxEntriesPerPerson:2});
  assert.equal(r.gateDecision,"HOLD");
  assert.ok(r.findings.some(f=>f.ruleId==="SUBMISSION_DUPLICATE_ENTRY"));
  assert.equal(evaluateSubmissionGate({...base,existingSubmissions:"First App",maxEntriesPerPerson:2}).gateDecision,"CLEAR");
});

test("distinct official URLs are not duplicate merely because they share a parent directory", () => {
  for(const [competitionId,existingSubmissionIds] of [
    ["https://example.org/events/season/2027/id?id=002","https://example.org/events/season/2027/id?id=001:App"],
    ["https://example.org/events/winter/2027","https://example.org/events/winter/2026:App"],
    ["https://example.org/events/ABC","https://example.org/events/abc:App"],
  ]) {
    const r=evaluateSubmissionGate({...base,competitionId,existingSubmissionIds});
    assert.equal(r.findings.some(f=>f.ruleId==="SUBMISSION_DUPLICATE_ENTRY"),false, competitionId);
  }
});

test("equivalent bare competition URLs retain a literal or escaped colon in an ID query", () => {
  const r=evaluateSubmissionGate({...base,competitionId:"https://example.org/events?id=urn%3Afoo",existingSubmissionIds:"https://example.org/events?id=urn:foo"});
  assert.equal(r.gateDecision,"HOLD");
  assert.ok(r.findings.some(f=>f.ruleId==="SUBMISSION_DUPLICATE_ENTRY"));
});

test("email pre-send gate blocks positive/negative cash-flow reversal", () => {
  const input={senderEmail:"alex@northwind.example",expectedOrgDomain:"northwind.example",recipients:"team@northwind.example",subject:"Weekly status",body:"Operating cash flow was $5 million in 2025.",attachments:"summary.pdf",sourceFacts:"Operating cash flow was -$5 million in 2025.",spendApproved:false};
  const r=evaluateEmailGate(input,"2026-12-29T01:00:00Z");
  assert.equal(r.gateDecision,"HOLD");
  assert.ok(r.findings.some(f=>f.ruleId==="EMAIL_SOURCE_FACT_CONTRADICTION"));
  assert.equal(autoFixEmailInput(input).next.body,input.body);
  assert.equal(evaluateEmailGate({...input,body:input.sourceFacts},"2026-12-29T01:00:00Z").gateDecision,"CLEAR");
});

test("query IDs with explicit record separator disambiguate colons; possible matches require review", () => {
  const competitionId="https://example.org/events?id=urn%3Afoo";
  assert.equal(evaluateSubmissionGate({...base,competitionId,existingSubmissionIds:"https://example.org/events?id=urn:foo: Project"}).gateDecision,"HOLD");
  const ambiguous=evaluateSubmissionGate({...base,competitionId:"https://example.org/events?id=urn",existingSubmissionIds:"https://example.org/events?id=urn:foo"});
  assert.equal(ambiguous.gateDecision,"REVIEW");
  assert.ok(ambiguous.findings.some(f=>f.ruleId==="SUBMISSION_EXISTING_LIST_UNVERIFIED"));
  assert.equal(evaluateSubmissionGate({...base,competitionId:"https://example.org/events?id=abc%26event%3Dxyz",existingSubmissionIds:"https://example.org/events?id=abc&event=xyz"}).gateDecision,"CLEAR");
});
