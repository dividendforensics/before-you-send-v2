import { test } from "node:test";
import assert from "node:assert/strict";
import { evaluateSubmissionGate, SUBMISSION_PRESET, evaluateEmailGate, autoFixEmailInput } from "../lib/guardian/index.ts";

const base = {...SUBMISSION_PRESET, competitionName:"Synthetic Demo", competitionId:"jam-2027", existingSubmissions:"", existingSubmissionIds:"", maxEntriesPerPerson:1, nowIso:"2027-01-01T00:00:00Z",buildWindowStartIso:"", deadlineIso:"2027-02-01T00:00:00Z", preKickoffCodeRule:"allowed" as const, candidateCommitCountBeforeKickoff:0, youtubeTitle:"Demo", youtubeDescription:"Demo", requiredHashtag:"", hashtagAtStart:false, videoDurationSec:10,maxVideoSec:20,freeCreditExpiryIso:"",judgingEndIso:"",hasLicense:true};

test("Devpost child submissions belong to their own event in either direction", () => {
  const root = "https://devpost.com/hackathons/foo-bar";
  const deep = root+"/submissions/12345";
  for (const [competitionId,existingSubmissionIds] of [
    [root,deep], [deep, root+": Demo"], [deep, root+"/submissions/54321"],
    [root+"/rules",root+"/project-gallery/view/9"], [root,root+"/teams/9"],
    ["https://foo-bar.devpost.com","https://foo-bar.devpost.com/submissions/129?ref=site"],
    [root,root+"/%73ubmissions/abc/details"],
  ]) {
    const r = evaluateSubmissionGate({...base,competitionId,existingSubmissionIds});
    assert.ok(r.findings.some(f=>f.ruleId==="SUBMISSION_DUPLICATE_ENTRY"),existingSubmissionIds);
    assert.equal(r.gateDecision,"HOLD");
  }
});
test("distinct events never match on a shared submission ID, common path or prefix", () => {
  const root = "https://devpost.com/hackathons/foo-bar";
  for (const [competitionId,existingSubmissionIds] of [
    [root,root+"-other/submissions/12345"], [root,root+"/2025/submissions/12345"],
    [root+"/submissions/12345","https://devpost.com/hackathons/other/submissions/12345"],
    [root+"?event=alpha",root+"/submissions/3?event=beta"],
    ["https://devpost.com/hackathons/projects","https://devpost.com/hackathons/rules"],
    ["https://foo.devpost.com","https://bar.devpost.com/submissions/12"],
    ["https://example.org/events/demo","https://example.org/events/demo/projects/other"],
  ]) {
    const r = evaluateSubmissionGate({...base,competitionId,existingSubmissionIds});
    assert.equal(r.findings.some(f=>f.ruleId==="SUBMISSION_DUPLICATE_ENTRY"),false,existingSubmissionIds);
  }
});
test("Korean and amount-first financial reversals are unsafe to send or auto-fix", () => {
  for (const [body,sourceFacts] of [
    ["Acme reported $5 million in profit.","Acme reported $5 million in losses."],
    ["가온은 2025년 순이익 5억원을 기록했다.", "가온은 2025년 순손실 5억원을 기록했다."],
  ]) {
    const input={senderEmail:"alex@northwind.example",expectedOrgDomain:"northwind.example",recipients:"team@northwind.example",subject:"Weekly status",body,attachments:"summary.pdf",sourceFacts,spendApproved:false};
    assert.equal(evaluateEmailGate(input,"2026-12-29T01:00:00Z").gateDecision,"HOLD");
    assert.equal(autoFixEmailInput(input).next.body,body);
  }
});

test("matching numbers for a different reporting entity require review", () => {
  const input={senderEmail:"alex@northwind.example",expectedOrgDomain:"northwind.example",recipients:"team@northwind.example",subject:"Weekly status",body:"Acme reported net income of $5 million in 2025.",attachments:"summary.pdf",sourceFacts:"Beta reported net income of $5 million in 2025.",spendApproved:false};
  assert.equal(evaluateEmailGate(input,"2026-12-29T01:00:00Z").gateDecision,"REVIEW");
  assert.equal(autoFixEmailInput(input).next.body,input.body);
});
