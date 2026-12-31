import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyOffline } from "../lib/claims.ts";

const profit = "The company reported a profit of $5 million in 2025.";
const loss = "The company reported a loss of $5 million in 2025.";

test("same subject, period and positive monetary quantity cannot be both reported profit and loss", () => {
  for (const [claim, source] of [[profit, loss], [loss, profit], ["The company reported a net profit of USD 5 million in 2025.", "The company reported a net loss of $5,000,000 in 2025."]]) {
    const r = verifyOffline(claim, source);
    assert.equal(r.verdict, "contradicted", `${claim} vs ${source}`);
    assert.equal(r.fix, "", "semantic polarity must not be auto-rewritten");
  }
  assert.equal(verifyOffline(profit, profit).verdict, "supported");
  assert.equal(verifyOffline(loss, loss).verdict, "supported");
});

test("guarded polarity check does not infer a contradiction across different subjects, modifiers, periods or negated claims", () => {
  const fixtures = [
    [profit, "Another company reported a loss of $5 million in 2025."],
    [profit, "The company reported an operating loss of $5 million in 2025."],
    [profit, "The company reported a loss of $5 million in 2024."],
    ["The company did not report a profit of $5 million in 2025.", "The company did not report a loss of $5 million in 2025."],
    ["The company expects a profit of $5 million in 2025.", "The company expects a loss of $5 million in 2025."],
    ["The company reported profit and loss figures of $5 million in 2025.", "The company reported a loss of $5 million in 2025."],
  ];
  for (const [claim, source] of fixtures) {
    const r = verifyOffline(claim, source);
    assert.doesNotMatch(r.explanation, /conflicting profit\/loss polarity/, claim);
  }
});

test("profit-loss reversal stays HOLD in the pre-send and server verification paths; a valid same-polarity draft stays CLEAR", async () => {
  const {evaluateEmailGate, autoFixEmailInput} = await import("../lib/guardian/index.ts");
  const {evaluateEmailWithVerification} = await import("../lib/guardian/emailServerCheck.ts");
  const input = {senderEmail:"alex@northwind.example",expectedOrgDomain:"northwind.example",recipients:"team@northwind.example",subject:"Report update",body:profit,attachments:"summary.pdf",sourceFacts:loss,spendApproved:false};
  assert.equal(evaluateEmailGate(input).gateDecision, "HOLD");
  const srv = await evaluateEmailWithVerification(input, {nowIso:"2026-12-29T00:00:00Z",allowance:"per_ip"});
  assert.equal(srv.gateDecision, "HOLD");
  assert.ok(srv.findings.some(f => f.ruleId === "EMAIL_SOURCE_FACT_CONTRADICTION"));
  assert.equal(autoFixEmailInput(input).next.body, profit);
  assert.equal(evaluateEmailGate({...input,body:loss}).gateDecision, "CLEAR");
});
