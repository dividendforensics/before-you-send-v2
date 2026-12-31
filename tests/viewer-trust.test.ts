import { test } from "node:test";
import assert from "node:assert/strict";
import { clientIp } from "../lib/rate-limit.ts";

test("CloudFront viewer metadata is opt-in only", () => {
  const prev = process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS;
  const r = new Request("https://example.invalid/", { headers: {
    "CloudFront-Viewer-Address": "203.0.113.42:4000",
    "X-Forwarded-For": "192.0.2.1, 198.51.100.7"
  } });
  try {
    delete process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS;
    assert.equal(clientIp(r), "198.51.100.7");
    for (const v of ["0", "false", "true", " 1 "]) {
      process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS = v;
      assert.equal(clientIp(r), "198.51.100.7");
    }
    process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS = "1";
    assert.equal(clientIp(r), "203.0.113.42");
  } finally {
    if (prev == null) delete process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS;
    else process.env.TRUST_CLOUDFRONT_VIEWER_ADDRESS = prev;
  }
});
