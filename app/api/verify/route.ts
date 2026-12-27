import { z } from "zod";
import { allowAi, clientIp } from "@/lib/rate-limit";
import { redactSensitiveText } from "@/lib/guardian/secrets";
import { LIMITS, type BedrockCalls } from "@/lib/types";
import { verifyClaim } from "@/lib/verify";

const MAX_BODY_BYTES = 128 * 1024;

/** One log line per request for cost measuring: counts and timing only, never the claim, source or address. */
function logCalls(mode: string, calls: BedrockCalls, limited: string, started: number) {
  console.log(JSON.stringify({ route: "verify", mode, ...calls, limited, ms: Date.now() - started }));
}

export async function POST(req: Request) {
  const started = Date.now();
  let claim = "";
  let context = "";
  let excerpt = "";
  const ct = (req.headers.get("content-type") ?? "").toLowerCase();
  if (ct.split(";")[0].trim() !== "application/json") {
    return Response.json({ error: "Content-Type must be application/json." }, { status: 415, headers: { "Cache-Control": "no-store" } });
  }
  const declaredLen = Number(req.headers.get("content-length") ?? "0");
  if (Number.isFinite(declaredLen) && declaredLen > MAX_BODY_BYTES) {
    return Response.json({ error: `Request body exceeds ${MAX_BODY_BYTES} bytes.` }, { status: 413, headers: { "Cache-Control": "no-store" } });
  }
  try {
    let rawText = "";
    if (req.body) {
      const reader = req.body.getReader();
      const decoder = new TextDecoder("utf-8", { fatal: true });
      let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_BODY_BYTES) {
          await reader.cancel();
          return Response.json({ error: `Request body exceeds ${MAX_BODY_BYTES} bytes.` }, { status: 413, headers: { "Cache-Control": "no-store" } });
        }
        rawText += decoder.decode(value, { stream: true });
      }
      rawText += decoder.decode();
    } else {
      rawText = await req.text();
      if (Buffer.byteLength(rawText, "utf8") > MAX_BODY_BYTES) {
        return Response.json({ error: `Request body exceeds ${MAX_BODY_BYTES} bytes.` }, { status: 413, headers: { "Cache-Control": "no-store" } });
      }
    }
    const body = z.object({ claim: z.string(), context: z.string().optional().default(""), excerpt: z.string() }).parse(JSON.parse(rawText));
    // Server-side redaction ensures direct callers cannot forward raw secrets to Bedrock.
    claim = redactSensitiveText(body.claim.slice(0, 1000)).redacted;
    context = redactSensitiveText(body.context.slice(0, 200)).redacted;
    excerpt = redactSensitiveText(body.excerpt.slice(0, LIMITS.excerptChars)).redacted;
  } catch {
    return Response.json({ error: "Send JSON with `claim` and `excerpt`." }, { status: 400, headers: { "Cache-Control": "no-store" } });
  }
  if (!claim.trim() || excerpt.trim().length < 20) {
    return Response.json({ error: "Paste the part of the source that should back this claim." }, { status: 400, headers: { "Cache-Control": "no-store" } });
  }
  // Only a well-formed request counts toward the limits. Over a limit, Bedrock is skipped and the
  // built-in rules answer (free), so the app never stops working.
  const allowance = allowAi(clientIp(req));
  const result = await verifyClaim(claim, context, excerpt, allowance);
  logCalls(result.mode, result.calls ?? { judge: 0, fixRecheck: 0, guardrail: 0 }, result.limited ?? "", started);
  return Response.json(result, { headers: { "Cache-Control": "no-store" } });
}
