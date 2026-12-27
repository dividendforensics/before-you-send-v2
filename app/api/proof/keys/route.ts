import { NextResponse } from "next/server";
import { getProofPublicKeys } from "@/lib/guardian/proofServer.ts";

export const dynamic = "force-dynamic";

export function GET() {
  const status = getProofPublicKeys();
  return NextResponse.json(status, {
    status: 200,
    headers: { "Cache-Control": "no-store" },
  });
}
