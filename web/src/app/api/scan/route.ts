import { NextRequest, NextResponse } from "next/server";
import { isError, scanZip } from "@/lib/engine";
import { allow, resultPath, scanCached } from "@/lib/cache";

export const runtime = "nodejs";
export const maxDuration = 300;

function ipOf(req: NextRequest): string {
  return req.headers.get("x-forwarded-for")?.split(",")[0]?.trim() || req.headers.get("x-real-ip") || "local";
}

function respond(r: Awaited<ReturnType<typeof scanCached>>) {
  if (isError(r)) {
    const status = r.kind === "usage" ? 400 : r.kind === "limit" ? 413 : r.kind === "fetch" ? 502 : 500;
    return NextResponse.json(r, { status });
  }
  return NextResponse.json({ ...r, link: resultPath(r) });
}

export async function GET(req: NextRequest) {
  const src = req.nextUrl.searchParams.get("src") ?? "";
  if (!allow(ipOf(req))) return NextResponse.json({ kind: "limit", error: "Too many scans from you in the last minute. Give it a moment." }, { status: 429 });
  return respond(await scanCached(src));
}

export async function POST(req: NextRequest) {
  if (!allow(ipOf(req))) return NextResponse.json({ kind: "limit", error: "Too many scans from you in the last minute. Give it a moment." }, { status: 429 });
  const form = await req.formData().catch(() => null);
  const file = form?.get("file");
  if (!file || typeof file === "string") return NextResponse.json({ kind: "usage", error: "Attach a .zip of the skill." }, { status: 400 });
  if (file.size > 10 * 1024 * 1024) return NextResponse.json({ kind: "limit", error: "That file is over 10 MB. Use the CLI for large skills." }, { status: 413 });
  const data = Buffer.from(await file.arrayBuffer());
  return respond(await scanZip(file.name, data));
}
