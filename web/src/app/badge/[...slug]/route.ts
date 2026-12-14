import { NextRequest } from "next/server";
import { isError } from "@/lib/engine";
import { scanCached } from "@/lib/cache";
import { isRepo } from "@/lib/types";

export const runtime = "nodejs";
export const maxDuration = 300;

const COLORS: Record<string, [string, string]> = {
  PASS: ["#5FD39A", "#0F2A1C"],
  CAUTION: ["#F2B544", "#2A1D05"],
  BLOCK: ["#FF5A4E", "#2A0B08"],
  UNKNOWN: ["#756E61", "#F1EADB"],
};

function svg(value: string) {
  const [bg, fg] = COLORS[value] ?? COLORS.UNKNOWN;
  const left = 74, right = value.length * 8 + 20;
  const w = left + right;
  return `<svg xmlns="http://www.w3.org/2000/svg" width="${w}" height="22" role="img" aria-label="skillsniff: ${value}"><title>skillsniff: ${value}</title><rect width="${w}" height="22" rx="5" fill="#3A352D"/><rect x="${left}" width="${right}" height="22" rx="5" fill="${bg}"/><rect x="${left}" width="6" height="22" fill="${bg}"/><g font-family="Verdana,DejaVu Sans,sans-serif" font-size="11" font-weight="700"><text x="10" y="15" fill="#F1EADB">skillsniff</text><text x="${left + 10}" y="15" fill="${fg}">${value}</text></g></svg>`;
}

export async function GET(_req: NextRequest, { params }: { params: Promise<{ slug: string[] }> }) {
  const { slug } = await params;
  const input = slug.map(decodeURIComponent).join("/").replace(/\.svg$/, "");
  const r = await scanCached(input);
  const value = isError(r) ? "UNKNOWN" : isRepo(r) ? (r.verdict ?? "UNKNOWN") : r.report.verdict;
  return new Response(svg(value), {
    headers: { "content-type": "image/svg+xml; charset=utf-8", "cache-control": "public, max-age=3600, s-maxage=3600" },
  });
}
