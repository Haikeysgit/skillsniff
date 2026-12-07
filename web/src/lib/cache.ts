import "server-only";
import type { ScanError, ScanResult } from "./types";
import { isError, scanGithub } from "./engine";

/**
 * A verdict depends only on the exact version scanned, so results for a pinned
 * commit can be kept. This is per server instance: it saves repeat work, it is not storage.
 */
const MAX = 300;
const byKey = new Map<string, ScanResult>();

function remember(key: string, r: ScanResult) {
  if (byKey.has(key)) byKey.delete(key);
  byKey.set(key, r);
  if (byKey.size > MAX) byKey.delete(byKey.keys().next().value as string);
}

const FULL_SHA = /@([0-9a-f]{40})$/i;

export async function scanCached(input: string): Promise<ScanResult | ScanError> {
  const key = input.trim().toLowerCase();
  if (FULL_SHA.test(key) && byKey.has(key)) return byKey.get(key)!;
  const r = await scanGithub(input);
  if (!isError(r) && r.report.target.commit && r.source.owner && r.source.repo) {
    const pinned = `${r.source.owner}/${r.source.repo}${r.source.path ? "/" + r.source.path : ""}@${r.report.target.commit}`.toLowerCase();
    remember(pinned, r);
  }
  return r;
}

/** Simple per-instance limit: at most `max` scans per address per minute. */
const hits = new Map<string, number[]>();
export function allow(ip: string, max = 8): boolean {
  const now = Date.now();
  const recent = (hits.get(ip) ?? []).filter((t) => now - t < 60_000);
  if (recent.length >= max) { hits.set(ip, recent); return false; }
  recent.push(now);
  hits.set(ip, recent);
  if (hits.size > 5000) hits.clear();
  return true;
}

/** The shareable path for a result: /r/owner/repo/path@commit */
export function resultPath(r: ScanResult): string | null {
  const { owner, repo, path } = r.source;
  const sha = r.report.target.commit;
  if (!owner || !repo || !sha) return null;
  return `/r/${owner}/${repo}${path ? "/" + path : ""}@${sha.slice(0, 40)}`;
}
