import "server-only";
import { isRepo, type AnyResult, type ScanError, type ScanResult } from "./types";
import { isError, scanGithub } from "./engine";

/**
 * A verdict depends only on the exact version scanned, so results for a pinned
 * commit can be kept. This is per server instance: it saves repeat work, it is not storage.
 */
const MAX = 300;
const byKey = new Map<string, AnyResult>();

function remember(key: string, r: AnyResult) {
  if (byKey.has(key)) byKey.delete(key);
  byKey.set(key, r);
  if (byKey.size > MAX) byKey.delete(byKey.keys().next().value as string);
}

const FULL_SHA = /@([0-9a-f]{40})$/i;

function keyOf(owner: string, repo: string, path: string | undefined, sha: string) {
  return `${owner}/${repo}${path ? "/" + path : ""}@${sha}`.toLowerCase();
}

export async function scanCached(input: string): Promise<AnyResult | ScanError> {
  const key = input.trim().replace(/^https?:\/\//i, "").replace(/^github\.com\//i, "").toLowerCase();
  if (FULL_SHA.test(key) && byKey.has(key)) return byKey.get(key)!;
  const r = await scanGithub(input, resultPath);
  if (isError(r)) return r;
  if (isRepo(r)) {
    remember(keyOf(r.source.owner, r.source.repo, r.source.path, r.commit), r);
    for (const s of r.skills) if (s.result) rememberOne(s.result);
  } else {
    rememberOne(r);
  }
  return r;
}

function rememberOne(r: ScanResult) {
  if (r.report.target.commit && r.source.owner && r.source.repo) remember(keyOf(r.source.owner, r.source.repo, r.source.path, r.report.target.commit), r);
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
export function resultPath(r: AnyResult): string | null {
  if (isRepo(r)) return `/r/${r.source.owner}/${r.source.repo}${r.source.path ? "/" + r.source.path : ""}@${r.commit}`;
  const { owner, repo, path } = r.source;
  const sha = r.report.target.commit;
  if (!owner || !repo || !sha) return null;
  return `/r/${owner}/${repo}${path ? "/" + path : ""}@${sha.slice(0, 40)}`;
}
