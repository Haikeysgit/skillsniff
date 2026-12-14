import "server-only";
import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { RepoScan, RepoSkill, Report, ScanError, ScanResult, Snippet } from "./types";
import { sortFindings } from "./plain";

const NAME = /^[A-Za-z0-9._-]{1,100}$/;
const SEGMENT = /^[A-Za-z0-9._-]{1,200}$/;
const REF = /^[A-Za-z0-9._\/-]{1,200}$/;

export interface GithubSource {
  owner: string;
  repo: string;
  path?: string;
  ref?: string;
}

/**
 * Parse what a person pasted into a GitHub skill reference. Anything that is not a
 * public GitHub path is refused here, so the engine is never pointed at a file on
 * this server.
 */
export function parseGithub(input: string): GithubSource | null {
  let s = input.trim().replace(/\s+/g, "");
  if (!s || s.length > 400) return null;
  s = s.replace(/^https?:\/\//i, "").replace(/^www\./i, "");
  if (s.toLowerCase().startsWith("github.com/")) s = s.slice("github.com/".length);
  s = s.replace(/\/+$/, "").replace(/\.git$/, "");
  let ref: string | undefined;
  const at = s.lastIndexOf("@");
  if (at > 0) {
    ref = s.slice(at + 1);
    s = s.slice(0, at);
  }
  const parts = s.split("/").filter(Boolean);
  if (parts.length < 2) return null;
  const [owner, repo, ...rest] = parts;
  if (!NAME.test(owner) || !NAME.test(repo)) return null;
  let p = rest;
  if (rest[0] === "tree" || rest[0] === "blob") {
    if (rest.length < 2) return null;
    ref = rest[1];
    p = rest.slice(2);
    if (rest[0] === "blob" && p.length && /SKILL\.md$/i.test(p[p.length - 1])) p = p.slice(0, -1);
  }
  if (!p.every((seg) => SEGMENT.test(seg) && seg !== "." && seg !== "..")) return null;
  if (ref !== undefined && (!REF.test(ref) || ref.includes(".."))) return null;
  return { owner, repo, path: p.length ? p.join("/") : undefined, ref };
}

export function engineArg(g: GithubSource): string {
  if (g.ref) return `github.com/${g.owner}/${g.repo}/tree/${g.ref}${g.path ? "/" + g.path : ""}`;
  return `github.com/${g.owner}/${g.repo}${g.path ? "/" + g.path : ""}`;
}

function binPath(): string {
  if (process.env.SKILLSNIFF_BIN) return process.env.SKILLSNIFF_BIN;
  return path.join(process.cwd(), "bin", process.platform === "win32" ? "skillsniff.exe" : "skillsniff");
}

interface RunOut {
  code: number;
  stdout: string;
  stderr: string;
}

/** Exit code we report when a scan is stopped for taking too long. */
const TIMED_OUT = 124;
/** One scan may take this long: big repositories take a while to download. */
const SCAN_MS = 240_000;

function run(args: string[], cwd: string, timeoutMs = SCAN_MS): Promise<RunOut> {
  return new Promise((resolve) => {
    const child = spawn(binPath(), args, {
      cwd,
      env: { NODE_ENV: process.env.NODE_ENV ?? "production", PATH: process.env.PATH ?? "", SystemRoot: process.env.SystemRoot ?? "", windir: process.env.windir ?? "", HOME: cwd, USERPROFILE: cwd, TMPDIR: os.tmpdir(), TEMP: os.tmpdir(), TMP: os.tmpdir(), GITHUB_TOKEN: process.env.GITHUB_TOKEN ?? "", NO_COLOR: "1" },
      stdio: ["ignore", "pipe", "pipe"] as const,
      windowsHide: true,
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => { if (stdout.length < 8_000_000) stdout += d; });
    child.stderr.on("data", (d: Buffer) => { if (stderr.length < 200_000) stderr += d; });
    let timedOut = false;
    const timer = setTimeout(() => { timedOut = true; child.kill("SIGKILL"); }, timeoutMs);
    child.on("close", (code: number | null) => { clearTimeout(timer); resolve({ code: timedOut ? TIMED_OUT : code ?? 5, stdout, stderr }); });
    child.on("error", (e: Error) => { clearTimeout(timer); resolve({ code: 5, stdout: "", stderr: String(e) }); });
  });
}

async function readDescription(root: string): Promise<{ name: string | null; description: string | null }> {
  try {
    const raw = (await fs.readFile(path.join(root, "SKILL.md"), "utf8")).slice(0, 64_000);
    const m = raw.match(/^---\s*\n([\s\S]*?)\n---/);
    if (!m) return { name: null, description: null };
    const fm = m[1];
    const pick = (k: string) => {
      const line = fm.match(new RegExp(`^${k}:[ \\t]*(.*)$`, "m"));
      if (!line) return null;
      let v = line[1].trim();
      // YAML block scalars (| |- > >-): the value is the indented lines that follow.
      if (/^[|>][+-]?$/.test(v) || v === "") {
        const after = fm.slice((line.index ?? 0) + line[0].length).split("\n").slice(1);
        const body: string[] = [];
        for (const l of after) { if (/^\s+\S/.test(l) || (l.trim() === "" && body.length)) body.push(l.trim()); else if (l.trim()) break; }
        v = body.join(" ").replace(/\s+/g, " ").trim();
      }
      return v.replace(/^["']|["']$/g, "").slice(0, 400) || null;
    };
    return { name: pick("name"), description: pick("description") };
  } catch {
    return { name: null, description: null };
  }
}

async function listFiles(root: string, limit = 300): Promise<string[]> {
  const out: string[] = [];
  async function walk(dir: string) {
    if (out.length >= limit) return;
    let entries;
    try { entries = await fs.readdir(dir, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (out.length >= limit) return;
      const full = path.join(dir, e.name);
      if (e.isDirectory()) await walk(full);
      else if (e.isFile()) out.push(path.relative(root, full).split(path.sep).join("/"));
    }
  }
  await walk(root);
  return out;
}

/** Code lines around each location of the top findings, read from the kept (never executed) files. */
async function readSnippets(root: string, report: Report): Promise<Record<number, Snippet[]>> {
  const out: Record<number, Snippet[]> = {};
  const findings = sortFindings(report.findings).slice(0, 6);
  for (let i = 0; i < findings.length; i++) {
    const f = findings[i];
    const byFile = new Map<string, number[]>();
    for (const loc of f.locations.slice(0, 6)) {
      if (!loc.line) continue;
      byFile.set(loc.file, [...(byFile.get(loc.file) ?? []), loc.line]);
    }
    const snippets: Snippet[] = [];
    for (const [file, hot] of byFile) {
      const full = path.resolve(root, file);
      if (!full.startsWith(path.resolve(root) + path.sep)) continue;
      let text: string;
      try {
        const st = await fs.stat(full);
        if (st.size > 2_000_000) continue;
        text = await fs.readFile(full, "utf8");
      } catch { continue; }
      const lines = text.split(/\r?\n/);
      const want = new Set<number>();
      for (const h of hot) {
        if (h >= 1 && h <= lines.length) want.add(h);
        const prev = h - 1;
        if (prev >= 1 && !hot.includes(prev) && (lines[prev - 1] ?? "").trim().length > 3) want.add(prev);
      }
      const ns = [...want].sort((a, b) => a - b).slice(0, 8);
      snippets.push({ file, lines: ns.map((n) => ({ n, text: lines[n - 1].slice(0, 220), hot: hot.includes(n) })) });
    }
    if (snippets.length) out[i] = snippets;
  }
  return out;
}

function errorFor(code: number, stderr: string): ScanError {
  const msg = stderr.split("\n").map((l) => l.trim()).filter(Boolean).find((l) => l.startsWith("error:"))?.replace(/^error:\s*/, "") ?? "";
  if (code === 3) {
    if (/multiple skills/i.test(msg)) return { kind: "usage", error: "That repository holds several skills. Paste the link to one skill's folder." };
    if (/no skill/i.test(msg)) return { kind: "usage", error: "There's no SKILL.md at that link, so it isn't a skill." };
    return { kind: "usage", error: msg ? `That link didn't work: ${msg}` : "That link didn't work." };
  }
  if (code === 4) {
    if (/\b(403|429)\b|rate.?limit/i.test(msg)) return { kind: "fetch", error: "GitHub is limiting requests right now. Try again in a minute." };
    if (/not found|404/i.test(msg)) return { kind: "fetch", error: "GitHub couldn't find that. Check the link, and note that only public repositories work here." };
    if (/more than \d+ (files|directories)/i.test(msg)) return { kind: "limit", error: "That skill has more than 5,000 files. skillsniff stops there, so one scan can't run forever." };
    if (/download limit|unpacks to more than/i.test(msg)) return { kind: "limit", error: "That repository is over 512 MB, too big to download here. Paste the link to the skill's own folder instead." };
    if (/ratio/i.test(msg)) return { kind: "limit", error: "That download unpacks to far more than its size, which is how zip bombs work, so skillsniff stopped." };
    if (/time|timed out/i.test(msg)) return { kind: "fetch", error: "GitHub took too long to send that repository. Try again in a minute." };
    return { kind: "fetch", error: "We couldn't download that skill from GitHub." };
  }
  if (code === TIMED_OUT) return { kind: "limit", error: "That scan took longer than 4 minutes, so we stopped it. Paste the link to the skill's own folder, or scan it with the CLI." };
  return { kind: "internal", error: "Something went wrong on our side. Please try again." };
}

async function finish(res: RunOut, workdir: string, source: ScanResult["source"]): Promise<ScanResult | ScanError> {
  if (res.code > 2) return errorFor(res.code, res.stderr);
  let report: Report;
  try { report = JSON.parse(res.stdout) as Report; } catch { return { kind: "internal", error: "The scanner returned something we couldn't read." }; }
  const keptLine = res.stderr.split("\n").map((l) => l.trim()).filter((l) => l.startsWith("Kept the scanned files at ")).pop();
  const kept = keptLine?.slice("Kept the scanned files at ".length);
  let files: string[] = [];
  let snippets: Record<number, Snippet[]> = {};
  let meta: { name: string | null; description: string | null } = { name: null, description: null };
  if (kept) {
    try {
      [files, snippets, meta] = await Promise.all([listFiles(kept), readSnippets(kept, report), readDescription(kept)]);
    } finally {
      await fs.rm(kept, { recursive: true, force: true }).catch(() => {});
    }
  }
  await fs.rm(workdir, { recursive: true, force: true }).catch(() => {});
  const pinnedUrl = report.target.source.startsWith("https://github.com/") ? report.target.source : source.url;
  return {
    report,
    source: { ...source, pinnedUrl },
    skill: { name: meta.name || source.path?.split("/").pop() || source.repo || "skill", description: meta.description },
    files,
    snippets,
    scannedAt: new Date().toISOString(),
  };
}

async function scanOne(g: GithubSource, input: string, timeoutMs = SCAN_MS): Promise<ScanResult | ScanError> {
  const workdir = await fs.mkdtemp(path.join(os.tmpdir(), "ss-web-"));
  const arg = engineArg(g);
  const res = await run(["scan", arg, "--json", "--keep"], workdir, timeoutMs);
  const display = `${g.owner}/${g.repo}${g.path ? " · " + g.path.split("/").pop() : ""}`;
  const url = `https://github.com/${g.owner}/${g.repo}${g.ref || g.path ? `/tree/${g.ref ?? "HEAD"}${g.path ? "/" + g.path : ""}` : ""}`;
  return finish(res, workdir, { input, display, owner: g.owner, repo: g.repo, path: g.path, url });
}

/* ---------- whole-repository links ---------- */

/** Folders that hold test data, not skills anyone installs. Only checked below the pasted path. */
const NOT_SKILLS = /^(tests?|__tests__|fixtures?|__fixtures__|testdata|test-data|node_modules|vendor)$/i;
const MAX_SKILLS = 30;
const PARALLEL = 6;
/** Repositories bigger than this (in KB, as GitHub reports) download a few at a time, to keep memory in check. */
const BIG_REPO_KB = 60_000;
/** Stop starting new scans after this long, so the reply lands inside the 300 s request limit. */
const BUDGET_MS = 180_000;

async function githubApi<T>(route: string): Promise<T | null> {
  const token = process.env.GITHUB_TOKEN;
  try {
    const res = await fetch(`https://api.github.com${route}`, {
      headers: { Accept: "application/vnd.github+json", "User-Agent": "skillsniff-web", ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      signal: AbortSignal.timeout(10_000),
      cache: "no-store",
    });
    return res.ok ? ((await res.json()) as T) : null;
  } catch {
    return null;
  }
}

/**
 * Find every SKILL.md folder under the pasted path at one exact commit. Returns null
 * when GitHub can't tell us, so the caller falls back to a plain scan.
 */
async function discover(g: GithubSource): Promise<{ commit: string; folders: string[] } | null> {
  const ref = g.ref ?? "HEAD";
  const c = await githubApi<{ sha: string; commit: { tree: { sha: string } } }>(`/repos/${g.owner}/${g.repo}/commits/${ref}`);
  if (!c?.sha) return null;
  const t = await githubApi<{ truncated: boolean; tree: { path: string; type: string }[] }>(`/repos/${g.owner}/${g.repo}/git/trees/${c.commit.tree.sha}?recursive=1`);
  if (!t || t.truncated) return null;
  const prefix = g.path ?? "";
  const folders: string[] = [];
  for (const e of t.tree) {
    if (e.type !== "blob" || !/(^|\/)SKILL\.md$/.test(e.path)) continue;
    const dir = e.path.replace(/\/?SKILL\.md$/, "");
    if (prefix && dir !== prefix && !dir.startsWith(prefix + "/")) continue;
    const below = prefix ? dir.slice(prefix.length).replace(/^\//, "") : dir;
    if (below.split("/").some((s) => NOT_SKILLS.test(s))) continue;
    folders.push(dir);
  }
  return { commit: c.sha, folders };
}

/** The copy a person would most likely install: skills/<name> first, then Claude Code's, then the shortest. */
function rank(p: string): number {
  if (/^(skills\/)?[^/.][^/]*$/.test(p)) return 0;
  if (p.startsWith(".claude/skills/")) return 1;
  if (!p.startsWith(".")) return 2;
  return 3;
}

function pickCopy(paths: string[]): string {
  return [...paths].sort((a, b) => rank(a) - rank(b) || a.length - b.length || a.localeCompare(b))[0];
}

async function pool<T, R>(items: T[], n: number, fn: (t: T) => Promise<R>): Promise<R[]> {
  const out: R[] = new Array(items.length);
  let i = 0;
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, async () => {
    while (i < items.length) { const k = i++; out[k] = await fn(items[k]); }
  }));
  return out;
}

const ORDER: Record<string, number> = { BLOCK: 0, CAUTION: 1, PASS: 2 };

export async function scanGithub(input: string, pathOf?: (r: ScanResult) => string | null): Promise<ScanResult | RepoScan | ScanError> {
  // GitHub names never contain a dot, so a first part like gitlab.com is another site.
  const host = input.trim().replace(/^https?:\/\//i, "").replace(/^www\./i, "").split("/")[0];
  if (host.includes(".") && host.toLowerCase() !== "github.com") return { kind: "usage", error: "Only public GitHub links work here. For skills on other sites, download the skill and upload it as a .zip, or scan its folder with the CLI." };
  const g = parseGithub(input);
  if (!g) return { kind: "usage", error: "Paste a link to a skill on GitHub, like github.com/owner/repo/tree/main/skills/name." };
  const found = await discover(g);
  const prefix = g.path ?? "";
  // GitHub didn't answer, nothing found, or the link already points at one skill: scan it as pasted.
  if (!found || found.folders.length === 0 || found.folders.includes(prefix)) {
    return scanOne(found ? { ...g, ref: found.commit } : g, input);
  }
  const pinned = { ...g, ref: found.commit };

  // Group copies of the same skill (one per agent folder) by folder name.
  const groups = new Map<string, string[]>();
  for (const f of found.folders) {
    const name = (f.split("/").pop() || g.repo).toLowerCase();
    groups.set(name, [...(groups.get(name) ?? []), f]);
  }

  if (groups.size === 1) {
    const copies = [...groups.values()][0];
    const scanned = pickCopy(copies);
    const r = await scanOne({ ...pinned, path: scanned }, input);
    if (isError(r)) return r;
    return copies.length > 1 ? { ...r, repo: { copies: copies.sort(), scanned } } : r;
  }

  const picks = [...groups.values()].map((copies) => ({ path: pickCopy(copies), copies: copies.length })).sort((a, b) => a.path.localeCompare(b.path));
  const start = Date.now();
  const repoInfo = await githubApi<{ size: number }>(`/repos/${g.owner}/${g.repo}`);
  const parallel = (repoInfo?.size ?? 0) > BIG_REPO_KB ? 2 : PARALLEL;
  const results = await pool(picks.slice(0, MAX_SKILLS), parallel, (p) => (Date.now() - start > BUDGET_MS ? Promise.resolve(null) : scanOne({ ...pinned, path: p.path }, input, Math.max(5_000, 280_000 - (Date.now() - start)))));
  const skills: RepoSkill[] = [];
  const notScanned: string[] = picks.slice(MAX_SKILLS).map((p) => p.path);
  results.forEach((r, k) => {
    const p = picks[k];
    if (!r) notScanned.push(p.path);
    else skills.push(isError(r) ? { ...p, error: r.error } : { ...p, result: r, link: pathOf?.(r) ?? null });
  });
  skills.sort((a, b) => (ORDER[a.result?.report.verdict ?? "PASS"] ?? 3) - (ORDER[b.result?.report.verdict ?? "PASS"] ?? 3) || (a.error ? 1 : 0) - (b.error ? 1 : 0) || a.path.localeCompare(b.path));
  const ok = skills.filter((s) => s.result);
  if (!ok.length) return { kind: "fetch", error: skills[0]?.error ?? "We couldn't scan the skills in that repository." };
  const verdict = ok.map((s) => s.result!.report.verdict).sort((a, b) => ORDER[a] - ORDER[b])[0];
  return {
    kind: "repo",
    source: {
      input,
      display: `${g.owner}/${g.repo}${prefix ? " · " + prefix.split("/").pop() : ""}`,
      owner: g.owner,
      repo: g.repo,
      path: g.path,
      url: `https://github.com/${g.owner}/${g.repo}/tree/${found.commit}${prefix ? "/" + prefix : ""}`,
    },
    commit: found.commit,
    verdict,
    skills,
    notScanned,
    scannedAt: new Date().toISOString(),
  };
}

export async function scanZip(name: string, data: Buffer): Promise<ScanResult | ScanError> {
  if (data.length > 10 * 1024 * 1024) return { kind: "limit", error: "That file is over 10 MB. Use the CLI for large skills." };
  const workdir = await fs.mkdtemp(path.join(os.tmpdir(), "ss-web-"));
  const safe = name.replace(/[^A-Za-z0-9._-]/g, "_").slice(0, 80) || "skill.zip";
  const file = path.join(workdir, safe.toLowerCase().endsWith(".zip") ? safe : safe + ".zip");
  await fs.writeFile(file, data);
  const res = await run(["scan", file, "--json", "--keep", "--offline"], workdir);
  return finish(res, workdir, { input: safe, display: safe });
}

export function isError(r: ScanResult | RepoScan | ScanError): r is ScanError {
  return (r as ScanError).error !== undefined;
}
