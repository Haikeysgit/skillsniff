import "server-only";
import { spawn } from "node:child_process";
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import type { Report, ScanError, ScanResult, Snippet } from "./types";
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

function run(args: string[], cwd: string, timeoutMs = 45_000): Promise<RunOut> {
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
    const timer = setTimeout(() => child.kill("SIGKILL"), timeoutMs);
    child.on("close", (code: number | null) => { clearTimeout(timer); resolve({ code: code ?? 5, stdout, stderr }); });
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
      const line = fm.match(new RegExp(`^${k}:\\s*(.+)$`, "m"));
      if (!line) return null;
      return line[1].trim().replace(/^["']|["']$/g, "").slice(0, 400) || null;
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
    if (/403|429|rate/i.test(msg)) return { kind: "fetch", error: "GitHub is limiting requests right now. Try again in a minute." };
    if (/not found|404/i.test(msg)) return { kind: "fetch", error: "GitHub couldn't find that. Check the link, and note that only public repositories work here." };
    if (/limit|too large|too many/i.test(msg)) return { kind: "fetch", error: "That skill is too large to scan here. Use the CLI for big repositories." };
    return { kind: "fetch", error: "We couldn't download that skill from GitHub." };
  }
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

export async function scanGithub(input: string): Promise<ScanResult | ScanError> {
  const g = parseGithub(input);
  if (!g) return { kind: "usage", error: "Paste a link to a skill on GitHub, like github.com/owner/repo/tree/main/skills/name." };
  const workdir = await fs.mkdtemp(path.join(os.tmpdir(), "ss-web-"));
  const arg = engineArg(g);
  const res = await run(["scan", arg, "--json", "--keep"], workdir);
  const display = `${g.owner}/${g.repo}${g.path ? " · " + g.path.split("/").pop() : ""}`;
  const url = `https://github.com/${g.owner}/${g.repo}${g.ref || g.path ? `/tree/${g.ref ?? "HEAD"}${g.path ? "/" + g.path : ""}` : ""}`;
  return finish(res, workdir, { input, display, owner: g.owner, repo: g.repo, path: g.path, url });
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

export function isError(r: ScanResult | ScanError): r is ScanError {
  return (r as ScanError).error !== undefined;
}
