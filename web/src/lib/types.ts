export type Verdict = "PASS" | "CAUTION" | "BLOCK";
export type Severity = "critical" | "high" | "medium" | "low";

export interface Location {
  file: string;
  line?: number;
}

export interface Finding {
  rule: string;
  severity: Severity;
  title: string;
  locations: Location[];
  evidence?: string;
  explain?: string;
  advice?: string;
  suppressed?: boolean;
}

/** The JSON report printed by `skillsniff scan --json`. */
export interface Report {
  schema_version: string;
  tool: { name: string; version: string; rules: string };
  target: { source: string; type: string; commit: string | null; tree_sha256: string };
  verdict: Verdict;
  summary: { critical: number; high: number; medium: number; low: number };
  findings: Finding[];
  coverage: Record<string, string>;
}

export interface SnippetLine {
  n: number;
  text: string;
  hot: boolean;
}

export interface Snippet {
  file: string;
  lines: SnippetLine[];
}

export interface ScanResult {
  report: Report;
  /** Where the skill came from, as the user can open it. */
  source: { input: string; display: string; owner?: string; repo?: string; path?: string; url?: string; pinnedUrl?: string };
  skill: { name: string; description: string | null };
  files: string[];
  /** Code around the locations of each shown finding, keyed by finding index. */
  snippets: Record<number, Snippet[]>;
  scannedAt: string;
  /** Set when a repository link led to one skill that ships in several places (one copy per agent). */
  repo?: { copies: string[]; scanned: string };
}

export interface RepoSkill {
  /** Folder of the copy that was scanned, relative to the repository root. */
  path: string;
  /** How many folders in the repository hold this skill. */
  copies: number;
  result?: ScanResult;
  link?: string | null;
  error?: string;
}

/** Every skill found under a repository link, each scanned on its own. */
export interface RepoScan {
  kind: "repo";
  source: { input: string; display: string; owner: string; repo: string; path?: string; url: string };
  commit: string;
  /** Worst verdict across the skills that were scanned. */
  verdict: Verdict | null;
  skills: RepoSkill[];
  /** Skills found but not scanned because of the per-request cap. */
  notScanned: string[];
  scannedAt: string;
}

export type AnyResult = ScanResult | RepoScan;

export function isRepo(r: unknown): r is RepoScan {
  return !!r && (r as RepoScan).kind === "repo";
}

export interface ScanError {
  error: string;
  /** usage: the link is not something we can scan; fetch: GitHub refused or the skill was not found; internal: our fault. */
  kind: "usage" | "fetch" | "internal" | "limit";
}
