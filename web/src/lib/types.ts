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
}

export interface ScanError {
  error: string;
  /** usage: the link is not something we can scan; fetch: GitHub refused or the skill was not found; internal: our fault. */
  kind: "usage" | "fetch" | "internal" | "limit";
}
