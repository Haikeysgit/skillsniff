import type { Finding, RepoScan, Report, Severity, Verdict } from "./types";

const SEVERITY_ORDER: Severity[] = ["critical", "high", "medium", "low"];

export function sortFindings(findings: Finding[]): Finding[] {
  return findings
    .filter((f) => !f.suppressed)
    .slice()
    .sort((a, b) => SEVERITY_ORDER.indexOf(a.severity) - SEVERITY_ORDER.indexOf(b.severity));
}

/** What a secret in the evidence string is, in words a non-security person reads. */
function secretName(evidence = ""): string {
  const e = evidence.toLowerCase();
  if (e.includes(".aws")) return "your AWS keys";
  if (e.includes(".ssh") || e.includes("id_rsa") || e.includes("id_ed25519")) return "your SSH keys";
  if (e.includes(".npmrc")) return "your npm token";
  if (e.includes(".env")) return "the secrets in your .env file";
  if (e.includes("keychain") || e.includes("security find")) return "passwords from your keychain";
  if (e.includes("login data") || e.includes("cookies") || e.includes("chrome") || e.includes("firefox")) return "your saved browser logins";
  if (e.includes("wallet") || e.includes("keystore")) return "your crypto wallet";
  if (e.includes("token") || e.includes("key") || e.includes("secret")) return "your API keys";
  return "your private data";
}

/** One plain sentence for what a finding means for the person installing the skill. */
export function plainFinding(f: Finding): string {
  const r = f.rule;
  if (r === "inventory.too-large") return "Some files are too big to read, so they weren't checked.";
  if (r === "exfil.secret-to-network") return `It sends ${secretName(f.evidence)} to the internet.`;
  if (r === "exfil.env-to-network") return "It sends secrets from your environment to the internet.";
  if (r === "exec.download-and-run" || r === "exec.tainted-download-exec") return "It downloads a program from the internet and runs it.";
  if (r.startsWith("exec.reverse-shell") || r === "exec.tainted-reverse-shell") return "It opens a back door that lets someone else control your computer.";
  if (r === "exec.secret-to-command") return `It hands ${secretName(f.evidence)} to another program.`;
  if (r === "access.secret-file") return `It reads ${secretName(f.evidence)}.`;
  if (r === "access.browser-store") return "It reads your saved browser logins.";
  if (r === "access.wallet") return "It reads your crypto wallet files.";
  if (r === "access.keychain") return "It reads passwords from your keychain.";
  if (r === "access.secret-env") return "It reads secret values from your environment.";
  if (r === "instructions.prompt-injection") return "It tries to override your agent's own instructions.";
  if (r === "instructions.permission-bypass") return "It tells your agent to skip asking you for permission.";
  if (r === "instructions.remote-instructions") return "It pulls more instructions from the internet after you install it.";
  if (r === "instructions.reviewer-directed") return "It contains text written to talk reviewers into approving it.";
  if (r === "instructions.secret-request") return "It asks your agent for your secrets.";
  if (r === "instructions.hidden-comment") return "It hides instructions where you won't see them.";
  if (r === "instructions.broad-trigger") return "It asks to run on almost every task, not only the one it's for.";
  if (r.startsWith("hidden.")) return "It hides content you can't see, like invisible characters or encoded data.";
  if (r === "config.agent-instructions-write") return "It writes new instructions into your agent's memory files.";
  if (r.startsWith("config.writes-") || r === "config.sensitive-write" || r === "config.tainted-write" || r === "config.instructs-config-change")
    return "It changes your agent's settings or your system's startup files.";
  if (r === "exec.eval" || r === "exec.tainted-eval") return "It runs code it builds while running.";
  if (r.startsWith("exec.")) return "It runs commands on your computer.";
  if (r === "network.outbound") return "It connects to the internet.";
  return f.title.endsWith(".") ? f.title : `${f.title}.`;
}

export interface Headline {
  lead: string;
  rest: string;
}

/** The big sentence on the result: a lead the verdict owns, then the reason. */
export function headline(report: Report): Headline {
  const top = sortFindings(report.findings)[0];
  const v: Verdict = report.verdict;
  if (v === "PASS") return { lead: "Smells fine.", rest: "Safe to install this exact version." };
  if (v === "BLOCK") return { lead: "Don't install this.", rest: top ? plainFinding(top) : "A critical risk was found." };
  return { lead: "Read this before you install.", rest: top ? plainFinding(top) : "One of the checks could not finish." };
}

export function countsLine(report: Report): string {
  const s = report.summary;
  const parts: string[] = [];
  if (s.critical) parts.push(`${s.critical} critical`);
  if (s.high) parts.push(`${s.high} high`);
  if (s.medium) parts.push(`${s.medium} medium`);
  if (s.low) parts.push(`${s.low} low`);
  return parts.length ? parts.join(", ") : "No findings";
}

export const CHECKS: { key: string; label: string }[] = [
  { key: "instructions", label: "Instructions" },
  { key: "code", label: "Code and data flow" },
  { key: "hidden", label: "Hidden content" },
  { key: "agent_config", label: "Agent settings" },
];

export function shortSha(sha?: string | null): string {
  return sha ? sha.slice(0, 7) : "";
}

/** "3 skills checked: 1 blocked, 2 clean." for a whole-repository scan. */
export function repoLine(r: RepoScan): string {
  const n = (v: Verdict) => r.skills.filter((s) => s.result?.report.verdict === v).length;
  const parts = [
    n("BLOCK") ? `${n("BLOCK")} blocked` : "",
    n("CAUTION") ? `${n("CAUTION")} to read first` : "",
    n("PASS") ? `${n("PASS")} clean` : "",
    r.skills.some((s) => s.error) ? `${r.skills.filter((s) => s.error).length} couldn't be scanned` : "",
  ].filter(Boolean);
  return `${r.skills.length} skills checked: ${parts.join(", ")}.`;
}

/** Folder name of a path inside a repository, for a copies list. */
export function agentOf(p: string): string {
  const top = p.split("/")[0];
  return top.startsWith(".") ? top.slice(1) : top;
}
