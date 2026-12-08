"use client";
import { useState } from "react";
import type { Finding, ScanResult, Snippet } from "@/lib/types";
import { CHECKS, agentOf, countsLine, headline, plainFinding, shortSha, sortFindings } from "@/lib/plain";
import { Copy, Mark, Ok } from "./icons";

function initials(s?: string) {
  return (s ?? "sk").replace(/[^A-Za-z0-9]/g, "").slice(0, 2) || "sk";
}

function Code({ snippets, tone }: { snippets: Snippet[]; tone: string }) {
  return (
    <div className="code">
      {snippets.map((s) => (
        <div key={s.file}>
          {snippets.length > 1 ? <div className="file">{s.file}</div> : null}
          {s.lines.map((l) => (
            <div key={l.n} className={`ln ${l.hot ? `hot ${tone}` : ""}`}><i>{l.n}</i><span>{l.text || " "}</span></div>
          ))}
        </div>
      ))}
    </div>
  );
}

function FindingCard({ f, snippets, tone }: { f: Finding; snippets?: Snippet[]; tone: string }) {
  const where = f.locations.slice(0, 3).map((l) => (l.line ? `${l.file}:${l.line}` : l.file)).join(", ");
  return (
    <div className="cd fitem">
      <div className="h"><span><span className={`sev ${f.severity}`}>{f.severity.toUpperCase()}</span>{"  "}<b>{f.title}</b></span><span className="mono">{where}</span></div>
      {snippets?.length ? <Code snippets={snippets} tone={tone} /> : null}
      <div className="fbody">{plainFinding(f)} <span className="mono" style={{ opacity: .7 }}>{f.rule}</span></div>
    </div>
  );
}

export function Result({ r, link, toast, bare = false }: { r: ScanResult; link: string | null; toast: (s: string) => void; bare?: boolean }) {
  const [all, setAll] = useState(false);
  const [help, setHelp] = useState(false);
  const rep = r.report;
  const v = rep.verdict;
  const h = headline(rep);
  const findings = sortFindings(rep.findings);
  const top = findings[0];
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const ran = CHECKS.filter((c) => rep.coverage[c.key] === "ran").length;
  const pinned = r.source.pinnedUrl ?? r.source.url ?? r.source.input;
  const installLine = `Install the skill at ${pinned.replace(/^https:\/\//, "")}`;
  const unpinned = r.source.owner ? `${r.source.owner}/${r.source.repo}${r.source.path ? "/" + r.source.path : ""}` : null;
  const badgeMd = unpinned ? `[![skillsniff](${origin}/badge/${unpinned})](${origin}/r/${unpinned})` : "";

  const copy = async (text: string, msg: string) => {
    try { await navigator.clipboard.writeText(text); toast(msg); } catch { toast("Couldn't copy. Select the text instead."); }
  };

  const body = (
      <div>
        <div className="ticket">
          <div className="ava">{initials(r.source.owner)}</div>
          <div className="info">
            <div className="nm">{r.skill.name}</div>
            <div className="meta">
              {r.source.owner ? <span>by {r.source.owner}</span> : <span>uploaded file</span>}
              {rep.target.commit ? <span>commit <b>{shortSha(rep.target.commit)}</b></span> : <span>tree <b>{shortSha(rep.target.tree_sha256)}</b></span>}
              <span><b>{r.files.length}</b> files read</span>
              <span><b>{ran}/4</b> checks ran</span>
            </div>
          </div>
          <div className={`stamp ${v}`} role="img" aria-label={`Verdict: ${v}`}>
            {v === "BLOCK" ? "BLOCKED" : v}
            <small>{v === "BLOCK" ? "DO NOT INSTALL" : v === "PASS" ? "NO RED FLAGS" : "READ FIRST"}</small>
          </div>
        </div>

        {r.repo ? (
          <p className="copies">
            This repository ships this skill in <b>{r.repo.copies.length} places</b>, one copy per agent ({r.repo.copies.slice(0, 6).map(agentOf).join(", ")}{r.repo.copies.length > 6 ? ", …" : ""}). We checked the one at <span className="mono">{r.repo.scanned}</span>.
          </p>
        ) : null}

        <h2 className="verdict">{h.lead} <span className={v}>{h.rest}</span></h2>
        <p className="subline">{v === "PASS" ? "Every check ran and found no known red flags. No red flags doesn't mean perfect, so only install skills you need." : `${countsLine(rep)}. Nothing in this skill was run.`}</p>

        {v !== "PASS" && top ? (
          <div className="rgrid">
            <div className="cd">
              <div className="claim"><p className="k">What it says it does</p><p className="q">{r.skill.description ? `"${r.skill.description}"` : "It doesn't say."}</p></div>
              <div className="claim"><p className="k">What it actually does</p><p className={`r ${v}`}>{plainFinding(top)}</p></div>
            </div>
            <div className="cd">
              <div className="h"><span className="mono">{top.locations[0]?.file ?? ""}</span><span>{top.title} · {top.severity}</span></div>
              {r.snippets[0]?.length ? <Code snippets={r.snippets[0]} tone={v} /> : <div className="fbody mono">{top.evidence}</div>}
            </div>
          </div>
        ) : null}

        {v !== "BLOCK" ? (
          <div className="next">
            <div className="h"><b>{v === "PASS" ? "Install it" : "Still want it? Install only this exact version"}</b><span>Tell your agent, pinned to the version checked</span></div>
            <div className="cmd"><span className="tx">{installLine}</span><button className="cpy" onClick={() => copy(installLine, "Install message copied")}><Copy />Copy</button></div>
            <div className="row4">
              {CHECKS.map((c) => <div key={c.key}>{rep.coverage[c.key] === "ran" ? <Ok /> : <Ok color="#F2B544" />}{c.label}{rep.coverage[c.key] === "ran" ? "" : " (didn't finish)"}</div>)}
            </div>
          </div>
        ) : null}

        <div className="foll">
          {link ? <button className="chip" onClick={() => copy(origin + link, "Report link copied")}><Copy />Copy report link</button> : null}
          {findings.length > (v === "PASS" ? 0 : 1) ? <button className="chip" onClick={() => setAll((a) => !a)} aria-expanded={all}>{all ? "Hide findings" : `Show all ${findings.length} findings`}</button> : null}
          {v === "BLOCK" ? <a className="chip" href={`https://github.com/search?q=${encodeURIComponent((r.skill.name ?? "") + " SKILL.md")}&type=code`} target="_blank" rel="noreferrer">Find a safer skill for this</a> : null}
          {v === "BLOCK" ? <button className="chip" onClick={() => setHelp((x) => !x)} aria-expanded={help}>I already installed it. What now?</button> : null}
        </div>

        {help ? (
          <div className="advice">
            <b>Do these now:</b>
            <ol>
              <li>Delete the skill folder from your agent (for Claude Code, <span className="mono">~/.claude/skills/{r.skill.name}</span>).</li>
              <li>Rotate any keys it could reach: {top ? plainFinding(top).replace(/^It /, "it ").replace(/\.$/, "") : "the ones in your home folder"}, plus tokens in your shell and .env files.</li>
              <li>Check your agent settings and shell startup files for changes you didn&apos;t make.</li>
            </ol>
          </div>
        ) : null}

        {all ? <div className="allf">{findings.map((f, i) => <FindingCard key={i} f={f} snippets={r.snippets[i]} tone={v === "PASS" ? "CAUTION" : v} />)}</div> : null}

        {v === "PASS" && badgeMd ? (
          <div className="badgeline">
            Did you make this skill? Put this badge on its GitHub page so people can see it checks out
            <span className="bd"><span>skillsniff</span><span className="PASS">PASS</span></span>
            <button className="chip" style={{ height: 32, fontSize: 13 }} onClick={() => copy(badgeMd, "Badge code copied")}><Copy />Copy badge</button>
          </div>
        ) : null}
      </div>
  );
  if (bare) return body;
  return (
    <div className="bot">
      <div className="who"><Mark /></div>
      {body}
    </div>
  );
}
