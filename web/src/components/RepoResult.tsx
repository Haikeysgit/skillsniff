"use client";
import { useState } from "react";
import type { RepoScan, Verdict } from "@/lib/types";
import { repoLine, shortSha } from "@/lib/plain";
import { Result } from "./Result";
import { Copy, Mark } from "./icons";

const LEAD: Record<Verdict, [string, string]> = {
  BLOCK: ["Don't install everything here.", "At least one of these skills puts you at risk."],
  CAUTION: ["Read before you install.", "Some of these skills need a closer look."],
  PASS: ["Smells fine.", "Every skill here is clean at this version."],
};

export function RepoResult({ r, link, toast }: { r: RepoScan; link: string | null; toast: (s: string) => void }) {
  const first = r.skills.find((s) => s.result && s.result.report.verdict !== "PASS");
  const [open, setOpen] = useState<string | null>(first?.path ?? null);
  const v = r.verdict ?? "CAUTION";
  const origin = typeof window !== "undefined" ? window.location.origin : "";
  const copy = async (text: string, msg: string) => {
    try { await navigator.clipboard.writeText(text); toast(msg); } catch { toast("Couldn't copy. Select the text instead."); }
  };

  return (
    <div className="bot">
      <div className="who"><Mark /></div>
      <div>
        <div className="ticket">
          <div className="ava">{r.source.owner.replace(/[^A-Za-z0-9]/g, "").slice(0, 2) || "sk"}</div>
          <div className="info">
            <div className="nm">{r.source.display}</div>
            <div className="meta">
              <span>by {r.source.owner}</span>
              <span>commit <b>{shortSha(r.commit)}</b></span>
              <span><b>{r.skills.length + r.notScanned.length}</b> skills found</span>
            </div>
          </div>
          <div className={`stamp ${v}`} role="img" aria-label={`Verdict: ${v}`}>
            {v === "BLOCK" ? "BLOCKED" : v}
            <small>{v === "BLOCK" ? "NOT ALL SAFE" : v === "PASS" ? "NO RED FLAGS" : "READ FIRST"}</small>
          </div>
        </div>

        <h2 className="verdict">{LEAD[v][0]} <span className={v}>{LEAD[v][1]}</span></h2>
        <p className="subline">{repoLine(r)} Each one was checked on its own. Nothing was run.</p>

        <div className="skl">
          {r.skills.map((s) => {
            const sv = s.result?.report.verdict;
            const name = s.result?.skill.name ?? s.path.split("/").pop();
            const isOpen = open === s.path && !!s.result;
            return (
              <div key={s.path} className={`sk ${isOpen ? "open" : ""}`}>
                <button className="row" onClick={() => s.result && setOpen(isOpen ? null : s.path)} aria-expanded={isOpen} disabled={!s.result}>
                  <span className="n">{name}</span>
                  <span className="p mono">{s.path}{s.copies > 1 ? ` · ${s.copies} copies` : ""}</span>
                  {sv ? <span className={`v ${sv}`}>{sv}</span> : <span className="v ERR">FAILED</span>}
                </button>
                {s.error ? <p className="err">{s.error}</p> : null}
                {isOpen && s.result ? <div className="skbody"><Result r={s.result} link={s.link ?? null} toast={toast} bare /></div> : null}
              </div>
            );
          })}
        </div>

        {r.notScanned.length ? (
          <p className="copies">
            {r.notScanned.length} more {r.notScanned.length === 1 ? "skill wasn't" : "skills weren't"} scanned in this request: {r.notScanned.slice(0, 5).map((p) => p.split("/").pop()).join(", ")}{r.notScanned.length > 5 ? ", …" : ""}. Paste a skill&apos;s folder link to check it.
          </p>
        ) : null}

        <div className="foll">
          {link ? <button className="chip" onClick={() => copy(origin + link, "Report link copied")}><Copy />Copy report link</button> : null}
        </div>
      </div>
    </div>
  );
}
