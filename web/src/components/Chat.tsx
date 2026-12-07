"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import type { ScanError, ScanResult } from "@/lib/types";
import { Sniffing } from "./Sniffing";
import { Result } from "./Result";
import { AgentsSection } from "./AgentsSection";
import { Arrow, Link as LinkIc, Lock, Plus, Up } from "./icons";
import { REPO } from "./Shell";

type Entry = {
  id: number;
  input: string;
  display: string;
  phase: "sniff" | "done" | "error";
  result: ScanResult | null;
  error?: string;
  link: string | null;
};

export const EXAMPLES = [
  { label: "Try a clean one", name: "anthropics/skills · pdf", src: "github.com/anthropics/skills/tree/main/skills/pdf", dot: "var(--pass)", v: "PASS" },
  { label: "Try a bad one", name: "demo · exfil-aws", src: "github.com/Haikeysgit/skillsniff/tree/main/tests/fixtures/malicious/exfil-aws", dot: "var(--block)", v: "BLOCK" },
  { label: "", name: "obra/superpowers · brainstorming", src: "github.com/obra/superpowers/tree/main/skills/brainstorming", dot: "var(--caution)", v: "CAUTION" },
];

function displayOf(input: string) {
  const s = input.replace(/^https?:\/\//, "").replace(/^github\.com\//, "").replace(/\/tree\/[^/]+/, "").replace(/\/$/, "");
  const parts = s.split("/");
  return parts.length > 2 ? `${parts[0]}/${parts[1]} · ${parts[parts.length - 1]}` : s;
}

export function Chat({ initial }: { initial?: { input: string; result: ScanResult; link: string | null } }) {
  const [entries, setEntries] = useState<Entry[]>(() => (initial ? [{ id: 0, input: initial.input, display: initial.result.source.display, phase: "done", result: initial.result, link: initial.link }] : []));
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const nextId = useRef(1);

  const toast = useCallback((s: string) => { setToastMsg(s); setTimeout(() => setToastMsg(null), 1800); }, []);

  useEffect(() => { if (entries.length) endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" }); }, [entries]);

  const update = (id: number, patch: Partial<Entry>) => setEntries((es) => es.map((e) => (e.id === id ? { ...e, ...patch } : e)));

  async function run(input: string, file?: File) {
    if (busy) return;
    const id = nextId.current++;
    const display = file ? file.name : displayOf(input);
    setEntries((es) => [...es, { id, input, display, phase: "sniff", result: null, link: null }]);
    setText("");
    setBusy(true);
    try {
      const res = file
        ? await fetch("/api/scan", { method: "POST", body: (() => { const f = new FormData(); f.append("file", file); return f; })() })
        : await fetch(`/api/scan?src=${encodeURIComponent(input)}`);
      const data = (await res.json()) as (ScanResult & { link: string | null }) | ScanError;
      if (!res.ok || "error" in data) update(id, { phase: "error", error: (data as ScanError).error ?? "Something went wrong." });
      else update(id, { result: data, link: data.link });
    } catch {
      update(id, { phase: "error", error: "Couldn't reach the scanner. Check your connection and try again." });
    } finally {
      setBusy(false);
    }
  }

  const done = (id: number, link: string | null) => {
    update(id, { phase: "done" });
    if (link) window.history.replaceState(null, "", link);
  };

  const submit = () => { const t = text.trim(); if (t) run(t); };
  const last = entries[entries.length - 1];
  const empty = entries.length === 0;

  const composer = (docked: boolean) => (
    <form className={`composer ${docked ? "docked" : ""}`} onSubmit={(e) => { e.preventDefault(); submit(); }}>
      <label className="sr" htmlFor={docked ? "src2" : "src"}>Link to a skill on GitHub</label>
      <textarea
        id={docked ? "src2" : "src"}
        rows={1}
        value={text}
        autoFocus={!docked}
        placeholder={docked ? (busy ? "Sniffing… paste another link while you wait" : "Paste another skill") : "Paste a GitHub link to a skill"}
        onChange={(e) => setText(e.target.value)}
        onKeyDown={(e) => { if (e.key === "Enter" && !e.shiftKey) { e.preventDefault(); submit(); } }}
        spellCheck={false}
        autoComplete="off"
      />
      <div className="bar">
        <button type="button" className="tool" onClick={() => fileRef.current?.click()}><Plus />{docked ? ".zip" : "Upload .zip"}</button>
        {!docked ? <span className="tool" aria-hidden><LinkIc />owner/repo/path works too</span> : null}
        <button className="send" type="submit" disabled={!text.trim() || busy} aria-label="Scan this skill"><Up on={!!text.trim() && !busy} /></button>
      </div>
      <input ref={fileRef} type="file" accept=".zip,application/zip" hidden onChange={(e) => { const f = e.target.files?.[0]; if (f) run(f.name, f); e.target.value = ""; }} />
    </form>
  );

  return (
    <>
      <div className="topline">
        <div className="crumb"><b>skillsniff</b><span>{last ? last.display : "New scan"}</span></div>
        <span className="pill"><Lock />Public GitHub skills · nothing is ever run</span>
      </div>

      {empty ? (
        <>
          <section className="hero">
            <h1>What are you about to <em>install?</em></h1>
            <p className="lede">Paste a skill. I&apos;ll sniff every file before your agent trusts it.</p>
            {composer(false)}
            <div className="chips">
              {EXAMPLES.slice(0, 2).map((x) => (
                <button key={x.src} className="chip" onClick={() => run(x.src)}><span className="dot" style={{ background: x.dot }} />{x.label} <b>{x.name}</b></button>
              ))}
              <a className="chip" href="#agents">Use it inside your agent <Arrow /></a>
            </div>
            <div className="ticker">
              <span>Examples</span>
              {EXAMPLES.map((x) => (
                <button key={x.src} onClick={() => run(x.src)} style={{ display: "flex", gap: 8, alignItems: "center" }}><b>{x.name}</b><span className={`v ${x.v}`}>{x.v}</span></button>
              ))}
            </div>
          </section>
          <AgentsSection />
          <footer className="foot">
            <span>skillsniff reads public GitHub skills on our server to check them. Nothing in a skill is ever run. For private skills, use the CLI.</span>
            <span><a href={REPO} target="_blank" rel="noreferrer">GitHub</a> · MIT / Apache-2.0</span>
          </footer>
        </>
      ) : (
        <>
          <div className="thread">
            <div className="col">
              {entries.map((e) => (
                <div key={e.id} style={{ marginBottom: 40 }}>
                  <div className="you"><div className="b"><div className="repo"><div className="ava">{e.display.replace(/[^A-Za-z0-9]/g, "").slice(0, 2)}</div><div style={{ minWidth: 0 }}><div className="n">{e.display}</div><div className="p">{e.input}</div></div></div></div></div>
                  {e.phase === "sniff" ? <Sniffing result={e.result} display={e.display} onDone={() => done(e.id, e.link)} /> : null}
                  {e.phase === "done" && e.result ? <Result r={e.result} link={e.link} toast={toast} /> : null}
                  {e.phase === "error" ? (
                    <div className="bot"><div className="who" /><div className="errorbox"><p>{e.error}</p><p>Links that work: github.com/owner/repo/tree/main/path-to-skill, owner/repo/path, or a .zip of the skill folder.</p></div></div>
                  ) : null}
                </div>
              ))}
              <div ref={endRef} />
            </div>
          </div>
          <div className="dock">{composer(true)}</div>
        </>
      )}
      {toastMsg ? <div className="toast" role="status">{toastMsg}</div> : null}
    </>
  );
}
