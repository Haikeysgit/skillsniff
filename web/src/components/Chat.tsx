"use client";
import { useCallback, useEffect, useRef, useState } from "react";
import { isRepo, type AnyResult, type ScanError, type ScanResult } from "@/lib/types";
import { Sniffing } from "./Sniffing";
import { Result } from "./Result";
import { RepoResult } from "./RepoResult";
import { AgentsSection } from "./AgentsSection";
import { Link as LinkIc, Lock, Mark, Plus, Up } from "./icons";
import { REPO } from "./Shell";
import { find, onNavigate, remember, setActive } from "@/lib/session";

type Entry = {
  id: number;
  input: string;
  display: string;
  phase: "sniff" | "done" | "error";
  result: AnyResult | null;
  error?: string;
  link: string | null;
};

/** The sniffing replay shows one skill's files: for a repository, the worst one. */
function replayOf(r: AnyResult | null): ScanResult | null {
  if (!r || !isRepo(r)) return r;
  return r.skills.find((s) => s.result)?.result ?? null;
}

function displayOf(input: string) {
  const s = input.replace(/^https?:\/\//, "").replace(/^github\.com\//, "").replace(/\/tree\/[^/]+/, "").replace(/\/$/, "");
  const parts = s.split("/");
  return parts.length > 2 ? `${parts[0]}/${parts[1]} · ${parts[parts.length - 1]}` : s;
}

export function Chat({ initial }: { initial?: { input: string; result: AnyResult; link: string | null } }) {
  const [entries, setEntries] = useState<Entry[]>(() => (initial ? [{ id: 0, input: initial.input, display: initial.result.source.display, phase: "done", result: initial.result, link: initial.link }] : []));
  const [text, setText] = useState("");
  const [busy, setBusy] = useState(false);
  const [toastMsg, setToastMsg] = useState<string | null>(null);
  const fileRef = useRef<HTMLInputElement>(null);
  const endRef = useRef<HTMLDivElement>(null);
  const nextId = useRef(1);
  // A shared result opens at its top; only new scans follow the conversation down.
  const follow = useRef(!initial);

  // The first result on a shared-link page joins this tab's list too.
  useEffect(() => {
    if (initial) setActive(remember(initial.input, initial.result.source.display, initial.result, initial.link));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  // The sidebar asks for a new scan or a past one without loading a page.
  useEffect(() => onNavigate((d) => {
    if (d.kind === "new") {
      setEntries([]);
      setText("");
      setActive(null);
      window.history.replaceState(null, "", d.hash ? `/#${d.hash}` : "/");
      setTimeout(() => {
        const el = d.hash ? document.getElementById(d.hash) : null;
        if (el) el.scrollIntoView({ behavior: "smooth", block: "start" });
        else window.scrollTo({ top: 0 });
      }, 30);
      return;
    }
    const s = find(d.key);
    if (s?.result) {
      follow.current = false;
      setEntries([{ id: nextId.current++, input: s.input, display: s.display, phase: "done", result: s.result, link: s.link }]);
      setActive(s.key);
      window.history.replaceState(null, "", s.link ?? "/");
      window.scrollTo({ top: 0 });
    } else if (s?.link) {
      window.location.href = s.link;
    }
  }), []);

  const toast = useCallback((s: string) => { setToastMsg(s); setTimeout(() => setToastMsg(null), 1800); }, []);

  useEffect(() => { if (entries.length && follow.current) endRef.current?.scrollIntoView({ behavior: "smooth", block: "end" }); }, [entries]);

  const update = (id: number, patch: Partial<Entry>) => setEntries((es) => es.map((e) => (e.id === id ? { ...e, ...patch } : e)));

  async function run(input: string, file?: File) {
    if (busy) return;
    const id = nextId.current++;
    const display = file ? file.name : displayOf(input);
    setEntries((es) => [...es, { id, input, display, phase: "sniff", result: null, link: null }]);
    setText("");
    setBusy(true);
    follow.current = true;
    try {
      const res = file
        ? await fetch("/api/scan", { method: "POST", body: (() => { const f = new FormData(); f.append("file", file); return f; })() })
        : await fetch(`/api/scan?src=${encodeURIComponent(input)}`);
      const data = (await res.json()) as (AnyResult & { link: string | null }) | ScanError;
      if (!res.ok || "error" in data) update(id, { phase: "error", error: (data as ScanError).error ?? "Something went wrong." });
      else {
        update(id, { result: data, link: data.link });
        setActive(remember(input, data.source.display || display, data, data.link));
      }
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
                  {e.phase === "sniff" ? <Sniffing result={replayOf(e.result)} display={e.display} onDone={() => done(e.id, e.link)} /> : null}
                  {e.phase === "done" && e.result ? (isRepo(e.result) ? <RepoResult r={e.result} link={e.link} toast={toast} /> : <Result r={e.result} link={e.link} toast={toast} />) : null}
                  {e.phase === "error" ? (
                    <div className="bot"><div className="who"><Mark /></div><div className="errorbox"><p>{e.error}</p><p>Links that work: github.com/owner/repo/tree/main/path-to-skill, owner/repo/path, or a .zip of the skill folder.</p></div></div>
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
