"use client";
/* eslint-disable @next/next/no-html-link-for-pages */
import { useEffect, useState } from "react";
import { navigate, useActive, useSession, type NavDetail } from "@/lib/session";
import { Agent, Close, Github, Mark, Menu, NewScan, Panel, Term } from "./icons";

export const REPO = "https://github.com/Haikeysgit/skillsniff";

/**
 * A chat-style sidebar: new scan, the two "use it elsewhere" sections, and the
 * scans from this tab. Links are real links, so they still work where no chat
 * is on the page; where one is, the chat handles them without a page load.
 */
export function Shell({ children }: { children: React.ReactNode }) {
  const [wide, setWide] = useState(true);
  const [drawer, setDrawer] = useState(false);
  const scans = useSession();
  const active = useActive();

  useEffect(() => {
    try { if (localStorage.getItem("ss-side") === "0") setWide(false); } catch {}
  }, []);
  useEffect(() => {
    if (!drawer) return;
    const k = (e: KeyboardEvent) => { if (e.key === "Escape") setDrawer(false); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [drawer]);

  const toggle = () => {
    setWide((w) => {
      try { localStorage.setItem("ss-side", w ? "0" : "1"); } catch {}
      return !w;
    });
  };

  const go = (d: NavDetail) => (e: React.MouseEvent) => {
    if (e.metaKey || e.ctrlKey || e.shiftKey || e.button !== 0) return;
    if (navigate(d)) e.preventDefault();
    setDrawer(false);
  };

  const item = (href: string, d: NavDetail, icon: React.ReactNode, label: string, extra = "") => (
    <a href={href} className={`si ${extra}`} onClick={go(d)} title={wide ? undefined : label} aria-label={label}>
      {icon}<span className="lb">{label}</span>
    </a>
  );

  return (
    <div className={`shell ${wide ? "wide" : "narrow"} ${drawer ? "drawer" : ""}`}>
      <header className="mbar">
        <button className="mbtn" onClick={() => setDrawer(true)} aria-label="Open menu" aria-expanded={drawer}><Menu /></button>
        <a href="/" className="mname" onClick={go({ kind: "new" })}><Mark size={30} /> skillsniff</a>
        <a href="/" className="mbtn" onClick={go({ kind: "new" })} aria-label="New scan"><NewScan /></a>
      </header>

      <div className="scrim" onClick={() => setDrawer(false)} aria-hidden />

      <aside className="side" aria-label="Main">
        <div className="stop">
          {/* Collapsed, the logo opens the sidebar (and shows that on hover), like a chat app. */}
          <a
            href="/"
            className="brand"
            onClick={(e) => { if (!wide && window.matchMedia("(min-width: 901px)").matches) { e.preventDefault(); toggle(); } else go({ kind: "new" })(e); }}
            aria-label={wide ? "skillsniff home" : "Open sidebar"}
            title={wide ? undefined : "Open sidebar"}
          >
            <span className="mk"><Mark size={36} /><span className="op" aria-hidden><Panel /></span></span><span className="lb">skillsniff</span>
          </a>
          <button className="pan desk" onClick={toggle} aria-label={wide ? "Close sidebar" : "Open sidebar"} title={wide ? "Close sidebar" : "Open sidebar"}><Panel /></button>
          <button className="pan mob" onClick={() => setDrawer(false)} aria-label="Close menu"><Close /></button>
        </div>

        <nav className="snav">
          {item("/", { kind: "new" }, <NewScan />, "New scan", "strong")}
          {item("/#agents", { kind: "new", hash: "agents" }, <Agent />, "Use it in your agent")}
          {item("/#terminal", { kind: "new", hash: "terminal" }, <Term />, "Use it in your terminal")}
        </nav>

        <div className="hist">
          <p className="hh">This session</p>
          {scans.length ? (
            <ul>
              {scans.map((s) => (
                <li key={s.key}>
                  <a
                    href={s.link ?? "/"}
                    className={`hi ${active === s.key ? "on" : ""}`}
                    onClick={go({ kind: "open", key: s.key })}
                    title={s.input}
                  >
                    <i className={`vd ${s.verdict ?? ""}`} aria-hidden />
                    <span>{s.display}</span>
                    <span className="sr">{s.verdict ?? ""}</span>
                  </a>
                </li>
              ))}
            </ul>
          ) : (
            <p className="hnone">Skills you scan show up here. They stay in this tab only and are gone when you close it.</p>
          )}
        </div>

        <div className="sfoot">
          <a href={REPO} className="si" target="_blank" rel="noreferrer" aria-label="skillsniff on GitHub" title={wide ? undefined : "GitHub"}><Github /><span className="lb">skillsniff on GitHub</span></a>
        </div>
      </aside>

      <main className="main">{children}</main>
    </div>
  );
}
