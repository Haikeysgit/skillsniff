"use client";
import { useEffect, useMemo, useState } from "react";
import type { ScanResult } from "@/lib/types";
import { CHECKS, shortSha, sortFindings } from "@/lib/plain";
import { FileIc, Mark, Ok, Whiff } from "./icons";

function tracePath(seed: number, hot: boolean, W = 400, H = 40): string {
  const pts: string[] = [];
  const N = 70;
  for (let i = 0; i <= N; i++) {
    const t = i / N;
    let y = H / 2 + Math.sin(i * (0.3 + (seed % 5) * 0.03) + seed) * 3;
    if (hot) y = H / 2 + Math.sin(i * 0.5 + seed) * (3 + t * t * 14) + (t > 0.55 ? Math.sin(i * 2.3) * t * 6 : 0);
    pts.push(`${i ? "L" : "M"}${((t * W)).toFixed(1)} ${y.toFixed(1)}`);
  }
  return pts.join(" ");
}

const SHOWN = 6;

/**
 * While the engine works we show only what is true: the checks it runs. Once the
 * report arrives we replay the real files, hot where a finding points, then hand over.
 */
export function Sniffing({ result, display, onDone }: { result: ScanResult | null; display: string; onDone: () => void }) {
  const [tick, setTick] = useState(0);
  useEffect(() => {
    if (result) return;
    const id = setInterval(() => setTick((t) => t + 1), 900);
    return () => clearInterval(id);
  }, [result]);

  const hotFiles = useMemo(() => {
    const s = new Set<string>();
    if (result) for (const f of sortFindings(result.report.findings)) for (const l of f.locations) s.add(l.file);
    return s;
  }, [result]);

  const files = useMemo(() => {
    if (!result) return [];
    const all = result.files.length ? result.files : [...hotFiles];
    const hot = all.filter((f) => hotFiles.has(f));
    const cold = all.filter((f) => !hotFiles.has(f));
    return [...cold.slice(0, Math.max(SHOWN - hot.length, 2)), ...hot].slice(0, SHOWN);
  }, [result, hotFiles]);

  useEffect(() => {
    if (!result) return;
    const id = setTimeout(onDone, 500 + files.length * 220 + (hotFiles.size ? 900 : 300));
    return () => clearTimeout(id);
  }, [result, files.length, hotFiles.size, onDone]);

  const firstHot = files.find((f) => hotFiles.has(f));
  const stage = result ? 4 : Math.min(tick, 3);

  return (
    <div className="bot" aria-live="polite">
      <div className="who"><Mark /></div>
      <div>
        <p className="say">
          Sniffing <b>{display}</b>
          {result?.report.target.commit ? <> at commit <span className="mono">{shortSha(result.report.target.commit)}</span></> : null}.{" "}
          <span className="m">Reading every file, running none of them.</span>
        </p>
        <div className="sniff">
          <div className="sh">
            <div className="t"><span className="live" />Following the scent</div>
            <span className="c">{result ? `${result.files.length} files read` : tick < 2 ? "fetching the exact version" : "reading files"}</span>
          </div>
          {result ? (
            <div className="files">
              {files.map((f, i) => {
                const hot = hotFiles.has(f);
                return (
                  <div className="fr" key={f} style={{ animationDelay: `${i * 0.22}s` }}>
                    <div className="fn"><FileIc />{f}</div>
                    <svg className="trace" viewBox="0 0 400 40" preserveAspectRatio="none" aria-hidden>
                      <defs><linearGradient id={`hg${i}`} x1="0" x2="1"><stop offset="0" stopColor="#8F8CF6" /><stop offset=".55" stopColor="#F2B544" /><stop offset="1" stopColor="#FF5A4E" /></linearGradient></defs>
                      <path d={tracePath(i + 1, hot)} fill="none" stroke={hot ? `url(#hg${i})` : "#5FD39A"} strokeWidth="2.6" vectorEffect="non-scaling-stroke" strokeLinecap="round" style={{ animationDelay: `${i * 0.22}s`, opacity: hot ? 1 : 0.8 }} />
                    </svg>
                    <span className={`st ${hot ? "hot" : "ok"}`}>{hot ? "smells off" : "smells fine"}</span>
                  </div>
                );
              })}
            </div>
          ) : null}
          <div className="checks">
            {CHECKS.map((c, i) => (
              <div key={c.key} className={`ck ${stage > i ? "done" : ""}`}>
                {stage > i ? <Ok /> : stage === i ? <span className="spin" /> : <span className="wait" />}
                {c.label}
              </div>
            ))}
          </div>
        </div>
        {firstHot ? (
          <div className="whiff" style={{ animationDelay: `${files.length * 0.22}s` }}>
            <Whiff style={{ color: "var(--block)" }} />
            <span>Something smells off in <b className="mono">{firstHot}</b>. Following it to see where it goes.</span>
          </div>
        ) : null}
      </div>
    </div>
  );
}
