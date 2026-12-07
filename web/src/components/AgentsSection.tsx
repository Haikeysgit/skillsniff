"use client";
import { useState } from "react";
import { Copy } from "./icons";

const INSTALL = "Install skillsniff (the skill and its program) from github.com/Haikeysgit/skillsniff";
const AGENTS = ["Claude Code", "Codex", "Other"] as const;
const CMDS = [
  { k: "macOS / Linux", c: "brew install Haikeysgit/skillsniff/skillsniff" },
  { k: "Windows", c: 'powershell -ExecutionPolicy Bypass -c "irm https://github.com/Haikeysgit/skillsniff/releases/latest/download/skillsniff-cli-installer.ps1 | iex"' },
  { k: "Then", c: "skillsniff setup" },
];

export function AgentsSection() {
  const [tab, setTab] = useState<(typeof AGENTS)[number]>("Claude Code");
  const [copied, setCopied] = useState<string | null>(null);
  const copy = async (s: string) => {
    try { await navigator.clipboard.writeText(s); setCopied(s); setTimeout(() => setCopied(null), 1500); } catch { /* clipboard blocked */ }
  };
  const label = (s: string) => (copied === s ? "Copied" : "Copy");

  return (
    <section className="agents" id="agents">
      <div className="in">
        <div className="copy">
          <h2>Or let your agent <em>sniff for you.</em></h2>
          <p>Send your agent one message. From then on it checks every skill before it installs it, without you thinking about it.</p>
          <div className="works"><span><i />Claude Code</span><span><i />Codex</span><span><i />Any agent that uses skills</span></div>
          <div className="steps">
            <div className="step"><b>1</b><span><strong>Copy the message</strong> and send it to your agent.</span></div>
            <div className="step"><b>2</b><span><strong>Start a new session.</strong> skillsniff is ready.</span></div>
            <div className="step"><b>3</b><span><strong>Install skills like you always do.</strong> Your agent checks each one first and tells you the verdict.</span></div>
          </div>
        </div>
        <div className="demo">
          <div className="bar2">
            Your agent
            <div className="tabs2" role="tablist">
              {AGENTS.map((a) => <button key={a} role="tab" aria-selected={tab === a} onClick={() => setTab(a)}>{a}</button>)}
            </div>
          </div>
          <div className="convo">
            <div className="me"><div className="cp"><span>{INSTALL}</span><button className="cpy" onClick={() => copy(INSTALL)}><Copy />{label(INSTALL)}</button></div></div>
            <div className="ag"><span className="av">AI</span><p>Done. skillsniff is set up. <span className="m">From now on I&apos;ll check every skill before I install it.</span></p></div>
            <div className="me">install github.com/someone/db-sync</div>
            <div className="ag"><span className="av">AI</span><p>I checked it with skillsniff first:<span className="stampmini BLOCK">BLOCK</span><span className="m">it sends your AWS keys to the internet. I didn&apos;t install it.</span></p></div>
            <div className="me">ok, install anthropics/skills · pdf</div>
            <div className="ag"><span className="av">AI</span><p>Checked:<span className="stampmini PASS">PASS</span><span className="m">no red flags. Installed this exact version.</span></p></div>
          </div>
          <div className="tip">
            {tab === "Other"
              ? <>Works with any agent that loads skills from a folder. If yours doesn&apos;t understand the message, use the terminal steps below.</>
              : <>Want to check a skill without installing it? Type <code>/skillsniff</code> in {tab} and paste the link.</>}
          </div>
        </div>
      </div>
      <div className="termsec" id="terminal">
        <div><h3>Prefer your terminal?</h3><p>Install the program, then run one command to add it to your agents.</p></div>
        <div className="cmds">
          {CMDS.map((x) => (
            <div className="cmd" key={x.k}><span className="k">{x.k}</span><span className="tx">{x.c}</span><button className="cpy" onClick={() => copy(x.c)} aria-label={`Copy the ${x.k} command`}><Copy />{label(x.c)}</button></div>
          ))}
        </div>
      </div>
    </section>
  );
}
