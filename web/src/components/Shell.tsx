/* eslint-disable @next/next/no-html-link-for-pages */
import { Agent, Chat, Github, Mark, Term } from "./icons";

export const REPO = "https://github.com/Haikeysgit/skillsniff";

/* Plain links on purpose: after a scan the page URL is swapped with
   history.replaceState, so client-side routing to "/" would be a no-op.
   A full load always resets the chat and lands on the right section. */
export function Shell({ children }: { children: React.ReactNode }) {
  return (
    <div className="shell">
      <nav className="rail" aria-label="Main">
        <a href="/" className="mark" aria-label="skillsniff home"><Mark /></a>
        <a href="/" className="ic on" aria-label="New scan" title="New scan"><Chat /><span className="lb">New scan</span></a>
        <a href="/#agents" className="ic" aria-label="Use it in your agent" title="Use it in your agent"><Agent /><span className="lb">Agents</span></a>
        <span className="sp" />
        <a href="/#terminal" className="ic" aria-label="Use it in your terminal" title="Use it in your terminal"><Term /><span className="lb">Terminal</span></a>
        <a href={REPO} className="ic" aria-label="skillsniff on GitHub" title="GitHub" target="_blank" rel="noreferrer"><Github /></a>
      </nav>
      <main className="main">{children}</main>
    </div>
  );
}
