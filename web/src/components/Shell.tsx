import NextLink from "next/link";
import { Agent, Chat, Github, Mark, Term } from "./icons";

export const REPO = "https://github.com/Haikeysgit/skillsniff";

export function Shell({ children }: { children: React.ReactNode }) {
  return (
    <div className="shell">
      <nav className="rail" aria-label="Main">
        <NextLink href="/" className="mark" aria-label="skillsniff home"><Mark /></NextLink>
        <NextLink href="/" className="ic on" aria-label="New scan" title="New scan"><Chat /></NextLink>
        <NextLink href="/#agents" className="ic" aria-label="Use it in your agent" title="Use it in your agent"><Agent /></NextLink>
        <span className="sp" />
        <NextLink href="/#terminal" className="ic" aria-label="Use it in your terminal" title="Use it in your terminal"><Term /></NextLink>
        <a href={REPO} className="ic" aria-label="skillsniff on GitHub" title="GitHub" target="_blank" rel="noreferrer"><Github /></a>
      </nav>
      <main className="main">{children}</main>
    </div>
  );
}
