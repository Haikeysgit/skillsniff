# Product

<!-- impeccable:product-schema 1 -->

## Platform

web

## Stack

delegated: a small Next.js app on Vercel for the website, plus a tiny scan server that runs the existing `skillsniff` Linux binary (`skillsniff scan <link> --json`). Chosen because the engine already exists as a CLI with JSON output; the site only renders it.

## Users

Primary: developers who are about to add an AI agent skill to Claude Code or Codex (or another agent) from a GitHub link, and want to know whether it is safe before they install it. They are mid-task, usually arriving with a link copied from a README, a post or a chat.

Secondary: skill authors who want to show that their skill checks out, through a shareable report and a README badge.

## Product Purpose

skillsniff checks an AI agent skill before it is installed and returns one verdict, PASS, CAUTION or BLOCK, with the exact file and line behind every finding. It reads every instruction and script and never runs any of them. Success: a person pastes a link, understands the verdict in seconds, and either installs the exact checked version or avoids it.

## Positioning

A deterministic, static engine (Rust, tree-sitter parsing, dataflow tracking) rather than an AI opinion: the same version of a skill always gets the same verdict, every finding has a file and line, and an agent can raise a verdict but never lower it, enforced in code. Verdicts are pinned to an exact commit or content hash.

## Operating Context

- The engine exists today as a CLI and agent skill (v0.1.x): `skillsniff scan <github link | folder | .zip>`, with `--json` output carrying verdict, findings (rule, severity, title, file:line locations), coverage of the four checks and the pinned commit or tree hash.
- The four checks: Instructions, Code + dataflow, Hidden content, Agent config.
- Exit codes: 0 PASS, 1 CAUTION, 2 BLOCK, 3 usage error, 4 fetch failed, 5 internal error.
- Results are deterministic per version, so a scan of one commit can be cached and shared.
- Install paths that exist: ask your agent ("Install skillsniff (the skill and its program) from github.com/Haikeysgit/skillsniff"), Homebrew, Scoop, PowerShell/shell installers, Claude Code plugin, `npx skills add`.

## Capabilities and Constraints

- The website scans public GitHub skills only. No accounts, no tracking. The page states plainly that the server fetched and scanned the skill, and points to the CLI for private skills or fully local scans.
- Scanning in the browser (WASM) is not built and not confirmed feasible; do not claim it.
- Every result should have its own shareable URL; a README badge for skill authors is planned.
- Undecided: domain name, hosting limits and rate limits, whether a public list of scanned popular skills ships.

## Brand Commitments

- Name: skillsniff (always lowercase in running text). Wordmark: the SKILLSNIFF block-letter banner with a teal-to-blue gradient (stops #6EFFEC, #3CC9BD, #148CC8, #5A5AE6) from the CLI.
- Tagline: "If a skill smells off, you'll know."
- Verdict colours: PASS green, CAUTION amber, BLOCK red.
- Owner preferences, stated across sessions: bright or light themes over dark; dislikes text-heavy, AI-looking designs; liked a soft pastel, friendly style (a "Kiwi"-style film) for marketing material.
- Owner voice: casual, direct, plain words.

## Evidence on Hand

- Real terminal screenshots: `assets/terminal-welcome.png`, `assets/terminal-scan-pass.png`, `assets/terminal-scan-block.png`.
- Test results: 157 attack samples, none get PASS; 43 popular real skills (Anthropic, OpenAI, Vercel and others), 0 wrongly blocked, 4 get CAUTION.
- Repository: https://github.com/Haikeysgit/skillsniff, MIT/Apache-2.0.
- Absent: user counts, testimonials, press. Do not invent them.

## Product Principles

1. The verdict comes first and in plain English; evidence is one step away, never hidden.
2. Every claim is backed by a file and line from the engine, never by opinion.
3. Nothing in a skill is ever run, and the site never implies otherwise.
4. The exact version checked is always visible, because the verdict covers only that version.
5. Be honest about what the website sees: public skills, fetched by a server.
