# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.4] - 2026-12-08

### Changed

- `skillsniff setup` no longer replaces a newer skillsniff skill with the older copy built into the program. Skill text changes no longer need a release.
- The README sentence to give your agent now names the program too, so agents install it without stopping to ask.

### Fixed

- Scanning one skill folder inside a large GitHub repository no longer fails with "too large". The size limit now applies to the files kept for the scan, not to the whole repository download.
- Updated `serde_json` to 1.0.157 for RUSTSEC-2026-0649 and RUSTSEC-2026-0650, and replaced the yanked `pin-project-lite` 0.2.17.

## [0.1.3] - 2026-11-19

### Changed

- Asking your agent to install the skill now installs the `skillsniff` program too, without an extra question. winget is skipped until the package is published.
- `skillsniff setup` installs this new version of the skill.

## [0.1.2] - 2026-11-19

### Added

- `skillsniff setup` (an alias of `install-skill`). When you run it in a terminal it shows the skillsniff banner and a "you're set up" message. Agents and scripts still get plain output.

### Fixed

- `skillsniff scan github.com/owner/repo/path` now works, the same as `owner/repo/path`, including `@ref`.

## [0.1.1] - 2026-11-19

### Added

- Ask your agent to "install the skillsniff skill from https://github.com/Haikeysgit/skillsniff" and it sets everything up. When the `skillsniff` program is missing, the skill installs it after asking once.
- Claude Code plugin: `/plugin marketplace add Haikeysgit/skillsniff`.
- `skillsniff install-skill` adds the skillsniff skill to Claude Code and Codex in one command.

### Changed

- One skill file, `skills/skillsniff/SKILL.md`, replaces the separate Claude Code and Codex adapters.

## [0.1.0] - 2026-11-19

### Added

- Design specification and threat model.
- Design boards for the overview, flow, architecture, verdict and roadmap.
- Project documentation: README, security policy, contributing guide and code of conduct.
- Terminal experience design: block-letter banner, live progress and verdict card.
- Phase 1 implementation plan.
- Release pipeline: multi-platform archives, checksums, build provenance attestations, reproducible Linux build check, Homebrew formula, and winget and Scoop manifest templates.
- Installation instructions and release guide.
