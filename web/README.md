# skillsniff web

The website for skillsniff: paste a link to an AI agent skill on GitHub (or upload a `.zip`) and get PASS, CAUTION or BLOCK with the evidence.

It is a Next.js app that runs the real `skillsniff` binary on the server. Nothing in a scanned skill is ever executed; the engine reads the files, and the site reads the kept copy only to show the skill's own description and the code lines behind each finding, then deletes it.

## Routes

| Route | What it does |
| --- | --- |
| `/` | The chat: paste a link, watch it sniff, read the verdict. |
| `/r/<owner>/<repo>/<path>@<commit>` | A shareable result, pinned to the exact commit that was checked. |
| `/badge/<owner>/<repo>/<path>` | An SVG badge with the current verdict, for skill authors' READMEs. |
| `/api/scan?src=<link>` | JSON scan of a public GitHub skill. `POST` with a `file` field scans a `.zip` (10 MB max). |

Only public GitHub links are accepted. Anything else is refused before the engine runs, so the server never scans its own files.

## Run it locally

```sh
cd web
npm install
# point at a skillsniff binary, for example the one cargo builds
echo "SKILLSNIFF_BIN=../target/release/skillsniff" > .env.local
GITHUB_TOKEN=$(gh auth token) npm run dev
```

Without `GITHUB_TOKEN`, GitHub allows about 60 requests an hour and scans start failing with "GitHub is limiting requests".

## Deploy on Vercel

1. Import the repository in Vercel and set **Root Directory** to `web`.
2. Add environment variables:
   - `GITHUB_TOKEN`: a fine-grained token with **public repositories, read-only** access. It is only used to download skills.
   - `NEXT_PUBLIC_SITE_URL`: the site's address, for example `https://skillsniff.vercel.app`.
3. Deploy. The `prebuild` step (`scripts/fetch-engine.mjs`) downloads the pinned `skillsniff` Linux release, checks its SHA-256 against the release's `sha256.sum`, and bundles it with the server routes. Bump `SKILLSNIFF_VERSION` in that script (or set the env var) to ship a newer engine.

Scans take a few seconds, so the scan routes allow up to 60 seconds (`maxDuration`).

## Limits worth knowing

- Results are cached in memory per server instance, keyed by the exact commit. A restart forgets them; the verdict is the same when recomputed.
- The rate limit (8 scans per minute per address) is per instance too.
- Private repositories are not supported here. Use the CLI for those.
