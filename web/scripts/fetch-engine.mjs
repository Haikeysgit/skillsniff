// Downloads the pinned skillsniff Linux binary into web/bin before `next build`,
// checks its SHA-256 against the release's sha256.sum, and makes it executable.
// Runs on Linux build machines (Vercel). Elsewhere it does nothing unless FORCE_FETCH_ENGINE=1;
// for local development set SKILLSNIFF_BIN to a skillsniff binary instead.
import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const VERSION = process.env.SKILLSNIFF_VERSION || "0.1.3";
const ASSET = "skillsniff-cli-x86_64-unknown-linux-musl.tar.xz";
const BASE = `https://github.com/Haikeysgit/skillsniff/releases/download/v${VERSION}`;
const here = path.dirname(new URL(import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1"));
const binDir = path.join(here, "..", "bin");
const target = path.join(binDir, "skillsniff");

if (process.platform !== "linux" && process.env.FORCE_FETCH_ENGINE !== "1") {
  console.log("fetch-engine: not a Linux build, skipping (set SKILLSNIFF_BIN for local development)");
  process.exit(0);
}
if (existsSync(target)) {
  console.log("fetch-engine: bin/skillsniff already present");
  process.exit(0);
}

async function get(url) {
  const res = await fetch(url, { redirect: "follow" });
  if (!res.ok) throw new Error(`${url} answered ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
}

const [archive, sums] = await Promise.all([get(`${BASE}/${ASSET}`), get(`${BASE}/sha256.sum`)]);
const want = sums.toString("utf8").split("\n").map((l) => l.trim().split(/\s+\*?/)).find(([, name]) => name?.replace(/^\*/, "") === ASSET)?.[0];
const got = createHash("sha256").update(archive).digest("hex");
if (!want || want.toLowerCase() !== got) {
  console.error(`fetch-engine: checksum mismatch for ${ASSET} (expected ${want}, got ${got})`);
  process.exit(1);
}

const work = mkdtempSync(path.join(os.tmpdir(), "ss-engine-"));
const file = path.join(work, ASSET);
writeFileSync(file, archive);
execFileSync("tar", ["-xJf", ASSET], { cwd: work });

function find(dir) {
  for (const e of readdirSync(dir)) {
    const p = path.join(dir, e);
    if (statSync(p).isDirectory()) { const f = find(p); if (f) return f; }
    else if (e === "skillsniff") return p;
  }
  return null;
}
const bin = find(work);
if (!bin) { console.error("fetch-engine: no skillsniff binary in the archive"); process.exit(1); }
mkdirSync(binDir, { recursive: true });
copyFileSync(bin, target);
chmodSync(target, 0o755);
rmSync(work, { recursive: true, force: true });
console.log(`fetch-engine: skillsniff ${VERSION} ready at bin/skillsniff (sha256 ${got.slice(0, 12)}…)`);
