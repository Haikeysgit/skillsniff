import type { Metadata } from "next";
import NextLink from "next/link";
import { Shell } from "@/components/Shell";
import { Chat } from "@/components/Chat";
import { isError } from "@/lib/engine";
import { resultPath, scanCached } from "@/lib/cache";
import { headline, repoLine } from "@/lib/plain";
import { isRepo } from "@/lib/types";

export const runtime = "nodejs";
export const maxDuration = 300;

type Props = { params: Promise<{ slug: string[] }> };

function inputOf(slug: string[]) {
  return slug.map(decodeURIComponent).join("/");
}

export async function generateMetadata({ params }: Props): Promise<Metadata> {
  const { slug } = await params;
  const r = await scanCached(inputOf(slug));
  if (isError(r)) return { title: "skillsniff" };
  if (isRepo(r)) {
    const t = `${r.source.display}: ${r.skills.length} skills, ${r.verdict ?? "UNKNOWN"} · skillsniff`;
    return { title: t, description: repoLine(r), openGraph: { title: t, description: repoLine(r) } };
  }
  const h = headline(r.report);
  return {
    title: `${r.skill.name}: ${r.report.verdict} · skillsniff`,
    description: `${h.lead} ${h.rest}`,
    openGraph: { title: `${r.skill.name}: ${r.report.verdict}`, description: `${h.lead} ${h.rest}` },
  };
}

export default async function ResultPage({ params }: Props) {
  const { slug } = await params;
  const input = inputOf(slug);
  const r = await scanCached(input);
  if (isError(r)) {
    return (
      <Shell>
        <div className="topline"><div className="crumb"><b>skillsniff</b><span>{input}</span></div></div>
        <div className="thread"><div className="col"><div className="errorbox"><p>{r.error}</p><p><NextLink href="/" style={{ textDecoration: "underline" }}>Scan another skill</NextLink></p></div></div></div>
      </Shell>
    );
  }
  return (
    <Shell>
      <Chat initial={{ input, result: r, link: resultPath(r) }} />
    </Shell>
  );
}
