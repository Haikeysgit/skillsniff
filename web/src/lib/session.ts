"use client";
import { useSyncExternalStore } from "react";
import { isRepo, type AnyResult } from "./types";

/**
 * Scans from this browser tab, like a chat list. Kept in sessionStorage only:
 * they survive a reload or a shared-link visit in the same tab, and are gone
 * when the tab closes. Nothing is sent anywhere.
 */
export interface Saved {
  key: string;
  display: string;
  input: string;
  verdict: string | null;
  link: string | null;
  result: AnyResult | null;
  at: number;
}

const KEY = "ss-session";
const CHANGED = "ss-session-changed";
const EMPTY: Saved[] = [];
let cache: { raw: string | null; list: Saved[] } = { raw: null, list: EMPTY };

function read(): Saved[] {
  if (typeof window === "undefined") return EMPTY;
  let raw: string | null = null;
  try { raw = sessionStorage.getItem(KEY); } catch { return EMPTY; }
  if (raw === cache.raw) return cache.list;
  let list: Saved[] = EMPTY;
  try { list = raw ? (JSON.parse(raw) as Saved[]) : EMPTY; } catch { list = EMPTY; }
  cache = { raw, list };
  return list;
}

function write(list: Saved[]) {
  // Results can be large: if storage is full, keep the newest ones whole and drop older results.
  for (let keep = list.length; keep >= 0; keep--) {
    const trimmed = list.map((s, i) => (i < keep ? s : { ...s, result: null }));
    try { sessionStorage.setItem(KEY, JSON.stringify(trimmed)); break; } catch { /* try smaller */ }
  }
  window.dispatchEvent(new Event(CHANGED));
}

export function verdictOf(r: AnyResult): string | null {
  return isRepo(r) ? r.verdict : r.report.verdict;
}

export function remember(input: string, display: string, result: AnyResult, link: string | null) {
  const key = link ?? `${input}#${Date.now()}`;
  const item: Saved = { key, display, input, verdict: verdictOf(result), link, result, at: Date.now() };
  write([item, ...read().filter((s) => s.key !== key)].slice(0, 40));
  return key;
}

export function find(key: string): Saved | undefined {
  return read().find((s) => s.key === key);
}

function subscribe(fn: () => void) {
  window.addEventListener(CHANGED, fn);
  window.addEventListener("storage", fn);
  return () => { window.removeEventListener(CHANGED, fn); window.removeEventListener("storage", fn); };
}

export function useSession(): Saved[] {
  return useSyncExternalStore(subscribe, read, () => EMPTY);
}

/* ---- sidebar <-> chat messages ---- */

export type NavDetail = { kind: "new"; hash?: string } | { kind: "open"; key: string };
const NAV = "ss-nav";
const ACTIVE = "ss-active";
let active: string | null = null;

/** True when a chat is on the page and handled the request, so the link need not load a page. */
export function navigate(d: NavDetail): boolean {
  if (typeof window === "undefined" || !(window as unknown as { __ssChat?: boolean }).__ssChat) return false;
  window.dispatchEvent(new CustomEvent<NavDetail>(NAV, { detail: d }));
  return true;
}

export function onNavigate(fn: (d: NavDetail) => void) {
  const h = (e: Event) => fn((e as CustomEvent<NavDetail>).detail);
  window.addEventListener(NAV, h);
  (window as unknown as { __ssChat?: boolean }).__ssChat = true;
  return () => { window.removeEventListener(NAV, h); (window as unknown as { __ssChat?: boolean }).__ssChat = false; };
}

export function setActive(key: string | null) {
  active = key;
  window.dispatchEvent(new Event(ACTIVE));
}

export function useActive(): string | null {
  return useSyncExternalStore(
    (fn) => { window.addEventListener(ACTIVE, fn); return () => window.removeEventListener(ACTIVE, fn); },
    () => active,
    () => null,
  );
}
