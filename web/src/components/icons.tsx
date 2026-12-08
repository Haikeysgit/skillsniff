import type { SVGProps } from "react";

type P = SVGProps<SVGSVGElement>;
const base = (size = 20): P => ({ width: size, height: size, viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", strokeWidth: 1.7, strokeLinecap: "round", strokeLinejoin: "round", "aria-hidden": true });

/** The skillsniff logo (assets/logo.svg): a teal tile with a file being sniffed. */
export const Mark = ({ size = 28, ...p }: P & { size?: number }) => (
  <svg width={size} height={size} viewBox="0 0 64 64" aria-hidden {...p}>
    <rect width="64" height="64" rx="16" fill="#0B6E69" />
    <path d="M33 15h10l9 9v23a3 3 0 0 1-3 3H33a3 3 0 0 1-3-3V18a3 3 0 0 1 3-3z" fill="none" stroke="#fff" strokeWidth="3.6" strokeLinejoin="round" />
    <path d="M43 15v9h9" fill="none" stroke="#fff" strokeWidth="3.6" strokeLinejoin="round" />
    <path d="M11 25q5-5 11 0M9 33q6-5 13 0M11 41q5-5 11 0" fill="none" stroke="#fff" strokeWidth="3.6" strokeLinecap="round" />
  </svg>
);
export const Chat = (p: P) => <svg {...base()} {...p}><path d="M4 5h16v11H9l-5 4z" /></svg>;
export const Agent = (p: P) => <svg {...base()} {...p}><rect x="4" y="7" width="16" height="12" rx="3" /><path d="M12 7V4M9 12h.01M15 12h.01M9.5 15.5h5" /></svg>;
export const Term = (p: P) => <svg {...base()} {...p}><rect x="3" y="4.5" width="18" height="15" rx="3" /><path d="M7 10l3 2-3 2M12.5 15H17" /></svg>;
export const Github = (p: P) => (
  <svg width={18} height={18} viewBox="0 0 24 24" fill="currentColor" aria-hidden {...p}>
    <path d="M12 2a10 10 0 0 0-3.2 19.5c.5.1.7-.2.7-.5v-1.7c-2.8.6-3.4-1.2-3.4-1.2-.4-1.1-1.1-1.4-1.1-1.4-.9-.6.1-.6.1-.6 1 .1 1.5 1 1.5 1 .9 1.5 2.3 1.1 2.9.8.1-.6.4-1.1.6-1.3-2.2-.3-4.6-1.1-4.6-5 0-1.1.4-2 1-2.7-.1-.3-.4-1.3.1-2.7 0 0 .8-.3 2.8 1a9.6 9.6 0 0 1 5 0c1.9-1.3 2.8-1 2.8-1 .5 1.4.2 2.4.1 2.7.6.7 1 1.6 1 2.7 0 3.9-2.4 4.7-4.6 5 .4.3.7.9.7 1.9V21c0 .3.2.6.7.5A10 10 0 0 0 12 2z" />
  </svg>
);
export const Plus = (p: P) => <svg {...base(16)} strokeWidth={2} {...p}><path d="M12 5v14M5 12h14" /></svg>;
export const Lock = (p: P) => <svg {...base(15)} strokeWidth={2} {...p}><rect x="5" y="10.5" width="14" height="10" rx="2.5" /><path d="M8 10.5V8a4 4 0 0 1 8 0v2.5" /></svg>;
export const Link = (p: P) => <svg {...base(16)} strokeWidth={2} {...p}><path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1" /></svg>;
export const FileIc = (p: P) => <svg {...base(15)} strokeWidth={1.8} {...p}><path d="M6 3h8l4 4v14H6z" /><path d="M14 3v4h4" /></svg>;
export const Copy = (p: P) => <svg {...base(16)} strokeWidth={2} {...p}><rect x="8" y="8" width="12" height="12" rx="2.5" /><path d="M16 8V6a2 2 0 0 0-2-2H6a2 2 0 0 0-2 2v8a2 2 0 0 0 2 2h2" /></svg>;
export const Up = ({ on, ...p }: P & { on?: boolean }) => (
  <svg width={18} height={18} viewBox="0 0 24 24" fill="none" stroke={on ? "#1A1813" : "#8A8273"} strokeWidth={2.4} strokeLinecap="round" strokeLinejoin="round" aria-hidden {...p}><path d="M12 19V5M6 11l6-6 6 6" /></svg>
);
export const Ok = ({ color = "#5FD39A", ...p }: P & { color?: string }) => (
  <svg width={18} height={18} viewBox="0 0 24 24" aria-hidden {...p}><circle cx="12" cy="12" r="10" fill={color} /><path d="M7.5 12.5l3 3 6-6.5" stroke="#1A1813" strokeWidth="2.4" fill="none" strokeLinecap="round" strokeLinejoin="round" /></svg>
);
export const Whiff = (p: P) => <svg {...base(22)} strokeWidth={2} {...p}><path d="M4 8q2.5-3 5 0t5 0 5 0M4 13q2.5-3 5 0t5 0 5 0M4 18q2.5-3 5 0t5 0 5 0" /></svg>;
export const Arrow = (p: P) => <svg {...base(16)} strokeWidth={2} {...p}><path d="M12 5v14M6 13l6 6 6-6" /></svg>;
export const Panel = (p: P) => <svg {...base()} {...p}><rect x="3.5" y="4.5" width="17" height="15" rx="3" /><path d="M9.5 4.5v15" /></svg>;
export const Menu = (p: P) => <svg {...base()} strokeWidth={2} {...p}><path d="M4 7h16M4 12h16M4 17h10" /></svg>;
export const Close = (p: P) => <svg {...base()} strokeWidth={2} {...p}><path d="M6 6l12 12M18 6L6 18" /></svg>;
export const NewScan = (p: P) => <svg {...base()} {...p}><path d="M12 20H6a2 2 0 0 1-2-2V6a2 2 0 0 1 2-2h12a2 2 0 0 1 2 2v6" /><path d="M18 15v6M15 18h6" /></svg>;
