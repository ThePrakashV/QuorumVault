import { createContext, useContext, useEffect, useRef, useState, type FormEvent, type InputHTMLAttributes, type ReactNode } from "react";
import type { Bytes, Policy } from "crypto-core";

// ---- messages and dialogs, one of each for the whole app ----
type Field = { label: string; type?: "text" | "password"; value?: string };
interface Shell {
  say: (text: string) => void;
  fail: (error: unknown) => void;
  /** Resolves to the values, or null when the person cancels. */
  ask: (title: string, action: string, ...fields: Field[]) => Promise<string[] | null>;
}
const ShellContext = createContext<Shell>(null!);
export const useShell = () => useContext(ShellContext);

export function ShellProvider({ children }: { children: (message: ReactNode) => ReactNode }) {
  const [message, setMessage] = useState<{ text: string; bad: boolean } | null>(null);
  const [question, setQuestion] = useState<{ title: string; action: string; fields: Field[]; done: (v: string[] | null) => void } | null>(null);
  const [shell] = useState<Shell>(() => ({
    say: text => setMessage(text ? { text, bad: false } : null),
    fail: e => {
      const { name, message: text } = e as Error;
      setMessage({ bad: true, text: name === "NotAllowedError" ? "The passkey window was closed or timed out. Nothing was changed."
        : name === "InvalidStateError" ? "This device already has a passkey for your account." : text });
    },
    ask: (title, action, ...fields) => new Promise(done => setQuestion({ title, action, fields, done })),
  }));
  return <ShellContext value={shell}>
    {children(message && <div role="status" className={message.bad ? "message bad" : "message"}>{message.text}</div>)}
    {question && <Dialog key={question.title} {...question} close={v => { setQuestion(null); question.done(v); }} />}
  </ShellContext>;
}
function Dialog({ title, action, fields, close }: { title: string; action: string; fields: Field[]; close: (v: string[] | null) => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const [values, setValues] = useState(fields.map(f => f.value ?? ""));
  useEffect(() => dialog.current?.showModal(), []);
  const submit = (e: FormEvent) => { e.preventDefault(); close(values); };
  return <dialog ref={dialog} onCancel={e => { e.preventDefault(); close(null); }}>
    <form onSubmit={submit}>
      <h3>{title}</h3>
      {fields.map((f, i) => <Input key={f.label} label={f.label} type={f.type ?? "text"} required value={values[i]!}
        autoComplete={f.type === "password" ? "current-password" : "off"} onChange={e => setValues(values.with(i, e.target.value))} />)}
      <div className="row"><button className="main">{action}</button><button type="button" onClick={() => close(null)}>Cancel</button></div>
    </form>
  </dialog>;
}

// ---- small parts ----
/** Shows errors, and can't be pressed twice while it works. */
export function Act({ run, main, children }: { run: () => unknown; main?: boolean; children: ReactNode }) {
  const { say, fail } = useShell(), [busy, setBusy] = useState(false);
  const click = async () => {
    setBusy(true); say("");
    try { await run(); } catch (e) { fail(e); } finally { setBusy(false); }
  };
  return <button type="button" className={main ? "main" : ""} disabled={busy} onClick={click}>{children}</button>;
}
export const Input = ({ label, ...rest }: { label: string } & InputHTMLAttributes<HTMLInputElement>) => <label>{label}<input {...rest} /></label>;

/** Loads data, and loads it again when `version` changes. Keeps the old data meanwhile. */
export function useData<T>(load: () => Promise<T>, version: unknown): T | null {
  const { fail } = useShell(), [data, setData] = useState<T | null>(null);
  useEffect(() => {
    let current = true;
    load().then(d => { if (current) setData(d); }, e => { if (current) fail(e); });
    return () => { current = false; };
  }, [version]);
  return data;
}
export function save(data: Bytes | string, name: string) {
  const url = URL.createObjectURL(new Blob([data])), a = document.createElement("a");
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
export const date = (s: number | null) => s ? new Date(s * 1000).toLocaleDateString() : "never";
export const moment = (s: number) => new Date(s * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
/** Lets the browser draw "Unlocking…" before slow work blocks it. */
export const paint = () => new Promise(done => setTimeout(done, 40));

// ---- the dial: one pin per guardian, which moves in when the share is there ----
export function missing(policy: Policy, present: Set<string>): number {
  return policy.groups.map((g, i) => Math.max(0, g.threshold - g.members.filter((_, m) => present.has(`${i + 1}.${m + 1}`)).length))
    .sort((a, b) => a - b).slice(0, policy.need).reduce((a, b) => a + b, 0);
}
export function Dial({ policy, present }: { policy: Policy; present: Set<string> }) {
  const left = missing(policy, present), total = policy.groups.length, gap = total > 1 ? 0.16 : 0.001;
  const at = (a: number, r: number) => [150 + r * Math.sin(a), 150 - r * Math.cos(a)] as const;
  return <svg className="dial" viewBox="0 0 300 300" role="img" aria-label={left ? `${left} more needed` : "Enough shares"}>
    {policy.groups.map((g, i) => {
      const from = i / total * 2 * Math.PI + gap / 2, to = (i + 1) / total * 2 * Math.PI - gap / 2;
      return <g key={i}>
        <path className="track" d={`M${at(from, 128)} A128 128 0 ${to - from > Math.PI ? 1 : 0} 1 ${at(to, 128)}`} />
        {g.members.map((m, j) => {
          const a = from + (j + 0.5) / g.members.length * (to - from), inside = present.has(`${i + 1}.${j + 1}`), [x, y] = at(a, inside ? 100 : 128);
          return <circle key={j} className={inside ? "pin in" : "pin"} r={11} style={{ transform: `translate(${x}px, ${y}px)` }}><title>{`${m} (${g.name})`}</title></circle>;
        })}
      </g>;
    })}
    <text className="big" x="150" y="158">{left || "✓"}</text>
    <text className="small" x="150" y="182">{left ? "more needed" : "enough shares"}</text>
  </svg>;
}
