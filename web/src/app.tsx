import { useEffect, useState, type MouseEvent } from "react";
import { createRoot } from "react-dom/client";
import { Account, ConnectComputer, Login } from "./account";
import { api, ApiError, listen, type Me, type OpenRequest } from "./api";
import { Requests, waitingFor } from "./requests";
import { ShellProvider, useData, useShell } from "./ui";
import { VaultPages, type View } from "./vaults";

// The command line opens /#code=ABCD-EFGH. The part after # never reaches the server.
const code = new URLSearchParams(location.hash.slice(1)).get("code") ?? "";
if (location.hash) history.replaceState(null, "", location.pathname);

function App() {
  const { fail } = useShell(), [me, setMe] = useState<Me | null>(), [waiting, setWaiting] = useState(/^[A-Z]{4}-[A-Z]{4}$/.test(code) ? code : null);
  const reload = async () => {
    try { setMe(await api<Me>("me")); } catch (e) { if (!(e instanceof ApiError) || e.status !== 401) throw e; setMe(null); }
  };
  useEffect(() => { reload().catch(fail); }, []);
  if (me === undefined) return null;
  if (me === null) return <Login waiting={!!waiting} reload={reload} />;
  if (waiting) return <ConnectComputer code={waiting} done={() => setWaiting(null)} />;
  return <Pages key={me.username} me={me} reload={reload} />;
}

function Pages({ me, reload }: { me: Me; reload: () => Promise<void> }) {
  const { say } = useShell(), [path, setPath] = useState(location.pathname), [view, setView] = useState<View>({ name: "list" }), [version, setVersion] = useState(0);
  useEffect(() => listen(() => setVersion(v => v + 1)), []);
  useEffect(() => { const back = () => setPath(location.pathname); addEventListener("popstate", back); return () => removeEventListener("popstate", back); }, []);
  const requests = useData(() => api<OpenRequest[]>("requests"), version) ?? [];
  const move = (to: string) => { if (to !== location.pathname) history.pushState(null, "", to); setPath(to); };
  const go = (v: View) => { setView(v); setVersion(n => n + 1); scrollTo(0, 0); };
  const page = path === "/" ? "/vaults" : path, count = waitingFor(me, requests).length;
  const link = (to: string, text: string, badge = 0) => <a href={to} aria-current={page === to ? "page" : undefined}
    onClick={(e: MouseEvent) => { if (e.ctrlKey || e.metaKey || e.shiftKey) return; e.preventDefault(); say(""); go({ name: "list" }); move(to); }}>{text}{badge > 0 && <span className="count">{badge}</span>}</a>;
  useEffect(() => { document.title = count ? `(${count}) QuorumVault` : "QuorumVault"; }, [count]);
  return <>
    <nav className="pages">{link("/vaults", "Vaults")}{link("/requests", "Requests", count)}{link("/account", me.username)}</nav>
    {page === "/account" ? <Account me={me} reload={reload} />
      : page === "/requests" ? <Requests me={me} all={requests} refresh={() => setVersion(n => n + 1)} openVault={(request, id, codes) => { go({ name: "open", id, codes, request }); move("/vaults"); }} />
        : <VaultPages me={me} view={view} version={version} reload={reload} go={go} />}
  </>;
}

createRoot(document.getElementById("root")!).render(
  <ShellProvider>{message => <><header><div><h1>QuorumVault</h1></div></header><main>{message}<App /></main></>}</ShellProvider>);
