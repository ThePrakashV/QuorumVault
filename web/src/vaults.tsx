import { useState } from "react";
import * as c from "crypto-core";
import { api, bytes, type InboxItem, type Me, type MyVault, type OpenRequest } from "./api";
import { contact, keyFile, saveKeyFile, trust, unlock, type Contact } from "./keys";
import { Fingerprint } from "./people";
import { Act, date, Dial, Input, missing, paint, save, useData, useShell } from "./ui";

export type View = { name: "list" } | { name: "key" } | { name: "create" } | { name: "share"; item: InboxItem; zip: c.Bytes } | { name: "open"; id?: string; codes?: string[]; request?: string };
interface Props { me: Me; version: number; reload: () => Promise<void>; go: (v: View) => void }
const PASSPHRASE = { label: "Passphrase of your key", type: "password" } as const;

export function VaultPages({ view, ...props }: Props & { view: View }) {
  switch (view.name) {
    case "list": return <List {...props} />;
    case "key": return <KeyPage {...props} />;
    case "create": return <Create {...props} />;
    case "share": return <MyShare {...props} {...view} />;
    case "open": return <Open key={view.id} {...props} {...view} />;
  }
}

function List({ me, version, go }: Props) {
  const { ask, say } = useShell();
  const data = useData(async () => ({ mine: await api<MyVault[]>("vaults"), inbox: await api<InboxItem[]>("inbox"), requests: await api<OpenRequest[]>("requests"), key: await keyFile(me) }), `${version} ${me.public_key}`);
  if (!data) return null;
  const { mine, inbox, key } = data, asked = new Set(data.requests.filter(r => r.requester === me.username).map(r => r.vault.id));

  const request = async (id: string, name: string) => {
    const v = await ask(`Ask the guardians to open ${name}`, "Send request", { label: "Why? Everyone who guards it sees this, and so does the server." });
    if (!v) return;
    await api(`vaults/${id}/requests`, { reason: v[0] });
    go({ name: "list" }); say("Sent. Guardians see it under Requests. It lasts 48 hours.");
  };
  const remove = async (v: MyVault) => {
    const typed = await ask(`Delete ${v.name} for everyone?`, "Delete vault", { label: `Type ${v.name}` });
    if (!typed) return;
    if (typed[0] !== v.name) throw new Error("The name doesn't match. Nothing was deleted.");
    await api(`vaults/${v.id}`, undefined, "DELETE");
    go({ name: "list" }); say("Deleted from the server. Copies that guardians downloaded still exist.");
  };
  const fetchShare = async (item: InboxItem) => {
    const k = await unlock(me, () => ask("Unlock your key", "Unlock", PASSPHRASE));
    if (k) go({ name: "share", item, zip: await c.unbox(await bytes(`boxes/${item.box}`), k) });
  };
  const askButton = (id: string, name: string) => key && (asked.has(id) ? <span className="soft">You asked to open this.</span> : <Act run={() => request(id, name)}>Ask to open</Act>);
  return <>
    {!key && <section className="warn"><p>{me.public_key ? "This browser doesn't have your key, so it can't open your shares." : "Make a key, so that others can send you shares."}</p>
      <Act main run={() => go({ name: "key" })}>{me.public_key ? "Add my key" : "Make my key"}</Act></section>}
    <h2>Your vaults</h2>
    <div className="row"><Act main={!!key} run={() => go({ name: "create" })}>New vault</Act><Act run={() => go({ name: "open" })}>Open with share codes</Act></div>
    {!mine.length && <p className="soft">You have none yet.</p>}
    {mine.map(v => <div className="row line" key={v.id}>
      <span><strong>{v.name}</strong><div className="soft">Made {date(v.created)}. {v.guardians.map(g => `${g.username} ${g.received ? "has the share" : "hasn't fetched the share"}`).join(", ")}</div></span>
      {askButton(v.id, v.name)}<Act run={() => remove(v)}>Delete</Act>
    </div>)}
    <section>
      <h2>Shares sent to you</h2>
      {!inbox.length && <p className="soft">Nobody has sent you a share.</p>}
      {inbox.map(item => <div className="row line" key={item.box}>
        <span><strong>{item.vault.name}</strong><div className="soft">From {item.vault.owner}, {date(item.vault.created)}</div></span>
        {key && <Act run={() => fetchShare(item)}>Get my share</Act>}
        {inbox.find(o => o.vault.id === item.vault.id) === item && item.vault.owner !== me.username && askButton(item.vault.id, item.vault.name)}
      </div>)}
    </section>
  </>;
}
const Back = ({ go }: { go: Props["go"] }) => <Act run={() => go({ name: "list" })}>Back to vaults</Act>;

function KeyPage({ me, reload, go }: Props) {
  const { ask, say } = useShell(), [file, setFile] = useState<File>(), [phrase, setPhrase] = useState(""), [again, setAgain] = useState("");
  const has = useData(async () => me.public_key ? (await c.loadPublic(me.public_key)).fingerprint : "", me.public_key);
  if (has === null) return null;
  const publish = async (publicText: string) => {
    const v = has ? await ask("Replace your published key?", "Replace key", { label: "Your account password", type: "password" }) : [""];
    if (!v) return false;
    await api("me/key", { public_key: publicText, password: v[0] }, "PUT");
    return true;
  };
  const useFile = async () => {
    if (!file) throw new Error("Choose your .qkey file.");
    const text = await file.text(), mine = await c.publicOf(text);
    if (mine.fingerprint !== has && !await publish(mine.text)) return;
    saveKeyFile(me, text); await reload(); go({ name: "list" });
    say("This browser can now open your shares.");
  };
  const make = async () => {
    if (phrase.length < 8) throw new Error("Use at least 8 characters.");
    if (phrase !== again) throw new Error("The two passphrases don't match.");
    say("Making your key…"); await paint();
    const k = await c.generateKey(me.username, phrase);
    save(k.privateText, `${me.username}.qkey`); // before publishing: nobody may use a key that isn't saved
    if (!await publish(k.publicText)) return say("Your old key is unchanged. Delete the .qkey file that was just downloaded.");
    saveKeyFile(me, k.privateText); await reload(); go({ name: "list" });
    say(`Key made. Keep a copy of ${me.username}.qkey in a safe place. If you lose it or its passphrase, your shares are lost.`);
  };
  return <>
    <h2>{has ? "Use your key in this browser" : "Make your key first"}</h2>
    <p>Your key opens the shares that people send you. Its file is locked with a passphrase, and it never goes to the server.</p>
    {has && <p>Your fingerprint: <span className="mono">{has}</span></p>}
    <section><h3>I have a .qkey file</h3><Input label="Key file" type="file" accept=".qkey" onChange={e => setFile(e.target.files?.[0])} /><Act main={!!has} run={useFile}>Use this key</Act></section>
    <section><h3>{has ? "Make a new key instead" : "Make a new key"}</h3>
      {has && <p className="warn">Shares that were sent to your old key still need the old .qkey file.</p>}
      <Input label="Passphrase, at least 8 characters" type="password" autoComplete="new-password" value={phrase} onChange={e => setPhrase(e.target.value)} />
      <Input label="Type it again" type="password" autoComplete="new-password" value={again} onChange={e => setAgain(e.target.value)} />
      <Act main={!has} run={make}>Make my key</Act></section>
    <Back go={go} />
  </>;
}

function MyShare({ item, zip, go }: Props & { item: InboxItem; zip: c.Bytes }) {
  const code = c.findCode(c.shareText(zip)).replace(/\s/g, "");
  return <>
    <h2>Your share of {item.vault.name}</h2>
    <p>Save the bundle. With it you and the other guardians can open the vault even if this server is gone.</p>
    <div className="row"><Act main run={() => save(zip, "guardian-bundle.zip")}>Save bundle (.zip)</Act><Act run={() => go({ name: "open", id: item.vault.id, codes: [code] })}>Open the vault with it</Act></div>
    <section><h3>Share code</h3><p>Give it only to a guardian whom you trust, when you agree that the vault should be opened.</p><p className="mono">{code}</p></section>
    <Back go={go} />
  </>;
}

// ---- new vault ----
interface Person extends Contact { checked: boolean }
interface Draft { name: string; threshold: number; members: Person[]; typing: string }

function Create({ me, go }: Props) {
  const { say } = useShell(), [name, setName] = useState(""), [files, setFiles] = useState<File[]>([]);
  const [groups, setGroups] = useState<Draft[]>([{ name: "Guardians", threshold: 2, members: [], typing: "" }]), [need, setNeed] = useState(1);
  const change = (i: number, part: Partial<Draft>) => setGroups(all => all.map((g, j) => j === i ? { ...g, ...part } : g));
  const policy: c.Policy = { need, groups: groups.map(g => ({ name: g.name.trim(), threshold: g.threshold, members: g.members.map(m => m.username) })) };

  const add = async (i: number) => {
    const g = groups[i]!, username = g.typing.trim().toLowerCase();
    if (!username) throw new Error("Type a username.");
    if (g.members.some(m => m.username === username)) throw new Error(`${username} is already in this group.`);
    const who = await contact(me, username);
    change(i, { typing: "", members: [...g.members, { ...who, checked: who.state === "known" }] });
  };
  const store = async () => {
    const people = groups.flatMap(g => g.members), unchecked = people.find(m => !m.checked);
    if (!name.trim()) throw new Error("Give the vault a name.");
    if (!files.length) throw new Error("Choose at least one file.");
    c.checkPolicy(policy);
    if (unchecked) throw new Error(`Compare the fingerprint of ${unchecked.username} first.`);
    say("Encrypting…"); await paint();
    const { vault, shares } = await c.seal(await Promise.all(files.map(async f => ({ name: f.name, bytes: new Uint8Array(await f.arrayBuffer()) }))), policy);
    const recover = await (await fetch("/static/recover.html")).text(), body = new FormData();
    body.append("name", name.trim()); body.append("vault", new Blob([vault]));
    for (const [i, m] of people.entries()) {
      body.append("guardians", m.username);
      body.append("boxes", new Blob([await c.box(c.bundle(vault, shares[i]!, policy, recover), m.key)]));
    }
    say("Storing the encrypted vault…");
    await api("vaults", body);
    people.forEach(m => trust(me, m));
    go({ name: "list" }); say("Stored. Your guardians see it under Vaults. Your original files are still on this device.");
  };
  const ready = groups.every(g => g.members.length >= g.threshold && g.threshold > 0) && need > 0 && need <= groups.length;
  return <>
    <h2>New vault</h2>
    <p>Your files are encrypted on this device. The server gets only the result.</p>
    <Input label="Vault name" maxLength={80} value={name} onChange={e => setName(e.target.value)} />
    <Input label="Files" type="file" multiple onChange={e => setFiles([...e.target.files ?? []])} />
    {ready && <Dial policy={policy} present={new Set()} />}
    {groups.map((g, i) => <fieldset key={i}>
      <legend>{g.name || `Group ${i + 1}`}</legend>
      <div className="cols">
        <Input label="Group name" maxLength={80} value={g.name} onChange={e => change(i, { name: e.target.value })} />
        <Input label="How many must agree" type="number" min={1} max={Math.max(1, g.members.length)} value={g.threshold || ""} onChange={e => change(i, { threshold: +e.target.value })} />
      </div>
      {g.members.map((m, j) => <div className="person" key={m.username}>
        <strong>{m.username}</strong>
        <Fingerprint who={m} checked={m.checked} onCheck={checked => change(i, { members: g.members.with(j, { ...m, checked }) })} />
        <Act run={() => change(i, { members: g.members.toSpliced(j, 1) })}>Remove {m.username}</Act>
      </div>)}
      <Input label="Add a guardian by username" autoCapitalize="none" autoComplete="off" value={g.typing} onChange={e => change(i, { typing: e.target.value })} />
      <div className="row"><Act run={() => add(i)}>Add guardian</Act>
        {groups.length > 1 && <Act run={() => { setGroups(groups.toSpliced(i, 1)); setNeed(Math.min(need, groups.length - 1)); }}>Remove group</Act>}</div>
    </fieldset>)}
    <div className="row line"><Act run={() => { setGroups([...groups, { name: "", threshold: 1, members: [], typing: "" }]); setNeed(need + 1); }}>Add another group</Act></div>
    {groups.length > 1 && <Input label={`How many of these ${groups.length} groups must agree`} type="number" min={1} max={groups.length} value={need || ""} onChange={e => setNeed(+e.target.value)} />}
    <div className="row"><Act main run={store}>Encrypt and store</Act><Back go={go} /></div>
  </>;
}

// ---- open ----
function Open({ me, go, id, codes = [], request }: Props & { id?: string; codes?: string[]; request?: string }) {
  const { say, ask, fail } = useShell(), [shares, setShares] = useState<c.Share[]>([]), [code, setCode] = useState(""), [found, setFound] = useState<{ name: string; body: c.Bytes }[]>();
  const add = async (vault: c.Vault, have: c.Share[], text: string) => {
    const s = await c.parseShare(c.findCode(text));
    await c.checkShare(vault, s);
    return have.some(o => o.group === s.group && o.member === s.member) ? have : [...have, s];
  };
  const data = useData(async () => {
    const all = new Map([...await api<MyVault[]>("vaults"), ...(await api<InboxItem[]>("inbox")).map(b => b.vault)].map(v => [v.id, v]));
    const chosen = (id && all.get(id)) || all.values().next().value;
    if (!chosen) return { all, chosen: null, vault: null };
    const vault = c.parseVault(await bytes(`vaults/${chosen.id}/file`));
    let start: c.Share[] = [];
    for (const text of codes) start = await add(vault, start, text);
    setShares(start);
    return { all, chosen, vault };
  }, id);
  if (!data) return null;
  const { all, chosen, vault } = data;
  if (!chosen) return <><h2>No vault to open</h2><p>You have no vaults, and nobody has sent you a share.</p><Back go={go} /></>;

  const nameOf = (s: c.Share) => vault.groups[s.group - 1]?.members[s.member - 1] ?? "unknown guardian";
  const use = c.choose(vault, shares), present = new Set(shares.map(s => `${s.group}.${s.member}`));
  const addAll = async (texts: string[]) => { let next = shares; for (const t of texts) next = await add(vault, next, t); setShares(next); };
  const pick = async (list: FileList) => {
    try { await addAll(await Promise.all([...list].map(async f => c.shareText(new Uint8Array(await f.arrayBuffer()))))); say(""); } catch (e) { fail(e); }
  };
  const open = async () => {
    const phrases = new Map<c.Share, string>();
    for (const s of use!.flat().filter(s => s.locked)) {
      const v = await ask(`The share of ${nameOf(s)} is locked`, "Unlock", { label: "Passphrase of the share", type: "password" });
      if (!v) return;
      phrases.set(s, v[0]!);
    }
    say("Decrypting…"); await paint();
    const files = await c.decryptVault(vault, use!, s => phrases.get(s)!);
    setFound(files); say(`Opened. ${files.length} file(s) found. They are only in this page until you save them.`);
  };
  return <>
    <h2>Open {chosen.name}</h2>
    {!request && all.size > 1 && <label>Vault<select value={chosen.id} onChange={e => go({ name: "open", id: e.target.value })}>{[...all.values()].map(v => <option key={v.id} value={v.id}>{v.name} ({v.owner})</option>)}</select></label>}
    <Dial policy={vault} present={present} />
    <p>{vault.need} of {vault.groups.length} group(s) must agree.</p>
    {vault.groups.map((g, i) => {
      const have = shares.filter(s => s.group === i + 1);
      return <div key={i} className={have.length >= g.threshold ? "row line done" : "row line"}><span>{g.name}{have.length > 0 && `: ${have.map(nameOf).join(", ")}`}</span>{have.length} of {g.threshold}</div>;
    })}
    {found ? <section><h3>Files</h3>
      {found.map(f => <div className="row line" key={f.name}><span>{f.name}</span><Act run={() => save(f.body, f.name.split("/").pop()!)}>Save</Act></div>)}
      {request && <><p className="soft">When you have what you need, close the request. That deletes the shares that were sent to you from the server.</p>
        <Act run={async () => { await api(`requests/${request}`, undefined, "DELETE"); go({ name: "list" }); say("Request closed."); }}>Close the request</Act></>}
    </section> : <>
      <Input label="Share files (.zip or README.txt)" type="file" multiple accept=".txt,.zip" onChange={e => { const { files } = e.target; if (files) void pick(files).then(() => { e.target.value = ""; }); }} />
      <label>Or paste a share code<textarea rows={4} placeholder="QVS1-..." spellCheck={false} value={code} onChange={e => setCode(e.target.value)} /></label>
      <div className="row"><Act run={async () => { await addAll([code]); setCode(""); }}>Add share</Act>{missing(vault, present) === 0 && <Act main run={open}>Open vault</Act>}<Back go={go} /></div>
    </>}
  </>;
}
