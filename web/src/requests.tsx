import { useState } from "react";
import * as c from "crypto-core";
import { api, bytes, type Me, type OpenRequest } from "./api";
import { contact, trust, unlock, type Contact } from "./keys";
import { Fingerprint } from "./people";
import { Act, moment, paint, useShell } from "./ui";

const PASSPHRASE = { label: "Passphrase of your key", type: "password" } as const;
const b64 = (b: c.Bytes) => btoa(Array.from(b, x => String.fromCharCode(x)).join(""));
const unb64 = (s: string): c.Bytes => Uint8Array.from(atob(s), x => x.charCodeAt(0));

/** Requests that wait for this person's answer. */
export const waitingFor = (me: Me, all: OpenRequest[]) =>
  all.filter(r => r.requester !== me.username && r.my_boxes.length && r.guardians.find(g => g.username === me.username)?.approved === null);

export function Requests({ me, all, ...rest }: { me: Me; all: OpenRequest[]; refresh: () => void; openVault: (request: string, vault: string, codes: string[]) => void }) {
  const todo = waitingFor(me, all), others = all.filter(r => !todo.includes(r));
  return <>
    <h2>Requests to open a vault</h2>
    {!all.length && <p>There are none. To ask for a vault, go to Vaults and choose "Ask to open".</p>}
    {todo.map(r => <Request key={r.id} me={me} r={r} {...rest} />)}
    {others.map(r => <Request key={r.id} me={me} r={r} {...rest} />)}
  </>;
}

function Request({ me, r, refresh, openVault }: { me: Me; r: OpenRequest; refresh: () => void; openVault: (request: string, vault: string, codes: string[]) => void }) {
  const { ask, say } = useShell(), [who, setWho] = useState<Contact | null>(null), [checked, setChecked] = useState(false);
  const mine = r.requester === me.username, answer = r.guardians.find(g => g.username === me.username)?.approved, approvals = r.guardians.filter(g => g.approved).length;
  const unlockKey = () => unlock(me, () => ask("Unlock your key", "Unlock", PASSPHRASE));

  // The share is taken out of my box and locked again for the person who asks, all in this browser.
  const myCodes = async (key: c.PrivateKey) => Promise.all(r.my_boxes.map(async id => c.findCode(c.shareText(await c.unbox(await bytes(`boxes/${id}`), key))).replace(/\s/g, "")));
  const approve = async (to: Contact) => {
    const key = await unlockKey();
    if (!key) return;
    say("Locking your share for the person who asks…"); await paint();
    const boxes = [];
    for (const code of await myCodes(key)) boxes.push(b64(await c.box(new TextEncoder().encode(code), to.key)));
    await api(`requests/${r.id}/decision`, { approve: true, boxes });
    trust(me, to); setWho(null); refresh();
    say(`Approved. ${r.requester} has your share now, and only ${r.requester} can read it.`);
  };
  const collect = async () => {
    const key = await unlockKey();
    if (!key) return;
    const codes = r.my_boxes.length ? await myCodes(key) : [];
    for (const s of await api<{ guardian: string; boxes: string[] }[]>(`requests/${r.id}/shares`)) {
      for (const box of s.boxes) codes.push(new TextDecoder().decode(await c.unbox(unb64(box), key)));
    }
    openVault(r.id, r.vault.id, codes);
  };
  return <article className="request">
    <h3>{mine ? `You asked to open ${r.vault.name}` : `${r.requester} asks to open ${r.vault.name}`}</h3>
    <p className="said">{r.reason}</p>
    {r.guardians.map(g => <div key={g.username} className={g.approved ? "row line done" : "row line"}><span>{g.username}</span>{g.approved === null ? (g.username === r.requester ? "asked" : "no answer yet") : g.approved ? "approved" : "refused"}</div>)}
    <p className="soft">Sent {moment(r.created)}. Ends {moment(r.expires)}.</p>
    {who && <div className="person">
      <p>Your share goes to this key of <strong>{who.username}</strong>. A name on this page proves little. Call {who.username}, ask whether they sent this, and compare:</p>
      <Fingerprint who={who} checked={checked} onCheck={setChecked} />
      <div className="row"><Act main run={async () => { if (who.state !== "known" && !checked) throw new Error(`Compare the fingerprint with ${who.username} first.`); await approve(who); }}>Send my share</Act><Act run={() => setWho(null)}>Not now</Act></div>
    </div>}
    <div className="row">
      {!mine && r.my_boxes.length > 0 && !answer && !who && <Act main run={async () => { setChecked(false); setWho(await contact(me, r.requester)); }}>Approve</Act>}
      {!mine && r.my_boxes.length > 0 && answer === null && !who && <Act run={async () => { await api(`requests/${r.id}/decision`, { approve: false }); refresh(); say("Refused. You can still approve later."); }}>Refuse</Act>}
      {mine && (approvals > 0 || r.my_boxes.length > 0) && <Act main run={collect}>{approvals ? `Continue with ${approvals} approval${approvals > 1 ? "s" : ""}` : "Continue with my own share"}</Act>}
      {r.can_cancel && <Act run={async () => { await api(`requests/${r.id}`, undefined, "DELETE"); refresh(); say("Request closed."); }}>{mine ? "Close request" : "Stop this request"}</Act>}
    </div>
  </article>;
}
