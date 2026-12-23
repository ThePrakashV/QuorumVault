import type { Contact } from "./keys";

/** A person's fingerprint, and a tick that says it was compared outside of this server. */
export function Fingerprint({ who, checked, onCheck }: { who: Contact; checked: boolean; onCheck: (x: boolean) => void }) {
  return <>
    <p className="mono">{who.key.fingerprint}</p>
    {who.state === "changed" && <p className="warn">This is not the key that you checked before. Ask {who.username} on a call. If they didn't make a new key, stop: the server may be hacked.</p>}
    {who.state === "known" ? <p className="soft">You have checked this fingerprint before.</p>
      : <label className="check"><input type="checkbox" checked={checked} onChange={e => onCheck(e.target.checked)} />I compared this fingerprint with {who.username} on a call or in person</label>}
  </>;
}
