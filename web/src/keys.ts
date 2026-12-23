// This person's private key, and the keys of other people that were checked before.
import * as c from "crypto-core";
import { api, type Me } from "./api";

const KEEP = 5 * 60 * 1000;
const store = (me: Me, k: string) => `${me.username}:${k}`;
const get = (me: Me, k: string) => { try { return localStorage.getItem(store(me, k)); } catch { return null; } };
const set = (me: Me, k: string, x: string) => { try { localStorage.setItem(store(me, k), x); } catch { /* private window: ask again next time */ } };

let unlocked: { key: c.PrivateKey; owner: string } | null = null, timer = 0;
export function forget() { unlocked = null; clearTimeout(timer); }

export const saveKeyFile = (me: Me, text: string) => { forget(); set(me, "qkey", text); };

/** The locked key file, if this browser has the one that belongs to the published key. */
export async function keyFile(me: Me): Promise<string | null> {
  const text = get(me, "qkey");
  return text && me.public_key && (await c.publicOf(text)).fingerprint === (await c.loadPublic(me.public_key)).fingerprint ? text : null;
}
/** Asks for the passphrase at most once in five minutes. Null when the person cancels. */
export async function unlock(me: Me, askPassphrase: () => Promise<string[] | null>): Promise<c.PrivateKey | null> {
  if (unlocked?.owner === me.username) return unlocked.key;
  const text = await keyFile(me);
  if (!text) throw new Error("This browser doesn't have your key. Open Vaults and add it first.");
  const answer = await askPassphrase();
  if (!answer) return null;
  const key = await c.unlockPrivate(text, answer[0]!);
  unlocked = { key, owner: me.username };
  clearTimeout(timer);
  timer = window.setTimeout(forget, KEEP);
  return key;
}

export interface Contact { username: string; key: c.PublicKey; state: "new" | "known" | "changed" }
/** Someone's public key from the server, compared with the one that was checked before. */
export async function contact(me: Me, username: string): Promise<Contact> {
  const { public_key } = await api<{ public_key: string }>(`users/${encodeURIComponent(username)}/key`);
  const key = await c.loadPublic(public_key), known = get(me, `known:${username}`);
  return { username, key, state: !known ? "new" : known === key.fingerprint ? "known" : "changed" };
}
export const trust = (me: Me, who: Contact) => set(me, `known:${who.username}`, who.key.fingerprint);
