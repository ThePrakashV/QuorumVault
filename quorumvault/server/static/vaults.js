// Seal, share and open vaults. Files, shares and private keys stay in this page:
// api() is only ever given vaults and boxes that crypto.js has already encrypted.
import * as c from "./crypto.js";
import { $, act, api, ask, date, fail, field, h, header, save, say } from "./ui.js";

let me = null;
const store = {
  get: k => { try { return localStorage.getItem(`${me.username}:${k}`); } catch { return null; } },
  set: (k, x) => { try { localStorage.setItem(`${me.username}:${k}`, x); } catch { /* private window: ask again next time */ } },
};
const bytesOf = async file => new Uint8Array(await file.arrayBuffer());
const form = parts => { const f = new FormData(); for (const [k, x] of parts) f.append(k, x); return f; };
const go = async (name, ...args) => { $("view").replaceChildren(); $("view").replaceChildren(...(await VIEWS[name](...args)).filter(Boolean)); };
const back = () => act("Back to vaults", () => go("list"));

// ---- my key ----
async function myKey() { // the locked key file, if this browser has the right one
  const text = store.get("qkey");
  return text && me.public_key && (await c.publicOf(text)).fingerprint === (await c.loadPublic(me.public_key)).fingerprint ? text : null;
}
async function unlock() {
  const v = await ask("Unlock your key", "Unlock", ["Passphrase of your key", "password"]);
  if (!v) return null;
  say("Unlocking…");
  await new Promise(r => setTimeout(r, 30));
  const key = await c.unlockPrivate(await myKey(), v[0]);
  say("");
  return key;
}
async function keyView() {
  const phrase = h("input", { type: "password", autocomplete: "new-password" }), again = h("input", { type: "password", autocomplete: "new-password" }), file = h("input", { type: "file", accept: ".qkey" });
  const has = me.public_key ? (await c.loadPublic(me.public_key)).fingerprint : null;
  const publish = async (publicText, title) => {
    const v = has ? await ask(title, "Replace key", ["Your account password", "password"]) : [""];
    if (!v) return false;
    await api("me/key", { public_key: publicText, password: v[0] }, { method: "PUT" });
    me = await api("me");
    return true;
  };
  return [h("h2", {}, has ? "Use your key in this browser" : "Make your key first"),
    h("p", {}, "Your key opens the shares that people send you. Its file is locked with a passphrase, and it never goes to the server."),
    has ? h("p", {}, "Your fingerprint: ", h("span", { className: "mono" }, has)) : null,
    h("section", {}, h("h3", {}, "I have a .qkey file"), field("Key file", file), act("Use this key", async () => {
      if (!file.files[0]) throw new Error("Choose your .qkey file.");
      const text = await file.files[0].text(), mine = await c.publicOf(text);
      if (mine.fingerprint !== has && !await publish(mine.text, "Replace your published key?")) return;
      store.set("qkey", text);
      await go("list"); say("This browser can now open your shares.");
    }, has ? "main" : "")),
    h("section", {}, h("h3", {}, has ? "Make a new key instead" : "Make a new key"),
      has ? h("p", { className: "warn" }, "Shares that were sent to your old key still need the old .qkey file.") : null,
      field("Passphrase, at least 8 characters", phrase), field("Type it again", again),
      act("Make my key", async () => {
        if (phrase.value.length < 8) throw new Error("Use at least 8 characters.");
        if (phrase.value !== again.value) throw new Error("The two passphrases don't match.");
        say("Making your key…");
        await new Promise(r => setTimeout(r, 30));
        const k = await c.generateKey(me.username, phrase.value);
        save(k.privateText, `${me.username}.qkey`); // before publishing: nobody may use a key that isn't saved
        if (!await publish(k.publicText, "Replace your published key?")) return say("Your old key is unchanged. Delete the .qkey file that was just downloaded.");
        store.set("qkey", k.privateText);
        await go("list"); say(`Key made. Keep a copy of ${me.username}.qkey in a safe place. If you lose it or its passphrase, your shares are lost.`);
      }, has ? "" : "main")), back()];
}

// ---- list ----
async function listView() {
  const [mine, inbox, key] = [await api("vaults"), await api("inbox"), await myKey()];
  return [key ? null : h("section", { className: "warn" }, h("p", {}, me.public_key ? "This browser doesn't have your key, so it can't open your shares." : "Make a key, so that others can send you shares."), act(me.public_key ? "Add my key" : "Make my key", () => go("key"), "main")),
    h("h2", {}, "Your vaults"),
    h("div", { className: "row" }, act("New vault", () => go("create"), key ? "main" : ""), act("Open a vault", () => go("open"))),
    mine.length ? null : h("p", { className: "soft" }, "You have none yet."),
    ...mine.map(v => h("div", { className: "row line" }, h("span", {}, h("strong", {}, v.name), h("div", { className: "soft" }, `Made ${date(v.created)}. `, ...v.guardians.map((g, i) => `${i ? ", " : ""}${g.username} ${g.received ? "has the share" : "hasn't fetched the share"}`))),
      act("Open", () => go("open", v.id)),
      act("Delete", async () => {
        const typed = await ask(`Delete ${v.name} for everyone?`, "Delete vault", [`Type ${v.name}`, "text"]);
        if (!typed) return;
        if (typed[0] !== v.name) throw new Error("The name doesn't match. Nothing was deleted.");
        await api(`vaults/${v.id}`, null, { method: "DELETE" });
        await go("list"); say("Deleted from the server. Copies that guardians downloaded still exist.");
      }))),
    h("section", {}, h("h2", {}, "Shares sent to you"),
      inbox.length ? null : h("p", { className: "soft" }, "Nobody has sent you a share."),
      ...inbox.map(b => h("div", { className: "row line" }, h("span", {}, h("strong", {}, b.vault.name), h("div", { className: "soft" }, `From ${b.vault.owner}, ${date(b.vault.created)}`)),
        key ? act("Get my share", async () => { const k = await unlock(); if (k) await go("share", b, await c.unbox(await api(`boxes/${b.box}`, null, { raw: true }), k)); }) : null)))];
}
function shareView(b, zip) {
  const code = c.findCode(c.shareText(zip)).replace(/\s/g, "");
  return [h("h2", {}, `Your share of ${b.vault.name}`),
    h("p", {}, `Save the bundle. With it you and the other guardians can open the vault even if this server is gone.`),
    h("div", { className: "row" }, act("Save bundle (.zip)", () => save(zip, "guardian-bundle.zip"), "main"), act("Open the vault with it", () => go("open", b.vault.id, [code]))),
    h("section", {}, h("h3", {}, "Share code"), h("p", {}, `Give it only to a guardian whom you trust, when you agree that the vault should be opened.`), h("p", { className: "mono" }, code)), back()];
}

// ---- new vault ----
async function createView() {
  const name = h("input", { maxLength: 80 }), files = h("input", { type: "file", multiple: true }), rules = h("div");
  const state = { need: 1, groups: [{ name: "Guardians", threshold: 2, members: [] }] };
  const number = (value, max, set) => h("input", { type: "number", min: 1, max: Math.max(max, 1), value, oninput: e => set(+e.target.value) });

  async function addPerson(g, input) {
    const username = input.value.trim().toLowerCase();
    if (!username) throw new Error("Type a username.");
    if (g.members.some(m => m.username === username)) throw new Error(`${username} is already in this group.`);
    const key = await c.loadPublic((await api(`users/${encodeURIComponent(username)}/key`)).public_key), known = store.get(`known:${username}`);
    g.members.push({ username, key, changed: Boolean(known && known !== key.fingerprint), checked: known === key.fingerprint });
    draw();
  }
  function draw() {
    const many = state.groups.length > 1;
    rules.replaceChildren(...state.groups.map((g, i) => {
      const who = h("input", { autocapitalize: "none", autocomplete: "off" });
      return h("fieldset", {}, h("legend", {}, g.name || `Group ${i + 1}`),
        h("div", { className: "cols" }, field("Group name", h("input", { value: g.name, maxLength: 80, oninput: e => g.name = e.target.value })), field("How many must agree", number(g.threshold, g.members.length, x => g.threshold = x))),
        ...g.members.map((m, j) => h("div", { className: "person" }, h("strong", {}, m.username), h("p", { className: "mono" }, m.key.fingerprint),
          m.changed ? h("p", { className: "warn" }, `This is not the key that you checked before. Ask ${m.username} on a call. If they didn't make a new key, stop: the server may be hacked.`) : null,
          m.checked && !m.changed ? h("p", { className: "soft" }, "You have checked this fingerprint before.")
            : h("label", { className: "check" }, h("input", { type: "checkbox", checked: m.checked, onchange: e => m.checked = e.target.checked }), `I compared this fingerprint with ${m.username} on a call or in person`),
          act(`Remove ${m.username}`, () => { g.members.splice(j, 1); draw(); }))),
        field("Add a guardian by username", who), h("div", { className: "row" }, act("Add guardian", () => addPerson(g, who)),
          many ? act("Remove group", () => { state.groups.splice(i, 1); state.need = Math.min(state.need, state.groups.length); draw(); }) : null));
    }), h("div", { className: "row line" }, act("Add another group", () => { state.groups.push({ name: "", threshold: 1, members: [] }); state.need++; draw(); })),
    many ? field(`How many of these ${state.groups.length} groups must agree`, number(state.need, state.groups.length, x => state.need = x)) : "");
  }
  draw();
  return [h("h2", {}, "New vault"), h("p", {}, "Your files are encrypted on this device. The server gets only the result."), field("Vault name", name), field("Files", files), rules,
    h("div", { className: "row" }, act("Encrypt and store", async () => {
      const policy = { need: state.need, groups: state.groups.map(g => ({ name: g.name.trim(), threshold: g.threshold, members: g.members.map(m => m.username) })) }, people = state.groups.flatMap(g => g.members);
      if (!name.value.trim()) throw new Error("Give the vault a name.");
      if (!files.files.length) throw new Error("Choose at least one file.");
      c.checkPolicy(policy);
      const unchecked = people.find(m => !m.checked);
      if (unchecked) throw new Error(`Compare the fingerprint of ${unchecked.username} first.`);
      say("Encrypting…");
      const { vault, shares } = await c.seal(await Promise.all([...files.files].map(async f => ({ name: f.name, bytes: await bytesOf(f) }))), policy);
      const recover = await (await fetch("/static/recover.html")).text(), parts = [["name", name.value.trim()], ["vault", new Blob([vault])]];
      for (const [i, m] of people.entries()) parts.push(["guardians", m.username], ["boxes", new Blob([await c.box(c.bundle(vault, shares[i], policy, recover), m.key)])]);
      say("Storing the encrypted vault…");
      await api("vaults", form(parts));
      for (const m of people) store.set(`known:${m.username}`, m.key.fingerprint);
      await go("list"); say(`Stored. Ask each guardian to log in and save their share. Your original files are still on this device.`);
    }, "main"), back())];
}

// ---- open ----
async function openView(id, codes = []) {
  const known = new Map([...await api("vaults"), ...(await api("inbox")).map(b => b.vault)].map(v => [v.id, v]));
  if (!known.size) return [h("h2", {}, "No vault to open"), h("p", {}, "You have no vaults, and nobody has sent you a share."), back()];
  const chosen = known.get(id) || known.values().next().value, vault = c.parseVault(await api(`vaults/${chosen.id}/file`, null, { raw: true }));
  const shares = [], phrases = new Map(), progress = h("div"), result = h("div"), code = h("textarea", { rows: 4, placeholder: "QVS1-...", spellcheck: false }), files = h("input", { type: "file", multiple: true, accept: ".txt,.zip" });
  const nameOf = s => vault.groups[s.group - 1]?.members[s.member - 1] ?? "unknown guardian";
  const open = act("Open vault", async () => {
    const use = c.choose(vault, shares);
    for (const s of use.flat().filter(s => s.locked && !phrases.has(s))) {
      const v = await ask(`The share of ${nameOf(s)} is locked`, "Unlock", ["Passphrase of the share", "password"]);
      if (!v) return;
      phrases.set(s, v[0]);
    }
    say("Decrypting…");
    await new Promise(r => setTimeout(r, 30));
    let found;
    try { found = await c.decryptVault(vault, use, s => phrases.get(s)); } catch (e) { phrases.clear(); throw e; }
    say(`Opened. ${found.length} file(s) found. They are only in this page until you save them.`);
    result.replaceChildren(h("h3", {}, "Files"), ...found.map(f => h("div", { className: "row line" }, h("span", {}, f.name), act("Save", () => save(f.body, f.name.split("/").pop())))));
  }, "main");
  const draw = () => {
    progress.replaceChildren(h("p", {}, `${vault.need} of ${vault.groups.length} group(s) must agree.`), ...vault.groups.map((g, i) => {
      const have = shares.filter(s => s.group === i + 1), done = have.length >= g.threshold;
      return h("div", { className: done ? "row line done" : "row line" }, h("span", {}, `${g.name}${have.length ? ": " + have.map(nameOf).join(", ") : ""}`), `${done ? "✓ " : ""}${have.length} of ${g.threshold}`);
    }));
    open.hidden = !c.choose(vault, shares);
  };
  const add = async text => {
    const s = await c.parseShare(c.findCode(text));
    await c.checkShare(vault, s);
    if (shares.some(o => o.group === s.group && o.member === s.member)) throw new Error(`The share of ${nameOf(s)} is already added.`);
    shares.push(s); draw();
  };
  files.onchange = async () => { say(""); try { for (const f of files.files) await add(c.shareText(await bytesOf(f))); } catch (e) { fail(e); } files.value = ""; };
  draw();
  for (const x of codes) await add(x);
  return [h("h2", {}, "Open a vault"), field("Vault", h("select", { onchange: e => go("open", e.target.value).catch(fail) }, ...[...known.values()].map(v => h("option", { value: v.id, selected: v === chosen }, `${v.name} (${v.owner})`)))),
    progress, field("Share files (.zip or README.txt)", files), field("Or paste a share code", code),
    h("div", { className: "row" }, act("Add share", async () => { await add(code.value); code.value = ""; }), open, back()), result];
}

const VIEWS = { list: listView, key: keyView, create: createView, open: openView, share: shareView };
(async () => {
  try { me = await api("me"); } catch (e) { if (e.status === 401) return location.replace("/"); throw e; }
  header(me, "/vaults");
  await go("list");
})().catch(fail);
