// Runs the browser's crypto module in Node: node web_crypto.mjs COMMAND FOLDER
import { readFileSync, writeFileSync } from "node:fs";
import * as c from "../quorumvault/server/static/crypto.js";

const [command, folder] = process.argv.slice(2);
const read = name => new Uint8Array(readFileSync(`${folder}/${name}`)), text = name => readFileSync(`${folder}/${name}`, "utf8");
const write = (name, data) => writeFileSync(`${folder}/${name}`, data);
const PHRASE = "ரகசியம் ﬁ 123";

const commands = {
  async keygen() {
    const k = await c.generateKey("ravi", PHRASE);
    write("js.qkey", k.privateText); write("js.qpub", k.publicText);
    return (await c.loadPublic(k.publicText)).fingerprint;
  },
  async fingerprint() { return (await c.loadPublic(text("py.qpub"))).fingerprint; },
  async box() { write("js.qbox", await c.box(read("plain"), await c.loadPublic(text("py.qpub")))); },
  async unbox() { write("unboxed", await c.unbox(read("in.qbox"), await c.unlockPrivate(text("py.qkey"), PHRASE))); },
  async seal() {
    const policy = JSON.parse(text("policy.json"));
    const files = JSON.parse(text("files.json")).map(name => ({ name, bytes: read(name) }));
    const { vault, shares } = await c.seal(files, policy);
    write("js.qvault", vault); write("shares.json", JSON.stringify(shares));
    write("bundle.zip", c.bundle(vault, shares[0], policy, readFileSync(new URL("../quorumvault/recover.html", import.meta.url), "utf8")));
  },
  async open() {
    const vault = c.parseVault(read("py.qvault")), shares = [];
    for (const name of JSON.parse(text("bundles.json"))) {
      const s = await c.parseShare(c.findCode(c.shareText(read(name))));
      await c.checkShare(vault, s);
      shares.push(s);
    }
    const files = await c.decryptVault(vault, c.choose(vault, shares), () => { throw new Error("no share here has a passphrase"); });
    return Object.fromEntries(files.map(f => [f.name, Buffer.from(f.body).toString("base64")]));
  },
  async badPolicies() {
    return JSON.parse(text("policies.json")).map(p => { try { c.checkPolicy(p); return "ok"; } catch (e) { return e.message; } });
  },
};
try { console.log(JSON.stringify({ result: await commands[command]() ?? null })); }
catch (e) { console.log(JSON.stringify({ error: e.message })); }
