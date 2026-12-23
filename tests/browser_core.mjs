// Runs the crypto core of recover.html in Node:
//   node browser_core.mjs recover.html vault.qvault shares.json
import { readFileSync } from "node:fs";

const [page, vaultPath, sharesPath] = process.argv.slice(2);
const core = readFileSync(page, "utf8").split("// ---- crypto core")[1].split("// ---- end of crypto core")[0];
const api = new Function("//" + core + "\nreturn { parseVault, parseShare, checkShare, choose, decryptVault, findCode };")();
const vault = api.parseVault(new Uint8Array(readFileSync(vaultPath)));
const input = JSON.parse(readFileSync(sharesPath, "utf8"));
try {
  const shares = [], phrases = new Map();
  for (const { code, passphrase } of input) {
    const s = await api.parseShare(api.findCode(code));
    await api.checkShare(vault, s);
    shares.push(s);
    phrases.set(s, passphrase);
  }
  const chosen = api.choose(vault, shares);
  if (!chosen) throw new Error("Not enough shares");
  const files = await api.decryptVault(vault, chosen, s => {
    if (!s.locked) throw new Error("asked for a passphrase that doesn't exist"); // the page has no such input
    return phrases.get(s);
  });
  console.log(JSON.stringify(Object.fromEntries(files.map(f => [f.name, Buffer.from(f.body).toString("base64")]))));
} catch (e) {
  console.log(JSON.stringify({ error: e.message }));
}
