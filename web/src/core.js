// Everything secret happens in this module, on the person's own device.
// It writes and reads the same formats as the Python code; tests/test_web_crypto.py
// checks each format in both directions.
import { ed25519, x25519 } from "@noble/curves/ed25519.js";
import { sha3_256 } from "@noble/hashes/sha3.js";
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";
import { strFromU8, strToU8, unzipSync, zipSync } from "fflate";
import { checkShare, choose, decryptVault, findCode, hex, hkdf, join, mul, parseShare, parseVault, scrypt } from "recover-core";

export { checkShare, choose, decryptVault, findCode, parseShare, parseVault };

const S = crypto.subtle, CHUNK = 1024 * 1024, TAG = 16, EMBED_LIMIT = 10 * CHUNK;
const random = n => crypto.getRandomValues(new Uint8Array(n));
const sha256 = async b => new Uint8Array(await S.digest("SHA-256", b));
const same = (a, b) => a.length === b.length && a.every((x, i) => x === b[i]);
const fail = m => { throw new Error(m); };
const b64 = b => { let s = ""; for (let i = 0; i < b.length; i += 32768) s += String.fromCharCode(...b.subarray(i, i + 32768)); return btoa(s); };
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));
const u32 = n => new Uint8Array([n >>> 24, n >>> 16, n >>> 8, n]);

function base32(b) {
  let out = "", bits = 0, n = 0;
  for (const x of b) {
    bits = (bits << 8 | x) & 0xffff; n += 8;
    while (n >= 5) { n -= 5; out += "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[bits >> n & 31]; }
  }
  return n ? out + "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[bits << 5 - n & 31] : out;
}
async function gcm(mode, key, iv, data, additionalData = new Uint8Array()) {
  const k = await S.importKey("raw", key, "AES-GCM", false, [mode]);
  return new Uint8Array(await S[mode]({ name: "AES-GCM", iv, additionalData }, k, data));
}

// ---- STREAM: 1 MiB chunks, see stream.py ----
const streamNonce = (i, last) => join(new Uint8Array(7), u32(i), new Uint8Array([last ? 1 : 0]));
async function encryptStream(key, data) {
  const out = [];
  for (let i = 0; i === 0 || i * CHUNK < data.length; i++) {
    out.push(await gcm("encrypt", key, streamNonce(i, (i + 1) * CHUNK >= data.length), data.subarray(i * CHUNK, (i + 1) * CHUNK)));
  }
  return join(...out);
}
async function decryptStream(key, data) {
  const out = [], size = CHUNK + TAG;
  for (let i = 0; i === 0 || i * size < data.length; i++) {
    out.push(await gcm("decrypt", key, streamNonce(i, (i + 1) * size >= data.length), data.subarray(i * size, (i + 1) * size)));
  }
  return join(...out);
}

// ---- guardian keys, see identity.py ----
export async function loadPublic(text) {
  try {
    const d = JSON.parse(text), raw = unb64(d.key);
    if (d.format !== "quorumvault-public-key-1" || raw.length !== 1216) throw 0;
    const digest = await sha256(raw);
    return { name: String(d.name), raw, digest, text, fingerprint: base32(digest.subarray(0, 20)).match(/.{4}/g).join(" ") };
  } catch { return fail("This is not a QuorumVault public key (.qpub)."); }
}
const passphraseKey = (passphrase, salt) => scrypt(strToU8(passphrase.normalize("NFKC")), salt, 2 ** 17, 8);

export async function generateKey(name, passphrase) {
  const seeds = random(96), salt = random(16), nonce = random(12);
  const raw = join(ml_kem768.keygen(seeds.subarray(0, 64)).publicKey, x25519.getPublicKey(seeds.subarray(64)));
  const sealed = await gcm("encrypt", await passphraseKey(passphrase, salt), nonce, seeds, raw);
  return {
    publicText: JSON.stringify({ format: "quorumvault-public-key-1", name, key: b64(raw) }),
    privateText: JSON.stringify({ format: "quorumvault-private-key-1", name, public: b64(raw), salt: b64(salt), nonce: b64(nonce), sealed: b64(sealed) }),
  };
}
export function publicOf(privateText) {
  try {
    const d = JSON.parse(privateText);
    if (d.format !== "quorumvault-private-key-1") throw 0;
    return loadPublic(JSON.stringify({ format: "quorumvault-public-key-1", name: d.name, key: d.public }));
  } catch { return fail("This is not a QuorumVault private key (.qkey)."); }
}
export async function unlockPrivate(privateText, passphrase) {
  const { raw, digest } = await publicOf(privateText), d = JSON.parse(privateText);
  let seeds;
  try { seeds = await gcm("decrypt", await passphraseKey(passphrase, unb64(d.salt)), unb64(d.nonce), unb64(d.sealed), raw); }
  catch { fail("Wrong passphrase, or the private key file is damaged."); }
  return { digest, x: seeds.slice(64), xPublic: raw.slice(1184), kem: ml_kem768.keygen(seeds.slice(0, 64)).secretKey };
}

// ---- HPKE (RFC 9180) base mode: X-Wing KEM, HKDF-SHA256, AES-256-GCM ----
const SUITE = join(strToU8("HPKE"), new Uint8Array([0x64, 0x7a, 0, 1, 0, 2]));
const INFO = strToU8("quorumvault/box/v1");
const LABEL = strToU8("\\.//^\\"); // the X-Wing label
async function hmac(key, data) {
  const k = await S.importKey("raw", key.length ? key : new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await S.sign("HMAC", k, data));
}
const extract = (salt, label, ikm) => hmac(salt, join(strToU8("HPKE-v1"), SUITE, strToU8(label), ikm));
async function expand(prk, label, info, length) { // length <= 32, so one block is enough
  const labeled = join(new Uint8Array([0, length]), strToU8("HPKE-v1"), SUITE, strToU8(label), info);
  return (await hmac(prk, join(labeled, new Uint8Array([1])))).subarray(0, length);
}
async function hpke(mode, kemSecret, xSecret, xCipher, xPublic, info, data) {
  const shared = sha3_256(join(kemSecret, xSecret, xCipher, xPublic, LABEL)), none = new Uint8Array();
  const context = join(new Uint8Array([0]), await extract(none, "psk_id_hash", none), await extract(none, "info_hash", info));
  const secret = await extract(shared, "secret", none);
  return gcm(mode, await expand(secret, "key", context, 32), await expand(secret, "base_nonce", context, 12), data);
}

const BOX = strToU8("QBOX1\n"), KEY_END = 38 + 1088 + 32 + 48;
export async function box(data, recipient) {
  const fileKey = random(32), x = random(32), xCipher = x25519.getPublicKey(x);
  const kem = ml_kem768.encapsulate(recipient.raw.subarray(0, 1184)), xPublic = recipient.raw.subarray(1184);
  const sealedKey = await hpke("encrypt", kem.sharedSecret, x25519.getSharedSecret(x, xPublic), xCipher, xPublic, join(INFO, recipient.digest), fileKey);
  return join(BOX, recipient.digest, kem.cipherText, xCipher, sealedKey, await encryptStream(fileKey, data));
}
export async function unbox(b, key) {
  if (!same(b.subarray(0, 6), BOX) || b.length < KEY_END) fail("This is not a QuorumVault box (.qbox).");
  if (!same(b.subarray(6, 38), key.digest)) fail("This box was made for a different key.");
  const kemCipher = b.subarray(38, 1126), xCipher = b.subarray(1126, 1158);
  try {
    const fileKey = await hpke("decrypt", ml_kem768.decapsulate(kemCipher, key.kem), x25519.getSharedSecret(key.x, xCipher), xCipher, key.xPublic, join(INFO, key.digest), b.subarray(1158, KEY_END));
    return await decryptStream(fileKey, b.subarray(KEY_END));
  } catch { return fail("The box is damaged or was modified."); }
}

// ---- sealing, see shamir.py, share.py and vault.py ----
function split(secret, threshold, count) {
  const rows = [secret, ...Array.from({ length: threshold - 1 }, () => random(secret.length))];
  return Array.from({ length: count }, (_, i) => {
    const out = new Uint8Array(secret.length);
    for (const row of rows.toReversed()) row.forEach((c, j) => { out[j] = mul(out[j], i + 1) ^ c; });
    return out;
  });
}
export function checkPolicy(p) {
  const whole = (n, max) => Number.isInteger(n) && n >= 1 && n <= max;
  if (!whole(p.need, p.groups.length) || p.groups.length > 255) fail("Check how many groups must agree.");
  if (new Set(p.groups.map(g => g.name)).size !== p.groups.length) fail("Two groups have the same name.");
  for (const g of p.groups) {
    if (!g.name || !whole(g.threshold, g.members.length) || g.members.length > 255) fail(`Group "${g.name}": check its name and how many must agree.`);
    if (new Set(g.members).size !== g.members.length || g.members.includes("")) fail(`Group "${g.name}": each guardian needs a different name.`);
  }
}
function tar(files) {
  const out = [], pad = n => new Uint8Array((512 - n % 512) % 512), time = Math.floor(Date.now() / 1000);
  const entry = (name, type, body) => {
    const h = new Uint8Array(512), put = (at, text) => h.set(strToU8(text), at), octal = (n, width) => n.toString(8).padStart(width - 1, "0") + "\0";
    put(0, name); put(100, octal(0o644, 8)); put(108, octal(0, 8)); put(116, octal(0, 8)); put(124, octal(body.length, 12)); put(136, octal(time, 12));
    put(148, "        "); put(156, type); put(257, "ustar\0" + "00");
    put(148, h.reduce((a, b) => a + b, 0).toString(8).padStart(6, "0") + "\0 ");
    out.push(h, body, pad(body.length));
  };
  files.forEach((f, i) => {
    // The real name goes into a PAX record, which allows any length and script.
    const rest = ` path=${f.name}\n`, size = strToU8(rest).length;
    let length = size + 1;
    while (String(length).length + size !== length) length = String(length).length + size;
    entry(`pax/${i}`, "x", strToU8(length + rest));
    entry(`file${i}`, "0", f.bytes);
  });
  return join(...out, new Uint8Array(1024));
}
async function gzip(data) {
  return new Uint8Array(await new Response(new Blob([data]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer());
}

// files: [{name, bytes}]. Returns the vault and one code per guardian.
export async function seal(files, policy) {
  checkPolicy(policy);
  const names = files.map(f => f.name);
  if (!files.length || new Set(names).size !== names.length) fail("Choose files that have different names.");
  if (names.some(n => !n || n === "." || n === ".." || /[\/\\\0]/.test(n))) fail("A file has a name that can't be used.");

  const dek = random(32), id = random(8), master = random(32), nonce = random(12);
  const signKey = await hkdf(dek, id, "quorumvault/sign/v1");
  const body = strToU8(JSON.stringify({
    id: hex(id), epoch: 1, created: new Date().toISOString().slice(0, 19) + "+00:00", chunk: CHUNK,
    public_key: hex(ed25519.getPublicKey(signKey)), need: policy.need, groups: policy.groups,
  }));
  const raw = join(strToU8("QVLT1\n"), u32(body.length), body);
  const wrapped = await gcm("encrypt", await hkdf(master, id, "quorumvault/kek/v1"), nonce, dek, raw);
  const payload = await encryptStream(await hkdf(dek, id, "quorumvault/payload/v1"), await gzip(tar(files)));

  const shares = [], groupSecrets = split(master, policy.need, policy.groups.length);
  for (const [g, group] of policy.groups.entries()) {
    for (const [m, data] of split(groupSecrets[g], group.threshold, group.members.length).entries()) {
      const signed = join(new Uint8Array([1]), id, new Uint8Array([0, 1, g + 1, m + 1, 0]), data);
      const full = join(signed, ed25519.sign(join(strToU8("quorumvault/share/v1\0"), signed), signKey));
      const text = base32(join(full, (await sha256(full)).subarray(0, 4)));
      shares.push({ group: group.name, member: group.members[m], code: ["QVS1", ...text.match(/.{1,8}/g)].join("-") });
    }
  }
  return { vault: join(raw, nonce, wrapped, payload), shares };
}

// The same .zip that the Python code makes: it opens the vault without any server.
export function bundle(vault, share, policy, recoverPage) {
  const parts = share.code.split("-"), lines = [];
  for (let i = 0; i < parts.length; i += 5) lines.push("  " + parts.slice(i, i + 5).join("-") + (i + 5 < parts.length ? "-" : ""));
  const readme = ["QUORUMVAULT - GUARDIAN SHARE", "", `Guardian : ${share.member} (${share.group})`, "",
    "Keep this safe and private.", "",
    `WHO MUST AGREE: any ${policy.need} of these ${policy.groups.length} group(s)`,
    ...policy.groups.map(g => `  - ${g.name}: any ${g.threshold} of ${g.members.join(", ")}`), "",
    "HOW TO RECOVER WITHOUT A SERVER", "  1. Open recover.html in a current browser. Internet is not needed.",
    "  2. If the page asks for it, choose vault.qvault.", "  3. Add the other guardians' share codes or README.txt files.", "",
    "YOUR SHARE CODE", "", ...lines, ""].join("\r\n");
  const data = JSON.stringify({ share: share.code, vault: vault.length <= EMBED_LIMIT ? b64(vault) : null }).replaceAll("<", "\\u003c");
  return zipSync({
    "README.txt": strToU8("\ufeff" + readme),
    "recover.html": strToU8(recoverPage.replace("/*QUORUMVAULT_DATA*/null", () => data)),
    "vault.qvault": [vault, { level: 0 }],
  });
}
// The text that holds the share code: from a bundle .zip, a README.txt or a pasted code.
export function shareText(bytes) {
  if (same(bytes.subarray(0, 5), strToU8("QBOX1"))) fail("This box is still locked. Its guardian must open it first.");
  if (bytes[0] !== 0x50 || bytes[1] !== 0x4b) return strFromU8(bytes);
  let readme;
  try { readme = unzipSync(bytes, { filter: f => f.name === "README.txt" && f.originalSize < CHUNK })["README.txt"]; } catch { /* below */ }
  return readme ? strFromU8(readme) : fail("This .zip is not a guardian bundle.");
}
