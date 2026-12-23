// Small helpers that both pages use.
export const $ = id => document.getElementById(id);
export function h(tag, props = {}, ...children) {
  const e = document.createElement(tag);
  for (const [k, x] of Object.entries(props)) k in e ? e[k] = x : e.setAttribute(k, x);
  e.append(...children.flat().filter(c => c != null));
  return e;
}
export const say = (text, bad) => { $("message").textContent = text; $("message").className = bad ? "bad" : ""; };
// body: an object (sent as JSON) or a FormData. Returns the parsed reply, or bytes with raw.
export async function api(path, body, { method = body ? "POST" : "GET", raw = false } = {}) {
  const json = body && !(body instanceof FormData);
  let r;
  try {
    r = await fetch("/v1/" + path, { method, headers: { "X-Requested-With": "quorumvault", ...(json && { "Content-Type": "application/json" }) }, body: json ? JSON.stringify(body) : body });
  } catch { throw new Error("The server can't be reached. Check that it is running."); }
  if (r.ok && raw) return new Uint8Array(await r.arrayBuffer());
  const data = await r.json().catch(() => ({}));
  if (r.ok) return data;
  const d = data.detail, error = new Error(typeof d === "string" ? d : d ? `${d[0].loc.at(-1)}: ${d[0].msg}` : `Error ${r.status}`);
  error.status = r.status;
  throw error;
}
export function fail(e) {
  if (e.name === "NotAllowedError") say("The passkey window was closed or timed out. Nothing was changed.", true);
  else if (e.name === "InvalidStateError") say("This device already has a passkey for your account.", true);
  else say(e.message, true);
}
export const act = (text, run, cls = "") => {
  const b = h("button", { type: "button", className: cls }, text);
  b.onclick = async () => { b.disabled = true; say(""); try { await run(); } catch (e) { fail(e); } finally { b.disabled = false; } };
  return b;
};
// Asks in a dialog; returns the values, or null when it is cancelled.
export function ask(title, action, ...fields) {
  const inputs = fields.map(([label, type, value]) => h("input", { type, value: value || "", required: true, autocomplete: type === "password" ? "current-password" : "off", "aria-label": label }));
  $("askForm").replaceChildren(h("h3", {}, title), ...fields.map(([label], i) => h("label", {}, label, inputs[i])),
    h("div", { className: "row" }, h("button", { value: "ok", className: "main" }, action), h("button", { value: "", type: "button", onclick: () => $("ask").close("") }, "Cancel")));
  $("ask").returnValue = "";
  $("ask").showModal();
  return new Promise(done => $("ask").onclose = () => { const v = $("ask").returnValue === "ok" ? inputs.map(i => i.value) : null; $("askForm").replaceChildren(); done(v); });
}
export const date = s => s ? new Date(s * 1000).toLocaleDateString() : "never";
export function save(data, name) {
  const url = URL.createObjectURL(new Blob([data]));
  h("a", { href: url, download: name }).click();
  setTimeout(() => URL.revokeObjectURL(url), 60000);
}
export const field = (label, input) => h("label", {}, label, input);
export function header(me, page) {
  $("who").replaceChildren(me ? h("nav", {}, ...[["Vaults", "/vaults"], [me.username, "/"]].map(([text, href]) => h("a", { href, ...(href === page && { "aria-current": "page" }) }, text))) : "");
}
