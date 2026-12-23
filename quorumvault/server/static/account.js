import { $, act, api, ask, date, fail, h, header, say } from "./ui.js";

const code = new URLSearchParams(location.hash.slice(1)).get("code") || "";
if (location.hash) history.replaceState(null, "", "/");
let waiting = /^[A-Z]{4}-[A-Z]{4}$/.test(code) ? code : null;
const canUse = window.PublicKeyCredential && PublicKeyCredential.parseCreationOptionsFromJSON;


async function passkeyLogin() {
  const { state, options } = await api("passkey-login/options", {});
  const credential = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) });
  await api("passkey-login", { state, credential: credential.toJSON() });
  await show();
}
async function addPasskey() {
  const v = await ask("Add a passkey", "Continue", ["A name for this device", "text", "This computer"], ["Your password", "password"]);
  if (!v) return;
  const { state, options } = await api("passkeys/options", { password: v[1] });
  const credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) });
  await api("passkeys", { state, name: v[0], credential: credential.toJSON() });
  await show();
  say("Passkey added. Next time, log in with it instead of your password.");
}

function loginView() {
  const name = h("input", { autocomplete: "username webauthn", autocapitalize: "none" }), password = h("input", { type: "password", autocomplete: "current-password" });
  const send = path => api(path, { username: name.value.trim(), password: password.value });
  return [h("h2", {}, waiting ? "Log in to connect your computer" : "Log in"),
    canUse ? h("div", {}, h("p", { className: "soft" }, "Use Windows Hello, your fingerprint, your phone or a security key."), act("Log in with a passkey", passkeyLogin, "main"))
      : h("p", {}, "This browser is too old for passkeys here. Update it, or use your password."),
    h("h3", { className: "or" }, "With a password"), h("label", {}, "Username", name), h("label", {}, "Password", password),
    h("div", { className: "row" }, act("Log in", async () => { await send("login"); await show(); }),
      act("Make a new account", async () => { await send("register"); await send("login"); await show(); say("Account made. Add a passkey now, so that you don't need the password."); }))];
}
async function accountView(me) {
  const keys = await api("passkeys");
  return [
    waiting ? h("section", {}, h("h2", {}, "Connect a command window?"), h("p", { className: "code" }, waiting),
      h("p", {}, "Approve only if you started this yourself and your command window shows the same code. Whoever has this code gets into your account."),
      h("div", { className: "row" }, act("Approve", async () => { await api("device/approve", { code: waiting }); waiting = null; await show(); say("Approved. Go back to the command window."); }, "main"),
        act("Don't approve", async () => { waiting = null; await show(); say("Not approved."); }))) : null,
    h("section", {}, h("h3", {}, "Passkeys"),
      keys.length ? null : h("p", {}, "You have none yet. A passkey is safer than a password: a false copy of this site can't steal it."),
      keys.map(k => h("div", { className: "row line" }, h("span", {}, h("strong", {}, k.name), h("div", { className: "soft" }, `Added ${date(k.created)}, last used ${date(k.last_used)}`)),
        act("Remove", async () => { const v = await ask(`Remove ${k.name}?`, "Remove passkey", ["Your password", "password"]); if (v) { await api(`passkeys/${k.id}/remove`, { password: v[0] }); await show(); say("Passkey removed. Delete it on your device too."); } }))),
      keys.length === 1 ? h("p", { className: "soft" }, "Add one on a second device, so that losing this one doesn't lock you out.") : null,
      canUse ? act("Add a passkey", addPasskey, keys.length ? "" : "main") : h("p", {}, "Update this browser to add a passkey.")),
    h("section", {}, h("h3", {}, "Password login"),
      h("p", {}, me.password_login ? "On. Someone who learns your password can log in." : "Off. Only your passkeys can log in. The password still confirms changes on this page."),
      act(me.password_login ? "Turn off password login" : "Turn on password login", async () => {
        const v = await ask(me.password_login ? "Turn off password login?" : "Turn on password login?", me.password_login ? "Turn off" : "Turn on", ["Your password", "password"]);
        if (v) { await api("me/password-login", { enabled: !me.password_login, password: v[0] }, { method: "PUT" }); await show(); }
      })),
    h("section", {}, h("h3", {}, "Sessions"), h("div", { className: "row" },
      act("Log out", async () => { await api("logout", {}); await show(); }),
      act("Log out everywhere", async () => { await api("logout-everywhere", {}); await show(); say("Every browser and command window is logged out."); })))];
}
async function show() {
  let me = null;
  try { me = await api("me"); } catch (e) { if (e.status !== 401) return fail(e); }
  const parts = me ? await accountView(me) : loginView();
  header(me, "/");
  $("view").replaceChildren(...parts.filter(Boolean));
}
show().catch(fail);
