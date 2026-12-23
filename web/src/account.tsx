import { useState } from "react";
import { api, ApiError, type Me, type Passkey } from "./api";
import { forget } from "./keys";
import { Act, date, Input, useData, useShell } from "./ui";

const canUse = "PublicKeyCredential" in window && "parseCreationOptionsFromJSON" in PublicKeyCredential;
interface Step<T> { state: string; options: T }

export function Login({ waiting, reload }: { waiting: boolean; reload: () => Promise<void> }) {
  const { say, ask } = useShell(), [username, setUsername] = useState(""), [password, setPassword] = useState("");
  const send = (path: string) => api(path, { username: username.trim(), password });
  const register = async () => {
    try { await send("register"); } catch (e) {
      if (!(e instanceof ApiError) || e.status !== 403) throw e;
      const v = await ask("This server needs an invite code", "Make account", { label: "Invite code" });
      if (!v) return;
      await api("register", { username: username.trim(), password, invite: v[0]!.trim() });
    }
    await send("login"); await reload();
    say("Account made. Under your name you can add a passkey, so that you don't need the password.");
  };
  const passkey = async () => {
    const { state, options } = await api<Step<PublicKeyCredentialRequestOptionsJSON>>("passkey-login/options", {});
    const credential = await navigator.credentials.get({ publicKey: PublicKeyCredential.parseRequestOptionsFromJSON(options) }) as PublicKeyCredential;
    await api("passkey-login", { state, credential: credential.toJSON() });
    await reload();
  };
  return <>
    <h2>{waiting ? "Log in to connect your computer" : "Log in"}</h2>
    {canUse ? <><p className="soft">Use Windows Hello, your fingerprint, your phone or a security key.</p><Act main run={passkey}>Log in with a passkey</Act></>
      : <p>This browser is too old for passkeys here. Update it, or use your password.</p>}
    <h3 className="or">With a password</h3>
    <Input label="Username" autoComplete="username webauthn" autoCapitalize="none" value={username} onChange={e => setUsername(e.target.value)} />
    <Input label="Password" type="password" autoComplete="current-password" value={password} onChange={e => setPassword(e.target.value)} />
    <div className="row">
      <Act run={async () => { await send("login"); await reload(); }}>Log in</Act>
      <Act run={register}>Make a new account</Act>
    </div>
  </>;
}

/** Approves "remote login" of the command line. The code comes from the address it opened. */
export function ConnectComputer({ code, done }: { code: string; done: () => void }) {
  const { say } = useShell();
  return <section>
    <h2>Connect a command window?</h2>
    <p className="code">{code}</p>
    <p>Approve only if you started this yourself and your command window shows the same code. Whoever has this code gets into your account.</p>
    <div className="row">
      <Act main run={async () => { await api("device/approve", { code }); done(); say("Approved. Go back to the command window."); }}>Approve</Act>
      <Act run={() => { done(); say("Not approved."); }}>Don't approve</Act>
    </div>
  </section>;
}

export function Account({ me, reload }: { me: Me; reload: () => Promise<void> }) {
  const { say, ask } = useShell(), [version, setVersion] = useState(0);
  const keys = useData(() => api<Passkey[]>("passkeys"), version), changed = () => setVersion(v => v + 1);
  const password = { label: "Your password", type: "password" } as const;

  const add = async () => {
    const v = await ask("Add a passkey", "Continue", { label: "A name for this device", value: "This computer" }, password);
    if (!v) return;
    const { state, options } = await api<Step<PublicKeyCredentialCreationOptionsJSON>>("passkeys/options", { password: v[1] });
    const credential = await navigator.credentials.create({ publicKey: PublicKeyCredential.parseCreationOptionsFromJSON(options) }) as PublicKeyCredential;
    await api("passkeys", { state, name: v[0], credential: credential.toJSON() });
    changed(); say("Passkey added. Next time, log in with it instead of your password.");
  };
  const remove = async (k: Passkey) => {
    const v = await ask(`Remove ${k.name}?`, "Remove passkey", password);
    if (!v) return;
    await api(`passkeys/${k.id}/remove`, { password: v[0] });
    changed(); say("Passkey removed. Delete it on your device too.");
  };
  const toggle = async () => {
    const word = me.password_login ? "Turn off" : "Turn on", v = await ask(`${word} password login?`, word, password);
    if (!v) return;
    await api("me/password-login", { enabled: !me.password_login, password: v[0] }, "PUT");
    await reload();
  };
  const logout = async (path: string) => { await api(path, {}); forget(); await reload(); };
  if (!keys) return null;
  return <>
    <section>
      <h3>Passkeys</h3>
      {!keys.length && <p>You have none yet. A passkey is safer than a password: a false copy of this site can't steal it.</p>}
      {keys.map(k => <div className="row line" key={k.id}>
        <span><strong>{k.name}</strong><div className="soft">Added {date(k.created)}, last used {date(k.last_used)}</div></span>
        <Act run={() => remove(k)}>Remove</Act>
      </div>)}
      {keys.length === 1 && <p className="soft">Add one on a second device, so that losing this one doesn't lock you out.</p>}
      {canUse ? <Act main={!keys.length} run={add}>Add a passkey</Act> : <p>Update this browser to add a passkey.</p>}
    </section>
    <section>
      <h3>Password login</h3>
      <p>{me.password_login ? "On. Someone who learns your password can log in." : "Off. Only your passkeys can log in. The password still confirms changes on this page."}</p>
      <Act run={toggle}>{me.password_login ? "Turn off password login" : "Turn on password login"}</Act>
    </section>
    <section>
      <h3>Sessions</h3>
      <div className="row">
        <Act run={() => logout("logout")}>Log out</Act>
        <Act run={async () => { await logout("logout-everywhere"); say("Every browser and command window is logged out."); }}>Log out everywhere</Act>
      </div>
    </section>
  </>;
}
