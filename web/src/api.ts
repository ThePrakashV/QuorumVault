import type { Bytes } from "crypto-core";

export interface Me { username: string; public_key: string | null; password_login: boolean }
export interface VaultInfo { id: string; name: string; owner: string; created: number }
export interface MyVault extends VaultInfo { guardians: { username: string; received: number | null }[] }
export interface InboxItem { box: string; received: number | null; vault: VaultInfo }
export interface Passkey { id: number; name: string; created: number; last_used: number | null }
export interface OpenRequest {
  id: string; vault: { id: string; name: string; owner: string }; requester: string; reason: string;
  created: number; expires: number; guardians: { username: string; approved: boolean | null }[]; my_boxes: string[]; can_cancel: boolean;
}

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message); }
}

async function send(path: string, body?: unknown, method = body ? "POST" : "GET"): Promise<Response> {
  const json = body !== undefined && !(body instanceof FormData);
  let r: Response;
  try {
    r = await fetch("/v1/" + path, {
      method, headers: { "X-Requested-With": "quorumvault", ...(json && { "Content-Type": "application/json" }) },
      body: json ? JSON.stringify(body) : body as FormData | undefined,
    });
  } catch { throw new ApiError("The server can't be reached. Check that it is running.", 0); }
  if (r.ok) return r;
  const { detail } = await r.json().catch(() => ({})) as { detail?: string | { loc: string[]; msg: string }[] };
  throw new ApiError(typeof detail === "string" ? detail : detail?.[0] ? `${detail[0].loc.at(-1)}: ${detail[0].msg}` : `Error ${r.status}`, r.status);
}
export const api = async <T = unknown>(path: string, body?: unknown, method?: string): Promise<T> => (await send(path, body, method)).json();
export const bytes = async (path: string): Promise<Bytes> => new Uint8Array(await (await send(path)).arrayBuffer());

// Calls tell() whenever the server says that something changed, and after a lost connection.
export function listen(tell: () => void): () => void {
  let socket: WebSocket, timer = 0, wait = 1000, stopped = false;
  const connect = () => {
    socket = new WebSocket(`${location.protocol === "https:" ? "wss" : "ws"}://${location.host}/v1/live`);
    socket.onopen = () => { wait = 1000; tell(); };
    socket.onmessage = tell;
    socket.onclose = () => { if (!stopped) { timer = window.setTimeout(connect, wait); wait = Math.min(wait * 2, 60000); } };
  };
  connect();
  return () => { stopped = true; clearTimeout(timer); socket.close(); };
}
