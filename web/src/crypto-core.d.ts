// The functions of core.js, which the app loads as /static/crypto.js.
declare module "crypto-core" {
  export type Bytes = Uint8Array<ArrayBuffer>;
  export interface Group { name: string; threshold: number; members: string[] }
  export interface Policy { need: number; groups: Group[] }
  export interface Vault extends Policy { id: string; epoch: number }
  export interface Share { group: number; member: number; locked: boolean }
  export interface PublicKey { name: string; text: string; fingerprint: string }
  export interface PrivateKey { readonly digest: Bytes }

  export function generateKey(name: string, passphrase: string): Promise<{ publicText: string; privateText: string }>;
  export function loadPublic(text: string): Promise<PublicKey>;
  export function publicOf(privateText: string): Promise<PublicKey>;
  export function unlockPrivate(privateText: string, passphrase: string): Promise<PrivateKey>;
  export function box(data: Bytes, recipient: PublicKey): Promise<Bytes>;
  export function unbox(box: Bytes, key: PrivateKey): Promise<Bytes>;
  export function checkPolicy(policy: Policy): void;
  export function seal(files: { name: string; bytes: Bytes }[], policy: Policy): Promise<{ vault: Bytes; shares: { group: string; member: string; code: string }[] }>;
  export function bundle(vault: Bytes, share: { group: string; member: string; code: string }, policy: Policy, recoverPage: string): Bytes;
  export function shareText(bytes: Bytes): string;
  export function findCode(text: string): string;
  export function parseShare(code: string): Promise<Share>;
  export function checkShare(vault: Vault, share: Share): Promise<boolean>;
  export function parseVault(bytes: Bytes): Vault;
  export function choose(vault: Vault, shares: Share[]): Share[][] | null;
  export function decryptVault(vault: Vault, chosen: Share[][], passOf: (share: Share) => string): Promise<{ name: string; body: Bytes }[]>;
}
