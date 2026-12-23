"""The vault file, and the key hierarchy that opens it.

    guardians' shares -> group secrets -> master secret     (two-level Shamir)
    master secret --HKDF--> KEK --AES-GCM--> DEK            (envelope encryption)
    DEK --HKDF--> payload key, and Ed25519 share-signing key

file = "QVLT1\\n" | header length(4) | header JSON | nonce(12) | wrapped DEK(48) | payload

The bytes before the nonce are authenticated when the DEK is unwrapped, so the
header can be read by anyone but not changed. The payload depends only on the
DEK, which is why refresh() can replace every share without re-encrypting it.
"""

import json
import os
import re
import secrets
import shutil
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import VaultError, shamir
from .share import Share
from .stream import CHUNK, DecryptReader, EncryptWriter

MAGIC = b"QVLT1\n"
MAX_HEADER = 1024 * 1024


@dataclass(frozen=True)
class Group:
    name: str
    threshold: int
    members: list[str]


@dataclass(frozen=True)
class Policy:
    """`need` groups must agree; a group agrees when `threshold` members do."""
    need: int
    groups: list[Group]

    def check(self) -> None:
        if not 1 <= self.need <= len(self.groups) <= 255:
            raise VaultError(f"--need must be between 1 and {len(self.groups)}.")
        for g in self.groups:
            if not 1 <= g.threshold <= len(g.members) <= 255:
                raise VaultError(
                    f"Group {g.name}: {g.threshold} of {len(g.members)} is not possible.")
            if len(set(g.members)) != len(g.members):
                raise VaultError(f"Group {g.name}: two members have the same name.")
        if len({g.name for g in self.groups}) != len(self.groups):
            raise VaultError("Two groups have the same name.")

    @property
    def fewest_people(self) -> int:
        return sum(sorted(g.threshold for g in self.groups)[:self.need])

    def as_dict(self) -> dict:
        return {"need": self.need, "groups": [vars(g) for g in self.groups]}


@dataclass(frozen=True)
class Header:
    vault_id: bytes
    epoch: int
    created: str
    public_key: bytes
    policy: Policy
    raw: bytes          # exact authenticated bytes
    nonce: bytes
    wrapped: bytes


def _hkdf(key: bytes, salt: bytes, info: str) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, info.encode()).derive(key)


def _signer(dek: bytes, vault_id: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(_hkdf(dek, vault_id, "quorumvault/sign/v1"))


def _check_types(h: dict) -> None:
    """The header may come from a stranger, and JSON allows any type anywhere."""
    groups = h["groups"]
    good = (re.fullmatch("[0-9a-f]{16}", h["id"]) and re.fullmatch("[0-9a-f]{64}", h["public_key"])
            and type(h["epoch"]) is int and 1 <= h["epoch"] <= 65535
            and type(h["created"]) is str and type(h["need"]) is int
            and type(groups) is list and all(
                type(g["name"]) is str and type(g["threshold"]) is int
                and type(g["members"]) is list and all(type(m) is str for m in g["members"])
                for g in groups))
    if not good:
        raise ValueError


def _read_header(f) -> Header:
    try:
        if f.read(len(MAGIC)) != MAGIC:
            raise VaultError("This is not a QuorumVault file.")
        size = f.read(4)
        length = int.from_bytes(size, "big")
        if length > MAX_HEADER:
            raise ValueError
        body = f.read(length)
        h = json.loads(body)
        if h["chunk"] != CHUNK:
            raise ValueError
        _check_types(h)
        policy = Policy(h["need"], [Group(**g) for g in h["groups"]])
        policy.check()
        nonce, wrapped = f.read(12), f.read(48)
        if len(wrapped) != 48:
            raise ValueError
        return Header(bytes.fromhex(h["id"]), h["epoch"], h["created"],
                      bytes.fromhex(h["public_key"]), policy, MAGIC + size + body,
                      nonce, wrapped)
    except (ValueError, KeyError, TypeError, RecursionError):
        raise VaultError("The vault header is damaged.") from None


def read_header(path: Path) -> Header:
    with open(path, "rb") as f:
        return _read_header(f)


def _new_lock(dek: bytes, vault_id: bytes, epoch: int, created: str, policy: Policy,
              passphrases: dict[tuple[str, str], str]) -> tuple[bytes, list[Share]]:
    """Make a fresh master secret; return the header bytes and all new shares."""
    policy.check()
    signer = _signer(dek, vault_id)
    body = json.dumps({
        "id": vault_id.hex(), "epoch": epoch, "created": created, "chunk": CHUNK,
        "public_key": signer.public_key().public_bytes_raw().hex(), **policy.as_dict(),
    }, ensure_ascii=False).encode()
    if len(body) > MAX_HEADER:
        raise VaultError("Too many guardians, or names that are too long.")
    raw = MAGIC + len(body).to_bytes(4, "big") + body

    master, nonce = secrets.token_bytes(32), secrets.token_bytes(12)
    kek = _hkdf(master, vault_id, "quorumvault/kek/v1")
    wrapped = AESGCM(kek).encrypt(nonce, dek, raw)

    shares = []
    group_secrets = shamir.split(master, policy.need, len(policy.groups))
    for gi, group in enumerate(policy.groups, 1):
        parts = shamir.split(group_secrets[gi], group.threshold, len(group.members))
        for mi, name in enumerate(group.members, 1):
            shares.append(Share.create(signer, vault_id, epoch, gi, mi, parts[mi],
                                       passphrases.get((group.name, name))))
    return raw + nonce + wrapped, shares


def check_share(header: Header, share: Share) -> str | None:
    """Return the reason why a share can't be used, or None when it is good."""
    if share.vault_id != header.vault_id:
        return "belongs to a different vault"
    if share.epoch != header.epoch:
        return f"is from epoch {share.epoch}, but this vault is at epoch {header.epoch}"
    if not share.verify(header.public_key):
        return "has an invalid signature (forged or modified)"
    return None


def _unwrap(header: Header, shares: list[tuple[Share, str | None]]) -> bytes:
    """Rebuild the master secret from (share, passphrase) pairs; return the DEK."""
    by_group: dict[int, dict[int, tuple[Share, str | None]]] = {}
    for share, passphrase in shares:
        problem = check_share(header, share)
        if problem:
            raise VaultError(f"Share {share.group}.{share.member} {problem}.")
        by_group.setdefault(share.group, {})[share.member] = (share, passphrase)

    ready = {}
    for gi, group in enumerate(header.policy.groups, 1):
        have = by_group.get(gi, {})
        if len(have) >= group.threshold and len(ready) < header.policy.need:
            chosen = list(have.items())[:group.threshold]
            ready[gi] = shamir.combine({m: s.reveal(p) for m, (s, p) in chosen})
    if len(ready) < header.policy.need:
        status = ", ".join(f"{g.name} {len(by_group.get(i, {}))}/{g.threshold}"
                           for i, g in enumerate(header.policy.groups, 1))
        raise VaultError(f"Not enough shares. Need {header.policy.need} complete "
                         f"group(s); have: {status}.")
    kek = _hkdf(shamir.combine(ready), header.vault_id, "quorumvault/kek/v1")
    try:
        return AESGCM(kek).decrypt(header.nonce, header.wrapped, header.raw)
    except InvalidTag:
        raise VaultError("The vault header was modified, or a share is wrong.") from None


def _only_files_and_folders(info: tarfile.TarInfo) -> tarfile.TarInfo | None:
    if not (info.isfile() or info.isdir()):
        return None  # links and devices could point outside the vault
    info.uid = info.gid = 0
    info.uname = info.gname = ""
    return info


def _write_atomically(path: Path, write) -> None:
    """Write next to `path`, then rename, so a crash never leaves half a vault."""
    fd, name = tempfile.mkstemp(dir=path.parent, prefix=".quorumvault-")
    try:
        with os.fdopen(fd, "wb") as f:
            write(f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(name, path)
    except BaseException:
        Path(name).unlink(missing_ok=True)
        raise


def seal(sources: list[Path], vault: Path, policy: Policy,
         passphrases: dict[tuple[str, str], str] | None = None) -> list[Share]:
    if vault.exists():
        raise VaultError(f"{vault} already exists.")
    sources = [p.resolve() for p in sources]
    for p in sources:
        if not p.exists():
            raise VaultError(f"{p} was not found.")
    if len({p.name for p in sources}) != len(sources):
        raise VaultError("Two of the items to seal have the same name.")

    dek, vault_id = secrets.token_bytes(32), secrets.token_bytes(8)
    created = datetime.now(timezone.utc).isoformat(timespec="seconds")
    lock, shares = _new_lock(dek, vault_id, 1, created, policy, passphrases or {})

    def write(f):
        f.write(lock)
        payload = EncryptWriter(f, _hkdf(dek, vault_id, "quorumvault/payload/v1"))
        with tarfile.open(fileobj=payload, mode="w|gz", format=tarfile.PAX_FORMAT) as tar:
            for p in sources:
                tar.add(p, arcname=p.name, filter=_only_files_and_folders)
        payload.finish()

    _write_atomically(vault, write)
    return shares


def unseal(vault: Path, shares: list[tuple[Share, str | None]], target: Path) -> None:
    if target.exists():
        raise VaultError(f"{target} already exists. Choose a new folder name.")
    target.parent.mkdir(parents=True, exist_ok=True)
    with open(vault, "rb") as f:
        header = _read_header(f)
        dek = _unwrap(header, shares)
        payload = DecryptReader(f, _hkdf(dek, header.vault_id, "quorumvault/payload/v1"))
        # Extract to a hidden folder first: `target` appears only when the
        # whole file, up to its last chunk, has been authenticated.
        temp = Path(tempfile.mkdtemp(dir=target.parent, prefix=".quorumvault-"))
        try:
            with tarfile.open(fileobj=payload, mode="r|gz") as tar:
                tar.extractall(temp, filter="data")
            payload.drain()
            temp.rename(target)
        except tarfile.TarError as e:
            raise VaultError(f"Could not unpack the vault: {e}") from None
        finally:
            shutil.rmtree(temp, ignore_errors=True)


def read_files(vault: Path, shares: list[tuple[Share, str | None]],
               limit: int = 200 * 1024 * 1024) -> dict[str, bytes]:
    """Decrypt into memory only. Nothing readable is written to the disk."""
    files, total = {}, 0
    with open(vault, "rb") as f:
        header = _read_header(f)
        dek = _unwrap(header, shares)
        payload = DecryptReader(f, _hkdf(dek, header.vault_id, "quorumvault/payload/v1"))
        try:
            with tarfile.open(fileobj=payload, mode="r|gz") as tar:
                for item in tar:
                    if not item.isfile():
                        continue
                    total += item.size
                    if total > limit:
                        raise VaultError(f"The files are larger than {limit // 1024 ** 2} MB. "
                                         "Open the vault into a folder instead.")
                    files[item.name] = tar.extractfile(item).read()
            payload.drain()  # proves that nothing was cut off
        except tarfile.TarError as e:
            raise VaultError(f"Could not unpack the vault: {e}") from None
    return files


def refresh(vault: Path, shares: list[tuple[Share, str | None]], new_vault: Path,
            policy: Policy | None = None,
            passphrases: dict[tuple[str, str], str] | None = None) -> list[Share]:
    """Issue new shares (and maybe a new policy) without touching the payload."""
    if new_vault.exists():
        raise VaultError(f"{new_vault} already exists.")
    with open(vault, "rb") as f:
        header = _read_header(f)
        if header.epoch >= 65535:
            raise VaultError("This vault can't be refreshed again. Seal a new one.")
        dek = _unwrap(header, shares)
        lock, new_shares = _new_lock(dek, header.vault_id, header.epoch + 1, header.created,
                                     policy or header.policy, passphrases or {})

        def write(out):
            out.write(lock)
            shutil.copyfileobj(f, out, CHUNK)

        _write_atomically(new_vault, write)
    return new_shares
