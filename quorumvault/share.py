"""One guardian's share as a printable code.

body = version(1) vault_id(8) epoch(2) group(1) member(1) flags(1) | data
code = "QVS1-" + base32(body | Ed25519 signature(64) | SHA-256 checksum(4))

data is the 32-byte share or, with a passphrase,
salt(16) nonce(12) AES-256-GCM(share)(48).
"""

import base64
import hashlib
import secrets
import struct
import unicodedata
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from . import VaultError

PREFIX = "QVS1"
HEAD = struct.Struct(">B8sHBBB")
SIGN_CONTEXT = b"quorumvault/share/v1\0"
PROTECTED = 1


def passphrase_key(passphrase: str, salt: bytes) -> bytes:
    # NFKC: the same Tamil or accented text typed on another device must match.
    text = unicodedata.normalize("NFKC", passphrase).encode()
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(text)


@dataclass(frozen=True)
class Share:
    vault_id: bytes
    epoch: int
    group: int
    member: int
    flags: int
    data: bytes
    signature: bytes = b""

    @property
    def protected(self) -> bool:
        return bool(self.flags & PROTECTED)

    def _head(self) -> bytes:
        return HEAD.pack(1, self.vault_id, self.epoch, self.group, self.member, self.flags)

    @classmethod
    def create(cls, signer: Ed25519PrivateKey, vault_id: bytes, epoch: int, group: int,
               member: int, secret: bytes, passphrase: str | None = None) -> "Share":
        flags = PROTECTED if passphrase else 0
        head = cls(vault_id, epoch, group, member, flags, b"")._head()
        data = secret
        if passphrase:
            salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
            key = passphrase_key(passphrase, salt)
            data = salt + nonce + AESGCM(key).encrypt(nonce, secret, head)
        signature = signer.sign(SIGN_CONTEXT + head + data)
        return cls(vault_id, epoch, group, member, flags, data, signature)

    def verify(self, public_key: bytes) -> bool:
        try:
            Ed25519PublicKey.from_public_bytes(public_key).verify(
                self.signature, SIGN_CONTEXT + self._head() + self.data)
            return True
        except InvalidSignature:
            return False

    def reveal(self, passphrase: str | None = None) -> bytes:
        if not self.protected:
            return self.data
        if not passphrase:
            raise VaultError("This share needs its passphrase.")
        salt, nonce, sealed = self.data[:16], self.data[16:28], self.data[28:]
        try:
            return AESGCM(passphrase_key(passphrase, salt)).decrypt(nonce, sealed, self._head())
        except InvalidTag:
            raise VaultError("Wrong passphrase for this share.") from None

    def encode(self) -> str:
        raw = self._head() + self.data + self.signature
        raw += hashlib.sha256(raw).digest()[:4]
        text = base64.b32encode(raw).decode().rstrip("=")
        return "-".join([PREFIX] + [text[i:i + 8] for i in range(0, len(text), 8)])

    @classmethod
    def decode(cls, code: str) -> "Share":
        text = "".join(code.split()).replace("-", "").upper()
        if not text.startswith(PREFIX):
            raise VaultError("Not a QuorumVault share: the code must start with QVS1.")
        text = text[len(PREFIX):]
        try:
            raw = base64.b32decode(text + "=" * (-len(text) % 8))
        except ValueError:
            raise VaultError("Share code has a wrong character or is incomplete.") from None
        raw, checksum = raw[:-4], raw[-4:]
        if hashlib.sha256(raw).digest()[:4] != checksum:
            raise VaultError("Share code has a typing mistake (checksum mismatch).")
        head, data, signature = raw[:HEAD.size], raw[HEAD.size:-64], raw[-64:]
        if len(raw) < HEAD.size + 64:
            raise VaultError("Share code is too short.")
        version, vault_id, epoch, group, member, flags = HEAD.unpack(head)
        expected = 76 if flags & PROTECTED else 32
        if version != 1 or flags & ~PROTECTED or len(data) != expected:
            raise VaultError("Share was made by an unsupported version.")
        return cls(vault_id, epoch, group, member, flags, data, signature)
