"""Guardian key pairs, and boxes that only one guardian can open.

A box carries a guardian's bundle over e-mail or chat. Its random file key is
encrypted with HPKE (RFC 9180) using ML-KEM-768 + X25519. An attacker has to
break both, so a recorded box stays safe even if quantum computers break X25519.

box = "QBOX1\\n" | SHA-256 of the public key(32) | HPKE(file key) | encrypted stream

A box hides its content. It does not prove who made it.
"""

import base64
import hashlib
import json
import secrets
import shutil

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.mlkem import (
    MLKEM768PrivateKey,
    MLKEM768PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hpke import (
    AEAD,
    KDF,
    KEM,
    MLKEM768X25519PrivateKey,
    MLKEM768X25519PublicKey,
    Suite,
)

from . import VaultError
from .share import passphrase_key
from .stream import CHUNK, DecryptReader, EncryptWriter

MAGIC = b"QBOX1\n"
PUBLIC_FORMAT = "quorumvault-public-key-1"
PRIVATE_FORMAT = "quorumvault-private-key-1"
SUITE = Suite(KEM.MLKEM768_X25519, KDF.HKDF_SHA256, AEAD.AES_256_GCM)
INFO = b"quorumvault/box/v1"
SEALED_KEY = KEM.MLKEM768_X25519.enc_length() + 32 + 16
MLKEM_PUBLIC, MLKEM_SEED = 1184, 64


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def _load(text: str, wanted: str) -> dict:
    try:
        data = json.loads(text)
        if data["format"] != wanted:
            raise ValueError
        return data
    except (ValueError, KeyError, TypeError):
        kind = "public (.qpub)" if wanted == PUBLIC_FORMAT else "private (.qkey)"
        raise VaultError(f"This is not a QuorumVault {kind} key file.") from None


class PublicKey:
    def __init__(self, name: str, raw: bytes):
        try:
            self._key = MLKEM768X25519PublicKey(
                MLKEM768PublicKey.from_public_bytes(raw[:MLKEM_PUBLIC]),
                X25519PublicKey.from_public_bytes(raw[MLKEM_PUBLIC:]))
        except ValueError:
            raise VaultError("The public key is damaged.") from None
        self.name, self.raw = name, raw
        self.digest = hashlib.sha256(raw).digest()

    @property
    def fingerprint(self) -> str:
        """160 bits, short enough to read out on a phone call."""
        text = base64.b32encode(self.digest[:20]).decode()
        return " ".join(text[i:i + 4] for i in range(0, len(text), 4))

    def dump(self) -> str:
        return json.dumps({"format": PUBLIC_FORMAT, "name": self.name, "key": _b64(self.raw)},
                          ensure_ascii=False, indent=1)

    @classmethod
    def load(cls, text: str) -> "PublicKey":
        data = _load(text, PUBLIC_FORMAT)
        try:
            return cls(str(data["name"]), base64.b64decode(data["key"], validate=True))
        except (ValueError, KeyError, TypeError):
            raise VaultError("The public key file is damaged.") from None


def generate(name: str, passphrase: str) -> tuple[PublicKey, str]:
    """Return the public key, and the private key file locked by a passphrase."""
    mlkem, x25519 = MLKEM768PrivateKey.generate(), X25519PrivateKey.generate()
    public = PublicKey(name, mlkem.public_key().public_bytes_raw()
                       + x25519.public_key().public_bytes_raw())
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    sealed = AESGCM(passphrase_key(passphrase, salt)).encrypt(
        nonce, mlkem.private_bytes_raw() + x25519.private_bytes_raw(), public.raw)
    private = json.dumps({
        "format": PRIVATE_FORMAT, "name": name, "public": _b64(public.raw),
        "salt": _b64(salt), "nonce": _b64(nonce), "sealed": _b64(sealed),
    }, ensure_ascii=False, indent=1)
    return public, private


def _unlock(private: str, passphrase: str) -> tuple[bytes, MLKEM768X25519PrivateKey]:
    data = _load(private, PRIVATE_FORMAT)
    try:
        public, salt, nonce, sealed = (
            base64.b64decode(data[k], validate=True) for k in ("public", "salt", "nonce", "sealed"))
        seeds = AESGCM(passphrase_key(passphrase, salt)).decrypt(nonce, sealed, public)
        return hashlib.sha256(public).digest(), MLKEM768X25519PrivateKey(
            MLKEM768PrivateKey.from_seed_bytes(seeds[:MLKEM_SEED]),
            X25519PrivateKey.from_private_bytes(seeds[MLKEM_SEED:]))
    except InvalidTag:
        raise VaultError("Wrong passphrase, or the private key file is damaged.") from None
    except (ValueError, KeyError, TypeError):
        raise VaultError("The private key file is damaged.") from None


def box(source, target, recipient: PublicKey) -> None:
    """Encrypt the file object `source` to `target` for one guardian."""
    file_key = secrets.token_bytes(32)
    target.write(MAGIC + recipient.digest
                 + SUITE.encrypt(file_key, recipient._key, INFO + recipient.digest))
    writer = EncryptWriter(target, file_key)
    shutil.copyfileobj(source, writer, CHUNK)
    writer.finish()


def unbox(source, target, private: str, passphrase: str) -> None:
    """Decrypt a box. If this raises, throw away whatever is in `target`."""
    if source.read(len(MAGIC)) != MAGIC:
        raise VaultError("This is not a QuorumVault box (.qbox).")
    digest, sealed_key = source.read(32), source.read(SEALED_KEY)
    own_digest, key = _unlock(private, passphrase)
    if digest != own_digest:
        raise VaultError("This box was made for a different key.")
    try:
        file_key = SUITE.decrypt(sealed_key, key, INFO + digest)
    except (InvalidTag, ValueError):
        raise VaultError("The box is damaged or was modified.") from None
    shutil.copyfileobj(DecryptReader(source, file_key), target, CHUNK)
