"""Chunked AES-256-GCM (the STREAM construction), so large files need little RAM.

nonce = 7 zero bytes | 4-byte chunk number | 1-byte "last chunk" flag

The number stops chunks from being reordered and the flag stops the file from
being cut short. The zero prefix is safe because each key encrypts one stream.
"""

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import VaultError

CHUNK = 1024 * 1024
TAG = 16


def _nonce(index: int, last: bool) -> bytes:
    return bytes(7) + index.to_bytes(4, "big") + bytes([last])


class EncryptWriter:
    """File-like object: write plaintext in, ciphertext goes to `raw`."""

    def __init__(self, raw, key: bytes):
        self._raw, self._aead = raw, AESGCM(key)
        self._buffer, self._index = bytearray(), 0

    def write(self, data) -> int:
        self._buffer += data
        # Strictly greater: the final chunk must stay here until finish().
        while len(self._buffer) > CHUNK:
            self._emit(bytes(self._buffer[:CHUNK]), last=False)
            del self._buffer[:CHUNK]
        return len(data)

    def finish(self) -> None:
        self._emit(bytes(self._buffer), last=True)
        self._buffer.clear()

    def _emit(self, chunk: bytes, last: bool) -> None:
        self._raw.write(self._aead.encrypt(_nonce(self._index, last), chunk, None))
        self._index += 1


class DecryptReader:
    """File-like object: every byte it returns has been authenticated."""

    def __init__(self, raw, key: bytes):
        self._raw, self._aead = raw, AESGCM(key)
        self._buffer, self._index, self._done = bytearray(), 0, False
        self._next = raw.read(CHUNK + TAG)

    def read(self, size: int = -1) -> bytes:
        while not self._done and (size < 0 or len(self._buffer) < size):
            current, self._next = self._next, self._raw.read(CHUNK + TAG)
            last = not self._next
            try:
                self._buffer += self._aead.decrypt(_nonce(self._index, last), current, None)
            except (InvalidTag, ValueError):
                raise VaultError("Vault data is damaged, cut short or modified.") from None
            self._index += 1
            self._done = last
        size = len(self._buffer) if size < 0 else size
        out = bytes(self._buffer[:size])
        del self._buffer[:size]
        return out

    def drain(self) -> None:
        """Read to the end, which proves that nothing was cut off."""
        while self.read(CHUNK):
            pass
