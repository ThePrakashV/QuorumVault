"""A log in which every entry contains the hash of the entry before it.

Changing, removing or reordering an entry breaks the chain after it. Someone
who can write to the file could still cut off the end or rebuild the whole
chain, so note the latest hash somewhere else and pass it to verify().
"""

import hashlib
import json
import threading
from datetime import datetime, timezone
from pathlib import Path

from . import VaultError

START = "0" * 64


def _hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "hash"}
    text = json.dumps(body, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()


class AuditLog:
    def __init__(self, path: Path):
        self.path, self._lock = path, threading.Lock()

    def verify(self, known_hash: str | None = None) -> list[dict]:
        """Return all entries, or raise at the first one that doesn't fit."""
        entries, previous = [], START
        lines = self.path.read_text(encoding="utf-8").splitlines() if self.path.exists() else []
        for number, line in enumerate(lines, 1):
            try:
                entry = json.loads(line)
                good = (entry["n"] == number and entry["previous"] == previous
                        and entry["hash"] == _hash(entry))
            except (ValueError, KeyError, TypeError):
                good = False
            if not good:
                raise VaultError(f"The activity log was changed at entry {number}.")
            entries.append(entry)
            previous = entry["hash"]
        if known_hash and known_hash not in {e["hash"] for e in entries}:
            raise VaultError("The hash you noted is not in this log. "
                             "The log was cut short or replaced.")
        return entries

    def add(self, event: str, **details) -> None:
        with self._lock:
            entries = self.verify()
            entry = {
                "n": len(entries) + 1,
                "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                "event": event, "details": details,
                "previous": entries[-1]["hash"] if entries else START,
            }
            entry["hash"] = _hash(entry)
            with open(self.path, "a", encoding="utf-8", newline="\n") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
