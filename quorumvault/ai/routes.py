"""Dashboard API for questions. One vault at a time is open, and only in memory."""

import json
import secrets
import threading
from typing import Callable, Iterator

from fastapi import APIRouter
from fastapi.responses import StreamingResponse
from pydantic import BaseModel

from .. import VaultError, vault as v
from .assistant import Library, ask
from .ollama import Ollama

IDLE_SECONDS = 15 * 60


class ShareIn(BaseModel):
    code: str
    passphrase: str | None = None


class OpenIn(BaseModel):
    vault: str
    shares: list[ShareIn]
    embed_model: str | None = None


class AskIn(BaseModel):
    room: str
    question: str
    model: str


class Room:
    """The opened documents. They are dropped by lock(), or after some idle time."""

    def __init__(self):
        self._guard = threading.Lock()
        self._id: str | None = None
        self._library: Library | None = None
        self._timer: threading.Timer | None = None
        self.models: set[str] = set()

    def fill(self, library: Library) -> str:
        self.lock()
        with self._guard:
            self._id, self._library = secrets.token_urlsafe(16), library
            self._restart()
            return self._id

    def _restart(self) -> None:
        if self._timer:
            self._timer.cancel()
        self._timer = threading.Timer(IDLE_SECONDS, self.lock)
        self._timer.daemon = True
        self._timer.start()

    def is_open(self, id: str) -> bool:
        return self._id is not None and secrets.compare_digest(self._id.encode(), id.encode())

    def enter(self, id: str) -> Library:
        with self._guard:
            if not self.is_open(id):
                raise VaultError("The documents are locked. Open the vault again.")
            self._restart()
            return self._library

    def lock(self) -> bool:
        with self._guard:
            was_open, self._id, self._library = self._id is not None, None, None
            if self._timer:
                self._timer.cancel()
            models, self.models = self.models, set()
        for name in models:
            Ollama().unload(name)
        return was_open


def _lines(events: Iterator[dict]) -> StreamingResponse:
    """One JSON object per line. An error in the middle becomes the last line."""
    def run():
        try:
            for event in events:
                yield json.dumps(event, ensure_ascii=False) + "\n"
        except VaultError as e:
            yield json.dumps({"error": str(e)}, ensure_ascii=False) + "\n"
    return StreamingResponse(run(), media_type="application/x-ndjson")


def router(vault_path: Callable, pairs: Callable, log) -> APIRouter:
    routes, room = APIRouter(prefix="/api/ai"), Room()

    @routes.get("/models")
    def models():
        return Ollama().models()

    @routes.post("/open")
    def open_room(body: OpenIn):
        path = vault_path(body.vault)
        shares, who = pairs(v.read_header(path), body.shares)
        ollama = Ollama()
        if body.embed_model:
            ollama.require_local(body.embed_model, "embed")
        try:
            files = v.read_files(path, shares)
        except VaultError as e:
            log.add("open refused", vault=path.stem, guardians=who, reason=str(e))
            raise
        log.add("opened for questions", vault=path.stem, guardians=who)

        def build():
            steps: list[str] = []
            result: list = []

            def work():
                try:
                    result.append(Library(files, ollama, body.embed_model, steps.append))
                except Exception as e:
                    result.append(e if isinstance(e, VaultError) else VaultError("Reading failed."))

            worker = threading.Thread(target=work, daemon=True)
            worker.start()
            shown = 0
            while worker.is_alive():
                worker.join(0.3)
                if len(steps) > shown:
                    shown = len(steps)
                    yield {"status": steps[-1]}
            if isinstance(result[0], VaultError):
                raise result[0]
            id = room.fill(result[0])
            if body.embed_model:
                room.models.add(body.embed_model)
            yield {"room": id, "vault": path.stem, "files": result[0].files}

        return _lines(build())

    @routes.post("/ask")
    def ask_question(body: AskIn):
        library, ollama = room.enter(body.room), Ollama()
        ollama.require_local(body.model, "chat")
        room.models.add(body.model)

        def answer():
            for event in ask(library, ollama, body.model, body.question):
                if not room.is_open(body.room):
                    raise VaultError("The documents were locked.")
                yield event

        return _lines(answer())

    @routes.post("/lock")
    def lock_room():
        if room.lock():
            log.add("questions locked")
        return {"ok": True}

    return routes
