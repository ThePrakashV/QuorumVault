"""HTTP API of the server.

Vaults arrive already encrypted, and every share arrives in a box that only its
guardian can open. The server checks this and refuses open bundles. A request
for something that belongs to other people gets 404, the same as for something
that doesn't exist.
"""

import os
import secrets
import shutil
import time
import uuid
from pathlib import Path
from typing import Annotated
from urllib.parse import urlsplit

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    HTTPException,
    Request,
    UploadFile,
    WebSocket,
)
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, sessionmaker
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException
from starlette.requests import HTTPConnection

from .. import VaultError, __version__, vault as v
from ..identity import MAGIC as BOX_MAGIC
from ..identity import PublicKey
from . import auth, passkeys, requests
from .db import LoginSession, StoredBox, StoredVault, User, VaultEvent, connect, upgrade
from .live import Hub

MB = 1024 * 1024
SMALL_BODY = 64 * 1024
HERE = Path(__file__).parent
PAGES = ("/", "/vaults", "/requests", "/account")  # one React app shows all of them
CODE_LETTERS = "BCDFGHJKLMNPQRSTVWXZ"  # no vowels, so no words and nothing to mix up

Username = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9_.-]{2,31}$")]
Password = Annotated[str, Field(min_length=10, max_length=256)]


class Register(BaseModel):
    username: Username
    password: Password
    invite: str = Field("", max_length=100)


class Login(BaseModel):
    username: str = Field(max_length=32)
    password: str = Field(max_length=256)


class CodeIn(BaseModel):
    code: str = Field(max_length=20)


class DeviceIn(BaseModel):
    device: str = Field(max_length=100)


class KeyIn(BaseModel):
    public_key: str
    password: str = Field("", max_length=256)


class LimitBody:
    """Stop large bodies early, and any upload that has no valid login.

    FastAPI reads the whole body before it checks who is asking, so without
    this a stranger could fill the disk.
    """

    def __init__(self, app, max_upload: int, is_logged_in):
        self.app, self.max_upload, self.is_logged_in = app, max_upload, is_logged_in

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        headers = dict(scope["headers"])
        limit, seen = SMALL_BODY, 0
        if headers.get(b"content-type", b"").startswith(b"multipart/"):
            token = auth.token_of(HTTPConnection(scope))
            if not await run_in_threadpool(self.is_logged_in, token):
                return await JSONResponse({"detail": "Log in first."}, 401)(scope, receive, send)
            limit = self.max_upload

        async def counted():
            nonlocal seen
            message = await receive()
            seen += len(message.get("body", b""))
            if seen > limit:
                raise StarletteHTTPException(413, "The upload is too large.")
            return message

        await self.app(scope, counted, send)


def create_app(database_url: str, data: Path, origin: str = "http://localhost:8000",
               max_upload: int = 200 * MB, quota: int = 1024 * MB, invite: str = "") -> FastAPI:
    """`origin` is the address people type, such as https://vault.example.com.

    With `invite`, only people who know that code can make an account.
    """
    site = urlsplit(origin)
    if site.scheme not in ("http", "https") or not site.hostname or site.path.strip("/"):
        raise VaultError("The origin must look like https://vault.example.com")
    origin = origin.rstrip("/")
    data.mkdir(parents=True, exist_ok=True)
    engine = connect(database_url)
    upgrade(engine)
    new_session = sessionmaker(engine, expire_on_commit=False)

    def is_logged_in(token: str | None) -> bool:
        with new_session() as db:
            return auth.find_user(db, token) is not None

    app = FastAPI(title="QuorumVault server", version=__version__)
    app.add_middleware(LimitBody, max_upload=max_upload, is_logged_in=is_logged_in)
    app.state.engine = engine

    @app.exception_handler(VaultError)
    async def vault_error(_, error):
        return JSONResponse({"detail": str(error)}, 400)

    def database():
        with new_session() as db:
            yield db

    Db = Annotated[Session, Depends(database)]

    def current_user(request: Request, db: Db) -> User:
        user = auth.find_user(db, auth.token_of(request))
        if not user:
            raise HTTPException(401, "Log in first.")
        return user

    Me = Annotated[User, Depends(current_user)]

    def note(db: Session, vault: StoredVault, user: User, event: str) -> None:
        db.add(VaultEvent(stored_vault_id=vault.id, username=user.username,
                          event=event, time=int(time.time())))

    def own_vault(db: Session, me: User, id: str) -> StoredVault:
        vault = db.get(StoredVault, id)
        if not vault or vault.owner_id != me.id:
            raise HTTPException(404, "There is no such vault.")
        return vault

    def vault_info(vault: StoredVault) -> dict:
        return {"id": vault.id, "name": vault.name, "owner": vault.owner.username,
                "vault_id": vault.vault_id, "epoch": vault.epoch, "created": vault.created}

    def logged_in(request: Request, db: Session, user_id: int) -> JSONResponse:
        """Start a session: a cookie for our page, a token for the command line."""
        token = auth.start_session(db, user_id)
        if not auth.from_our_page(request):
            return JSONResponse({"token": token})
        response = JSONResponse({"ok": True})
        response.set_cookie(auth.COOKIE, token, max_age=auth.SESSION_SECONDS, httponly=True,
                            secure=site.scheme == "https", samesite="strict")
        return response

    hub = Hub()
    app.include_router(passkeys.router(Db, Me, origin, site.hostname, logged_in))
    app.include_router(requests.router(Db, Me, hub, note))

    def find_user_id(token: str | None) -> int | None:
        with new_session() as db:
            user = auth.find_user(db, token)
            return user.id if user else None

    @app.websocket("/v1/live")
    async def live(socket: WebSocket):
        await hub.serve(socket, origin, find_user_id)

    # --- accounts ---

    def page(request: Request):
        if request.headers.get("host") != site.netloc:
            # Passkeys don't work at 127.0.0.1. The browser keeps the part after #.
            return RedirectResponse(origin + request.url.path)
        return FileResponse(HERE / "app.html", headers={
            "Content-Security-Policy":
                "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
                "img-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'none'",
            "Referrer-Policy": "no-referrer", "Cache-Control": "no-cache"})

    for path in PAGES:
        app.get(path, include_in_schema=False)(page)

    @app.get("/static/recover.html", include_in_schema=False)
    def recover_page():
        """The template for offline bundles, as text so that nobody runs it here."""
        return FileResponse(HERE.parent / "recover.html", media_type="text/plain")

    app.mount("/static", StaticFiles(directory=HERE / "static"))

    @app.get("/healthz")
    def health(db: Db):
        db.execute(select(1))
        return {"ok": True}

    @app.post("/v1/register", status_code=201)
    def register(body: Register, request: Request, db: Db):
        auth.check_invite(db, invite, body.invite, auth.address_of(request))
        db.add(User(username=body.username, password_hash=auth.hash_password(body.password),
                    created=int(time.time())))
        try:
            db.commit()
        except IntegrityError:
            raise HTTPException(409, "This username is taken.") from None
        return {"username": body.username}

    @app.post("/v1/login")
    def login(body: Login, request: Request, db: Db):
        user = auth.check_password(db, body.username, body.password,
                                   auth.address_of(request), for_login=True)
        return logged_in(request, db, user.id)

    @app.post("/v1/logout")
    def logout(_: Me, request: Request, db: Db):
        auth.end_session(db, auth.token_of(request))
        response = JSONResponse({"ok": True})
        response.delete_cookie(auth.COOKIE)
        return response

    @app.post("/v1/logout-everywhere")
    def logout_everywhere(me: Me, db: Db):
        db.execute(delete(LoginSession).where(LoginSession.user_id == me.id))
        db.commit()
        response = JSONResponse({"ok": True})
        response.delete_cookie(auth.COOKIE)
        return response

    @app.get("/v1/me")
    def whoami(me: Me):
        return {"username": me.username, "public_key": me.public_key,
                "password_login": me.password_login}

    # --- logging in the command line through the browser ---

    @app.post("/v1/device")
    def device_start(request: Request, db: Db):
        letters = "".join(secrets.choice(CODE_LETTERS) for _ in range(8))
        code = f"{letters[:4]}-{letters[4:]}"
        return {"device": auth.begin(db, "device", code, auth.address_of(request)), "code": code}

    @app.post("/v1/device/approve")
    def device_approve(body: CodeIn, me: Me, db: Db):
        auth.approve(db, body.code.strip().upper(), me)
        return {"ok": True}

    @app.post("/v1/device/token")
    def device_token(body: DeviceIn, db: Db):
        if not auth.is_approved(db, body.device):
            return {"token": None}
        return {"token": auth.start_session(db, auth.finish(db, "device", body.device).user_id)}

    @app.put("/v1/me/key")
    def publish_key(body: KeyIn, me: Me, request: Request, db: Db):
        key = PublicKey.load(body.public_key)
        # A stolen session must not be enough to redirect future shares.
        if me.public_key:
            auth.check_password(db, me.username, body.password, auth.address_of(request))
        me.public_key = PublicKey(me.username, key.raw).dump()
        db.commit()
        return {"fingerprint": key.fingerprint}

    @app.get("/v1/users/{username}/key")
    def user_key(username: str, _: Me, db: Db):
        user = db.scalar(select(User).where(User.username == username))
        if not user or not user.public_key:
            raise HTTPException(404, f"{username} has no public key here.")
        return {"username": user.username, "public_key": user.public_key}

    # --- vaults ---

    def check_box_file(path: Path, guardian: User | None, username: str) -> None:
        if not guardian or not guardian.public_key:
            raise HTTPException(400, f"{username} has no public key here.")
        with open(path, "rb") as f:
            if f.read(len(BOX_MAGIC)) != BOX_MAGIC:
                raise HTTPException(400, f"The file for {username} is not a locked box (.qbox). "
                                         "The server doesn't take open shares.")
            if f.read(32) != PublicKey.load(guardian.public_key).digest:
                raise HTTPException(400, f"The box for {username} was made for a different key.")

    @app.post("/v1/vaults", status_code=201)
    def store(me: Me, db: Db, name: Annotated[str, Form(min_length=1, max_length=80)],
              vault: UploadFile, guardians: Annotated[list[str], Form()],
              boxes: Annotated[list[UploadFile], File()]):
        if not name.isprintable():
            raise HTTPException(400, "The name has characters that can't be shown.")
        if len(guardians) != len(boxes) or len(boxes) > 255:
            raise HTTPException(400, "Each box needs exactly one guardian.")
        written: list[Path] = []

        def save(upload: UploadFile) -> Path:
            path = data / uuid.uuid4().hex
            written.append(path)
            with open(path, "xb") as out:
                shutil.copyfileobj(upload.file, out, MB)
            return path

        try:
            path = save(vault)
            header = v.read_header(path)
            row = StoredVault(id=path.name, owner_id=me.id, name=name, epoch=header.epoch,
                              vault_id=header.vault_id.hex(), created=int(time.time()), bytes_used=0)
            rows = []
            for username, upload in zip(guardians, boxes):
                guardian = db.scalar(select(User).where(User.username == username))
                box_path = save(upload)
                check_box_file(box_path, guardian, username)
                rows.append(StoredBox(id=box_path.name, stored_vault_id=row.id,
                                      guardian_id=guardian.id))
            row.bytes_used = sum(p.stat().st_size for p in written)
            # Locks this user's row, so parallel uploads can't pass the quota together.
            db.execute(select(User.id).where(User.id == me.id).with_for_update())
            used = db.scalar(select(func.coalesce(func.sum(StoredVault.bytes_used), 0))
                             .where(StoredVault.owner_id == me.id))
            if used + row.bytes_used > quota:
                raise HTTPException(413, "Your storage is full. Delete an old vault first.")
            db.add(row)
            db.flush()
            db.add_all(rows)
            note(db, row, me, "stored")
            db.commit()
            hub.tell((b.guardian_id for b in rows), "vaults")
        except BaseException:
            for p in written:
                p.unlink(missing_ok=True)
            raise
        return vault_info(row)

    @app.get("/v1/vaults")
    def my_vaults(me: Me, db: Db):
        rows = db.scalars(select(StoredVault).where(StoredVault.owner_id == me.id)
                          .order_by(StoredVault.created, StoredVault.id))
        return [{**vault_info(r), "guardians": [
            {"username": b.guardian.username, "received": b.received} for b in r.boxes]}
            for r in rows]

    @app.get("/v1/vaults/{id}/file")
    def vault_file(id: str, me: Me, db: Db):
        vault = db.get(StoredVault, id)
        if not vault or (vault.owner_id != me.id
                         and me.id not in {b.guardian_id for b in vault.boxes}):
            raise HTTPException(404, "There is no such vault.")
        note(db, vault, me, "vault downloaded")
        db.commit()
        return FileResponse(data / vault.id, media_type="application/octet-stream")

    @app.get("/v1/vaults/{id}/events")
    def vault_events(id: str, me: Me, db: Db):
        own_vault(db, me, id)
        rows = db.scalars(select(VaultEvent).where(VaultEvent.stored_vault_id == id)
                          .order_by(VaultEvent.id))
        return [{"username": r.username, "event": r.event, "time": r.time} for r in rows]

    @app.delete("/v1/vaults/{id}")
    def delete_vault(id: str, me: Me, db: Db):
        vault = own_vault(db, me, id)
        files = [data / vault.id, *(data / b.id for b in vault.boxes)]
        people = [b.guardian_id for b in vault.boxes]
        db.delete(vault)
        db.commit()
        hub.tell(people, "vaults")
        for path in files:
            path.unlink(missing_ok=True)
        return {"ok": True}

    # --- guardians ---

    @app.get("/v1/inbox")
    def inbox(me: Me, db: Db):
        rows = db.scalars(select(StoredBox).join(StoredVault).where(StoredBox.guardian_id == me.id)
                          .order_by(StoredVault.created, StoredBox.id))
        return [{"box": r.id, "received": r.received, "vault": vault_info(r.vault)} for r in rows]

    @app.get("/v1/boxes/{id}")
    def box_file(id: str, me: Me, db: Db):
        box = db.get(StoredBox, id)
        if not box or box.guardian_id != me.id:
            raise HTTPException(404, "There is no such box.")
        box.received = box.received or int(time.time())
        note(db, box.vault, me, "share downloaded")
        db.commit()
        hub.tell([box.vault.owner_id], "vaults")
        return FileResponse(data / box.id, media_type="application/octet-stream")

    return app


def run(host: str, port: int) -> None:
    import uvicorn
    data = Path(os.environ.get("QUORUMVAULT_DATA", "server-data"))
    url = os.environ.get("QUORUMVAULT_DATABASE_URL",
                         f"sqlite:///{(data / 'quorumvault.db').as_posix()}")
    origin = os.environ.get("QUORUMVAULT_ORIGIN", f"http://localhost:{port}")
    invite = os.environ.get("QUORUMVAULT_INVITE", "")
    if not invite and urlsplit(origin).hostname != "localhost":
        print("Warning: QUORUMVAULT_INVITE is not set, so anyone can make an account.", flush=True)
    app = create_app(url, data / "files", origin, invite=invite)
    print(f"QuorumVault server: {origin}   API page: {origin}/docs", flush=True)
    uvicorn.run(app, host=host, port=port)
