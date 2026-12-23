"""The dashboard: a local web app around the same functions as the command line.

It listens only on 127.0.0.1. Every API call needs a random token, which is in
the address printed at start. The Host check stops DNS-rebinding attacks.
"""

import re
import secrets
import shutil
import tempfile
import webbrowser
from pathlib import Path

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response
from pydantic import BaseModel, Field, ValidationError

from . import VaultError, vault as v
from .ai import routes as ai
from .ai.routes import ShareIn
from .audit import AuditLog
from .bundle import read_share, write_bundles
from .cli import label
from .identity import PublicKey, generate, unbox
from .share import Share

PAGE = Path(__file__).with_name("dashboard.html")
BAD_NAME = re.compile(r'[<>:"/\\|?*\x00-\x1f]|^\.|[. ]$|^(con|prn|aux|nul|com\d|lpt\d)(\.|$)', re.I)


class MemberIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    passphrase: str | None = Field(None, min_length=8)
    public_key: str | None = None


class GroupIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    threshold: int
    members: list[MemberIn]


class PolicyIn(BaseModel):
    need: int
    groups: list[GroupIn]

    def split(self):
        """Return (policy, passphrases, public keys) for the vault functions."""
        policy = v.Policy(self.need, [
            v.Group(g.name.strip(), g.threshold, [m.name.strip() for m in g.members])
            for g in self.groups])
        policy.check()
        people = [((g.name.strip(), m.name.strip()), m) for g in self.groups for m in g.members]
        return (policy, {who: m.passphrase for who, m in people if m.passphrase},
                {who: PublicKey.load(m.public_key) for who, m in people if m.public_key})


class OpenIn(BaseModel):
    vault: str
    shares: list[ShareIn]


class RefreshIn(OpenIn):
    policy: PolicyIn


class IdentityIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    passphrase: str = Field(min_length=8)


class KeyIn(BaseModel):
    public_key: str


def safe_name(name: str) -> str:
    name = name.strip()
    if not name or len(name) > 120 or BAD_NAME.search(name):
        raise VaultError(f'"{name}" can\'t be used as a file name.')
    return name


def create_app(workspace: Path, token: str, hosts: set[str]) -> FastAPI:
    vaults, pending, opened = (workspace / n for n in ("vaults", "pending", "opened"))
    for folder in (vaults, pending, opened):
        folder.mkdir(parents=True, exist_ok=True)
    log = AuditLog(workspace / "activity.jsonl")
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

    @app.middleware("http")
    async def protect(request: Request, call_next):
        if request.headers.get("host") not in hosts:
            return JSONResponse({"detail": "Unknown host."}, 403)
        if request.url.path.startswith("/api/") and not secrets.compare_digest(
                request.headers.get("x-token", "").encode(), token.encode()):
            return JSONResponse({"detail": "Open the address that the serve command printed."}, 401)
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "no-referrer"
        return response

    @app.exception_handler(VaultError)
    async def vault_error(_, error):
        return JSONResponse({"detail": str(error)}, 400)

    @app.exception_handler(ValidationError)
    async def form_error(_, error):
        first = error.errors()[0]
        return JSONResponse({"detail": f"{first['loc'][-1] if first['loc'] else 'Form'}: "
                                       f"{first['msg']}"}, 400)

    def vault_path(name: str) -> Path:
        path = vaults / f"{safe_name(name)}.qvault"
        if not path.is_file():
            raise VaultError(f"There is no vault named {name}.")
        return path

    def bundle_names(name: str) -> list[str]:
        folder = pending / name
        return sorted(p.name for p in folder.iterdir()) if folder.is_dir() else []

    def describe(path: Path) -> dict:
        h = v.read_header(path)
        return {"name": path.stem, "id": h.vault_id.hex(), "epoch": h.epoch,
                "created": h.created, "size": path.stat().st_size,
                "policy": h.policy.as_dict(), "bundles": bundle_names(path.stem)}

    def publish(path: Path, make_shares, keys) -> None:
        """Make the vault and its bundles, or leave neither of them behind."""
        folder = pending / path.stem
        if path.exists() or folder.exists():
            raise VaultError(f"A vault named {path.stem} already exists.")
        shares = make_shares()
        try:
            write_bundles(path, shares, folder, keys)
        except BaseException:
            path.unlink(missing_ok=True)
            shutil.rmtree(folder, ignore_errors=True)
            raise

    def pairs(header: v.Header, items: list[ShareIn]) -> tuple[list, str]:
        result = [(Share.decode(s.code), s.passphrase) for s in items]
        return result, ", ".join(label(header.policy, s) for s, _ in result)

    @app.get("/")
    def page():
        nonce = secrets.token_urlsafe(16)
        return HTMLResponse(PAGE.read_text(encoding="utf-8").replace("__NONCE__", nonce), headers={
            "Content-Security-Policy":
                f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                "connect-src 'self'; img-src data:; form-action 'none'; base-uri 'none'; "
                "frame-ancestors 'none'"})

    @app.get("/api/vaults")
    def list_vaults():
        result = []
        for path in sorted(vaults.glob("*.qvault")):
            try:
                result.append(describe(path))
            except VaultError as e:
                result.append({"name": path.stem, "error": str(e)})
        return result

    @app.post("/api/seal")
    def seal(name: str = Form(), policy: str = Form(), files: list[UploadFile] = File()):
        rules, phrases, keys = PolicyIn.model_validate_json(policy).split()
        path = vaults / f"{safe_name(name)}.qvault"
        with tempfile.TemporaryDirectory(dir=workspace, prefix=".upload-") as temp:
            sources = []
            for f in files:
                target = Path(temp) / safe_name((f.filename or "").replace("\\", "/").split("/")[-1])
                if target.exists():
                    raise VaultError(f"Two files are named {target.name}.")
                with open(target, "wb") as out:
                    shutil.copyfileobj(f.file, out)
                sources.append(target)
            publish(path, lambda: v.seal(sources, path, rules, phrases), keys)
        log.add("sealed", vault=path.stem, files=len(sources),
                rule="; ".join(f"{g.name} {g.threshold}/{len(g.members)}" for g in rules.groups))
        return describe(path)

    @app.post("/api/share")
    def look_at_share(vault: str = Form(), code: str = Form(""), file: UploadFile | None = File(None)):
        header = v.read_header(vault_path(vault))
        share = read_share(file.file.read() if file else code.encode())
        problem = v.check_share(header, share)
        if problem:
            raise VaultError(f"The share of {label(header.policy, share)} {problem}.")
        return {"code": share.encode(), "group": share.group, "member": share.member,
                "who": label(header.policy, share), "protected": share.protected}

    @app.post("/api/open")
    def open_vault(body: OpenIn):
        path = vault_path(body.vault)
        shares, who = pairs(v.read_header(path), body.shares)
        target, n = opened / path.stem, 2
        while target.exists():
            target, n = opened / f"{path.stem} ({n})", n + 1
        try:
            v.unseal(path, shares, target)
        except VaultError as e:
            log.add("open refused", vault=path.stem, guardians=who, reason=str(e))
            raise
        log.add("opened", vault=path.stem, guardians=who)
        return {"folder": str(target.resolve()),
                "files": sorted(p.relative_to(target).as_posix()
                                for p in target.rglob("*") if p.is_file())}

    @app.post("/api/refresh")
    def refresh(body: RefreshIn):
        path = vault_path(body.vault)
        header = v.read_header(path)
        shares, who = pairs(header, body.shares)
        rules, phrases, keys = body.policy.split()
        base = re.sub(r"-epoch\d+$", "", path.stem)
        new_path = vaults / f"{base}-epoch{header.epoch + 1}.qvault"
        publish(new_path, lambda: v.refresh(path, shares, new_path, rules, phrases), keys)
        log.add("shares replaced", vault=path.stem, new_vault=new_path.stem, guardians=who)
        return describe(new_path)

    @app.get("/api/bundles/{name}/{file}")
    def download(name: str, file: str):
        if file not in bundle_names(safe_name(name)):
            raise VaultError("This bundle is not here any more.")
        return FileResponse(pending / name / file, media_type="application/octet-stream")

    @app.delete("/api/bundles/{name}")
    def delete_bundles(name: str):
        path = vault_path(name)
        shutil.rmtree(pending / path.stem, ignore_errors=True)
        if bundle_names(path.stem):
            raise VaultError("Some bundles could not be deleted. Close programs that use them.")
        log.add("bundles deleted", vault=path.stem)
        return describe(path)

    @app.post("/api/identity")
    def new_identity(body: IdentityIn):
        name = safe_name(body.name)
        public, private = generate(name, body.passphrase)
        return {"name": name, "public": public.dump(), "private": private,
                "fingerprint": public.fingerprint}

    @app.post("/api/fingerprint")
    def fingerprint(body: KeyIn):
        key = PublicKey.load(body.public_key)
        return {"name": key.name, "fingerprint": key.fingerprint}

    @app.post("/api/unbox")
    def open_box(box: UploadFile = File(), key: UploadFile = File(), passphrase: str = Form()):
        with tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024) as plain:
            unbox(box.file, plain, key.file.read().decode("utf-8", errors="replace"), passphrase)
            plain.seek(0)
            return Response(plain.read(), media_type="application/octet-stream")

    @app.get("/api/activity")
    def activity():
        try:
            return {"entries": log.verify(), "problem": None}
        except VaultError as e:
            return {"entries": [], "problem": str(e)}

    app.include_router(ai.router(vault_path, pairs, log))
    return app


def serve(workspace: Path, port: int, open_browser: bool) -> None:
    import uvicorn
    token = secrets.token_urlsafe(32)
    app = create_app(workspace, token, {f"127.0.0.1:{port}", f"localhost:{port}"})
    # The part after # is never sent to a server or written to its log.
    address = f"http://127.0.0.1:{port}/#{token}"
    print(f"QuorumVault dashboard: {address}\nFiles are kept in {workspace.resolve()}\n"
          "Press Ctrl+C to stop.", flush=True)
    if open_browser:
        webbrowser.open(address)
    uvicorn.run(app, host="127.0.0.1", port=port, log_level="warning")
