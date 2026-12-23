"""Commands that talk to a QuorumVault server. All encryption happens here, not there."""

import getpass
import json
import os
import time
import webbrowser
from datetime import datetime
from pathlib import Path
from urllib.parse import urlsplit

import httpx

from . import VaultError
from .identity import MAGIC as BOX_MAGIC
from .identity import PublicKey


def _session_file() -> Path:
    home = os.environ.get("QUORUMVAULT_HOME")
    return (Path(home) if home else Path.home() / ".quorumvault") / "session.json"


def _call(method: str, path: str, *, session: dict | None = None, **options) -> httpx.Response:
    if session is None:
        try:
            session = json.loads(_session_file().read_text(encoding="utf-8"))
        except (OSError, ValueError):
            raise VaultError("Log in first: python -m quorumvault remote login URL USERNAME") from None
    headers = {"Authorization": f"Bearer {session['token']}"} if session.get("token") else {}
    try:
        reply = httpx.request(method, session["url"] + path, headers=headers,
                              timeout=httpx.Timeout(15, read=300, write=300), **options)
    except httpx.HTTPError as e:
        raise VaultError(f"Can't reach {session['url']}: {e}") from None
    if reply.is_success:
        return reply
    try:
        detail = reply.json()["detail"]
        if not isinstance(detail, str):
            detail = f"{detail[0]['loc'][-1]}: {detail[0]['msg']}"
    except (ValueError, KeyError, IndexError, TypeError):
        detail = f"HTTP {reply.status_code}"
    raise VaultError(f"The server said: {_clean(detail)}")


def _clean(text) -> str:
    """Text from a server must not be able to send control codes to the terminal."""
    return "".join(c if c.isprintable() else "?" for c in str(text))


def _time(seconds: int | None) -> str:
    return datetime.fromtimestamp(seconds).strftime("%Y-%m-%d %H:%M") if seconds else "not yet"


def _server(url: str) -> dict:
    parts = urlsplit(url)
    if parts.scheme != "https" and not (
            parts.scheme == "http" and parts.hostname in ("localhost", "127.0.0.1", "::1")):
        raise VaultError("Use an https:// address. Plain http:// works only for this computer.")
    return {"url": url.rstrip("/")}


def _write_new(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        with open(path, "xb") as f:
            f.write(data)
    except FileExistsError:
        raise VaultError(f"{path} already exists.") from None
    print(f"Saved: {path}")


def register(args) -> None:
    server = _server(args.url)
    password = getpass.getpass("New password (at least 10 characters): ")
    if password != getpass.getpass("Type it again: "):
        raise VaultError("The passwords don't match.")
    _call("POST", "/v1/register", session=server, json={
        "username": args.username, "password": password, "invite": args.invite})
    print(f"Registered {args.username}. Now log in.")


def login(args) -> None:
    server = _server(args.url)
    if args.username:
        token = _call("POST", "/v1/login", session=server, json={
            "username": args.username, "password": getpass.getpass("Password: ")}).json()["token"]
    else:
        token = _login_in_browser(server)
    path = _session_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.unlink(missing_ok=True)
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump({**server, "token": token}, f)
    print(f"Logged in as {_clean(_call('GET', '/v1/me').json()['username'])}.")


def _login_in_browser(server: dict) -> str:
    """The person logs in with a passkey in the browser and approves this code."""
    start = _call("POST", "/v1/device", session=server).json()
    code = _clean(start["code"])
    address = f"{server['url']}/#code={code}"
    print(f"Your code: {code}\nIn the browser, approve only if it shows this code.\n{address}",
          flush=True)
    webbrowser.open(address)
    while True:  # ends with an error from the server when the code expires
        token = _call("POST", "/v1/device/token", session=server,
                      json={"device": start["device"]}).json()["token"]
        if token:
            return token
        time.sleep(2)


def logout(args) -> None:
    try:
        _call("POST", "/v1/logout")
    finally:
        _session_file().unlink(missing_ok=True)
    print("Logged out.")


def publish_key(args) -> None:
    text = args.key.read_text(encoding="utf-8")
    mine = PublicKey.load(text)
    body = {"public_key": text}
    if _call("GET", "/v1/me").json()["public_key"]:
        print("This replaces your current key. Boxes made for it still need the old .qkey file.")
        body["password"] = getpass.getpass("Password: ")
    _call("PUT", "/v1/me/key", json=body)
    print(f"Published. Your fingerprint: {mine.fingerprint}")


def get_key(args) -> None:
    name = args.username
    reply = _call("GET", f"/v1/users/{name}/key").json()
    key = PublicKey.load(reply["public_key"])
    path = args.out / f"{name}.qpub"
    if path.exists():
        if PublicKey.load(path.read_text(encoding="utf-8")).raw != key.raw:
            raise VaultError(f"The server's key for {name} is NOT the one in {path}. Ask {name} "
                             "by phone before you use it. The server may be hacked.")
        print(f"{path} is unchanged.")
    else:
        _write_new(path, PublicKey(name, key.raw).dump().encode())
        print(f"Fingerprint: {key.fingerprint}\nCompare it with {name} on a call before you use it.")


def push(args) -> None:
    files = [("vault", ("vault", args.vault.read_bytes()))]
    guardians = []
    for item in args.box:
        path, _, username = item.rpartition("=")
        if not path:
            raise VaultError(f'"{item}": use FILE.qbox=USERNAME.')
        content = Path(path).read_bytes()
        if not content.startswith(BOX_MAGIC):
            raise VaultError(f"{path} is an open share. Seal again with -k so that it becomes a .qbox.")
        files.append(("boxes", ("box", content)))
        guardians.append(username)
    reply = _call("POST", "/v1/vaults", files=files,
                  data={"name": args.name or args.vault.stem, "guardians": guardians}).json()
    print(f"Stored: {_clean(reply['id'])}")


def show_list(args) -> None:
    vaults = _call("GET", "/v1/vaults").json()
    for x in vaults:
        print(f"{_clean(x['id'])}  {_clean(x['name'])}  epoch {x['epoch']}")
        for g in x["guardians"]:
            print(f"    {_clean(g['username'])}: share received {_time(g['received'])}")
    if not vaults:
        print("You have no vaults on this server.")


def inbox(args) -> None:
    boxes = _call("GET", "/v1/inbox").json()
    for x in boxes:
        print(f"{_clean(x['box'])}  {_clean(x['vault']['name'])} from {_clean(x['vault']['owner'])}"
              f"  received {_time(x['received'])}")
    if not boxes:
        print("Nobody has sent you a share.")


def pull(args) -> None:
    _write_new(args.out or Path(f"{args.box[:12]}.qbox"), _call("GET", f"/v1/boxes/{args.box}").content)
    print("Open it with: python -m quorumvault unbox FILE.qbox YOUR.qkey")


def events(args) -> None:
    for e in _call("GET", f"/v1/vaults/{args.id}/events").json():
        print(f"{_time(e['time'])}  {_clean(e['username'])}  {_clean(e['event'])}")


def delete(args) -> None:
    if input(f'Delete vault {args.id} from the server for everyone? Type "delete": ') != "delete":
        raise VaultError("Nothing was deleted.")
    _call("DELETE", f"/v1/vaults/{args.id}")
    print("Deleted from the server.")


def add_commands(sub) -> None:
    group = sub.add_parser("remote", help="work with a QuorumVault server").add_subparsers(
        dest="action", required=True)

    def add(name, run, text, *arguments):
        c = group.add_parser(name, help=text)
        for argument in arguments:
            c.add_argument(argument)
        c.set_defaults(run=run)
        return c

    add("register", register, "make an account", "url", "username").add_argument(
        "--invite", default="", help="invite code, if the server needs one")
    add("login", login, "log in; without USERNAME, through the browser with a passkey",
        "url").add_argument("username", nargs="?")
    add("logout", logout, "log out")
    add("publish-key", publish_key, "let others send you shares").add_argument("key", type=Path)
    add("get-key", get_key, "download someone's public key", "username").add_argument(
        "-o", "--out", type=Path, default=Path("."))
    c = add("push", push, "store a vault and its boxes")
    c.add_argument("vault", type=Path)
    c.add_argument("-b", "--box", action="append", required=True, metavar="FILE.qbox=USERNAME")
    c.add_argument("--name")
    add("list", show_list, "show your vaults")
    add("inbox", inbox, "show shares that were sent to you")
    add("pull", pull, "download one of those shares", "box").add_argument("-o", "--out", type=Path)
    add("events", events, "show what happened to your vault", "id")
    add("delete", delete, "delete your vault from the server", "id")
