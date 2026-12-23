"""Uses SQLite. Set TEST_DATABASE_URL to an EMPTY PostgreSQL database to use that:
its tables are deleted after every test."""

import os
import socket
import threading
import time

import pytest
import uvicorn
from alembic.autogenerate import compare_metadata
from alembic.migration import MigrationContext
from fastapi.testclient import TestClient
from sqlalchemy import text

from quorumvault import vault as v
from quorumvault.bundle import write_bundles
from quorumvault.cli import main
from quorumvault.identity import generate
from quorumvault.server import auth
from quorumvault.server.app import create_app
from quorumvault.server.db import Base

PASSWORD = "a long password"


@pytest.fixture(scope="module")
def keys():
    return {name: generate(name, PASSWORD) for name in ("ravi", "meena")}


@pytest.fixture
def app(tmp_path):
    url = os.environ.get("TEST_DATABASE_URL", f"sqlite:///{(tmp_path / 'test.db').as_posix()}")
    app = create_app(url, tmp_path / "files", max_upload=300_000, quota=500_000)
    yield app
    with app.state.engine.begin() as c:
        Base.metadata.drop_all(c)
        c.execute(text("DROP TABLE alembic_version"))
    app.state.engine.dispose()


@pytest.fixture
def people(app, keys):
    """Logged-in clients. ravi and meena have published keys."""
    result = {}
    for name in ("owner", "ravi", "meena", "stranger"):
        c = result[name] = TestClient(app)
        assert c.post("/v1/register", json={"username": name, "password": PASSWORD}).status_code == 201
        token = c.post("/v1/login", json={"username": name, "password": PASSWORD}).json()["token"]
        c.headers["Authorization"] = f"Bearer {token}"
        if name in keys:
            assert c.put("/v1/me/key", json={"public_key": keys[name][0].dump()}).status_code == 200
    return result


@pytest.fixture
def sealed(tmp_path, keys):
    (tmp_path / "will.txt").write_text("top secret text")
    path = tmp_path / "will.qvault"
    shares = v.seal([tmp_path / "will.txt"], path, v.Policy(1, [v.Group("Team", 2, ["ravi", "meena"])]))
    boxes = write_bundles(path, shares, tmp_path / "boxes",
                          {("Team", n): keys[n][0] for n in keys})
    return path, boxes, shares


def upload(client, path, boxes, guardians=("ravi", "meena"), name="will"):
    return client.post("/v1/vaults", data={"name": name, "guardians": list(guardians)}, files=[
        ("vault", ("v", path.read_bytes())), *(("boxes", ("b", b.read_bytes())) for b in boxes)])


def test_migrations_match_the_models(app):
    with app.state.engine.connect() as c:
        assert compare_metadata(MigrationContext.configure(c), Base.metadata) == []


def test_accounts(app):
    c = TestClient(app)
    good = {"username": "ravi", "password": PASSWORD}
    assert c.post("/v1/register", json=good).status_code == 201
    assert c.post("/v1/register", json=good).status_code == 409
    for bad in ({"username": "Ravi"}, {"username": "../x"}, {"password": "short"}):
        assert c.post("/v1/register", json={**good, **bad}).status_code == 422
    assert c.get("/v1/me").status_code == 401
    token = c.post("/v1/login", json=good).json()["token"]
    c.headers["Authorization"] = f"Bearer {token}"
    assert c.get("/v1/me").json()["username"] == "ravi"
    with app.state.engine.connect() as db:
        stored = str(db.execute(text("SELECT * FROM users")).all()) + str(
            db.execute(text("SELECT * FROM sessions")).all())
    assert "$argon2id$" in stored and PASSWORD not in stored and token not in stored
    assert c.post("/v1/logout").status_code == 200
    assert c.get("/v1/me").status_code == 401


def test_session_expires(app, monkeypatch):
    c = TestClient(app)
    c.post("/v1/register", json={"username": "ravi", "password": PASSWORD})
    monkeypatch.setattr(auth, "SESSION_SECONDS", -1)
    token = c.post("/v1/login", json={"username": "ravi", "password": PASSWORD}).json()["token"]
    assert c.get("/v1/me", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_wrong_passwords_are_limited(app):
    c = TestClient(app)
    c.post("/v1/register", json={"username": "ravi", "password": PASSWORD})
    c.post("/v1/register", json={"username": "meena", "password": PASSWORD})
    login = lambda name, password: c.post(
        "/v1/login", json={"username": name, "password": password})
    replies = [login("ravi", "wrong") for _ in range(5)]
    assert {r.status_code for r in replies} == {401}
    assert login("ravi", PASSWORD).status_code == 429       # even the right one must wait
    assert login("meena", PASSWORD).status_code == 200      # other accounts still work
    assert login("nobody", "wrong").json() == replies[0].json()  # doesn't reveal accounts


def test_invite_code(tmp_path):
    app = create_app(f"sqlite:///{(tmp_path / 'i.db').as_posix()}", tmp_path / "f", invite="blue-tin")
    c = TestClient(app)
    join = lambda name, **extra: c.post(
        "/v1/register", json={"username": name, "password": PASSWORD, **extra}).status_code
    assert join("ravi") == 403 and join("ravi", invite="blue-tin") == 201
    assert [join("meena", invite="guess") for _ in range(6)] == [403] * 5 + [429]
    assert join("meena", invite="blue-tin") == 429
    app.state.engine.dispose()


def test_guardian_flow_and_isolation(people, sealed, tmp_path):
    path, boxes, _ = sealed
    made = upload(people["owner"], path, boxes)
    assert made.status_code == 201, made.text
    id = made.json()["id"]
    [item] = people["ravi"].get("/v1/inbox").json()
    assert item["vault"]["owner"] == "owner" and item["received"] is None
    assert people["ravi"].get(f"/v1/boxes/{item['box']}").content == boxes[0].read_bytes()
    assert people["ravi"].get(f"/v1/vaults/{id}/file").content == path.read_bytes()

    # Another guardian, the owner and a stranger can't take ravi's box.
    for name in ("meena", "owner", "stranger"):
        assert people[name].get(f"/v1/boxes/{item['box']}").status_code == 404
    assert people["stranger"].get(f"/v1/vaults/{id}/file").status_code == 404
    for name in ("ravi", "stranger"):
        assert people[name].get(f"/v1/vaults/{id}/events").status_code == 404
        assert people[name].delete(f"/v1/vaults/{id}").status_code == 404
        assert people[name].get("/v1/vaults").json() == []

    [mine] = people["owner"].get("/v1/vaults").json()
    received = {g["username"]: g["received"] for g in mine["guardians"]}
    assert received["ravi"] and received["meena"] is None
    assert [e["event"] for e in people["owner"].get(f"/v1/vaults/{id}/events").json()] == [
        "stored", "share downloaded", "vault downloaded"]

    assert people["owner"].delete(f"/v1/vaults/{id}").status_code == 200
    assert people["ravi"].get("/v1/inbox").json() == []
    assert list((tmp_path / "files").iterdir()) == []


def test_server_never_holds_readable_data(people, sealed, tmp_path):
    path, boxes, shares = sealed
    upload(people["owner"], path, boxes)
    disk = b"".join(p.read_bytes() for p in (tmp_path / "files").iterdir())
    assert b"top secret text" not in disk and b"QVS1-" not in disk
    assert all(s.data not in disk for s in shares)


def test_bad_uploads_leave_nothing(app, people, sealed, tmp_path):
    path, boxes, _ = sealed
    owner = people["owner"]
    junk = tmp_path / "junk"
    junk.write_bytes(b"PK\x03\x04 an open bundle")
    nested = tmp_path / "nested"
    nested.write_bytes(b"QVLT1\n" + (200_000).to_bytes(4, "big") + b"[" * 200_000)
    assert "open shares" in upload(owner, path, [junk, boxes[1]]).json()["detail"]
    assert "different key" in upload(owner, path, boxes[::-1]).json()["detail"]
    assert "no public key" in upload(owner, path, boxes, ("stranger", "meena")).json()["detail"]
    assert upload(owner, junk, boxes).status_code == 400
    assert upload(owner, nested, boxes).status_code == 400
    assert upload(owner, path, boxes, ("ravi",)).status_code == 400
    assert upload(owner, path, boxes, name="bad\x1b[2J").status_code == 400
    assert upload(TestClient(app), path, boxes).status_code == 401
    junk.write_bytes(bytes(400_000))
    assert upload(owner, junk, boxes).status_code == 413
    assert owner.post("/v1/login", json={"username": "x" * 100_000, "password": ""}).status_code == 413
    assert owner.get("/v1/vaults").json() == [] and list((tmp_path / "files").iterdir()) == []


def test_quota(people, sealed):
    path, boxes, _ = sealed
    codes = [upload(people["owner"], path, boxes).status_code for _ in range(40)]
    assert codes[0] == 201 and codes[-1] == 413 and sorted(codes) == codes


def test_replacing_a_key_needs_the_password(people, keys):
    ravi, new = people["ravi"], keys["meena"][0].dump()
    assert ravi.put("/v1/me/key", json={"public_key": new}).status_code == 401
    assert ravi.put("/v1/me/key", json={"public_key": new, "password": PASSWORD}).status_code == 200


def test_command_line_between_two_people(app, tmp_path, monkeypatch, capsys):
    """Owner and guardian on two 'computers', over a real network connection."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="error"))
    thread = threading.Thread(target=server.run)
    thread.start()
    while not server.started:
        time.sleep(0.02)
    url = f"http://127.0.0.1:{port}"
    monkeypatch.setattr("getpass.getpass", lambda _: PASSWORD)

    def as_user(name, *command):
        home = tmp_path / name
        home.mkdir(exist_ok=True)
        monkeypatch.chdir(home)
        monkeypatch.setenv("QUORUMVAULT_HOME", str(home / "config"))
        capsys.readouterr()
        code = main(list(command))
        out = capsys.readouterr()
        return code, out.out + out.err

    def ok(name, *command):
        code, out = as_user(name, *command)
        assert code == 0, out
        return out

    try:
        assert "https" in as_user("ravi", "remote", "register", "http://example.com", "ravi")[1]
        assert "Log in first" in as_user("ravi", "remote", "inbox")[1]
        for name in ("owner", "ravi"):
            ok(name, "remote", "register", url, name)
            ok(name, "remote", "login", url, name)
        ok("ravi", "keygen", "ravi")
        ok("ravi", "remote", "publish-key", "ravi.qpub")

        ok("owner", "remote", "get-key", "ravi")
        (tmp_path / "owner/note.txt").write_text("vanakkam")
        ok("owner", "seal", "a.qvault", "note.txt", "-g", "Team:1:Ravi", "-k", "Team/Ravi=ravi.qpub")
        ok("owner", "remote", "push", "a.qvault", "-b", "bundles/1-1_Team_Ravi.qbox=ravi")

        box = ok("ravi", "remote", "inbox").split()[0]
        ok("ravi", "remote", "pull", box, "-o", "mine.qbox")
        ok("ravi", "unbox", "mine.qbox", "ravi.qkey")
        import zipfile
        zipfile.ZipFile("mine.zip").extract("vault.qvault")
        ok("ravi", "open", "vault.qvault", "-s", "mine.zip")
        assert (tmp_path / "ravi/recovered/note.txt").read_text() == "vanakkam"
        assert "ravi: share received 20" in ok("owner", "remote", "list")

        # The server (or someone who controls it) swaps the key: the client notices.
        ok("ravi", "keygen", "other")
        ok("ravi", "remote", "publish-key", "other.qpub")
        assert "NOT the one" in as_user("owner", "remote", "get-key", "ravi")[1]
        ok("ravi", "remote", "logout")
        assert as_user("ravi", "remote", "inbox")[0] == 1
    finally:
        server.should_exit = True
        thread.join()
