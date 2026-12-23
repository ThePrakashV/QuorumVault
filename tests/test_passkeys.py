import hashlib
import json
import struct
import time

import cbor2
import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import text, update
from test_server import PASSWORD, app  # noqa: F401  (pytest fixture)
from webauthn.helpers import bytes_to_base64url

from quorumvault import remote
from quorumvault.cli import main
from quorumvault.server.app import create_app
from quorumvault.server.db import Pending, connect, upgrade

ORIGIN = "http://localhost:8000"
PAGE = {"X-Requested-With": "quorumvault"}


class Device:
    """A small software authenticator, like the one inside Windows Hello."""

    def __init__(self):
        self.key, self.id, self.count = ec.generate_private_key(ec.SECP256R1()), b"id" * 8, 0
        self.origin, self.domain, self.verified = ORIGIN, "localhost", True

    def _parts(self, kind, options, attested=b""):
        self.count += 1
        client = json.dumps({"type": kind, "challenge": options["challenge"],
                             "origin": self.origin}).encode()
        flags = 0x01 | (0x04 if self.verified else 0) | (0x40 if attested else 0)
        return client, (hashlib.sha256(self.domain.encode()).digest()
                        + struct.pack(">BI", flags, self.count) + attested)

    def _reply(self, **response):
        return {"id": bytes_to_base64url(self.id), "rawId": bytes_to_base64url(self.id),
                "type": "public-key", "clientExtensionResults": {},
                "response": {k: bytes_to_base64url(x) for k, x in response.items()}}

    def create(self, options):
        n = self.key.public_key().public_numbers()
        cose = cbor2.dumps({1: 2, 3: -7, -1: 1, -2: n.x.to_bytes(32, "big"), -3: n.y.to_bytes(32, "big")})
        attested = bytes(16) + struct.pack(">H", len(self.id)) + self.id + cose
        client, data = self._parts("webauthn.create", options, attested)
        return self._reply(clientDataJSON=client, attestationObject=cbor2.dumps(
            {"fmt": "none", "attStmt": {}, "authData": data}))

    def get(self, options):
        client, data = self._parts("webauthn.get", options)
        signature = self.key.sign(data + hashlib.sha256(client).digest(), ec.ECDSA(hashes.SHA256()))
        return self._reply(clientDataJSON=client, authenticatorData=data, signature=signature)


def browser(app, name=None):
    c = TestClient(app, base_url=ORIGIN, headers=PAGE)
    if name:
        body = {"username": name, "password": PASSWORD}
        assert c.post("/v1/register", json=body).status_code == 201
        assert c.post("/v1/login", json=body).json() == {"ok": True}
    return c


def add(c, device, password=PASSWORD):
    step = c.post("/v1/passkeys/options", json={"password": password})
    if step.status_code != 200:
        return step
    step = step.json()
    return c.post("/v1/passkeys", json={"state": step["state"], "name": "Laptop",
                                        "credential": device.create(step["options"])})


def login(c, device):
    step = c.post("/v1/passkey-login/options").json()
    return c.post("/v1/passkey-login", json={
        "state": step["state"], "credential": device.get(step["options"])})


def test_passkey_login(app):
    device = Device()
    assert add(browser(app, "ravi"), device).status_code == 201
    c = browser(app)
    reply = login(c, device)
    assert reply.json() == {"ok": True}
    cookie = reply.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie
    assert c.get("/v1/me").json()["username"] == "ravi"
    assert c.get("/v1/passkeys").json()[0]["last_used"]


def test_bad_signatures_are_refused(app):
    device, c = Device(), browser(app)
    add(browser(app, "ravi"), device)
    for change in ({"origin": "http://1ocalhost:8000"}, {"domain": "evil.example"},
                   {"verified": False}, {"key": ec.generate_private_key(ec.SECP256R1())}):
        old = {k: getattr(device, k) for k in change}
        device.__dict__.update(change)
        assert login(c, device).status_code == 401, change
        device.__dict__.update(old)
    # A copied authenticator shows itself through a counter that goes back.
    assert login(c, device).status_code == 200
    device.count = 0
    assert login(c, device).status_code == 401


def test_a_challenge_works_once_and_only_for_its_purpose(app):
    device, c = Device(), browser(app)
    owner = browser(app, "ravi")
    add(owner, device)
    step = c.post("/v1/passkey-login/options").json()
    body = {"state": step["state"], "credential": device.get(step["options"])}
    assert c.post("/v1/passkey-login", json=body).status_code == 200
    assert c.post("/v1/passkey-login", json=body).status_code == 400
    step = c.post("/v1/passkey-login/options").json()
    assert owner.post("/v1/passkeys", json={"state": step["state"], "name": "x",
                      "credential": Device().create(step["options"])}).status_code == 400
    step = c.post("/v1/passkey-login/options").json()
    with app.state.engine.begin() as db:
        db.execute(update(Pending).values(expires=int(time.time()) - 1))
    assert c.post("/v1/passkey-login", json={
        "state": step["state"], "credential": device.get(step["options"])}).status_code == 400
    for junk in ({}, {"id": 5}, {"id": bytes_to_base64url(device.id), "response": []}):
        step = c.post("/v1/passkey-login/options").json()
        assert c.post("/v1/passkey-login", json={"state": step["state"], "credential": junk}).status_code == 401


def test_someone_elses_registration_step_is_refused(app):
    ravi, meena = browser(app, "ravi"), browser(app, "meena")
    step = ravi.post("/v1/passkeys/options", json={"password": PASSWORD}).json()
    assert meena.post("/v1/passkeys", json={"state": step["state"], "name": "x",
                      "credential": Device().create(step["options"])}).status_code == 400


def test_passkey_only_account(app):
    device, c = Device(), browser(app, "ravi")
    off = {"enabled": False, "password": PASSWORD}
    assert c.put("/v1/me/password-login", json=off).status_code == 400  # no passkey yet
    add(c, device)
    assert c.put("/v1/me/password-login", json={**off, "password": "wrong"}).status_code == 401
    assert c.put("/v1/me/password-login", json=off).status_code == 200
    right = c.post("/v1/login", json={"username": "ravi", "password": PASSWORD})
    wrong = c.post("/v1/login", json={"username": "ravi", "password": "wrong"})
    assert right.status_code == wrong.status_code == 401 and right.json() == wrong.json()
    [key] = c.get("/v1/passkeys").json()
    remove = lambda who: who.post(f"/v1/passkeys/{key['id']}/remove", json={"password": PASSWORD})
    assert "only way" in remove(c).json()["detail"]
    assert remove(browser(app, "meena")).status_code == 404
    assert login(browser(app), device).status_code == 200
    assert c.put("/v1/me/password-login", json={**off, "enabled": True}).status_code == 200
    assert remove(c).status_code == 200
    assert login(browser(app), device).status_code == 401


def test_password_guessing_with_a_stolen_session_is_limited(app):
    c = browser(app, "ravi")
    codes = [add(c, Device(), "wrong").status_code for _ in range(6)]
    assert codes == [401] * 5 + [429]


def test_cookie_needs_our_header(app):
    c = browser(app, "ravi")
    del c.headers["X-Requested-With"]
    assert c.get("/v1/me").status_code == 401
    assert c.post("/v1/logout-everywhere").status_code == 401


def test_logout_everywhere(app):
    first = browser(app, "ravi")
    second = browser(app)
    second.post("/v1/login", json={"username": "ravi", "password": PASSWORD})
    assert first.post("/v1/logout-everywhere").status_code == 200
    assert second.get("/v1/me").status_code == 401


def test_page(app):
    for path in ("/", "/vaults"):
        page = browser(app).get(path)
        policy = page.headers["content-security-policy"]
        assert "default-src 'none'" in policy and "unsafe" not in policy
        assert "<script>" not in page.text and "<style" not in page.text
        moved = TestClient(app, base_url="http://127.0.0.1:8000").get(path, follow_redirects=False)
        assert moved.headers["location"] == ORIGIN + path
    assert browser(app).get("/static/recover.html").headers["content-type"].startswith("text/plain")
    assert browser(app).get("/static/crypto.js").status_code == 200
    assert browser(app).get("/static/../auth.py").status_code == 404


def test_unfinished_steps_are_limited(app):
    c = browser(app)
    codes = [c.post("/v1/device").status_code for _ in range(51)]
    assert codes[49] == 200 and codes[50] == 429


def test_command_line_login_through_the_browser(app, tmp_path, monkeypatch, capsys):
    ravi = browser(app, "ravi")
    client = TestClient(app, base_url=ORIGIN)
    monkeypatch.setattr(remote.httpx, "request", lambda method, url, timeout=None, **o:
                        client.request(method, url, **o))
    monkeypatch.setattr(remote.time, "sleep", lambda _: None)
    monkeypatch.setenv("QUORUMVAULT_HOME", str(tmp_path / "home"))
    codes = []

    def person_in_browser(address):
        codes.append(address.partition("#code=")[2])
        assert ravi.post("/v1/device/approve", json={"code": "BBBB-BBBB"}).status_code == 404
        assert ravi.post("/v1/device/approve", json={"code": codes[0]}).status_code == 200

    monkeypatch.setattr(remote.webbrowser, "open", person_in_browser)
    assert main(["remote", "login", ORIGIN]) == 0
    out = capsys.readouterr().out
    assert codes[0] in out and "Logged in as ravi" in out
    assert ravi.post("/v1/device/approve", json={"code": codes[0]}).status_code == 404  # used up


def test_device_token_waits_for_approval_and_works_once(app):
    c = browser(app)
    step = c.post("/v1/device").json()
    body = {"device": step["device"]}
    assert c.post("/v1/device/token", json=body).json() == {"token": None}
    browser(app, "ravi").post("/v1/device/approve", json={"code": step["code"].lower()})
    assert c.post("/v1/device/token", json=body).json()["token"]
    assert c.post("/v1/device/token", json=body).status_code == 400


def test_phase_3_database_keeps_its_accounts(tmp_path):
    url = f"sqlite:///{(tmp_path / 'old.db').as_posix()}"
    engine = connect(url)
    upgrade(engine, "0001")
    with engine.begin() as db:
        db.execute(text("INSERT INTO users (username, password_hash, created) VALUES ('ravi', 'x', 1)"))
    engine.dispose()
    new = create_app(url, tmp_path / "files")
    with new.state.engine.connect() as db:
        assert db.execute(text("SELECT username, password_login FROM users")).all() == [("ravi", 1)]
    new.state.engine.dispose()


@pytest.mark.parametrize("origin", ["localhost", "ftp://x", "https://x.example/path"])
def test_bad_origin(tmp_path, origin):
    from quorumvault import VaultError
    with pytest.raises(VaultError, match="origin"):
        create_app("sqlite://", tmp_path, origin)
