import io
import json
import zipfile

import pytest
from fastapi.testclient import TestClient

from quorumvault import VaultError, vault as v
from quorumvault.audit import AuditLog
from quorumvault.bundle import read_share, write_bundles
from quorumvault.cli import main
from quorumvault.identity import PublicKey, box, generate, unbox
from quorumvault.web import create_app

PHRASE = "correct horse"


@pytest.fixture(scope="module")
def ravi():
    return generate("Ravi", PHRASE)


def locked(data, public):
    out = io.BytesIO()
    box(io.BytesIO(data), out, public)
    return out.getvalue()


def opened(data, private, phrase=PHRASE):
    out = io.BytesIO()
    unbox(io.BytesIO(data), out, private, phrase)
    return out.getvalue()


# --- keys and boxes ---

@pytest.mark.parametrize("size", [0, 10, 3_000_000])
def test_box_round_trip(ravi, size):
    public, private = ravi
    data = b"x" * size
    assert opened(locked(data, PublicKey.load(public.dump())), private) == data


def test_box_rejects_wrong_key_passphrase_and_changes(ravi):
    public, private = ravi
    sealed = locked(b"secret", public)
    assert b"secret" not in sealed
    with pytest.raises(VaultError, match="different key"):
        opened(sealed, generate("Priya", PHRASE)[1])
    with pytest.raises(VaultError, match="Wrong passphrase"):
        opened(sealed, private, "wrong")
    # one byte in the ML-KEM part, the X25519 part and the content
    for at in (100, 38 + 1088 + 5, len(sealed) - 1):
        bad = bytearray(sealed)
        bad[at] ^= 1
        with pytest.raises(VaultError):
            opened(bytes(bad), private)
    for cut in (3, 50, 1000, len(sealed) - 1):
        with pytest.raises(VaultError):
            opened(sealed[:cut], private)


def test_bad_key_files(ravi):
    for text in ("", "[]", "{}", ravi[1], '{"format":"quorumvault-public-key-1","name":"x","key":"AAAA"}'):
        with pytest.raises(VaultError):
            PublicKey.load(text)


def test_keyed_guardian_gets_a_box(ravi, tmp_path):
    (tmp_path / "a.txt").write_text("hi")
    policy = v.Policy(1, [v.Group("Team", 2, ["Ravi", "Meena"])])
    path = tmp_path / "a.qvault"
    shares = v.seal([tmp_path / "a.txt"], path, policy)
    files = write_bundles(path, shares, tmp_path / "out", {("Team", "Ravi"): ravi[0]})
    assert [f.suffix for f in files] == [".qbox", ".zip"]
    with pytest.raises(VaultError, match="still locked"):
        read_share(files[0].read_bytes())
    assert read_share(opened(files[0].read_bytes(), ravi[1])) == shares[0]


def test_cli_keygen_seal_unbox(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    monkeypatch.setattr("getpass.getpass", lambda _: PHRASE)
    (tmp_path / "a.txt").write_text("hi")
    assert main(["keygen", "ravi"]) == 0
    assert main(["keygen", "ravi"]) == 1  # never overwrites a private key
    seal = ["seal", "a.qvault", "a.txt", "-g", "Team:1:Ravi", "-k"]
    assert main([*seal, "Team/Nobody=ravi.qpub"]) == 1
    assert main([*seal, "Team/Ravi=ravi.qpub"]) == 0
    assert main(["unbox", "bundles/1-1_Team_Ravi.qbox", "ravi.qkey", "-o", "r.zip"]) == 0
    assert main(["open", "a.qvault", "-s", "r.zip"]) == 0
    assert (tmp_path / "recovered/a.txt").read_text() == "hi"


# --- activity log ---

def test_log_detects_every_kind_of_change(tmp_path):
    path = tmp_path / "log.jsonl"
    log = AuditLog(path)
    for i in range(4):
        log.add("opened", vault=f"பெட்டகம் {i}")
    good = path.read_text(encoding="utf-8").splitlines()
    head = json.loads(good[-1])["hash"]
    assert len(log.verify(head)) == 4
    for lines in ([good[0], good[1].replace("opened", "sealed"), *good[2:]],  # changed
                  [good[0], *good[2:]], [good[1], good[0], *good[2:]], good[1:]):
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        with pytest.raises(VaultError, match="changed at entry"):
            log.verify()
    path.write_text("\n".join(good[:3]) + "\n", encoding="utf-8")
    assert len(log.verify()) == 3  # a cut end is only visible with a noted hash
    with pytest.raises(VaultError, match="cut short"):
        log.verify(head)


# --- dashboard ---

@pytest.fixture
def client(tmp_path):
    app = create_app(tmp_path / "ws", "secret-token", {"127.0.0.1:8765"})
    return TestClient(app, base_url="http://127.0.0.1:8765", headers={"X-Token": "secret-token"})


def policy(ravi=None, **extra):
    return {"need": 1, "groups": [{"name": "Team", "threshold": 2, "members": [
        {"name": "Ravi", "public_key": ravi[0].dump() if ravi else None},
        {"name": "Meena", **extra}, {"name": "Priya"}]}]}


def seal(client, rules, name="papers", files=("a.txt",)):
    return client.post("/api/seal", data={"name": name, "policy": json.dumps(rules)},
                       files=[("files", (f, b"hello")) for f in files])


def test_dashboard_needs_token_and_host(client):
    assert client.get("/api/vaults", headers={"X-Token": "wrong"}).status_code == 401
    assert client.get("/api/vaults", headers={"X-Token": "é".encode()}).status_code == 401
    assert client.get("/api/vaults", headers={"Host": "evil.example"}).status_code == 403
    page = client.get("/")
    assert "secret-token" not in page.text and "__NONCE__" not in page.text
    assert "default-src 'none'" in page.headers["content-security-policy"]


def test_dashboard_whole_story(client, ravi, tmp_path):
    made = seal(client, policy(ravi, passphrase="long enough"))
    assert made.status_code == 200, made.text
    names = made.json()["bundles"]
    assert names == ["1-1_Team_Ravi.qbox", "1-2_Team_Meena.zip", "1-3_Team_Priya.zip"]
    raw = [client.get(f"/api/bundles/papers/{n}").content for n in names]
    raw[0] = client.post("/api/unbox", data={"passphrase": PHRASE}, files={
        "box": ("r.qbox", raw[0]), "key": ("r.qkey", ravi[1].encode())}).content
    assert zipfile.is_zipfile(io.BytesIO(raw[0]))
    found = [client.post("/api/share", data={"vault": "papers"}, files={"file": ("s", r)}).json()
             for r in raw]
    assert [f["protected"] for f in found] == [False, True, False]
    shares = [{"code": f["code"]} for f in found]
    shares[1]["passphrase"] = "long enough"

    few = client.post("/api/open", json={"vault": "papers", "shares": shares[:1]})
    assert few.status_code == 400 and "Not enough" in few.json()["detail"]
    done = client.post("/api/open", json={"vault": "papers", "shares": shares[:2]}).json()
    assert done["files"] == ["a.txt"]
    assert (tmp_path / "ws/opened/papers/a.txt").read_bytes() == b"hello"

    new = client.post("/api/refresh", json={"vault": "papers", "shares": shares[:2], "policy": policy()})
    assert new.json()["name"] == "papers-epoch2" and new.json()["epoch"] == 2
    old = client.post("/api/share", data={"vault": "papers-epoch2", "code": shares[0]["code"]})
    assert "epoch 1" in old.json()["detail"]

    assert client.delete("/api/bundles/papers").json()["bundles"] == []
    log = client.get("/api/activity").json()
    assert [e["event"] for e in log["entries"]] == [
        "sealed", "open refused", "opened", "shares replaced", "bundles deleted"]
    text = (tmp_path / "ws/activity.jsonl").read_text(encoding="utf-8")
    assert "QVS1" not in text and "long enough" not in text
    assert not list((tmp_path / "ws").glob(".upload-*"))


@pytest.mark.parametrize("name", ["../evil", "a/b", "a\\b", "CON", "x.", "", "..", "a:b"])
def test_dashboard_refuses_unsafe_names(client, name):
    assert seal(client, policy(), name=name).status_code in (400, 422)
    assert client.get("/api/vaults").json() == []


def test_dashboard_refuses_bad_input_without_leftovers(client, tmp_path):
    assert seal(client, policy(passphrase="short")).status_code == 400
    assert seal(client, {**policy(), "need": 5}).status_code == 400
    assert seal(client, policy(), files=("a.txt", "a.txt")).status_code == 400
    assert seal(client, policy()).status_code == 200
    again = seal(client, policy())
    assert again.status_code == 400 and "already exists" in again.json()["detail"]
    assert len(client.get("/api/vaults").json()) == 1
    assert client.get("/api/bundles/papers/..%2f..%2factivity.jsonl").status_code in (400, 404)
    assert not list((tmp_path / "ws").glob(".upload-*"))
