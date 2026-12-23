"""The browser module and the Python code must understand each other exactly."""

import base64
import io
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from quorumvault import vault as v
from quorumvault.bundle import read_share, write_bundles
from quorumvault.identity import PublicKey, box, generate, unbox
from quorumvault.share import Share

pytestmark = pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
PHRASE = "ரகசியம் ﬁ 123"
MIB = 1024 * 1024


@pytest.fixture
def js(tmp_path):
    def run(command):
        done = subprocess.run(["node", Path(__file__).with_name("web_crypto.mjs"), command, tmp_path],
                              capture_output=True, text=True, encoding="utf-8")
        assert done.returncode == 0, done.stderr
        return json.loads(done.stdout)
    return run


@pytest.fixture(scope="module")
def key():
    return generate("ravi", PHRASE)


def put_key(folder, key):
    (folder / "py.qpub").write_text(key[0].dump(), encoding="utf-8")
    (folder / "py.qkey").write_text(key[1], encoding="utf-8")


def test_keys_made_in_the_browser_work_in_python(js, tmp_path):
    fingerprint = js("keygen")["result"]
    public = PublicKey.load((tmp_path / "js.qpub").read_text(encoding="utf-8"))
    assert public.fingerprint == fingerprint
    sealed, out = io.BytesIO(), io.BytesIO()
    box(io.BytesIO(b"hello"), sealed, public)
    sealed.seek(0)
    unbox(sealed, out, (tmp_path / "js.qkey").read_text(encoding="utf-8"), PHRASE)
    assert out.getvalue() == b"hello"


@pytest.mark.parametrize("size", [0, 5, MIB - 1, MIB, MIB + 1])
def test_boxes_in_both_directions(js, key, tmp_path, size):
    put_key(tmp_path, key)
    data = os.urandom(size)
    assert js("fingerprint")["result"] == key[0].fingerprint
    (tmp_path / "plain").write_bytes(data)
    js("box")
    out = io.BytesIO()
    with open(tmp_path / "js.qbox", "rb") as f:
        unbox(f, out, key[1], PHRASE)
    assert out.getvalue() == data

    with open(tmp_path / "in.qbox", "wb") as f:
        box(io.BytesIO(data), f, key[0])
    assert js("unbox") == {"result": None}
    assert (tmp_path / "unboxed").read_bytes() == data


def test_browser_refuses_changed_boxes(js, key, tmp_path):
    put_key(tmp_path, key)
    out = io.BytesIO()
    box(io.BytesIO(b"hello"), out, key[0])
    good = out.getvalue()
    for at in (0, 10, 100, 1130, 1170, len(good) - 1):
        (tmp_path / "in.qbox").write_bytes(good[:at] + bytes([good[at] ^ 1]) + good[at + 1:])
        assert "error" in js("unbox"), at
    (tmp_path / "in.qbox").write_bytes(good[:-1])
    assert "damaged" in js("unbox")["error"]


def test_vault_sealed_in_the_browser_opens_in_python(js, tmp_path):
    files = {"note.txt": b"vanakkam", "empty": b"", "big.bin": os.urandom(MIB + 100_000),
             "நீண்ட பெயர் " * 4 + ".txt": "தமிழ்".encode()}
    for name, data in files.items():
        (tmp_path / name).write_bytes(data)
    policy = {"need": 2, "groups": [
        {"name": "குடும்பம்", "threshold": 2, "members": ["Amma", "Appa", "</script>"]},
        {"name": "Friends", "threshold": 1, "members": ["Ravi", "Priya"]}]}
    (tmp_path / "files.json").write_text(json.dumps(list(files)))
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    assert js("seal") == {"result": None}
    path = tmp_path / "js.qvault"
    codes = json.loads((tmp_path / "shares.json").read_text(encoding="utf-8"))
    shares = [Share.decode(s["code"]) for s in codes]
    header = v.read_header(path)
    assert header.policy.as_dict() == policy
    assert all(v.check_share(header, s) is None for s in shares)
    for n, chosen in enumerate([(0, 1, 3), (1, 2, 4)]):
        out = tmp_path / f"out{n}"
        v.unseal(path, [(shares[i], None) for i in chosen], out)
        assert {p.name: p.read_bytes() for p in out.iterdir()} == files
    with pytest.raises(v.VaultError, match="Not enough"):
        v.unseal(path, [(s, None) for s in shares[:3]], tmp_path / "no")
    assert read_share((tmp_path / "bundle.zip").read_bytes()) == shares[0]
    # Python can also replace the shares of a vault that a browser made.
    new = v.refresh(path, [(shares[i], None) for i in (0, 1, 3)], tmp_path / "new.qvault")
    assert v.check_share(v.read_header(tmp_path / "new.qvault"), new[0]) is None


def test_vault_sealed_in_python_opens_in_the_browser(js, tmp_path):
    (tmp_path / "a.txt").write_bytes(b"hi")
    shares = v.seal([tmp_path / "a.txt"], tmp_path / "py.qvault", v.Policy(1, [v.Group("T", 2, ["A", "B", "C"])]))
    bundles = write_bundles(tmp_path / "py.qvault", shares, tmp_path / "bundles")
    (tmp_path / "bundles.json").write_text(json.dumps([f"bundles/{b.name}" for b in bundles[1:]]))
    assert js("open")["result"] == {"a.txt": base64.b64encode(b"hi").decode()}


def test_browser_refuses_impossible_rules(js, tmp_path):
    team = {"name": "T", "threshold": 1, "members": ["A", "B"]}
    policies = [{"need": 1, "groups": [team]}, {"need": 2, "groups": [team]}, {"need": 0, "groups": [team]},
                {"need": 1, "groups": []}, {"need": 1, "groups": [team, team]},
                *({"need": 1, "groups": [{**team, **bad}]} for bad in (
                    {"threshold": 3}, {"threshold": 0}, {"threshold": 1.5}, {"members": ["A", "A"]},
                    {"members": ["A", ""]}, {"name": ""}))]
    (tmp_path / "policies.json").write_text(json.dumps(policies))
    results = js("badPolicies")["result"]
    assert results[0] == "ok" and "ok" not in results[1:]
