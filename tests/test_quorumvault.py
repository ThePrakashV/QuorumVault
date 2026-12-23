import base64
import itertools
import json
import shutil
import subprocess
import zipfile
from dataclasses import replace
from pathlib import Path

import pytest

from quorumvault import VaultError, shamir, stream, vault as v
from quorumvault.cli import load_share, main
from quorumvault.share import Share

ROOT = Path(__file__).parent.parent
FAMILY = v.Group("Family", 2, ["Amma", "Appa", "Anna"])
FRIENDS = v.Group("Friends", 2, ["Ravi", "Priya", "Karthik"])
LAWYER = v.Group("Lawyer", 1, ["Meena"])
POLICY = v.Policy(2, [FAMILY, FRIENDS, LAWYER])


@pytest.fixture
def docs(tmp_path):
    d = tmp_path / "docs"
    (d / "sub").mkdir(parents=True)
    (d / "note.txt").write_text("vanakkam", encoding="utf-8")
    (d / "empty.txt").write_bytes(b"")
    (d / "sub" / ("நீண்ட பெயர் " * 6 + ".txt")).write_text("தமிழ்", encoding="utf-8")
    (d / "sub" / "big.bin").write_bytes(__import__("os").urandom(2_500_000))
    return d


@pytest.fixture
def sealed(docs, tmp_path):
    path = tmp_path / "a.qvault"
    shares = v.seal([docs], path, POLICY)
    return path, {(s.group, s.member): s for s in shares}


def pick(shares, *keys):
    return [(shares[k], None) for k in keys]


def contents(folder):
    return {p.relative_to(folder).as_posix(): p.read_bytes()
            for p in folder.rglob("*") if p.is_file()}


# --- Shamir ---

def test_gf256_known_values():
    assert shamir._mul(0x57, 0x83) == 0xC1  # worked example in FIPS 197
    assert all(shamir._mul(a, shamir._inv(a)) == 1 for a in range(1, 256))


def test_every_quorum_works_and_fewer_do_not():
    secret = bytes(range(32))
    shares = shamir.split(secret, 3, 5)
    for n in (2, 3):
        for xs in itertools.combinations(shares, n):
            assert (shamir.combine({x: shares[x] for x in xs}) == secret) == (n == 3)


# --- vault ---

def test_round_trip_for_each_pair_of_groups(sealed, docs, tmp_path):
    path, shares = sealed
    quorums = [[(1, 1), (1, 3), (2, 2), (2, 3)], [(1, 2), (1, 3), (3, 1)], [(2, 1), (2, 2), (3, 1)]]
    for i, keys in enumerate(quorums):
        out = tmp_path / f"out{i}"
        v.unseal(path, pick(shares, *keys), out)
        assert contents(out / "docs") == contents(docs)


@pytest.mark.parametrize("keys", [
    [(1, 1), (1, 2), (1, 3)],           # one full group is not two groups
    [(1, 1), (2, 1), (3, 1)],           # three people, but two groups incomplete
    [(1, 1), (1, 1), (3, 1)],           # the same share twice counts once
])
def test_too_few_shares(sealed, tmp_path, keys):
    path, shares = sealed
    with pytest.raises(VaultError, match="Not enough"):
        v.unseal(path, pick(shares, *keys), tmp_path / "out")
    assert not (tmp_path / "out").exists()


def test_forged_share_is_named(sealed, tmp_path):
    path, shares = sealed
    shares[1, 1] = replace(shares[1, 1], data=bytes(32))
    with pytest.raises(VaultError, match=r"Share 1\.1 .*forged"):
        v.unseal(path, pick(shares, (1, 1), (1, 2), (3, 1)), tmp_path / "out")


def test_any_change_to_the_vault_is_detected(sealed, tmp_path):
    path, shares = sealed
    good = path.read_bytes()
    body = 10 + int.from_bytes(good[6:10], "big")
    chunk = stream.CHUNK + stream.TAG
    start = body + 60
    changed = {
        "policy": good.replace(b'"Lawyer", "threshold": 1', b'"Lawyar", "threshold": 1'),
        "wrapped key": good[:body + 20] + bytes([good[body + 20] ^ 1]) + good[body + 21:],
        "payload": good[:-5] + bytes([good[-5] ^ 1]) + good[-4:],
        "truncated at a chunk edge": good[:start + chunk],
        "chunks swapped": good[:start] + good[start + chunk:start + 2 * chunk]
                          + good[start:start + chunk] + good[start + 2 * chunk:],
        "extra data": good + b"x",
    }
    for name, data in changed.items():
        assert data != good, name
        path.write_bytes(data)
        with pytest.raises(VaultError):
            v.unseal(path, pick(shares, (1, 1), (1, 2), (3, 1)), tmp_path / "out")
        assert not (tmp_path / "out").exists(), name
    assert not list(tmp_path.glob(".quorumvault-*"))


@pytest.mark.parametrize("size", [0, 1, stream.CHUNK - 1, stream.CHUNK, stream.CHUNK + 1])
def test_stream_chunk_edges(size):
    import io
    raw, data = io.BytesIO(), bytes(size)
    w = stream.EncryptWriter(raw, bytes(32))
    w.write(data)
    w.finish()
    raw.seek(0)
    assert stream.DecryptReader(raw, bytes(32)).read() == data


def test_refresh_changes_guardians_and_retires_old_shares(sealed, docs, tmp_path):
    path, old = sealed
    new_path = tmp_path / "b.qvault"
    policy = v.Policy(1, [v.Group("Team", 2, ["Ravi", "Meena"])])
    new = v.refresh(path, pick(old, (1, 1), (1, 2), (3, 1)), new_path, policy)
    v.unseal(new_path, [(s, None) for s in new], tmp_path / "out")
    assert contents(tmp_path / "out" / "docs") == contents(docs)
    with pytest.raises(VaultError, match="epoch 1"):
        v.unseal(new_path, pick(old, (1, 1), (1, 2), (3, 1)), tmp_path / "out2")


# --- shares ---

def test_share_code_round_trip_and_typo(sealed):
    share = sealed[1][1, 1]
    code = share.encode()
    assert Share.decode(code.lower().replace("-", " \n")) == share
    typo = code[:20] + ("A" if code[20] != "A" else "B") + code[21:]
    with pytest.raises(VaultError, match="typing mistake"):
        Share.decode(typo)
    for bad in ("", "QVS1", "QVS1-AAAA", "QVS1-1890", "hello"):
        with pytest.raises(VaultError):
            Share.decode(bad)


def test_passphrase_share(docs, tmp_path):
    path = tmp_path / "p.qvault"
    policy = v.Policy(1, [v.Group("Solo", 1, ["Amma"])])
    [share] = v.seal([docs], path, policy, {("Solo", "Amma"): "ரகசியம் 123"})
    with pytest.raises(VaultError, match="Wrong passphrase"):
        v.unseal(path, [(share, "guess")], tmp_path / "out")
    v.unseal(path, [(share, "ரகசியம் 123")], tmp_path / "out")
    assert contents(tmp_path / "out" / "docs") == contents(docs)


# --- command line ---

def test_cli_from_seal_to_open(docs, tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    group = ["-g", "Family:2:Amma,Appa,Anna"]
    assert main(["seal", "c.qvault", str(docs), *group]) == 0
    zips = sorted(Path("bundles").glob("*.zip"))
    assert len(zips) == 3
    with zipfile.ZipFile(zips[1]) as z:
        Path("two.txt").write_bytes(z.read("README.txt"))
        assert load_share(str(zips[1])).encode() in z.read("recover.html").decode()
    both = ["-s", str(zips[0]), "-s", "two.txt"]
    assert main(["check", "c.qvault", *both]) == 0
    assert main(["open", "c.qvault", *both]) == 0
    assert contents(Path("recovered/docs")) == contents(docs)
    assert main(["open", "c.qvault", "-s", str(zips[0]), "-o", "no"]) == 1
    assert "Family 1/2" in capsys.readouterr().err
    assert main(["refresh", "c.qvault", "d.qvault", *both, "-o", "bundles2"]) == 0
    assert main(["check", "d.qvault", *both]) == 1


# --- Python and the browser page must agree ---

@pytest.mark.skipif(not shutil.which("node"), reason="Node.js is not installed")
def test_browser_core_opens_a_python_vault(docs, tmp_path):
    path = tmp_path / "n.qvault"
    phrase = "ரகசியம் ﬁ 123"  # the ligature changes under NFKC
    shares = v.seal([docs], path, POLICY, {("Family", "Amma"): phrase})

    def node(chosen):
        (tmp_path / "s.json").write_text(json.dumps(
            [{"code": s.encode(), "passphrase": phrase} for s in chosen]))
        done = subprocess.run(
            ["node", ROOT / "tests/browser_core.mjs", ROOT / "quorumvault/recover.html", path,
             tmp_path / "s.json"], capture_output=True, text=True, encoding="utf-8", check=True)
        return json.loads(done.stdout)

    files = node([shares[0], shares[1], shares[6]])
    assert {k: base64.b64decode(x) for k, x in files.items()} == {
        "docs/" + k: x for k, x in contents(docs).items()}
    assert "Not enough" in node(shares[:3])["error"]
    assert "forged" in node([replace(shares[1], data=bytes(32))])["error"]
