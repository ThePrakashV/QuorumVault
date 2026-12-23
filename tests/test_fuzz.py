"""Random and damaged input. Every parser must answer with its own error, never crash."""

import base64
import io
import json
import zipfile
from pathlib import Path

import pytest
from hypothesis import HealthCheck, given, settings, strategies as st

from quorumvault import VaultError, shamir, stream, vault as v
from quorumvault.ai.assistant import check, without_thinking
from quorumvault.ai.documents import Passage, Unreadable, extract, split
from quorumvault.ai.search import WordIndex, words
from quorumvault.bundle import read_share
from quorumvault.identity import PublicKey, box, generate, unbox
from quorumvault.share import Share

many = settings(max_examples=300, deadline=None, suppress_health_check=list(HealthCheck))
some = settings(max_examples=40, deadline=None, suppress_health_check=list(HealthCheck))
JSON = st.recursive(st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False) | st.text(max_size=9),
                    lambda x: st.lists(x, max_size=4) | st.dictionaries(st.text(max_size=9), x, max_size=4), max_leaves=9)


@pytest.fixture(scope="module")
def made(tmp_path_factory):
    folder = tmp_path_factory.mktemp("fuzz")
    (folder / "a.txt").write_text("hello")
    path = folder / "a.qvault"
    shares = v.seal([folder / "a.txt"], path, v.Policy(1, [v.Group("T", 2, ["A", "B"])]))
    return folder, path.read_bytes(), shares


@pytest.fixture(scope="module")
def key():
    return generate("ravi", "long enough")


def damage(data, good):
    """Change, cut or lengthen some bytes. Always returns something different."""
    kind, at = data.draw(st.sampled_from(["flip", "cut", "add"])), data.draw(st.integers(0, len(good) - 1))
    if kind == "flip":
        return good[:at] + bytes([good[at] ^ data.draw(st.integers(1, 255))]) + good[at + 1:]
    return good[:at] if kind == "cut" else good[:at] + data.draw(st.binary(min_size=1, max_size=9)) + good[at:]


@many
@given(st.binary(min_size=1, max_size=40), st.data())
def test_shamir_any_quorum(secret, data):
    count = data.draw(st.integers(1, 9))
    threshold = data.draw(st.integers(1, count))
    shares = shamir.split(secret, threshold, count)
    chosen = data.draw(st.permutations(sorted(shares)))[:threshold]
    assert shamir.combine({x: shares[x] for x in chosen}) == secret


@many
@given(st.data())
def test_damaged_vault_never_opens(made, data):
    folder, good, shares = made
    path = folder / "bad.qvault"
    path.write_bytes(damage(data, good))
    with pytest.raises(VaultError):
        v.read_files(path, [(s, None) for s in shares])


@many
@given(JSON)
def test_strange_vault_headers(made, value):
    folder, good, _ = made
    size = int.from_bytes(good[6:10], "big")
    header = json.loads(good[10:10 + size])
    for changed in (value, *({**header, k: value} for k in header),
                    {**header, "groups": [{"name": "T", "threshold": 1, "members": value}]},
                    {**header, "groups": [{"name": value, "threshold": value, "members": ["A"]}]}):
        body = json.dumps(changed).encode()
        path = folder / "odd.qvault"
        path.write_bytes(good[:6] + len(body).to_bytes(4, "big") + body + good[10 + size:])
        try:
            h = v.read_header(path)
        except VaultError:
            continue
        # Whatever is accepted must have the right types, because others use it.
        assert type(h.epoch) is int and type(h.created) is str and len(h.vault_id) == 8 and len(h.public_key) == 32
        assert all(type(g.name) is str and type(g.members) is list and all(type(m) is str for m in g.members)
                   for g in h.policy.groups)


@many
@given(st.text(max_size=300) | st.text("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567- \n", max_size=300).map("QVS1-".__add__))
def test_strange_share_codes(text):
    for read in (Share.decode, lambda t: read_share(t.encode("utf-8", "replace"))):
        with pytest.raises(VaultError):
            read(text)


@many
@given(st.data())
def test_share_with_a_valid_checksum_but_strange_content(data):
    import hashlib
    raw = data.draw(st.binary(max_size=200))
    raw += hashlib.sha256(raw).digest()[:4]
    try:
        share = Share.decode("QVS1" + base64.b32encode(raw).decode().rstrip("="))
    except VaultError:
        return
    assert not share.verify(bytes(32))


@some
@given(st.data())
def test_damaged_boxes(key, data):
    out = io.BytesIO()
    box(io.BytesIO(b"hello"), out, key[0])
    with pytest.raises(VaultError):
        unbox(io.BytesIO(damage(data, out.getvalue())), io.BytesIO(), key[1], "long enough")


@many
@given(JSON, st.sampled_from(["name", "key", "format"]))
def test_strange_key_files(key, value, field):
    text = json.dumps({**json.loads(key[0].dump()), field: value})
    try:
        loaded = PublicKey.load(text)
    except VaultError:
        return
    assert field == "name" and loaded.raw == key[0].raw


@some
@given(st.binary(max_size=5000), st.integers(1, 700))
def test_stream(data, step):
    out = io.BytesIO()
    writer = stream.EncryptWriter(out, bytes(32))
    for i in range(0, len(data), step):
        writer.write(data[i:i + step])
    writer.finish()
    out.seek(0)
    assert stream.DecryptReader(out, bytes(32)).read() == data


def small_files():
    z = io.BytesIO()
    with zipfile.ZipFile(z, "w") as f:
        f.writestr("word/document.xml", "<a><b>text</b></a>")
        f.writestr("README.txt", "QVS1-AAAA")
    from test_ai import pdf
    return {"a.docx": z.getvalue(), "a.pdf": pdf("some text"), "a.txt": "vanakkam வணக்கம்".encode()}


@many
@given(st.sampled_from(["a.docx", "a.pdf", "a.txt"]), st.data())
def test_damaged_documents(name, data):
    raw = damage(data, small_files()[name])
    try:
        extract(name, raw)
    except Unreadable:
        pass
    try:
        read_share(raw)
    except VaultError:
        pass


@many
@given(st.text(max_size=4000))
def test_any_text_can_be_searched_and_checked(text):
    parts = split(text)
    assert all(0 < len(p) <= 900 for p in parts)
    WordIndex(parts).rank(text[:50])
    words(text)
    check(text, text, [Passage("a", None, text)])
    assert "".join(without_thinking(iter(text))) == "".join(without_thinking(iter([text])))
