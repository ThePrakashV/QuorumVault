import base64
import io
import time

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import update
from starlette.websockets import WebSocketDisconnect
from test_server import PASSWORD, app, keys, people, sealed, upload  # noqa: F401  (fixtures)

from quorumvault import vault as v
from quorumvault.identity import box, generate, unbox
from quorumvault.server import live
from quorumvault.server.db import OpenRequest
from quorumvault.share import Share

ORIGIN = "http://localhost:8000"


def locked(text, public):
    out = io.BytesIO()
    box(io.BytesIO(text.encode()), out, public)
    return base64.b64encode(out.getvalue()).decode()


@pytest.fixture
def stored(people, sealed, keys):
    """A vault of owner with the guardians ravi and meena. owner has a key too."""
    path, boxes, shares = sealed
    keys = {**keys, "owner": generate("owner", PASSWORD)}
    people["owner"].put("/v1/me/key", json={"public_key": keys["owner"][0].dump()})
    return upload(people["owner"], path, boxes).json()["id"], path, shares, keys


def ask(client, id, reason="Papa is in hospital"):
    return client.post(f"/v1/vaults/{id}/requests", json={"reason": reason})


def test_request_from_start_to_open_vault(people, stored, tmp_path):
    id, path, shares, keys = stored
    asked = ask(people["owner"], id)
    assert asked.status_code == 201, asked.text
    [seen] = people["ravi"].get("/v1/requests").json()
    assert (seen["requester"], seen["reason"], len(seen["my_boxes"])) == ("owner", "Papa is in hospital", 1)
    assert seen["guardians"] == [{"username": "meena", "approved": None}, {"username": "ravi", "approved": None}]

    url = f"/v1/requests/{seen['id']}"
    for name, share in zip(("ravi", "meena"), shares):
        reply = people[name].post(f"{url}/decision", json={
            "approve": True, "boxes": [locked(share.encode(), keys["owner"][0])]})
        assert reply.status_code == 200, reply.text
    received = people["owner"].get(f"{url}/shares").json()
    pairs = []
    for item in received:
        out = io.BytesIO()
        unbox(io.BytesIO(base64.b64decode(item["boxes"][0])), out, keys["owner"][1], PASSWORD)
        pairs.append((Share.decode(out.getvalue().decode()), None))
    v.unseal(path, pairs, tmp_path / "out")
    assert (tmp_path / "out/will.txt").read_text() == "top secret text"

    assert people["owner"].delete(url).status_code == 200
    assert people["owner"].get("/v1/requests").json() == []
    events = [e["event"] for e in people["owner"].get(f"/v1/vaults/{id}/events").json()]
    assert events[1:] == ["asked to open", "approved a request", "approved a request", "closed a request"]


def test_who_may_do_what(people, stored, keys):
    id, _, shares, _ = stored
    assert ask(people["stranger"], id).status_code == 404
    request = ask(people["ravi"], id).json()["id"]
    url = f"/v1/requests/{request}"
    good = {"approve": True, "boxes": [locked(shares[1].encode(), keys["ravi"][0])]}
    assert people["stranger"].get("/v1/requests").json() == []
    for name in ("stranger", "owner"):  # the owner is no guardian here
        assert people[name].post(f"{url}/decision", json=good).status_code == 404
    assert people["meena"].post(f"{url}/decision", json=good).status_code == 200
    for name in ("stranger", "owner", "meena"):  # only the person who asked gets the shares
        assert people[name].get(f"{url}/shares").status_code == 404
    for name in ("stranger", "meena"):
        assert people[name].delete(url).status_code == 404
    assert people["owner"].delete(url).status_code == 200  # the owner can stop a request
    assert people["ravi"].get(f"{url}/shares").status_code == 404


def test_shares_must_be_locked_for_the_person_who_asks(people, stored, keys):
    id, _, shares, _ = stored
    url = f"/v1/requests/{ask(people['ravi'], id).json()['id']}/decision"
    meena, code = people["meena"], shares[1].encode()
    for boxes in ([base64.b64encode(code.encode()).decode()], [locked(code, keys["meena"][0])], ["!"], []):
        assert meena.post(url, json={"approve": True, "boxes": boxes}).status_code == 400
    assert meena.post(url, json={"approve": True, "boxes": ["A" * 20000]}).status_code == 422
    good = locked(code, keys["ravi"][0])
    assert meena.post(url, json={"approve": False, "boxes": [good]}).status_code == 400


def test_refusal_can_change_but_approval_cannot(people, stored, keys):
    id, _, shares, _ = stored
    url = f"/v1/requests/{ask(people['ravi'], id).json()['id']}/decision"
    yes = {"approve": True, "boxes": [locked(shares[1].encode(), keys["ravi"][0])]}
    codes = [people["meena"].post(url, json=b).status_code for b in ({"approve": False}, yes, {"approve": False}, yes)]
    assert codes == [200, 200, 409, 409]


def test_a_new_key_after_asking_does_not_redirect_shares(people, stored, keys):
    """Someone who swaps the requester's key must not receive shares for the old request."""
    id, _, shares, _ = stored
    url = f"/v1/requests/{ask(people['ravi'], id).json()['id']}/decision"
    new = generate("x", PASSWORD)[0]
    people["ravi"].put("/v1/me/key", json={"public_key": new.dump(), "password": PASSWORD})
    body = {"approve": True, "boxes": [locked(shares[1].encode(), new)]}
    assert people["meena"].post(url, json=body).status_code == 400


def test_asking_needs_a_key_and_works_once(app, people, stored):
    id = stored[0]
    assert ask(people["ravi"], id).status_code == 201
    assert ask(people["ravi"], id).status_code == 409
    assert ask(people["ravi"], id, "two\nlines").status_code == 400
    with app.state.engine.begin() as db:
        db.execute(update(OpenRequest).values(expires=int(time.time()) - 1))
    assert people["meena"].get("/v1/requests").json() == []
    assert ask(people["ravi"], id).status_code == 201  # the expired one is gone


def test_owner_without_a_key_cannot_ask(people, sealed):
    path, boxes, _ = sealed
    id = upload(people["owner"], path, boxes).json()["id"]
    assert "key first" in ask(people["owner"], id).json()["detail"]


def page(app, name):
    c = TestClient(app, base_url=ORIGIN, headers={"X-Requested-With": "quorumvault"})
    assert c.post("/v1/login", json={"username": name, "password": PASSWORD}).status_code == 200
    return c


def test_live_messages(app, people, stored):
    with page(app, "meena") as meena:
        with meena.websocket_connect("ws://localhost:8000/v1/live", headers={"Origin": ORIGIN}) as socket:
            ask(people["ravi"], stored[0])
            assert socket.receive_json() == {"changed": "requests"}


def test_live_needs_login_and_our_origin(app, people):
    with page(app, "meena") as meena:
        for headers in ({"Origin": "http://evil.example"}, {}):
            with pytest.raises(WebSocketDisconnect):
                with meena.websocket_connect("ws://localhost:8000/v1/live", headers=headers):
                    pass
        meena.cookies.clear()
        with pytest.raises(WebSocketDisconnect):
            with meena.websocket_connect("ws://localhost:8000/v1/live", headers={"Origin": ORIGIN}):
                pass


def test_live_ends_after_logout(app, people, monkeypatch):
    monkeypatch.setattr(live, "RECHECK_SECONDS", 0.1)
    with page(app, "meena") as meena:
        with meena.websocket_connect("ws://localhost:8000/v1/live", headers={"Origin": ORIGIN}) as socket:
            people["meena"].post("/v1/logout-everywhere")
            with pytest.raises(WebSocketDisconnect):
                socket.receive_json()
