"""Asking guardians to open a vault, and their answers.

An approval is the guardian's share, encrypted in the guardian's browser to the
public key of the person who asks. The server passes it on and can't read it.
The server does enforce who may ask, how long a request lasts and that the
owner can stop it. Those rules are only as strong as the server; the number of
guardians who must agree is enforced by the encryption itself.
"""

import base64
import json
import time
import uuid
from typing import Annotated, Callable

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy import delete, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ..identity import MAGIC as BOX_MAGIC
from ..identity import PublicKey
from .db import Decision, OpenRequest, StoredBox, StoredVault, User
from .live import Hub

LIFETIME = 48 * 3600
MAX_BOX = 8 * 1024


class Ask(BaseModel):
    reason: str = Field(min_length=1, max_length=300)


class Decide(BaseModel):
    approve: bool
    boxes: list[Annotated[str, Field(max_length=MAX_BOX * 4 // 3 + 4)]] = Field([], max_length=4)


def router(Db, Me, hub: Hub, note: Callable) -> APIRouter:
    routes = APIRouter()

    def guardians(db: Session, vault: StoredVault) -> list[User]:
        return list(db.scalars(select(User).where(User.id.in_(
            select(StoredBox.guardian_id).where(StoredBox.stored_vault_id == vault.id)
        )).order_by(User.username)))

    def tell(db: Session, vault: StoredVault, requester_id: int) -> None:
        hub.tell([vault.owner_id, requester_id, *(g.id for g in guardians(db, vault))], "requests")

    def get(db: Session, id: str) -> OpenRequest:
        request = db.get(OpenRequest, id)
        if not request or request.expires <= time.time():
            raise HTTPException(404, "There is no such request, or it has expired.")
        return request

    @routes.post("/v1/vaults/{id}/requests", status_code=201)
    def ask(id: str, body: Ask, me: Me, db: Db):
        vault = db.get(StoredVault, id)
        if not vault or (vault.owner_id != me.id
                         and me.id not in {g.id for g in guardians(db, vault)}):
            raise HTTPException(404, "There is no such vault.")
        if not me.public_key:
            raise HTTPException(400, "Make a key first, so that guardians can send you their shares.")
        if not body.reason.isprintable():
            raise HTTPException(400, "Write the reason on one line.")
        now = int(time.time())
        db.execute(delete(OpenRequest).where(OpenRequest.expires <= now))
        request = OpenRequest(id=uuid.uuid4().hex, stored_vault_id=vault.id, requester_id=me.id,
                              key_digest=PublicKey.load(me.public_key).digest.hex(),
                              reason=body.reason, created=now, expires=now + LIFETIME)
        db.add(request)
        note(db, vault, me, "asked to open")
        try:
            db.commit()
        except IntegrityError:
            raise HTTPException(409, "You have already asked for this vault.") from None
        tell(db, vault, me.id)
        return {"id": request.id}

    @routes.get("/v1/requests")
    def list_requests(me: Me, db: Db):
        mine = select(StoredBox.stored_vault_id).where(StoredBox.guardian_id == me.id)
        rows = db.scalars(select(OpenRequest).join(StoredVault).where(
            OpenRequest.expires > int(time.time()),
            or_(OpenRequest.requester_id == me.id, StoredVault.owner_id == me.id,
                OpenRequest.stored_vault_id.in_(mine))).order_by(OpenRequest.created.desc()))
        result = []
        for r in rows:
            decided = {d.guardian_id: d.approved for d in r.decisions}
            people = guardians(db, r.vault)
            result.append({
                "id": r.id, "vault": {"id": r.vault.id, "name": r.vault.name,
                                      "owner": r.vault.owner.username},
                "requester": r.requester.username, "reason": r.reason,
                "created": r.created, "expires": r.expires,
                "guardians": [{"username": g.username, "approved": decided.get(g.id)} for g in people],
                "my_boxes": list(db.scalars(select(StoredBox.id).where(
                    StoredBox.stored_vault_id == r.vault.id, StoredBox.guardian_id == me.id))),
                "can_cancel": me.id in (r.requester_id, r.vault.owner_id)})
        return result

    @routes.post("/v1/requests/{id}/decision")
    def decide(id: str, body: Decide, me: Me, db: Db):
        request = get(db, id)
        if me.id not in {g.id for g in guardians(db, request.vault)}:
            raise HTTPException(404, "There is no such request, or it has expired.")
        if body.approve != bool(body.boxes):
            raise HTTPException(400, "An approval needs your share, and a refusal must not have one.")
        for text in body.boxes:
            try:
                box = base64.b64decode(text, validate=True)
            except ValueError:
                box = b""
            start = BOX_MAGIC + bytes.fromhex(request.key_digest)
            if not box.startswith(start) or len(box) > MAX_BOX:
                raise HTTPException(400, "The share is not locked for the person who asks.")
        old = db.scalar(select(Decision).where(Decision.request_id == id,
                                               Decision.guardian_id == me.id))
        if old and old.approved:
            raise HTTPException(409, "You have already approved. A share that was sent can't be taken back.")
        if old:
            db.delete(old)
            db.flush()
        db.add(Decision(request_id=id, guardian_id=me.id, approved=body.approve,
                        boxes=json.dumps(body.boxes), time=int(time.time())))
        note(db, request.vault, me, "approved a request" if body.approve else "refused a request")
        try:
            db.commit()
        except IntegrityError:
            raise HTTPException(409, "You have already answered this request.") from None
        tell(db, request.vault, request.requester_id)
        return {"ok": True}

    @routes.get("/v1/requests/{id}/shares")
    def shares(id: str, me: Me, db: Db):
        request = get(db, id)
        if request.requester_id != me.id:
            raise HTTPException(404, "There is no such request, or it has expired.")
        return [{"guardian": d.guardian.username, "boxes": json.loads(d.boxes)}
                for d in request.decisions if d.approved]

    @routes.delete("/v1/requests/{id}")
    def cancel(id: str, me: Me, db: Db):
        request = get(db, id)
        if me.id not in (request.requester_id, request.vault.owner_id):
            raise HTTPException(404, "There is no such request, or it has expired.")
        vault, requester_id = request.vault, request.requester_id
        note(db, vault, me, "closed a request")
        db.delete(request)
        db.commit()
        tell(db, vault, requester_id)
        return {"ok": True}

    return routes
