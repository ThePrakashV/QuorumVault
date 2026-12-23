"""Passkeys (WebAuthn): login with Windows Hello, a fingerprint, a phone or a key.

The private key never leaves the person's device. The server sends a random
challenge, and the device signs it together with the web address. A copy of our
page at another address therefore gets a signature that is useless here.
"""

import json
import time
from typing import Annotated, Callable

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session
from webauthn import (
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import base64url_to_bytes, bytes_to_base64url
from webauthn.helpers.exceptions import WebAuthnException
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

from . import auth
from .db import Passkey, User

MAX_PASSKEYS = 20
REFUSED = "The passkey was not accepted. Try again."

Password = Annotated[str, Field(max_length=256)]


class Confirm(BaseModel):
    password: Password


class NewPasskey(BaseModel):
    state: str = Field(max_length=100)
    name: str = Field(min_length=1, max_length=80)
    credential: dict


class PasskeyLogin(BaseModel):
    state: str = Field(max_length=100)
    credential: dict


class PasswordLogin(Confirm):
    enabled: bool


def router(Db, Me, origin: str, domain: str, logged_in: Callable) -> APIRouter:
    routes = APIRouter()

    def count(db: Session, user: User) -> int:
        """Lock the user first, so that two requests can't both take the last passkey."""
        db.execute(select(User.id).where(User.id == user.id).with_for_update())
        db.refresh(user)
        return db.scalar(select(func.count()).select_from(Passkey).where(Passkey.user_id == user.id))

    def confirm(db: Session, me: User, body: Confirm, request: Request) -> None:
        """A stolen session alone must not be able to change how one logs in."""
        auth.check_password(db, me.username, body.password, auth.address_of(request))

    @routes.get("/v1/passkeys")
    def list_passkeys(me: Me, db: Db):
        rows = db.scalars(select(Passkey).where(Passkey.user_id == me.id).order_by(Passkey.id))
        return [{"id": r.id, "name": r.name, "created": r.created, "last_used": r.last_used}
                for r in rows]

    @routes.post("/v1/passkeys/options")
    def new_passkey_options(body: Confirm, me: Me, request: Request, db: Db):
        confirm(db, me, body, request)
        existing = db.scalars(select(Passkey.credential_id).where(Passkey.user_id == me.id)).all()
        if len(existing) >= MAX_PASSKEYS:
            raise HTTPException(400, "Remove a passkey first.")
        options = generate_registration_options(
            rp_id=domain, rp_name="QuorumVault", user_name=me.username,
            user_id=str(me.id).encode(),
            authenticator_selection=AuthenticatorSelectionCriteria(
                resident_key=ResidentKeyRequirement.REQUIRED,  # login without typing a name
                user_verification=UserVerificationRequirement.REQUIRED),
            exclude_credentials=[PublicKeyCredentialDescriptor(id=base64url_to_bytes(c))
                                 for c in existing])
        state = auth.begin(db, "new passkey", bytes_to_base64url(options.challenge),
                           auth.address_of(request), me.id)
        return {"state": state, "options": json.loads(options_to_json(options))}

    @routes.post("/v1/passkeys", status_code=201)
    def add_passkey(body: NewPasskey, me: Me, db: Db):
        step = auth.finish(db, "new passkey", body.state)
        if step.user_id != me.id or not body.name.isprintable():
            raise HTTPException(400, REFUSED)
        try:
            result = verify_registration_response(
                credential=body.credential, expected_challenge=base64url_to_bytes(step.data),
                expected_rp_id=domain, expected_origin=origin, require_user_verification=True)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            raise HTTPException(400, REFUSED) from None
        db.add(Passkey(user_id=me.id, name=body.name, created=int(time.time()),
                       credential_id=bytes_to_base64url(result.credential_id),
                       public_key=result.credential_public_key, sign_count=result.sign_count))
        try:
            db.commit()
        except IntegrityError:
            raise HTTPException(409, "This passkey is already registered.") from None
        return {"ok": True}

    @routes.post("/v1/passkeys/{id}/remove")
    def remove_passkey(id: int, body: Confirm, me: Me, request: Request, db: Db):
        confirm(db, me, body, request)
        last = count(db, me) == 1
        row = db.get(Passkey, id)
        if not row or row.user_id != me.id:
            raise HTTPException(404, "There is no such passkey.")
        if last and not me.password_login:
            raise HTTPException(400, "This is your only way to log in. "
                                     "Allow password login or add another passkey first.")
        db.delete(row)
        db.commit()
        return {"ok": True}

    @routes.put("/v1/me/password-login")
    def set_password_login(body: PasswordLogin, me: Me, request: Request, db: Db):
        confirm(db, me, body, request)
        if not body.enabled and count(db, me) == 0:
            raise HTTPException(400, "Add a passkey first.")
        me.password_login = body.enabled
        db.commit()
        return {"password_login": me.password_login}

    @routes.post("/v1/passkey-login/options")
    def login_options(request: Request, db: Db):
        options = generate_authentication_options(
            rp_id=domain, user_verification=UserVerificationRequirement.REQUIRED)
        state = auth.begin(db, "passkey login", bytes_to_base64url(options.challenge),
                           auth.address_of(request))
        return {"state": state, "options": json.loads(options_to_json(options))}

    @routes.post("/v1/passkey-login")
    def login(body: PasskeyLogin, request: Request, db: Db):
        step = auth.finish(db, "passkey login", body.state)
        row = db.scalar(select(Passkey).where(
            Passkey.credential_id == str(body.credential.get("id"))).with_for_update())
        if not row:
            raise HTTPException(401, "This passkey is not registered here.")
        try:
            result = verify_authentication_response(
                credential=body.credential, expected_challenge=base64url_to_bytes(step.data),
                expected_rp_id=domain, expected_origin=origin, require_user_verification=True,
                credential_public_key=row.public_key, credential_current_sign_count=row.sign_count)
        except (WebAuthnException, ValueError, KeyError, TypeError):
            raise HTTPException(401, REFUSED) from None
        row.sign_count, row.last_used = result.new_sign_count, int(time.time())
        db.commit()
        return logged_in(request, db, row.user_id)

    return routes
