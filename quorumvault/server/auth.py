"""Passwords, login sessions, and steps that must be finished within minutes."""

import hashlib
import secrets
import threading
import time

from cryptography.exceptions import InvalidKey
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from fastapi import HTTPException
from starlette.requests import HTTPConnection
from sqlalchemy import delete, func, select, update
from sqlalchemy.orm import Session

from .db import LoginFailure, LoginSession, Pending, User

SESSION_SECONDS = 7 * 24 * 3600
WINDOW = 15 * 60
MAX_PER_ACCOUNT = 5    # wrong passwords from one address for one account
MAX_PER_ADDRESS = 30   # wrong passwords from one address for all accounts
PENDING_SECONDS = 10 * 60
MAX_PENDING = 50       # unfinished steps from one address
COOKIE = "qv_session"

# Each Argon2id run takes 64 MiB. Without a limit, many logins at once could use
# up the memory of the server. More requests simply wait for their turn.
_SLOTS = threading.BoundedSemaphore(4)


def hash_password(password: str) -> str:
    kdf = Argon2id(salt=secrets.token_bytes(16), length=32,
                   iterations=3, lanes=1, memory_cost=64 * 1024)
    with _SLOTS:
        return kdf.derive_phc_encoded(password.encode())


# Checked when the account doesn't exist, so that both cases take equally long.
_NOBODY = hash_password(secrets.token_hex())


def password_matches(user: User | None, password: str) -> bool:
    try:
        with _SLOTS:
            Argon2id.verify_phc_encoded(password.encode(), user.password_hash if user else _NOBODY)
        return user is not None
    except InvalidKey:
        return False


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def address_of(connection: HTTPConnection) -> str:
    return connection.client.host if connection.client else "unknown"


def token_of(connection: HTTPConnection) -> str | None:
    """The command line sends a bearer token, the web page a cookie.

    The cookie counts only together with a header that other web sites can't
    send, so a hostile page can't act for a logged-in visitor.
    """
    scheme, _, token = connection.headers.get("authorization", "").partition(" ")
    if scheme.lower() == "bearer":
        return token
    return connection.cookies.get(COOKIE) if from_our_page(connection) else None


def from_our_page(connection: HTTPConnection) -> bool:
    return connection.headers.get("x-requested-with") == "quorumvault"


def _limit(db: Session, username: str, address: str) -> None:
    """Raise 429 after too many wrong tries from one address."""
    db.execute(delete(LoginFailure).where(LoginFailure.time < int(time.time()) - WINDOW))
    recent = select(func.count()).select_from(LoginFailure).where(LoginFailure.address == address)
    if (db.scalar(recent.where(LoginFailure.username == username)) >= MAX_PER_ACCOUNT
            or db.scalar(recent) >= MAX_PER_ADDRESS):
        db.commit()
        raise HTTPException(429, "Too many wrong tries. Try again in 15 minutes.")


def _count_failure(db: Session, username: str, address: str) -> None:
    db.add(LoginFailure(address=address, username=username, time=int(time.time())))
    db.commit()


def check_invite(db: Session, wanted: str, given: str, address: str) -> None:
    if not wanted:
        return
    name = "(invite)"  # no account can have this name
    _limit(db, name, address)
    if not secrets.compare_digest(wanted.encode(), given.encode()):
        if given:
            _count_failure(db, name, address)
        raise HTTPException(403, "This server needs an invite code.")


def check_password(db: Session, username: str, password: str, address: str,
                   for_login: bool = False) -> User:
    """Return the user, or raise 401 or 429. Every wrong try is counted."""
    _limit(db, username, address)
    user = db.scalar(select(User).where(User.username == username))
    good = password_matches(user, password)
    # A right password on a passkey-only account looks exactly like a wrong one.
    if not good or (for_login and not user.password_login):
        _count_failure(db, username, address)
        raise HTTPException(401, "Wrong username or password, or this account "
                                 "accepts only passkeys." if for_login else "Wrong password.")
    return user


def start_session(db: Session, user_id: int) -> str:
    now, token = int(time.time()), secrets.token_urlsafe(32)
    db.execute(delete(LoginSession).where(LoginSession.expires < now))
    db.add(LoginSession(token_hash=_token_hash(token), user_id=user_id,
                        expires=now + SESSION_SECONDS))
    db.commit()
    return token


def find_user(db: Session, token: str | None) -> User | None:
    if not token:
        return None
    return db.scalar(select(User).join(LoginSession, LoginSession.user_id == User.id).where(
        LoginSession.token_hash == _token_hash(token), LoginSession.expires > int(time.time())))


def end_session(db: Session, token: str) -> None:
    db.execute(delete(LoginSession).where(LoginSession.token_hash == _token_hash(token)))
    db.commit()


# --- steps that must be finished within minutes ---

def begin(db: Session, kind: str, data: str, address: str, user_id: int | None = None) -> str:
    """Remember a passkey challenge or a login code; return the token to finish it."""
    now = int(time.time())
    db.execute(delete(Pending).where(Pending.expires < now))
    count = db.scalar(select(func.count()).select_from(Pending).where(Pending.address == address))
    if count >= MAX_PENDING:
        db.commit()
        raise HTTPException(429, "Too many unfinished logins. Try again in 10 minutes.")
    token = secrets.token_urlsafe(32)
    db.add(Pending(token_hash=_token_hash(token), kind=kind, data=data, user_id=user_id,
                   address=address, expires=now + PENDING_SECONDS))
    db.commit()
    return token


def _pending(kind: str, token: str):
    return (Pending.token_hash == _token_hash(token), Pending.kind == kind,
            Pending.expires > int(time.time()))


def finish(db: Session, kind: str, token: str):
    """Return (data, user_id) exactly once, even if two requests arrive together."""
    row = db.execute(delete(Pending).where(*_pending(kind, token))
                     .returning(Pending.data, Pending.user_id)).first()
    db.commit()
    if not row:
        raise HTTPException(400, "This took too long or was already used. Start again.")
    return row


def is_approved(db: Session, token: str) -> bool:
    row = db.execute(select(Pending.user_id).where(*_pending("device", token))).first()
    if not row:
        raise HTTPException(400, "The login code has expired. Start again.")
    return row.user_id is not None


def approve(db: Session, code: str, user: User) -> None:
    changed = db.execute(update(Pending).where(
        Pending.kind == "device", Pending.data == code, Pending.user_id.is_(None),
        Pending.expires > int(time.time())).values(user_id=user.id)).rowcount
    db.commit()
    if not changed:
        raise HTTPException(404, "This code is wrong or has expired.")
