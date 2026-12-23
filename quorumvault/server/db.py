"""Tables, and the connection to PostgreSQL or SQLite. Times are Unix seconds."""

from pathlib import Path

from alembic import command
from alembic.config import Config
from sqlalchemy import (
    BigInteger,
    Engine,
    ForeignKey,
    String,
    Text,
    UniqueConstraint,
    create_engine,
    event,
    true,
)
from sqlalchemy.engine import make_url
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(32), unique=True)
    password_hash: Mapped[str] = mapped_column(String(200))
    public_key: Mapped[str | None] = mapped_column(Text)
    password_login: Mapped[bool] = mapped_column(default=True, server_default=true())
    created: Mapped[int] = mapped_column(BigInteger)


class LoginSession(Base):
    __tablename__ = "sessions"
    # Only the hash: someone who reads the database can't use the sessions.
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    expires: Mapped[int] = mapped_column(BigInteger)


class LoginFailure(Base):
    __tablename__ = "login_failures"
    id: Mapped[int] = mapped_column(primary_key=True)
    address: Mapped[str] = mapped_column(String(64), index=True)
    username: Mapped[str] = mapped_column(String(32))
    time: Mapped[int] = mapped_column(BigInteger)


class Passkey(Base):
    __tablename__ = "passkeys"
    id: Mapped[int] = mapped_column(primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    credential_id: Mapped[str] = mapped_column(Text, unique=True)  # base64url
    public_key: Mapped[bytes]
    sign_count: Mapped[int] = mapped_column(BigInteger)
    name: Mapped[str] = mapped_column(String(80))
    created: Mapped[int] = mapped_column(BigInteger)
    last_used: Mapped[int | None] = mapped_column(BigInteger)


class Pending(Base):
    """Something that was started and must be finished once, within minutes."""
    __tablename__ = "pending"
    token_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    kind: Mapped[str] = mapped_column(String(20))
    data: Mapped[str] = mapped_column(String(200), index=True)  # challenge or code
    user_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"))
    address: Mapped[str] = mapped_column(String(64), index=True)
    expires: Mapped[int] = mapped_column(BigInteger)


class StoredVault(Base):
    __tablename__ = "vaults"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # also the file name
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(80))
    vault_id: Mapped[str] = mapped_column(String(16))
    epoch: Mapped[int]
    bytes_used: Mapped[int] = mapped_column(BigInteger)  # the vault and its boxes
    created: Mapped[int] = mapped_column(BigInteger)
    owner: Mapped[User] = relationship()
    boxes: Mapped[list["StoredBox"]] = relationship(back_populates="vault", passive_deletes="all")


class StoredBox(Base):
    __tablename__ = "boxes"
    id: Mapped[str] = mapped_column(String(32), primary_key=True)  # also the file name
    stored_vault_id: Mapped[str] = mapped_column(
        ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    guardian_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    received: Mapped[int | None] = mapped_column(BigInteger)
    vault: Mapped[StoredVault] = relationship(back_populates="boxes")
    guardian: Mapped[User] = relationship()


class VaultEvent(Base):
    __tablename__ = "vault_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    stored_vault_id: Mapped[str] = mapped_column(
        ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    username: Mapped[str] = mapped_column(String(32))
    event: Mapped[str] = mapped_column(String(40))
    time: Mapped[int] = mapped_column(BigInteger)


class OpenRequest(Base):
    __tablename__ = "open_requests"
    __table_args__ = (UniqueConstraint("stored_vault_id", "requester_id",
                                       name="one_request_per_person"),)
    id: Mapped[str] = mapped_column(String(32), primary_key=True)
    stored_vault_id: Mapped[str] = mapped_column(
        ForeignKey("vaults.id", ondelete="CASCADE"), index=True)
    requester_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    key_digest: Mapped[str] = mapped_column(String(64))  # shares must be locked for this key
    reason: Mapped[str] = mapped_column(String(300))
    created: Mapped[int] = mapped_column(BigInteger)
    expires: Mapped[int] = mapped_column(BigInteger)
    vault: Mapped[StoredVault] = relationship()
    requester: Mapped[User] = relationship()
    decisions: Mapped[list["Decision"]] = relationship(passive_deletes="all")


class Decision(Base):
    __tablename__ = "decisions"
    __table_args__ = (UniqueConstraint("request_id", "guardian_id",
                                       name="one_decision_per_guardian"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    request_id: Mapped[str] = mapped_column(
        ForeignKey("open_requests.id", ondelete="CASCADE"), index=True)
    guardian_id: Mapped[int] = mapped_column(
        ForeignKey("users.id", ondelete="CASCADE"), index=True)
    approved: Mapped[bool]
    boxes: Mapped[str] = mapped_column(Text)  # JSON list; readable only by the requester
    time: Mapped[int] = mapped_column(BigInteger)
    guardian: Mapped[User] = relationship()


def connect(url: str) -> Engine:
    address = make_url(url)
    if address.drivername == "postgresql":
        address = address.set(drivername="postgresql+psycopg")
    if address.get_backend_name() != "sqlite":
        return create_engine(address, pool_pre_ping=True)
    if address.database:
        Path(address.database).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(address)

    @event.listens_for(engine, "connect")
    def _(connection, _record):
        connection.execute("PRAGMA foreign_keys = ON")  # SQLite ignores them by default

    return engine


def upgrade(engine: Engine, version: str = "head") -> None:
    """Bring the tables to a version. Does nothing if they are current."""
    config = Config()
    config.set_main_option("script_location",
                           str(Path(__file__).with_name("migrations")).replace("%", "%%"))
    with engine.begin() as connection:
        config.attributes["connection"] = connection
        command.upgrade(config, version)
