"""SQLite persistence. Only ciphertext, hashes and minimal routing metadata are stored."""

from __future__ import annotations

import os
import sqlite3
import threading
from dataclasses import dataclass

from .crypto import WrappedIdentity

SCHEMA_VERSION = 1

PENDING = "pending"
APPROVED = "approved"
SUSPENDED = "suspended"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    user_id      TEXT PRIMARY KEY,
    nickname     TEXT NOT NULL,
    nick_key     TEXT NOT NULL,
    status       TEXT NOT NULL CHECK (status IN ('pending', 'approved', 'suspended')),
    public_key   BLOB NOT NULL,
    key_salt     BLOB NOT NULL,
    wrapped_key  BLOB NOT NULL,
    token_index  BLOB UNIQUE,
    requested_at INTEGER,
    note         BLOB
);
CREATE INDEX IF NOT EXISTS accounts_by_nick ON accounts(nick_key);
CREATE TABLE IF NOT EXISTS messages (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient TEXT NOT NULL REFERENCES accounts(user_id) ON DELETE CASCADE,
    ts        INTEGER NOT NULL,
    seen      INTEGER NOT NULL DEFAULT 0,
    blob      BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_by_recipient ON messages(recipient, id);
CREATE TABLE IF NOT EXISTS admin (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    public_key  BLOB NOT NULL,
    salt        BLOB NOT NULL,
    kdf_n       INTEGER NOT NULL,
    wrapped_key BLOB NOT NULL
);
"""


class IncompatibleDatabase(Exception):
    pass


@dataclass(frozen=True)
class Account:
    user_id: str
    nickname: str
    status: str
    identity: WrappedIdentity
    token_index: bytes | None
    requested_at: int | None
    note: bytes | None


_ACCOUNT_COLS = (
    "user_id, nickname, status, public_key, key_salt, wrapped_key,"
    " token_index, requested_at, note"
)

def _account(row) -> Account:
    return Account(
        user_id=row[0],
        nickname=row[1],
        status=row[2],
        identity=WrappedIdentity(bytes(row[3]), bytes(row[4]), 0, bytes(row[5])),
        token_index=bytes(row[6]) if row[6] is not None else None,
        requested_at=row[7],
        note=bytes(row[8]) if row[8] is not None else None,
    )


class Store:
    def __init__(self, path: str) -> None:
        if not os.path.exists(path):
            # Create with owner-only permissions before sqlite touches it.
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        self._lock = threading.Lock()
        # timeout: the admin CLI may hold a write lock briefly while the server runs.
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None, timeout=10)
        # Zero deleted content in the database file instead of leaving it in free pages.
        self._db.execute("PRAGMA secure_delete = ON")
        self._db.execute("PRAGMA foreign_keys = ON")
        version = self._db.execute("PRAGMA user_version").fetchone()[0]
        has_tables = self._db.execute("SELECT 1 FROM sqlite_master WHERE type = 'table'").fetchone()
        if has_tables and version != SCHEMA_VERSION:
            self._db.close()
            raise IncompatibleDatabase(
                f"{path} has schema version {version}, expected {SCHEMA_VERSION} "
                "(probably created by a pre-release build). Move it away to start fresh."
            )
        self._db.executescript(_SCHEMA)
        self._db.execute(f"PRAGMA user_version = {SCHEMA_VERSION}")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _one(self, sql: str, args=()):
        with self._lock:
            return self._db.execute(sql, args).fetchone()

    def _exec(self, sql: str, args=()) -> int:
        with self._lock:
            return self._db.execute(sql, args).rowcount

    # --------------------------------------------------------------- accounts

    def create_account(
        self,
        user_id: str,
        nickname: str,
        ident: WrappedIdentity,
        requested_at: int | None,
        note: bytes | None = None,
        status: str = PENDING,
    ) -> bool:
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO accounts(user_id, nickname, nick_key, status, public_key,"
                    " key_salt, wrapped_key, requested_at, note) VALUES (?,?,?,?,?,?,?,?,?)",
                    (user_id, nickname, nickname.lower(), status, ident.public_key,
                     ident.salt, ident.wrapped_private_key, requested_at, note),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def get_account(self, user_id: str) -> Account | None:
        row = self._one(f"SELECT {_ACCOUNT_COLS} FROM accounts WHERE user_id = ?", (user_id,))
        return _account(row) if row else None

    def find_by_nickname(self, nickname: str) -> list[Account]:
        """Nicknames are not unique: every account using it, oldest id order."""
        with self._lock:
            rows = self._db.execute(
                f"SELECT {_ACCOUNT_COLS} FROM accounts WHERE nick_key = ? ORDER BY user_id",
                (nickname.lower(),),
            ).fetchall()
        return [_account(r) for r in rows]

    def find_by_token(self, token_index: bytes) -> Account | None:
        row = self._one(f"SELECT {_ACCOUNT_COLS} FROM accounts WHERE token_index = ?", (token_index,))
        return _account(row) if row else None

    def user_id_exists(self, user_id: str) -> bool:
        return self._one("SELECT 1 FROM accounts WHERE user_id = ?", (user_id,)) is not None

    def count_pending(self) -> int:
        return int(self._one("SELECT COUNT(*) FROM accounts WHERE status = ?", (PENDING,))[0])

    def list_accounts(self, status: str | None = None) -> list[Account]:
        with self._lock:
            if status:
                rows = self._db.execute(
                    f"SELECT {_ACCOUNT_COLS} FROM accounts WHERE status = ? ORDER BY requested_at, nickname",
                    (status,),
                ).fetchall()
            else:
                rows = self._db.execute(
                    f"SELECT {_ACCOUNT_COLS} FROM accounts ORDER BY nick_key"
                ).fetchall()
        return [_account(r) for r in rows]

    def set_approved(self, user_id: str, token_index: bytes) -> bool:
        """Approve (or re-approve) an account. Wipes the request note and timestamp.

        Returns False if the account doesn't exist or the token is already in use.
        """
        try:
            return (
                self._exec(
                    "UPDATE accounts SET status = ?, token_index = ?,"
                    " note = NULL, requested_at = NULL WHERE user_id = ?",
                    (APPROVED, token_index, user_id),
                )
                > 0
            )
        except sqlite3.IntegrityError:
            return False

    def set_suspended(self, user_id: str) -> bool:
        return (
            self._exec(
                "UPDATE accounts SET status = ?, token_index = NULL WHERE user_id = ? AND status = ?",
                (SUSPENDED, user_id, APPROVED),
            )
            > 0
        )

    def update_identity(self, user_id: str, ident: WrappedIdentity) -> None:
        self._exec(
            "UPDATE accounts SET public_key = ?, key_salt = ?, wrapped_key = ? WHERE user_id = ?",
            (ident.public_key, ident.salt, ident.wrapped_private_key, user_id),
        )

    def delete_account(self, user_id: str) -> bool:
        return self._exec("DELETE FROM accounts WHERE user_id = ?", (user_id,)) > 0

    # ------------------------------------------------------------------ admin

    def get_admin(self) -> WrappedIdentity | None:
        row = self._one("SELECT public_key, salt, kdf_n, wrapped_key FROM admin WHERE id = 1")
        if row is None:
            return None
        return WrappedIdentity(bytes(row[0]), bytes(row[1]), int(row[2]), bytes(row[3]))

    def set_admin(self, ident: WrappedIdentity) -> None:
        self._exec(
            "INSERT OR REPLACE INTO admin(id, public_key, salt, kdf_n, wrapped_key) VALUES (1,?,?,?,?)",
            (ident.public_key, ident.salt, ident.kdf_n, ident.wrapped_private_key),
        )

    # --------------------------------------------------------------- messages

    def add_message(self, recipient: str, ts: int, blob: bytes, seen: bool = False) -> int:
        with self._lock:
            cur = self._db.execute(
                "INSERT INTO messages(recipient, ts, seen, blob) VALUES (?, ?, ?, ?)",
                (recipient, ts, int(seen), blob),
            )
            return int(cur.lastrowid)

    def list_messages(self, recipient: str) -> list[tuple[int, int, bool, bytes]]:
        with self._lock:
            rows = self._db.execute(
                "SELECT id, ts, seen, blob FROM messages WHERE recipient = ? ORDER BY id",
                (recipient,),
            ).fetchall()
        return [(int(r[0]), int(r[1]), bool(r[2]), bytes(r[3])) for r in rows]

    def count_unseen(self, recipient: str) -> int:
        return int(
            self._one(
                "SELECT COUNT(*) FROM messages WHERE recipient = ? AND seen = 0", (recipient,)
            )[0]
        )

    def mark_seen(self, recipient: str, ids: list[int]) -> None:
        if not ids:
            return
        with self._lock:
            self._db.executemany(
                "UPDATE messages SET seen = 1 WHERE recipient = ? AND id = ?",
                [(recipient, i) for i in ids],
            )

    def delete_messages(self, recipient: str, ids: list[int]) -> int:
        if not ids:
            return 0
        with self._lock:
            cur = self._db.executemany(
                "DELETE FROM messages WHERE recipient = ? AND id = ?",
                [(recipient, i) for i in ids],
            )
            return cur.rowcount

    def purge_before(self, ts: int) -> int:
        return self._exec("DELETE FROM messages WHERE ts < ?", (ts,))
