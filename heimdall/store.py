"""SQLite persistence. Only ciphertext and minimal routing metadata are stored."""

from __future__ import annotations

import os
import sqlite3
import threading

from .crypto import WrappedIdentity

_SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    name        TEXT PRIMARY KEY,
    public_key  BLOB NOT NULL,
    kdf_salt    BLOB NOT NULL,
    kdf_n       INTEGER NOT NULL,
    wrapped_key BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS messages (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    recipient TEXT NOT NULL REFERENCES users(name) ON DELETE CASCADE,
    ts        INTEGER NOT NULL,
    seen      INTEGER NOT NULL DEFAULT 0,
    blob      BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_by_recipient ON messages(recipient, id);
"""


class Store:
    def __init__(self, path: str) -> None:
        new = not os.path.exists(path)
        if new:
            # Create with owner-only permissions before sqlite touches it.
            os.close(os.open(path, os.O_WRONLY | os.O_CREAT, 0o600))
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        # Overwrite deleted content with zeros instead of leaving it in free pages.
        self._db.execute("PRAGMA secure_delete = ON")
        self._db.execute("PRAGMA foreign_keys = ON")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ------------------------------------------------------------------ users

    def add_user(self, name: str, ident: WrappedIdentity) -> bool:
        with self._lock:
            try:
                self._db.execute(
                    "INSERT INTO users(name, public_key, kdf_salt, kdf_n, wrapped_key)"
                    " VALUES (?, ?, ?, ?, ?)",
                    (name, ident.public_key, ident.salt, ident.kdf_n, ident.wrapped_private_key),
                )
            except sqlite3.IntegrityError:
                return False
            return True

    def get_user(self, name: str) -> WrappedIdentity | None:
        with self._lock:
            row = self._db.execute(
                "SELECT public_key, kdf_salt, kdf_n, wrapped_key FROM users WHERE name = ?",
                (name,),
            ).fetchone()
        if row is None:
            return None
        return WrappedIdentity(bytes(row[0]), bytes(row[1]), int(row[2]), bytes(row[3]))

    def user_exists(self, name: str) -> bool:
        with self._lock:
            return (
                self._db.execute("SELECT 1 FROM users WHERE name = ?", (name,)).fetchone()
                is not None
            )

    def update_identity(self, name: str, ident: WrappedIdentity) -> None:
        with self._lock:
            self._db.execute(
                "UPDATE users SET public_key = ?, kdf_salt = ?, kdf_n = ?, wrapped_key = ?"
                " WHERE name = ?",
                (ident.public_key, ident.salt, ident.kdf_n, ident.wrapped_private_key, name),
            )

    def delete_user(self, name: str) -> bool:
        with self._lock:
            cur = self._db.execute("DELETE FROM users WHERE name = ?", (name,))
            return cur.rowcount > 0

    def list_users(self) -> list[str]:
        with self._lock:
            return [r[0] for r in self._db.execute("SELECT name FROM users ORDER BY name")]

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
        with self._lock:
            return int(
                self._db.execute(
                    "SELECT COUNT(*) FROM messages WHERE recipient = ? AND seen = 0",
                    (recipient,),
                ).fetchone()[0]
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
        with self._lock:
            return self._db.execute("DELETE FROM messages WHERE ts < ?", (ts,)).rowcount
