"""Administrative operations shared by the CLI and the tests."""

from __future__ import annotations

import re
import time

from . import crypto
from .store import APPROVED, PENDING, SUSPENDED, Account, Store

NICK_RE = re.compile(r"^[A-Za-z0-9_-]{2,20}$")
MIN_PASSPHRASE = 12
MIN_CUSTOM_TOKEN = 24  # the token lookup hash is fast, so custom tokens must be long
ADMIN_LABEL = "admin"


class AdminError(Exception):
    pass


def note_aad(user_id: str) -> bytes:
    return b"heimdall/note/v1|" + user_id.encode("utf-8")


def init_admin(store: Store, passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE:
        raise AdminError(f"passphrase must be at least {MIN_PASSPHRASE} characters")
    store.set_admin(crypto.create_identity(ADMIN_LABEL, passphrase))


def unlock_admin(store: Store, passphrase: str):
    ident = store.get_admin()
    if ident is None:
        raise AdminError("no admin key; run 'admin-init' first")
    priv = crypto.unwrap_identity(ADMIN_LABEL, passphrase, ident)
    if priv is None:
        raise AdminError("wrong admin passphrase")
    return priv


def decrypt_note(admin_priv, account: Account) -> str | None:
    if account.note is None:
        return None
    plain = crypto.open_sealed(admin_priv, account.note, note_aad(account.user_id))
    return plain.decode("utf-8", "replace") if plain is not None else "<unreadable>"


def _require(store: Store, user_id: str) -> Account:
    acct = store.get_account(user_id.lower())
    if acct is None:
        raise AdminError(f"no account with user id {user_id!r}")
    return acct


def approve(store: Store, user_id: str, token: str | None = None) -> str:
    """Approve a pending or suspended account. Returns the access token to hand over."""
    acct = _require(store, user_id)
    if acct.status == APPROVED:
        raise AdminError("already approved (use 'revoke' first to issue a new token)")
    if token is None:
        token = crypto.generate_secret()
    elif len(crypto.normalize_secret(token)) < MIN_CUSTOM_TOKEN:
        raise AdminError(
            f"custom token must be at least {MIN_CUSTOM_TOKEN} characters"
            " (ignoring dashes/spaces); omit --token to generate one"
        )
    if not store.set_approved(acct.user_id, crypto.token_index(token)):
        raise AdminError("that token is already in use by another account")
    return token


def reject(store: Store, user_id: str) -> None:
    acct = _require(store, user_id)
    if acct.status != PENDING:
        raise AdminError(f"account is {acct.status}, not pending (use 'deluser')")
    store.delete_account(acct.user_id)


def revoke(store: Store, user_id: str) -> None:
    acct = _require(store, user_id)
    if acct.status != APPROVED:
        raise AdminError(f"account is {acct.status}, not approved")
    store.set_suspended(acct.user_id)


def delete(store: Store, user_id: str) -> None:
    acct = _require(store, user_id)
    store.delete_account(acct.user_id)


def create_account(store: Store, nickname: str) -> tuple[str, str, str]:
    """Create an already-approved account. Returns (user_id, key, access_token)."""
    if not NICK_RE.match(nickname):
        raise AdminError("nickname must be 2-20 chars of A-Z a-z 0-9 _ -")
    user_id, key, ident = new_account_material(store)
    if not store.create_account(user_id, nickname, ident, int(time.time())):
        raise AdminError("could not create account")
    return user_id, key, approve(store, user_id)


def new_account_material(store: Store) -> tuple[str, str, crypto.WrappedIdentity]:
    for _ in range(10):
        user_id = crypto.generate_user_id()
        if not store.user_id_exists(user_id):
            key, _, ident = crypto.new_key_identity(user_id)
            return user_id, key, ident
    raise AdminError("could not allocate a user id")


__all__ = [
    "APPROVED", "PENDING", "SUSPENDED", "AdminError", "NICK_RE", "approve", "create_account",
    "decrypt_note", "delete", "init_admin", "new_account_material", "note_aad", "reject",
    "revoke", "unlock_admin",
]
