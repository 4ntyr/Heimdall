"""Cryptographic primitives used by Heimdall.

Design
------
* Every account owns an X25519 key pair.
* The private key is never stored in the clear. For users it is wrapped with
  AES-256-GCM under a key derived (HKDF) from the user's 160-bit random *key*,
  which the server generates, shows once, and never stores. For the admin it
  is wrapped under a passphrase-derived (scrypt) key.
* The admin-issued *access token* is stored only as a salted scrypt hash.
* Messages are sealed to the recipient's public key (ECIES style:
  ephemeral X25519 -> HKDF-SHA256 -> AES-256-GCM). The sender's name and the
  body are inside the ciphertext. Anyone who steals the database (including
  the server operator at rest) sees only recipient, timestamp and ciphertext.
  A message can only be decrypted while its recipient is logged in, because
  only then does the server hold the unwrapped private key in memory.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import hmac
import os
import re
from dataclasses import dataclass

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID

# scrypt cost: N=2^15, r=8, p=1  ->  32 MiB of memory per derivation.
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
_SCRYPT_MAXMEM = 128 * 1024 * 1024

KEY_VERSION = 1          # passphrase (scrypt) wrapped
SECRET_KEY_VERSION = 2   # random-key (HKDF) wrapped
TOKEN_N = 2**14
SECRET_BYTES = 20        # 160-bit keys and tokens
MSG_VERSION = 1

_RAW = serialization.Encoding.Raw
_NONCE_LEN = 12
_TAG_LEN = 16


def derive_kek(password: str, salt: bytes, n: int = SCRYPT_N) -> bytes:
    """Derive a 256-bit key-encryption-key from a password."""
    return hashlib.scrypt(
        password.encode("utf-8"),
        salt=salt,
        n=n,
        r=SCRYPT_R,
        p=SCRYPT_P,
        maxmem=_SCRYPT_MAXMEM,
        dklen=32,
    )


@dataclass(frozen=True)
class WrappedIdentity:
    """What the database stores for an account."""

    public_key: bytes
    salt: bytes
    kdf_n: int
    wrapped_private_key: bytes


def _public_bytes(pub: X25519PublicKey) -> bytes:
    return pub.public_bytes(_RAW, serialization.PublicFormat.Raw)


def _identity_aad(username: str) -> bytes:
    return b"heimdall/identity/v1|" + username.encode("utf-8")


def create_identity(username: str, password: str, n: int | None = None) -> WrappedIdentity:
    """Generate a fresh key pair and wrap it under ``password``."""
    return wrap_identity(username, password, X25519PrivateKey.generate(), n)


def wrap_identity(
    username: str, password: str, private_key: X25519PrivateKey, n: int | None = None
) -> WrappedIdentity:
    """Wrap an existing private key (used for registration and password change)."""
    n = n or SCRYPT_N
    salt = os.urandom(16)
    kek = derive_kek(password, salt, n)
    raw = private_key.private_bytes(
        _RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(kek).encrypt(nonce, raw, _identity_aad(username))
    return WrappedIdentity(
        public_key=_public_bytes(private_key.public_key()),
        salt=salt,
        kdf_n=n,
        wrapped_private_key=bytes([KEY_VERSION]) + nonce + ct,
    )


def unwrap_identity(
    username: str, password: str, identity: WrappedIdentity
) -> X25519PrivateKey | None:
    """Return the private key, or ``None`` if the password is wrong."""
    blob = identity.wrapped_private_key
    if len(blob) < 1 + _NONCE_LEN + _TAG_LEN or blob[0] != KEY_VERSION:
        return None
    kek = derive_kek(password, identity.salt, identity.kdf_n)
    try:
        raw = AESGCM(kek).decrypt(
            blob[1 : 1 + _NONCE_LEN], blob[1 + _NONCE_LEN :], _identity_aad(username)
        )
    except InvalidTag:
        return None
    priv = X25519PrivateKey.from_private_bytes(raw)
    if _public_bytes(priv.public_key()) != identity.public_key:
        return None
    return priv


def _message_key(shared: bytes, eph_pub: bytes, recipient_pub: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=None,
        info=b"heimdall/message/v1|" + eph_pub + recipient_pub,
    ).derive(shared)


def seal(recipient_pub: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Encrypt ``plaintext`` so only the holder of the recipient's private key can read it."""
    eph = X25519PrivateKey.generate()
    eph_pub = _public_bytes(eph.public_key())
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_pub))
    key = _message_key(shared, eph_pub, recipient_pub)
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return bytes([MSG_VERSION]) + eph_pub + nonce + ct


def open_sealed(private_key: X25519PrivateKey, blob: bytes, aad: bytes) -> bytes | None:
    """Decrypt a sealed message. Returns ``None`` if it is corrupt or tampered with."""
    if len(blob) < 1 + 32 + _NONCE_LEN + _TAG_LEN or blob[0] != MSG_VERSION:
        return None
    eph_pub = blob[1:33]
    nonce = blob[33 : 33 + _NONCE_LEN]
    ct = blob[33 + _NONCE_LEN :]
    try:
        shared = private_key.exchange(X25519PublicKey.from_public_bytes(eph_pub))
        key = _message_key(shared, eph_pub, _public_bytes(private_key.public_key()))
        return AESGCM(key).decrypt(nonce, ct, aad)
    except (InvalidTag, ValueError):
        return None


# ------------------------------------------------------- generated secrets


def _b32(data: bytes) -> str:
    return base64.b32encode(data).decode("ascii").rstrip("=")


def generate_secret(nbytes: int = SECRET_BYTES) -> str:
    """Random secret formatted for humans: ``ABCD-EFGH-...`` (base32)."""
    s = _b32(os.urandom(nbytes))
    return "-".join(s[i : i + 4] for i in range(0, len(s), 4))


def normalize_secret(text: str) -> str:
    """Accept secrets with or without dashes/spaces, in any case."""
    return re.sub(r"[\s-]", "", text).upper()


def parse_secret(text: str, nbytes: int = SECRET_BYTES) -> bytes | None:
    s = normalize_secret(text)
    try:
        raw = base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None
    return raw if len(raw) == nbytes else None


def generate_user_id() -> str:
    """8 lowercase base32 chars (40 random bits). Public address, not a secret."""
    return _b32(os.urandom(5)).lower()


# ---------------------------------------------------- key-wrapped identities


def _secret_kek(user_id: str, secret: bytes, salt: bytes) -> bytes:
    return HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        info=b"heimdall/identity-kek/v2|" + user_id.encode("utf-8"),
    ).derive(secret)


def _secret_aad(user_id: str) -> bytes:
    return b"heimdall/identity/v2|" + user_id.encode("utf-8")


def wrap_with_secret(user_id: str, secret: bytes, private_key: X25519PrivateKey) -> WrappedIdentity:
    salt = os.urandom(16)
    raw = private_key.private_bytes(
        _RAW, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    nonce = os.urandom(_NONCE_LEN)
    ct = AESGCM(_secret_kek(user_id, secret, salt)).encrypt(nonce, raw, _secret_aad(user_id))
    return WrappedIdentity(
        public_key=_public_bytes(private_key.public_key()),
        salt=salt,
        kdf_n=0,
        wrapped_private_key=bytes([SECRET_KEY_VERSION]) + nonce + ct,
    )


def unwrap_with_secret(
    user_id: str, secret: bytes, identity: WrappedIdentity
) -> X25519PrivateKey | None:
    blob = identity.wrapped_private_key
    if len(blob) < 1 + _NONCE_LEN + _TAG_LEN or blob[0] != SECRET_KEY_VERSION:
        return None
    try:
        raw = AESGCM(_secret_kek(user_id, secret, identity.salt)).decrypt(
            blob[1 : 1 + _NONCE_LEN], blob[1 + _NONCE_LEN :], _secret_aad(user_id)
        )
    except InvalidTag:
        return None
    priv = X25519PrivateKey.from_private_bytes(raw)
    if _public_bytes(priv.public_key()) != identity.public_key:
        return None
    return priv


def new_key_identity(user_id: str) -> tuple[str, X25519PrivateKey, WrappedIdentity]:
    """Fresh key pair + fresh user key. Returns (key for the user, private key, stored form)."""
    key_text = generate_secret()
    priv = X25519PrivateKey.generate()
    return key_text, priv, wrap_with_secret(user_id, parse_secret(key_text), priv)


# ------------------------------------------------------------ access tokens


@dataclass(frozen=True)
class TokenHash:
    salt: bytes
    n: int
    digest: bytes


def hash_token(token: str, n: int | None = None) -> TokenHash:
    n = n or TOKEN_N
    salt = os.urandom(16)
    return TokenHash(salt, n, derive_kek(normalize_secret(token), salt, n))


def verify_token(token: str, th: TokenHash) -> bool:
    return hmac.compare_digest(derive_kek(normalize_secret(token), th.salt, th.n), th.digest)


# --------------------------------------------------------------------------- TLS


def generate_self_signed_cert(cert_path: str, key_path: str, common_name: str = "localhost") -> None:
    """Create a self-signed ECDSA P-256 certificate for the TLS listener."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=3650))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(common_name)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    fd = os.open(key_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(key_pem)
    with open(cert_path, "wb") as fh:
        fh.write(cert.public_bytes(serialization.Encoding.PEM))


def cert_fingerprint(cert_path: str) -> str:
    """SHA-256 fingerprint in the same format ``openssl x509 -fingerprint`` prints."""
    with open(cert_path, "rb") as fh:
        cert = x509.load_pem_x509_certificate(fh.read())
    return ":".join(f"{b:02X}" for b in cert.fingerprint(hashes.SHA256()))
