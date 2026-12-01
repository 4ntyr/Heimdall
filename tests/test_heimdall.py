"""End-to-end and unit tests. Run with: python3 -m unittest discover -v tests"""

from __future__ import annotations

import asyncio
import os
import re
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from heimdall import admin, crypto, server  # noqa: E402
from heimdall.server import Config, HeimdallServer, make_ssl_context  # noqa: E402
from heimdall.store import Store  # noqa: E402

crypto.SCRYPT_N = 2**12  # keep tests fast
crypto.TOKEN_N = 2**12
server.TLS_PROBE_TIMEOUT = 0.3
server.KNOCK_TIMEOUT = 1
server.REVOCATION_CHECK_INTERVAL = 0.2

KNOCK = "open-sesame-123"
ADMIN_PASS = "admin passphrase!"


class CryptoTests(unittest.TestCase):
    def test_passphrase_identity(self):
        ident = crypto.create_identity("admin", "password123")
        self.assertIsNotNone(crypto.unwrap_identity("admin", "password123", ident))
        self.assertIsNone(crypto.unwrap_identity("admin", "wrong-password", ident))

    def test_key_identity_bound_to_user_id(self):
        key, _, ident = crypto.new_key_identity("abcdefgh")
        secret = crypto.parse_secret(key.lower().replace("-", " "))
        self.assertIsNotNone(crypto.unwrap_with_secret("abcdefgh", secret, ident))
        self.assertIsNone(crypto.unwrap_with_secret("abcdefgz", secret, ident))
        other = crypto.parse_secret(crypto.generate_secret())
        self.assertIsNone(crypto.unwrap_with_secret("abcdefgh", other, ident))

    def test_parse_secret_rejects_garbage(self):
        self.assertIsNone(crypto.parse_secret("not a key!"))
        self.assertIsNone(crypto.parse_secret("ABCD"))

    def test_token_hash(self):
        th = crypto.hash_token("ABCD-EFGH-IJKL")
        self.assertTrue(crypto.verify_token("abcdefghijkl", th))
        self.assertFalse(crypto.verify_token("abcdefghijkm", th))

    def test_seal_open(self):
        _, priv, ident = crypto.new_key_identity("bobbobbo")
        blob = crypto.seal(ident.public_key, b"hello", b"aad")
        self.assertEqual(crypto.open_sealed(priv, blob, b"aad"), b"hello")
        self.assertIsNone(crypto.open_sealed(priv, blob, b"other-aad"))
        tampered = blob[:-1] + bytes([blob[-1] ^ 1])
        self.assertIsNone(crypto.open_sealed(priv, tampered, b"aad"))

    def test_clean_strips_escape_sequences(self):
        self.assertEqual(server.clean("hi\x1b[2Jthere‮\x07"), "hi[2Jthere")


class LineClient:
    def __init__(self, port: int, tls: bool = True, knock: str | None = KNOCK):
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw)
        self.sock = raw
        self.buf = ""
        if knock:
            self.line(knock)

    def expect(self, text: str, timeout: float = 5.0) -> str:
        deadline = time.monotonic() + timeout
        while text not in self.buf:
            if time.monotonic() > deadline:
                raise AssertionError(f"timed out waiting for {text!r}; got {self.buf!r}")
            self.sock.settimeout(max(0.05, deadline - time.monotonic()))
            try:
                chunk = self.sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                raise AssertionError(f"connection closed waiting for {text!r}; got {self.buf!r}")
            self.buf += chunk.decode("utf-8", "replace")
        idx = self.buf.index(text) + len(text)
        out, self.buf = self.buf[:idx], self.buf[idx:]
        return out

    def read_all(self, timeout: float = 3.0) -> bytes:
        """Read until the server closes; return everything received."""
        data = b""
        self.sock.settimeout(timeout)
        try:
            while chunk := self.sock.recv(4096):
                data += chunk
        except (socket.timeout, ConnectionError, ssl.SSLError):
            pass
        return data

    def line(self, text: str) -> None:
        self.sock.sendall(text.encode() + b"\n")

    def request(self, nickname: str, note: str = "") -> tuple[str, str]:
        self.expect("[q]uit? ")
        self.line("r")
        self.expect("chars): ")
        self.line(nickname)
        self.expect("to skip): ")
        self.line(note)
        out = self.expect("bye")
        user_id = re.search(r"user id : (\S+)", out).group(1)
        key = re.search(r"key     : (\S+)", out).group(1)
        return user_id, key

    def login(self, user_id: str, token: str, key: str, ok: bool = True) -> None:
        self.expect("[q]uit? ")
        self.line("l")
        self.expect("user id: ")
        self.line(user_id)
        self.expect("access token: ")
        self.line(token)
        self.expect("key: ")
        self.line(key)
        self.expect("/help for commands." if ok else "invalid credentials")

    def close(self) -> None:
        self.sock.close()


class ServerTestCase(unittest.TestCase):
    config_overrides: dict = {}
    knock: str | None = KNOCK

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cert = os.path.join(self.tmp.name, "c.pem")
        key = os.path.join(self.tmp.name, "k.pem")
        crypto.generate_self_signed_cert(cert, key)
        self.store = Store(os.path.join(self.tmp.name, "db.sqlite"))
        admin.init_admin(self.store, ADMIN_PASS)
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        config = Config(port=self.port, **self.config_overrides)
        self.loop = asyncio.new_event_loop()
        started = threading.Event()
        knock = (lambda: self.knock) if self.knock else None

        def run():
            asyncio.set_event_loop(self.loop)
            self.server = HeimdallServer(config, self.store, make_ssl_context(cert, key), "FP", knock)
            self.task = self.loop.create_task(self.server.serve(self.listener))
            started.set()
            try:
                self.loop.run_until_complete(self.task)
            except asyncio.CancelledError:
                pass

        self.thread = threading.Thread(target=run, daemon=True)
        self.thread.start()
        started.wait()
        self.clients: list[LineClient] = []

    def client(self, tls: bool = True, knock: str | None = "default") -> LineClient:
        c = LineClient(self.port, tls, self.knock if knock == "default" else knock)
        self.clients.append(c)
        return c

    def account(self, nickname: str) -> tuple[str, str, str]:
        """Request + approve. Returns (user_id, token, key)."""
        c = self.client()
        user_id, key = c.request(nickname)
        token = admin.approve(self.store, user_id)
        return user_id, token, key

    def tearDown(self):
        for c in self.clients:
            c.close()
        self.loop.call_soon_threadsafe(self.task.cancel)
        self.thread.join(5)
        self.loop.close()
        self.listener.close()
        self.store.close()
        self.tmp.cleanup()


class KnockTests(ServerTestCase):
    def test_correct_knock_gets_banner(self):
        c = self.client()
        c.expect("transport: encrypted (TLSv1.3)")

    def test_wrong_knock_is_silent(self):
        c = self.client(knock="wrong-phrase")
        self.assertEqual(c.read_all(), b"")

    def test_no_knock_is_silent(self):
        c = self.client(knock=None)
        self.assertEqual(c.read_all(), b"")

    def test_plaintext_is_silent(self):
        c = self.client(tls=False, knock=KNOCK)
        self.assertEqual(c.read_all(), b"")

    def test_repeated_failures_get_banned(self):
        for _ in range(server.KNOCK_BAN_THRESHOLD):
            self.client(knock="nope").read_all()
        # Even the right phrase is ignored now: the connection is dropped before TLS.
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        raw = socket.create_connection(("127.0.0.1", self.port), timeout=5)
        with self.assertRaises(OSError):  # ssl.SSLError and ConnectionError are OSErrors
            ctx.wrap_socket(raw)
        raw.close()


class AccountTests(ServerTestCase):
    def test_request_note_is_sealed_to_admin(self):
        c = self.client()
        user_id, _ = c.request("alice", note="signal: @alice.01")
        acct = self.store.get_account(user_id)
        self.assertEqual(acct.status, admin.PENDING)
        self.assertNotIn(b"signal", acct.note)
        priv = admin.unlock_admin(self.store, ADMIN_PASS)
        self.assertEqual(admin.decrypt_note(priv, acct), "signal: @alice.01")
        with self.assertRaises(admin.AdminError):
            admin.unlock_admin(self.store, "wrong passphrase!!")
        admin.approve(self.store, user_id)
        self.assertIsNone(self.store.get_account(user_id).note)  # wiped

    def test_pending_cannot_login_and_status_works(self):
        c = self.client()
        user_id, key = c.request("alice")
        s = self.client()
        s.expect("[q]uit? ")
        s.line("s")
        s.expect("user id: ")
        s.line(user_id)
        s.expect("key: ")
        s.line(key)
        s.expect("PENDING")
        s.login(user_id, "AAAA-BBBB-CCCC-DDDD", key, ok=False)

    def test_login_needs_all_three(self):
        user_id, token, key = self.account("alice")
        self.client().login(user_id, token, crypto.generate_secret(), ok=False)
        self.client().login(user_id, crypto.generate_secret(), key, ok=False)
        self.client().login(user_id, token, key)

    def test_nickname_unique(self):
        self.account("alice")
        c = self.client()
        c.expect("[q]uit? ")
        c.line("r")
        c.expect("chars): ")
        c.line("ALICE")
        c.expect("nickname unavailable")

    def test_revoke_kicks_live_session(self):
        user_id, token, key = self.account("alice")
        c = self.client()
        c.login(user_id, token, key)
        admin.revoke(self.store, user_id)
        c.expect("access has been revoked")
        self.client().login(user_id, token, key, ok=False)
        new_token = admin.approve(self.store, user_id)
        self.client().login(user_id, new_token, key)

    def test_rekey(self):
        user_id, token, key = self.account("alice")
        c = self.client()
        c.login(user_id, token, key)
        c.line("/rekey")
        c.expect("current key: ")
        c.line(key)
        out = c.expect("SAVE IT NOW")
        new_key = re.search(r"new key: (\S+)", out).group(1)
        self.client().login(user_id, token, key, ok=False)
        self.client().login(user_id, token, new_key)


class MessagingTests(ServerTestCase):
    def test_offline_message_is_stored_encrypted_and_readable(self):
        a_id, a_tok, a_key = self.account("alice")
        b_id, b_tok, b_key = self.account("bob")
        b = self.client()
        b.login(b_id, b_tok, b_key)
        b.line(f"/msg {a_id} the eagle lands at dawn")
        b.expect("(stored encrypted)")

        rows = self.store.list_messages(a_id)
        self.assertEqual(len(rows), 1)
        self.assertNotIn(b"eagle", rows[0][3])
        self.assertNotIn(b"bob", rows[0][3])

        a = self.client()
        a.login(a_id, a_tok, a_key)
        a.line("/inbox")
        a.expect(f"bob [{b_id}]")
        a.line("/read 1")
        a.expect("the eagle lands at dawn")
        a.line("/del all")
        a.expect("deleted 1 message(s)")
        self.assertEqual(self.store.list_messages(a_id), [])

    def test_live_delivery_whois_and_rooms(self):
        a_id, a_tok, a_key = self.account("alice")
        b_id, b_tok, b_key = self.account("bob")
        a = self.client()
        a.login(a_id, a_tok, a_key)
        b = self.client()
        b.login(b_id, b_tok, b_key)
        b.line("/whois Alice")
        b.expect(f"alice [{a_id}]")
        b.line(f"/msg {a_id} ping")
        a.expect(f"(dm) <bob [{b_id}]> ping")
        b.expect("delivered live")
        b.line("/msg alice ping")  # nicknames are not addresses
        b.expect("no such user id")

        a.line("/join ops")
        a.expect("joined #ops")
        b.line("/join ops")
        b.expect("joined #ops")
        a.expect("bob")
        b.line("hello room \x1b[31mred")
        a.expect("#ops <bob [" + b_id + "]> hello room [31mred")

    def test_cannot_message_pending_user(self):
        b_id, b_tok, b_key = self.account("bob")
        pending_id, _ = self.client().request("carol")
        b = self.client()
        b.login(b_id, b_tok, b_key)
        b.line(f"/msg {pending_id} hi")
        b.expect("no such user id")

    def test_delete_account(self):
        a_id, a_tok, a_key = self.account("alice")
        a = self.client()
        a.login(a_id, a_tok, a_key)
        a.line("/deleteaccount")
        a.expect("current key: ")
        a.line(a_key)
        a.expect("confirm: ")
        a.line("DELETE")
        a.expect("account deleted")
        self.assertIsNone(self.store.get_account(a_id))


class NoKnockPlaintextRefusedTests(ServerTestCase):
    knock = None

    def test_plaintext_gets_explanation_without_knock(self):
        c = self.client(tls=False, knock=None)
        c.expect("requires TLS")


class AllowPlaintextTests(ServerTestCase):
    config_overrides = {"allow_plaintext": True}

    def test_plaintext_with_knock(self):
        c = self.client(tls=False)
        c.expect("WARNING: plaintext")


class AdminTests(unittest.TestCase):
    def test_adduser_and_custom_token(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(os.path.join(tmp, "db"))
            user_id, key, token = admin.create_account(store, "root_ops")
            acct = store.get_account(user_id)
            self.assertEqual(acct.status, admin.APPROVED)
            self.assertTrue(crypto.verify_token(token, acct.token))
            admin.revoke(store, user_id)
            with self.assertRaises(admin.AdminError):
                admin.approve(store, user_id, token="short")
            admin.approve(store, user_id, token="a long custom token")
            self.assertTrue(crypto.verify_token("A LONG CUSTOM TOKEN", store.get_account(user_id).token))
            store.close()


if __name__ == "__main__":
    unittest.main()
