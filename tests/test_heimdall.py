"""End-to-end and unit tests. Run with: python3 -m unittest discover -v tests"""

from __future__ import annotations

import asyncio
import os
import socket
import ssl
import sys
import tempfile
import threading
import time
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from heimdall import crypto, server  # noqa: E402
from heimdall.server import Config, HeimdallServer, make_ssl_context  # noqa: E402
from heimdall.store import Store  # noqa: E402

crypto.SCRYPT_N = 2**12  # keep tests fast
server.TLS_PROBE_TIMEOUT = 0.3


class CryptoTests(unittest.TestCase):
    def test_identity_roundtrip_and_wrong_password(self):
        ident = crypto.create_identity("alice", "password123")
        self.assertIsNotNone(crypto.unwrap_identity("alice", "password123", ident))
        self.assertIsNone(crypto.unwrap_identity("alice", "wrong-password", ident))
        # Wrapped key is bound to the username.
        self.assertIsNone(crypto.unwrap_identity("mallory", "password123", ident))

    def test_seal_open(self):
        ident = crypto.create_identity("bob", "password123")
        priv = crypto.unwrap_identity("bob", "password123", ident)
        blob = crypto.seal(ident.public_key, b"hello", b"aad")
        self.assertEqual(crypto.open_sealed(priv, blob, b"aad"), b"hello")
        self.assertIsNone(crypto.open_sealed(priv, blob, b"other-aad"))
        tampered = blob[:-1] + bytes([blob[-1] ^ 1])
        self.assertIsNone(crypto.open_sealed(priv, tampered, b"aad"))

    def test_password_change_keeps_key(self):
        ident = crypto.create_identity("carol", "password123")
        priv = crypto.unwrap_identity("carol", "password123", ident)
        rewrapped = crypto.wrap_identity("carol", "newpassword", priv)
        self.assertEqual(rewrapped.public_key, ident.public_key)
        self.assertIsNotNone(crypto.unwrap_identity("carol", "newpassword", rewrapped))
        self.assertIsNone(crypto.unwrap_identity("carol", "password123", rewrapped))

    def test_clean_strips_escape_sequences(self):
        self.assertEqual(server.clean("hi\x1b[2Jthere‮\x07"), "hi[2Jthere")


class LineClient:
    def __init__(self, port: int, tls: bool = False):
        raw = socket.create_connection(("127.0.0.1", port), timeout=5)
        if tls:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            raw = ctx.wrap_socket(raw)
        self.sock = raw
        self.buf = ""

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

    def line(self, text: str) -> None:
        self.sock.sendall(text.encode() + b"\n")

    def register(self, name: str, pw: str) -> None:
        self.expect("[q]uit? ")
        self.line("r")
        self.expect("chars): ")
        self.line(name)
        self.expect("chars): ")
        self.line(pw)
        self.expect("password: ")
        self.line(pw)
        self.expect("/help for commands.")

    def login(self, name: str, pw: str, ok: bool = True) -> None:
        self.expect("[q]uit? ")
        self.line("l")
        self.expect("username: ")
        self.line(name)
        self.expect("password: ")
        self.line(pw)
        self.expect("/help for commands." if ok else "invalid credentials")

    def close(self) -> None:
        self.sock.close()


class ServerTestCase(unittest.TestCase):
    config_overrides: dict = {}

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        cert = os.path.join(self.tmp.name, "c.pem")
        key = os.path.join(self.tmp.name, "k.pem")
        crypto.generate_self_signed_cert(cert, key)
        self.store = Store(os.path.join(self.tmp.name, "db.sqlite"))
        self.listener = socket.create_server(("127.0.0.1", 0))
        self.port = self.listener.getsockname()[1]
        config = Config(port=self.port, **self.config_overrides)
        self.loop = asyncio.new_event_loop()
        started = threading.Event()

        def run():
            asyncio.set_event_loop(self.loop)
            self.server = HeimdallServer(config, self.store, make_ssl_context(cert, key), "FP")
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

    def client(self, tls: bool = False) -> LineClient:
        c = LineClient(self.port, tls)
        self.clients.append(c)
        return c

    def tearDown(self):
        for c in self.clients:
            c.close()
        self.loop.call_soon_threadsafe(self.task.cancel)
        self.thread.join(5)
        self.loop.close()
        self.listener.close()
        self.store.close()
        self.tmp.cleanup()


class ServerTests(ServerTestCase):
    def test_plaintext_and_tls_detected(self):
        p = self.client()
        p.expect("WARNING: plaintext")
        t = self.client(tls=True)
        t.expect("transport: encrypted (TLSv1.3)")

    def test_offline_message_is_stored_encrypted_and_readable(self):
        a = self.client(tls=True)
        a.register("alice", "alicepassword")
        a.line("/quit")
        a.expect("bye")

        b = self.client()
        b.register("bob", "bobpassword")
        b.line("/msg alice the eagle lands at dawn")
        b.expect("(stored encrypted)")

        rows = self.store.list_messages("alice")
        self.assertEqual(len(rows), 1)
        self.assertNotIn(b"eagle", rows[0][3])
        self.assertNotIn(b"bob", rows[0][3])

        a2 = self.client(tls=True)
        a2.login("alice", "alicepassword")
        a2.line("/inbox")
        a2.expect("bob")
        a2.line("/read 1")
        a2.expect("the eagle lands at dawn")
        a2.line("/del all")
        a2.expect("deleted 1 message(s)")
        self.assertEqual(self.store.list_messages("alice"), [])

    def test_live_delivery_and_rooms(self):
        a = self.client()
        a.register("alice", "alicepassword")
        b = self.client(tls=True)
        b.register("bob", "bobpassword")
        b.line("/msg alice ping")
        a.expect("(dm) <bob> ping")
        b.expect("delivered live")

        a.line("/join ops")
        a.expect("joined #ops")
        b.line("/join ops")
        b.expect("joined #ops")
        a.expect("bob joined #ops")
        b.line("hello room \x1b[31mred")
        a.expect("#ops <bob> hello room [31mred")

        a.line("/who")
        a.expect("online (2): alice, bob")

    def test_wrong_password_and_unknown_user(self):
        a = self.client()
        a.register("alice", "alicepassword")
        a.close()
        c = self.client()
        c.login("alice", "nope-nope-nope", ok=False)
        c.close()
        d = self.client()
        d.login("ghost", "whatever123", ok=False)

    def test_password_change(self):
        a = self.client()
        a.register("alice", "alicepassword")
        b = self.client()
        b.register("bob", "bobpassword")
        b.line("/msg alice before change")
        b.expect("sent to alice")
        a.line("/passwd")
        a.expect("current password: ")
        a.line("alicepassword")
        a.expect("chars): ")
        a.line("brandnewpassword")
        a.expect("new password: ")
        a.line("brandnewpassword")
        a.expect("password changed")
        a.line("/quit")
        a.expect("bye")

        a2 = self.client()
        a2.login("alice", "brandnewpassword")
        a2.line("/read 1")
        a2.expect("before change")

    def test_delete_account(self):
        a = self.client()
        a.register("alice", "alicepassword")
        a.line("/deleteaccount")
        a.expect("password: ")
        a.line("alicepassword")
        a.expect("confirm: ")
        a.line("DELETE")
        a.expect("account deleted")
        self.assertFalse(self.store.user_exists("alice"))


class RequireTlsTests(ServerTestCase):
    config_overrides = {"require_tls": True}

    def test_plaintext_refused(self):
        p = self.client()
        p.expect("requires TLS")
        t = self.client(tls=True)
        t.expect("transport: encrypted")


class NoRegisterTests(ServerTestCase):
    config_overrides = {"allow_register": False}

    def test_goes_straight_to_login(self):
        p = self.client()
        p.expect("username: ")


if __name__ == "__main__":
    unittest.main()
