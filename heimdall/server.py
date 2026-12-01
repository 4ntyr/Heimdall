"""The Heimdall line-based messaging server.

Connection pipeline
-------------------
1. Peek at the first byte. A TLS ClientHello starts with 0x16. Plaintext
   clients are refused unless ``allow_plaintext`` is set. When a knock is
   configured the refusal is silent.
2. TLS handshake.
3. Knock: the server sends nothing and waits for the secret knock phrase.
   A wrong phrase or a timeout closes the connection silently, and repeated
   failures get the address dropped on sight for a while. A scanner sees only
   a TLS service that never speaks.
4. Banner, then login / request access / status.
"""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import re
import socket
import ssl
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from typing import Callable

from . import admin, crypto
from .store import APPROVED, PENDING, SUSPENDED, Store

log = logging.getLogger("heimdall")

USER_ID_RE = re.compile(r"^[a-z2-7]{8}$")
NICK_RE = admin.NICK_RE
ROOM_RE = re.compile(r"^[a-z0-9_-]{1,24}$")
MAX_LINE = 4096
MAX_MESSAGE = 2000
MAX_NOTE = 300
TLS_PROBE_TIMEOUT = 0.8
TLS_HANDSHAKE_TIMEOUT = 10
KNOCK_TIMEOUT = 30
KNOCK_BAN_THRESHOLD = 5
FAILURE_WINDOW = 900
AUTH_TIMEOUT = 120
MAX_AUTH_ATTEMPTS = 3
REQUESTS_PER_IP_PER_HOUR = 3
MAX_WRITE_BUFFER = 256 * 1024
KDF_CONCURRENCY = 4
REVOCATION_CHECK_INTERVAL = 10
_TLS_HANDSHAKE_RECORD = b"\x16"

# C0/C1 control characters (incl. ESC, so no terminal escape injection) and
# Unicode bidi overrides that could visually spoof text.
_UNSAFE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩]")
# Cursor up one line + clear it: hides typed secrets on ANSI terminals.
_ERASE_PREV_LINE = "\x1b[1A\x1b[2K\r"

BANNER = r"""
  _          _               _       _ _
 | |__   ___(_)_ __ ___   __| | __ _| | |
 | '_ \ / _ \ | '_ ` _ \ / _` |/ _` | | |
 | | | |  __/ | | | | | | (_| | (_| | | |
 |_| |_|\___|_|_| |_| |_|\__,_|\__,_|_|_|
""".strip("\n")

HELP = """\
commands:
  /msg <user_id> <text>  send a direct message (sealed to the recipient's key)
  /whois <nickname>      look up a user id by nickname
  /inbox                 list your messages
  /read <n|all>          read message n (or all)
  /del <n|all>           delete message n (or all), securely wiped from disk
  /who                   list online users
  /join <room>           join an ephemeral room (never stored); plain text goes there
  /leave                 leave the current room
  /rooms                 list active rooms
  /id                    show your user id and nickname
  /rekey                 replace your key (the old one stops working)
  /fingerprint           show the server's TLS certificate fingerprint
  /deleteaccount         delete your account and all your messages
  /quit                  disconnect"""


def clean(text: str) -> str:
    """Remove anything that could mess with another user's terminal."""
    return _UNSAFE.sub("", text.replace("\t", " "))


def _hhmm(ts: int) -> str:
    return time.strftime("%H:%M", time.gmtime(ts))


def _datetime(ts: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts))


def _message_aad(recipient: str, ts: int) -> bytes:
    return f"heimdall/msg/v2|{recipient}|{ts}".encode()


def _label(nickname: str, user_id: str) -> str:
    return f"{nickname} [{user_id}]"


@dataclass
class Config:
    host: str = "0.0.0.0"
    port: int = 56
    allow_plaintext: bool = False
    allow_requests: bool = True
    idle_timeout: int = 1800
    retention_days: int = 0
    max_clients: int = 200
    max_clients_per_ip: int = 8
    max_pending: int = 100


class Client:
    def __init__(self, reader, writer, ip: str, tls_version: str | None) -> None:
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer
        self.ip = ip
        self.tls_version = tls_version
        self.user_id: str | None = None
        self.nickname: str | None = None
        self.private_key = None
        self.token_digest: bytes | None = None
        self.room: str | None = None
        self.closed = False

    @property
    def label(self) -> str:
        return _label(self.nickname, self.user_id)

    def _write(self, text: str) -> None:
        if self.closed:
            return
        transport = self.writer.transport
        if transport.is_closing():
            self.closed = True
            return
        if transport.get_write_buffer_size() > MAX_WRITE_BUFFER:
            # The peer stopped reading; don't let it eat our memory.
            log.debug("dropping slow client")
            self.close()
            return
        self.writer.write(text.encode("utf-8"))

    def send(self, text: str = "") -> None:
        self._write(text.replace("\n", "\r\n") + "\r\n")

    def prompt(self, text: str) -> None:
        self._write(text)

    def erase_previous_line(self) -> None:
        self._write(_ERASE_PREV_LINE)

    async def drain(self) -> None:
        if self.closed:
            return
        try:
            await self.writer.drain()
        except (ConnectionError, ssl.SSLError, RuntimeError):
            self.closed = True

    async def readline(self, timeout: float, quiet: bool = False) -> str | None:
        """Read one line. Returns ``None`` on EOF, timeout, or error."""
        if self.closed:
            return None
        await self.drain()
        try:
            raw = await asyncio.wait_for(self.reader.readline(), timeout)
        except asyncio.TimeoutError:
            if not quiet:
                self.send("\n! idle timeout, bye")
            return None
        except ValueError:  # line longer than the reader limit
            if not quiet:
                self.send("! line too long, bye")
            return None
        except (ConnectionError, ssl.SSLError, OSError):
            return None
        if not raw:
            return None
        return clean(raw.decode("utf-8", errors="replace").rstrip("\r\n")).strip()

    def close(self) -> None:
        if not self.closed:
            self.closed = True
            try:
                self.writer.close()
            except Exception:  # pragma: no cover - best effort
                pass


class _FailureTracker:
    """Per-IP failure counter with a sliding expiry."""

    def __init__(self) -> None:
        self._data: dict[str, tuple[int, float]] = {}

    def count(self, ip: str) -> int:
        entry = self._data.get(ip)
        if entry is None:
            return 0
        if time.monotonic() - entry[1] > FAILURE_WINDOW:
            del self._data[ip]
            return 0
        return entry[0]

    def add(self, ip: str) -> None:
        self._data[ip] = (self.count(ip) + 1, time.monotonic())

    def clear(self, ip: str) -> None:
        self._data.pop(ip, None)

    def prune(self) -> None:
        now = time.monotonic()
        for ip, (_, last) in list(self._data.items()):
            if now - last > FAILURE_WINDOW:
                del self._data[ip]


class HeimdallServer:
    def __init__(
        self,
        config: Config,
        store: Store,
        ssl_context: ssl.SSLContext | None,
        fingerprint: str | None = None,
        knock: Callable[[], str | None] | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.ssl_context = ssl_context
        self.fingerprint = fingerprint
        self.knock = knock
        self.online: dict[str, set[Client]] = defaultdict(set)
        self.rooms: dict[str, set[Client]] = defaultdict(set)
        self._per_ip: dict[str, int] = defaultdict(int)
        self._total = 0
        self._auth_failures = _FailureTracker()
        self._knock_failures = _FailureTracker()
        self._requests: dict[str, deque[float]] = defaultdict(deque)
        self._kdf_sem = asyncio.Semaphore(KDF_CONCURRENCY)
        self._tasks: set[asyncio.Task] = set()
        self._dummy_token = crypto.hash_token("dummy-token-for-timing")

    def _knock_phrase(self) -> str | None:
        return self.knock() if self.knock else None

    # ------------------------------------------------------------ lifecycle

    async def serve(self, sock: socket.socket) -> None:
        """Accept connections on an already-bound, listening socket until cancelled."""
        loop = asyncio.get_running_loop()
        sock.setblocking(False)
        background = [
            asyncio.create_task(self._maintenance()),
            asyncio.create_task(self._watch_revocations()),
        ]
        try:
            while True:
                conn, addr = await loop.sock_accept(sock)
                task = asyncio.create_task(self._handle(conn, addr))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
        finally:
            pending = [*background, *self._tasks]
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)

    async def _maintenance(self) -> None:
        while True:
            if self.config.retention_days > 0:
                cutoff = int(time.time()) - self.config.retention_days * 86400
                purged = self.store.purge_before(cutoff)
                if purged:
                    log.info("retention: purged %d message(s)", purged)
            self._auth_failures.prune()
            self._knock_failures.prune()
            hour_ago = time.monotonic() - 3600
            for ip, stamps in list(self._requests.items()):
                while stamps and stamps[0] < hour_ago:
                    stamps.popleft()
                if not stamps:
                    del self._requests[ip]
            await asyncio.sleep(600)

    async def _watch_revocations(self) -> None:
        """Kick sessions whose account was revoked, deleted or re-tokened by the admin CLI."""
        while True:
            await asyncio.sleep(REVOCATION_CHECK_INTERVAL)
            for user_id, sessions in list(self.online.items()):
                acct = self.store.get_account(user_id)
                for c in list(sessions):
                    valid = (
                        acct is not None
                        and acct.status == APPROVED
                        and acct.token is not None
                        and acct.token.digest == c.token_digest
                    )
                    if not valid:
                        c.send("! your access has been revoked")
                        self._logout(c)
                        c.close()

    # ----------------------------------------------------------- connection

    async def _probe(self, conn: socket.socket) -> bytes | None:
        """Peek at the first byte without consuming it.

        Returns the byte, ``b""`` if the peer closed, or ``None`` if the peer
        stayed silent (a human with plain netcat waiting for the banner).
        """
        loop = asyncio.get_running_loop()
        ready = loop.create_future()

        def on_readable() -> None:
            if not ready.done():
                ready.set_result(None)

        fd = conn.fileno()
        loop.add_reader(fd, on_readable)
        try:
            await asyncio.wait_for(ready, TLS_PROBE_TIMEOUT)
        except asyncio.TimeoutError:
            return None
        finally:
            loop.remove_reader(fd)
        try:
            return conn.recv(1, socket.MSG_PEEK)
        except (BlockingIOError, InterruptedError):
            return None
        except OSError:
            return b""

    @staticmethod
    async def _send_and_close(conn: socket.socket, data: bytes = b"") -> None:
        """Send a final notice (or nothing), then close without a TCP reset.

        Closing a socket with unread input makes the kernel send RST, which can
        discard the notice. So: send, half-close, drain the peer briefly, close.
        """
        loop = asyncio.get_running_loop()
        try:
            if data:
                await asyncio.wait_for(loop.sock_sendall(conn, data), 2)
            conn.shutdown(socket.SHUT_WR)
            deadline = loop.time() + 1.0
            while (remaining := deadline - loop.time()) > 0:
                if not await asyncio.wait_for(loop.sock_recv(conn, 4096), remaining):
                    break
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            conn.close()

    async def _handle(self, conn: socket.socket, addr) -> None:
        ip = addr[0]
        loop = asyncio.get_running_loop()
        conn.setblocking(False)
        knock_on = self._knock_phrase() is not None

        if knock_on and self._knock_failures.count(ip) >= KNOCK_BAN_THRESHOLD:
            conn.close()  # banned: vanish
            return
        if (
            self._total >= self.config.max_clients
            or self._per_ip.get(ip, 0) >= self.config.max_clients_per_ip
        ):
            await self._send_and_close(conn, b"" if knock_on else b"! server busy\r\n")
            return

        self._total += 1
        self._per_ip[ip] += 1
        client: Client | None = None
        try:
            first = await self._probe(conn)
            if first == b"":
                return
            use_tls = first == _TLS_HANDSHAKE_RECORD and self.ssl_context is not None
            if not use_tls and not self.config.allow_plaintext:
                if knock_on:
                    self._knock_failures.add(ip)
                    await self._send_and_close(conn)
                else:
                    await self._send_and_close(
                        conn,
                        b"! this server requires TLS.\r\n"
                        b"! connect with: ncat --ssl <host> <port>\r\n"
                        b"!           or: openssl s_client -quiet -connect <host>:<port>\r\n",
                    )
                return

            reader = asyncio.StreamReader(limit=MAX_LINE)
            protocol = asyncio.StreamReaderProtocol(reader)
            try:
                transport, _ = await loop.connect_accepted_socket(
                    lambda: protocol,
                    conn,
                    ssl=self.ssl_context if use_tls else None,
                    ssl_handshake_timeout=TLS_HANDSHAKE_TIMEOUT if use_tls else None,
                )
            except (ssl.SSLError, OSError, asyncio.TimeoutError, ConnectionError) as exc:
                log.debug("handshake failed: %s", exc)
                return
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            tls_version = None
            if use_tls:
                ssl_obj = transport.get_extra_info("ssl_object")
                tls_version = ssl_obj.version() if ssl_obj else "TLS"
            client = Client(reader, writer, ip, tls_version)
            log.info("connection opened (%s)", tls_version or "plaintext")
            await self._session(client)
        except asyncio.CancelledError:
            raise
        except Exception:
            log.exception("unexpected error in session")
        finally:
            if client is not None:
                self._logout(client)
                await client.drain()
                client.close()
                log.info("connection closed")
            else:
                conn.close()
            self._total -= 1
            self._per_ip[ip] -= 1
            if self._per_ip[ip] <= 0:
                del self._per_ip[ip]

    # -------------------------------------------------------------- session

    async def _check_knock(self, c: Client) -> bool:
        phrase = self._knock_phrase()
        if phrase is None:
            return True
        line = await c.readline(KNOCK_TIMEOUT, quiet=True)
        given = hashlib.sha256((line or "").encode()).digest()
        expected = hashlib.sha256(phrase.encode()).digest()
        if line is None or not hmac.compare_digest(given, expected):
            self._knock_failures.add(c.ip)
            log.info("knock failed")
            return False
        self._knock_failures.clear(c.ip)
        return True

    async def _session(self, c: Client) -> None:
        if not await self._check_knock(c):
            return
        c.send(BANNER)
        c.send()
        if c.tls_version:
            c.send(f"* transport: encrypted ({c.tls_version})")
        else:
            c.send("* WARNING: plaintext connection - traffic is NOT encrypted in transit.")
        c.send()
        if not await self._authenticate(c):
            return
        unseen = self.store.count_unseen(c.user_id)
        c.send(f"* welcome {c.label}. {unseen} unread message(s). /help for commands.")
        while not c.closed:
            line = await c.readline(self.config.idle_timeout)
            if line is None:
                break
            if not line:
                continue
            if line.startswith("/"):
                if not await self._command(c, line):
                    break
            elif c.room:
                self._room_say(c, line)
            else:
                c.send("! you are not in a room. /msg <user_id> <text>, /join <room>, or /help")

    # ------------------------------------------------------- authentication

    async def _read_secret(self, c: Client, prompt: str) -> str | None:
        c.prompt(prompt)
        value = await c.readline(AUTH_TIMEOUT)
        if value is not None:
            c.erase_previous_line()
        return value

    async def _authenticate(self, c: Client) -> bool:
        options = "[l]ogin, [r]equest access, [s]tatus or [q]uit? "
        if not self.config.allow_requests:
            options = "[l]ogin, [s]tatus or [q]uit? "
        for _ in range(MAX_AUTH_ATTEMPTS):
            count = self._auth_failures.count(c.ip)
            if count:
                await asyncio.sleep(min(2 ** (count - 1), 30))
            c.prompt(options)
            choice = await c.readline(AUTH_TIMEOUT)
            if choice is None:
                return False
            choice = choice.lower()
            if choice in ("l", "login"):
                if await self._login(c):
                    return True
            elif choice in ("r", "request") and self.config.allow_requests:
                await self._request(c)
                return False
            elif choice in ("s", "status"):
                await self._status(c)
            elif choice in ("q", "quit"):
                c.send("bye")
                return False
            else:
                c.send("! unknown choice")
            if c.closed:
                return False
        c.send("! too many attempts, bye")
        return False

    async def _login(self, c: Client) -> bool:
        c.prompt("user id: ")
        user_id = await c.readline(AUTH_TIMEOUT)
        if user_id is None:
            return False
        user_id = user_id.lower()
        token = await self._read_secret(c, "access token: ")
        if token is None:
            return False
        key_text = await self._read_secret(c, "key: ")
        if key_text is None:
            return False

        acct = self.store.get_account(user_id) if USER_ID_RE.match(user_id) else None
        usable = acct is not None and acct.status == APPROVED and acct.token is not None
        async with self._kdf_sem:
            # Always pay the scrypt cost so timing reveals nothing about the account.
            token_ok = await asyncio.to_thread(
                crypto.verify_token, token, acct.token if usable else self._dummy_token
            )
        priv = None
        secret = crypto.parse_secret(key_text)
        if usable and token_ok and secret is not None:
            priv = crypto.unwrap_with_secret(user_id, secret, acct.identity)
        if priv is None:
            self._auth_failures.add(c.ip)
            c.send("! invalid credentials")
            return False
        self._auth_failures.clear(c.ip)
        c.user_id = user_id
        c.nickname = acct.nickname
        c.private_key = priv
        c.token_digest = acct.token.digest
        self.online[user_id].add(c)
        return True

    async def _status(self, c: Client) -> None:
        c.prompt("user id: ")
        user_id = await c.readline(AUTH_TIMEOUT)
        if user_id is None:
            return
        user_id = user_id.lower()
        key_text = await self._read_secret(c, "key: ")
        if key_text is None:
            return
        acct = self.store.get_account(user_id) if USER_ID_RE.match(user_id) else None
        secret = crypto.parse_secret(key_text)
        if acct is None or secret is None or crypto.unwrap_with_secret(user_id, secret, acct.identity) is None:
            self._auth_failures.add(c.ip)
            c.send("! invalid credentials (or the request was rejected)")
            return
        text = {
            PENDING: "PENDING - waiting for an administrator",
            APPROVED: "APPROVED - the administrator will give you your access token",
            SUSPENDED: "SUSPENDED - access revoked by the administrator",
        }[acct.status]
        c.send(f"* {_label(acct.nickname, acct.user_id)}: {text}")

    def _request_allowed(self, ip: str) -> bool:
        stamps = self._requests[ip]
        hour_ago = time.monotonic() - 3600
        while stamps and stamps[0] < hour_ago:
            stamps.popleft()
        return len(stamps) < REQUESTS_PER_IP_PER_HOUR

    async def _request(self, c: Client) -> None:
        if not self._request_allowed(c.ip) or self.store.count_pending() >= self.config.max_pending:
            c.send("! no new requests accepted right now, try again later")
            return
        c.send("* request an account: you pick a nickname; the server generates")
        c.send("* your user id and key. an administrator then issues your access token.")
        c.prompt("nickname (A-Z a-z 0-9 _ -, 2-20 chars): ")
        nickname = await c.readline(AUTH_TIMEOUT)
        if nickname is None:
            return
        if not NICK_RE.match(nickname):
            c.send("! invalid nickname")
            return
        if self.store.nickname_taken(nickname):
            c.send("! nickname unavailable")
            return

        admin_ident = self.store.get_admin()
        note = None
        if admin_ident is not None:
            c.send("* optional: how can the admin reach you to deliver your access token?")
            c.send("* (e.g. a Signal handle). encrypted to the admin's key, wiped after the decision.")
            c.prompt(f"contact note (max {MAX_NOTE} chars, enter to skip): ")
            note = await c.readline(AUTH_TIMEOUT)
            if note is None:
                return
            if len(note) > MAX_NOTE:
                c.send("! note too long")
                return

        user_id, key, ident = admin.new_account_material(self.store)
        note_blob = None
        if note:
            note_blob = crypto.seal(admin_ident.public_key, note.encode(), admin.note_aad(user_id))
        if not self.store.create_account(user_id, nickname, ident, int(time.time()), note_blob):
            c.send("! nickname unavailable")
            return
        self._requests[c.ip].append(time.monotonic())
        log.info("access request received")
        c.send()
        c.send("* request submitted - status: PENDING")
        c.send(f"*   user id : {user_id}")
        c.send(f"*   nickname: {nickname}")
        c.send(f"*   key     : {key}")
        c.send("*")
        c.send("* SAVE YOUR KEY NOW. it is shown only once and the server cannot recover it.")
        c.send("* without it your account and messages are lost.")
        c.send("* check progress later with [s]tatus. once approved, the administrator")
        c.send("* hands you your access token; log in with user id + access token + key.")
        c.send("bye")

    def _logout(self, c: Client) -> None:
        if c.room:
            self._leave_room(c)
        if c.user_id:
            sessions = self.online.get(c.user_id)
            if sessions is not None:
                sessions.discard(c)
                if not sessions:
                    del self.online[c.user_id]
        c.private_key = None

    # ------------------------------------------------------------- commands

    async def _command(self, c: Client, line: str) -> bool:
        """Run a slash command. Returns False when the client should disconnect."""
        cmd, _, arg = line[1:].partition(" ")
        cmd = cmd.lower()
        arg = arg.strip()
        if cmd in ("quit", "exit", "q"):
            c.send("bye")
            return False
        if cmd in ("help", "h", "?"):
            c.send(HELP)
        elif cmd in ("msg", "m", "dm"):
            self._cmd_msg(c, arg)
        elif cmd == "whois":
            acct = self.store.find_by_nickname(arg) if NICK_RE.match(arg) else None
            if acct is None or acct.status != APPROVED:
                c.send("! no such user")
            else:
                c.send(f"* {_label(acct.nickname, acct.user_id)}")
        elif cmd in ("inbox", "i"):
            self._cmd_inbox(c)
        elif cmd in ("read", "r"):
            self._cmd_read(c, arg)
        elif cmd in ("del", "delete", "rm"):
            self._cmd_del(c, arg)
        elif cmd == "who":
            labels = sorted(
                _label(next(iter(s)).nickname, uid) for uid, s in self.online.items() if s
            )
            c.send(f"* online ({len(labels)}): " + ", ".join(labels))
        elif cmd in ("join", "j"):
            self._cmd_join(c, arg)
        elif cmd == "leave":
            if c.room:
                room = c.room
                self._leave_room(c)
                c.send(f"* left #{room}")
            else:
                c.send("! you are not in a room")
        elif cmd == "rooms":
            if self.rooms:
                c.send("* rooms: " + ", ".join(f"#{r} ({len(m)})" for r, m in sorted(self.rooms.items())))
            else:
                c.send("* no active rooms")
        elif cmd == "id":
            c.send(f"* you are {c.label}")
        elif cmd == "rekey":
            await self._cmd_rekey(c)
        elif cmd == "fingerprint":
            if self.fingerprint:
                c.send(f"* TLS certificate SHA-256 fingerprint:\n  {self.fingerprint}")
            else:
                c.send("! TLS is not configured")
        elif cmd == "deleteaccount":
            return not await self._cmd_delete_account(c)
        else:
            c.send(f"! unknown command /{cmd}. try /help")
        return True

    def _cmd_msg(self, c: Client, arg: str) -> None:
        target, _, body = arg.partition(" ")
        target = target.lower().lstrip("@")
        body = body.strip()
        if not target or not body:
            c.send("! usage: /msg <user_id> <text>   (find ids with /whois or /who)")
            return
        if len(body) > MAX_MESSAGE:
            c.send(f"! message too long (max {MAX_MESSAGE} chars)")
            return
        acct = self.store.get_account(target) if USER_ID_RE.match(target) else None
        if acct is None or acct.status != APPROVED:
            c.send("! no such user id")
            return
        ts = int(time.time())
        payload = json.dumps(
            {"from_id": c.user_id, "from_nick": c.nickname, "ts": ts, "body": body}
        ).encode("utf-8")
        blob = crypto.seal(acct.identity.public_key, payload, _message_aad(target, ts))
        sessions = [s for s in self.online.get(target, ()) if not s.closed]
        self.store.add_message(target, ts, blob, seen=bool(sessions))
        for s in sessions:
            s.send(f"[{_hhmm(ts)}] (dm) <{c.label}> {body}")
        dest = _label(acct.nickname, target)
        c.send(f"* sent to {dest}" + (" (delivered live)" if sessions else " (stored encrypted)"))

    def _load_inbox(self, c: Client) -> list[tuple[int, int, bool, dict | None]]:
        result = []
        for mid, ts, seen, blob in self.store.list_messages(c.user_id):
            plain = crypto.open_sealed(c.private_key, blob, _message_aad(c.user_id, ts))
            data = None
            if plain is not None:
                try:
                    data = json.loads(plain)
                except ValueError:
                    data = None
            result.append((mid, ts, seen, data))
        return result

    @staticmethod
    def _sender(data: dict) -> str:
        return _label(data.get("from_nick", "?"), data.get("from_id", "?"))

    @staticmethod
    def _select(arg: str, count: int) -> list[int] | None:
        """Turn 'n' / 'all' into zero-based indices."""
        if arg.lower() == "all":
            return list(range(count))
        if arg.isdigit() and 1 <= int(arg) <= count:
            return [int(arg) - 1]
        return None

    def _cmd_inbox(self, c: Client) -> None:
        msgs = self._load_inbox(c)
        if not msgs:
            c.send("* inbox empty")
            return
        c.send(f"* {len(msgs)} message(s)   (* = unread)")
        for i, (_, ts, seen, data) in enumerate(msgs, 1):
            mark = " " if seen else "*"
            if data is None:
                c.send(f"  {i:>3} {mark} {_datetime(ts)}  <unreadable message>")
                continue
            body = data.get("body", "")
            preview = body if len(body) <= 40 else body[:37] + "..."
            c.send(f"  {i:>3} {mark} {_datetime(ts)}  {self._sender(data):<31} {preview}")

    def _cmd_read(self, c: Client, arg: str) -> None:
        msgs = self._load_inbox(c)
        sel = self._select(arg, len(msgs))
        if sel is None:
            c.send("! usage: /read <n|all>  (numbers from /inbox)")
            return
        for idx in sel:
            _, ts, _, data = msgs[idx]
            if data is None:
                c.send(f"--- #{idx + 1} <unreadable message>")
                continue
            c.send(f"--- #{idx + 1}  from {self._sender(data)}  at {_datetime(ts)} UTC")
            c.send(data.get("body", ""))
        self.store.mark_seen(c.user_id, [msgs[i][0] for i in sel])

    def _cmd_del(self, c: Client, arg: str) -> None:
        msgs = self.store.list_messages(c.user_id)
        sel = self._select(arg, len(msgs))
        if sel is None:
            c.send("! usage: /del <n|all>  (numbers from /inbox)")
            return
        n = self.store.delete_messages(c.user_id, [msgs[i][0] for i in sel])
        c.send(f"* deleted {n} message(s)")

    def _cmd_join(self, c: Client, arg: str) -> None:
        room = arg.lower().lstrip("#")
        if not ROOM_RE.match(room):
            c.send("! usage: /join <room>  (a-z 0-9 _ -, max 24 chars)")
            return
        if c.room == room:
            c.send(f"* already in #{room}")
            return
        if c.room:
            self._leave_room(c)
        c.room = room
        members = self.rooms[room]
        self._room_broadcast(room, f"* {c.label} joined #{room}")
        members.add(c)
        names = sorted({m.label for m in members})
        c.send(f"* joined #{room}. present: {', '.join(names)}")
        c.send("* rooms are ephemeral: nothing said here is stored.")

    def _leave_room(self, c: Client) -> None:
        room = c.room
        c.room = None
        members = self.rooms.get(room)
        if members is None:
            return
        members.discard(c)
        if members:
            self._room_broadcast(room, f"* {c.label} left #{room}")
        else:
            del self.rooms[room]

    def _room_broadcast(self, room: str, text: str, exclude: Client | None = None) -> None:
        for m in list(self.rooms.get(room, ())):
            if m is not exclude:
                m.send(text)

    def _room_say(self, c: Client, line: str) -> None:
        if len(line) > MAX_MESSAGE:
            c.send(f"! message too long (max {MAX_MESSAGE} chars)")
            return
        self._room_broadcast(
            c.room, f"[{_hhmm(int(time.time()))}] #{c.room} <{c.label}> {line}", exclude=c
        )

    async def _verify_current_key(self, c: Client) -> bool:
        key_text = await self._read_secret(c, "current key: ")
        if key_text is None:
            return False
        acct = self.store.get_account(c.user_id)
        secret = crypto.parse_secret(key_text)
        if acct is None or secret is None or crypto.unwrap_with_secret(c.user_id, secret, acct.identity) is None:
            c.send("! wrong key")
            return False
        return True

    async def _cmd_rekey(self, c: Client) -> None:
        c.send("* this generates a new key. your old key stops working immediately.")
        if not await self._verify_current_key(c):
            return
        new_key = crypto.generate_secret()
        wrapped = crypto.wrap_with_secret(c.user_id, crypto.parse_secret(new_key), c.private_key)
        self.store.update_identity(c.user_id, wrapped)
        c.send(f"* your new key: {new_key}")
        c.send("* SAVE IT NOW. it is shown only once.")

    async def _cmd_delete_account(self, c: Client) -> bool:
        c.send("* this permanently deletes your account and every stored message.")
        if not await self._verify_current_key(c):
            return False
        c.prompt("type DELETE to confirm: ")
        confirm = await c.readline(AUTH_TIMEOUT)
        if confirm != "DELETE":
            c.send("* cancelled")
            return False
        user_id = c.user_id
        self.store.delete_account(user_id)
        for s in list(self.online.get(user_id, ())):
            if s is not c:
                s.send("! account deleted")
                self._logout(s)
                s.close()
        c.send("* account deleted. bye")
        return True


def make_ssl_context(cert_path: str, key_path: str) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    # TLS 1.2: forward-secret AEAD suites only. TLS 1.3 suites are all fine.
    ctx.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
    ctx.options |= ssl.OP_NO_COMPRESSION
    ctx.load_cert_chain(cert_path, key_path)
    return ctx
