"""The Heimdall line-based messaging server.

A single TCP port serves both TLS and plaintext clients. On accept the server
peeks at the first byte: a TLS ClientHello starts with 0x16, so those
connections are wrapped in TLS; anything else (or silence, which is what a
human with plain ``nc`` produces while waiting for the banner) is treated as
plaintext, unless ``require_tls`` is set.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import socket
import ssl
import time
from collections import defaultdict
from dataclasses import dataclass

from . import crypto
from .store import Store

log = logging.getLogger("heimdall")

USERNAME_RE = re.compile(r"^[a-z0-9_]{2,20}$")
ROOM_RE = re.compile(r"^[a-z0-9_-]{1,24}$")
MAX_LINE = 4096
MAX_MESSAGE = 2000
MIN_PASSWORD = 8
TLS_PROBE_TIMEOUT = 0.8
TLS_HANDSHAKE_TIMEOUT = 10
AUTH_TIMEOUT = 120
MAX_AUTH_ATTEMPTS = 3
MAX_WRITE_BUFFER = 256 * 1024
KDF_CONCURRENCY = 4
_TLS_HANDSHAKE_RECORD = b"\x16"

# C0/C1 control characters (incl. ESC, so no terminal escape injection) and
# Unicode bidi overrides that could visually spoof text.
_UNSAFE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩]")
# Cursor up one line + clear it: hides a typed password on ANSI terminals.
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
  /msg <user> <text>   send a direct message (sealed to the recipient's key)
  /inbox               list your messages
  /read <n|all>        read message n (or all)
  /del <n|all>         delete message n (or all), securely wiped from disk
  /who                 list online users
  /join <room>         join an ephemeral room (never stored); plain text goes there
  /leave               leave the current room
  /rooms               list active rooms
  /passwd              change your password
  /fingerprint         show the server's TLS certificate fingerprint
  /deleteaccount       delete your account and all your messages
  /quit                disconnect"""


def clean(text: str) -> str:
    """Remove anything that could mess with another user's terminal."""
    return _UNSAFE.sub("", text.replace("\t", " "))


def _hhmm(ts: int) -> str:
    return time.strftime("%H:%M", time.gmtime(ts))


def _datetime(ts: int) -> str:
    return time.strftime("%Y-%m-%d %H:%M", time.gmtime(ts))


def _message_aad(recipient: str, ts: int) -> bytes:
    return f"heimdall/msg/v1|{recipient}|{ts}".encode()


@dataclass
class Config:
    host: str = "0.0.0.0"
    port: int = 56
    require_tls: bool = False
    allow_register: bool = True
    idle_timeout: int = 1800
    retention_days: int = 0
    max_clients: int = 200
    max_clients_per_ip: int = 8


class Client:
    def __init__(self, reader, writer, ip: str, tls_version: str | None) -> None:
        self.reader: asyncio.StreamReader = reader
        self.writer: asyncio.StreamWriter = writer
        self.ip = ip
        self.tls_version = tls_version
        self.name: str | None = None
        self.private_key = None
        self.room: str | None = None
        self.closed = False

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

    async def readline(self, timeout: float) -> str | None:
        """Read one line. Returns ``None`` on EOF, timeout, or error."""
        if self.closed:
            return None
        await self.drain()
        try:
            raw = await asyncio.wait_for(self.reader.readline(), timeout)
        except asyncio.TimeoutError:
            self.send("\n! idle timeout, bye")
            return None
        except ValueError:  # line longer than the reader limit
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


class HeimdallServer:
    def __init__(
        self,
        config: Config,
        store: Store,
        ssl_context: ssl.SSLContext | None,
        fingerprint: str | None = None,
    ) -> None:
        self.config = config
        self.store = store
        self.ssl_context = ssl_context
        self.fingerprint = fingerprint
        self.online: dict[str, set[Client]] = defaultdict(set)
        self.rooms: dict[str, set[Client]] = defaultdict(set)
        self._per_ip: dict[str, int] = defaultdict(int)
        self._total = 0
        self._failures: dict[str, tuple[int, float]] = {}
        self._kdf_sem = asyncio.Semaphore(KDF_CONCURRENCY)
        self._tasks: set[asyncio.Task] = set()
        self._dummy_salt = b"\x00" * 16

    # ------------------------------------------------------------ lifecycle

    async def serve(self, sock: socket.socket) -> None:
        """Accept connections on an already-bound, listening socket until cancelled."""
        loop = asyncio.get_running_loop()
        sock.setblocking(False)
        maintenance = asyncio.create_task(self._maintenance())
        try:
            while True:
                conn, addr = await loop.sock_accept(sock)
                task = asyncio.create_task(self._handle(conn, addr))
                self._tasks.add(task)
                task.add_done_callback(self._tasks.discard)
        finally:
            maintenance.cancel()
            pending = [maintenance, *self._tasks]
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
            now = time.monotonic()
            for ip, (_, last) in list(self._failures.items()):
                if now - last > 900:
                    del self._failures[ip]
            await asyncio.sleep(3600 if self.config.retention_days > 0 else 900)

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
    async def _send_and_close(conn: socket.socket, data: bytes) -> None:
        """Send a final notice, then close without the kernel resetting the connection.

        Closing a socket with unread input makes the kernel send RST, which can
        discard the notice. So: send, half-close, drain the peer briefly, close.
        """
        loop = asyncio.get_running_loop()
        try:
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
        if (
            self._total >= self.config.max_clients
            or self._per_ip.get(ip, 0) >= self.config.max_clients_per_ip
        ):
            await self._send_and_close(conn, b"! server busy\r\n")
            return

        self._total += 1
        self._per_ip[ip] += 1
        client: Client | None = None
        try:
            first = await self._probe(conn)
            if first == b"":
                return
            use_tls = first == _TLS_HANDSHAKE_RECORD and self.ssl_context is not None
            if not use_tls and self.config.require_tls:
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

    async def _session(self, c: Client) -> None:
        c.send(BANNER)
        c.send()
        if c.tls_version:
            c.send(f"* transport: encrypted ({c.tls_version})")
        else:
            c.send("* WARNING: plaintext connection - traffic is NOT encrypted in transit.")
            c.send("*          use 'ncat --ssl <host> <port>' for an encrypted session.")
        c.send()
        if not await self._authenticate(c):
            return
        unseen = self.store.count_unseen(c.name)
        c.send(f"* welcome {c.name}. {unseen} unread message(s). /help for commands.")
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
                c.send("! you are not in a room. /msg <user> <text>, /join <room>, or /help")

    # ------------------------------------------------------- authentication

    async def _throttle(self, ip: str) -> None:
        count, _ = self._failures.get(ip, (0, 0.0))
        if count:
            await asyncio.sleep(min(2 ** (count - 1), 30))

    def _record_failure(self, ip: str) -> None:
        count, _ = self._failures.get(ip, (0, 0.0))
        self._failures[ip] = (count + 1, time.monotonic())

    async def _read_password(self, c: Client, prompt: str) -> str | None:
        c.prompt(prompt)
        pw = await c.readline(AUTH_TIMEOUT)
        if pw is not None:
            c.erase_previous_line()
        return pw

    async def _authenticate(self, c: Client) -> bool:
        for _ in range(MAX_AUTH_ATTEMPTS):
            await self._throttle(c.ip)
            if self.config.allow_register:
                c.prompt("[l]ogin, [r]egister or [q]uit? ")
                choice = await c.readline(AUTH_TIMEOUT)
                if choice is None:
                    return False
                choice = choice.lower()
            else:
                choice = "l"
            if choice in ("l", "login"):
                ok = await self._login(c)
            elif choice in ("r", "register") and self.config.allow_register:
                ok = await self._register(c)
            elif choice in ("q", "quit"):
                c.send("bye")
                return False
            else:
                c.send("! unknown choice")
                continue
            if c.closed:
                return False
            if ok:
                return True
        c.send("! too many attempts, bye")
        return False

    async def _login(self, c: Client) -> bool:
        c.prompt("username: ")
        name = await c.readline(AUTH_TIMEOUT)
        if name is None:
            return False
        name = name.lower()
        pw = await self._read_password(c, "password: ")
        if pw is None:
            return False
        ident = self.store.get_user(name) if USERNAME_RE.match(name) else None
        async with self._kdf_sem:
            if ident is None:
                # Spend the same time as a real attempt so names can't be probed by timing.
                await asyncio.to_thread(crypto.derive_kek, pw, self._dummy_salt)
                priv = None
            else:
                priv = await asyncio.to_thread(crypto.unwrap_identity, name, pw, ident)
        if priv is None:
            self._record_failure(c.ip)
            c.send("! invalid credentials")
            return False
        self._failures.pop(c.ip, None)
        self._login_as(c, name, priv)
        return True

    async def _register(self, c: Client) -> bool:
        c.prompt("choose a username (a-z 0-9 _, 2-20 chars): ")
        name = await c.readline(AUTH_TIMEOUT)
        if name is None:
            return False
        name = name.lower()
        if not USERNAME_RE.match(name):
            c.send("! invalid username")
            return False
        if self.store.user_exists(name):
            c.send("! username unavailable")
            return False
        c.send("* your password encrypts your private key. it CANNOT be recovered.")
        pw = await self._read_password(c, f"password (min {MIN_PASSWORD} chars): ")
        if pw is None:
            return False
        if len(pw) < MIN_PASSWORD:
            c.send("! password too short")
            return False
        pw2 = await self._read_password(c, "repeat password: ")
        if pw2 is None:
            return False
        if pw != pw2:
            c.send("! passwords do not match")
            return False
        async with self._kdf_sem:
            ident = await asyncio.to_thread(crypto.create_identity, name, pw)
            priv = await asyncio.to_thread(crypto.unwrap_identity, name, pw, ident)
        if priv is None or not self.store.add_user(name, ident):
            c.send("! username unavailable")
            return False
        c.send(f"* account '{name}' created")
        self._login_as(c, name, priv)
        return True

    def _login_as(self, c: Client, name: str, priv) -> None:
        c.name = name
        c.private_key = priv
        self.online[name].add(c)

    def _logout(self, c: Client) -> None:
        if c.room:
            self._leave_room(c)
        if c.name:
            sessions = self.online.get(c.name)
            if sessions is not None:
                sessions.discard(c)
                if not sessions:
                    del self.online[c.name]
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
        elif cmd in ("inbox", "i"):
            self._cmd_inbox(c)
        elif cmd in ("read", "r"):
            self._cmd_read(c, arg)
        elif cmd in ("del", "delete", "rm"):
            self._cmd_del(c, arg)
        elif cmd == "who":
            names = sorted(self.online)
            c.send(f"* online ({len(names)}): " + ", ".join(names))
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
        elif cmd == "passwd":
            await self._cmd_passwd(c)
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
            c.send("! usage: /msg <user> <text>")
            return
        if len(body) > MAX_MESSAGE:
            c.send(f"! message too long (max {MAX_MESSAGE} chars)")
            return
        ident = self.store.get_user(target) if USERNAME_RE.match(target) else None
        if ident is None:
            c.send("! no such user")
            return
        ts = int(time.time())
        payload = json.dumps({"from": c.name, "ts": ts, "body": body}).encode("utf-8")
        blob = crypto.seal(ident.public_key, payload, _message_aad(target, ts))
        sessions = [s for s in self.online.get(target, ()) if not s.closed]
        self.store.add_message(target, ts, blob, seen=bool(sessions))
        for s in sessions:
            s.send(f"[{_hhmm(ts)}] (dm) <{c.name}> {body}")
        c.send(f"* sent to {target}" + (" (delivered live)" if sessions else " (stored encrypted)"))

    def _load_inbox(self, c: Client) -> list[tuple[int, int, bool, dict | None]]:
        result = []
        for mid, ts, seen, blob in self.store.list_messages(c.name):
            plain = crypto.open_sealed(c.private_key, blob, _message_aad(c.name, ts))
            data = None
            if plain is not None:
                try:
                    data = json.loads(plain)
                except ValueError:
                    data = None
            result.append((mid, ts, seen, data))
        return result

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
            c.send(f"  {i:>3} {mark} {_datetime(ts)}  {data.get('from', '?'):<20} {preview}")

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
            c.send(f"--- #{idx + 1}  from {data.get('from', '?')}  at {_datetime(ts)} UTC")
            c.send(data.get("body", ""))
        self.store.mark_seen(c.name, [msgs[i][0] for i in sel])

    def _cmd_del(self, c: Client, arg: str) -> None:
        msgs = self.store.list_messages(c.name)
        sel = self._select(arg, len(msgs))
        if sel is None:
            c.send("! usage: /del <n|all>  (numbers from /inbox)")
            return
        n = self.store.delete_messages(c.name, [msgs[i][0] for i in sel])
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
        self._room_broadcast(room, f"* {c.name} joined #{room}")
        members.add(c)
        names = sorted({m.name for m in members})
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
            self._room_broadcast(room, f"* {c.name} left #{room}")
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
        self._room_broadcast(c.room, f"[{_hhmm(int(time.time()))}] #{c.room} <{c.name}> {line}", exclude=c)

    async def _cmd_passwd(self, c: Client) -> None:
        old = await self._read_password(c, "current password: ")
        if old is None:
            return
        ident = self.store.get_user(c.name)
        async with self._kdf_sem:
            ok = ident is not None and await asyncio.to_thread(crypto.unwrap_identity, c.name, old, ident)
        if not ok:
            c.send("! wrong password")
            return
        new = await self._read_password(c, f"new password (min {MIN_PASSWORD} chars): ")
        if new is None:
            return
        if len(new) < MIN_PASSWORD:
            c.send("! password too short")
            return
        new2 = await self._read_password(c, "repeat new password: ")
        if new2 != new:
            c.send("! passwords do not match")
            return
        async with self._kdf_sem:
            wrapped = await asyncio.to_thread(crypto.wrap_identity, c.name, new, c.private_key)
        self.store.update_identity(c.name, wrapped)
        c.send("* password changed")

    async def _cmd_delete_account(self, c: Client) -> bool:
        c.send("* this permanently deletes your account and every stored message.")
        pw = await self._read_password(c, "password: ")
        if pw is None:
            return False
        ident = self.store.get_user(c.name)
        async with self._kdf_sem:
            ok = ident is not None and await asyncio.to_thread(crypto.unwrap_identity, c.name, pw, ident)
        if not ok:
            c.send("! wrong password")
            return False
        c.prompt("type DELETE to confirm: ")
        confirm = await c.readline(AUTH_TIMEOUT)
        if confirm != "DELETE":
            c.send("* cancelled")
            return False
        name = c.name
        self.store.delete_user(name)
        # Disconnect every other session of this account too.
        for s in list(self.online.get(name, ())):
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
