"""Command line entry point: ``python3 -m heimdall [options] [command]``."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import socket
import sys
import time

from . import __version__, admin, crypto
from .server import Config, HeimdallServer, clean, make_ssl_context
from .store import IncompatibleDatabase, Store

log = logging.getLogger("heimdall")

MIN_KNOCK = 8


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="heimdall",
        description="Clandestine server-side messaging service for netcat-style TLS clients.",
    )
    p.add_argument("--version", action="version", version=f"heimdall {__version__}")
    p.add_argument("--data-dir", default=os.environ.get("HEIMDALL_DATA", "./data"),
                   help="database, TLS key and knock phrase location (default: ./data)")
    p.add_argument("--host", default="0.0.0.0", help="bind address (use :: for IPv4+IPv6)")
    p.add_argument("--port", type=int, default=56, help="listen port (default: 56)")
    p.add_argument("--cert", help="TLS certificate (PEM). default: self-signed in data dir")
    p.add_argument("--key", help="TLS private key (PEM)")
    p.add_argument("--tls-name", default="localhost",
                   help="common name for the generated self-signed certificate")
    p.add_argument("--allow-plaintext", action="store_true",
                   help="also accept unencrypted clients (plain nc). NOT recommended")
    p.add_argument("--no-knock", action="store_true",
                   help="disable the knock phrase (server answers every TLS client)")
    p.add_argument("--no-requests", action="store_true",
                   help="disable access requests; create accounts with 'adduser'")
    p.add_argument("--max-pending", type=int, default=100, help="cap on open access requests")
    p.add_argument("--retention-days", type=int, default=0,
                   help="auto-delete stored messages older than N days (0 = keep)")
    p.add_argument("--idle-timeout", type=int, default=1800, help="seconds before idle disconnect")
    p.add_argument("--max-clients", type=int, default=200)
    p.add_argument("--max-clients-per-ip", type=int, default=8)
    p.add_argument("--user", help="drop root privileges to this user after binding the port")
    p.add_argument("-v", "--verbose", action="count", default=0,
                   help="-v: connection events, -vv: debug. default logs nothing per user")

    sub = p.add_subparsers(dest="command", metavar="command")
    sub.add_parser("serve", help="run the server (default)")
    sub.add_parser("admin-init", help="create/replace the admin key (protects contact notes)")
    sub.add_parser("pending", help="list access requests with their decrypted contact notes")
    a = sub.add_parser("approve", help="approve a request and issue its access token")
    a.add_argument("user_id")
    a.add_argument("--token", help="set this token (min 24 chars) instead of generating one")
    r = sub.add_parser("reject", help="reject (delete) a pending request")
    r.add_argument("user_id")
    v = sub.add_parser("revoke", help="revoke an account's access token (suspends it)")
    v.add_argument("user_id")
    u = sub.add_parser("adduser", help="create an approved account directly")
    u.add_argument("nickname")
    d = sub.add_parser("deluser", help="delete an account and its messages")
    d.add_argument("user_id")
    sub.add_parser("users", help="list accounts")
    k = sub.add_parser("knock", help="show or change the knock phrase")
    g = k.add_mutually_exclusive_group()
    g.add_argument("--set", metavar="PHRASE", help="set a specific knock phrase")
    g.add_argument("--rotate", action="store_true", help="generate a new random knock phrase")
    sub.add_parser("fingerprint", help="print the TLS certificate fingerprint")
    return p


# ------------------------------------------------------------------ helpers


def _ensure_data_dir(path: str) -> None:
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
    except PermissionError:
        sys.exit(f"error: cannot create data dir {path}: permission denied")
    if not os.access(path, os.W_OK | os.X_OK):
        sys.exit(f"error: data dir {path} is not writable by uid {os.getuid()}")


def _open_store(args) -> Store:
    _ensure_data_dir(args.data_dir)
    try:
        return Store(os.path.join(args.data_dir, "heimdall.db"))
    except IncompatibleDatabase as exc:
        sys.exit(f"error: {exc}")


def _tls_paths(args) -> tuple[str, str]:
    if args.cert or args.key:
        if not (args.cert and args.key):
            sys.exit("error: --cert and --key must be given together")
        return args.cert, args.key
    return os.path.join(args.data_dir, "tls-cert.pem"), os.path.join(args.data_dir, "tls-key.pem")


def _ensure_cert(args) -> tuple[str, str]:
    cert, key = _tls_paths(args)
    if not (os.path.exists(cert) and os.path.exists(key)):
        if args.cert:
            sys.exit(f"error: {cert} or {key} not found")
        log.warning("generating self-signed TLS certificate in %s", args.data_dir)
        crypto.generate_self_signed_cert(cert, key, args.tls_name)
    return cert, key


def _knock_path(args) -> str:
    return os.path.join(args.data_dir, "knock")


def _write_knock(path: str, phrase: str) -> None:
    phrase = clean(phrase).strip()
    if len(phrase) < MIN_KNOCK:
        sys.exit(f"error: knock phrase must be at least {MIN_KNOCK} characters")
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(phrase + "\n")
    os.replace(tmp, path)


def _read_knock(path: str) -> str | None:
    try:
        with open(path) as fh:
            return fh.read().strip() or None
    except FileNotFoundError:
        return None


def _ensure_knock(args) -> str:
    path = _knock_path(args)
    if _read_knock(path) is None:
        _write_knock(path, crypto.generate_secret(10))
        log.warning("generated a knock phrase; view it with: heimdall knock")
    return path


class _KnockLoader:
    """Re-reads the knock file when it changes, so 'heimdall knock --rotate' applies live."""

    def __init__(self, path: str) -> None:
        self.path = path
        self._mtime = None
        self._phrase = None

    def __call__(self) -> str | None:
        try:
            mtime = os.stat(self.path).st_mtime_ns
        except FileNotFoundError:
            return self._phrase  # keep the last known phrase rather than opening up
        if mtime != self._mtime:
            self._phrase = _read_knock(self.path) or self._phrase
            self._mtime = mtime
        return self._phrase


def _bind(host: str, port: int) -> socket.socket:
    try:
        if host in ("::", "") and socket.has_dualstack_ipv6():
            return socket.create_server(("::", port), family=socket.AF_INET6,
                                        dualstack_ipv6=True, backlog=128)
        family = socket.AF_INET6 if ":" in host else socket.AF_INET
        return socket.create_server((host, port), family=family, backlog=128)
    except PermissionError:
        sys.exit(
            f"error: permission denied binding port {port}. Ports below 1024 need root or\n"
            "CAP_NET_BIND_SERVICE. Options:\n"
            "  * run via the systemd unit in deploy/ (grants only that capability)\n"
            "  * sudo python3 -m heimdall --user nobody ...   (binds, then drops root)\n"
            "  * sudo setcap cap_net_bind_service=+ep $(readlink -f $(which python3))"
        )
    except OSError as exc:
        sys.exit(f"error: cannot bind {host}:{port}: {exc}")


def _drop_privileges(user: str, data_dir: str) -> None:
    import pwd

    if os.getuid() != 0:
        return
    try:
        pw = pwd.getpwnam(user)
    except KeyError:
        sys.exit(f"error: no such user {user!r}")
    # Hand the data dir (and its files) to the unprivileged user first.
    _ensure_data_dir(data_dir)
    for root, _dirs, files in os.walk(data_dir):
        for entry in [root, *(os.path.join(root, f) for f in files)]:
            os.chown(entry, pw.pw_uid, pw.pw_gid)
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    log.warning("dropped privileges to %s", user)


def _admin_call(fn, *a):
    try:
        return fn(*a)
    except admin.AdminError as exc:
        sys.exit(f"error: {exc}")


# ----------------------------------------------------------------- commands


def cmd_serve(args) -> None:
    sock = _bind(args.host, args.port)
    if args.user:
        _drop_privileges(args.user, args.data_dir)
    elif os.getuid() == 0:
        log.warning("running as root; consider --user or the systemd unit")

    store = _open_store(args)
    if not args.no_requests and store.get_admin() is None:
        sys.exit(
            "error: no admin key yet. Run 'python3 -m heimdall --data-dir "
            f"{args.data_dir} admin-init' first\n"
            "(it encrypts requesters' contact notes), or start with --no-requests."
        )
    cert, key = _ensure_cert(args)
    ssl_ctx = make_ssl_context(cert, key)
    fingerprint = crypto.cert_fingerprint(cert)
    knock = None if args.no_knock else _KnockLoader(_ensure_knock(args))

    config = Config(
        allow_plaintext=args.allow_plaintext,
        allow_requests=not args.no_requests,
        idle_timeout=args.idle_timeout,
        retention_days=args.retention_days,
        max_clients=args.max_clients,
        max_clients_per_ip=args.max_clients_per_ip,
        max_pending=args.max_pending,
    )
    server = HeimdallServer(config, store, ssl_ctx, fingerprint, knock)
    log.warning(
        "listening on %s:%d (plaintext: %s, knock: %s, requests: %s)",
        args.host, args.port,
        "ALLOWED" if args.allow_plaintext else "refused",
        "off" if knock is None else "on",
        "off" if args.no_requests else "on",
    )
    log.warning("TLS SHA-256 fingerprint: %s", fingerprint)
    try:
        asyncio.run(server.serve(sock))
    except KeyboardInterrupt:
        pass
    finally:
        store.close()
        sock.close()


def cmd_admin_init(args) -> None:
    store = _open_store(args)
    if store.get_admin() is not None:
        print("warning: an admin key exists. Replacing it makes notes on existing")
        print("pending requests unreadable.")
        if input("type REPLACE to continue: ") != "REPLACE":
            sys.exit("cancelled")
    pw = getpass.getpass(f"new admin passphrase (min {admin.MIN_PASSPHRASE} chars): ")
    if getpass.getpass("repeat: ") != pw:
        sys.exit("error: passphrases do not match")
    _admin_call(admin.init_admin, store, pw)
    print("admin key created")


def cmd_pending(args) -> None:
    store = _open_store(args)
    pending = store.list_accounts(admin.PENDING)
    if not pending:
        print("no pending requests")
        return
    priv = None
    if any(a.note for a in pending):
        priv = _admin_call(admin.unlock_admin, store, getpass.getpass("admin passphrase: "))
    for a in pending:
        when = time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(a.requested_at or 0))
        print(f"{a.user_id}  {a.nickname:<20}  requested {when}")
        note = admin.decrypt_note(priv, a) if priv else None
        print(f"    note: {note if note is not None else '-'}")


def cmd_approve(args) -> None:
    store = _open_store(args)
    acct = store.get_account(args.user_id.lower())
    token = _admin_call(admin.approve, store, args.user_id, args.token)
    print(f"approved {acct.nickname} [{acct.user_id}]")
    print(f"access token: {token}")
    print("deliver this token to the user through a separate channel. it is not shown again.")


def cmd_reject(args) -> None:
    _admin_call(admin.reject, _open_store(args), args.user_id)
    print("request rejected and deleted")


def cmd_revoke(args) -> None:
    _admin_call(admin.revoke, _open_store(args), args.user_id)
    print("access revoked (live sessions are dropped within seconds); 'approve' re-issues a token")


def cmd_adduser(args) -> None:
    user_id, key, token = _admin_call(admin.create_account, _open_store(args), args.nickname)
    print(f"user id     : {user_id}")
    print(f"nickname    : {args.nickname}")
    print(f"key         : {key}")
    print(f"access token: {token}")
    print("hand these to the user securely. none of the secrets are shown again.")


def cmd_deluser(args) -> None:
    _admin_call(admin.delete, _open_store(args), args.user_id)
    print("account and messages deleted (live sessions are dropped within seconds)")


def cmd_users(args) -> None:
    accounts = _open_store(args).list_accounts()
    if not accounts:
        print("no accounts")
    for a in accounts:
        print(f"{a.user_id}  {a.nickname:<20}  {a.status}")


def cmd_knock(args) -> None:
    _ensure_data_dir(args.data_dir)
    path = _knock_path(args)
    if args.set:
        _write_knock(path, args.set)
    elif args.rotate:
        _write_knock(path, crypto.generate_secret(10))
    elif _read_knock(path) is None:
        _ensure_knock(args)
    print(_read_knock(path))


def cmd_fingerprint(args) -> None:
    _ensure_data_dir(args.data_dir)
    cert, _ = _ensure_cert(args)
    print(crypto.cert_fingerprint(cert))


COMMANDS = {
    None: cmd_serve,
    "serve": cmd_serve,
    "admin-init": cmd_admin_init,
    "pending": cmd_pending,
    "approve": cmd_approve,
    "reject": cmd_reject,
    "revoke": cmd_revoke,
    "adduser": cmd_adduser,
    "deluser": cmd_deluser,
    "users": cmd_users,
    "knock": cmd_knock,
    "fingerprint": cmd_fingerprint,
}


def main(argv: list[str] | None = None) -> None:
    args = _parser().parse_args(argv)
    level = {0: logging.WARNING, 1: logging.INFO}.get(args.verbose, logging.DEBUG)
    logging.basicConfig(level=level, format="%(asctime)s heimdall: %(message)s")
    os.umask(0o077)
    COMMANDS[args.command](args)


if __name__ == "__main__":
    main()
