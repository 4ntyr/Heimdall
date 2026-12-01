"""Command line entry point: ``python3 -m heimdall [options] [command]``."""

from __future__ import annotations

import argparse
import asyncio
import getpass
import logging
import os
import socket
import sys

from . import crypto
from .server import MIN_PASSWORD, USERNAME_RE, Config, HeimdallServer, make_ssl_context
from .store import Store

log = logging.getLogger("heimdall")


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="heimdall",
        description="Server-side messaging service reachable with netcat.",
    )
    p.add_argument("--data-dir", default=os.environ.get("HEIMDALL_DATA", "./data"),
                   help="where the database and TLS key live (default: ./data)")
    p.add_argument("--host", default="0.0.0.0", help="bind address (use :: for IPv4+IPv6)")
    p.add_argument("--port", type=int, default=56, help="listen port (default: 56)")
    p.add_argument("--cert", help="TLS certificate (PEM). default: self-signed in data dir")
    p.add_argument("--key", help="TLS private key (PEM)")
    p.add_argument("--no-tls", action="store_true", help="disable TLS entirely (not recommended)")
    p.add_argument("--require-tls", action="store_true",
                   help="refuse plaintext connections (plain nc will no longer work)")
    p.add_argument("--no-register", action="store_true",
                   help="disable self-registration; create accounts with 'adduser'")
    p.add_argument("--retention-days", type=int, default=0,
                   help="auto-delete stored messages older than N days (0 = keep)")
    p.add_argument("--idle-timeout", type=int, default=1800, help="seconds before idle disconnect")
    p.add_argument("--max-clients", type=int, default=200)
    p.add_argument("--max-clients-per-ip", type=int, default=8)
    p.add_argument("--user", help="drop root privileges to this user after binding the port")
    p.add_argument("-v", "--verbose", action="count", default=0,
                   help="-v: connection events, -vv: debug. default logs nothing per user")

    sub = p.add_subparsers(dest="command")
    sub.add_parser("serve", help="run the server (default)")
    a = sub.add_parser("adduser", help="create an account from the console")
    a.add_argument("name")
    d = sub.add_parser("deluser", help="delete an account and its messages")
    d.add_argument("name")
    sub.add_parser("users", help="list accounts")
    sub.add_parser("fingerprint", help="print the TLS certificate fingerprint")
    return p


def _tls_paths(args) -> tuple[str, str]:
    if args.cert or args.key:
        if not (args.cert and args.key):
            sys.exit("error: --cert and --key must be given together")
        return args.cert, args.key
    return os.path.join(args.data_dir, "tls-cert.pem"), os.path.join(args.data_dir, "tls-key.pem")


def _ensure_data_dir(path: str) -> None:
    try:
        os.makedirs(path, mode=0o700, exist_ok=True)
    except PermissionError:
        sys.exit(f"error: cannot create data dir {path}: permission denied")
    if not os.access(path, os.W_OK | os.X_OK):
        sys.exit(f"error: data dir {path} is not writable by uid {os.getuid()}")


def _open_store(args) -> Store:
    _ensure_data_dir(args.data_dir)
    return Store(os.path.join(args.data_dir, "heimdall.db"))


def _ensure_cert(args) -> tuple[str, str]:
    cert, key = _tls_paths(args)
    if not (os.path.exists(cert) and os.path.exists(key)):
        if args.cert:
            sys.exit(f"error: {cert} or {key} not found")
        log.warning("generating self-signed TLS certificate in %s", args.data_dir)
        crypto.generate_self_signed_cert(cert, key)
    return cert, key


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
    for root, dirs, files in os.walk(data_dir):
        for entry in [root, *(os.path.join(root, f) for f in files)]:
            os.chown(entry, pw.pw_uid, pw.pw_gid)
    os.setgroups([])
    os.setgid(pw.pw_gid)
    os.setuid(pw.pw_uid)
    log.warning("dropped privileges to %s", user)


def cmd_serve(args) -> None:
    sock = _bind(args.host, args.port)
    if args.user:
        _drop_privileges(args.user, args.data_dir)
    elif os.getuid() == 0:
        log.warning("running as root; consider --user or the systemd unit")

    store = _open_store(args)
    ssl_ctx = None
    fingerprint = None
    if not args.no_tls:
        cert, key = _ensure_cert(args)
        ssl_ctx = make_ssl_context(cert, key)
        fingerprint = crypto.cert_fingerprint(cert)
    elif args.require_tls:
        sys.exit("error: --no-tls and --require-tls are mutually exclusive")

    config = Config(
        host=args.host,
        port=args.port,
        require_tls=args.require_tls,
        allow_register=not args.no_register,
        idle_timeout=args.idle_timeout,
        retention_days=args.retention_days,
        max_clients=args.max_clients,
        max_clients_per_ip=args.max_clients_per_ip,
    )
    server = HeimdallServer(config, store, ssl_ctx, fingerprint)
    log.warning("listening on %s:%d (tls: %s, plaintext: %s)", args.host, args.port,
                "on" if ssl_ctx else "off", "refused" if args.require_tls else "allowed")
    if fingerprint:
        log.warning("TLS SHA-256 fingerprint: %s", fingerprint)
    try:
        asyncio.run(server.serve(sock))
    except KeyboardInterrupt:
        pass
    finally:
        store.close()
        sock.close()


def cmd_adduser(args) -> None:
    name = args.name.lower()
    if not USERNAME_RE.match(name):
        sys.exit("error: username must be 2-20 chars of a-z 0-9 _")
    store = _open_store(args)
    if store.user_exists(name):
        sys.exit("error: user exists")
    pw = getpass.getpass("password: ")
    if len(pw) < MIN_PASSWORD:
        sys.exit(f"error: password must be at least {MIN_PASSWORD} chars")
    if getpass.getpass("repeat password: ") != pw:
        sys.exit("error: passwords do not match")
    store.add_user(name, crypto.create_identity(name, pw))
    print(f"created {name}")


def cmd_deluser(args) -> None:
    store = _open_store(args)
    if not store.delete_user(args.name.lower()):
        sys.exit("error: no such user")
    print(f"deleted {args.name.lower()} (restart a running server to drop live sessions)")


def cmd_users(args) -> None:
    for name in _open_store(args).list_users():
        print(name)


def cmd_fingerprint(args) -> None:
    _ensure_data_dir(args.data_dir)
    cert, _ = _ensure_cert(args)
    print(crypto.cert_fingerprint(cert))


def main(argv: list[str] | None = None) -> None:
    args = _parser().parse_args(argv)
    level = {0: logging.WARNING, 1: logging.INFO}.get(args.verbose, logging.DEBUG)
    logging.basicConfig(level=level, format="%(asctime)s heimdall: %(message)s")
    os.umask(0o077)
    {
        None: cmd_serve,
        "serve": cmd_serve,
        "adduser": cmd_adduser,
        "deluser": cmd_deluser,
        "users": cmd_users,
        "fingerprint": cmd_fingerprint,
    }[args.command](args)


if __name__ == "__main__":
    main()
