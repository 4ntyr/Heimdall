# Heimdall

A messaging service that runs entirely on the server and is used with nothing
but `netcat` (or any other raw TCP / TLS client). It listens on **port 56** by default.

## Quick start

```bash
pip install -r requirements.txt
sudo python3 -m heimdall --user nobody --data-dir /var/lib/heimdall
```

Port 56 is a privileged port, so the server needs root or `CAP_NET_BIND_SERVICE` to bind it.
Use `--user` to drop root right after binding, or use the systemd unit in
[`deploy/heimdall.service`](deploy/heimdall.service). The unit grants only that one capability to a throwaway user.

## Connecting

| Client | Transport | Command |
|---|---|---|
| ncat (nmap) | **TLS** | `ncat --ssl <host> 56` |
| openssl | **TLS** | `openssl s_client -quiet -connect <host>:56` |
| plain netcat | plaintext | `nc <host> 56` |

TLS and plaintext share the same port. The server peeks at the first byte: a
TLS ClientHello (`0x16`) gets a TLS session, and anything else gets plaintext. A human waiting for the banner sends nothing at first, so they count as plaintext too.
Plaintext users get a clear warning. Start the server with `--require-tls` to refuse plaintext completely.

Before you trust the server, check its certificate fingerprint against the one the server prints at
startup (or `python3 -m heimdall fingerprint`):

```bash
openssl s_client -connect <host>:56 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

## Commands

```
/msg <user> <text>   direct message (stored encrypted if the user is offline)
/inbox               list messages        /read <n|all>   read
/del <n|all>         delete (securely wiped from the database file)
/who                 online users
/join <room>         ephemeral chat room - plain text lines go to the room, nothing is stored
/leave  /rooms
/passwd              change password
/fingerprint         server TLS fingerprint
/deleteaccount       delete account + all messages
/quit
```

## Encryption: what is and isn't protected

**In transit:** TLS 1.2 or 1.3, with forward-secret AEAD cipher suites only. It works with `ncat --ssl` and
`openssl s_client`. **Plain `nc` cannot encrypt at all**, so anything sent with it is
readable by anyone on the network path. That includes the password.

**At rest (in the database):**

* Each account has an X25519 key pair. The private key is wrapped with AES-256-GCM
  under a key derived from the password with scrypt (N=2^15, r=8, p=1). No password
  hash is stored: if the key unwraps, the password was correct.
* Direct messages are sealed to the recipient's public key (ephemeral X25519 → HKDF-SHA256 →
  AES-256-GCM). **The sender's name and the message body are inside the ciphertext.**
* The database stores only: usernames, public keys, wrapped private keys, and for each
  message its recipient, timestamp, read flag and ciphertext.
* A stolen database can't be read without each recipient's password. Brute-forcing a password is slowed down by scrypt.
* SQLite `secure_delete` is on, so deleted messages are overwritten instead of left
  sitting in free pages.

**Limits you should know about.** These follow from the fact that a netcat client can't do any cryptography itself:

* This is **not end-to-end encryption**. The server process sees the plaintext while
  relaying a message, and it holds a user's private key in memory while that user is logged
  in. Someone who controls the running server can read traffic. The design protects
  data at rest and in transit, not against a hostile operator.
* Room chat is protected in transit only. It is never written to disk.
* Over plain `nc` the password echoes as you type. The server sends an ANSI "erase line" after
  each password prompt so it disappears from the screen on normal terminals.

## Options

```
--port 56                  listen port
--host 0.0.0.0             bind address (:: = IPv4 + IPv6)
--require-tls              refuse plaintext clients
--no-tls                   disable TLS (not recommended)
--cert/--key               use your own certificate (default: self-signed, auto-generated)
--no-register              disable self-registration; create accounts with `adduser`
--retention-days N         auto-delete stored messages older than N days
--idle-timeout 1800        idle disconnect, seconds
--max-clients / --max-clients-per-ip
--user NAME                drop root after binding
-v / -vv                   log connection events / debug (default: no per-user logging)
```

Admin commands (run them with the same `--data-dir`):

```bash
python3 -m heimdall --data-dir /var/lib/heimdall adduser alice
python3 -m heimdall --data-dir /var/lib/heimdall deluser alice
python3 -m heimdall --data-dir /var/lib/heimdall users
python3 -m heimdall --data-dir /var/lib/heimdall fingerprint
```

## Abuse protection

* Failed logins add a growing delay per IP address (1s, 2s, 4s … up to 30s). A connection gets at most 3 attempts.
* Unknown usernames take as long to reject as wrong passwords, so timing doesn't reveal which names exist.
* Limits on connections per IP and in total, on line length, and on message length.
* Clients that stop reading are dropped, so they can't make the server buffer data without limit.
* All control characters, including ESC, and Unicode bidi overrides are stripped from user input. Users can't inject terminal escape sequences into each other's terminals.

## Tests

```bash
python3 -m unittest discover -v tests
```
