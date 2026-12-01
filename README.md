# Heimdall

A messaging service that runs entirely on the server. You use it with nothing but a raw TLS client
(`ncat --ssl` or `openssl s_client`). It listens on **port 56**. To anyone who doesn't know the knock phrase,
it looks like a TLS service that never says anything.

## Setup

```bash
pip install -r requirements.txt
python3 -m heimdall --data-dir ./data admin-init     # admin passphrase (protects contact notes)
python3 -m heimdall --data-dir ./data knock          # shows the knock phrase to give your users
sudo python3 -m heimdall --data-dir ./data --user nobody
```

Port 56 is a privileged port, so the server needs root or `CAP_NET_BIND_SERVICE` to bind it.
Use `--user` to drop root right after binding, or the systemd unit in
[`deploy/heimdall.service`](deploy/heimdall.service). The unit grants only that one capability.

## Connecting

```bash
ncat --ssl <host> 56
```

```bash
openssl s_client -quiet -connect <host>:56
```

Each session starts in **silence**. Type the knock phrase and press Enter. If it's correct the banner appears.
If it's wrong, or nothing arrives within 30 seconds, the server closes the connection without sending a byte.
After 5 failures in 15 minutes, an address gets dropped immediately on every connection attempt.
Plain `nc` (no encryption) is refused silently, too.

To check you are talking to the real server, compare the certificate fingerprint with what the admin got
from `python3 -m heimdall fingerprint`:

```bash
openssl s_client -connect <host>:56 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

## Accounts

Each account has four parts:

| | chosen by | purpose | stored on server as |
|---|---|---|---|
| **nickname** | user | display name (can repeat) | plaintext |
| **user_id** | server (random, 8 chars) | public address: messages go to this ID, even when nicknames repeat | plaintext |
| **key** | server (random, 160 bit) | unlocks the account's private key, so it decrypts the inbox | **not stored at all** |
| **access_token** | admin | login: identifies the account; revocable | SHA-256 lookup hash |

How it works:

1. **Request:** connect, knock, choose `r`, and pick a nickname. You can add a contact note so the admin
   can reach you. The note is encrypted to the admin key. The server shows your **user_id** and **key** once.
   Save them. A lost key can't be recovered.
2. **Status:** `s` with your user_id and key shows pending, approved or suspended.
3. **Approval:** the admin runs `pending`, then `approve <user_id>`, and delivers the access token through a
   separate channel. The server never shows the token to the user.
4. **Login:** `l` with access token and key. The token says which account you are. The key decrypts it.

Pending accounts can't log in or receive messages. Nicknames aren't unique, so always check the user id
(`/whois <nickname>` lists every match). Messages are always addressed by user id.

## Commands

```
/msg <user_id> <text>  direct message (stored encrypted if the recipient is offline)
/whois <nickname>      list user ids using this nickname
/inbox                 list messages        /read <n|all>   read
/del <n|all>           delete (securely wiped from the database file)
/who                   online users
/join <room>           ephemeral room: plain text lines go there, nothing is stored
/leave  /rooms
/id                    your user id and nickname
/rekey                 replace your key (the old one stops working)
/fingerprint           server TLS fingerprint
/deleteaccount         delete account + all messages
/quit
```

## Admin commands

Run these with the same `--data-dir`, and as the same OS user as the server. They work while the server is running.

```
admin-init                 create the admin key (passphrase-protected)
pending                    list requests with their decrypted contact notes
approve <user_id> [--token T]   approve and issue a token (generated unless --token, min 24 chars)
reject <user_id>           delete a pending request
revoke <user_id>           suspend: token removed, live sessions dropped within ~10s
adduser <nickname>         create an approved account directly (prints id, key, token)
deluser <user_id>          delete an account and its messages
users                      list accounts and status
knock [--set P | --rotate] show or change the knock phrase (applies immediately)
fingerprint                TLS certificate fingerprint
```

## Security model

**In transit:** TLS 1.2 or 1.3, with forward-secret AEAD cipher suites only. Plaintext is refused unless the server
runs with `--allow-plaintext`. The generated certificate uses a generic name (`localhost`), so it doesn't
reveal what the service is.

**At rest:**
* Each account has an X25519 key pair. The private key is wrapped with AES-256-GCM under a key derived (HKDF)
  from the user's 160-bit **key**. The server stores only the wrapped form, never the key itself.
* Direct messages are sealed to the recipient's public key (ephemeral X25519, then HKDF-SHA256, then AES-256-GCM).
  **The sender and the body are inside the ciphertext.** The database shows only recipient ID,
  timestamp, read flag and ciphertext.
* Access tokens are stored as SHA-256 lookup hashes. Generated tokens are 160-bit random, so the hash can't be
  brute-forced. Custom tokens must be at least 24 characters. The token alone opens nothing: the key is still needed.
* Contact notes are sealed to the admin's public key. The admin's private key is protected by the admin
  passphrase (scrypt). Notes are wiped when a request is approved or rejected.
* SQLite `secure_delete` is on, and all files are created with mode `0600` inside a `0700` directory.

**Assumed:** the server host itself is trusted. While relaying, the server process sees message plaintext.
It holds a user's private key in memory only while that user is logged in.

**Abuse protection:**
* Failed logins add a growing delay per IP address. A connection gets at most 3 attempts.
* An IP address can make at most 3 access requests per hour, and the number of open requests is capped (`--max-pending`).
* Limits on connections per IP and in total, on line length, and on message length.
* Clients that stop reading are dropped.
* Control characters, ESC and bidi overrides are stripped from user input, so nobody can inject terminal escape sequences.

## Options

```
--port 56 / --host 0.0.0.0   listen address (:: = IPv4 + IPv6)
--allow-plaintext            also accept unencrypted clients (NOT recommended)
--no-knock                   answer every TLS client without a knock
--no-requests                disable access requests (use adduser)
--cert/--key, --tls-name     certificate options
--retention-days N           auto-delete stored messages older than N days
--idle-timeout, --max-clients, --max-clients-per-ip, --max-pending
--user NAME                  drop root after binding
-v / -vv                     log connection events / debug (default: nothing per user)
```

## Tests

```bash
python3 -m unittest discover -v tests
```
