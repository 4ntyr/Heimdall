# Heimdall

**A clandestine, server-side messaging service for netcat-style TLS clients.**

Heimdall runs entirely on the server. Users need no app, only `ncat --ssl` or `openssl s_client`.
It listens on port 56 and stays silent until a client sends the secret knock phrase, so to a scanner
it looks like a TLS service that never answers. Accounts are approved by an administrator, and stored
messages are encrypted to each recipient's own key.

## Features

- **Hidden:** TLS only. The server says nothing until the knock phrase is sent; a wrong knock or plain
  `nc` is closed without a single byte, and repeat offenders are dropped on sight. The generated
  certificate has a generic name.
- **Admin-approved accounts:** anyone can request an account by choosing a nickname. The server generates
  a **user id** and a secret **key**; an administrator approves the request and issues an **access token**
  through a separate channel.
- **Encrypted storage:** direct messages are sealed to the recipient's public key. The database holds no
  plaintext messages, no sender names and no keys.
- **Messaging:** direct messages (delivered live, or stored for offline users), an inbox, and temporary
  chat rooms that are never written to disk.
- **Administration:** a command-line tool on the server to approve, reject, revoke and delete accounts and
  to rotate the knock phrase, all while the server keeps running.

## Requirements

- Linux server, Python 3.10 or newer (developed and tested on 3.13)
- The Python `cryptography` package
- Root access, or `CAP_NET_BIND_SERVICE`, to bind port 56
- Users need `ncat` (from the nmap project) or `openssl`

## Setup

### Quick start (try it out)

This runs on an unprivileged port, so no root is needed:

```bash
git clone https://github.com/4ntyr/Heimdall.git && cd Heimdall
pip install -r requirements.txt
python3 -m heimdall --data-dir ./data admin-init      # set the admin passphrase
python3 -m heimdall --data-dir ./data knock           # print the knock phrase
python3 -m heimdall --data-dir ./data --port 5656     # start the server
```

In a second terminal, run `ncat --ssl localhost 5656` and type the knock phrase.

To run on port 56 without systemd, start the server as root with `--user <name>`. It binds the port,
hands the data directory to that user and drops root. The data directory must then be somewhere that
user can reach, such as `/var/lib/heimdall`.

### Production (systemd)

The unit in [`deploy/heimdall.service`](deploy/heimdall.service) runs Heimdall as an unprivileged
`heimdall` user that holds only the right to bind low ports, with systemd sandboxing enabled.

```bash
sudo apt install python3-cryptography
sudo useradd --system --home /var/lib/heimdall --shell /usr/sbin/nologin heimdall
sudo mkdir -p /opt/heimdall && sudo cp -r heimdall /opt/heimdall/
sudo install -d -o heimdall -g heimdall -m 700 /var/lib/heimdall
sudo cp deploy/heimdall.service /etc/systemd/system/ && sudo systemctl daemon-reload
cd /opt/heimdall && sudo -u heimdall python3 -m heimdall --data-dir /var/lib/heimdall admin-init
sudo systemctl enable --now heimdall
sudo ufw allow 56/tcp          # if you use a firewall
```

Run every admin command as the `heimdall` user, so file ownership stays intact:

```bash
cd /opt/heimdall && sudo -u heimdall python3 -m heimdall --data-dir /var/lib/heimdall <command>
```

The commands below are shortened to `heimdall <command>`.

### Hand out access details

Give your users these two values through a trusted channel:

```bash
heimdall knock          # the knock phrase
heimdall fingerprint    # TLS certificate fingerprint, so users can check they reach the real server
```

Users can compare the fingerprint like this:

```bash
openssl s_client -connect <host>:56 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

**Recommended:** put the data directory on an encrypted disk (for example LUKS). See
[Security model](#security-model) for why.

## Accounts

Every account has four parts:

| Part | Chosen by | Purpose | Stored on the server as |
|---|---|---|---|
| nickname | user | display name, may repeat | plaintext |
| user id | server, 8 random characters | public address that messages are sent to | plaintext |
| key | server, 160-bit random | unlocks the account's private key | **not stored** |
| access token | admin | login and approval, revocable | SHA-256 lookup hash |

### Requesting an account

1. The user connects, sends the knock phrase, chooses `r` and picks a nickname. An optional contact note
   tells the admin how to deliver the token; it is encrypted to the admin key.
2. The server shows the **user id** and **key** once. The key can't be recovered if it's lost.
3. The admin reviews and approves:

   ```bash
   heimdall pending                 # lists requests and decrypts contact notes (asks for the passphrase)
   heimdall approve <user_id>       # prints the access token
   ```

4. The admin delivers the access token through a separate channel. The contact note is wiped on approval.
5. The user logs in with **access token + key**.

While waiting, the user can choose `s` (status) and enter user id + key to see whether the request is
pending, approved or suspended.

Alternatively, the admin creates a ready-to-use account with `heimdall adduser <nickname>`, which prints
all four values.

### Admin commands

| Command | What it does |
|---|---|
| `admin-init` | create the admin key, protected by a passphrase |
| `pending` | list access requests with their decrypted contact notes |
| `approve <user_id> [--token T]` | approve and issue an access token (generated unless `--token`, min. 24 characters) |
| `reject <user_id>` | delete a pending request |
| `revoke <user_id>` | suspend an account; live sessions are dropped within about 10 seconds. `approve` issues a new token. |
| `adduser <nickname>` | create an approved account directly |
| `deluser <user_id>` | delete an account and all its messages |
| `users` | list all accounts and their status |
| `knock [--set PHRASE \| --rotate]` | show or change the knock phrase; changes apply immediately |
| `fingerprint` | show the TLS certificate fingerprint |

## Using Heimdall

```bash
ncat --ssl <host> 56
```

or

```bash
openssl s_client -quiet -connect <host>:56
```

The screen stays blank. Type the knock phrase and press Enter; the banner appears. Then choose `l`,
enter your access token and key (both are erased from the screen after Enter).

| Command | What it does |
|---|---|
| `/msg <user_id> <text>` | direct message, delivered live or stored encrypted |
| `/whois <nickname>` | list the user ids using a nickname |
| `/inbox`, `/read <n\|all>`, `/del <n\|all>` | list, read and delete messages |
| `/who` | who is online |
| `/join <room>`, `/leave`, `/rooms` | temporary chat rooms; plain lines go to the room, nothing is stored |
| `/id` | your user id and nickname |
| `/rekey` | get a new key (the old one stops working) |
| `/fingerprint` | the server's TLS fingerprint |
| `/deleteaccount` | delete your account and all messages |
| `/help`, `/quit` | help, disconnect |

Messages always show the sender as `nickname [user_id]`. Nicknames can repeat, so check the user id.

## Security model

**Protected:**
- **In transit:** TLS 1.2 or 1.3 with forward-secret AEAD cipher suites only. Plaintext is refused
  unless `--allow-plaintext` is set.
- **Message content and sender:** each message is sealed to the recipient's X25519 public key
  (ephemeral X25519, HKDF-SHA256, AES-256-GCM). Only the recipient's key can open it.
- **Private keys:** wrapped with AES-256-GCM under a key derived from the user's key, which the server
  never stores. A user's private key exists unwrapped only in memory while that user is logged in.
- **Contact notes:** sealed to the admin's public key, whose private key is protected by the admin
  passphrase (scrypt). Notes are wiped when a request is approved or rejected.
- **Files:** created with mode `0600` inside a `0700` directory.

**Visible to someone with the database file:** nicknames, user ids, account status, and for each
message its recipient id, timestamp, read flag and size.

**Assumed:** the server host is trusted. While relaying a message, the server process sees its plaintext.

**Deleted data:** SQLite `secure_delete` zeroes deleted messages inside the database file, but SQLite's
temporary journal and the filesystem can keep leftover copies on disk. Those copies are still encrypted.
Use full-disk encryption to make sure nothing readable is left behind.

**Abuse protection:** growing delays after failed logins (3 attempts per connection), knock-failure bans,
at most 3 access requests per IP address per hour plus a cap on open requests, connection, line and
message limits, dropping of clients that stop reading, and stripping of control characters so users
can't inject terminal escape sequences.

## Server options

| Option | Default | Description |
|---|---|---|
| `--data-dir` | `./data` | database, TLS key and knock phrase (or `HEIMDALL_DATA`) |
| `--host` / `--port` | `0.0.0.0` / `56` | listen address (`::` for IPv4 + IPv6) |
| `--user` | | drop root privileges to this user after binding |
| `--allow-plaintext` | off | also accept unencrypted clients (not recommended) |
| `--no-knock` | off | answer every TLS client without a knock |
| `--no-requests` | off | disable access requests (use `adduser`); no admin key needed |
| `--cert` / `--key` | self-signed | use your own TLS certificate |
| `--tls-name` | `localhost` | name in the generated certificate |
| `--retention-days` | `0` (keep) | delete stored messages older than N days |
| `--idle-timeout` | `1800` | seconds before an idle session is closed |
| `--max-clients` / `--max-clients-per-ip` | `200` / `8` | connection limits |
| `--max-pending` | `100` | cap on open access requests |
| `-v` / `-vv` | quiet | log connection events / debug output |

## Project layout

```
heimdall/
  __main__.py   command line: server and admin commands
  server.py     connection handling, knock, login, chat commands
  crypto.py     key wrapping, message sealing, tokens, TLS certificate
  store.py      SQLite storage
  admin.py      account administration
deploy/
  heimdall.service   systemd unit
tests/
  test_heimdall.py   unit and end-to-end tests
```

## Tests

```bash
python3 -m unittest discover -v tests
```

## License

MIT. See [LICENSE](LICENSE).
