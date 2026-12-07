# Secure Group Communication

A pseudonymous, end-to-end encrypted group chat with an administrator, accounts with salted passwords, epoch-based group keys, revocation, presence ("who is online") and level-based access policies. It implements the system design in *main.pdf* using its **direct-policy** login mode. The design's optional zero-knowledge proof is covered in the report as theory only (see [architecture.md §6](docs/architecture.md)).

- **Backend:** FastAPI relay with MongoDB storage and WebSocket notifications.
- **Agents:** the user-side protocol services. They hold the keys and do all the cryptography.
- **Web UI:** Next.js app with sign-up / sign-in, chat, and Alice's admin console.

![chat](docs/screenshots/web/acc_06_bob_sees_carl_left.png)

## How it works

1. **Sign up** with a private **username** (only for signing in), a public **display name** (what the group sees) and a password. The two names must be different, and neither may contain the other, so nobody can guess your username from the chat. Your agent creates your signing key, encrypts it with your password (salted scrypt + AES-GCM), and automatically sends a **join request** to the group. Your page shows **pending**.
2. **Alice approves** the request. She signs a credential for you and starts a new **epoch** with a **fresh group key**.
3. Your agent **logs in to the relay automatically**: it gets a one-time challenge, signs it, and the relay runs **5 checks**. Alice then sends the group key **sealed to that login**; the relay carries it but can't open it. If a challenge fails (for example during an epoch change), it is retried automatically. There is also a **Reconnect** button.
4. **Chat.** Every message is encrypted with the group key and signed with your key. The relay stores only ciphertext.
5. **Presence.** Signing in or out (or being signed out after **5 minutes idle**) sends a signed, encrypted notice ("bob logged in" / "bob logged out"). Each member sees who is online; the relay can't.
6. **Back after being away?** On sign-in, Alice also delivers the keys of epochs you missed while logged out, but only epochs in which you were a member.
7. **Revoked** members see the status *revoked*. They never receive the next epoch's key. Alice can **reinstate** them later.

Your **activity log** (sign-ins, login checks, keys received, status changes) is on your page at all times.

## Run it (Docker, always on)

```bash
cp .env.example .env                # set ADMIN_PASSWORD (Alice's console password)
docker compose up -d --build        # first time only (a few minutes)
```
Open **http://localhost:3000**: sign up as members there. Alice's console is at **http://localhost:3000/admin**.

- Every service has `restart: unless-stopped`, so everything comes back on its own whenever Docker starts. Make sure Docker itself starts at boot: `sudo systemctl enable docker`.
- Data: MongoDB holds the relay's data (`secure_group`) and the members' accounts (`secure_group_accounts`); Alice's keys are in a Docker volume.
- `docker compose down` stops everything and keeps the data. `docker compose down -v` deletes all data; the next start creates a new group with the `ADMIN_PASSWORD` from `.env`.
- Logs: `docker compose logs -f relay agent-alice agent-members`.
- Browse the database with MongoDB Compass or `mongosh mongodb://localhost:27017` (port `MONGO_PORT` in `.env`; only reachable from this laptop). `secure_group` holds the relay's signed public data and ciphertext; `secure_group_accounts.accounts` holds one document per member (salted password hash + encrypted vault).
- Idle timeout: `IDLE_TIMEOUT_SECONDS` in `.env` (default 300 = 5 minutes).
- Reconnect mode: `AUTO_RECONNECT` in `.env`. `true` (default): after a key change, members log in again automatically. `false`: they see a "New group key" banner and must click **Reconnect** (useful to show the epoch change in a demo). The first login after signing in is always automatic.

```
 browser ──> web (Next.js :3000) ──> agent-alice   (Alice's keys)            ──┐
                                 └─> agent-members ─────────────────────────────┴──> relay (FastAPI :8000) ──> MongoDB
                                         └──> MongoDB "secure_group_accounts" (salted hashes + encrypted vaults)
```

**Why agents?** All signing and encryption must happen on the user's side, never on the relay. The agents run the protocol (`client/member_flow.py`, `client/admin_flow.py`); the web app only displays results and forwards clicks. The session cookie is httpOnly, so page JavaScript can't read it. The relay never sees a password, a private key or a group key, and its container doesn't mount the volumes that hold them. In a real deployment every person would run their own agent on their own device. For a one-laptop demo, one members' agent serves several members; each member's account is a MongoDB document whose vault is encrypted with their own password.

## Run it without Docker (development)

```bash
pip install -r requirements.txt
python scripts/create_admin.py --admin-password "choose-a-password"     # once
MONGO_URI=mongomock:// python backend/app/main.py                       # relay (or a real MONGO_URI)
python -m agent --mode admin   --data data                              # Alice's agent  :8100
python -m agent --mode members --data data --mongo mongodb://localhost:27017   # members' agent :8200 (or --mongo mongomock://)
cd web && npm install && npm run dev                                    # http://localhost:3000
```
`MONGO_URI=mongomock://` runs an in-memory MongoDB, so no installation is needed, but data is lost when the relay stops.

## Demo script for the presentation

| Step | Do | Shows |
|---|---|---|
| 1 | Sign up three members with private usernames and display names Bob, Carl, Jane (separate private windows) | Salted password, key generated locally, join request, **pending** status + log |
| 2 | Alice signs in at `/admin` (try a wrong password first) → **Registrations** → approve (bob level 2) | Credential, new epoch, sealed key delivery; members switch to chat automatically |
| 3 | Chat; watch the **Online** list | Encrypted + signed messages; "logged in" notices |
| 4 | carl clicks **Sign out**, then signs in again later | "carl logged out / logged in"; fresh challenge solved on sign-in |
| 5 | Leave bob's window alone for 5 minutes | Automatic sign-out; "bob was logged out after 5 minutes idle" |
| 6 | Alice **Moderation** → click jane's message | jane sees **revoked**; she gets no new key |
| 7 | While carl is signed out, Alice rotates the key; bob writes; carl signs in | carl receives the **missed epoch key** and reads bob's message |
| 8 | **Access policy** tab: t = 2 for bob (accepted) and carl (rejected) | The 5 checks, "issued level 1 < t = 2" |
| 9 | **Security tests** tab | Edited level, tampered message, impersonation, replay and old key are refused |
| 10 | Alice **Members → Reinstate** jane | jane is back, but can't read what was said while she was removed |

## Project structure

```
backend/app/       the relay (FastAPI)
  main.py, config.py, dependencies.py
  api/routes/      auth, groups, members, messages, keys       api/websocket.py
  core/            encoding, signatures, key_exchange, key_derivation, encryption, security
  models/          user, credential, membership, group, login, key_package, message
  schemas/  services/  database/ (MongoDB repositories + migrations)  utils/
backend/tests/     test_accounts, test_usernames, test_auth, test_registration, test_encryption, test_messaging, test_revocation
client/            user-side protocol library (used by the agents)
  admin_flow.py    Alice's steps          member_flow.py   a member's steps
  api_client.py    HTTP/WebSocket         crypto/          local_keys, key_storage (password vault), message_crypto
agent/             runner, sessions (login + idle timeout), admin_agent, member_agent
web/               Next.js: app/ (sign-in, /me, /admin, api proxy), components/, lib/
docker/            python.Dockerfile          docker-compose.yml
scripts/           create_admin, initialize_group, generate_test_users
docs/              architecture.md, screenshots/
```

## Tests

```bash
pytest backend/tests -q        # 47 tests; in-memory MongoDB, no server needed
```

The tests drive the real FastAPI routes with the real client logic:
- **Usernames:** a display name that reveals the username is refused; the relay, Alice and the accounts database never see the username; accounts live in MongoDB.
- **Accounts:** salted hashes differ for the same password, profile files are encrypted, wrong passwords and short passwords are refused, Alice's console password.
- **Presence:** login/logout notices reach the group, and the relay can't read them.
- **Missed-epoch catch-up:** a member gets missed keys on sign-in, but never for epochs in which they were revoked.
- **Login:** the 5 checks, challenge replay, forged and edited credentials, thresholds, Reconnect, recovery from a failed challenge.
- **Messaging:** no plaintext or key on the relay, tampering, impersonation, replay, old keys, newcomers can't read history.
- **Revocation:** session cut-off, reinstatement, level changes, the hash chain.

## Security notes

See [architecture.md §9](docs/architecture.md). In short:
- **Pseudonymity, not anonymity.** Alice can read all messages (she holds every K_e).
- **Levels are visible to the relay** in the credential (direct policy). Hiding them would need the zero-knowledge proof, which is theory only.
- **Passwords never leave the user side.** Only salted scrypt hashes are stored; the relay doesn't know them.
- **Use TLS** for anything beyond localhost.
