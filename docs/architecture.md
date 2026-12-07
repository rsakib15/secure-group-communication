# Architecture

This document explains how the implementation follows the system design in *main.pdf*, in plain language first and then file by file.

## 1. The three parties

| Party | Runs | Holds secrets | Trusted for |
|---|---|---|---|
| **Alice** (administrator) | `agent/admin_agent.py` + `client/admin_flow.py`; console at `/admin` | Alice's signing key `skA`; every epoch key `K_e`; salted hash of her console password | Who is a member, at what level |
| **Members** (Bob, Carl, …) | `agent/member_agent.py` + `client/member_flow.py`; web app at `/me` | Their own signing key and the `K_e` of epochs they were in, in an account record **encrypted with their password** (stored in MongoDB) | Their own messages |
| **Relay** | `backend/` (FastAPI + MongoDB) | Nothing secret | Availability only |

The relay is deliberately **untrusted for confidentiality**. It stores and forwards, and it checks everything it *can* check without a key (signatures, freshness, replay), but it never sees an epoch key, any private key or any password. Members verify everything again themselves.

## 2. Key ideas in one paragraph each

**Pseudonymous identity.** A member is a random 32-byte account ID, an Ed25519 key pair generated on their own computer, and a chosen handle like "bob". No real name is ever collected.

**Credential.** Alice signs `(group, ID, public key, level, serial, handle)`. This is the member's "membership card". Its hash (the *credential digest*) is stored in the member list.

**Epoch.** A version of the group. Each epoch has:
- an Alice-signed **state** containing the member list, the policy and the hash of the previous state (a hash chain), and
- a fresh random **group key `K_e`**.

Any membership change (admit, revoke, level change, policy change) creates a new epoch.

**Login (direct-policy).** The relay issues a one-time challenge. The member signs a *login context* that ties together everything about this login: epoch, credential, operation, threshold, challenge, session and a fresh X25519 key. The relay runs five checks (section 4). The member's level is read from Alice's signed credential; no proof is attached. Members re-login automatically on every epoch change and after a failed challenge, or on demand with the **Reconnect** button.

**Key delivery.** Alice re-verifies the member's signed login herself. She then seals `K_e` with X25519 + HKDF + AES-GCM to the fresh X25519 key in that login, signs the package, and the relay forwards it. Only that login can open it. The same delivery also carries the keys of **earlier epochs the member missed while signed out** (see §3).

**Messages.** Each sender has their own message key `HKDF(K_e, "message-key" | sender)`. A counter is used as the AES-GCM nonce, so it never repeats. The envelope is signed with the sender's Ed25519 key, so the relay and the recipients know who sent it and that it wasn't changed.

**Revocation.** Alice signs a new epoch in which the member is marked revoked, with a fresh `K_{e+1}` that is never delivered to them. The relay closes all old-epoch sessions. The revoked member's next login fails check 2.

**Reinstatement.** Alice can let a revoked member back in with the same account and key. This is another signed epoch change:
- Alice issues a **new credential** (new serial; she can pick a different level).
- The member is marked **active** again in a new signed state with a **fresh key `K_{e+1}`**.
- The member only receives keys from that epoch onward. Keys of the epochs in which they were revoked are never delivered, so messages sent during that gap stay unreadable to them.

If the revocation was because the member's **key may be compromised**, Alice should *not* reinstate. The member should register again with a new key instead (a new account, which needs a new pseudonym).

## 3. Accounts, sessions and presence

**Sign-up** (`POST /auth/signup` on the members' agent, `client/member_flow.py::create_profile`):
0. The user picks a private **username** and a public **display name**. The username is used only to sign in; it never leaves the members' agent and isn't in any signed or relayed data. The display name becomes the handle in the credential. They must differ, and neither may contain the other (case, spaces and `_`/`-` ignored), so the username can't be guessed from the chat. The account document's id is `SHA-256("sgc/v1/username|" + username)`, so the database doesn't contain the username either.
1. A new Ed25519 key pair and a random account ID are created on the user's side.
2. The password is stored only as a **salted scrypt hash** (`client/crypto/key_storage.py`): a random 16-byte salt per user, and scrypt with N = 2^14, r = 8, p = 1. The salt makes equal passwords hash differently, which defeats precomputed tables; scrypt makes each guess slow and memory-hard.
3. The whole profile (private key, epoch keys, counters, history, log) is **encrypted with AES-256-GCM** under a key derived from the same password with a **second, independent salt**. Only the username, account ID, public key and password hash stay readable.
4. The whole record is saved as **one document in MongoDB** (database `secure_group_accounts`, collection `accounts`, `client/crypto/account_db.py`): id = hash of the username, display name, account ID, public key, the salted password hash, the vault salt and the encrypted vault. Nothing about members is kept in files. The relay's code never opens this database.
5. The join request (registration) is sent to the relay automatically, and the page shows **pending**.

**Sign-in** (`POST /auth/login`):
- The password is checked against the salted hash (in constant time), and the profile is decrypted into memory.
- The member's protocol then starts: verify the signed state chain, solve a fresh login challenge (the five checks), receive the epoch key(s), and announce "logged in".
- The browser gets a random session token in an **httpOnly cookie**, which page JavaScript can't read.

**Sign-out, and automatic sign-out after 5 minutes idle** (`agent/sessions.py`, `MemberFlow.sign_out`):
- Only real user activity (mouse, keyboard, touch) refreshes the session; the page's background polling doesn't.
- Signing out announces "logged out", closes the relay session, and forgets the decrypted profile.
- The agent enforces the timeout itself, so closing the browser tab also signs the user out.

**Presence.** "bob logged in / logged out / was logged out after 5 minutes idle" are **ordinary group messages**: encrypted with `K_e` and signed by the member (payload type `presence` in `client/crypto/message_crypto.py`). Each member computes the **online list** from them. The relay can't read them, so it doesn't learn who is online.

**Missed-epoch catch-up.** While a member is signed out, epochs can change (approvals, revocations, rotations), and that member wouldn't receive those keys. On the next sign-in, the key request includes the epochs the member has no key for. Alice delivers keys **only for epochs in which her signed registry lists that member, with the same public key, as active**. Epochs before the member joined, or in which they were revoked, are never delivered, so backward secrecy and revocation still hold (`AdminFlow._package_for`; tested in `test_accounts.py`).

**Alice's console** requires her password (salted scrypt hash stored in `admin_secret.json`) and has the same idle sign-out. Her agent keeps delivering keys even while she is signed out, so her signing key itself is not password-encrypted.

## 4. Flows (endpoints in brackets)

### Registration
1. The member signs up; keys are generated locally (`client/crypto/local_keys.py`).
2. The member gets a challenge [`POST /register/challenge`].
3. The member signs a registration request [`POST /register`]. The relay checks proof of possession and that the challenge is single-use (`services/registration_service.py`).
4. Alice lists requests [`GET /admin/registrations`] and approves them, which is an epoch transition.

### Epoch transition (approve, revoke, change level, change policy, rotate)
`client/admin_flow.py::transition` → `services/epoch_service.py`:
1. **Journal.** Alice saves the planned change locally, so a crash can resume it.
2. **Freeze** [`POST /admin/freeze`]. The relay stops accepting messages in epoch *e*.
3. **Stage** [`POST /admin/stage`]. The relay stores the signed state *B_{e+1}* (checked to point to *h_e*) plus any new credentials. Members may log into *e+1* already ("key-only" sessions) and receive *K_{e+1}*.
4. **Activate** [`POST /admin/activate`]. *e+1* becomes active. `services/revocation_service.py` closes old sessions and upgrades staged ones.

### Login (state machine: Disconnected → Challenged → Authenticated → KeyReady → ChatReady)
1. The member verifies the signed state chain [`GET /state`] and gets a challenge [`POST /auth/challenge`].
2. The member builds and signs the login context (`client/member_flow.py::_login_request`).
3. The relay runs the five checks and creates a session [`POST /auth/login`].
4. The member requests the key, listing any missed epochs [`POST /keys/request`]. Alice verifies the login and uploads the sealed package(s) [`GET /admin/key-requests`, `POST /admin/key-packages`]. The member opens them and acknowledges [`GET /keys/package`, `POST /keys/ack`].

### Messaging
1. **Sender.** Reserve the counter (saved to disk first) → encrypt → sign → save to the outbox → send [`POST /messages`].
2. **Relay.** Check the session epoch, header, sender, signature and counter; store in MongoDB (`services/messaging_service.py`).
3. **Recipients.** Get notified over WebSocket [`/ws`], fetch [`GET /messages`], verify the signature against the signed member list, decrypt, and check the counter is new.

## 5. The five login checks (`services/authentication_service.py`)

| # | Check | Stops |
|---|---|---|
| 1 | Login targets the current signed epoch (or the staged next one) | Old or replayed logins after an epoch change |
| 2 | Credential is signed by Alice and exactly matches the member list (key, level, serial, digest, active) | Outsiders, revoked members, old credentials |
| 3 | Member's signature over the whole login context | Impersonation, tampering with any field |
| 4 | Challenge exists, unused, not expired, bound to this account, operation and epoch | Replaying a recorded login |
| 5 | Operation and threshold t equal the signed policy, and the level on the credential is ≥ t | Downgrading the policy, insufficient level |

**Manual or automatic reconnect** (`AUTO_RECONNECT`, default `true`). With `false`, the agent does not log in again by itself after a key change or a lost session: `MemberFlow.tick` records `reconnect_needed` and the page shows a "New group key" banner with chat disabled until the member clicks Reconnect. Two cases stay automatic: the first login after signing in, and a retry after a challenge failed while the epoch was switching. Security is the same either way; only who starts the login changes.

**Reconnect** (`MemberFlow.relogin`, button on the member page): closes the relay session and runs the complete login again, with a fresh challenge, a fresh signature and all five checks. It skips nothing, so it can't let anyone in who would fail a normal login. Within the same epoch the member keeps `K_e` and its message counter; after an epoch change it waits for the new key from Alice.

## 6. The zero-knowledge proof (theory only, not implemented)

The design (§2.6–2.7) also defines an optional **proof-required** mode. In that mode the member attaches a zero-knowledge proof (a Poly-IOP with hiding KZG commitments on BLS12-381) of the statement *"I know l and D such that l = l_iss, l ∈ {1,2,3}, D = l − t, D ∈ {0,1,2}"*, which means l ≥ t. The relay and Alice would verify it as a 6th check.

This implementation uses **direct-policy** only. That is a deliberate scope choice:
- In this design the issued level is already visible in the credential (design §2.7.10), so the proof would add no privacy over direct-policy. Its role would be to demonstrate the proof component and measure its cost.
- Direct-policy gives the same authorization guarantee. The level can't be forged because it's inside Alice's signed credential, and check 2 requires an exact match with the signed member list (the "Claim a higher level" security test shows this).

**What would change to add it later:**
1. the member builds the proof inside `_login_request`;
2. the login context χ gains the proof statement (and a parameter id);
3. `check_login` gets a 6th check;
4. Alice verifies the proof in `_package_for`.

Nothing else in the protocol would change.

## 7. What MongoDB stores (`backend/app/database/`)

| Collection | Contents | Secret? |
|---|---|---|
| `epoch_states` | Alice-signed states | No (public) |
| `records` | Freeze and activation records | No |
| `group_status` | Active, staged and frozen pointers | No |
| `registrations` | Signed registration requests | No |
| `credentials` | Alice-signed credentials | No |
| `messages` | Encrypted, signed envelopes; unique index on (epoch, sender, counter) | Ciphertext only |
| `replay_state` | Highest accepted counter per (epoch, sender); rebuilt from `messages` at startup | No |

Challenges and sessions live in memory on purpose. A relay restart logs everyone out (design §2.11.3), and the apps log back in automatically.

## 8. Web UI and the local agents

```
 browser ──> web (Next.js) ──> agent-alice   ──┐
                           └─> agent-members ──┴──> relay (FastAPI) ──> MongoDB
```

- **agent-alice** (`agent/admin_agent.py`) runs `AdminFlow` every second: deliver pending epoch keys, read new messages for moderation, refresh pending registrations. Buttons in the admin page call it (approve, reject, revoke, reinstate, change level, rotate).
- **agent-members** (`agent/member_agent.py`) handles sign-up, sign-in and sign-out, and runs `MemberFlow.tick()` every second for each **signed-in** member: verify the state chain, log in again (fresh challenge + signature) when the epoch changes or a challenge fails, receive `K_e`, announce presence, send the outbox, fetch and decrypt messages.
- **web** (`web/`) is display-only: sign-in/sign-up (`app/page.tsx`), the member app (`app/me/page.tsx`) and Alice's console (`app/admin/page.tsx`). Its server-side route `app/api/[agent]/[...path]/route.ts` forwards browser requests to the agents and keeps the session token in an httpOnly cookie. It does no cryptography, and the agents are not exposed outside the Docker network.
- **Separation of secrets in Docker:** Alice's keys are in the `admin` volume (mounted only by agent-alice). Members' accounts are in MongoDB's `secure_group_accounts` database, which only agent-members uses; their keys there are encrypted with each member's password. The relay mounts neither. MongoDB holds only signed public data and ciphertext.
- **One limitation to state:** for a one-laptop demo a single members' agent hosts every member. The design intends one agent per person, on their own device, and the code supports that unchanged: run one members' agent per person.

## 9. Implementation choices to mention

- **Handles.** Credentials include a pseudonymous handle so the chat is readable. Alice signs it, so it can't be forged.
- **Challenge binding.** HTTP has no long-lived connection, so challenges are bound to (account, operation, epoch). The session object is a random token issued only after all five checks pass.
- **Error reasons.** The relay returns detailed rejection reasons, which helps the demo. A production system should return a generic error.
- **Account storage.** Members' accounts are in MongoDB: a salted scrypt hash and a password-encrypted vault (scrypt + AES-GCM). Whoever copies the database can try to guess passwords offline, but each guess costs one scrypt per user (per-user salt), and the keys stay unreadable without the right password. In the design each member keeps keys on their own device; storing them centrally is a convenience for this demo. Alice's signing key is in a file with owner-only permissions; it isn't password-encrypted because her agent must deliver keys while she is signed out.
- **Presence is best-effort.** If an agent crashes without signing out, that member shows as online until their next notice.
- **Transport.** Use TLS for anything beyond localhost (e.g. `uvicorn ... --ssl-certfile ... --ssl-keyfile ...`).
