# Secure Group Communication

This is our class project: a private group chat where people use pseudonyms instead of real names, and the server never gets to read the messages. Alice, the admin, decides who joins. Each time someone joins or leaves, the group switches to a brand-new key, so people who left can't read what comes next.

The project follows the design in *main.pdf*. We implemented the direct-policy login; the zero-knowledge proof part is discussed in the report only.

## How it works

1. **Sign up.** Pick a private username, a display name others will see, and a password. Your keys are created on your side and locked with your password. Then you wait for Alice.
2. **Get approved.** Alice approves you, and the group moves to a new key.
3. **Log in.** Your agent proves who you are with a one-time challenge, and Alice sends you the new key. Only your login can open it.
4. **Chat.** Every message is encrypted and signed before it leaves you. The server only ever stores scrambled text.
5. **Leave.** Signing out (or 5 minutes of inactivity) tells the group you left. If Alice removes you, you never get the next key, but she can let you back in later.

## Running it

You need Docker.

```bash
cp .env.example .env          # set ADMIN_PASSWORD here
docker compose up -d --build
```

Then open **<http://localhost:3000>** to sign up, and **<http://localhost:3000/admin>** for Alice's console.

To stop it, run `docker compose down`. To wipe everything and start fresh, run `docker compose down -v`.

## What's inside

```
backend/app/   the server (FastAPI + MongoDB)
client/        the cryptography and protocol logic
agent/         runs the protocol for Alice and the members
web/           the website (Next.js)
```

## Good to know

- Alice can read all messages, so this gives you pseudonymity, not full anonymity.
- The server can see who sends messages and when, just not what they say.
- It's set up to run on one laptop. Add TLS before using it anywhere else.
