import json
import os

import pytest

from client.crypto.key_storage import VaultError, hash_password, verify_password
from client.member_flow import CHAT_READY, MemberFlow, create_profile

from .conftest import PASSWORD


def texts(m):
    return [h["text"] for h in m.store["history"]]


# ------------------------------------------------------------------ passwords
def test_password_hash_is_salted_and_verifiable():
    a, b = hash_password("same password"), hash_password("same password")
    assert a["salt"] != b["salt"] and a["hash"] != b["hash"]       # salt -> different hashes
    assert verify_password("same password", a) and not verify_password("other password", a)
    assert "same password" not in json.dumps(a)


def test_profile_file_is_encrypted_with_the_password(world):
    bob = world.new_member("bob")
    raw = open(bob.store.path).read()
    assert bob.store["private_key"] not in raw                     # private key only inside the vault
    assert bob.store["handle"] in raw                              # public header stays readable
    data = json.loads(raw)
    assert data["password"]["salt"] != data["vault_salt"]          # two independent salts
    with pytest.raises(VaultError, match="wrong password"):
        MemberFlow(bob.store.path, "not the password", api=world.client())
    assert world.login(bob).store["private_key"] == bob.store["private_key"]


def test_short_password_and_duplicate_username_refused(world):
    path = os.path.join(world.tmp, "x.json")
    with pytest.raises(VaultError):
        create_profile(path, world.deploy, "http://testserver", "x", "short")
    world.new_member("bob", approve=False)
    with pytest.raises(Exception, match="taken"):
        create_profile(os.path.join(world.tmp, "bob.json"), world.deploy, "http://testserver", "bob", PASSWORD)


def test_admin_web_password(world):
    assert world.alice.check_web_password("admin-password-1")
    assert not world.alice.check_web_password("admin-password-2")


# ------------------------------------------------------------------ presence
def test_login_and_logout_are_announced_to_the_group(world):
    bob = world.new_member("bob")
    carl = world.new_member("carl")
    world.run(bob, carl)
    carl.sign_out("logout")
    world.run(bob)
    assert "carl logged out" in texts(bob)
    assert bob.online_members()[carl.account_id.hex()]["online"] is False
    carl2 = world.login(carl)
    world.run(bob, carl2)
    assert texts(bob)[-1] == "carl logged in"
    assert bob.online_members()[carl.account_id.hex()]["online"] is True
    bob.sign_out("idle")
    world.run(carl2)
    assert "bob was logged out after 5 minutes idle" in texts(carl2)
    # the relay only stores ciphertext: it cannot tell a presence notice from a chat message
    stored = repr(list(world.db.messages.find()))
    assert "presence" not in stored and "logged" not in stored


def test_sign_out_closes_the_relay_session(world):
    bob = world.new_member("bob")
    token = bob.api.token
    bob.sign_out()
    assert token not in world.app.state.relay.auth.sessions and bob.api.token is None


# ------------------------------------------------------------------ catch-up after being logged out
def test_logged_out_member_gets_missed_epoch_keys_on_next_login(world):
    bob = world.new_member("bob")
    carl = world.new_member("carl")
    world.run(bob, carl)
    bob.sign_out()
    missed = world.alice.rotate_key()                  # epoch change while bob is logged out
    world.run(carl)
    carl.send("sent while bob was logged out")
    world.run(carl)
    world.alice.rotate_key()                           # and another one
    world.run(carl)
    bob2 = world.login(bob)
    world.run(bob2, carl)
    assert bob2.phase == CHAT_READY and bob2.has_key(missed)
    assert "sent while bob was logged out" in texts(bob2)
    assert any("missed while logged out" in e for e in bob2.events)


def test_catch_up_never_includes_epochs_while_revoked(world):
    bob = world.new_member("bob")
    jane = world.new_member("jane")
    world.run(bob, jane)
    jane.sign_out()
    revoked_epoch = world.alice.revoke(jane.account_id)
    world.run(bob)
    bob.send("jane must not read this")
    world.run(bob)
    world.alice.reinstate(jane.account_id)
    jane2 = world.login(jane)
    world.run(jane2, bob)
    assert jane2.phase == CHAT_READY and not jane2.has_key(revoked_epoch)
    assert "jane must not read this" not in texts(jane2)
