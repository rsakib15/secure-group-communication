"""End-to-end encrypted messaging (design §2.9)."""

from client.member_flow import CHAT_READY, MemberFlow

from .conftest import texts


def test_bob_and_carl_chat_and_relay_sees_only_ciphertext(world):
    bob = world.new_member("bob", level=2)
    carl = world.new_member("carl")
    world.run(bob, carl)
    assert bob.send("hello carl")["ok"] and carl.send("hi bob")["ok"]
    world.run(bob, carl)
    assert "hello carl" in texts(carl) and "hi bob" in texts(bob)
    stored = b"".join(
        _all_values(doc)
        for coll in world.db.list_collection_names()
        for doc in world.db[coll].find()
    )
    assert b"hello carl" not in stored and b"hi bob" not in stored
    for e in world.alice.secret["epochs"].values():
        key = bytes.fromhex(e["epoch_key"])
        assert key not in stored and key.hex().encode() not in stored


def _all_values(v) -> bytes:
    if isinstance(v, dict):
        return b"".join(_all_values(x) for x in v.values())
    if isinstance(v, (list, tuple)):
        return b"".join(_all_values(x) for x in v)
    if isinstance(v, bytes):
        return v
    return str(v).encode()


def test_relay_refuses_tamper_impersonation_and_old_keys(world):
    bob = world.new_member("bob")
    carl = world.new_member("carl")
    world.run(bob, carl)
    bob.send("first")
    world.run(bob, carl)
    assert "bad-signature" in bob.attack("tamper")
    assert "sender-does-not-match-session" in bob.attack("impersonate")
    assert "duplicate=True" in bob.attack("replay")
    world.run(bob, carl)
    assert texts(carl).count("first") == 1
    world.alice.rotate_key()
    world.run(bob, carl)
    assert "REFUSED" in bob.attack("old-key")


def test_newcomer_cannot_read_older_messages(world):
    bob = world.new_member("bob")
    bob.send("before dave joined")
    world.run(bob)
    dave = world.new_member("dave")
    world.run(bob, dave)
    bob.send("welcome dave")
    world.run(bob, dave)
    assert "welcome dave" in texts(dave) and "before dave joined" not in texts(dave)
    assert any(h["kind"] == "nokey" for h in dave.store["history"])


def test_profile_survives_restart(world):
    bob = world.new_member("bob")
    bob.send("x")
    world.run(bob)
    again = world.login(bob)
    world.run(again)
    assert again.phase == CHAT_READY
    e = str(again.session_epoch)
    assert again.store["counters"][e] == bob.store["counters"][e] + 1
    assert again.send("after restart")["ok"]
