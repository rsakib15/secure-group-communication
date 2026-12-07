import pytest

from client.member_flow import CHAT_READY, MemberError


def test_revoked_member_gets_no_new_key_and_cannot_send(world):
    bob = world.new_member("bob")
    jane = world.new_member("jane")
    world.run(bob, jane)
    jane.send("spam")
    world.run(bob, jane)
    msg = next(m for m in world.alice.read_messages() if m["handle"] == "jane")
    old_epoch = world.alice.current_epoch
    new_epoch = world.alice.revoke(msg["sender"])
    world.run(bob, jane)
    assert new_epoch == old_epoch + 1
    assert bob.phase == CHAT_READY and bob.has_key(new_epoch)
    assert not jane.has_key(new_epoch) and jane.store["status"] == "revoked"
    assert bob.send("jane is gone")["ok"]
    with pytest.raises(MemberError, match="revoked"):
        jane.connect()


def test_reinstated_member_rejoins_but_cannot_read_the_gap(world):
    bob = world.new_member("bob")
    jane = world.new_member("jane", level=2)
    world.run(bob, jane)
    revoked_epoch = world.alice.revoke(jane.account_id)
    world.run(bob, jane)
    bob.send("said while jane was out")
    world.run(bob, jane)
    assert jane.store["status"] == "revoked"

    back_epoch = world.alice.reinstate(jane.account_id, level=1)
    world.run(bob, jane)
    assert jane.store["status"] == "approved" and jane.phase == CHAT_READY
    assert jane.session_epoch == back_epoch and jane.has_key(back_epoch)
    assert not jane.has_key(revoked_epoch)
    assert jane.credential().level == 1 and jane.credential().serial > 2
    texts = [h["text"] for h in jane.store["history"]]
    assert "said while jane was out" not in texts
    assert any(
        h["kind"] == "nokey" and h["epoch"] == revoked_epoch
        for h in jane.store["history"]
    )
    assert jane.send("I'm back")["ok"]
    world.run(bob, jane)
    assert "I'm back" in [h["text"] for h in bob.store["history"]]


def test_only_revoked_members_can_be_reinstated(world):
    bob = world.new_member("bob")
    with pytest.raises(Exception, match="only a revoked member"):
        world.alice.reinstate(bob.account_id)


def test_old_sessions_closed_on_activation(world):
    bob = world.new_member("bob")
    old_token = bob.api.token
    world.alice.rotate_key()
    assert old_token not in world.app.state.relay.auth.sessions
    world.run(bob)
    assert bob.phase == CHAT_READY and bob.api.token != old_token


def test_level_change_reissues_credential(world):
    bob = world.new_member("bob", level=1)
    assert not bob.policy_demo(3)["relay"]["accepted"]
    world.alice.change_level(bob.account_id, 3)
    world.run(bob)
    assert bob.credential().level == 3 and bob.policy_demo(3)["relay"]["accepted"]


def test_state_chain_is_hash_linked(world):
    bob = world.new_member("bob")
    world.alice.rotate_key()
    world.run(bob)
    states = [bob.state(e) for e in range(1, bob.store["highest"]["epoch"] + 1)]
    for prev, cur in zip(states, states[1:]):
        assert cur.prev_hash == prev.hash
