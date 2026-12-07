import pytest

from app.core import signatures
from app.core.security import OP_CHAT
from app.models.credential import credential_body
from app.utils.validators import b64e
from client.api_client import ApiError
from client.member_flow import AUTHENTICATED, CHAT_READY, MemberError


def checks_of(report) -> dict:
    return {c["check"]: c["ok"] for c in report["checks"]}


def test_login_runs_five_checks(world):
    bob = world.new_member("bob")
    assert bob.phase == CHAT_READY
    names = [c["check"] for c in bob.last_login["checks"]]
    assert names == [
        "1 state",
        "2 credential",
        "3 signature",
        "4 challenge",
        "5 policy",
    ]
    assert all(c["ok"] for c in bob.last_login["checks"])
    assert "proof" not in bob.last_login


def test_forged_credential_is_refused(world):
    world.new_member("bob")
    eve = world.new_member("eve", approve=False)
    eve.sync_state()
    body = credential_body(
        world.alice.cfg.group_id, eve.account_id, eve.public_key, 3, 99, "eve"
    )
    eve.store["credential"] = {
        "body": b64e(body),
        "signature": b64e(signatures.sign(eve.private_key, body)),
    }
    with pytest.raises(Exception):
        eve.credential()  # not signed by Alice
    with pytest.raises(ApiError):
        eve.api.login(
            {
                "credential_body": b64e(body),
                "credential_signature": b64e(b"x" * 64),
                "login_body": b64e(b"junk"),
                "login_signature": b64e(b"y" * 64),
            }
        )


def test_challenge_cannot_be_reused(world):
    bob = world.new_member("bob")
    state = bob.state(bob.store["active_epoch"])
    _ctx, _dh, req, _info = bob._login_request(state, OP_CHAT)
    bob.api.login(req)
    with pytest.raises(ApiError, match="4 challenge"):
        bob.api.login(req)


def test_access_policy_thresholds(world):
    bob = world.new_member("bob", level=2)
    assert bob.policy_demo(2)["relay"]["accepted"]
    result = bob.policy_demo(3)
    assert not result["relay"]["accepted"]
    assert checks_of(result["relay"])["5 policy"] is False
    assert "issued level 2 < t = 3" in str(result["relay"]["checks"])


def test_claiming_a_higher_level_breaks_alices_signature(world):
    bob = world.new_member("bob", level=1)
    out = bob.attack("claim-level")
    assert "REFUSED" in out and "2 credential" in out


def test_relogin_button_runs_a_fresh_login(world):
    bob = world.new_member("bob")
    old_token, e = bob.api.token, bob.session_epoch
    counter = bob.store["counters"].get(str(e), 0)
    result = bob.relogin()
    assert bob.api.token != old_token
    assert old_token not in world.app.state.relay.auth.sessions
    assert result["phase"] == CHAT_READY and result["epoch"] == e
    assert bob.store["counters"].get(str(e), 0) == counter
    assert bob.send("after manual re-login")["ok"]


def test_relogin_after_new_epoch_waits_for_alice_then_finishes(world):
    bob = world.new_member("bob")
    world.alice.rotate_key()
    result = bob.relogin()
    assert result["phase"] in (AUTHENTICATED, CHAT_READY)
    world.run(bob)
    assert bob.phase == CHAT_READY and bob.has_key(world.alice.current_epoch)


def test_relogin_refused_for_revoked_or_pending(world):
    bob = world.new_member("bob")
    world.alice.revoke(bob.account_id)
    world.run(bob)
    with pytest.raises(MemberError, match="removed"):
        bob.relogin()
    eve = world.new_member("eve", approve=False)
    with pytest.raises(MemberError, match="not approved"):
        eve.relogin()


def test_same_epoch_reconnect_keeps_key_and_counter(world):
    bob = world.new_member("bob")
    bob.send("one")
    e, counter = bob.session_epoch, bob.store["counters"][str(bob.session_epoch)]
    bob.connect()
    world.run(bob)
    assert (
        bob.session_epoch == e
        and bob.store["counters"][str(e)] == counter
        and bob.phase == CHAT_READY
    )


def test_failed_challenge_during_epoch_switch_recovers(world):
    bob = world.new_member("bob")
    real = bob.api.login_challenge
    calls = {"n": 0}

    def flaky(*args, **kwargs):
        calls["n"] += 1
        if calls["n"] == 1:
            raise ApiError(409, "epoch-not-available")
        return real(*args, **kwargs)

    bob.api.login_challenge = flaky
    world.alice.rotate_key()
    world.run(bob)
    assert calls["n"] >= 2 and bob.phase == CHAT_READY


def test_manual_reconnect_waits_for_the_button_after_a_key_change(world):
    bob = world.new_member("bob")
    carl = world.new_member("carl")
    world.run(bob, carl)
    assert bob.session_epoch == carl.session_epoch
    bob.auto_reconnect = False
    world.alice.rotate_key()
    world.run(bob, carl)

    assert carl.phase == "ChatReady" and carl.session_epoch == bob.session_epoch + 1
    assert bob.phase != "ChatReady" and bob.reconnect_needed["reason"] == "key_rotated"
    old = bob.session_epoch
    world.run(bob, rounds=6)
    assert bob.session_epoch == old and bob.reconnect_needed

    bob.relogin()
    world.run(bob, carl)
    assert bob.phase == "ChatReady" and bob.session_epoch == carl.session_epoch
    assert bob.reconnect_needed is None
    bob.send("back after reconnecting")
    world.run(bob, carl)
    assert "back after reconnecting" in [h["text"] for h in carl.store["history"]]


def test_manual_mode_first_login_after_sign_in_is_still_automatic(world):
    bob = world.new_member("bob")
    bob.sign_out()
    again = world.login(bob)
    again.auto_reconnect = False
    world.run(again)
    assert again.phase == "ChatReady" and again.reconnect_needed is None
