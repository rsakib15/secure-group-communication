import pytest

from app.core import signatures
from app.models.user import RegistrationRequest
from app.utils.validators import b64e
from client.api_client import ApiError
from client.member_flow import CHAT_READY


def test_register_and_approve(world):
    bob = world.new_member("bob", level=2, approve=False)
    pending = world.alice.pending_registrations()
    assert [p["handle"] for p in pending] == ["bob"]
    assert bob.check_registration() == "pending"
    epoch = world.alice.approve([(bob.account_id, 2)])
    world.run(bob)
    assert epoch == 2 and bob.phase == CHAT_READY and bob.credential().level == 2


def test_registration_needs_proof_of_possession(world):
    api = world.client()
    _, pk = signatures.generate_keypair()
    other_sk, _ = signatures.generate_keypair()
    ch = bytes.fromhex(api.registration_challenge())
    body = RegistrationRequest(
        world.alice.cfg.group_id, b"\x01" * 32, pk, "mallory", "", ch
    ).body()
    with pytest.raises(ApiError, match="proof of possession"):
        api.register(b64e(body), b64e(signatures.sign(other_sk, body)))


def test_registration_challenge_is_single_use(world):
    api = world.client()
    sk, pk = signatures.generate_keypair()
    ch = bytes.fromhex(api.registration_challenge())
    body = RegistrationRequest(
        world.alice.cfg.group_id, b"\x02" * 32, pk, "u1", "", ch
    ).body()
    api.register(b64e(body), b64e(signatures.sign(sk, body)))
    body2 = RegistrationRequest(
        world.alice.cfg.group_id, b"\x03" * 32, pk, "u2", "", ch
    ).body()
    with pytest.raises(ApiError, match="challenge"):
        api.register(b64e(body2), b64e(signatures.sign(sk, body2)))


def test_rejected_user_never_gets_in(world):
    eve = world.new_member("eve", approve=False)
    world.alice.reject(eve.account_id)
    world.run(eve)
    assert eve.store["status"] == "rejected" and eve.phase != CHAT_READY
