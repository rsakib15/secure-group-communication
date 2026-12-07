import os

import pytest
from fastapi.testclient import TestClient

import agent.member_agent as member_agent
from agent.member_agent import create_member_agent, username_visible_in
from client.crypto.account_db import connect_accounts


@pytest.mark.parametrize(
    "username, display, leaks",
    [
        ("bob", "bob", True),
        ("Bob_Smith", "bob smith", True),
        ("bob123", "Bob", True),
        ("night_owl", "Night Owl 7", True),
        ("k7x_river", "Bob", False),
        ("ab", "Abby", False),
    ],
)
def test_display_name_must_not_reveal_username(username, display, leaks):
    assert username_visible_in(username, display) is leaks


def test_signup_keeps_username_private(world, monkeypatch):
    monkeypatch.setattr(member_agent, "ApiClient", lambda url: world.client())
    data = world.tmp
    accounts = connect_accounts("mongomock://")
    app = TestClient(create_member_agent(data, "http://testserver", accounts=accounts))
    pw = "correct horse battery"

    r = app.post(
        "/auth/signup", json={"username": "bob", "display_name": "Bob", "password": pw}
    )
    assert r.status_code == 400 and "reveal" in r.json()["detail"]

    r = app.post(
        "/auth/signup",
        json={"username": "k7x_river", "display_name": "Bob", "password": pw},
    )
    assert r.status_code == 200, r.text
    r = app.post(
        "/auth/signup",
        json={"username": "other_one", "display_name": "bob", "password": pw},
    )
    assert r.status_code == 409 and "display name" in r.json()["detail"]

    raw = world.alice.api.pending_registrations()
    pending = world.alice.pending_registrations()
    assert [p["handle"] for p in pending] == ["Bob"]
    assert "k7x" not in str(raw).lower()
    docs = list(accounts.find())
    assert (
        len(docs) == 1 and "k7x" not in str(docs[0]).lower() and pw not in str(docs[0])
    )
    doc = docs[0]
    assert doc["display_name"] == "Bob" and set(doc["password"]) == {
        "salt",
        "hash",
        "n",
        "r",
        "p",
    }
    assert "private_key" not in doc and "vault" in doc
    assert not os.path.exists(os.path.join(data, "profiles"))

    tok = app.post(
        "/auth/login", json={"username": "K7X_River", "password": pw}
    ).json()["token"]
    me = app.get("/me", headers={"Authorization": f"Bearer {tok}"}).json()
    assert me["handle"] == "Bob" and me["username"] == "k7x_river"
    assert (
        app.post("/auth/login", json={"username": "Bob", "password": pw}).status_code
        == 401
    )


def test_signed_in_member_keeps_working_from_the_database(world, monkeypatch):
    monkeypatch.setattr(member_agent, "ApiClient", lambda url: world.client())
    accounts = connect_accounts("mongomock://")
    app = TestClient(
        create_member_agent(world.tmp, "http://testserver", accounts=accounts)
    )
    tok = app.post(
        "/auth/signup",
        json={
            "username": "q2_lake",
            "display_name": "Carl",
            "password": "correct horse battery",
        },
    ).json()["token"]
    before = accounts.find_one()["vault"]["ct"]
    world.alice.approve(
        [
            (
                bytes.fromhex(
                    app.get("/me", headers={"Authorization": f"Bearer {tok}"}).json()[
                        "account_id"
                    ]
                ),
                1,
            )
        ]
    )
    import time

    for _ in range(40):
        world.alice.serve_key_requests()
        me = app.get("/me", headers={"Authorization": f"Bearer {tok}"}).json()
        if me["phase"] == "ChatReady":
            break
        time.sleep(0.25)
    assert me["phase"] == "ChatReady"
    assert (
        app.post(
            "/me/messages",
            json={"text": "hi"},
            headers={"Authorization": f"Bearer {tok}"},
        ).status_code
        == 200
    )
    assert accounts.find_one()["vault"]["ct"] != before  # state saved to the database
