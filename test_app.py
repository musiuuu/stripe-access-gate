import hashlib
import hmac
import json
import sqlite3
import time

import pytest
import stripe
from fastapi.testclient import TestClient

from app import create_app

SECRET = "whsec_test"


class World:
    """The app, plus a stand-in for Stripe that holds the real subscription status."""

    def __init__(self, path):
        self.path = str(path / "test.db")
        self.stripe_status = "active"
        self.stripe_down = False
        self.fetches = 0
        app = create_app(self.path, SECRET, self.fetch)
        self.http = TestClient(app)
        self.key = app.state.issue_key("acct_1")

    def fetch(self, subscription):
        assert subscription == "sub_1"
        self.fetches += 1
        if self.stripe_down:
            raise stripe.APIConnectionError("down")
        return self.stripe_status

    def access(self, key=None):
        headers = {"Authorization": f"Bearer {key or self.key}"}
        return self.http.get("/v1/check", headers=headers).status_code

    def send(self, type_, event_id, secret=SECRET, age=0, **obj):
        obj = {"customer": "cus_1", **obj}
        body = json.dumps({"id": event_id, "type": type_, "data": {"object": obj}})
        stamp = int(time.time()) - age
        sig = hmac.new(secret.encode(), f"{stamp}.{body}".encode(), hashlib.sha256)
        return self.http.post(
            "/webhooks/stripe",
            content=body,
            headers={"Stripe-Signature": f"t={stamp},v1={sig.hexdigest()}"},
        )

    def subscribe(self):
        return self.send(
            "checkout.session.completed",
            "evt_checkout",
            subscription="sub_1",
            client_reference_id="acct_1",
        )


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)


def test_no_access_before_paying(world):
    assert world.access() == 403


def test_unknown_key_is_401_not_403(world):
    world.subscribe()
    assert world.access("sk_demo_wrong") == 401
    assert world.http.get("/v1/check").status_code == 401


def test_checkout_opens_access(world):
    assert world.subscribe().json()["status"] == "active"
    assert world.access() == 200


@pytest.mark.parametrize(
    "event,status",
    [
        ("customer.subscription.deleted", "canceled"),
        ("invoice.payment_failed", "past_due"),
        ("customer.subscription.updated", "unpaid"),
        ("customer.subscription.paused", "paused"),
    ],
)
def test_access_closes(world, event, status):
    world.subscribe()
    world.stripe_status = status
    world.send(event, "evt_2")
    assert world.access() == 403


def test_paying_again_restores_access(world):
    world.subscribe()
    world.stripe_status = "past_due"
    world.send("invoice.payment_failed", "evt_2")
    world.stripe_status = "active"
    world.send("invoice.paid", "evt_3")
    assert world.access() == 200


def test_late_paid_event_does_not_reopen_a_cancelled_account(world):
    world.subscribe()
    world.stripe_status = "canceled"
    world.send("customer.subscription.deleted", "evt_3")
    world.send("invoice.paid", "evt_2")  # older event, delivered last
    assert world.access() == 403


def test_subscription_event_before_checkout_event(world):
    early = world.send("customer.subscription.created", "evt_0")
    assert early.status_code == 200
    world.subscribe()
    assert world.access() == 200


def test_same_event_twice_is_handled_once(world):
    world.subscribe()
    assert world.subscribe().json() == {"result": "duplicate"}
    assert world.fetches == 1


def test_forged_and_old_signatures_are_rejected(world):
    world.subscribe()
    world.stripe_status = "canceled"
    kind = "customer.subscription.deleted"
    assert world.send(kind, "evt_2", secret="whsec_wrong").status_code == 400
    assert world.send(kind, "evt_2", age=3600).status_code == 400
    assert world.http.post("/webhooks/stripe", content="{}").status_code == 400
    assert world.access() == 200


def test_event_is_retried_when_stripe_is_down(world):
    world.subscribe()
    world.stripe_status = "canceled"
    world.stripe_down = True
    kind = "customer.subscription.deleted"
    assert world.send(kind, "evt_2").status_code == 503
    world.stripe_down = False
    assert world.send(kind, "evt_2").status_code == 200
    assert world.access() == 403


def test_other_customers_are_untouched(world):
    world.subscribe()
    world.stripe_status = "canceled"
    world.send("customer.subscription.deleted", "evt_2", customer="cus_other")
    assert world.access() == 200


def test_only_the_hash_of_a_key_is_stored(world):
    dump = "\n".join(sqlite3.connect(world.path).iterdump())
    assert world.key not in dump
    assert hashlib.sha256(world.key.encode()).hexdigest() in dump
