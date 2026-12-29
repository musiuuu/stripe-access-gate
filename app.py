"""API access that follows a Stripe subscription.

A valid key with a paid subscription gets 200. A valid key whose subscription
was cancelled, or whose payment failed, gets 403. An unknown key gets 401.
"""
import hashlib
import json
import os
import secrets
import sqlite3
import threading
from contextlib import closing
from typing import Callable

import stripe
from fastapi import Depends, FastAPI, Header, HTTPException, Request

PAID = {"active", "trialing"}
# Any of these can change what a customer has paid for.
WATCHED = {
    "checkout.session.completed",
    "customer.subscription.created",
    "customer.subscription.updated",
    "customer.subscription.deleted",
    "customer.subscription.paused",
    "customer.subscription.resumed",
    "invoice.paid",
    "invoice.payment_failed",
}
SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts (
    id TEXT PRIMARY KEY,
    customer TEXT UNIQUE,
    subscription TEXT,
    status TEXT NOT NULL DEFAULT 'none'
);
CREATE TABLE IF NOT EXISTS api_keys (
    sha256 TEXT PRIMARY KEY,
    account TEXT NOT NULL REFERENCES accounts(id)
);
CREATE TABLE IF NOT EXISTS stripe_events (id TEXT PRIMARY KEY);
"""


def digest(key: str) -> str:
    return hashlib.sha256(key.encode()).hexdigest()


def status_from_stripe(subscription: str) -> str:
    return stripe.Subscription.retrieve(
        subscription, api_key=os.environ["STRIPE_API_KEY"]
    ).status


async def raw_body(request: Request) -> bytes:
    # The signature covers the exact bytes, so they are read before any parsing.
    return await request.body()


def create_app(
    db_path: str,
    webhook_secret: str,
    fetch_status: Callable[[str], str] = status_from_stripe,
) -> FastAPI:
    app = FastAPI(title="stripe-access-gate")
    lock = threading.Lock()

    def connect() -> sqlite3.Connection:
        return sqlite3.connect(db_path)

    with closing(connect()) as db, db:
        db.executescript(SCHEMA)

    def issue_key(account: str) -> str:
        """Create a key. It is returned once; only its hash is stored."""
        key = "sk_demo_" + secrets.token_urlsafe(32)
        with closing(connect()) as db, db:
            db.execute("INSERT OR IGNORE INTO accounts (id) VALUES (?)", (account,))
            db.execute("INSERT INTO api_keys VALUES (?, ?)", (digest(key), account))
        return key

    app.state.issue_key = issue_key

    def paid_account(authorization: str = Header(default="")) -> str:
        scheme, _, key = authorization.partition(" ")
        with closing(connect()) as db:
            row = db.execute(
                "SELECT a.id, a.status FROM api_keys k JOIN accounts a ON a.id = k.account"
                " WHERE k.sha256 = ?",
                (digest(key.strip()),),
            ).fetchone()
        if scheme.lower() != "bearer" or row is None:
            raise HTTPException(401, "Unknown API key")
        if row[1] not in PAID:
            raise HTTPException(403, f"No active subscription (status: {row[1]})")
        return row[0]

    @app.get("/v1/check")
    def check(account: str = Depends(paid_account)) -> dict:
        return {"account": account, "access": True}

    @app.post("/webhooks/stripe")
    def webhook(
        body: bytes = Depends(raw_body), stripe_signature: str = Header(default="")
    ) -> dict:
        try:
            stripe.WebhookSignature.verify_header(
                body.decode(), stripe_signature, webhook_secret, tolerance=300
            )
            event = json.loads(body)
        except (stripe.SignatureVerificationError, ValueError):
            raise HTTPException(400, "Invalid signature or body")

        if event["type"] not in WATCHED:
            return {"result": "ignored"}
        obj = event["data"]["object"]

        # One event at a time, so an older answer from Stripe can't overwrite a newer one.
        with lock, closing(connect()) as db, db:
            if db.execute(
                "SELECT 1 FROM stripe_events WHERE id = ?", (event["id"],)
            ).fetchone():
                return {"result": "duplicate"}

            if event["type"] == "checkout.session.completed" and obj.get("subscription"):
                db.execute(
                    "UPDATE accounts SET customer = ?, subscription = ? WHERE id = ?",
                    (obj["customer"], obj["subscription"], obj["client_reference_id"]),
                )
            row = db.execute(
                "SELECT id, subscription FROM accounts WHERE customer = ?",
                (obj.get("customer"),),
            ).fetchone()
            if row is None:
                # Not linked yet. The checkout event links it and reads the status then.
                return {"result": "unknown customer"}

            # The event only says that something changed. Stripe doesn't promise to deliver
            # events in order, so the status is read from Stripe, never from the event.
            try:
                status = fetch_status(row[1])
            except stripe.StripeError:
                db.rollback()
                raise HTTPException(503, "Stripe unavailable, please retry")
            db.execute("UPDATE accounts SET status = ? WHERE id = ?", (status, row[0]))
            db.execute("INSERT INTO stripe_events VALUES (?)", (event["id"],))
        return {"result": "updated", "status": status}

    return app
