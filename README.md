# stripe-access-gate

A small FastAPI example: API keys that stop working when the Stripe subscription behind them is cancelled or a payment fails, and start working again when the customer pays.

| Request | Answer |
|---|---|
| Valid key, paid subscription | 200 |
| Valid key, subscription cancelled, unpaid or past due | 403 |
| Unknown or missing key | 401 |

## How it works

1. The customer pays through Stripe Checkout. Create the session with `client_reference_id` set to your account id, so the webhook knows whose keys to open.
2. Stripe calls `POST /webhooks/stripe` when a subscription or invoice changes. The signature is checked against the raw body, and anything forged or older than five minutes is refused.
3. The app then asks Stripe for the subscription's current status and stores it. `GET /v1/check` reads that status on every request.

Four choices worth knowing about:

- **The status comes from Stripe, not from the event.** Stripe doesn't promise to deliver events in order. If "invoice paid" arrives after "subscription deleted", trusting the event would reopen a cancelled account.
- **Each event is handled once.** Stripe can send the same event twice.
- **If Stripe can't be reached, the webhook returns 503** and the event isn't marked as done, so Stripe sends it again.
- **Only the SHA-256 hash of a key is stored.** The key itself is shown once.

A failed payment closes access at once. If you'd rather allow a few days' grace, add `past_due` to `PAID` in `app.py` and let Stripe's retry settings decide when the subscription ends.

## Run it

```
pip install -r requirements-dev.txt
python -m pytest
```

With a Stripe test account, set `STRIPE_API_KEY` and `STRIPE_WEBHOOK_SECRET`, then:

```
python main.py acct_1        # prints a new API key
uvicorn main:app
stripe listen --forward-to localhost:8000/webhooks/stripe
```

## What is and isn't tested

The 15 tests cover opening, closing and restoring access, late and repeated events, forged and old signatures, and Stripe being down. They sign events the way Stripe does and use a stand-in for Stripe's API.

It hasn't been connected to a real Stripe account yet, and it isn't in use by a client. It uses SQLite and one process. With several processes, replace the in-process lock with a database row lock.

Built with Claude Code.
