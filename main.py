"""Run with: uvicorn main:app   (needs STRIPE_API_KEY and STRIPE_WEBHOOK_SECRET)

To issue a key: python main.py <account id>
"""
import os
import sys

from app import create_app

app = create_app(os.environ.get("DB_PATH", "access.db"), os.environ["STRIPE_WEBHOOK_SECRET"])

if __name__ == "__main__":
    print(app.state.issue_key(sys.argv[1]))
