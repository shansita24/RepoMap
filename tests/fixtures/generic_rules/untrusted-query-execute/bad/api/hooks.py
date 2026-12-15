from flask import Flask, request

from store.db import fetch

app = Flask(__name__)


@app.post("/webhooks/billing")
def billing_hook():
    event = request.get_json()
    return {"rows": fetch("SELECT * FROM invoices WHERE ref = '" + event["ref"] + "'")}
