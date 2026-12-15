from flask import Flask, request

from db import UserDb

app = Flask(__name__)


@app.route("/notes/<customerId>")
def notes(customerId):
    db = UserDb()
    rows = db.notes_for_customer(customerId)
    db.close()
    return {"notes": rows}
