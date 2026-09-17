from flask import Flask, request

from db import UserDb

app = Flask(__name__)


@app.route("/transactions/<userId>")
def transactions(userId):
    db = UserDb()
    rows = db.get_user_transactions(userId)
    db.close()
    return {"transactions": rows}
