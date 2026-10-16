from flask import Flask, request
import sqlite3
app = Flask(__name__)

@app.route('/user')
def user():
    name = request.args['name']
    cur = sqlite3.connect('x.db').cursor()
    cur.execute("SELECT * FROM users WHERE name = '%s'" % name)
    return str(cur.fetchall())
