from flask import Flask, request, abort
import requests
app = Flask(__name__)
UPSTREAM = 'https://api.internal.example/v1/status'

@app.route('/status')
def status():
    return requests.get(UPSTREAM, timeout=5).text
