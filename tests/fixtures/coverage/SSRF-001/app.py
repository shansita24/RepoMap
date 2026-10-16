from flask import Flask, request
import requests
app = Flask(__name__)

@app.route('/fetch')
def fetch():
    return requests.get(request.args['url']).text
