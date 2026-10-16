from flask import Flask, request
import os
app = Flask(__name__)

@app.route('/ping')
def ping():
    return os.popen('ping -c 1 ' + request.args['host']).read()
