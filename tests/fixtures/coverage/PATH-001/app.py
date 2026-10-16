from flask import Flask, request
import os
app = Flask(__name__)
BASE = '/srv/files'

@app.route('/download')
def download():
    return open(os.path.join(BASE, request.args['name'])).read()
