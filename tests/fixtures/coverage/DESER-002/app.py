from flask import Flask, request
import json
app = Flask(__name__)

@app.route('/load', methods=['POST'])
def load():
    return str(json.loads(request.data))
