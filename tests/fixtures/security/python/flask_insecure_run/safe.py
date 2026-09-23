from flask import Flask

app2 = Flask(__name__)
app2.run(host="127.0.0.1", port=5000, debug=False)
