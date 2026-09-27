from flask import Flask, render_template, request

app = Flask(__name__)


def generate_response(user_input):
    response = "echo: " + user_input
    return response, 1.0


@app.route("/ask", methods=["POST"])
def ask():
    user_input = request.form["message"]
    response, elapsed = generate_response(user_input)
    flag_message = ""
    return render_template("index.html", response_text=response + flag_message,
                           user_input=user_input)
