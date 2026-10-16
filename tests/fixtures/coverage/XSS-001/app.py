from flask import Flask, request, render_template
app = Flask(__name__)

@app.route('/c')
def c():
    return render_template('c.html', comment=request.args['comment'])
