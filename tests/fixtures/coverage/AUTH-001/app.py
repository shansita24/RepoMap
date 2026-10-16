from flask import Flask
from flask_login import login_required
app = Flask(__name__)

@app.route('/profile')
@login_required
def profile():
    return 'p'

@app.route('/orders')
@login_required
def orders():
    return 'o'

@app.route('/admin/delete_user')
def delete_user():
    return 'deleted'
