from flask import Flask, jsonify, abort
from flask_login import login_required, current_user
from models import Order
app = Flask(__name__)

@app.route('/orders/<int:order_id>')
@login_required
def get_order(order_id):
    order = Order.query.get(order_id)
    if order.user_id != current_user.id:
        abort(403)
    return jsonify(order.to_dict())
