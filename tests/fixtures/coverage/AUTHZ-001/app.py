from flask import Flask, jsonify
from flask_login import login_required
from models import Order
app = Flask(__name__)

@app.route('/orders/<int:order_id>')
@login_required
def get_order(order_id):
    order = Order.query.get(order_id)
    return jsonify(order.to_dict())
