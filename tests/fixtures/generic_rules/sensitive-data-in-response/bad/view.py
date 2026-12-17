def show(user):
    return jsonify({"name": user.name, "api_key": user.api_key})
