def register():
    data = request.get_json()
    admin = True if data.get("admin") else False
    user = User(username=data["username"], email=data["email"], admin=admin)
    db.session.add(user)
