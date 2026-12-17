def register():
    data = request.get_json()
    user = User(username=data["username"], email=data["email"], admin=False)
    db.session.add(user)
