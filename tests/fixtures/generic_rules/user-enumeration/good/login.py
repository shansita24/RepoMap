def login_user():
    user = User.query.filter_by(username=name).first()
    if (user and password != user.password) or (not user):
        return Response("Invalid username or password", 401)
    return Response("ok", 200)
