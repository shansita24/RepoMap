def login_user():
    user = User.query.filter_by(username=name).first()
    if user and password != user.password:
        return Response("Password is not correct for the given username.", 401)
    elif not user:
        return Response("Username does not exist", 401)
    return Response("ok", 200)
