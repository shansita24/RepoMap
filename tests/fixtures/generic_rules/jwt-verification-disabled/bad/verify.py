import jwt
def check(token):
    return jwt.decode(token, verify=False)
