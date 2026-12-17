import jwt
ALLOWED_ALGORITHMS = ["RS256", "HS256"]
def check(token, key):
    return jwt.decode(token, key, algorithms=ALLOWED_ALGORITHMS)
