def create_account():
    body = request.get_json()
    account = Account.objects.create(**body)
    return account
