from Crypto.Cipher import AES
def decrypt(value, key, nonce, tag):
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(value, tag)
