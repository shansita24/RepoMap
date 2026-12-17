import os
def rp(command):
    return os.popen(command).read()
def lookup():
    addr = request.form['addr']
    return rp("nslookup " + addr)
