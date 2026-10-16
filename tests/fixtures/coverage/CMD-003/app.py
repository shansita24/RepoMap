import subprocess
import ipaddress

def ping(host):
    ipaddress.ip_address(host)
    return subprocess.run(['ping', '-c', '1', host], capture_output=True, shell=False).stdout
