import os
import subprocess
def health():
    _ = request.args.get('x')
    subprocess.run(["uptime"], shell=False)
    return os.system("uptime")
