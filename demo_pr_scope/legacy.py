import re
import subprocess

from flask import request

_JOB = re.compile(r"^[a-z0-9_-]{1,40}$")


def run_job(request):
    job = request.args.get("job", "")
    if not _JOB.match(job):
        return "invalid job", 400
    subprocess.run(["runjob", job], check=False)
    return "started"
