import subprocess

from flask import request


def run_job(request):
    job = request.args.get("job")
    subprocess.run("runjob " + job, shell=True)
