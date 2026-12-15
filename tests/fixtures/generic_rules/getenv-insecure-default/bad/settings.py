import os

DEBUG = os.getenv("APP_DEBUG", "true") == "true"
VERIFY_TLS = os.environ.get("VERIFY_SSL", "false") == "true"
