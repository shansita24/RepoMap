import os

DEBUG = os.getenv("APP_DEBUG", "false") == "true"
VERIFY_TLS = os.environ.get("VERIFY_SSL", "true") == "true"
