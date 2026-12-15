import logging

from flask import request

logger = logging.getLogger(__name__)


def login():
    logger.info("login attempt %s", request.get_json())
    password = request.form["password"]
    logger.debug("password was %s", password)
