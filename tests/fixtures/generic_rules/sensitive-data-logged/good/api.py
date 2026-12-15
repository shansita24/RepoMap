import logging

from flask import request

logger = logging.getLogger(__name__)


def login():
    user = request.form["username"]
    logger.info("login attempt for user id %s", user_id_of(user))
    logger.info("max_tokens %s", max_tokens)
