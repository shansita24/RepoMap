import json

from store.db import fetch


def handle(response):
    for call in response.choices[0].message.tool_calls:
        args = json.loads(call.function.arguments)
        fetch(args["sql"])
