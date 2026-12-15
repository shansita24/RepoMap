import json

import pika

from store.db import fetch


def on_order_event(channel, method, properties, body):
    event = json.loads(body)
    fetch("SELECT * FROM orders WHERE region = '%s'" % event["region"])


def main():
    channel = pika.BlockingConnection().channel()
    channel.basic_consume(queue="orders", on_message_callback=on_order_event)
