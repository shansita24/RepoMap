import os

import requests

API = os.environ["API_BASE_URL"]
AI = os.environ["AI_SERVICE_URL"]


def run(team):
    requests.get(f"{API}/api/quotas/{team}")
    requests.post(AI + "/ai/v1/summarize", json={"team": team})
