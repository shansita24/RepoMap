import os

import requests
from fastapi import APIRouter

router = APIRouter(prefix="/v1")


@router.post("/summarize")
def summarize(payload: dict):
    quotas = requests.get(os.getenv("EVERSTAGE_API_URL") + "/api/quotas/" + payload["team"])
    return {"summary": quotas.text}


@router.get("/models")
def models():
    return []
