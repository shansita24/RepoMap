from fastapi import FastAPI

from app.routers import summarize

app = FastAPI()
app.include_router(summarize.router, prefix="/ai")
