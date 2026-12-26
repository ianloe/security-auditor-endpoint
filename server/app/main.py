from fastapi import FastAPI

from app.router import router as agents_router

app = FastAPI(
    title="Internal Security Auditor — Endpoint Agent Module",
    version="0.1.0",
)
app.include_router(agents_router)


@app.get("/health")
async def health() -> dict:
    return {"status": "ok"}
