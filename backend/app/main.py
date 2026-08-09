from fastapi import FastAPI
from app.api.router import api_router

app = FastAPI(
    title="CyberLens",
    version="1.0.0",
    description="Web-based vulnerability scanner"
)


app.include_router(api_router)


@app.get("/")
async def root():
    return {
        "project": "CyberLens",
        "status": "Running",
        "version": "1.0.0",
        "message": "Welcome to CyberLens 🚀"
    }


@app.get("/health")
async def health():
    return {
        "status": "healthy",
        "service": "CyberLens Backend",
        "version": "1.0.0"
    }