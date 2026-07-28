from fastapi import FastAPI

app = FastAPI(
    title="CyberLens API",
    description="AI-Assisted Website Security Intelligence Platform",
    version="1.0.0",
)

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