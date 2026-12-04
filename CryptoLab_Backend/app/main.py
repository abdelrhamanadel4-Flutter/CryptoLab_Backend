from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import router as api_router

app = FastAPI(
    title="CryptoLab API",
    description="Educational API for hashing, encryption, decryption, and cryptography simulations.",
    version="1.0.0",
)

# Flutter app origins can be restricted here before deployment.
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router)


@app.get("/", tags=["General"])
def root():
    return {"name": "CryptoLab API", "docs": "/docs", "health": "/health"}
