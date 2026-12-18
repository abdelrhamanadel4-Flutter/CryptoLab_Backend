from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from app.api.routes import router as api_router
from app.api.file_routes import router as file_api_router

app = FastAPI(
    title="CryptoLab API",
    description=(
        "Educational API for MD5 hashing, DSS signatures, S-DES and RSA operations, RSA key generation, "
        "and MD5/S-DES/RSA/Diffie-Hellman simulations. MD5 is one-way; S-DES and "
        "educational RSA are not suitable for protecting real data."
    ),
    version="1.0.0",
        telemetry={"tracing": False, "metrics": False, "logs": False},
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
app.include_router(file_api_router)


@app.get("/", tags=["General"])
def root():
    return {"name": "CryptoLab API", "docs": "/docs", "health": "/health"}
