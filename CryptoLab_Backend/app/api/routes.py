from fastapi import APIRouter, HTTPException
from app.schemas.crypto import (
    HashRequest, HashResponse, EncryptRequest, DecryptRequest,
    CryptoResponse, DHRequest, DHResponse
)
from app.services import algorithms

router = APIRouter()


@router.get("/health", tags=["General"])
def health():
    return {"status": "ok", "service": "CryptoLab API"}


@router.get("/api/v1/algorithms", tags=["Algorithms"])
def list_algorithms():
    return {
        "hashing": ["MD5"],
        "encryption": ["S-DES", "RSA"],
        "key_exchange": ["Diffie-Hellman"],
        "note": "Diffie-Hellman creates a shared key; it does not encrypt messages."
    }


@router.post("/api/v1/hash", response_model=HashResponse, tags=["Hashing"])
def create_hash(request: HashRequest):
    if request.algorithm.lower() != "md5":
        raise HTTPException(status_code=400, detail="Supported hash algorithm: MD5")
    return {
        "algorithm": "MD5",
        "input": request.message,
        "hash": algorithms.md5(request.message),
        "hash_length": 32
    }


@router.post("/api/v1/encrypt", response_model=CryptoResponse, tags=["Encryption"])
def encrypt(request: EncryptRequest):
    try:
        algorithm = request.algorithm.lower().replace("-", "")
        if algorithm == "sdes":
            result = algorithms.sdes_encrypt(request.message, request.key)
            return {"algorithm": "S-DES", "result": result}
        if algorithm == "rsa":
            p = request.p if request.p is not None else 53
            q = request.q if request.q is not None else 59
            e = request.e if request.e is not None else 3
            message = int(request.message)
            public_key, _ = algorithms.rsa_keys(p, q, e)
            if message < 0 or message >= public_key["n"]:
                raise ValueError(f"RSA message must be between 0 and {public_key['n'] - 1}")
            return {
                "algorithm": "RSA",
                "result": str(algorithms.rsa_encrypt(message, public_key)),
                "public_key": public_key
            }
        raise ValueError("Supported encryption algorithms: S-DES, RSA")
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/v1/decrypt", response_model=CryptoResponse, tags=["Decryption"])
def decrypt(request: DecryptRequest):
    try:
        algorithm = request.algorithm.lower().replace("-", "")
        if algorithm == "sdes":
            result = algorithms.sdes_decrypt(request.message, request.key)
            return {"algorithm": "S-DES", "result": result}
        if algorithm == "rsa":
            p = request.p if request.p is not None else 53
            q = request.q if request.q is not None else 59
            e = request.e if request.e is not None else 3
            _, private_key = algorithms.rsa_keys(p, q, e)
            cipher = int(request.message)
            if cipher < 0 or cipher >= private_key["n"]:
                raise ValueError(f"RSA ciphertext must be between 0 and {private_key['n'] - 1}")
            return {
                "algorithm": "RSA",
                "result": str(algorithms.rsa_decrypt(cipher, private_key)),
                "private_key": private_key
            }
        raise ValueError("Supported decryption algorithms: S-DES, RSA")
    except (ValueError, TypeError) as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/v1/simulate", response_model=DHResponse, tags=["Key Exchange"])
def simulate(request: DHRequest):
    try:
        result = algorithms.diffie_hellman(
            request.prime, request.base, request.private_a, request.private_b
        )
        return result
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
