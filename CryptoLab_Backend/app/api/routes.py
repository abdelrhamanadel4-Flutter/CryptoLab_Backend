import re

from fastapi import APIRouter, HTTPException

from app.schemas.crypto import (
    HashRequest, HashResponse, EncryptRequest, DecryptRequest, CryptoResponse, DHRequest, DHResponse,
    EncryptTextRequest, EncryptTextResponse, DecryptTextRequest, DecryptTextResponse,
    KeygenRequest, KeygenResponse,
    DHParamsRequest, DHParamsResponse, DHKeyPairRequest, DHKeyPairResponse,
    DHSharedSecretRequest, DHSharedSecretResponse, DHExchangeRequest, DHExchangeResponse
)
from app.services import algorithms

router = APIRouter()

_MAX_TEXT_BYTES = 65536
_MAX_SDES_SIMULATION_BYTES = 512


def _error(message):
    raise HTTPException(status_code=400, detail=message)


def _utf8_bytes(message):
    try:
        encoded = message.encode("utf-8")
    except UnicodeEncodeError:
        _error("Message must contain valid Unicode text.")
    if len(encoded) > _MAX_TEXT_BYTES:
        _error(f"UTF-8 input must not exceed {_MAX_TEXT_BYTES} bytes.")
    return encoded


def _text_bytes(message):
    encoded = _utf8_bytes(message)
    if not encoded:
        _error("Message must not be empty.")
    return encoded


def _sdes_encrypt_bytes(data, key):
    result = bytearray()
    for value in data:
        encrypted = algorithms.sdes_encrypt(format(value, "08b"), key)
        result.append(int(encrypted, 2))
    return bytes(result), len(data)


def _parse_rsa_integer(value, label):
    if not re.fullmatch(r"[0-9]+", value):
        _error(f"{label} must be a non-negative decimal integer.")
    return int(value)


def _step(title, explanation, input_value, output_value):
    return {
        "title": title,
        "explanation": explanation,
        "input": str(input_value),
        "output": str(output_value),
    }


@router.get(
    "/health",
    tags=["General"],
    responses={200: {"content": {"application/json": {
        "example": {"status": "ok", "service": "CryptoLab API"}
    }}}},
)
def health():
    return {"status": "ok", "service": "CryptoLab API"}


@router.get(
    "/api/v1/algorithms",
    tags=["Algorithms"],
    responses={200: {"content": {"application/json": {
        "example": {
            "hashing": ["MD5"],
            "encryption": ["S-DES (single 8-bit block)", "RSA (educational integer)"],
            "text_encryption": ["S-DES (UTF-8, no padding, hexadecimal ciphertext)"],
            "key_generation": ["RSA"],
            "simulation": ["MD5", "S-DES", "RSA", "Diffie-Hellman"],
            "key_exchange": ["Diffie-Hellman"],
            "notes": [
                "MD5 is a one-way hash, not encryption.",
                "S-DES and educational RSA are not suitable for protecting real data.",
                "Diffie-Hellman creates a shared key; it does not encrypt messages.",
            ],
        }
    }}}},
)
def list_algorithms():
    return {
        "hashing": ["MD5", "SHA-1", "SHA-256"],
        "encryption": ["S-DES", "DES (ECB/CBC)", "AES-CBC", "RSA (educational)"],
        "signing": ["DSS (educational)"],
        "key_exchange": ["Diffie-Hellman"],
        "pipeline": ["S-DES", "DES", "AES", "MD5", "SHA-1", "SHA-256", "RSA", "DSS", "Diffie-Hellman (context)"],
        "file_operations": ["DES file encrypt/decrypt", "Hybrid RSA+DES file encrypt/decrypt", "Encrypt+Hash/Sign file mode", "MD5/SHA-1/SHA-256 file hashing", "SHA-256 integrity verification"],
        "note": "Diffie-Hellman creates a shared key; it does not encrypt messages. "
                "RSA/DSS use educational small parameters for demonstration only. "
                "Hybrid file encryption never stores the RSA private key inside the encrypted package."
    }


@router.post(
    "/api/v1/hash",
    response_model=HashResponse,
    tags=["Hashing"],
    summary="Calculate an MD5 digest",
    description="MD5 is a one-way hash, not encryption. It is not suitable for password storage or security-sensitive integrity checks.",
)
def create_hash(request: HashRequest):
    if request.algorithm.lower() != "md5":
        _error("Supported hash algorithm: MD5")
    _utf8_bytes(request.message)
    return {
        "algorithm": "MD5",
        "input": request.message,
        "hash": algorithms.md5(request.message),
        "hash_length": 32,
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
            message = _parse_rsa_integer(request.message, "RSA message")
            public_key, _ = algorithms.rsa_keys(p, q, e)
            if message >= public_key["n"]:
                raise ValueError(f"RSA message must be between 0 and {public_key['n'] - 1}")
            return {
                "algorithm": "RSA",
                "result": str(algorithms.rsa_encrypt_number(message, public_key)),
                "public_key": public_key
            }
        _error("Supported encryption algorithms: S-DES, RSA")
    except (ValueError, TypeError) as exc:
        _error(str(exc))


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
            cipher = _parse_rsa_integer(request.message, "RSA ciphertext")
            _, private_key = algorithms.rsa_keys(p, q, e)
            if cipher >= private_key["n"]:
                raise ValueError(f"RSA ciphertext must be between 0 and {private_key['n'] - 1}")
            return {
                "algorithm": "RSA",
                "result": str(algorithms.rsa_decrypt_number(cipher, private_key)),
                "private_key": private_key
            }
        _error("Supported decryption algorithms: S-DES, RSA")
    except (ValueError, TypeError) as exc:
        _error(str(exc))


@router.post(
    "/api/v1/encrypt-text",
    response_model=EncryptTextResponse,
    tags=["Text Encryption"],
    summary="Encrypt UTF-8 text with educational S-DES",
    description=(
        "UTF-8 bytes are encrypted one byte per 8-bit S-DES block; no padding is needed. "
        "The result is lowercase hexadecimal. S-DES is educational and not secure."
    ),
)
def encrypt_text(request: EncryptTextRequest):
    try:
        encoded = _text_bytes(request.message)
        ciphertext, block_count = _sdes_encrypt_bytes(encoded, request.key)
        return {
            "algorithm": "s-des",
            "result": ciphertext.hex(),
            "block_count": block_count,
        }
    except ValueError as exc:
        _error(str(exc))


@router.post(
    "/api/v1/decrypt-text",
    response_model=DecryptTextResponse,
    tags=["Text Decryption"],
    summary="Decrypt S-DES hexadecimal ciphertext",
    description=(
        "Accepts lowercase or uppercase hexadecimal ciphertext containing complete 8-bit S-DES blocks. "
        "The decrypted bytes must be valid UTF-8. No padding is used."
    ),
)
def decrypt_text(request: DecryptTextRequest):
    ciphertext_hex = request.message
    if not re.fullmatch(r"(?:[0-9a-fA-F]{2})+", ciphertext_hex):
        _error("Ciphertext must be non-empty hexadecimal text.")
    if len(ciphertext_hex) % 2:
        _error("Ciphertext must contain complete 8-bit S-DES blocks (2 hex characters each).")
    ciphertext = bytes.fromhex(ciphertext_hex)
    if len(ciphertext) > _MAX_TEXT_BYTES:
        _error(f"Ciphertext must not exceed {_MAX_TEXT_BYTES} bytes.")

    try:
        plaintext = bytearray()
        for value in ciphertext:
            decrypted = algorithms.sdes_decrypt(format(value, "08b"), request.key)
            plaintext.append(int(decrypted, 2))
        try:
            message = plaintext.decode("utf-8")
        except UnicodeDecodeError:
            _error("Decrypted bytes are not valid UTF-8; check the key and ciphertext.")
        if not message:
            _error("Decrypted message is empty.")
        return {
            "algorithm": "s-des",
            "result": message,
            "block_count": len(ciphertext),
        }
    except ValueError as exc:
        _error(str(exc))


@router.post("/api/v1/keygen", response_model=KeygenResponse, tags=["RSA Key Generation"])
def keygen(request: KeygenRequest):
    """Generate RSA key pair with optional p, q, e parameters.
    
    - p, q: distinct prime numbers (default: 53, 59)
    - e: public exponent, must be coprime with phi(n) (default: 3)
    
    Note: Small demonstration values are for education only and are not secure for production.
    """
    try:
        public_key, private_key, parameters = algorithms.rsa_keygen(
            request.p, request.q, request.e
        )
        return {
            "algorithm": "RSA",
            "public_key": public_key,
            "private_key": private_key,
            "parameters": parameters
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post("/api/v1/rsa/keypair", tags=["RSA Key Generation"])
def rsa_pem_keypair():
    """Generate a real RSA key pair (PEM) for hybrid file encryption demo.
    The private key must be kept separate from encrypted packages."""
    from Crypto.PublicKey import RSA as _RSA
    key = _RSA.generate(2048)
    return {
        "algorithm": "RSA-OAEP",
        "public_key_pem": key.publickey().export_key().decode(),
        "private_key_pem": key.export_key().decode(),
        "key_size_bits": 2048,
        "note": "Demo key pair. Store private key separately; never inside encrypted file packages."
    }


@router.post("/api/v1/simulate", tags=["Simulation"])
def simulate(request: dict):
    """Simulate algorithm steps for educational demonstration.
    
    Supported algorithms:
    - "md5": hash computation
    - "s-des": S-DES encryption/decryption steps
    - "rsa": RSA key generation/encryption/decryption steps
    - "diffie-hellman": Key exchange simulation (also supports legacy DH-only request shape)
    
    Legacy Diffie-Hellman contract (no algorithm field) is preserved.
    """
    algorithm = str(request.get("algorithm", "")).lower().strip()

    # Legacy DH contract: no algorithm field, just DH params.
    if not algorithm and any(k in request for k in ("prime", "base", "private_a", "private_b")):
        algorithm = "diffie-hellman"
    
    if algorithm == "md5":
        message = request.get("message", "")
        if not message:
            raise HTTPException(status_code=400, detail="Message is required for MD5 simulation")
        result = algorithms.md5_steps(message)
        return {"algorithm": "MD5", "steps": result["steps"], "result": result["result"]}
    
    if algorithm == "s-des":
        plaintext = request.get("plaintext", "")
        key = request.get("key", "")
        if not plaintext or not key:
            raise HTTPException(status_code=400, detail="Plaintext and key are required for S-DES simulation")
        if len(plaintext) != 8 or not all(bit in "01" for bit in plaintext):
            raise HTTPException(status_code=400, detail="S-DES plaintext must be exactly 8 binary digits")
        if len(key) != 10 or not all(bit in "01" for bit in key):
            raise HTTPException(status_code=400, detail="S-DES key must be exactly 10 binary digits")
        result = algorithms.sdes_steps(plaintext, key)
        return {"algorithm": "S-DES", "steps": result["steps"], "result": result["result"]}
    
    if algorithm == "rsa":
        message_num = request.get("message_num", 42)
        p = request.get("p")
        q = request.get("q")
        e = request.get("e")
        try:
            result = algorithms.rsa_steps(message_num, p, q, e)
            return {"algorithm": "RSA", "steps": result["steps"], "result": result["result"]}
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
    
    if algorithm in ("diffie-hellman", "dh"):
        prime = int(request.get("prime", 23))
        base = int(request.get("base", 5))
        private_a = int(request.get("private_a", 6))
        private_b = int(request.get("private_b", 15))
        try:
            result = algorithms.dh_steps(prime, base, private_a, private_b)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        # Preserve legacy DH response fields at top level for existing clients.
        return {
            "algorithm": "Diffie-Hellman",
            "public_a": result["result"]["public_a"],
            "public_b": result["result"]["public_b"],
            "shared_key_a": result["result"]["shared_key_a"],
            "shared_key_b": result["result"]["shared_key_b"],
            "keys_match": result["result"]["keys_match"],
            "steps": result["steps"],
            "result": result["result"],
        }
    
    raise HTTPException(status_code=400, detail="Unsupported algorithm. Supported: MD5, S-DES, RSA, Diffie-Hellman")

# -------------------- Extended algorithms API --------------------
from fastapi import UploadFile, File, Form
from fastapi.responses import Response
from app.services import extended_algorithms as ext
import json

@router.get('/api/v1/extended/algorithms', tags=['Algorithms'])
def extended_algorithms():
    return {
        'encryption': ['S-DES', 'DES-ECB', 'DES-CBC', 'AES-CBC', 'RSA (educational)'],
        'hashing': ['MD5', 'SHA-1', 'SHA-256'],
        'signing': ['DSS (educational)'],
        'key_exchange': ['Diffie-Hellman'],
        'pipeline': ['S-DES', 'DES', 'AES', 'MD5', 'SHA-1', 'SHA-256', 'RSA', 'DSS', 'Diffie-Hellman (context step)'],
        'files': ['DES file encryption/decryption', 'RSA+DES hybrid file encryption/decryption', 'Encrypt+Hash/Sign file mode', 'MD5/SHA-1/SHA-256 file hashing', 'SHA-256 integrity verification'],
        'notes': {
            'diffie_hellman': 'Key exchange/context step only; not a data encryption transform.',
            'rsa': 'Educational small-key RSA. Do not use for real data.',
            'dss': 'Educational small-parameter DSS. Do not use for real data.'
        }
    }

@router.post('/api/v1/des/encrypt', tags=['DES'])
def des_encrypt_api(request: dict):
    try:
        key=bytes.fromhex(request['key'])
        data=request.get('message','').encode('utf-8')
        return {'algorithm':'DES','result':ext.des_encrypt(data,key,request.get('mode','CBC'))}
    except (KeyError,ValueError,TypeError) as e: raise HTTPException(status_code=400,detail=str(e))

@router.post('/api/v1/des/decrypt', tags=['DES'])
def des_decrypt_api(request: dict):
    try:
        plain=ext.des_decrypt(request['ciphertext'],bytes.fromhex(request['key']),request.get('mode','CBC'))
        return {'algorithm':'DES','result':plain.decode('utf-8')}
    except (KeyError,ValueError,TypeError,UnicodeDecodeError) as e: raise HTTPException(status_code=400,detail=str(e))


@router.post('/api/v1/des/round-keys', tags=['DES'])
def des_round_keys_api(request: dict):
    """List the 16 DES round keys derived from the provided 8-byte key (PC-1, shifts, PC-2)."""
    try:
        key_hex = str(request.get('key', ''))
        key = bytes.fromhex(key_hex)
        if len(key) != 8:
            raise ValueError('DES key must be exactly 8 bytes (16 hex chars).')
        rounds = ext.des_round_keys(key)
        return {
            'algorithm': 'DES',
            'key_hex': key_hex.upper(),
            'round_keys': [{'round': i + 1, 'key': rk} for i, rk in enumerate(rounds)],
            'count': len(rounds),
            'note': 'Round keys are derived using PC-1, left shifts per round, then PC-2 (FIPS 46-3 style).'
        }
    except (KeyError, ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post('/api/v1/aes/encrypt', tags=['AES'])
def aes_encrypt_api(request: dict):
    try: return {'algorithm':'AES','result':ext.aes_encrypt(request.get('message','').encode(),bytes.fromhex(request['key']))}
    except (KeyError,ValueError,TypeError) as e: raise HTTPException(status_code=400,detail=str(e))

@router.post('/api/v1/aes/decrypt', tags=['AES'])
def aes_decrypt_api(request: dict):
    try: return {'algorithm':'AES','result':ext.aes_decrypt(request['ciphertext'],bytes.fromhex(request['key'])).decode('utf-8')}
    except (KeyError,ValueError,TypeError,UnicodeDecodeError) as e: raise HTTPException(status_code=400,detail=str(e))

@router.post('/api/v1/hash/sha256', tags=['Hashing'])
def sha256_api(request: dict):
    value=request.get('message','').encode('utf-8')
    return {'algorithm':'SHA-256','hash':ext.sha256(value),'hash_length':64}

@router.post('/api/v1/pipeline/run', tags=['Pipeline'])
def pipeline_api(request: dict):
    """
    Run a sequence of cryptographic steps.

    Supported algorithms: SDES, DES, AES, MD5, SHA-1, SHA-256, RSA, DSS, Diffie-Hellman (context step).
    Each step: {"algorithm": "...", "operation": "encrypt|decrypt|hash|sign|verify|generate", ...metadata}

    Valid combinations examples:
    - DES encrypt -> SHA-1 hash (ciphertext bytes hashed)
    - AES encrypt -> SHA-256 hash
    - SDES encrypt -> SDES decrypt (needs original_length in context/step)
    - RSA encrypt -> RSA decrypt (educational integer RSA)
    - DSS sign / DSS verify
    - Diffie-Hellman generate (context only; does not transform data)
    """
    try:
        result = ext.run_pipeline(request.get('message', request.get('input', '')), request.get('steps', []))
        if isinstance(result, dict) and result.get("status") == "failed":
            # Return structured failure (no silent skip) with 400.
            raise HTTPException(status_code=400, detail=result)
        return result
    except HTTPException:
        raise
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.get('/api/v1/diffie-hellman/parameters', response_model=DHParamsResponse, tags=['Diffie-Hellman'])
def dh_parameters_api():
    """Generate valid DH parameters (prime p and generator g). Educational small values only."""
    params = algorithms.generate_dh_parameters()
    return {**params, "note": "Small demonstration parameters are for education only and are not secure for production."}


@router.post('/api/v1/diffie-hellman/parameters', response_model=DHParamsResponse, tags=['Diffie-Hellman'])
def dh_parameters_post_api(request: DHParamsRequest):
    """Generate or validate DH parameters."""
    try:
        params = algorithms.generate_dh_parameters(request.prime, request.base)
        return {**params, "note": "Small demonstration parameters are for education only and are not secure for production."}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post('/api/v1/diffie-hellman/keypair', response_model=DHKeyPairResponse, tags=['Diffie-Hellman'])
def dh_keypair_api(request: DHKeyPairRequest):
    """Generate a DH private/public key pair for a user. Private key is random when omitted."""
    try:
        prime = int(request.prime)
        base = int(request.base)
        if not algorithms._is_prime(prime):
            raise ValueError("The modulus must be a prime number.")
        if not 1 < base < prime:
            raise ValueError("The base must be between 2 and prime - 1.")
        if request.private_key is not None:
            private_key = int(request.private_key)
            public_key = algorithms.generate_dh_public_key(base, private_key, prime)
        else:
            # Generate non-degenerate keypair.
            public_key = 1
            private_key = 0
            for _ in range(100):
                private_key = algorithms.generate_dh_private_key(prime)
                public_key = pow(base, private_key, prime)
                if 1 < public_key < prime - 1:
                    break
            else:
                raise ValueError("Could not generate a non-degenerate DH keypair. Try different parameters.")
        return {
            "prime": prime,
            "base": base,
            "private_key": private_key,
            "public_key": public_key,
            "note": "Private key is generated randomly when not provided. Educational use only."
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post('/api/v1/diffie-hellman/shared-secret', response_model=DHSharedSecretResponse, tags=['Diffie-Hellman'])
def dh_shared_secret_api(request: DHSharedSecretRequest):
    """Compute DH shared secret from the other party's public key and own private key."""
    try:
        secret = algorithms.compute_dh_shared_secret(request.other_public, request.private_key, request.prime)
        return {"prime": request.prime, "shared_secret": secret}
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))


@router.post('/api/v1/diffie-hellman/exchange', response_model=DHExchangeResponse, tags=['Diffie-Hellman'])
def dh_exchange_api(request: DHExchangeRequest):
    """Run a complete DH exchange demo with independently generated private keys."""
    try:
        return algorithms.dh_full_exchange(request.prime, request.base)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

@router.post('/api/v1/sdes/keygen', tags=['S-DES'])
def sdes_keygen_api():
    """Generate a random 10-bit S-DES key and derived round keys K1/K2."""
    return {'algorithm': 'S-DES', **algorithms.sdes_generate_key()}


@router.post('/api/v1/sdes/text-encrypt', tags=['S-DES'])
def sdes_text_encrypt_api(request: dict):
    try: return {'algorithm':'S-DES','result':algorithms.sdes_encrypt_text(request['message'],request['key'])}
    except (KeyError,ValueError,TypeError) as e: raise HTTPException(status_code=400,detail=str(e))

@router.post('/api/v1/sdes/text-decrypt', tags=['S-DES'])
def sdes_text_decrypt_api(request: dict):
    try: return {'algorithm':'S-DES','result':algorithms.sdes_decrypt_text(request['ciphertext'],request['key'],request['original_length'])}
    except (KeyError,ValueError,TypeError,UnicodeDecodeError) as e: raise HTTPException(status_code=400,detail=str(e))

def _safe_download_name(name: str, fallback: str = "file") -> str:
    name = (name or fallback).replace('\\', '/').split('/')[-1].strip()
    name = ''.join(ch for ch in name if ch not in '\r\n"\\;')
    return name or fallback


@router.post('/api/v1/files/des/encrypt', tags=['File Encryption'])
async def file_des_encrypt(file: UploadFile = File(...), key: str = Form(...), mode: str = Form('CBC')):
    """Encrypt an uploaded file with DES and return a downloadable encrypted JSON package."""
    try:
        data = await file.read()
        if file.filename is None and data == b"":
            raise ValueError("No file uploaded.")
        # empty file is allowed
        result = ext.des_encrypt(data, bytes.fromhex(key), mode)
        original_name = _safe_download_name(file.filename or 'file')
        payload = {
            'algorithm': 'DES',
            'version': 1,
            'mode': mode.upper(),
            'original_filename': original_name,
            'original_size': len(data),
            'ciphertext': result['ciphertext'],
            'iv': result.get('iv'),
            'sha256': ext.sha256(data),
            'integrity': {'algorithm': 'SHA-256', 'value': ext.sha256(data)}
        }
        return Response(
            content=json.dumps(payload),
            media_type='application/json',
            headers={'Content-Disposition': f'attachment; filename="{original_name}.des.json"'}
        )
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/des/decrypt', tags=['File Encryption'])
async def file_des_decrypt(file: UploadFile = File(...), key: str = Form(...)):
    """Decrypt a DES encrypted package and return the original file as a download."""
    try:
        raw = await file.read()
        bundle = json.loads(raw.decode('utf-8'))
        if not isinstance(bundle, dict):
            raise ValueError("Encrypted package must be a JSON object.")
        for field in ('ciphertext', 'mode', 'sha256'):
            if field not in bundle:
                raise ValueError(f"Corrupted or incomplete package. Missing field: {field}")
        data = ext.des_decrypt(bundle['ciphertext'], bytes.fromhex(key), bundle['mode'])
        expected = bundle.get('sha256') or (bundle.get('integrity') or {}).get('value')
        if ext.sha256(data) != expected:
            raise ValueError('Integrity verification failed: decrypted file hash does not match expected SHA-256.')
        name = _safe_download_name(bundle.get('original_filename', 'decrypted_file'))
        return Response(
            content=data,
            media_type='application/octet-stream',
            headers={'Content-Disposition': f'attachment; filename="{name}"'}
        )
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Encrypted package must be a valid UTF-8 JSON file.")
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/hybrid/encrypt', tags=['File Encryption'])
async def file_hybrid_encrypt(file: UploadFile = File(...), public_key_pem: str = Form(None)):
    """Hybrid encrypt a file (RSA-OAEP + DES-CBC).

    - Generates a random DES session key and encrypts the file with DES.
    - Encrypts the DES session key with the RSA public key.
    - Returns a downloadable JSON package. The RSA private key is NEVER stored inside the package.
    - If no public_key_pem is provided, a demo RSA keypair is generated and the private key is
      returned separately in the response JSON (not inside 'package').
    """
    try:
        data = await file.read()
        original_name = _safe_download_name(file.filename or 'file')
        result = ext.hybrid_encrypt_file(data, original_filename=original_name, rsa_public_key_pem=public_key_pem)
        package = result['bundle']
        response_payload = {
            'package': package,
            'package_is_downloadable': True,
            'private_key_pem': result.get('generated_private_key_pem'),
            'note': result.get('note', 'Private key was not stored in the package. Use your own private key for decryption.')
        }
        # Return as downloadable JSON. The private key (if generated) is separate top-level field, not inside package.
        return Response(
            content=json.dumps(response_payload),
            media_type='application/json',
            headers={'Content-Disposition': f'attachment; filename="{original_name}.hybrid.json"'}
        )
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/hybrid/decrypt', tags=['File Encryption'])
async def file_hybrid_decrypt(file: UploadFile = File(...), private_key_pem: str = Form(...)):
    """Decrypt a hybrid encrypted package using a separately provided RSA private key."""
    try:
        raw = await file.read()
        payload = json.loads(raw.decode('utf-8'))
        # Accept either {package: {...}} or legacy/direct bundle shape (but without private key).
        bundle = payload.get('package') if isinstance(payload, dict) and 'package' in payload else payload
        if not isinstance(bundle, dict):
            raise ValueError("Encrypted package must be a JSON object.")
        # Security: do not read private key from package.
        result = ext.hybrid_decrypt_file(bundle, private_key_pem=private_key_pem)
        name = _safe_download_name(result['original_filename'])
        return Response(
            content=result['data'],
            media_type='application/octet-stream',
            headers={
                'Content-Disposition': f'attachment; filename="{name}"',
                'X-Integrity-Verified': 'true',
                'X-SHA256': result['sha256']
            }
        )
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Encrypted package must be a valid UTF-8 JSON file.")
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

# SHA-1 and DSS educational endpoints
from app.services import sha1_dss


@router.post('/api/v1/files/hash', tags=['File Encryption'])
async def file_hash(file: UploadFile = File(...), algorithm: str = Form('sha256')):
    """Compute MD5/SHA-1/SHA-256 hash of an uploaded file (binary safe)."""
    try:
        data = await file.read()
        algo = algorithm.lower().strip().replace('-', '')
        name = _safe_download_name(file.filename or 'file')
        if algo == 'md5':
            digest = algorithms.md5(data)
            full_name = 'MD5'
            length = 32
        elif algo in ('sha1', 'sha'):
            digest = sha1_dss.sha1(data)
            full_name = 'SHA-1'
            length = 40
        elif algo in ('sha256',):
            digest = ext.sha256(data)
            full_name = 'SHA-256'
            length = 64
        else:
            raise ValueError('Unsupported hash algorithm. Use md5, sha1, or sha256.')
        return {
            'algorithm': full_name,
            'filename': name,
            'size': len(data),
            'hash': digest,
            'hash_length': length
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _file_hash_value(data: bytes, algo: str):
    algo = algo.lower().strip().replace('-', '')
    if algo == 'md5':
        return 'MD5', algorithms.md5(data)
    if algo in ('sha1', 'sha'):
        return 'SHA-1', sha1_dss.sha1(data)
    return 'SHA-256', ext.sha256(data)


@router.post('/api/v1/files/encrypt-authenticated', tags=['File Encryption'])
async def file_encrypt_authenticated(
    file: UploadFile = File(...),
    encryption: str = Form('des'),
    key: str = Form(None),
    mode: str = Form('CBC'),
    hash_algorithm: str = Form('sha256'),
    hash_target: str = Form('plaintext'),
    sign: bool = Form(False)
):
    """Encrypt+Hash/Sign file mode (e.g., Encrypt-then-MAC style).

    - encryption: 'des' or 'hybrid'
    - hash_target: 'plaintext' (hash before encryption) or 'ciphertext' (Encrypt-then-Hash)
    - sign=True adds an educational DSS signature over the selected hash digest string.
    - For DES, provide `key` (16 hex chars). For hybrid, provide RSA `public_key_pem` in `key`
      or omit it to generate a demo keypair (private key returned separately, never bundled).
    """
    try:
        data = await file.read()
        name = _safe_download_name(file.filename or 'file')
        enc = encryption.lower().strip()
        hash_name, digest = _file_hash_value(data if hash_target == 'plaintext' else b'', hash_algorithm)

        package = {
            'algorithm': f'{enc.upper()}+{hash_name}',
            'mode': 'encrypt-authenticated',
            'original_filename': name,
            'original_size': len(data),
            'encryption': enc,
            'hash_algorithm': hash_name,
            'hash_target': hash_target,
            'hash': digest,
            'integrity': {'algorithm': hash_name, 'value': digest, 'target': hash_target}
        }
        response_payload = {'package': package}
        private_pem = None

        if enc == 'des':
            key_bytes = bytes.fromhex(str(key or ''))
            if len(key_bytes) != 8:
                raise ValueError('DES key must be exactly 8 bytes (16 hex chars).')
            result = ext.des_encrypt(data, key_bytes, mode.upper())
            package.update({'ciphertext': result['ciphertext'], 'iv': result.get('iv'), 'des_mode': mode.upper()})
            if hash_target != 'plaintext':
                hash_name, digest = _file_hash_value(bytes.fromhex(result['ciphertext']), hash_algorithm)
                package.update({'hash_algorithm': hash_name, 'hash': digest,
                                'integrity': {'algorithm': hash_name, 'value': digest, 'target': 'ciphertext'}})
        elif enc == 'hybrid':
            hybrid = ext.hybrid_encrypt_file(data, original_filename=name, rsa_public_key_pem=(key or None))
            bundle = hybrid['bundle']
            private_pem = hybrid.get('generated_private_key_pem')
            package.update({
                'ciphertext': bundle['ciphertext'],
                'encrypted_key': bundle['encrypted_key'],
                'iv': bundle.get('iv'),
                'rsa_public_key': bundle.get('public_key')
            })
            if hash_target != 'plaintext':
                hash_name, digest = _file_hash_value(bytes.fromhex(bundle['ciphertext']), hash_algorithm)
                package.update({'hash_algorithm': hash_name, 'hash': digest,
                                'integrity': {'algorithm': hash_name, 'value': digest, 'target': 'ciphertext'}})
            if private_pem:
                response_payload['note'] = hybrid.get('note', 'Private key returned separately; never inside package.')
        else:
            raise ValueError('Unsupported encryption mode. Use des or hybrid.')

        if sign:
            keys = sha1_dss.dss_keygen()
            signature = sha1_dss.dss_sign(package['hash'], keys['private_key'])
            package['signature'] = signature
            package['dss_public_key'] = keys['public_key']
            response_payload['dss_private_key'] = keys['private_key']

        response_payload['private_key_pem'] = private_pem
        return Response(
            content=json.dumps(response_payload),
            media_type='application/json',
            headers={'Content-Disposition': f'attachment; filename="{name}.auth.json"'}
        )
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/decrypt-authenticated', tags=['File Encryption'])
async def file_decrypt_authenticated(
    file: UploadFile = File(...),
    key: str = Form(None),
    private_key_pem: str = Form(None)
):
    """Decrypt an Encrypt+Hash/Sign package with integrity verification before returning the file."""
    try:
        raw = await file.read()
        payload = json.loads(raw.decode('utf-8'))
        package = payload.get('package') if isinstance(payload, dict) and 'package' in payload else payload
        if not isinstance(package, dict):
            raise ValueError('Encrypted package must be a JSON object.')
        for field in ('ciphertext', 'encryption', 'hash', 'integrity'):
            if field not in package:
                raise ValueError(f'Corrupted or incomplete package. Missing field: {field}')

        enc = str(package.get('encryption', '')).lower()
        hash_target = package.get('hash_target') or package.get('integrity', {}).get('target', 'plaintext')

        # Verify signature if present (educational DSS).
        if 'signature' in package:
            ok = sha1_dss.dss_verify(package['hash'], package['signature'], int(package['dss_public_key']))
            if not ok:
                raise ValueError('DSS signature verification failed.')

        if enc == 'des':
            key_bytes = bytes.fromhex(str(key or ''))
            if len(key_bytes) != 8:
                raise ValueError('DES key must be exactly 8 bytes (16 hex chars).')
            data = ext.des_decrypt(package['ciphertext'], key_bytes, package.get('des_mode', 'CBC'))
        elif enc == 'hybrid':
            if not private_key_pem:
                raise ValueError('private_key_pem is required for hybrid decryption.')
            result = ext.hybrid_decrypt_file(package, private_key_pem=private_key_pem)
            data = result['data']
        else:
            raise ValueError('Unsupported encryption mode in package.')

        target_data = data if hash_target == 'plaintext' else bytes.fromhex(package['ciphertext'])
        _, actual = _file_hash_value(target_data, package.get('hash_algorithm', 'sha256'))
        if actual != package['hash']:
            raise ValueError('Integrity verification failed: hash mismatch.')

        name = _safe_download_name(package.get('original_filename', 'decrypted_file'))
        return Response(
            content=data,
            media_type='application/octet-stream',
            headers={
                'Content-Disposition': f'attachment; filename="{name}"',
                'X-Integrity-Verified': 'true',
                'X-Hash-Algorithm': package.get('hash_algorithm', 'SHA-256')
            }
        )
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail='Encrypted package must be a valid UTF-8 JSON file.')
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/hash/sha1', tags=['Hashing'])
def sha1_api(request: dict):
    digest=sha1_dss.sha1(request.get('message',''))
    return {'algorithm':'SHA-1','hash':digest,'hash_length':40}

@router.post('/api/v1/dss/keygen', tags=['DSS'])
def dss_keygen_api():
    return sha1_dss.dss_keygen()

@router.post('/api/v1/dss/sign', tags=['DSS'])
def dss_sign_api(request: dict):
    try: return {'algorithm':'DSS','signature':sha1_dss.dss_sign(request['message'],int(request['private_key']))}
    except (KeyError,TypeError,ValueError) as e: raise HTTPException(status_code=400,detail=str(e))

@router.post('/api/v1/dss/verify', tags=['DSS'])
def dss_verify_api(request: dict):
    try:
        valid=sha1_dss.dss_verify(request['message'],request['signature'],int(request['public_key']))
        return {'algorithm':'DSS','valid':valid}
    except (KeyError,TypeError,ValueError) as e: raise HTTPException(status_code=400,detail=str(e))
