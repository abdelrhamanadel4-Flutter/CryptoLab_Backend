import json
import re

from fastapi import APIRouter, HTTPException

from app.schemas.crypto import (
    HashRequest, HashResponse, EncryptRequest, DecryptRequest, CryptoResponse, DHRequest, DHResponse,
    EncryptTextRequest, EncryptTextResponse, DecryptTextRequest, DecryptTextResponse,
    KeygenRequest, KeygenResponse,
    DHParamsRequest, DHParamsResponse, DHKeyPairRequest, DHKeyPairResponse,
    DHSharedSecretRequest, DHSharedSecretResponse, DHExchangeRequest, DHExchangeResponse,
    SimulationRequest, SimulationResponse
)
from app.services import algorithms
from app.services import extended_algorithms as ext
from app.algorithms.hashes import sha1
from app.algorithms import vigenere
from app.simulation import des_simulation, dss_simulation, md5_simulation, sdes_simulation, sha1_simulation, vigenere_simulation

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
            "hashing": ["MD5", "SHA-1"],
            "encryption": ["S-DES (single 8-bit block)", "Vigenere", "RSA (educational integer)", "DES (ECB/CBC)"],
            "text_encryption": ["S-DES (UTF-8, no padding, hexadecimal ciphertext)", "Vigenere"],
            "key_generation": ["RSA", "DSS (ECDSA)"],
            "simulation": ["MD5", "S-DES", "Vigenere", "DES", "RSA", "Diffie-Hellman", "SHA-1", "DSS"],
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
        "hashing": ["MD5", "SHA-1"],
        "encryption": ["S-DES (single 8-bit block)", "Vigenere", "RSA (educational integer)", "DES (ECB/CBC)"],
        "text_encryption": ["S-DES (UTF-8, no padding, hexadecimal ciphertext)", "Vigenere"],
        "key_generation": ["RSA"],
        "simulation": ["MD5", "S-DES", "Vigenere", "DES", "RSA", "Diffie-Hellman", "SHA-1", "DSS"],
        "key_exchange": ["Diffie-Hellman"],
        "signing": ["DSS (ECDSA, NIST192p)"],
        "pipeline": ["S-DES", "Vigenere", "DES", "MD5", "SHA-1", "RSA", "DSS", "Diffie-Hellman (context)"],
        "file_operations": ["DES file encrypt/decrypt", "Hybrid RSA+DES file encrypt/decrypt", "Encrypt+Hash/Sign file mode", "MD5/SHA-1 file hashing and integrity verification"],
        "notes": [
            "MD5 is a one-way hash, not encryption.",
            "S-DES and educational RSA are not suitable for protecting real data.",
            "Diffie-Hellman creates a shared key; it does not encrypt messages.",
        ],
        "note": "Diffie-Hellman creates a shared key; it does not encrypt messages. "
                "RSA uses educational small parameters; DSS uses the ecdsa package defaults. "
                "Hybrid file encryption never stores the RSA private key inside the encrypted package."
    }


@router.post(
    "/api/v1/hash",
    response_model=HashResponse,
    tags=["Hashing"],
    summary="Calculate an MD5 or SHA-1 digest",
    description="MD5 and SHA-1 are one-way hashes, not encryption. They are included for educational file-integrity demonstrations.",
)
def create_hash(request: HashRequest):
    algorithm = request.algorithm.lower().replace("-", "")
    if algorithm not in ("md5", "sha1"):
        _error("Supported hash algorithms: MD5, SHA-1")
    _utf8_bytes(request.message)
    digest = algorithms.md5(request.message) if algorithm == "md5" else sha1(request.message)
    return {
        "algorithm": "MD5" if algorithm == "md5" else "SHA-1",
        "input": request.message,
        "hash": digest,
        "hash_length": len(digest),
    }


@router.post("/api/v1/encrypt", response_model=CryptoResponse, tags=["Encryption"])
def encrypt(request: EncryptRequest):
    try:
        algorithm = request.algorithm.lower().replace("-", "")
        if algorithm == "vigenere":
            result = vigenere.crypt(request.message.encode("utf-8"), request.key).decode("utf-8")
            return {"algorithm": "Vigenere", "result": result}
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
        _error("Supported encryption algorithms: S-DES, Vigenere, RSA")
    except (ValueError, TypeError) as exc:
        _error(str(exc))


@router.post("/api/v1/decrypt", response_model=CryptoResponse, tags=["Decryption"])
def decrypt(request: DecryptRequest):
    try:
        algorithm = request.algorithm.lower().replace("-", "")
        if algorithm == "vigenere":
            result = vigenere.crypt(request.message.encode("utf-8"), request.key, decrypt=True).decode("utf-8")
            return {"algorithm": "Vigenere", "result": result}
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
        _error("Supported decryption algorithms: S-DES, Vigenere, RSA")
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
            "original_length": len(encoded),
            "encoding": "utf-8",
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
            "algorithm": "rsa",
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



@router.post(
    "/api/v1/simulate",
    response_model=SimulationResponse,
    response_model_exclude_none=True,
    tags=["Simulation"],
    summary="Simulate a supported cryptographic algorithm",
    description=(
        "Supports MD5, S-DES, Vigenere, DES, RSA, Diffie-Hellman, SHA-1, and DSS/DSA. "
        "Returns ordered, algorithm-specific steps (title/explanation/input/output) and a final result. "
        "Legacy Diffie-Hellman requests (no algorithm field) are supported."
    ),
)
def simulate(request: SimulationRequest):
    algorithm = str(request.algorithm or "diffie-hellman").lower().replace("_", "-").strip()
    if not algorithm and any(v is not None for v in (request.prime, request.base, request.private_a, request.private_b)):
        algorithm = "diffie-hellman"

    if algorithm == "md5":
        if request.message is None:
            _error("message is required for MD5 simulation.")
        _utf8_bytes(request.message)
        trace = md5_simulation.md5_simulation(request.message)
        return {"algorithm": "md5", **trace}

    if algorithm in ("s-des", "sdes"):
        if request.message is None:
            _error("message is required for S-DES simulation.")
        if request.key is None:
            _error("key is required for S-DES simulation.")
        try:
            encoded = _text_bytes(request.message)
            if len(encoded) > _MAX_SDES_SIMULATION_BYTES:
                _error(f"S-DES simulation input must not exceed {_MAX_SDES_SIMULATION_BYTES} UTF-8 bytes.")
            return {"algorithm": "s-des", **sdes_simulation.sdes_simulation(request.message, request.key)}
        except (ValueError, TypeError) as exc:
            _error(str(exc))

    if algorithm == "rsa":
        if request.message is None:
            _error("message is required for RSA simulation.")
        message = _parse_rsa_integer(request.message, "RSA message")
        p = request.p if request.p is not None else 53
        q = request.q if request.q is not None else 59
        e = request.e if request.e is not None else 3
        try:
            public_key, private_key = algorithms.rsa_keys(p, q, e)
        except ValueError as exc:
            _error(str(exc))
        if message >= public_key["n"]:
            _error(f"RSA message must be between 0 and {public_key['n'] - 1}.")
        ciphertext, encrypt_steps = algorithms.modular_exponentiation_trace(message, public_key["e"], public_key["n"])
        decrypted, decrypt_steps = algorithms.modular_exponentiation_trace(ciphertext, private_key["d"], private_key["n"])
        steps = [
            _step("RSA key generation", "Compute n=p*q, phi=(p-1)*(q-1), and the modular inverse d of e modulo phi.", f"p={p}, q={q}, e={e}", f"public_key={public_key}, private_key={private_key}, phi={(p - 1) * (q - 1)}"),
            _step("RSA plaintext", "Use the submitted integer message, which must be smaller than n.", str(message), str(message)),
        ]
        steps.extend(encrypt_steps)
        steps.append(_step("RSA encryption result", "Calculate c = m^e mod n.", f"{message}^{public_key['e']} mod {public_key['n']}", str(ciphertext)))
        steps.extend(decrypt_steps)
        steps.append(_step("RSA decryption result", "Calculate m = c^d mod n and compare it with the original integer.", f"{ciphertext}^{private_key['d']} mod {private_key['n']}", str(decrypted)))
        return {"algorithm": "rsa", "steps": steps, "result": str(decrypted)}

    if algorithm in ("diffie-hellman", "dh"):
        try:
            trace = algorithms.dh_steps(
                request.prime, request.base, request.private_a, request.private_b
            )
            result = trace["result"]
        except ValueError as exc:
            _error(str(exc))
        return {
            "algorithm": "diffie-hellman",
            "steps": trace["steps"],
            "result": str(result["shared_key_a"]),
            **result,
        }

    if algorithm == "des":
        if request.message is None:
            _error("message is required for DES simulation.")
        try:
            trace = des_simulation.des_simulation(
                request.message, request.key, request.mode, request.iv
            )
        except ValueError as exc:
            _error(str(exc))
        return {"algorithm": "des", **trace}

    if algorithm in ("sha-1", "sha1"):
        if request.message is None:
            _error("message is required for SHA-1 simulation.")
        return {
            "algorithm": "sha-1",
            **sha1_simulation.sha1_simulation(request.message),
        }

    if algorithm in ("dss", "dsa"):
        if request.message is None:
            _error("message is required for DSS/DSA simulation.")
        return {
            "algorithm": "dss",
            **dss_simulation.dss_simulation(request.message),
        }

    if algorithm in ("vigenere", "vigener"):
        if request.message is None:
            _error("message is required for Vigenere simulation.")
        if request.key is None:
            _error("key is required for Vigenere simulation.")
        try:
            decrypting = str(request.mode or "").lower() in ("decrypt", "decryption")
            trace = vigenere_simulation.vigenere_simulation(
                request.message, request.key, decrypt=decrypting
            )
        except (ValueError, TypeError) as exc:
            _error(str(exc))
        return {"algorithm": "vigenere", **trace}

    _error("Supported simulation algorithms: MD5, S-DES, Vigenere, DES, RSA, Diffie-Hellman, SHA-1, DSS/DSA.")

# -------------------- Extended algorithms API --------------------
from app.services import extended_algorithms as ext
import json

@router.get('/api/v1/extended/algorithms', tags=['Algorithms'])
def extended_algorithms():
    return {
        'encryption': ['S-DES', 'DES-ECB', 'DES-CBC', 'Vigenere', 'RSA (educational)'],
        'hashing': ['MD5', 'SHA-1'],
        'signing': ['DSS (educational)'],
        'key_exchange': ['Diffie-Hellman'],
        'pipeline': ['S-DES', 'DES', 'Vigenere', 'MD5', 'SHA-1', 'RSA', 'DSS', 'Diffie-Hellman (context step)'],
        'files': ['DES file encryption/decryption', 'RSA+DES hybrid file encryption/decryption', 'Encrypt+Hash/Sign file mode', 'MD5/SHA-1 file hashing and integrity verification'],
        'notes': {
            'diffie_hellman': 'Key exchange/context step only; not a data encryption transform.',
            'rsa': 'Educational small-key RSA. Do not use for real data.',
            'dss': 'ECDSA/DSS uses demonstration defaults. Do not use for production.'
        }
    }

@router.post('/api/v1/des/encrypt', tags=['DES'])
def des_encrypt_api(request: dict):
    try:
        key = bytes.fromhex(str(request.get('key', '')))
        data = str(request.get('message', request.get('plaintext', ''))).encode('utf-8')
        result = ext.des_encrypt(data, key, request.get('mode', 'CBC'))
        return {'algorithm': 'DES', 'result': result}
    except (KeyError, ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post('/api/v1/des/decrypt', tags=['DES'])
def des_decrypt_api(request: dict):
    try:
        ciphertext = request.get('ciphertext')
        # Accept nested encrypt response shapes for convenience.
        if isinstance(ciphertext, dict):
            request = {**ciphertext, **request}
            ciphertext = request.get('ciphertext')
        if ciphertext is None and isinstance(request.get('result'), dict):
            nested = request['result']
            ciphertext = nested.get('ciphertext')
            request = {**nested, **request}
        mode = request.get('mode', 'CBC')
        iv = request.get('iv')
        key = bytes.fromhex(str(request.get('key', '')))
        plain = ext.des_decrypt(ciphertext, key, mode, iv_hex=iv)
        return {'algorithm': 'DES', 'result': plain.decode('utf-8'), 'mode': str(mode).upper()}
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail='Decryption produced invalid UTF-8 text. Wrong key/IV/mode or corrupted ciphertext.')
    except (KeyError, ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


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

@router.post('/api/v1/vigenere/encrypt', tags=['Vigenere'])
def vigenere_encrypt_api(request: dict):
    try:
        message = str(request.get('message', request.get('plaintext', '')))
        key = request.get('key', '')
        result = vigenere.crypt(message.encode('utf-8'), key).decode('utf-8')
        return {'algorithm': 'Vigenere', 'result': result}
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/vigenere/decrypt', tags=['Vigenere'])
def vigenere_decrypt_api(request: dict):
    try:
        message = str(request.get('ciphertext', request.get('message', '')))
        key = request.get('key', '')
        result = vigenere.crypt(message.encode('utf-8'), key, decrypt=True).decode('utf-8')
        return {'algorithm': 'Vigenere', 'result': result}
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post('/api/v1/pipeline/run', tags=['Pipeline'])
def pipeline_api(request: dict):
    """
    Run a sequence of cryptographic steps.

    Supported algorithms: SDES, DES, Vigenere, MD5, SHA-1, RSA, DSS, Diffie-Hellman (context step).
    Each step: {"algorithm": "...", "operation": "encrypt|decrypt|hash|sign|verify|generate", ...metadata}

    Valid combinations examples:
    - DES encrypt -> SHA-1 hash (ciphertext bytes hashed)
    - Vigenere encrypt -> Vigenere decrypt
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

@router.post('/api/v1/hash/sha1', tags=['Hashing'])
def sha1_api(request: dict):
    digest=sha1(request.get('message',''))
    return {'algorithm':'SHA-1','hash':digest,'hash_length':40}

@router.post('/api/v1/dss/keygen', tags=['DSS'])
def dss_keygen_api():
    return {'algorithm': 'DSS', **algorithms.dss_keygen()}

@router.post('/api/v1/dss/sign', tags=['DSS'])
def dss_sign_api(request: dict):
    try:
        signature = algorithms.dss_sign(request['message'], request['private_key'])
        return {'algorithm': 'DSS', 'signature': signature.hex()}
    except (KeyError,TypeError,ValueError) as e: raise HTTPException(status_code=400,detail=str(e))

@router.post('/api/v1/dss/verify', tags=['DSS'])
def dss_verify_api(request: dict):
    try:
        signature = bytes.fromhex(request['signature'])
        valid = algorithms.dss_verify(
            request['message'], signature, request['public_key']
        )
        return {'algorithm': 'DSS', 'valid': valid}
    except (KeyError,TypeError,ValueError) as e: raise HTTPException(status_code=400,detail=str(e))
