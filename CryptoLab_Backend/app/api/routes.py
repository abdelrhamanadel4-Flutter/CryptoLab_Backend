import re

from fastapi import APIRouter, HTTPException

from app.schemas.crypto import (
    CryptoResponse,
    DecryptRequest,
    DecryptTextRequest,
    DecryptTextResponse,
    SimulationRequest,
    SimulationResponse,
    EncryptRequest,
    EncryptTextRequest,
    EncryptTextResponse,
    HashRequest,
    HashResponse,
    RSAKeygenRequest,
    RSAKeygenResponse,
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
                "result": str(algorithms.rsa_encrypt(message, public_key)),
                "public_key": public_key,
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
                "result": str(algorithms.rsa_decrypt(cipher, private_key)),
                "private_key": private_key,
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


@router.post(
    "/api/v1/keygen",
    response_model=RSAKeygenResponse,
    tags=["Key Generation"],
    summary="Generate an educational RSA key pair",
    description=(
        "Provide p and q together to use explicit educational primes, or omit both to generate demonstration primes. "
        "This unauthenticated educational RSA implementation is not production secure."
    ),
)
def keygen(request: RSAKeygenRequest):
    if request.algorithm.lower() != "rsa":
        _error("Supported key-generation algorithm: RSA")
    try:
        return algorithms.generate_rsa_keypair(request.p, request.q, request.e)
    except ValueError as exc:
        _error(str(exc))


@router.post(
    "/api/v1/simulate",
    response_model=SimulationResponse,
    response_model_exclude_none=True,
    tags=["Simulation"],
    summary="Simulate a supported cryptographic algorithm",
    description=(
        "Supports MD5, S-DES, RSA, and Diffie-Hellman. Omitting algorithm selects Diffie-Hellman "
        "and preserves the original prime/base/private_a/private_b request and public_a/shared_key response fields."
    ),
)
def simulate(request: SimulationRequest):
    algorithm = request.algorithm.lower().replace("_", "-")

    if algorithm == "md5":
        if request.message is None:
            _error("message is required for MD5 simulation.")
        _utf8_bytes(request.message)
        digest, steps = algorithms.md5_with_trace(request.message)
        return {"algorithm": "md5", "steps": steps, "result": digest}

    if algorithm in ("s-des", "sdes"):
        if request.message is None:
            _error("message is required for S-DES simulation.")
        if request.key is None:
            _error("key is required for S-DES simulation.")
        try:
            encoded = _text_bytes(request.message)
            if len(encoded) > _MAX_SDES_SIMULATION_BYTES:
                _error(
                    f"S-DES simulation input must not exceed "
                    f"{_MAX_SDES_SIMULATION_BYTES} UTF-8 bytes."
                )
            ciphertext, _ = _sdes_encrypt_bytes(encoded, request.key)
            steps = [
                _step("UTF-8 encoding", "Encode the submitted text as UTF-8 bytes.", "submitted string", encoded.hex()),
            ]
            steps.append(_step(
                "Block preparation",
                "UTF-8 encodes directly into complete 8-bit S-DES blocks, so no padding is added.",
                f"{len(encoded)} bytes",
                encoded.hex(),
            ))
            for block_number, value in enumerate(encoded):
                encrypted, block_steps = algorithms.sdes_block_trace(format(value, "08b"), request.key)
                steps.extend(
                    _step(
                        f"Byte block {block_number + 1}: {step['title']}",
                        step["explanation"],
                        step["input"],
                        step["output"],
                    )
                    for step in block_steps
                )
                if encrypted != format(ciphertext[block_number], "08b"):
                    raise RuntimeError("S-DES trace output did not match encryption output.")
            steps.append(_step(
                "Hexadecimal ciphertext",
                "Serialize encrypted bytes as lowercase hexadecimal.",
                f"{len(ciphertext)} encrypted bytes",
                ciphertext.hex(),
            ))
            return {"algorithm": "s-des", "steps": steps, "result": ciphertext.hex()}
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
        ciphertext, encrypt_steps = algorithms.modular_exponentiation_trace(
            message, public_key["e"], public_key["n"]
        )
        decrypted, decrypt_steps = algorithms.modular_exponentiation_trace(
            ciphertext, private_key["d"], private_key["n"]
        )
        steps = [
            _step(
                "RSA key generation",
                "Compute n=p*q, phi=(p-1)*(q-1), and the modular inverse d of e modulo phi.",
                f"p={p}, q={q}, e={e}",
                f"public_key={public_key}, private_key={private_key}, phi={(p - 1) * (q - 1)}",
            ),
            _step(
                "RSA plaintext",
                "Use the submitted integer message, which must be smaller than n.",
                message,
                message,
            ),
        ]
        steps.extend(encrypt_steps)
        steps.append(_step(
            "RSA encryption result",
            "Calculate c = m^e mod n.",
            f"{message}^{public_key['e']} mod {public_key['n']}",
            ciphertext,
        ))
        steps.extend(decrypt_steps)
        steps.append(_step(
            "RSA decryption result",
            "Calculate m = c^d mod n and compare it with the original integer.",
            f"{ciphertext}^{private_key['d']} mod {private_key['n']}",
            decrypted,
        ))
        return {
            "algorithm": "rsa",
            "steps": steps,
            "result": str(decrypted),
        }

    if algorithm in ("diffie-hellman", "dh"):
        try:
            result = algorithms.diffie_hellman(
                request.prime, request.base, request.private_a, request.private_b
            )
        except ValueError as exc:
            _error(str(exc))
        steps = [
            _step(
                "Public parameters",
                "Use the submitted prime modulus and base.",
                f"prime={request.prime}, base={request.base}",
                f"prime={request.prime}, base={request.base}",
            ),
            _step(
                "Alice public value",
                "Calculate A = base^private_a mod prime.",
                f"{request.base}^{request.private_a} mod {request.prime}",
                result["public_a"],
            ),
            _step(
                "Bob public value",
                "Calculate B = base^private_b mod prime.",
                f"{request.base}^{request.private_b} mod {request.prime}",
                result["public_b"],
            ),
            _step(
                "Public value exchange",
                "Exchange A and B; private exponents are not exchanged.",
                f"A={result['public_a']}, B={result['public_b']}",
                f"Alice receives B={result['public_b']}; Bob receives A={result['public_a']}",
            ),
            _step(
                "Alice shared-secret calculation",
                "Calculate shared_a = B^private_a mod prime.",
                f"{result['public_b']}^{request.private_a} mod {request.prime}",
                result["shared_key_a"],
            ),
            _step(
                "Bob shared-secret calculation",
                "Calculate shared_b = A^private_b mod prime.",
                f"{result['public_a']}^{request.private_b} mod {request.prime}",
                result["shared_key_b"],
            ),
            _step(
                "Shared-secret comparison",
                "Compare the independently calculated values.",
                f"{result['shared_key_a']} and {result['shared_key_b']}",
                result["keys_match"],
            ),
        ]
        return {
            "algorithm": "diffie-hellman",
            "steps": steps,
            "result": str(result["shared_key_a"]),
            **result,
        }

    _error("Supported simulation algorithms: MD5, S-DES, RSA, Diffie-Hellman.")
