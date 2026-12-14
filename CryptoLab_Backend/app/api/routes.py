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
from app.services import sha1_dss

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
        "encryption": ["S-DES (single 8-bit block)", "RSA (educational integer)", "DES (ECB/CBC)", "AES-CBC"],
        "text_encryption": ["S-DES (UTF-8, no padding, hexadecimal ciphertext)"],
        "key_generation": ["RSA"],
        "simulation": ["MD5", "S-DES", "DES", "AES", "RSA", "Diffie-Hellman", "SHA-1", "SHA-256", "DSS"],
        "key_exchange": ["Diffie-Hellman"],
        "signing": ["DSS (educational)"],
        "pipeline": ["S-DES", "DES", "AES", "MD5", "SHA-1", "SHA-256", "RSA", "DSS", "Diffie-Hellman (context)"],
        "file_operations": ["DES file encrypt/decrypt", "Hybrid RSA+DES file encrypt/decrypt", "Encrypt+Hash/Sign file mode", "MD5/SHA-1/SHA-256 file hashing", "SHA-256 integrity verification"],
        "notes": [
            "MD5 is a one-way hash, not encryption.",
            "S-DES and educational RSA are not suitable for protecting real data.",
            "Diffie-Hellman creates a shared key; it does not encrypt messages.",
        ],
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
        "Supports MD5, S-DES, DES, AES, RSA, Diffie-Hellman, SHA-1, SHA-256, and DSS/DSA. "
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
                _error(f"S-DES simulation input must not exceed {_MAX_SDES_SIMULATION_BYTES} UTF-8 bytes.")
            ciphertext, _ = _sdes_encrypt_bytes(encoded, request.key)
            steps = [_step("UTF-8 encoding", "Encode the submitted text as UTF-8 bytes.", "submitted string", encoded.hex())]
            steps.append(_step("Block preparation", "UTF-8 encodes directly into complete 8-bit S-DES blocks, so no padding is added.", f"{len(encoded)} bytes", encoded.hex()))
            for block_number, value in enumerate(encoded):
                encrypted, block_steps = algorithms.sdes_block_trace(format(value, "08b"), request.key)
                steps.extend(_step(f"Byte block {block_number + 1}: {step['title']}", step["explanation"], step["input"], step["output"]) for step in block_steps)
                if encrypted != format(ciphertext[block_number], "08b"):
                    raise RuntimeError("S-DES trace output did not match encryption output.")
            steps.append(_step("Hexadecimal ciphertext", "Serialize encrypted bytes as lowercase hexadecimal.", f"{len(ciphertext)} encrypted bytes", ciphertext.hex()))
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
            result = algorithms.diffie_hellman(request.prime, request.base, request.private_a, request.private_b)
        except ValueError as exc:
            _error(str(exc))
        steps = [
            _step("Public parameters", "Use the submitted prime modulus and base.", f"prime={request.prime}, base={request.base}", f"prime={request.prime}, base={request.base}"),
            _step("Alice public value", "Calculate A = base^private_a mod prime.", f"{request.base}^{request.private_a} mod {request.prime}", str(result["public_a"])),
            _step("Bob public value", "Calculate B = base^private_b mod prime.", f"{request.base}^{request.private_b} mod {request.prime}", str(result["public_b"])),
            _step("Public value exchange", "Exchange A and B; private exponents are not exchanged.", f"A={result['public_a']}, B={result['public_b']}", f"Alice receives B={result['public_b']}; Bob receives A={result['public_a']}"),
            _step("Alice shared-secret calculation", "Calculate shared_a = B^private_a mod prime.", f"{result['public_b']}^{request.private_a} mod {request.prime}", str(result["shared_key_a"])),
            _step("Bob shared-secret calculation", "Calculate shared_b = A^private_b mod prime.", f"{result['public_a']}^{request.private_b} mod {request.prime}", str(result["shared_key_b"])),
            _step("Shared-secret comparison", "Compare the independently calculated values.", f"{result['shared_key_a']} and {result['shared_key_b']}", str(result["keys_match"])),
        ]
        return {"algorithm": "diffie-hellman", "steps": steps, "result": str(result["shared_key_a"]), **result}

    if algorithm == "des":
        if request.message is None:
            _error("message is required for DES simulation.")
        mode = (request.mode or "CBC").upper()
        if mode not in ("CBC", "ECB"):
            _error("DES mode must be CBC or ECB.")
        key_hex = request.key or "133457799BBCDFF1"
        try:
            key = bytes.fromhex(key_hex)
        except ValueError:
            _error("DES key must be valid hexadecimal.")
        if len(key) != 8:
            _error("DES key must be 8 bytes (16 hex characters).")
        iv_hex = request.iv
        if mode == "CBC":
            if iv_hex:
                try:
                    iv = bytes.fromhex(iv_hex)
                except ValueError:
                    _error("DES IV must be valid hexadecimal.")
                if len(iv) != 8:
                    _error("DES IV must be 8 bytes (16 hex chars).")
            else:
                iv = b"\x00" * 8
                iv_hex = iv.hex()
        else:
            iv = b""
            iv_hex = None
        data = request.message.encode("utf-8")
        enc = ext.des_encrypt(data, key, mode)
        # Recompute deterministically when IV was supplied/generated for simulation.
        if mode == "CBC":
            from Crypto.Cipher import DES as _DES
            padded = ext._pad(data, 8)
            ct = _DES.new(key, _DES.MODE_CBC, bytes.fromhex(iv_hex)).encrypt(padded)
            enc = {"ciphertext": (bytes.fromhex(iv_hex) + ct).hex(), "ciphertext_only": ct.hex(), "mode": mode, "iv": iv_hex, "round_keys": ext.des_round_keys(key)}
        steps = [
            _step("Input message", "Use the submitted plaintext message (UTF-8).", request.message, data.hex()),
            _step("DES key (hex)", "Use the supplied 8-byte DES key." + (" (default demo key used because none was supplied)" if request.key is None else ""), key_hex, key_hex),
            _step("Mode and IV", "Select DES mode and IV. CBC uses an IV; ECB does not.", f"mode={mode}, iv={iv_hex or 'none'}", f"mode={mode}, iv={iv_hex or 'none'}"),
            _step("Key schedule (PC-1, shifts, PC-2)", "Derive 16 round subkeys from the 64-bit key.", key_hex, "16 round keys generated"),
        ]
        for i, rk in enumerate(enc["round_keys"], 1):
            steps.append(_step(f"Round key {i}", "Subkey after PC-1, left shift schedule, and PC-2.", f"round={i}", rk))
        steps.append(_step("Padding (PKCS#7)", "Pad plaintext to an 8-byte block boundary.", f"{len(data)} bytes", ext._pad(data, 8).hex()))
        steps.append(_step("Initial/final permutation and Feistel rounds", "DES applies IP, 16 Feistel rounds (F-function with expansion, XOR, S-boxes, P-permutation), then FP. (Round keys shown above.)", f"mode={mode}", "16 rounds executed"))
        steps.append(_step("Ciphertext (hex)", "Final ciphertext bytes. For CBC this is IV + encrypted blocks (IV also shown separately).", enc.get("ciphertext_only", enc["ciphertext"]), enc["ciphertext"]))
        return {"algorithm": "des", "steps": steps, "result": enc["ciphertext"]}

    if algorithm == "aes":
        if request.message is None:
            _error("message is required for AES simulation.")
        key_hex = request.key or "00112233445566778899aabbccddeeff"
        try:
            key = bytes.fromhex(key_hex)
        except ValueError:
            _error("AES key must be valid hexadecimal.")
        if len(key) not in (16, 24, 32):
            _error("AES key must be 16, 24, or 32 bytes.")
        if request.iv:
            try:
                iv = bytes.fromhex(request.iv)
            except ValueError:
                _error("AES IV must be valid hexadecimal.")
            if len(iv) != 16:
                _error("AES IV must be 16 bytes (32 hex chars).")
        else:
            iv = b"\x01" * 16
        data = request.message.encode("utf-8")
        from Crypto.Cipher import AES as _AES
        padded = ext._pad(data, 16)
        ct = _AES.new(key, _AES.MODE_CBC, iv).encrypt(padded)
        nr = {16: 10, 24: 12, 32: 14}[len(key)]
        steps = [
            _step("Input message", "Use the submitted plaintext message (UTF-8).", request.message, data.hex()),
            _step("AES key", "Use the supplied AES key." + (" (default demo key used because none was supplied)" if request.key is None else ""), f"{len(key)*8}-bit key", key_hex),
            _step("IV (CBC)", "AES-CBC uses a 16-byte IV. For reproducible simulation a default IV is used when none is supplied.", request.iv or "(default demo IV)", iv.hex()),
            _step("Key expansion", f"Expand the {len(key)*8}-bit key into round keys for {nr} rounds.", f"Nk={len(key)//4}, Nr={nr}", f"{nr+1} round keys derived"),
            _step("Initial round", "AddRoundKey: XOR state with round key 0.", "state XOR round_key[0]", "initial state"),
        ]
        for r in range(1, nr):
            steps.append(_step(f"Round {r}", "SubBytes -> ShiftRows -> MixColumns -> AddRoundKey.", f"round={r}", "state transformed"))
        steps.append(_step(f"Round {nr} (final)", "SubBytes -> ShiftRows -> AddRoundKey (no MixColumns).", f"round={nr}", "final state"))
        steps.append(_step("Ciphertext (hex)", "Final ciphertext bytes. Format is IV + encrypted blocks (IV also shown separately).", ct.hex(), (iv + ct).hex()))
        return {"algorithm": "aes", "steps": steps, "result": (iv + ct).hex()}

    if algorithm in ("sha-1", "sha1"):
        if request.message is None:
            _error("message is required for SHA-1 simulation.")
        msg_bytes = request.message.encode("utf-8")
        digest = sha1_dss.sha1(msg_bytes)
        bit_len = len(msg_bytes) * 8
        padded_len = ((len(msg_bytes) + 1 + 8 + 63) // 64) * 64
        steps = [
            _step("Input (UTF-8)", "Encode the message as UTF-8 bytes.", request.message, msg_bytes.hex()),
            _step("Padding", "Append 0x80, then zeros, then 64-bit big-endian message length so total length is a multiple of 512 bits.", f"{bit_len} bits", f"padded to {padded_len} bytes ({padded_len//64} block(s))"),
            _step("Initialize hash state", "Set initial 32-bit words H0..H4.", "constants", "H0=67452301 H1=EFCDAB89 H2=98BADCFE H3=10325476 H4=C3D2E1F0"),
            _step("Process blocks", "For each 512-bit block: build 80-word schedule, run 80 rounds (f/k vary by round), add to state.", f"{padded_len//64} block(s)", "state updated"),
            _step("Final digest", "Concatenate H0..H4 as 160-bit hex digest.", "H0..H4", digest),
        ]
        return {"algorithm": "sha-1", "steps": steps, "result": digest}

    if algorithm in ("sha-256", "sha256"):
        if request.message is None:
            _error("message is required for SHA-256 simulation.")
        msg_bytes = request.message.encode("utf-8")
        digest = ext.sha256(msg_bytes)
        bit_len = len(msg_bytes) * 8
        padded_len = ((len(msg_bytes) + 1 + 8 + 63) // 64) * 64
        steps = [
            _step("Input (UTF-8)", "Encode the message as UTF-8 bytes.", request.message, msg_bytes.hex()),
            _step("Padding", "Append 0x80, zeros, and 64-bit big-endian length to reach a 512-bit multiple.", f"{bit_len} bits", f"padded to {padded_len} bytes ({padded_len//64} block(s))"),
            _step("Initialize hash state", "Set initial hash values H0..H7 (first 32 bits of fractional parts of sqrt of first 8 primes).", "constants", "H0..H7 initialized"),
            _step("Process blocks", "For each block: create 64-word message schedule, run 64 compression rounds, add to hash state.", f"{padded_len//64} block(s)", "state updated"),
            _step("Final digest", "Concatenate H0..H7 as 256-bit hex digest.", "H0..H7", digest),
        ]
        return {"algorithm": "sha-256", "steps": steps, "result": digest}

    if algorithm in ("dss", "dsa"):
        if request.message is None:
            _error("message is required for DSS/DSA simulation.")
        params = {"p": sha1_dss.P, "q": sha1_dss.Q, "g": sha1_dss.G}
        keypair = sha1_dss.dss_keygen()
        # deterministic-ish not possible with library? our sign uses random k; we expose actual values.
        signature = sha1_dss.dss_sign(request.message, keypair["private_key"])
        verified = sha1_dss.dss_verify(request.message, signature, keypair["public_key"])
        h = int(sha1_dss.sha1(request.message), 16) % params["q"]
        steps = [
            _step("Public parameters", "Use DSS/DSA parameters (small educational demo values).", f"p={params['p']}, q={params['q']}, g={params['g']}", f"p={params['p']}, q={params['q']}, g={params['g']}"),
            _step("Key generation", "Choose private key x and compute public key y = g^x mod p. (Server-generated demo key pair.)", "random x", f"x={keypair['private_key']}, y={keypair['public_key']}"),
            _step("Hash message", "Compute SHA-1 hash of the message and reduce mod q.", request.message, f"SHA-1={sha1_dss.sha1(request.message)}, h={h}"),
            _step("Sign", "Pick random k, compute r=(g^k mod p) mod q and s=k^-1(h + x*r) mod q. (Server-generated random k.)", f"h={h}, x={keypair['private_key']}", f"r={signature['r']}, s={signature['s']}"),
            _step("Verify", "Compute w=s^-1, u1=h*w mod q, u2=r*w mod q, v=((g^u1*y^u2) mod p) mod q; valid if v==r.", f"r={signature['r']}, s={signature['s']}, y={keypair['public_key']}", str(verified)),
        ]
        return {"algorithm": "dss", "steps": steps, "result": json.dumps({"signature": signature, "public_key": keypair["public_key"], "verified": verified}, sort_keys=True)}

    _error("Supported simulation algorithms: MD5, S-DES, DES, AES, RSA, Diffie-Hellman, SHA-1, SHA-256, DSS/DSA.")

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

@router.post('/api/v1/aes/encrypt', tags=['AES'])
def aes_encrypt_api(request: dict):
    try:
        result = ext.aes_encrypt(str(request.get('message', request.get('plaintext', ''))).encode(), bytes.fromhex(str(request.get('key', ''))))
        return {'algorithm': 'AES', 'result': result}
    except (KeyError, ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post('/api/v1/aes/decrypt', tags=['AES'])
def aes_decrypt_api(request: dict):
    try:
        ciphertext = request.get('ciphertext')
        if isinstance(ciphertext, dict):
            request = {**ciphertext, **request}
            ciphertext = request.get('ciphertext')
        if ciphertext is None and isinstance(request.get('result'), dict):
            nested = request['result']
            ciphertext = nested.get('ciphertext')
            request = {**nested, **request}
        plain = ext.aes_decrypt(ciphertext, bytes.fromhex(str(request.get('key', ''))), iv_hex=request.get('iv'))
        return {'algorithm': 'AES', 'result': plain.decode('utf-8'), 'mode': 'CBC'}
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail='Decryption produced invalid UTF-8 text. Wrong key/IV or corrupted ciphertext.')
    except (KeyError, ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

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
