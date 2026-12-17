"""Extended educational algorithms for CryptoLab. DES/AES use PyCryptodome primitives."""
import hashlib, json, secrets
from Crypto.Cipher import DES, AES, PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

# DES key schedule tables (FIPS 46-3)
PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]

def des_round_keys(key: bytes):
    if len(key) != 8: raise ValueError('DES key must be exactly 8 bytes.')
    bits = ''.join(f'{b:08b}' for b in key)
    perm = ''.join(bits[i-1] for i in PC1)
    c,d=perm[:28],perm[28:]
    keys=[]
    for shift in SHIFTS:
        c,d=c[shift:]+c[:shift],d[shift:]+d[:shift]
        cd=c+d
        keys.append(''.join(cd[i-1] for i in PC2))
    return keys

def _pad(data, block):
    n=block-len(data)%block
    return data+bytes([n])*n

def _unpad(data, block):
    if not data or len(data)%block: raise ValueError('Invalid padded data.')
    n=data[-1]
    if n<1 or n>block or data[-n:] != bytes([n])*n: raise ValueError('Invalid padding or wrong key.')
    return data[:-n]

def des_encrypt(data: bytes, key: bytes, mode='CBC'):
    if len(key) != 8:
        raise ValueError('DES key must be 8 bytes (16 hex characters).')
    mode = str(mode).upper()
    padded = _pad(data, 8)
    if mode == 'CBC':
        iv = get_random_bytes(8)
        encrypted = DES.new(key, DES.MODE_CBC, iv).encrypt(padded)
        # Canonical format: ciphertext = IV + encrypted blocks (hex). IV is also returned separately.
        return {'ciphertext': (iv + encrypted).hex(), 'ciphertext_only': encrypted.hex(), 'mode': mode, 'iv': iv.hex(), 'round_keys': des_round_keys(key)}
    if mode == 'ECB':
        encrypted = DES.new(key, DES.MODE_ECB).encrypt(padded)
        return {'ciphertext': encrypted.hex(), 'ciphertext_only': encrypted.hex(), 'mode': mode, 'iv': None, 'round_keys': des_round_keys(key)}
    raise ValueError('DES mode must be ECB or CBC.')

def des_decrypt(ciphertext_hex, key: bytes, mode='CBC', iv_hex=None):
    if len(key) != 8:
        raise ValueError('DES key must be 8 bytes (16 hex characters).')
    try:
        raw = bytes.fromhex(str(ciphertext_hex).strip())
    except ValueError as exc:
        raise ValueError('Ciphertext must be valid hexadecimal.') from exc
    mode = str(mode).upper()
    iv = None
    if iv_hex:
        try:
            iv = bytes.fromhex(str(iv_hex).strip())
        except ValueError as exc:
            raise ValueError('IV must be valid hexadecimal.') from exc

    if mode == 'CBC':
        if iv is not None:
            if len(iv) != 8:
                raise ValueError('DES-CBC IV must be 8 bytes (16 hex chars).')
            # Accept either ciphertext-only + iv, or full ciphertext that already includes iv prefix.
            if len(raw) >= 16 and len(raw) % 8 == 0 and raw[:8] == iv:
                encrypted = raw[8:]
            else:
                encrypted = raw
        else:
            if len(raw) < 16 or len(raw) % 8 != 0:
                raise ValueError('Invalid DES-CBC ciphertext.')
            iv, encrypted = raw[:8], raw[8:]
        if len(encrypted) == 0 or len(encrypted) % 8 != 0:
            raise ValueError('Invalid DES-CBC ciphertext length.')
        plain = DES.new(key, DES.MODE_CBC, iv).decrypt(encrypted)
    elif mode == 'ECB':
        if not raw or len(raw) % 8 != 0:
            raise ValueError('Invalid DES-ECB ciphertext.')
        plain = DES.new(key, DES.MODE_ECB).decrypt(raw)
    else:
        raise ValueError('DES mode must be ECB or CBC.')
    try:
        return _unpad(plain, 8)
    except ValueError as exc:
        raise ValueError('Invalid padding or wrong key/mode/IV.') from exc

def aes_encrypt(data: bytes, key: bytes):
    if len(key) not in (16, 24, 32):
        raise ValueError('AES key must be 16, 24, or 32 bytes.')
    iv = get_random_bytes(16)
    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(_pad(data, 16))
    # Canonical format: ciphertext = IV + encrypted blocks (hex). IV is also returned separately.
    return {'ciphertext': (iv + encrypted).hex(), 'ciphertext_only': encrypted.hex(), 'iv': iv.hex(), 'mode': 'CBC', 'key_size': len(key) * 8}

def aes_decrypt(ciphertext_hex, key: bytes, iv_hex=None):
    if len(key) not in (16, 24, 32):
        raise ValueError('AES key must be 16, 24, or 32 bytes.')
    try:
        raw = bytes.fromhex(str(ciphertext_hex).strip())
    except ValueError as exc:
        raise ValueError('Ciphertext must be valid hexadecimal.') from exc
    iv = None
    if iv_hex:
        try:
            iv = bytes.fromhex(str(iv_hex).strip())
        except ValueError as exc:
            raise ValueError('IV must be valid hexadecimal.') from exc
        if len(iv) != 16:
            raise ValueError('AES-CBC IV must be 16 bytes (32 hex chars).')
        if len(raw) >= 32 and len(raw) % 16 == 0 and raw[:16] == iv:
            encrypted = raw[16:]
        else:
            encrypted = raw
    else:
        if len(raw) < 32 or len(raw) % 16 != 0:
            raise ValueError('Invalid AES ciphertext.')
        iv, encrypted = raw[:16], raw[16:]
    if len(encrypted) == 0 or len(encrypted) % 16 != 0:
        raise ValueError('Invalid AES ciphertext length.')
    try:
        return _unpad(AES.new(key, AES.MODE_CBC, iv).decrypt(encrypted), 16)
    except ValueError as exc:
        raise ValueError('Invalid padding or wrong key/IV.') from exc

def sha256(data: bytes):
    """Compatibility wrapper around the educational shared SHA-256."""
    from app.algorithms.hashes import sha256 as sha256_educational
    return sha256_educational(data)

# -------------------- Pipeline Engine --------------------

PIPELINE_ALGORITHMS = {
    "SDES", "DES", "AES", "MD5", "SHA1", "SHA256",
    "RSA", "DSS", "DIFFIEHELLMAN", "DH"
}

# Algorithms that produce/consume binary-friendly data in this pipeline.
ENCRYPTION_ALGOS = {"SDES", "DES", "AES", "RSA"}
HASH_ALGOS = {"MD5", "SHA1", "SHA256"}
SIGN_ALGOS = {"DSS"}
CONTEXT_ALGOS = {"DIFFIEHELLMAN", "DH"}


def _normalize_algo(name: str) -> str:
    return str(name or "").upper().replace("-", "").replace("_", "").replace(" ", "")


def _pipeline_input_to_bytes(data, encoding: str = "utf-8") -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, str):
        if encoding.lower() in ("hex", "base16"):
            return bytes.fromhex(data)
        return data.encode(encoding)
    if isinstance(data, (int, float)):
        return str(data).encode("utf-8")
    if isinstance(data, dict):
        return json.dumps(data, sort_keys=True).encode("utf-8")
    raise ValueError("Pipeline input must be text, bytes, number, or JSON-compatible object.")


def _bytes_preview(data: bytes, limit: int = 120) -> str:
    if len(data) <= limit:
        try:
            return data.decode("utf-8")
        except UnicodeDecodeError:
            return data.hex()
    return data[:limit].hex() + f"... ({len(data)} bytes)"


def _validate_pipeline_steps(steps: list):
    if not isinstance(steps, list) or not steps:
        raise ValueError("Pipeline steps must be a non-empty list.")
    normalized = []
    for i, step in enumerate(steps, 1):
        if not isinstance(step, dict):
            raise ValueError(f"Step {i} must be an object.")
        algo = _normalize_algo(step.get("algorithm"))
        if not algo:
            raise ValueError(f"Step {i} is missing 'algorithm'.")
        if algo not in PIPELINE_ALGORITHMS:
            raise ValueError(f"Unsupported pipeline algorithm: {step.get('algorithm')}")
        op = str(step.get("operation", "")).lower().strip()

        # Default operations
        if not op:
            if algo in HASH_ALGOS:
                op = "hash"
            elif algo in SIGN_ALGOS:
                op = "sign"
            elif algo in CONTEXT_ALGOS:
                op = "generate"
            elif algo in {"DES", "AES"}:
                op = "encrypt"
            elif algo == "SDES":
                op = "encrypt"
            elif algo == "RSA":
                op = "encrypt"
            step["operation"] = op

        if algo in HASH_ALGOS and op not in ("hash",):
            raise ValueError(f"Step {i} ({algo}): hash algorithms only support operation 'hash'.")
        if algo in {"DES", "AES", "SDES", "RSA"} and op not in ("encrypt", "decrypt"):
            raise ValueError(f"Step {i} ({algo}): operation must be 'encrypt' or 'decrypt'.")
        if algo == "DSS" and op not in ("sign", "verify"):
            raise ValueError(f"Step {i} ({algo}): operation must be 'sign' or 'verify'.")
        if algo in CONTEXT_ALGOS and op not in ("generate", "context"):
            raise ValueError(f"Step {i} ({algo}): Diffie-Hellman supports 'generate'/'context' as a key-generation/context step, not data encryption.")

        # Key/config validation
        if algo in {"DES"} and op in ("encrypt", "decrypt"):
            key = step.get("key")
            if not key:
                raise ValueError(f"Step {i} (DES): 'key' (16 hex chars / 8 bytes) is required.")
            key_bytes = bytes.fromhex(str(key))
            if len(key_bytes) != 8:
                raise ValueError(f"Step {i} (DES): key must be 8 bytes (16 hex chars).")
            mode = str(step.get("mode", "CBC")).upper()
            if mode not in ("CBC", "ECB"):
                raise ValueError(f"Step {i} (DES): mode must be CBC or ECB.")
        if algo == "AES" and op in ("encrypt", "decrypt"):
            key = step.get("key")
            if not key:
                raise ValueError(f"Step {i} (AES): 'key' is required.")
            key_bytes = bytes.fromhex(str(key))
            if len(key_bytes) not in (16, 24, 32):
                raise ValueError(f"Step {i} (AES): key must be 16, 24, or 32 bytes.")
        if algo == "SDES":
            key = step.get("key", "")
            if not isinstance(key, str) or len(key) != 10 or any(c not in "01" for c in key):
                raise ValueError(f"Step {i} (S-DES): key must be exactly 10 binary digits.")
        if algo == "RSA":
            if op == "encrypt":
                if not step.get("public_key") and not (step.get("p") and step.get("q") and step.get("e")):
                    # allow auto keygen for demo but make it explicit in metadata; still valid
                    pass
            if op == "decrypt":
                if not step.get("private_key") and not (step.get("p") and step.get("q") and step.get("e")):
                    raise ValueError(f"Step {i} (RSA): decryption requires 'private_key' or p,q,e parameters.")
        if algo == "DSS":
            if op == "sign" and not step.get("private_key"):
                raise ValueError(f"Step {i} (DSS): signing requires 'private_key'.")
            if op == "verify" and not (step.get("public_key") and step.get("signature")):
                raise ValueError(f"Step {i} (DSS): verification requires 'public_key' and 'signature'.")

        normalized.append({**step, "algorithm": algo, "operation": op})
    return normalized


def run_pipeline(data, steps: list):
    """Execute a sequence of cryptographic steps.

    Supported algorithms: SDES, DES, AES, MD5, SHA-1, SHA-256, RSA (encrypt/decrypt),
    DSS (sign/verify). Diffie-Hellman is supported as a key-generation/context step.

    Notes:
    - Hash steps output hex digests (text). That digest becomes the next step input.
    - DES/AES encrypt output ciphertext hex bytes; decrypt expects hex ciphertext input.
    - S-DES operates on UTF-8 bytes and outputs ciphertext bits; decrypt expects bit string.
    - RSA here is educational integer RSA for small numeric/text demo values.
    - DSS signs the current data (as UTF-8 text/hex string) and returns signature metadata.
    """
    from app.services.algorithms import (
        sdes_encrypt_text, sdes_decrypt_text, rsa_keygen as _rsa_keygen,
        rsa_encrypt_number, rsa_decrypt_number
    )
    from app.algorithms.sha1 import sha1 as _sha1
    from app.services.algorithms import dss_sign as _dss_sign, dss_verify as _dss_verify

    if data is None or (isinstance(data, str) and data == "" and not steps):
        raise ValueError("Pipeline input data is required.")
    steps = _validate_pipeline_steps(steps)

    context = {}
    current_bytes = _pipeline_input_to_bytes(data)
    current_display = data if isinstance(data, str) else _bytes_preview(current_bytes)
    history = []

    for index, step in enumerate(steps, 1):
        algo = step["algorithm"]
        op = step["operation"]
        input_preview = _bytes_preview(current_bytes)
        status = "ok"
        error = None
        output_display = None
        metadata = {"operation": op}

        try:
            if algo == "SHA256":
                digest = sha256(current_bytes)
                current_bytes = digest.encode("utf-8")
                output_display = digest
                metadata.update({"hash_length": 64})

            elif algo == "MD5":
                from app.algorithms.hashes import md5 as md5_educational
                digest = md5_educational(current_bytes)
                current_bytes = digest.encode("utf-8")
                output_display = digest
                metadata.update({"hash_length": 32})

            elif algo == "SHA1":
                digest = _sha1(current_bytes)
                current_bytes = digest.encode("utf-8")
                output_display = digest
                metadata.update({"hash_length": 40})

            elif algo == "DES":
                key = bytes.fromhex(str(step["key"]))
                mode = str(step.get("mode", "CBC")).upper()
                if op == "encrypt":
                    result = des_encrypt(current_bytes, key, mode)
                    # Carry raw ciphertext bytes for hashing/binary steps; also keep hex in metadata/display.
                    current_bytes = bytes.fromhex(result["ciphertext"])
                    output_display = result["ciphertext"]
                    metadata.update({"mode": mode, "iv": result.get("iv"), "ciphertext_hex": result["ciphertext"]})
                else:
                    # Decrypt expects hex ciphertext. Accept hex text or raw bytes from previous encrypt step.
                    try:
                        ciphertext_hex = current_bytes.decode("utf-8").strip()
                        # ensure it's hex
                        bytes.fromhex(ciphertext_hex)
                    except Exception:
                        ciphertext_hex = current_bytes.hex()
                    plain = des_decrypt(ciphertext_hex, key, mode)
                    current_bytes = plain
                    output_display = _bytes_preview(plain)
                    metadata.update({"mode": mode, "output_bytes": len(plain)})

            elif algo == "AES":
                key = bytes.fromhex(str(step["key"]))
                if op == "encrypt":
                    result = aes_encrypt(current_bytes, key)
                    current_bytes = bytes.fromhex(result["ciphertext"])
                    output_display = result["ciphertext"]
                    metadata.update({"iv": result.get("iv"), "key_size": len(key) * 8, "ciphertext_hex": result["ciphertext"]})
                else:
                    try:
                        ciphertext_hex = current_bytes.decode("utf-8").strip()
                        bytes.fromhex(ciphertext_hex)
                    except Exception:
                        ciphertext_hex = current_bytes.hex()
                    plain = aes_decrypt(ciphertext_hex, key)
                    current_bytes = plain
                    output_display = _bytes_preview(plain)
                    metadata.update({"key_size": len(key) * 8, "output_bytes": len(plain)})

            elif algo == "SDES":
                key = step["key"]
                if op == "encrypt":
                    text = current_bytes.decode("utf-8")
                    result = sdes_encrypt_text(text, key)
                    # carry ciphertext bits as text for next step
                    current_bytes = result["ciphertext"].encode("utf-8")
                    output_display = result["ciphertext"]
                    metadata.update({"original_length": result["original_length"], "encoding": result["encoding"]})
                    context["sdes_original_length"] = result["original_length"]
                else:
                    cipher_bits = current_bytes.decode("utf-8").strip()
                    original_length = step.get("original_length", context.get("sdes_original_length"))
                    if original_length is None:
                        raise ValueError("S-DES decryption requires 'original_length' in step or prior S-DES encrypt context.")
                    plain = sdes_decrypt_text(cipher_bits, key, int(original_length))
                    current_bytes = plain.encode("utf-8")
                    output_display = plain
                    metadata.update({"original_length": int(original_length)})

            elif algo == "RSA":
                if op == "encrypt":
                    # Educational RSA: encrypt numeric value or each byte? We'll support integer message.
                    public_key = step.get("public_key")
                    if public_key:
                        pub = {"e": int(public_key["e"]), "n": int(public_key["n"])}
                        priv = step.get("private_key")
                        params = step.get("parameters")
                    else:
                        p = step.get("p")
                        q = step.get("q")
                        e = step.get("e")
                        pub, priv, params = _rsa_keygen(p, q, e)
                    message_text = current_bytes.decode("utf-8").strip()
                    if not message_text.isdigit():
                        raise ValueError("Educational RSA pipeline encrypt expects a numeric plaintext (integer string).")
                    message_num = int(message_text)
                    if message_num < 0 or message_num >= pub["n"]:
                        raise ValueError(f"RSA message must be between 0 and {pub['n'] - 1}.")
                    cipher_num = rsa_encrypt_number(message_num, pub)
                    current_bytes = str(cipher_num).encode("utf-8")
                    output_display = str(cipher_num)
                    metadata.update({"public_key": pub})
                    if priv:
                        metadata["private_key"] = priv  # educational/demo only
                    if params:
                        metadata["parameters"] = params
                    context["rsa_public_key"] = pub
                    if priv:
                        context["rsa_private_key"] = priv
                else:
                    private_key = step.get("private_key")
                    if private_key:
                        priv = {"d": int(private_key["d"]), "n": int(private_key["n"])}
                    else:
                        p = step.get("p"); q = step.get("q"); e = step.get("e")
                        _, priv, _ = _rsa_keygen(p, q, e)
                    cipher_text = current_bytes.decode("utf-8").strip()
                    if not cipher_text.isdigit():
                        raise ValueError("Educational RSA pipeline decrypt expects a numeric ciphertext.")
                    cipher_num = int(cipher_text)
                    if cipher_num < 0 or cipher_num >= priv["n"]:
                        raise ValueError(f"RSA ciphertext must be between 0 and {priv['n'] - 1}.")
                    plain_num = rsa_decrypt_number(cipher_num, priv)
                    current_bytes = str(plain_num).encode("utf-8")
                    output_display = str(plain_num)
                    metadata.update({"private_key": {"d": priv["d"], "n": priv["n"]}})

            elif algo == "DSS":
                message = current_bytes.decode("utf-8")
                if op == "sign":
                    signature = _dss_sign(message, step["private_key"]).hex()
                    # keep message as current bytes but expose signature
                    output_display = signature
                    metadata.update({
                        "signature": signature,
                        "message_hash_sha1": _sha1(current_bytes),
                    })
                    context["dss_signature"] = signature
                    # pipeline data remains the signed message
                else:
                    public_key = step["public_key"]
                    signature = bytes.fromhex(step["signature"])
                    valid = _dss_verify(message, signature, public_key)
                    output_display = "valid" if valid else "invalid"
                    metadata.update({"signature": step["signature"], "public_key": public_key, "valid": valid})
                    if not valid:
                        raise ValueError("DSS signature verification failed.")

            elif algo in ("DIFFIEHELLMAN", "DH"):
                # Context/key-generation step; does not transform the data payload.
                from app.services.algorithms import dh_full_exchange
                result = dh_full_exchange(step.get("prime"), step.get("base"))
                context["diffie_hellman"] = result
                output_display = f"shared_secret={result['shared_key_a']}"
                metadata.update({
                    "prime": result["prime"],
                    "base": result["base"],
                    "public_a": result["public_a"],
                    "public_b": result["public_b"],
                    "shared_key_a": result["shared_key_a"],
                    "shared_key_b": result["shared_key_b"],
                    "keys_match": result["keys_match"],
                    "note": "Diffie-Hellman is a key-exchange/context step, not a data encryption step."
                })

            else:
                raise ValueError(f"Unsupported pipeline algorithm: {algo}")

        except Exception as exc:
            status = "error"
            error = str(exc)
            history.append({
                "step": index,
                "algorithm": algo,
                "operation": op,
                "status": status,
                "input": input_preview,
                "output": None,
                "error": error,
                "metadata": metadata,
            })
            return {
                "ok": False,
                "status": "failed",
                "result": None,
                "final_output": None,
                "failed_step": index,
                "error": error,
                "intermediate_results": history,
                "steps": history,
                "context": {k: v for k, v in context.items() if k != "rsa_private_key"},
            }

        history.append({
            "step": index,
            "algorithm": algo,
            "operation": op,
            "status": status,
            "input": input_preview,
            "output": output_display,
            "error": error,
            "metadata": metadata,
        })

    final_output = _bytes_preview(current_bytes)
    # Preserve old "result" key for backward compatibility (was hex of current bytes)
    legacy_result = current_bytes.hex()
    return {
        "ok": True,
        "status": "completed",
        "result": legacy_result,
        "final_output": final_output,
        "final_output_hex": current_bytes.hex(),
        "intermediate_results": history,
        "steps": history,
        "context": {k: v for k, v in context.items() if k != "rsa_private_key"},
    }

def _safe_filename(name: str, fallback: str = "file") -> str:
    """Prevent path traversal and unsafe header characters."""
    name = (name or fallback).replace("\\", "/").split("/")[-1].strip()
    name = "".join(ch for ch in name if ch not in "\r\n\t\";" and ord(ch) >= 32)
    name = name.strip(". ") or fallback
    return name[:255]


def hybrid_encrypt_file(data: bytes, original_filename: str = "file", rsa_public_key_pem: str | None = None):
    """Hybrid encrypt: DES-CBC encrypts file bytes; RSA-OAEP encrypts DES session key.

    SECURITY: The RSA private key is NEVER stored in the package.
    """
    if not isinstance(data, (bytes, bytearray)):
        raise ValueError("File data must be bytes.")
    des_key = get_random_bytes(8)
    encrypted = des_encrypt(bytes(data), des_key, 'CBC')

    if rsa_public_key_pem:
        try:
            rsa_key = RSA.import_key(rsa_public_key_pem)
        except Exception as exc:
            raise ValueError(f"Invalid RSA public key: {exc}")
    else:
        # Educational convenience: generate a keypair but DO NOT store private key in package.
        # Caller must capture the returned private key separately.
        rsa_key = RSA.generate(2048)

    wrapped = PKCS1_OAEP.new(rsa_key.publickey()).encrypt(des_key)
    bundle = {
        'algorithm': 'RSA-OAEP+DES-CBC',
        'version': 2,
        'original_filename': _safe_filename(original_filename),
        'original_size': len(data),
        'ciphertext': encrypted['ciphertext'],
        'mode': 'CBC',
        'iv': encrypted.get('iv'),
        'encrypted_key': wrapped.hex(),
        'public_key': rsa_key.publickey().export_key().decode(),
        'sha256': sha256(bytes(data)),
        'integrity': {'algorithm': 'SHA-256', 'value': sha256(bytes(data))}
    }
    # Return private key separately ONLY when server generated it (for demo workflow).
    # Never include it in the bundle.
    result = {'bundle': bundle}
    if not rsa_public_key_pem:
        result['generated_private_key_pem'] = rsa_key.export_key().decode()
        result['note'] = (
            'A demo RSA key pair was generated. The private key is returned separately and must NOT '
            'be stored inside the encrypted package. Save it securely for decryption.'
        )
    return result


def hybrid_decrypt_file(bundle: dict, private_key_pem: str):
    """Decrypt hybrid package. Private key must be provided separately."""
    if not isinstance(bundle, dict):
        raise ValueError("Encrypted package must be a JSON object.")
    if not private_key_pem:
        raise ValueError("RSA private key is required for hybrid decryption.")
    try:
        private = RSA.import_key(private_key_pem)
    except Exception as exc:
        raise ValueError(f"Invalid RSA private key: {exc}")

    required = ['ciphertext', 'encrypted_key', 'sha256']
    missing = [k for k in required if k not in bundle]
    if missing:
        raise ValueError(f"Corrupted or incomplete package. Missing fields: {', '.join(missing)}")

    try:
        key = PKCS1_OAEP.new(private).decrypt(bytes.fromhex(bundle['encrypted_key']))
    except Exception as exc:
        raise ValueError(f"Failed to decrypt DES session key with provided RSA private key: {exc}")

    try:
        data = des_decrypt(bundle['ciphertext'], key, bundle.get('mode', 'CBC'))
    except Exception as exc:
        raise ValueError(f"Failed to decrypt file data: {exc}")

    expected = bundle.get('sha256') or (bundle.get('integrity') or {}).get('value')
    if not expected:
        raise ValueError("Encrypted package is missing SHA-256 integrity metadata.")
    actual = sha256(data)
    if actual != expected:
        raise ValueError('Integrity verification failed: decrypted file hash does not match expected SHA-256.')
    return {
        'data': data,
        'original_filename': _safe_filename(bundle.get('original_filename', 'decrypted_file')),
        'integrity_verified': True,
        'sha256': actual,
    }
