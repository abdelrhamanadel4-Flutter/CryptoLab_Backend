"""Extended educational algorithms for CryptoLab. DES is implemented in app.algorithms.des; AES uses PyCryptodome."""
import hashlib, json, secrets
from app.algorithms import aes as aes_algorithm
from app.algorithms import des as des_algorithm
from app.simulation.pipeline_trace import PipelineTrace

def des_round_keys(key: bytes):
    return des_algorithm.round_keys(key)

def _pad(data, block):
    return aes_algorithm._pad(data, block)

def _unpad(data, block):
    return aes_algorithm._unpad(data, block)

def des_encrypt(data: bytes, key: bytes, mode='CBC', iv=None):
    return des_algorithm.encrypt(data, key, mode, iv=iv)


def des_decrypt(ciphertext_hex, key: bytes, mode='CBC', iv_hex=None):
    return des_algorithm.decrypt(ciphertext_hex, key, mode, iv_hex=iv_hex)

def aes_encrypt(data: bytes, key: bytes, iv=None):
    return aes_algorithm.encrypt(data, key, iv=iv)

def aes_decrypt(ciphertext_hex, key: bytes, iv_hex=None):
    return aes_algorithm.decrypt(ciphertext_hex, key, iv_hex=iv_hex)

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
    trace = PipelineTrace()

    for index, step in enumerate(steps, 1):
        algo = step["algorithm"]
        op = step["operation"]
        input_preview = _bytes_preview(current_bytes)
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
            error = str(exc)
            return trace.record_failure(index, algo, op, input_preview, error, metadata, context)

        trace.record_success(index, algo, op, input_preview, output_display, metadata)

    return trace.completed_result(current_bytes, _bytes_preview(current_bytes), context)

def _safe_filename(name: str, fallback: str = "file") -> str:
    from app.services.file_encryption import _safe_filename as safe_filename
    return safe_filename(name, fallback)


def hybrid_encrypt_file(data: bytes, original_filename: str = "file", rsa_public_key_pem: str | None = None):
    from app.services.file_encryption import hybrid_encrypt_file as encrypt_file
    return encrypt_file(data, original_filename, rsa_public_key_pem)


def hybrid_decrypt_file(bundle: dict, private_key_pem: str):
    from app.services.file_encryption import hybrid_decrypt_file as decrypt_file
    return decrypt_file(bundle, private_key_pem)
