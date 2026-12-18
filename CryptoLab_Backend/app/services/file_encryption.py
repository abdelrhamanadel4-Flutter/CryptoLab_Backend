"""File-oriented hybrid encryption helpers, separate from general algorithms."""

import hashlib

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from app.algorithms.hashes import md5, sha1
from app.services.extended_algorithms import des_encrypt, des_decrypt


def hash_file_data(data: bytes, algorithm: str, allow_legacy=False):
    normalized = str(algorithm or "").lower().strip().replace("-", "")
    if normalized == "md5":
        return "MD5", md5(data)
    if normalized == "sha1":
        return "SHA-1", sha1(data)
    if normalized == "sha256" and allow_legacy:
        return "SHA-256", hashlib.sha256(data).hexdigest()
    raise ValueError("File integrity algorithm must be MD5 or SHA-1.")


def _safe_filename(name: str, fallback: str = "file") -> str:
    """Prevent path traversal and unsafe header characters."""
    name = (name or fallback).replace("\\", "/").split("/")[-1].strip()
    name = "".join(ch for ch in name if ch not in "\r\n\t\";" and ord(ch) >= 32)
    name = name.strip(". ") or fallback
    return name[:255]


def hybrid_encrypt_file(
    data: bytes,
    original_filename: str = "file",
    rsa_public_key_pem: str | None = None,
    hash_algorithm: str = "sha1",
):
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
    hash_name, digest = hash_file_data(bytes(data), hash_algorithm)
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
        'hash_algorithm': hash_name,
        'hash': digest,
        'integrity': {'algorithm': hash_name, 'value': digest}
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


def hybrid_decrypt_file(bundle: dict, private_key_pem: str, verify_integrity=True):
    """Decrypt hybrid package. Private key must be provided separately."""
    if not isinstance(bundle, dict):
        raise ValueError("Encrypted package must be a JSON object.")
    if not private_key_pem:
        raise ValueError("RSA private key is required for hybrid decryption.")
    try:
        private = RSA.import_key(private_key_pem)
    except Exception as exc:
        raise ValueError(f"Invalid RSA private key: {exc}")

    required = ['ciphertext', 'encrypted_key']
    missing = [k for k in required if k not in bundle]
    if missing:
        raise ValueError(f"Corrupted or incomplete package. Missing fields: {', '.join(missing)}")

    try:
        key = PKCS1_OAEP.new(private).decrypt(bytes.fromhex(bundle['encrypted_key']))
    except Exception as exc:
        raise ValueError(f"Failed to decrypt DES session key with provided RSA private key: {exc}")

    try:
        mode = bundle.get('des_mode') or bundle.get('mode', 'CBC')
        if mode not in ('CBC', 'ECB'):
            mode = 'CBC'
        data = des_decrypt(bundle['ciphertext'], key, mode, iv_hex=bundle.get('iv'))
    except Exception as exc:
        raise ValueError(f"Failed to decrypt file data: {exc}")

    if not verify_integrity:
        return {
            'data': data,
            'original_filename': _safe_filename(bundle.get('original_filename', 'decrypted_file')),
            'integrity_verified': False,
            'hash_algorithm': None,
            'hash': None,
        }

    integrity = bundle.get('integrity') or {}
    expected = bundle.get('hash') or bundle.get('sha256') or integrity.get('value')
    if not expected:
        raise ValueError("Encrypted package is missing file integrity metadata.")
    algorithm = bundle.get('hash_algorithm') or integrity.get('algorithm')
    if not algorithm and 'sha256' in bundle:
        algorithm = 'sha256'
    if not algorithm:
        raise ValueError("Encrypted package is missing its integrity algorithm.")
    hash_name, actual = hash_file_data(data, algorithm, allow_legacy=True)
    if actual != expected:
        raise ValueError('Integrity verification failed: decrypted file hash does not match the package.')
    return {
        'data': data,
        'original_filename': _safe_filename(bundle.get('original_filename', 'decrypted_file')),
        'integrity_verified': True,
        'hash_algorithm': hash_name,
        'hash': actual,
    }
