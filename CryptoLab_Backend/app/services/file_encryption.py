"""File-oriented hybrid encryption helpers, separate from general algorithms."""

from Crypto.Cipher import PKCS1_OAEP
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes

from app.services.extended_algorithms import des_encrypt, des_decrypt, sha256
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
