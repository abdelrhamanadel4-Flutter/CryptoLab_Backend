"""AES-CBC helpers using PyCryptodome, with the backend's hex response format."""

from Crypto.Cipher import AES
from Crypto.Random import get_random_bytes


def _pad(data, block_size):
    amount = block_size - len(data) % block_size
    return data + bytes([amount]) * amount


def _unpad(data, block_size):
    if not data or len(data) % block_size:
        raise ValueError("Invalid padded data.")
    amount = data[-1]
    if amount < 1 or amount > block_size or data[-amount:] != bytes([amount]) * amount:
        raise ValueError("Invalid padding or wrong key.")
    return data[:-amount]


def encrypt(data: bytes, key: bytes, iv=None):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")
    iv = get_random_bytes(16) if iv is None else bytes(iv)
    if len(iv) != 16:
        raise ValueError("AES-CBC IV must be 16 bytes (32 hex chars).")
    encrypted = AES.new(key, AES.MODE_CBC, iv).encrypt(_pad(bytes(data), 16))
    return {
        "ciphertext": (iv + encrypted).hex(),
        "ciphertext_only": encrypted.hex(),
        "iv": iv.hex(),
        "mode": "CBC",
        "key_size": len(key) * 8,
    }


def decrypt(ciphertext_hex, key: bytes, iv_hex=None):
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")
    try:
        raw = bytes.fromhex(str(ciphertext_hex).strip())
    except ValueError as exc:
        raise ValueError("Ciphertext must be valid hexadecimal.") from exc

    iv = None
    if iv_hex:
        try:
            iv = bytes.fromhex(str(iv_hex).strip())
        except ValueError as exc:
            raise ValueError("IV must be valid hexadecimal.") from exc
        if len(iv) != 16:
            raise ValueError("AES-CBC IV must be 16 bytes (32 hex chars).")
        if len(raw) >= 32 and len(raw) % 16 == 0 and raw[:16] == iv:
            encrypted = raw[16:]
        else:
            encrypted = raw
    else:
        if len(raw) < 32 or len(raw) % 16:
            raise ValueError("Invalid AES ciphertext.")
        iv, encrypted = raw[:16], raw[16:]

    if not encrypted or len(encrypted) % 16:
        raise ValueError("Invalid AES ciphertext length.")
    try:
        plaintext = AES.new(key, AES.MODE_CBC, iv).decrypt(encrypted)
        return _unpad(plaintext, 16)
    except ValueError as exc:
        raise ValueError("Invalid padding or wrong key/IV.") from exc
