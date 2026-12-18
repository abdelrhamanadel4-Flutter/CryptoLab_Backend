from app.algorithms.hashes import md5, sha1, sha256
from ecdsa import SigningKey, VerifyingKey

from app.algorithms import dss as dss_algorithm
from app.algorithms import sdes as sdes_algorithm


def _dss_message_bytes(message):
    if isinstance(message, str):
        return message.encode("utf-8")
    if isinstance(message, bytes):
        return message
    raise TypeError("Message must be a string or bytes.")


def dss_keygen():
    private_key, public_key = dss_algorithm.generate_keypair()
    return {
        "private_key": private_key.to_pem().decode("ascii"),
        "public_key": public_key.to_pem().decode("ascii"),
        "curve": private_key.curve.name,
    }


def dss_sign(message, private_key):
    try:
        signing_key = SigningKey.from_pem(private_key)
    except Exception as exc:
        raise ValueError("Invalid DSS private key PEM.") from exc
    return dss_algorithm.sign(_dss_message_bytes(message), signing_key)


def dss_verify(message, signature, public_key):
    try:
        verifying_key = VerifyingKey.from_pem(public_key)
    except Exception as exc:
        raise ValueError("Invalid DSS public key PEM.") from exc
    return dss_algorithm.verify(signature, _dss_message_bytes(message), verifying_key)


# Keep the service/API names stable while using the dedicated algorithm module.
sdes_generate_key = sdes_algorithm.sdes_generate_key
sdes_encrypt = sdes_algorithm.sdes_encrypt
sdes_decrypt = sdes_algorithm.sdes_decrypt


# -------------------- RSA (implementation moved to app/algorithms/rsa.py) --------------------

from app.algorithms.rsa import (
    gcd as rsa_gcd,
    key_generation as rsa_key_generation,
    encrypt as rsa_encrypt_original,
    decrypt as rsa_decrypt_original,
)

from app.simulation.rsa_simulation import (
    rsa_steps,
    rsa_keygen,
    rsa_encrypt_number,
    rsa_decrypt_number,
)


def rsa_keys(p=None, q=None, e=None):
    """Return the public/private RSA keys for legacy API callers."""
    public_key, private_key, _parameters = rsa_keygen(p, q, e)
    return public_key, private_key


def modular_exponentiation_trace(base, exponent, modulus):
    result = 1
    factor = base % modulus
    remaining = exponent
    steps = []
    bit_index = 0
    while remaining:
        bit = remaining & 1
        accumulator_before = result
        factor_before = factor
        if bit:
            result = (result * factor) % modulus
        steps.append({
            "title": f"Square-and-multiply bit {bit_index}",
            "explanation": "Process one least-significant exponent bit and update the modular accumulator.",
            "input": f"bit={bit}, accumulator={accumulator_before}, factor={factor_before}",
            "output": f"accumulator={result}",
        })
        factor = (factor * factor) % modulus
        remaining >>= 1
        bit_index += 1
    return result, steps


# -------------------- Diffie-Hellman --------------------

from app.algorithms.dh import (
    is_prime as _is_prime,
    diffie_hellman,
    generate_dh_parameters,
    generate_private_key as generate_dh_private_key,
    generate_public_key as generate_dh_public_key,
    compute_shared_secret as compute_dh_shared_secret,
)

from app.simulation.dh_simulation import (
    dh_full_exchange,
    dh_steps,
)


# -------------------- Text-safe S-DES helpers --------------------
def sdes_encrypt_text(text: str, key: str):
    raw=text.encode('utf-8')
    pad_len=(-len(raw)) % 1  # S-DES operates on individual 8-bit bytes
    bits=''.join(f'{byte:08b}' for byte in raw)
    encrypted=''.join(sdes_encrypt(bits[i:i+8],key) for i in range(0,len(bits),8))
    return {'ciphertext':encrypted,'original_length':len(raw),'encoding':'utf-8'}

def sdes_decrypt_text(ciphertext: str, key: str, original_length: int):
    if len(ciphertext)%8: raise ValueError('S-DES ciphertext length must be a multiple of 8 bits.')
    bits=''.join(sdes_decrypt(ciphertext[i:i+8],key) for i in range(0,len(ciphertext),8))
    raw=bytes(int(bits[i:i+8],2) for i in range(0,len(bits),8))
    if original_length<0 or original_length>len(raw): raise ValueError('Invalid original_length metadata.')
    return raw[:original_length].decode('utf-8')


# Backward-compatible RSA names used by the existing API and tests.
rsa_encrypt = rsa_encrypt_number
rsa_decrypt = rsa_decrypt_number
