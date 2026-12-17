
import random
from sympy import isprime, is_primitive_root, primitive_root, randprime


MIN_PRIME = 1000
MAX_PRIME = 5000


def is_prime(number):
    return bool(isprime(number))


def generate_dh_parameters(prime=None, base=None):
    if prime is None:
        prime = int(randprime(MIN_PRIME, MAX_PRIME))
    else:
        prime = int(prime)
        if not is_prime(prime):
            raise ValueError("The modulus must be a prime number.")

    if base is None:
        base = int(primitive_root(prime))
    else:
        base = int(base)
        if not is_primitive_root(base, prime):
            raise ValueError("The base must be a primitive root modulo prime.")

    return {"prime": prime, "base": base}


def generate_private_key(prime):
    return random.randint(2, int(prime) - 2)


def generate_public_key(base, private_key, prime):
    prime = int(prime)
    base = int(base)
    if not is_prime(prime):
        raise ValueError("The modulus must be a prime number.")
    if not is_primitive_root(base, prime):
        raise ValueError("The base must be a primitive root modulo prime.")
    return pow(base, int(private_key), prime)


def compute_shared_secret(other_public, private_key, prime):
    prime = int(prime)
    if not is_prime(prime):
        raise ValueError("The modulus must be a prime number.")
    return pow(int(other_public), int(private_key), prime)


def diffie_hellman(prime=23, base=5, private_a=6, private_b=15):
    public_a = generate_public_key(base, private_a, prime)
    public_b = generate_public_key(base, private_b, prime)
    shared_a = compute_shared_secret(public_b, private_a, prime)
    shared_b = compute_shared_secret(public_a, private_b, prime)

    return {
        "public_a": public_a,
        "public_b": public_b,
        "shared_key_a": shared_a,
        "shared_key_b": shared_b,
        "keys_match": shared_a == shared_b,
    }
