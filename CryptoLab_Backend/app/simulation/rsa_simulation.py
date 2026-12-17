
"""Step-by-step RSA simulation, kept separate from the algorithm itself."""

import math
import random


# -------------------- RSA Helper Functions --------------------

def is_prime(num):
    if num < 2:
        return False

    for i in range(2, int(math.sqrt(num)) + 1):
        if num % i == 0:
            return False

    return True


def generate_prime(bits=16):
    while True:
        num = random.getrandbits(bits)
        num = num | (1 << (bits - 1)) | 1

        if is_prime(num):
            return num


def gcd(a, b):
    while b:
        a, b = b, a % b

    return a


# -------------------- RSA Key Generation --------------------

def rsa_keygen(p=None, q=None, e=None):

    if p is None:
        p = generate_prime()

    if q is None:
        q = generate_prime()

    if not isinstance(p, int) or isinstance(p, bool):
        raise ValueError("P must be an integer.")

    if not isinstance(q, int) or isinstance(q, bool):
        raise ValueError("Q must be an integer.")

    if not is_prime(p) or not is_prime(q):
        raise ValueError("P and Q must be prime numbers.")

    if p == q:
        raise ValueError("P and Q must be different.")

    n = p * q

    phi = (p - 1) * (q - 1)

    if e is None:
        e = random.randrange(2, phi)

        while gcd(e, phi) != 1:
            e = random.randrange(2, phi)

    if not isinstance(e, int) or isinstance(e, bool):
        raise ValueError("E must be an integer.")

    if e <= 1 or e >= phi:
        raise ValueError("E must be between 1 and phi.")

    if gcd(e, phi) != 1:
        raise ValueError("E must be relatively prime to phi.")

    # Find D such that (D * E) mod phi = 1
    d = None
    for i in range(1, phi):
        if (i * e) % phi == 1:
            d = i
            break

    if d is None:
        raise ValueError("Could not calculate the private exponent D.")

    public_key = {
        "e": e,
        "n": n
    }

    private_key = {
        "d": d,
        "n": n
    }

    parameters = {
        "p": p,
        "q": q,
        "phi": phi
    }

    return public_key, private_key, parameters


# -------------------- RSA Number Encryption --------------------

def rsa_encrypt_number(message_num, public_key):

    if not isinstance(message_num, int) or isinstance(message_num, bool):
        raise ValueError("Message must be an integer.")

    n = public_key["n"]
    e = public_key["e"]

    if message_num < 0 or message_num >= n:
        raise ValueError(f"Message must be between 0 and {n - 1}.")

    ciphertext = pow(message_num, e, n)

    return ciphertext


# -------------------- RSA Number Decryption --------------------

def rsa_decrypt_number(ciphertext, private_key):

    if not isinstance(ciphertext, int) or isinstance(ciphertext, bool):
        raise ValueError("Ciphertext must be an integer.")

    n = private_key["n"]
    d = private_key["d"]

    if ciphertext < 0 or ciphertext >= n:
        raise ValueError("Ciphertext must be between 0 and n-1.")

    plaintext = pow(ciphertext, d, n)

    return plaintext


# -------------------- RSA Simulation --------------------

def rsa_steps(message_num=42, p=None, q=None, e=None):

    public_key, private_key, parameters = rsa_keygen(p, q, e)

    if not isinstance(message_num, int) or isinstance(message_num, bool):
        raise ValueError("Message must be an integer.")

    if message_num < 0 or message_num >= public_key["n"]:
        raise ValueError(
            f"Message must be between 0 and {public_key['n'] - 1}."
        )

    ciphertext = rsa_encrypt_number(message_num, public_key)

    plaintext = rsa_decrypt_number(ciphertext, private_key)

    phi = parameters["phi"]

    steps = [
        {
            "title": "Select primes P and Q",
            "explanation": "Choose two different prime numbers.",
            "input": f"p={parameters['p']}, q={parameters['q']}",
            "output": f"n = P*Q = {public_key['n']}",
        },
        {
            "title": "Calculate Phi",
            "explanation": "Calculate phi(n) = (P-1) * (Q-1).",
            "input": f"p={parameters['p']}, q={parameters['q']}",
            "output": f"phi(n) = {phi}",
        },
        {
            "title": "Choose public exponent E",
            "explanation": "E must be relatively prime to phi(n).",
            "input": f"e={public_key['e']}",
            "output": "gcd(E, phi) = 1",
        },
        {
            "title": "Calculate private exponent D",
            "explanation": "Find D such that (D * E) mod phi(n) = 1.",
            "input": f"e={public_key['e']}, phi={phi}",
            "output": f"d={private_key['d']}",
        },
        {
            "title": "Encryption",
            "explanation": "Calculate C = M^E mod n.",
            "input": f"M={message_num}",
            "output": f"C={ciphertext}",
        },
        {
            "title": "Decryption",
            "explanation": "Calculate M = C^D mod n.",
            "input": f"C={ciphertext}",
            "output": f"M={plaintext}",
        },
    ]

    return {
        "steps": steps,
        "result": {
            "ciphertext": ciphertext,
            "plaintext": plaintext,
            "public_key": public_key,
            "private_key": private_key,
        },
    }
