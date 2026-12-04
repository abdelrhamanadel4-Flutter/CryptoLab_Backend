import math
import secrets


# -------------------- MD5 (implemented from scratch) --------------------

_SHIFT_AMOUNTS = [
    7,12,17,22,7,12,17,22,7,12,17,22,7,12,17,22,
    5,9,14,20,5,9,14,20,5,9,14,20,5,9,14,20,
    4,11,16,23,4,11,16,23,4,11,16,23,4,11,16,23,
    6,10,15,21,6,10,15,21,6,10,15,21,6,10,15,21
]
_K = [int(abs(math.sin(i + 1)) * (2 ** 32)) & 0xFFFFFFFF for i in range(64)]


def _left_rotate(value, amount):
    value &= 0xFFFFFFFF
    return ((value << amount) | (value >> (32 - amount))) & 0xFFFFFFFF


def md5_with_trace(message: str) -> tuple[str, list[dict[str, str]]]:
    data = bytearray(message.encode("utf-8"))
    original_data = bytes(data)
    original_length = len(data) * 8
    data.append(0x80)
    while (len(data) * 8) % 512 != 448:
        data.append(0)
    data += original_length.to_bytes(8, "little")
    steps = [
        {
            "title": "UTF-8 encoding",
            "explanation": "Encode the submitted string as UTF-8 bytes.",
            "input": "submitted string",
            "output": original_data.hex(),
        },
        {
            "title": "MD5 padding",
            "explanation": "Append 0x80, zero bytes, and the original bit length as a 64-bit little-endian integer.",
            "input": f"{original_length} bits",
            "output": bytes(data).hex(),
        },
        {
            "title": "512-bit block division",
            "explanation": "Divide the padded input into 64-byte blocks.",
            "input": f"{len(data)} padded bytes",
            "output": " | ".join(
                f"block {index + 1}: {data[start:start + 64].hex()}"
                for index, start in enumerate(range(0, len(data), 64))
            ),
        },
    ]

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476

    steps.append({
        "title": "Initial state",
        "explanation": "Initialize the four MD5 chaining words.",
        "input": "MD5 initialization constants",
        "output": f"A={a0:08x} B={b0:08x} C={c0:08x} D={d0:08x}",
    })
    for block_index, start in enumerate(range(0, len(data), 64), start=1):
        block = data[start:start + 64]
        words = [int.from_bytes(block[i:i + 4], "little") for i in range(0, 64, 4)]
        a, b, c, d = a0, b0, c0, d0

        for i in range(64):
            if i < 16:
                f = (b & c) | ((~b) & d)
                g = i
            elif i < 32:
                f = (d & b) | ((~d) & c)
                g = (5 * i + 1) % 16
            elif i < 48:
                f = b ^ c ^ d
                g = (3 * i + 5) % 16
            else:
                f = c ^ (b | (~d))
                g = (7 * i) % 16

            f = (f + a + _K[i] + words[g]) & 0xFFFFFFFF
            a, d, c, b = d, c, b, (b + _left_rotate(f, _SHIFT_AMOUNTS[i])) & 0xFFFFFFFF
            if i in (15, 31, 47, 63):
                steps.append({
                    "title": f"Block {block_index}, round {i // 16 + 1}",
                    "explanation": "State after processing this group of 16 MD5 operations.",
                    "input": f"block {block_index}, operations {i - 14}-{i + 1}",
                    "output": f"A={a:08x} B={b:08x} C={c:08x} D={d:08x}",
                })

        a0 = (a0 + a) & 0xFFFFFFFF
        b0 = (b0 + b) & 0xFFFFFFFF
        c0 = (c0 + c) & 0xFFFFFFFF
        d0 = (d0 + d) & 0xFFFFFFFF

    digest = (
        a0.to_bytes(4, "little") + b0.to_bytes(4, "little") +
        c0.to_bytes(4, "little") + d0.to_bytes(4, "little")
    ).hex()
    steps.append({
        "title": "Final digest",
        "explanation": "Serialize the final state words in little-endian byte order.",
        "input": f"A={a0:08x} B={b0:08x} C={c0:08x} D={d0:08x}",
        "output": digest,
    })
    return digest, steps


def md5(message: str) -> str:
    return md5_with_trace(message)[0]


# -------------------- S-DES (same educational tables as user's code) --------------------

def _permute(bits, pattern):
    return "".join(bits[i - 1] for i in pattern)


def _left_shift(bits, amount):
    return bits[amount:] + bits[:amount]


def _sdes_keys(key):
    if len(key) != 10 or any(bit not in "01" for bit in key):
        raise ValueError("S-DES key must contain exactly 10 binary digits.")
    p10 = [3,5,2,7,4,10,1,9,8,6]
    p8 = [6,3,7,4,8,5,10,9]
    permuted = _permute(key, p10)
    left, right = permuted[:5], permuted[5:]
    left, right = _left_shift(left, 1), _left_shift(right, 1)
    k1 = _permute(left + right, p8)
    left, right = _left_shift(left, 2), _left_shift(right, 2)
    k2 = _permute(left + right, p8)
    return k1, k2


def _sdes_fk(bits, subkey):
    ep = [4,1,2,3,2,3,4,1]
    s0 = [[1,0,3,2], [3,2,1,0], [0,2,1,3], [3,1,3,2]]
    s1 = [[0,1,2,3], [2,0,1,3], [3,0,1,0], [2,1,0,3]]
    p4 = [2,4,3,1]
    left, right = bits[:4], bits[4:]
    expanded = _permute(right, ep)
    xored = "".join(str(int(x) ^ int(y)) for x, y in zip(expanded, subkey))
    left_xor, right_xor = xored[:4], xored[4:]

    def lookup(value, box):
        row = int(value[0] + value[3], 2)
        col = int(value[1] + value[2], 2)
        return format(box[row][col], "02b")

    substituted = lookup(left_xor, s0) + lookup(right_xor, s1)
    substituted = _permute(substituted, p4)
    new_left = "".join(str(int(x) ^ int(y)) for x, y in zip(left, substituted))
    return new_left + right


def _sdes_fk_trace(bits, subkey):
    ep = [4,1,2,3,2,3,4,1]
    s0 = [[1,0,3,2], [3,2,1,0], [0,2,1,3], [3,1,3,2]]
    s1 = [[0,1,2,3], [2,0,1,3], [3,0,1,0], [2,1,0,3]]
    p4 = [2,4,3,1]
    left, right = bits[:4], bits[4:]
    expanded = _permute(right, ep)
    xored = "".join(str(int(x) ^ int(y)) for x, y in zip(expanded, subkey))

    def lookup(value, box):
        row = int(value[0] + value[3], 2)
        col = int(value[1] + value[2], 2)
        return format(box[row][col], "02b")

    substituted = lookup(xored[:4], s0) + lookup(xored[4:], s1)
    p4_output = _permute(substituted, p4)
    new_left = "".join(str(int(x) ^ int(y)) for x, y in zip(left, p4_output))
    result = new_left + right
    details = [
        ("Expand and permute R", right, expanded),
        ("XOR with round key", f"{expanded} XOR {subkey}", xored),
        ("S-box substitution", xored, substituted),
        ("P4 permutation", substituted, p4_output),
        ("XOR with L", f"{left} XOR {p4_output}", result),
    ]
    return result, details


def sdes_block_trace(block, key, decrypt=False):
    if len(block) != 8 or any(bit not in "01" for bit in block):
        raise ValueError("S-DES message block must contain exactly 8 binary digits.")
    k1, k2 = _sdes_keys(key)
    p10 = [3,5,2,7,4,10,1,9,8,6]
    p8 = [6,3,7,4,8,5,10,9]
    permuted_key = _permute(key, p10)
    left, right = permuted_key[:5], permuted_key[5:]
    left, right = _left_shift(left, 1), _left_shift(right, 1)
    shifted_once = left + right
    left, right = _left_shift(left, 2), _left_shift(right, 2)
    shifted_twice = left + right
    steps = [
        {
            "title": "P10 key permutation",
            "explanation": "Apply P10 to the 10-bit key.",
            "input": key,
            "output": permuted_key,
        },
        {
            "title": "Round key K1",
            "explanation": "Left-shift both five-bit halves once, then apply P8.",
            "input": shifted_once,
            "output": k1,
        },
        {
            "title": "Round key K2",
            "explanation": "Left-shift both halves two more positions, then apply P8.",
            "input": shifted_twice,
            "output": k2,
        },
    ]
    initial = _permute(block, [2,6,3,1,4,8,5,7])
    steps.append({
        "title": "Initial permutation",
        "explanation": "Apply IP to the 8-bit input block.",
        "input": block,
        "output": initial,
    })
    first_key, second_key = (k2, k1) if decrypt else (k1, k2)
    first_result, details = _sdes_fk_trace(initial, first_key)
    for title, input_value, output_value in details:
        steps.append({
            "title": f"Round 1: {title}",
            "explanation": f"Apply the S-DES round function using subkey {first_key}.",
            "input": input_value,
            "output": output_value,
        })
    swapped = first_result[4:] + first_result[:4]
    steps.append({
        "title": "Swap halves",
        "explanation": "Exchange the left and right four-bit halves between rounds.",
        "input": first_result,
        "output": swapped,
    })
    second_result, details = _sdes_fk_trace(swapped, second_key)
    for title, input_value, output_value in details:
        steps.append({
            "title": f"Round 2: {title}",
            "explanation": f"Apply the S-DES round function using subkey {second_key}.",
            "input": input_value,
            "output": output_value,
        })
    result = _permute(second_result, [4,1,3,5,7,2,8,6])
    steps.append({
        "title": "Final permutation",
        "explanation": "Apply the inverse initial permutation to produce the result block.",
        "input": second_result,
        "output": result,
    })
    return result, steps


def sdes_encrypt(plaintext, key):
    if len(plaintext) != 8 or any(bit not in "01" for bit in plaintext):
        raise ValueError("S-DES message must contain exactly 8 binary digits.")
    k1, k2 = _sdes_keys(key)
    bits = _permute(plaintext, [2,6,3,1,4,8,5,7])
    bits = _sdes_fk(bits, k1)
    bits = bits[4:] + bits[:4]
    bits = _sdes_fk(bits, k2)
    return _permute(bits, [4,1,3,5,7,2,8,6])


def sdes_decrypt(ciphertext, key):
    if len(ciphertext) != 8 or any(bit not in "01" for bit in ciphertext):
        raise ValueError("S-DES message must contain exactly 8 binary digits.")
    k1, k2 = _sdes_keys(key)
    bits = _permute(ciphertext, [2,6,3,1,4,8,5,7])
    bits = _sdes_fk(bits, k2)
    bits = bits[4:] + bits[:4]
    bits = _sdes_fk(bits, k1)
    return _permute(bits, [4,1,3,5,7,2,8,6])


# -------------------- RSA (educational integer version) --------------------

def _is_prime(number):
    if number < 2:
        return False
    for i in range(2, math.isqrt(number) + 1):
        if number % i == 0:
            return False
    return True


def _mod_inverse(e, phi):
    old_r, r = e, phi
    old_s, s = 1, 0
    while r:
        quotient = old_r // r
        old_r, r = r, old_r - quotient * r
        old_s, s = s, old_s - quotient * s
    if old_r != 1:
        raise ValueError("E has no modular inverse for the selected P and Q.")
    return old_s % phi


def rsa_keys(p=53, q=59, e=3):
    if (not isinstance(p, int) or isinstance(p, bool) or
            not isinstance(q, int) or isinstance(q, bool) or
            p > 1_000_000 or q > 1_000_000 or
            not _is_prime(p) or not _is_prime(q) or p == q):
        raise ValueError("P and Q must be two different prime numbers.")
    n = p * q
    phi = (p - 1) * (q - 1)
    if (not isinstance(e, int) or isinstance(e, bool) or
            e <= 1 or e >= phi or math.gcd(e, phi) != 1):
        raise ValueError("E must be greater than 1, smaller than phi, and coprime with phi.")
    d = _mod_inverse(e, phi)
    return {"e": e, "n": n}, {"d": d, "n": n}


def generate_rsa_keypair(p=None, q=None, e=None):
    if (p is None) != (q is None):
        raise ValueError("Provide both P and Q, or omit both to generate demonstration primes.")
    if p is None:
        candidates = [number for number in range(1009, 10000, 2) if _is_prime(number)]
        p, q = secrets.SystemRandom().sample(candidates, 2)
        selected_e = 65537 if e is None else e
    else:
        selected_e = 3 if e is None else e
    public_key, private_key = rsa_keys(p, q, selected_e)
    return {
        "algorithm": "rsa",
        "public_key": public_key,
        "private_key": private_key,
        "parameters": {"p": p, "q": q, "phi": (p - 1) * (q - 1)},
    }


def rsa_encrypt(message, public_key):
    return pow(message, public_key["e"], public_key["n"])


def rsa_decrypt(ciphertext, private_key):
    return pow(ciphertext, private_key["d"], private_key["n"])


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


# -------------------- Diffie-Hellman (key exchange simulation) --------------------

def diffie_hellman(prime=23, base=5, private_a=6, private_b=15):
    if not _is_prime(prime):
        raise ValueError("The modulus must be a prime number.")
    if not 1 < base < prime:
        raise ValueError("The base must be between 2 and prime - 1.")
    if private_a <= 0 or private_b <= 0:
        raise ValueError("Private values must be positive integers.")

    public_a = pow(base, private_a, prime)
    public_b = pow(base, private_b, prime)
    shared_a = pow(public_b, private_a, prime)
    shared_b = pow(public_a, private_b, prime)

    return {
        "public_a": public_a,
        "public_b": public_b,
        "shared_key_a": shared_a,
        "shared_key_b": shared_b,
        "keys_match": shared_a == shared_b
    }
