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


def md5_with_trace(message) -> tuple[str, list[dict[str, str]]]:
    if isinstance(message, (bytes, bytearray)):
        data = bytearray(message)
    else:
        data = bytearray(str(message).encode("utf-8"))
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


def md5(message) -> str:
    return md5_with_trace(message)[0]


def md5_steps(message: str):
    """Return a list of step descriptions and the final digest for MD5."""
    data = bytearray(message.encode("utf-8"))
    original_length = len(data) * 8
    padded = bytearray(data + bytes([0x80]))
    while (len(padded) * 8) % 512 != 448:
        padded.append(0)
    padded += original_length.to_bytes(8, "little")

    a0, b0, c0, d0 = 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476
    steps = []

    for start in range(0, len(padded), 64):
        block = padded[start:start + 64]
        words = [int.from_bytes(padded[i:i + 4], "little") for i in range(start, min(start + 64, len(padded)), 4)]
        steps.append({
            "title": "Process block",
            "explanation": "Block of 64 bytes starting at bit " + str(start) + " is divided into sixteen 32-bit words.",
            "input": "bits " + str(start) + "-" + str(start+511),
            "output": ""
        })
    digest = md5(message)
    steps.append({
        "title": "Output digest",
        "explanation": "The four state words are written in little-endian order, producing 16 bytes, printed as 32 hex characters.",
        "input": "",
        "output": digest
    })
    return {"steps": steps, "result": digest}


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


def sdes_generate_key():
    """Generate a random 10-bit S-DES key and derive subkeys K1, K2."""
    key = "".join(secrets.choice("01") for _ in range(10))
    k1, k2 = _sdes_keys(key)
    return {"key": key, "k1": k1, "k2": k2}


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


def sdes_steps(plaintext: str, key: str):
    """Return step descriptions and the ciphertext for S-DES encryption."""
    if len(plaintext) != 8 or any(bit not in "01" for bit in plaintext):
        raise ValueError("S-DES message must contain exactly 8 binary digits.")
    if len(key) != 10 or any(bit not in "01" for bit in key):
        raise ValueError("S-DES key must contain exactly 10 binary digits.")
    k1, k2 = _sdes_keys(key)
    # Step 1: Generate round keys K1, K2
    # (Implementation details omitted for brevity; see _sdes_keys)
    # Step 2: Initial permutation IP
    ip = _permute(plaintext, [2,6,3,1,4,8,5,7])
    # Step 3: First F-K round with K1
    fk1 = _sdes_fk(ip, k1)
    # Step 4: Swap halves
    swapped = fk1[4:] + fk1[:4]
    # Step 5: Second F-K round with K2
    fk2 = _sdes_fk(swapped, k2)
    # Step 6: Final permutation IP^{-1}
    ciphertext = _permute(fk2, [4,1,3,5,7,2,8,6])
    steps = [
        {"title": "Generate round keys K1, K2",
         "explanation": "Apply P10 to the 10-bit key, split into two 5-bit halves, rotate each left by one, then apply P8 to get K1. Rotate twice more and apply P8 again to get K2.",
         "input": "plaintext=" + plaintext + ", key=" + key,
         "output": "K1=" + k1 + ", K2=" + k2},
        {"title": "Initial permutation IP",
         "explanation": "The 8 plaintext bits are reordered by IP.",
         "input": "plaintext=" + plaintext,
         "output": "ip=" + ip},
        {"title": "First F-K round",
         "explanation": "The right half is expanded by E/P, XORed with K1, split into two 4-bit values, passed through S-boxes S0 and S1, combined by P4, then XORed with the left half.",
         "input": "ip=" + ip + ", subkey=" + k1,
         "output": "after_FK1=" + fk1},
        {"title": "Swap halves",
         "explanation": "The left and right halves are swapped so the second round operates on the other half.",
         "input": "",
         "output": "swapped=" + swapped},
        {"title": "Second F-K round",
         "explanation": "The same structure is repeated with K2. Two rounds are enough to demonstrate diffusion, but far too few for real security.",
         "input": "subkey=" + k2 + ", swapped=" + swapped,
         "output": "after_FK2=" + fk2},
        {"title": "Final permutation IP^{-1}",
         "explanation": "IP^{-1} reverses the initial permutation. The result is the 8-bit ciphertext.",
         "input": "",
         "output": "ciphertext=" + ciphertext},
    ]
    return {"steps": steps, "result": ciphertext}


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


def rsa_keygen(p: int | None = None, q: int | None = None, e: int | None = None):
    """Generate RSA key pair with optional parameters; returns public, private, and parameters dict."""
    p = p if p is not None else 53
    q = q if q is not None else 59
    e = e if e is not None else 3
    if not _is_prime(p) or not _is_prime(q) or p == q:
        raise ValueError("P and Q must be two different prime numbers.")
    if e <= 1 or e >= (p - 1) * (q - 1) or math.gcd(e, (p - 1) * (q - 1)) != 1:
        raise ValueError("E must be greater than 1, smaller than phi, and coprime with phi.")
    n = p * q
    phi = (p - 1) * (q - 1)
    d = _mod_inverse(e, phi)
    public_key = {"e": e, "n": n}
    private_key = {"d": d, "n": n}
    parameters = {"p": p, "q": q, "phi": phi}
    return public_key, private_key, parameters


def rsa_encrypt_number(message_num, public_key):
    return pow(message_num, public_key["e"], public_key["n"])


def rsa_decrypt_number(ciphertext_num, private_key):
    return pow(ciphertext_num, private_key["d"], private_key["n"])


def rsa_steps(message_num: int = 42, p: int | None = None, q: int | None = None, e: int | None = None):
    """Return step descriptions and the RSA result for given message number."""
    pub, private, params = rsa_keygen(p or 53, q or 59, e or 3)
    pub_e, pub_n = pub["e"], pub["n"]
    priv_d, priv_n = private["d"], private["n"]
    cipher = rsa_encrypt_number(message_num, pub)
    plain = rsa_decrypt_number(cipher, private)
    steps = [
        {"title": "Select primes P and Q",
         "explanation": "P = " + str(params['p']) + ", Q = " + str(params['q']) + ". These must be distinct primes for security.",
         "input": "p=" + str(params['p']) + ", q=" + str(params['q']),
         "output": "n = P*Q = " + str(params['p'] * params['q'])},
        {"title": "Compute phi(n) = (P-1)(Q-1)",
         "explanation": "phi(n) is used to find the public exponent e and private exponent d.",
         "input": "p=" + str(params['p']) + ", q=" + str(params['q']),
         "output": "phi(n) = " + str(params['phi'])},
        {"title": "Choose public exponent E",
         "explanation": "E must be >1, <phi(n), and coprime with phi(n). Default E=3 for small primes.",
         "input": "e=" + str(e),
         "output": "e is coprime with phi(n) = " + str(math.gcd(e, params['phi']) == 1)},
        {"title": "Compute private exponent D",
         "explanation": "D is the modular inverse of E modulo phi(n): E*D ≡ 1 (mod phi).",
         "input": "",
         "output": "d = " + str(priv_d)},
        {"title": "Encrypt message M",
         "explanation": "For demo, M = " + str(message_num) + ". Ciphertext C = M^E mod n.",
         "input": "M = " + str(message_num),
         "output": "C = " + str(cipher)},
        {"title": "Decrypt ciphertext C",
         "explanation": "Recover message M = C^D mod n.",
         "input": "C = " + str(cipher),
         "output": "M = " + str(plain)},
    ]
    return {"steps": steps, "result": {"ciphertext": cipher, "plaintext": plain, "public_key": pub, "private_key": private}}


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


def dh_steps(prime: int = 23, base: int = 5, private_a: int = 6, private_b: int = 15):
    """Return step descriptions and the DH result for given parameters."""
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
    steps = [
        {"title": "Agree on public parameters",
         "explanation": "Prime p = " + str(prime) + ", base g = " + str(base) + " (1 < g < p).",
         "input": "p=" + str(prime) + ", g=" + str(base),
         "output": ""},
        {"title": "Alice computes her public value",
         "explanation": "Alice keeps private_a = " + str(private_a) + " secret and computes A = g^a mod p = " + str(public_a) + ".",
         "input": "a=" + str(private_a) + ", g=" + str(base) + ", p=" + str(prime),
         "output": "A = " + str(public_a)},
        {"title": "Bob computes his public value",
         "explanation": "Bob keeps private_b = " + str(private_b) + " secret and computes B = g^b mod p = " + str(public_b) + ".",
         "input": "b=" + str(private_b) + ", g=" + str(base) + ", p=" + str(prime),
         "output": "B = " + str(public_b)},
        {"title": "Each derives the shared key",
         "explanation": "Alice computes K = B^a mod p = " + str(shared_a) + ". Bob computes K = A^b mod p = " + str(shared_b) + ". The eavesdropper sees p, g, A and B but not a or b.",
         "input": "",
         "output": "sharedKeyA=" + str(shared_a) + ", sharedKeyB=" + str(shared_b) + ", match=" + str(shared_a == shared_b)},
    ]
    return {"steps": steps, "result": {"public_a": public_a, "public_b": public_b, "shared_key_a": shared_a, "shared_key_b": shared_b, "keys_match": shared_a == shared_b}}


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


def generate_dh_parameters(prime: int | None = None, base: int | None = None):
    """Generate/validate DH parameters. Small primes are for classroom demonstration only."""
    if prime is None:
        primes = [101, 103, 107, 109, 127, 131, 137, 139, 149, 151, 163, 167, 173, 179, 181, 191]
        prime = secrets.choice(primes)
    if not _is_prime(int(prime)):
        raise ValueError("The modulus must be a prime number.")
    prime = int(prime)
    if base is None:
        base = secrets.randbelow(prime - 3) + 2
    base = int(base)
    if not 1 < base < prime:
        raise ValueError("The base must be between 2 and prime - 1.")
    return {"prime": prime, "base": base}


def generate_dh_private_key(prime: int) -> int:
    """Generate a random private key for DH. Private key must be in [2, prime-2]."""
    if not _is_prime(int(prime)):
        raise ValueError("The modulus must be a prime number.")
    prime = int(prime)
    if prime <= 5:
        raise ValueError("Prime must be large enough for DH demonstration.")
    # Educational random private key; not cryptographically secure for production.
    return secrets.randbelow(prime - 3) + 2


def generate_dh_public_key(base: int, private_key: int, prime: int) -> int:
    if not _is_prime(int(prime)):
        raise ValueError("The modulus must be a prime number.")
    prime = int(prime)
    base = int(base)
    private_key = int(private_key)
    if not 1 < base < prime:
        raise ValueError("The base must be between 2 and prime - 1.")
    if private_key <= 1 or private_key >= prime - 1:
        raise ValueError("Private key must be between 2 and prime - 2.")
    public = pow(base, private_key, prime)
    if public <= 1 or public >= prime:
        raise ValueError("Invalid DH parameters produced a degenerate public key. Choose a different base/private key.")
    return public


def compute_dh_shared_secret(other_public: int, private_key: int, prime: int) -> int:
    if not _is_prime(int(prime)):
        raise ValueError("The modulus must be a prime number.")
    prime = int(prime)
    other_public = int(other_public)
    private_key = int(private_key)
    if other_public <= 1 or other_public >= prime:
        raise ValueError("Public key must be between 2 and prime - 1.")
    if private_key <= 0 or private_key >= prime:
        raise ValueError("Private key must be between 1 and prime - 1.")
    return pow(other_public, private_key, prime)


def dh_full_exchange(prime: int | None = None, base: int | None = None):
    """Run a complete DH exchange with independently generated private keys."""
    params = generate_dh_parameters(prime, base)
    p, g = params["prime"], params["base"]

    def _gen_keypair():
        for _ in range(100):
            priv = generate_dh_private_key(p)
            pub = pow(g, priv, p)
            if 1 < pub < p - 1:
                return priv, pub
        raise ValueError("Could not generate a non-degenerate DH keypair for the given parameters.")

    private_a, public_a = _gen_keypair()
    private_b, public_b = _gen_keypair()
    # Ensure demonstration shows two independent keys (extremely unlikely to collide).
    attempts = 0
    while private_b == private_a and attempts < 20:
        private_b, public_b = _gen_keypair()
        attempts += 1

    shared_a = compute_dh_shared_secret(public_b, private_a, p)
    shared_b = compute_dh_shared_secret(public_a, private_b, p)
    return {
        "prime": p,
        "base": g,
        "private_a": private_a,
        "private_b": private_b,
        "public_a": public_a,
        "public_b": public_b,
        "shared_key_a": shared_a,
        "shared_key_b": shared_b,
        "keys_match": shared_a == shared_b,
        "note": "Small demonstration parameters are for education only and are not secure for production."
    }


# Backward-compatible names used by the existing test suite and API.
rsa_encrypt = rsa_encrypt_number
rsa_decrypt = rsa_decrypt_number
