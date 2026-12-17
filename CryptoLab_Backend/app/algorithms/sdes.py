"""Simplified DES: 8-bit blocks, 10-bit keys, and two Feistel rounds."""

import secrets

P10 = [3, 5, 2, 7, 4, 10, 1, 9, 8, 6]
P8 = [6, 3, 7, 4, 8, 5, 10, 9]
IP = [2, 6, 3, 1, 4, 8, 5, 7]
IP_INV = [4, 1, 3, 5, 7, 2, 8, 6]
EP = [4, 1, 2, 3, 2, 3, 4, 1]
P4 = [2, 4, 3, 1]
S0 = [[1, 0, 3, 2], [3, 2, 1, 0], [0, 2, 1, 3], [3, 1, 3, 2]]
S1 = [[0, 1, 2, 3], [2, 0, 1, 3], [3, 0, 1, 0], [2, 1, 0, 3]]


def permute(bits, table):
    return "".join(bits[index - 1] for index in table)


def xor(left, right):
    if len(left) != len(right):
        raise ValueError("XOR inputs must have the same length.")
    return "".join("1" if a != b else "0" for a, b in zip(left, right))


def rotate(bits, amount):
    return bits[amount:] + bits[:amount]


def check_key(key):
    key = str(key).strip()
    if len(key) != 10 or set(key) - {"0", "1"}:
        raise ValueError("S-DES key must be exactly 10 bits, e.g. 1010000010.")
    return key


def generate_keys(key, trace=None):
    p10 = permute(check_key(key), P10)
    left, right = rotate(p10[:5], 1), rotate(p10[5:], 1)
    k1 = permute(left + right, P8)
    left, right = rotate(left, 2), rotate(right, 2)
    k2 = permute(left + right, P8)
    if trace is not None:
        trace.extend([("P10", p10), ("LS-1", f"{rotate(p10[:5], 1)} {rotate(p10[5:], 1)}"),
                      ("K1 = P8", k1), ("LS-2", f"{left} {right}"), ("K2 = P8", k2)])
    return k1, k2


def _round_function(left, right, subkey, trace=None, label="Round"):
    expanded = permute(right, EP)
    mixed = xor(expanded, subkey)
    substituted = ""
    for half, box in ((mixed[:4], S0), (mixed[4:], S1)):
        row = int(half[0] + half[3], 2)
        col = int(half[1] + half[2], 2)
        substituted += format(box[row][col], "02b")
    p4 = permute(substituted, P4)
    new_left = xor(left, p4)
    if trace is not None:
        trace.extend([(f"{label}: E/P(R)", expanded), (f"{label}: XOR key", mixed),
                      (f"{label}: S-boxes", substituted), (f"{label}: P4", p4),
                      (f"{label}: L XOR P4", new_left)])
    return new_left


def process_byte(value, key, decrypt=False, trace=None):
    if not isinstance(value, int) or not 0 <= value <= 255:
        raise ValueError("S-DES input block must be an integer from 0 to 255.")
    k1, k2 = generate_keys(key, trace)
    if decrypt:
        k1, k2 = k2, k1
    bits = permute(format(value, "08b"), IP)
    left, right = bits[:4], bits[4:]
    if trace is not None:
        trace.append(("IP", f"{left} {right}"))
    left = _round_function(left, right, k1, trace, "Round 1")
    left, right = right, left
    if trace is not None:
        trace.append(("Swap", f"{left} {right}"))
    left = _round_function(left, right, k2, trace, "Round 2")
    result = permute(left + right, IP_INV)
    if trace is not None:
        trace.append(("IP inverse (output)", result))
    return int(result, 2)


def crypt(data, key, decrypt=False):
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("S-DES data must be bytes.")
    key = check_key(key)
    lookup = {value: process_byte(value, key, decrypt) for value in set(data)}
    return bytes(lookup[value] for value in data)


def _bits(value, label):
    value = str(value)
    if len(value) != 8 or set(value) - {"0", "1"}:
        raise ValueError(f"S-DES {label} must contain exactly 8 binary digits.")
    return int(value, 2)


def sdes_encrypt(plaintext, key):
    return format(process_byte(_bits(plaintext, "plaintext"), key), "08b")


def sdes_decrypt(ciphertext, key):
    return format(process_byte(_bits(ciphertext, "ciphertext"), key, decrypt=True), "08b")


def sdes_generate_key():
    key = "".join(secrets.choice("01") for _ in range(10))
    k1, k2 = generate_keys(key)
    return {"key": key, "k1": k1, "k2": k2}
