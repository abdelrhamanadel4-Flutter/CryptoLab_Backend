
import secrets


def _table(values):
    return [int(value) for value in values.split()]


PC1 = _table("""
57 49 41 33 25 17 9 1 58 50 42 34 26 18
10 2 59 51 43 35 27 19 11 3 60 52 44 36
63 55 47 39 31 23 15 7 62 54 46 38 30
22 14 6 61 53 45 37 29 21 13 5 28 20 12 4
""")
PC2 = _table("""
14 17 11 24 1 5 3 28 15 6 21 10 23 19
12 4 26 8 16 7 27 20 13 2 41 52 31 37
47 55 30 40 51 45 33 48 44 49 39 56
34 53 46 42 50 36 29 32
""")
SHIFTS = [1, 1, 2, 2, 2, 2, 2, 2, 1, 2, 2, 2, 2, 2, 2, 1]
IP = _table("""
58 50 42 34 26 18 10 2 60 52 44 36 28 20 12 4
62 54 46 38 30 22 14 6 64 56 48 40 32 24 16 8
57 49 41 33 25 17 9 1 59 51 43 35 27 19 11 3
61 53 45 37 29 21 13 5 63 55 47 39 31 23 15 7
""")
FP = _table("""
40 8 48 16 56 24 64 32 39 7 47 15 55 23 63 31
38 6 46 14 54 22 62 30 37 5 45 13 53 21 61 29
36 4 44 12 52 20 60 28 35 3 43 11 51 19 59 27
34 2 42 10 50 18 58 26 33 1 41 9 49 17 57 25
""")
E = _table("""
32 1 2 3 4 5 4 5 6 7 8 9
8 9 10 11 12 13 12 13 14 15 16 17
16 17 18 19 20 21 20 21 22 23 24 25
24 25 26 27 28 29 28 29 30 31 32 1
""")
P = _table("""
16 7 20 21 29 12 28 17 1 15 23 26 5 18 31 10
2 8 24 14 32 27 3 9 19 13 30 6 22 11 4 25
""")
SBOX = [_table(box) for box in (
    "14 4 13 1 2 15 11 8 3 10 6 12 5 9 0 7 0 15 7 4 14 2 13 1 10 6 12 11 9 5 3 8 4 1 14 8 13 6 2 11 15 12 9 7 3 10 5 0 15 12 8 2 4 9 1 7 5 11 3 14 10 0 6 13",
    "15 1 8 14 6 11 3 4 9 7 2 13 12 0 5 10 3 13 4 7 15 2 8 14 12 0 1 10 6 9 11 5 0 14 7 11 10 4 13 1 5 8 12 6 9 3 2 15 13 8 10 1 3 15 4 2 11 6 7 12 0 5 14 9",
    "10 0 9 14 6 3 15 5 1 13 12 7 11 4 2 8 13 7 0 9 3 4 6 10 2 8 5 14 12 11 15 1 13 6 4 9 8 15 3 0 11 1 2 12 5 10 14 7 1 10 13 0 6 9 8 7 4 15 14 3 11 5 2 12",
    "7 13 14 3 0 6 9 10 1 2 8 5 11 12 4 15 13 8 11 5 6 15 0 3 4 7 2 12 1 10 14 9 10 6 9 0 12 11 7 13 15 1 3 14 5 2 8 4 3 15 0 6 10 1 13 8 9 4 5 11 12 7 2 14",
    "2 12 4 1 7 10 11 6 8 5 3 15 13 0 14 9 14 11 2 12 4 7 13 1 5 0 15 10 3 9 8 6 4 2 1 11 10 13 7 8 15 9 12 5 6 3 0 14 11 8 12 7 1 14 2 13 6 15 0 9 10 4 5 3",
    "12 1 10 15 9 2 6 8 0 13 3 4 14 7 5 11 10 15 4 2 7 12 9 5 6 1 13 14 0 11 3 8 9 14 15 5 2 8 12 3 7 0 4 10 1 13 11 6 4 3 2 12 9 5 15 10 11 14 1 7 6 0 8 13",
    "4 11 2 14 15 0 8 13 3 12 9 7 5 10 6 1 13 0 11 7 4 9 1 10 14 3 5 12 2 15 8 6 1 4 11 13 12 3 7 14 10 15 6 8 0 5 9 2 6 11 13 8 1 4 10 7 9 5 0 15 14 2 3 12",
    "13 2 8 4 6 15 11 1 10 9 3 14 5 0 12 7 1 15 13 8 10 3 7 4 12 5 6 11 0 14 9 2 7 11 4 1 9 12 14 2 0 6 10 13 15 3 5 8 2 1 14 7 4 10 8 13 15 12 9 0 3 5 6 11",
)]
def permute(bits, table):
    return "".join(bits[index - 1] for index in table)

def xor(left, right):
    if len(left) != len(right):
        raise ValueError("DES XOR inputs must have equal lengths.")
    return "".join("1" if a != b else "0" for a, b in zip(left, right))


def to_bits(data):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("DES input must be bytes.")
    return "".join(f"{value:08b}" for value in data)


def to_bytes(bits):
    if len(bits) % 8 or set(bits) - {"0", "1"}:
        raise ValueError("DES bit string must contain complete binary bytes.")
    return bytes(int(bits[offset:offset + 8], 2) for offset in range(0, len(bits), 8))


def round_keys(key):
    if not isinstance(key, (bytes, bytearray, memoryview)) or len(key) != 8:
        raise ValueError("DES key must be exactly 8 bytes (16 hex characters).")
    permuted = permute(to_bits(key), PC1)
    left, right = permuted[:28], permuted[28:]
    keys = []
    for shift in SHIFTS:
        left, right = left[shift:] + left[:shift], right[shift:] + right[:shift]
        keys.append(permute(left + right, PC2))
    return keys


def _round_function(right, key):
    mixed = xor(permute(right, E), key)
    output = ""
    for index, box in enumerate(SBOX):
        chunk = mixed[index * 6:(index + 1) * 6]
        row = int(chunk[0] + chunk[5], 2)
        column = int(chunk[1:5], 2)
        output += f"{box[row * 16 + column]:04b}"
    return permute(output, P)


def crypt_block(block_bits, keys):
    if len(block_bits) != 64 or set(block_bits) - {"0", "1"}:
        raise ValueError("DES block must contain exactly 64 binary digits.")
    if len(keys) != 16 or any(len(key) != 48 for key in keys):
        raise ValueError("DES requires exactly 16 48-bit round keys.")
    state = permute(block_bits, IP)
    left, right = state[:32], state[32:]
    for key in keys:
        left, right = right, xor(left, _round_function(right, key))
    return permute(right + left, FP)


def _pad(data):
    amount = 8 - len(data) % 8
    return data + bytes([amount]) * amount


def _unpad(data):
    if not data or len(data) % 8:
        raise ValueError("Invalid padded DES data.")
    amount = data[-1]
    if amount < 1 or amount > 8 or data[-amount:] != bytes([amount]) * amount:
        raise ValueError("Invalid padding or wrong key.")
    return data[:-amount]


def _crypt_data(data, keys):
    bits = to_bits(data)
    output = "".join(crypt_block(bits[offset:offset + 64], keys)
                     for offset in range(0, len(bits), 64))
    return to_bytes(output)


def encrypt(data, key, mode="CBC", iv=None):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("DES plaintext must be bytes.")
    key = bytes(key)
    keys = round_keys(key)
    mode = str(mode).upper()
    if mode not in ("CBC", "ECB"):
        raise ValueError("DES mode must be ECB or CBC.")
    padded = _pad(bytes(data))
    if mode == "CBC":
        iv = secrets.token_bytes(8) if iv is None else bytes(iv)
        if len(iv) != 8:
            raise ValueError("DES-CBC IV must be exactly 8 bytes.")
        previous = iv
        blocks = []
        for offset in range(0, len(padded), 8):
            block = bytes(a ^ b for a, b in zip(padded[offset:offset + 8], previous))
            previous = _crypt_data(block, keys)
            blocks.append(previous)
        ciphertext = b"".join(blocks)
        return {
            "ciphertext": (iv + ciphertext).hex(),
            "ciphertext_only": ciphertext.hex(),
            "mode": mode,
            "iv": iv.hex(),
            "round_keys": keys,
        }
    ciphertext = _crypt_data(padded, keys)
    return {
        "ciphertext": ciphertext.hex(),
        "ciphertext_only": ciphertext.hex(),
        "mode": mode,
        "iv": None,
        "round_keys": keys,
    }


def decrypt(ciphertext_hex, key, mode="CBC", iv_hex=None):
    key = bytes(key)
    keys = round_keys(key)
    try:
        raw = bytes.fromhex(str(ciphertext_hex).strip())
    except ValueError as exc:
        raise ValueError("Ciphertext must be valid hexadecimal.") from exc
    mode = str(mode).upper()
    if mode == "CBC":
        try:
            iv = bytes.fromhex(str(iv_hex).strip()) if iv_hex else None
        except ValueError as exc:
            raise ValueError("IV must be valid hexadecimal.") from exc
        if iv is not None:
            if len(iv) != 8:
                raise ValueError("DES-CBC IV must be 8 bytes (16 hex chars).")
            if len(raw) >= 16 and len(raw) % 8 == 0 and raw[:8] == iv:
                raw = raw[8:]
        else:
            if len(raw) < 16 or len(raw) % 8:
                raise ValueError("Invalid DES-CBC ciphertext.")
            iv, raw = raw[:8], raw[8:]
        if not raw or len(raw) % 8:
            raise ValueError("Invalid DES-CBC ciphertext length.")
        previous = iv
        plaintext = bytearray()
        for offset in range(0, len(raw), 8):
            current = raw[offset:offset + 8]
            block = _crypt_data(current, keys[::-1])
            plaintext.extend(a ^ b for a, b in zip(block, previous))
            previous = current
    elif mode == "ECB":
        if not raw or len(raw) % 8:
            raise ValueError("Invalid DES-ECB ciphertext.")
        plaintext = bytearray(_crypt_data(raw, keys[::-1]))
    else:
        raise ValueError("DES mode must be ECB or CBC.")
    try:
        return _unpad(bytes(plaintext))
    except ValueError as exc:
        raise ValueError("Invalid padding or wrong key/mode/IV.") from exc
