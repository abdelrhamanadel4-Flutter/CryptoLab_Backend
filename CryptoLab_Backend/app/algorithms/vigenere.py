"""Educational Vigenere cipher that shifts English ASCII letters only."""


def validate_key(key):
    key = str(key).strip()
    if not key or not (key.isascii() and key.isalpha()):
        raise ValueError("Vigenere key must contain English letters only.")
    return key


def crypt(data, key, decrypt=False):
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError("Vigenere input must be bytes.")
    key = validate_key(key)
    shifts = [ord(char.lower()) - ord("a") for char in key]
    output = bytearray(data)
    key_index = 0
    for index, value in enumerate(data):
        base = 65 if 65 <= value <= 90 else 97 if 97 <= value <= 122 else None
        if base is None:
            continue
        shift = shifts[key_index % len(shifts)]
        if decrypt:
            shift = -shift
        output[index] = base + (value - base + shift) % 26
        key_index += 1
    return bytes(output)


def encrypt(data, key):
    return crypt(data, key)


def decrypt(data, key):
    return crypt(data, key, decrypt=True)
