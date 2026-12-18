"""Step-by-step DES encryption simulation using the standalone DES module."""

from app.algorithms import des


def des_simulation(message, key_hex=None, mode="CBC", iv_hex=None):
    if message is None:
        raise ValueError("message is required for DES simulation.")

    mode = str(mode or "CBC").upper()
    if mode not in ("CBC", "ECB"):
        raise ValueError("DES mode must be CBC or ECB.")

    used_default_key = key_hex is None
    key_hex = key_hex or "133457799BBCDFF1"
    try:
        key = bytes.fromhex(key_hex)
    except (TypeError, ValueError) as exc:
        raise ValueError("DES key must be valid hexadecimal.") from exc
    if len(key) != 8:
        raise ValueError("DES key must be 8 bytes (16 hex characters).")

    if mode == "CBC":
        if iv_hex:
            try:
                iv = bytes.fromhex(iv_hex)
            except (TypeError, ValueError) as exc:
                raise ValueError("DES IV must be valid hexadecimal.") from exc
            if len(iv) != 8:
                raise ValueError("DES IV must be 8 bytes (16 hex chars).")
        else:
            iv = b"\x00" * 8
            iv_hex = iv.hex()
    else:
        iv = None
        iv_hex = None

    data = message.encode("utf-8")
    encrypted = des.encrypt(data, key, mode, iv=iv)
    steps = [
        {
            "title": "Input message",
            "explanation": "Use the submitted plaintext message encoded as UTF-8.",
            "input": message,
            "output": data.hex(),
        },
        {
            "title": "DES key (hex)",
            "explanation": "Use the supplied 8-byte DES key." + (
                " (default demo key used because none was supplied)" if used_default_key else ""
            ),
            "input": key_hex,
            "output": key_hex,
        },
        {
            "title": "Mode and IV",
            "explanation": "Select DES mode and IV. CBC uses an IV; ECB does not.",
            "input": f"mode={mode}, iv={iv_hex or 'none'}",
            "output": f"mode={mode}, iv={iv_hex or 'none'}",
        },
        {
            "title": "Key schedule (PC-1, shifts, PC-2)",
            "explanation": "Derive 16 round subkeys from the 64-bit key.",
            "input": key_hex,
            "output": "16 round keys generated",
        },
    ]
    for index, round_key in enumerate(encrypted["round_keys"], 1):
        steps.append({
            "title": f"Round key {index}",
            "explanation": "Subkey after PC-1, the left-shift schedule, and PC-2.",
            "input": f"round={index}",
            "output": round_key,
        })

    padded = des._pad(data)
    steps.extend([
        {
            "title": "Padding (PKCS#7)",
            "explanation": "Pad plaintext to an 8-byte block boundary.",
            "input": f"{len(data)} bytes",
            "output": padded.hex(),
        },
        {
            "title": "Initial/final permutation and Feistel rounds",
            "explanation": "DES applies IP, 16 Feistel rounds with expansion, XOR, S-boxes, and P-permutation, then FP.",
            "input": f"mode={mode}",
            "output": "16 rounds executed",
        },
        {
            "title": "Ciphertext (hex)",
            "explanation": "Final ciphertext bytes. CBC output contains the IV prefix; ECB output does not.",
            "input": encrypted["ciphertext_only"],
            "output": encrypted["ciphertext"],
        },
    ])
    return {"steps": steps, "result": encrypted["ciphertext"]}
