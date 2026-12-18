"""Step-by-step AES-CBC simulation using the standalone AES helper module."""

from app.algorithms import aes


def aes_simulation(message, key_hex=None, iv_hex=None):
    if message is None:
        raise ValueError("message is required for AES simulation.")
    used_default_key = key_hex is None
    key_hex = key_hex or "00112233445566778899aabbccddeeff"
    try:
        key = bytes.fromhex(key_hex)
    except (TypeError, ValueError) as exc:
        raise ValueError("AES key must be valid hexadecimal.") from exc
    if len(key) not in (16, 24, 32):
        raise ValueError("AES key must be 16, 24, or 32 bytes.")

    if iv_hex:
        try:
            iv = bytes.fromhex(iv_hex)
        except (TypeError, ValueError) as exc:
            raise ValueError("AES IV must be valid hexadecimal.") from exc
        if len(iv) != 16:
            raise ValueError("AES IV must be 16 bytes (32 hex chars).")
    else:
        iv = b"\x01" * 16

    data = message.encode("utf-8")
    encrypted = aes.encrypt(data, key, iv)
    rounds = {16: 10, 24: 12, 32: 14}[len(key)]
    key_size = len(key) * 8
    steps = [
        {
            "title": "Input message",
            "explanation": "Use the submitted message encoded as UTF-8.",
            "input": message,
            "output": data.hex(),
        },
        {
            "title": "AES key",
            "explanation": "Use the supplied AES key." + (
                " (default demo key used because none was supplied)" if used_default_key else ""
            ),
            "input": f"{key_size}-bit key",
            "output": key_hex,
        },
        {
            "title": "IV (CBC)",
            "explanation": "AES-CBC uses a 16-byte IV. A fixed demo IV is used when none is supplied.",
            "input": iv_hex or "(default demo IV)",
            "output": iv.hex(),
        },
        {
            "title": "Key expansion",
            "explanation": f"Expand the {key_size}-bit key into round keys for {rounds} AES rounds.",
            "input": f"Nk={len(key) // 4}, Nr={rounds}",
            "output": f"{rounds + 1} round keys derived",
        },
        {
            "title": "Initial round",
            "explanation": "AddRoundKey: XOR the state with round key 0.",
            "input": "state XOR round_key[0]",
            "output": "initial state",
        },
    ]
    for round_number in range(1, rounds):
        steps.append({
            "title": f"Round {round_number}",
            "explanation": "SubBytes -> ShiftRows -> MixColumns -> AddRoundKey.",
            "input": f"round={round_number}",
            "output": "state transformed",
        })
    steps.extend([
        {
            "title": f"Round {rounds} (final)",
            "explanation": "SubBytes -> ShiftRows -> AddRoundKey (no MixColumns).",
            "input": f"round={rounds}",
            "output": "final state",
        },
        {
            "title": "Ciphertext (hex)",
            "explanation": "Final ciphertext bytes. Format is IV followed by encrypted blocks.",
            "input": encrypted["ciphertext_only"],
            "output": encrypted["ciphertext"],
        },
    ])
    return {"steps": steps, "result": encrypted["ciphertext"]}
