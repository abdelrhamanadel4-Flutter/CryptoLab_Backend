"""Step-by-step MD5 simulation, separate from the core algorithm."""

from app.algorithms.hashes import _md5_core, _to_bytes


def md5_simulation(message):
    """Return explanatory MD5 steps and the final hexadecimal digest."""
    original_data = _to_bytes(message)
    original_length = len(original_data) * 8

    padded = bytearray(original_data)
    padded.append(0x80)
    while (len(padded) * 8) % 512 != 448:
        padded.append(0)
    padded += original_length.to_bytes(8, "little")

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
            "output": bytes(padded).hex(),
        },
        {
            "title": "512-bit block division",
            "explanation": "Divide the padded input into 64-byte blocks.",
            "input": f"{len(padded)} padded bytes",
            "output": " | ".join(
                f"block {index + 1}: {padded[start:start + 64].hex()}"
                for index, start in enumerate(range(0, len(padded), 64))
            ),
        },
    ]

    steps.append({
        "title": "Initial state",
        "explanation": "Initialize the four MD5 chaining words.",
        "input": "MD5 initialization constants",
        "output": "A=67452301 B=efcdab89 C=98badcfe D=10325476",
    })

    def record_round(block_number, round_number, a, b, c, d):
        last_operation = round_number * 16
        steps.append({
            "title": f"Block {block_number}, round {round_number}",
            "explanation": "State after processing this group of 16 MD5 operations.",
            "input": f"block {block_number}, operations {last_operation - 15}-{last_operation}",
            "output": f"A={a:08x} B={b:08x} C={c:08x} D={d:08x}",
        })

    digest = _md5_core(message, on_round=record_round)
    steps.append({
        "title": "Final digest",
        "explanation": "Serialize the final state words in little-endian byte order.",
        "input": "Final MD5 state",
        "output": digest,
    })
    return {"steps": steps, "result": digest}


def md5_steps(message):
    """Backward-compatible alias for the simulation function."""
    return md5_simulation(message)
