"""Step-by-step SHA-1 simulation, separate from the core algorithm."""

from app.algorithms.hashes import _sha1_core, _to_bytes


def sha1_simulation(message: str) -> dict:
    message_bytes = _to_bytes(message)
    bit_length = len(message_bytes) * 8
    padded_length = ((len(message_bytes) + 1 + 8 + 63) // 64) * 64

    steps = [
        {
            "title": "Input (UTF-8)",
            "explanation": "Encode the submitted string as UTF-8 bytes.",
            "input": message,
            "output": message_bytes.hex(),
        },
        {
            "title": "Padding",
            "explanation": (
                "Append 0x80, zero bytes, and the original length as a "
                "64-bit big-endian integer."
            ),
            "input": f"{bit_length} bits",
            "output": (
                f"padded to {padded_length} bytes "
                f"({padded_length // 64} block(s))"
            ),
        },
        {
            "title": "Initialize hash state",
            "explanation": "Set the five initial 32-bit SHA-1 state words.",
            "input": "SHA-1 initialization constants",
            "output": (
                "H0=67452301 H1=EFCDAB89 H2=98BADCFE "
                "H3=10325476 H4=C3D2E1F0"
            ),
        },
        {
            "title": "Process blocks",
            "explanation": (
                "Extend each 512-bit block to 80 words and process it "
                "through four groups of 20 rounds."
            ),
            "input": f"{padded_length // 64} block(s)",
            "output": "Compression rounds in progress",
        },
    ]

    def record_round(block_number, group_number, a, b, c, d, e):
        steps.append({
            "title": f"Block {block_number}, rounds {group_number * 20 - 19}-{group_number * 20}",
            "explanation": "State after this group of 20 SHA-1 rounds.",
            "input": f"block {block_number}, round group {group_number}",
            "output": (
                f"A={a:08x} B={b:08x} C={c:08x} "
                f"D={d:08x} E={e:08x}"
            ),
        })

    digest = _sha1_core(message_bytes, on_round=record_round)
    steps.append({
        "title": "Final digest",
        "explanation": "Concatenate the final five 32-bit state words.",
        "input": "H0..H4",
        "output": digest,
    })
    return {"steps": steps, "result": digest}
