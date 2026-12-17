"""Step-by-step SHA-256 simulation using the shared educational implementation."""

from app.algorithms.hashes import _to_bytes, sha256


def sha256_simulation(message):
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
            "explanation": "Append 0x80, zero bytes, and the original length as a 64-bit big-endian integer.",
            "input": f"{bit_length} bits",
            "output": f"padded to {padded_length} bytes ({padded_length // 64} block(s))",
        },
        {
            "title": "Initialize hash state",
            "explanation": "Initialize the eight SHA-256 state words from the specification.",
            "input": "SHA-256 initialization constants",
            "output": "H0..H7 initialized",
        },
    ]

    def record_round(block, group, a, b, c, d, e, f, g, h):
        start = (group - 1) * 16 + 1
        end = group * 16
        steps.append({
            "title": f"Block {block}, rounds {start}-{end}",
            "explanation": "State after this group of 16 SHA-256 compression rounds.",
            "input": f"block {block}, round group {group}",
            "output": f"A={a:08x} B={b:08x} C={c:08x} D={d:08x} E={e:08x} F={f:08x} G={g:08x} H={h:08x}",
        })

    digest = sha256(message_bytes, on_round=record_round)
    steps.append({
        "title": "Final digest",
        "explanation": "Concatenate the final eight 32-bit state words.",
        "input": "H0..H7",
        "output": digest,
    })
    return {"steps": steps, "result": digest}
