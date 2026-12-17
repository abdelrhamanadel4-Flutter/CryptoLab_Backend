"""Detailed step-by-step simulation for educational S-DES text encryption."""

from app.algorithms.sdes import process_byte


def sdes_simulation(message, key):
    if not isinstance(message, str):
        raise TypeError("S-DES simulation message must be text.")
    if not message:
        raise ValueError("Message must not be empty.")

    raw = message.encode("utf-8")
    steps = [
        {
            "title": "UTF-8 encoding",
            "explanation": "Convert the submitted text into UTF-8 bytes. Each byte is one independent 8-bit S-DES block.",
            "input": message,
            "output": raw.hex(),
        },
        {
            "title": "Block preparation",
            "explanation": "Split the bytes into 8-bit blocks. S-DES uses one byte per block, so no padding is added.",
            "input": f"{len(raw)} byte(s)",
            "output": " | ".join(f"{byte:08b}" for byte in raw),
        },
    ]

    descriptions = {
        "P10": "Permute the 10-bit key using P10.",
        "LS-1": "Rotate both 5-bit key halves left by one position.",
        "K1 = P8": "Apply P8 to derive the first round key K1.",
        "LS-2": "Rotate both key halves left by two additional positions.",
        "K2 = P8": "Apply P8 to derive the second round key K2.",
        "IP": "Apply the initial permutation to the 8-bit input block.",
        "Swap": "Swap the two 4-bit halves between the Feistel rounds.",
        "IP inverse (output)": "Apply the inverse initial permutation to produce the encrypted byte.",
    }

    ciphertext = bytearray()
    for block_number, value in enumerate(raw, 1):
        trace = []
        encrypted = process_byte(value, key, trace=trace)
        ciphertext.append(encrypted)
        previous = f"{value:08b}"
        for title, output in trace:
            if title.endswith(": E/P(R)"):
                explanation = "Expand and permute the right half from 4 bits to 8 bits."
            elif title.endswith(": XOR key"):
                explanation = "XOR the expanded right half with this Feistel round's subkey."
            elif title.endswith(": S-boxes"):
                explanation = "Substitute each 4-bit half through S0 and S1."
            elif title.endswith(": P4"):
                explanation = "Permute the four S-box output bits using P4."
            elif title.endswith(": L XOR P4"):
                explanation = "XOR the P4 result with the current left half."
            else:
                explanation = descriptions.get(title, "Intermediate S-DES key-schedule value.")
            steps.append({
                "title": f"Block {block_number}: {title}",
                "explanation": explanation,
                "input": previous,
                "output": output,
            })
            previous = output

    result = bytes(ciphertext).hex()
    steps.append({
        "title": "Hexadecimal ciphertext",
        "explanation": "Convert the encrypted bytes to lowercase hexadecimal for the API result.",
        "input": f"{len(ciphertext)} encrypted byte(s)",
        "output": result,
    })
    return {"steps": steps, "result": result}
