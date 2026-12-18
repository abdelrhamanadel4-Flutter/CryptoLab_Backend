"""Step-by-step trace for the educational Vigenere cipher."""

from app.algorithms.vigenere import crypt, validate_key


def vigenere_simulation(message, key, decrypt=False):
    if not isinstance(message, str):
        raise TypeError("Vigenere simulation message must be text.")
    key = validate_key(key)
    raw = message.encode("utf-8")
    result = crypt(raw, key, decrypt=decrypt).decode("utf-8")
    operation = "Decryption" if decrypt else "Encryption"
    steps = [
        {
            "title": "Input encoding",
            "explanation": "Encode the message as UTF-8 bytes; only ASCII English letters are shifted.",
            "input": message,
            "output": raw.hex(),
        },
        {
            "title": "Vigenere key",
            "explanation": "Repeat the English-letter key across English letters in the message; punctuation and other bytes do not consume key positions.",
            "input": key,
            "output": ", ".join(str(ord(char.lower()) - ord("a")) for char in key),
        },
        {
            "title": f"Vigenere {operation}",
            "explanation": "Shift each ASCII A-Z or a-z character by the matching key value; preserve other characters.",
            "input": message,
            "output": result,
        },
    ]
    return {"steps": steps, "result": result}
