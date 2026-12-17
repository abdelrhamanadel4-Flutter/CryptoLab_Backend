"""Step-by-step ECDSA/DSS signature demonstration."""

import json

from app.algorithms.dss import generate_keypair, sign, verify


def dss_simulation(message: str) -> dict:
    message_bytes = message.encode("utf-8")
    private_key, public_key = generate_keypair()
    signature = sign(message_bytes, private_key)
    verified = verify(signature, message_bytes, public_key)
    signature_hex = signature.hex()
    public_key_hex = public_key.to_string().hex()

    steps = [
        {
            "title": "UTF-8 encoding",
            "explanation": "Encode the submitted message as UTF-8 bytes before signing.",
            "input": message,
            "output": message_bytes.hex(),
        },
        {
            "title": "Key generation",
            "explanation": "Generate an ECDSA key pair using the ecdsa library defaults.",
            "input": "SigningKey.generate()",
            "output": (
                f"curve={private_key.curve.name}; "
                f"hash={private_key.default_hashfunc.__name__}; "
                f"public_key={public_key_hex}"
            ),
        },
        {
            "title": "Digital signature",
            "explanation": "Sign the UTF-8 message using the generated private key and its default hash.",
            "input": message_bytes.hex(),
            "output": signature_hex,
        },
        {
            "title": "Signature verification",
            "explanation": "Verify the signature against the original message and public key.",
            "input": f"signature={signature_hex}; public_key={public_key_hex}",
            "output": str(verified),
        },
    ]
    result = json.dumps(
        {
            "signature": signature_hex,
            "public_key": public_key_hex,
            "curve": private_key.curve.name,
            "verified": verified,
        },
        sort_keys=True,
    )
    return {"steps": steps, "result": result}
