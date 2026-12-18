from ecdsa import SigningKey, BadSignatureError


def generate_keypair():
    private_key = SigningKey.generate()
    public_key = private_key.get_verifying_key()

    return private_key, public_key


def sign(message, private_key):
    signature = private_key.sign(message)
    return signature


def verify(signature, message, public_key):
    try:
        return bool(public_key.verify(signature, message))
    except (BadSignatureError, TypeError, ValueError):
        return False
