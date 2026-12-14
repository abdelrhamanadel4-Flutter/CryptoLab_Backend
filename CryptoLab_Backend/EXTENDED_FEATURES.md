# CryptoLab Backend – Extended Features

## Setup

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open `http://127.0.0.1:8000/docs` to test endpoints.

## Added endpoints

- `POST /api/v1/des/encrypt` – JSON: `{ "message": "hello", "key": "3132333435363738", "mode": "CBC" }`. DES key is 8 bytes encoded as 16 hex characters.
- `POST /api/v1/des/decrypt` – JSON: `{ "ciphertext": "...", "key": "3132333435363738", "mode": "CBC" }`.
- `POST /api/v1/aes/encrypt` – JSON: `{ "message": "hello", "key": "30313233343536373839616263646566" }` (AES-128 key in hex).
- `POST /api/v1/aes/decrypt` – JSON: `{ "ciphertext": "...", "key": "..." }`.
- `POST /api/v1/hash/sha256` – JSON: `{ "message": "hello" }`.
- `POST /api/v1/pipeline/run` – JSON: `{ "message": "hello", "steps": [{"algorithm":"SHA256"}] }`. Steps support DES, AES, MD5 and SHA256; DES/AES keys are hex strings. DES/AES pipeline output becomes binary bytes for the next step; final result is hex.
- `GET /api/v1/diffie-hellman/parameters` – generates small demonstration p/g values.
- `POST /api/v1/sdes/text-encrypt` – JSON: `{ "message":"hello", "key":"1010000010" }`; response includes `original_length` metadata.
- `POST /api/v1/sdes/text-decrypt` – send returned `ciphertext`, key and `original_length`.
- `POST /api/v1/files/des/encrypt` – multipart fields: `file`, `key` (16 hex chars), optional `mode` (CBC/ECB). Returns a JSON bundle containing ciphertext, original filename and SHA-256 digest.
- `POST /api/v1/files/des/decrypt` – multipart fields: `file` (the JSON bundle), `key`.
- `POST /api/v1/files/hybrid/encrypt` – multipart field: `file`. Returns an educational RSA-OAEP + DES-CBC bundle.
- `POST /api/v1/files/hybrid/decrypt` – multipart field: `file` (the bundle).

## Design notes

- DES uses the standard DES primitive; the PC-1, rotation schedule and PC-2 round-key schedule are also exposed by `des_round_keys()` for demonstration. DES is obsolete and must not protect real data.
- AES-CBC uses a random IV and PKCS#7 padding. For production, prefer an authenticated mode such as AES-GCM.
- SHA-256 is provided for integrity hashing. A plain hash does not authenticate who created a file; use a digital signature for authenticity.
- The existing RSA integer key generation uses tiny classroom primes. The file hybrid demo creates a fresh 2048-bit RSA key and includes its private key in the demonstration bundle so the round trip can be shown without a key-management service. This is deliberately NOT secure key storage and must be replaced with separately stored private keys before any real deployment.
- The S-DES text endpoints preserve the original UTF-8 byte length as metadata, so zero bits in the last block are not mistaken for original data.
- `POST /api/v1/hash/sha1` – JSON: `{ "message": "abc" }`.
- `POST /api/v1/dss/keygen` – returns classroom public/private key values and p/q/g.
- `POST /api/v1/dss/sign` – JSON: `{ "message":"hello", "private_key": 3 }` using the private key from keygen.
- `POST /api/v1/dss/verify` – JSON: `{ "message":"hello", "signature":{"r":1,"s":2}, "public_key": 18 }` using the signature and public key from the preceding operations.

SHA-1 is included to match the supplied lecture algorithm. SHA-1 and MD5 are legacy hash functions and should not be selected for security-sensitive new systems. DSS uses deliberately tiny classroom parameters; it demonstrates the signing/verification mathematics only.
