---
title: CryptoLab API
emoji: 🔐
colorFrom: indigo
colorTo: purple
sdk: docker
app_port: 7860
pinned: false
license: mit
---

# CryptoLab Backend

FastAPI backend for the CryptoLab educational cryptography platform.

## What is included

- **MD5** hashing implemented from scratch (educational).
- **SHA-1** hashing (educational implementation).
- **SHA-256** hashing (standard library, used for integrity).
- **S-DES** encryption/decryption (educational 8-bit block cipher).
- **DES** encryption/decryption (ECB/CBC) for text and files.
- **AES** encryption/decryption (CBC) for text/pipeline.
- **RSA** educational key generation and integer encryption/decryption.
- **RSA-OAEP + DES-CBC hybrid** file encryption.
- **Diffie-Hellman** parameter generation, independent keypair generation, shared-secret computation, and full exchange demo.
- **DSS** (educational small-parameter DSA-style) signing/verification.
- **Pipeline engine** for chaining supported operations.
- **File encryption/decryption** with SHA-256 integrity verification and downloadable files.
- REST JSON endpoints and automatic Swagger documentation.

> Educational project only. Small demo parameters/algorithms (MD5, S-DES, educational RSA/DSS) are **not secure for production**.

## Requirements

- Python 3.10+
- pip

## Install & run

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS/Linux
# source .venv/bin/activate

pip install -r requirements.txt
uvicorn app.main:app --reload
```

Open Swagger: `http://127.0.0.1:8000/docs`  
Health check: `http://127.0.0.1:8000/health`

## Main endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Health check |
| GET | `/api/v1/algorithms` | List supported algorithms |
| POST | `/api/v1/hash` | MD5 hash |
| POST | `/api/v1/hash/sha1` | SHA-1 hash |
| POST | `/api/v1/hash/sha256` | SHA-256 hash |
| POST | `/api/v1/encrypt` | Encrypt (S-DES / RSA) |
| POST | `/api/v1/decrypt` | Decrypt (S-DES / RSA) |
| POST | `/api/v1/encrypt-text` | S-DES text encryption (8-bit blocks) |
| POST | `/api/v1/decrypt-text` | S-DES text decryption |
| POST | `/api/v1/keygen` | Educational RSA key generation |
| POST | `/api/v1/rsa/keypair` | Real RSA PEM keypair for hybrid file demo |
| POST | `/api/v1/sdes/keygen` | Generate a random 10-bit S-DES key + K1/K2 |
| POST | `/api/v1/des/round-keys` | List the 16 DES round keys (PC-1, shifts, PC-2) |
| POST | `/api/v1/simulate` | Algorithm simulation (MD5, S-DES, DES, AES, RSA, Diffie-Hellman, SHA-1, SHA-256, DSS/DSA) |
| GET/POST | `/api/v1/diffie-hellman/parameters` | Generate/validate DH parameters |
| POST | `/api/v1/diffie-hellman/keypair` | Generate DH private/public key |
| POST | `/api/v1/diffie-hellman/shared-secret` | Compute DH shared secret |
| POST | `/api/v1/diffie-hellman/exchange` | Full DH exchange demo |
| POST | `/api/v1/des/encrypt` | DES encrypt text (ECB/CBC) |
| POST | `/api/v1/des/decrypt` | DES decrypt text (accepts ciphertext+mode+key; IV optional when embedded) |
| POST | `/api/v1/aes/encrypt` | AES-CBC encrypt text |
| POST | `/api/v1/aes/decrypt` | AES-CBC decrypt text (accepts ciphertext+key; IV optional when embedded) |
| POST | `/api/v1/sdes/text-encrypt` | S-DES UTF-8 text encrypt |
| POST | `/api/v1/sdes/text-decrypt` | S-DES UTF-8 text decrypt (requires `ciphertext`, `key`, `original_length`) |
| POST | `/api/v1/dss/keygen` | DSS key generation (educational) |
| POST | `/api/v1/dss/sign` | DSS sign |
| POST | `/api/v1/dss/verify` | DSS verify |
| POST | `/api/v1/pipeline/run` | Run algorithm pipeline |
| POST | `/api/v1/files/des/encrypt` | Encrypt file (DES), downloadable package |
| POST | `/api/v1/files/des/decrypt` | Decrypt DES file package |
| POST | `/api/v1/files/hybrid/encrypt` | Hybrid RSA+DES file encrypt |
| POST | `/api/v1/files/hybrid/decrypt` | Hybrid RSA+DES file decrypt |
| POST | `/api/v1/files/hash` | MD5/SHA-1/SHA-256 hash of an uploaded file |
| POST | `/api/v1/files/encrypt-authenticated` | Encrypt + hash/sign file mode (Encrypt-then-Hash) |
| POST | `/api/v1/files/decrypt-authenticated` | Verify integrity and decrypt authenticated package |

## Diffie-Hellman

DH is a key-exchange algorithm (not message encryption). The API supports:
- parameter generation (`p`, `g`)
- independent random private key generation per user
- public key computation: `A = g^a mod p`, `B = g^b mod p`
- shared secret computation: `s = B^a mod p = A^b mod p`
- full exchange demo that verifies both secrets match

Small demo primes are for education only.

## Pipeline

`POST /api/v1/pipeline/run`

```json
{
  "message": "hello",
  "steps": [
    {"algorithm": "DES", "operation": "encrypt", "key": "133457799BBCDFF1", "mode": "CBC"},
    {"algorithm": "SHA-1", "operation": "hash"}
  ]
}
```

Supported pipeline algorithms: `SDES`, `DES`, `AES`, `MD5`, `SHA-1`, `SHA-256`, `RSA`, `DSS`, `Diffie-Hellman` (context step).
The response includes final output, per-step status, intermediate outputs, metadata, and errors (no silent skips).

## File encryption

### DES file
- Encrypt: upload file + `key` (16 hex chars) + `mode` (`CBC`/`ECB`) to `/api/v1/files/des/encrypt`.
- Returns a downloadable JSON package containing ciphertext, IV/mode, original filename, size, SHA-256.
- Decrypt: upload package + `key` to `/api/v1/files/des/decrypt`. Returns original file download after integrity verification.

### Hybrid RSA+DES file
- Encrypt: upload file to `/api/v1/files/hybrid/encrypt` (optionally provide `public_key_pem`).
- Server generates random DES session key, encrypts file with DES-CBC, encrypts DES key with RSA-OAEP.
- Package contains encrypted data, encrypted DES key, IV, filename, SHA-256. **RSA private key is never stored inside the package**.
- If no public key is supplied, a demo RSA keypair is generated and the private key is returned separately in the response (not inside `package`).
- Decrypt: upload package + `private_key_pem` form field to `/api/v1/files/hybrid/decrypt`.

## Integrity verification

SHA-256 is computed over original file bytes before encryption and stored in package metadata. Decryption recomputes SHA-256 and rejects tampered/corrupted files.

## Contract notes (text/simulation/file)

- **Simulation (`POST /api/v1/simulate`)**: request uses `algorithm` plus algorithm-specific inputs (`message`, `key`, `prime/base/private_a/private_b`, `p/q/e`, optional `mode/iv`). Response is compatible with the existing Flutter DTO: `{ algorithm, steps: [{title, explanation, input, output}], result: <string>, ... }`. For Diffie-Hellman the legacy top-level fields (`public_a/public_b/shared_key_a/shared_key_b/keys_match`) are preserved and `result` is the shared secret string.
- **DES text encrypt (`/api/v1/des/encrypt`)**: returns `result.ciphertext` as the canonical CBC/ECB ciphertext hex. For CBC, `result.ciphertext` = `IV + encrypted blocks` (hex); `result.iv` and `result.ciphertext_only` are also returned. Decrypt accepts either the canonical ciphertext (IV embedded) or `ciphertext_only` with a separate `iv` field. The IV is never applied twice.
- **AES text encrypt (`/api/v1/aes/encrypt`)**: AES-CBC only. `result.ciphertext` = `IV + encrypted blocks` (hex); `result.iv` and `result.ciphertext_only` are also returned. Decrypt accepts either canonical ciphertext or `ciphertext_only` + `iv`.
- **S-DES text (`/api/v1/encrypt-text`, `/api/v1/decrypt-text`)**: encrypt returns `result` (hex ciphertext), `block_count`, `original_length`, `encoding` (`utf-8`). Decrypt requires `message` (hex ciphertext) and `key`; response returns decrypted UTF-8 text. The lower-level `/api/v1/sdes/text-decrypt` requires `ciphertext`, `key`, and `original_length`.
- **RSA text**: `/api/v1/encrypt`/`/api/v1/decrypt` use educational integer RSA (`message` is the integer string). Use `/api/v1/keygen` or `/api/v1/rsa/keypair` for keys.
- **DSS/DH/hashes**: DSS uses `/api/v1/dss/keygen|sign|verify`; DH uses the `/api/v1/diffie-hellman/*` routes; hashes use `/api/v1/hash`, `/api/v1/hash/sha1`, `/api/v1/hash/sha256`, `/api/v1/files/hash`.
- **Authenticated file mode**: `/api/v1/files/encrypt-authenticated` returns a package + verification metadata (hash/signature over plaintext or ciphertext as selected). `/api/v1/files/decrypt-authenticated` verifies before returning plaintext. Wrong key/IV/corrupted package/signature mismatch returns 4xx with detail.

## Tests

```bash
pip install pytest
pytest -q
```

## Security notes

- MD5/SHA-1 are not suitable for secure password storage.
- S-DES, educational RSA/DSS, and small DH parameters are for learning only.
- Do not use this project to protect real sensitive data.
- Restrict CORS and add real auth for production deployments.
