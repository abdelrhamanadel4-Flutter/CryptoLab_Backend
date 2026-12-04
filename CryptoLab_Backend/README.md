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

- MD5 hashing implemented from scratch (no `hashlib`).
- S-DES encryption/decryption using the same educational tables and flow from the supplied code.
- RSA key generation and integer encryption/decryption.
- Diffie-Hellman shared-key simulation.
- REST JSON endpoints and automatic Swagger documentation.

Firebase Authentication, Firestore, chat, forum, quizzes, and scores remain separate Firebase responsibilities as agreed. This API currently focuses on algorithm execution.

## 1. Requirements

- Python 3.10+
- pip

## 2. Run locally

Open a terminal inside this folder:

```bash
python -m venv .venv
```

Windows:

```bash
.venv\Scripts\activate
```

macOS/Linux:

```bash
source .venv/bin/activate
```

Install dependencies:

```bash
pip install -r requirements.txt
```

Start the server:

```bash
uvicorn app.main:app --reload
```

Open Swagger:

`http://127.0.0.1:8000/docs`

Health check:

`http://127.0.0.1:8000/health`

## 3. Endpoints

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/health` | Check that the API is running |
| GET | `/api/v1/algorithms` | List available algorithms |
| POST | `/api/v1/hash` | Calculate MD5 |
| POST | `/api/v1/encrypt` | Encrypt using S-DES or RSA |
| POST | `/api/v1/decrypt` | Decrypt using S-DES or RSA |
| POST | `/api/v1/encrypt-text` | Encrypt UTF-8 text with S-DES |
| POST | `/api/v1/decrypt-text` | Decrypt S-DES hexadecimal ciphertext |
| POST | `/api/v1/keygen` | Generate an educational RSA key pair |
| POST | `/api/v1/simulate` | Simulate MD5, S-DES, RSA, or Diffie-Hellman |

### MD5 request

```json
{
  "algorithm": "md5",
  "message": "abc"
}
```

### S-DES encryption request

```json
{
  "algorithm": "sdes",
  "message": "10100010",
  "key": "1010000010"
}
```

### S-DES decryption request

```json
{
  "algorithm": "sdes",
  "message": "01100011",
  "key": "1010000010"
}
```

The single-block S-DES endpoints above accept exactly eight binary digits and return eight binary digits. The 10-bit key must contain only `0` and `1`.

### S-DES text requests

Both text endpoints accept the Flutter-compatible `{"message": "...", "key": "1010000010"}` shape. Text is UTF-8 encoded and each byte is encrypted as one 8-bit S-DES block. Since UTF-8 consists of complete bytes, no padding is added. Ciphertext is represented as lowercase hexadecimal, two hex characters per block; `block_count` is the number of encoded bytes. Decryption accepts either hex case and returns the decoded UTF-8 string.

```json
{"message": "text", "key": "1010000010"}
```

Encryption response:

```json
{"algorithm": "s-des", "result": "8ef8728e", "block_count": 4}
```

### RSA key generation

Provide `p` and `q` together to select explicit demonstration primes, or omit both to generate demonstration primes. For explicit primes, `e` defaults to 3; for generated primes, `e` defaults to 65537. `e` must be less than phi and coprime to phi.

```json
{"algorithm": "rsa", "p": 53, "q": 59, "e": 3}
```

The response contains the computed public key, private key, and `p`, `q`, and `phi`. These educational values are not secure for production.

### RSA encryption request

RSA here is the educational integer version from the example. With P=53, Q=59, E=3, N=3127. The message must be an integer from 0 to 3126.

```json
{
  "algorithm": "rsa",
  "message": "65",
  "p": 53,
  "q": 59,
  "e": 3
}
```

Use the same P, Q, and E values for the matching decrypt request.

### Simulation requests

The existing Diffie-Hellman request remains valid without an `algorithm` field:

```json
{
  "prime": 23,
  "base": 5,
  "private_a": 6,
  "private_b": 15
}
```

Diffie-Hellman is key exchange, not message encryption. It returns both public values and both calculated shared keys.

The endpoint also supports `{"algorithm":"md5","message":"abc"}`, `{"algorithm":"s-des","message":"text","key":"1010000010"}`, and `{"algorithm":"rsa","message":"65","p":53,"q":59,"e":3}`. Each returns a computed `steps` array and a `result`. MD5 simulation traces the UTF-8 bytes, padding, 64-byte blocks, and round states. S-DES simulation returns key-schedule, permutation, and round-function values for each byte. RSA simulation returns the computed key, square-and-multiply values, ciphertext, and decrypted integer.

## 4. Example results

- S-DES: plaintext `10100010`, key `1010000010` -> ciphertext `01100011`.
- MD5: `abc` -> `900150983cd24fb0d6963f7d28e17f72`.
- Diffie-Hellman default values -> public A `8`, public B `19`, shared key `2` on both sides.

## 5. Important notes

- This is an educational project, not production-grade cryptography.
- MD5 is a one-way hash, not encryption, and is not suitable for password storage or security-sensitive integrity protection.
- The supplied S-DES S-boxes are retained exactly as in the earlier exercise; this is an educational variant, not necessarily textbook-standard S-DES.
- S-DES and RSA with educational parameters are unsuitable for protecting real data. The RSA implementation encrypts one integer at a time and does not use secure padding.
- Invalid algorithm/cryptographic parameters return HTTP 400. Invalid request shapes and types return FastAPI's HTTP 422 validation response. Request sizes are bounded; credentials and plaintext are not logged.
- Simulation inputs are limited to 65,536 UTF-8 bytes for MD5 and 512 UTF-8 bytes for S-DES to keep trace responses bounded.
- For production deployment, enable Firebase ID-token verification, restrict CORS to the Flutter app's trusted origins, and use established cryptographic libraries for real security.

## 6. Tests

From the backend folder, install the test-only dependencies and run:

```bash
pip install pytest httpx
python -m pytest -q
```

## 7. Flutter connection

During Android emulator development, the host machine is usually reachable at:

`http://10.0.2.2:8000`

For a physical phone, use your computer's LAN IP address and ensure both devices are on the same network.

The Flutter app should send JSON requests to the endpoints above. For example, the base URL can be configured once in the Flutter networking layer.
