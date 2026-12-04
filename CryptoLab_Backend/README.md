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
| POST | `/api/v1/simulate` | Simulate Diffie-Hellman key exchange |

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

### Diffie-Hellman simulation request

```json
{
  "prime": 23,
  "base": 5,
  "private_a": 6,
  "private_b": 15
}
```

Diffie-Hellman is key exchange, not message encryption. It returns both public values and both calculated shared keys.

## 4. Example results

- S-DES: plaintext `10100010`, key `1010000010` -> ciphertext `01100011`.
- MD5: `abc` -> `900150983cd24fb0d6963f7d28e17f72`.
- Diffie-Hellman default values -> public A `8`, public B `19`, shared key `2` on both sides.

## 5. Important notes

- This is an educational project, not production-grade cryptography.
- MD5 is not suitable for password storage or security-sensitive integrity protection.
- The supplied S-DES S-boxes are retained exactly as in the earlier exercise; this is an educational variant, not necessarily textbook-standard S-DES.
- The RSA implementation encrypts one integer at a time and does not use secure padding. Do not use it to protect real data.
- For production deployment, enable Firebase ID-token verification, restrict CORS to the Flutter app's trusted origins, and use established cryptographic libraries for real security.

## 6. Flutter connection

During Android emulator development, the host machine is usually reachable at:

`http://10.0.2.2:8000`

For a physical phone, use your computer's LAN IP address and ensure both devices are on the same network.

The Flutter app should send JSON requests to the endpoints above. For example, the base URL can be configured once in the Flutter networking layer.
