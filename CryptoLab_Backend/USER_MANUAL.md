# CryptoLab Backend User Manual

## 1. Installation

```bash
python -m venv .venv
# Windows
.venv\Scripts\activate
# macOS/Linux
source .venv/bin/activate
pip install -r requirements.txt
```

## 2. Run the server

```bash
uvicorn app.main:app --reload
```

- API: http://127.0.0.1:8000
- Swagger docs: http://127.0.0.1:8000/docs
- Health: http://127.0.0.1:8000/health

## 3. Diffie-Hellman (key exchange)

Diffie-Hellman creates a shared secret over a public channel. It does **not** encrypt messages.

### Generate parameters
`GET /api/v1/diffie-hellman/parameters`

Response:
```json
{"prime": 149, "base": 43, "note": "Small demonstration parameters are for education only..."}
```

### Generate key pair (independent per user)
`POST /api/v1/diffie-hellman/keypair`
```json
{"prime": 149, "base": 43}
```
Response:
```json
{"prime":149,"base":43,"private_key":23,"public_key":...,"note":"..."}
```
Omit `private_key` to generate a random one.

### Compute shared secret
`POST /api/v1/diffie-hellman/shared-secret`
```json
{"prime":149, "other_public": 12, "private_key": 23}
```

### Full exchange demo
`POST /api/v1/diffie-hellman/exchange`
```json
{}
```
Returns prime/base, private_a/private_b, public_a/public_b, shared_key_a/shared_key_b, keys_match.

## 4. Pipeline

`POST /api/v1/pipeline/run`

Example: DES Encryption -> SHA-1 Hash
```json
{
  "message": "hello world",
  "steps": [
    {"algorithm": "DES", "operation": "encrypt", "key": "133457799BBCDFF1", "mode": "CBC"},
    {"algorithm": "SHA-1", "operation": "hash"}
  ]
}
```

Example: DES Encryption -> SHA-1 Hash
```json
{
  "message": "hello",
  "steps": [
    {"algorithm": "DES", "operation": "encrypt", "key": "133457799BBCDFF1", "mode": "CBC"},
    {"algorithm": "SHA-1", "operation": "hash"}
  ]
}
```

Supported: SDES, DES, Vigenere, MD5, SHA-1, RSA (encrypt/decrypt), DSS (sign/verify), Diffie-Hellman (context/generate).
- Hash operations take current data and output hex digest.
- DES decrypt expects ciphertext hex (from prior encrypt step or manual input).
- Vigenere accepts English-letter keys and shifts English letters only.
- S-DES uses 10-bit key and 8-bit blocks; pipeline carries UTF-8 text and stores original_length in context.
- RSA pipeline is educational integer RSA (numeric message).
- DSS uses educational small parameters.
- Diffie-Hellman is a context/key-generation step, not a data transform.

Response includes: `ok`, `status`, `result`, `final_output`, `steps` (each with status/input/output/error/metadata).

Invalid/missing config returns 400 with details. Failed steps are not silently skipped.

## 5. File encryption (DES)

### Encrypt
`POST /api/v1/files/des/encrypt` (multipart form)
- `file`: uploaded file (.txt or binary)
- `key`: DES key as 16 hex chars (8 bytes), e.g. `133457799BBCDFF1`
- `mode`: `CBC` (default) or `ECB`

Returns downloadable JSON package:
```json
{
  "algorithm":"DES","mode":"CBC","original_filename":"hello.txt","original_size":5,
  "ciphertext":"...","iv":"...","hash_algorithm":"SHA-1","hash":"..."
}
```

### Decrypt
`POST /api/v1/files/des/decrypt` (multipart form)
- `file`: the encrypted JSON package
- `key`: same DES key

Returns the original file as a downloadable attachment with original filename restored. MD5 or SHA-1 integrity is verified before returning.

## 6. Hybrid file encryption (RSA + DES)

### Encrypt
`POST /api/v1/files/hybrid/encrypt` (multipart form)
- `file`: uploaded file
- `public_key_pem` (optional): RSA public key PEM. If omitted, a demo 2048-bit keypair is generated.

Flow:
1. Generate random DES session key.
2. Encrypt file bytes with DES-CBC.
3. Encrypt DES session key with RSA-OAEP public key.
4. Package encrypted data + encrypted DES key + IV + original filename + MD5 or SHA-1 digest.

Response (downloadable JSON):
```json
{
  "package": { "algorithm":"RSA-OAEP+DES-CBC", "ciphertext":"...", "encrypted_key":"...", "public_key":"...", "hash_algorithm":"SHA-1", "hash":"...", "original_filename":"..." },
  "private_key_pem": "-----BEGIN RSA PRIVATE KEY-----...", 
  "note": "..."
}
```

**IMPORTANT:** The RSA private key is **never stored inside `package`**. If a demo keypair was generated, `private_key_pem` is returned separately. Save it securely.

### Decrypt
`POST /api/v1/files/hybrid/decrypt` (multipart form)
- `file`: the encrypted JSON package
- `private_key_pem`: RSA private key PEM (provided separately)

Returns the original decrypted file as download after integrity verification.

## 7. Extra project-required endpoints

- `POST /api/v1/sdes/keygen`: generates a random 10-bit S-DES key and derives subkeys K1/K2.
- `POST /api/v1/des/round-keys`: body `{"key":"133457799BBCDFF1"}` returns all 16 DES round keys.
- `POST /api/v1/files/hash`: upload a file + `algorithm` (`md5` or `sha1`) to hash file bytes.

### Encrypt + Hash / Sign file mode
- `POST /api/v1/files/encrypt-authenticated`
  - multipart fields: `file`, `encryption` (`des` or `hybrid`), `key` (DES key hex or RSA public key PEM), `hash_algorithm` (`md5` or `sha1`), `hash_target` (`plaintext` or `ciphertext`), `sign` (`true` to add educational DSS signature).
  - For Encrypt-then-Hash (Authenticated Encryption) use `hash_target=ciphertext`.
  - Response JSON contains `package` (encrypted data + hash/signature metadata). Private keys are returned outside the package.
- `POST /api/v1/files/decrypt-authenticated`
  - upload the package + `key` (DES) or `private_key_pem` (hybrid).
  - verifies DSS signature (if present) and hash before returning the original file.

## 8. Integrity verification

- MD5 or SHA-1 hash of the selected file data is stored in the package.
- On decryption, hash is recomputed and compared.
- Tampered/corrupted files are rejected with HTTP 400.

## 9. Other useful endpoints

- `POST /api/v1/hash` - MD5
- `POST /api/v1/hash/sha1` - SHA-1
- `POST /api/v1/dss/keygen`, `/api/v1/dss/sign`, `/api/v1/dss/verify`
- `POST /api/v1/rsa/keypair` - generate real RSA PEM keypair for hybrid demo
- `POST /api/v1/sdes/text-encrypt` / `/api/v1/sdes/text-decrypt`

## 10. Security notes

- Educational implementation. Do not use for real secrets.
- MD5/SHA-1 are broken for collision resistance.
- S-DES/DSS/small RSA/DH parameters are insecure by design for real use.
- Never store private keys inside encrypted packages.
