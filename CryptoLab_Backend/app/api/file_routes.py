import json

from fastapi import APIRouter, File, Form, HTTPException, UploadFile
from fastapi.responses import Response

from app.services import algorithms
from app.services import extended_algorithms as ext
from app.services import file_encryption

router = APIRouter()
def _safe_download_name(name: str, fallback: str = "file") -> str:
    name = (name or fallback).replace('\\', '/').split('/')[-1].strip()
    name = ''.join(ch for ch in name if ch not in '\r\n"\\;')
    return name or fallback


@router.post('/api/v1/files/des/encrypt', tags=['File Encryption'])
async def file_des_encrypt(
    file: UploadFile = File(...),
    key: str = Form(...),
    mode: str = Form('CBC'),
    hash_algorithm: str = Form('sha1'),
):
    """Encrypt an uploaded file with DES and return a downloadable encrypted JSON package."""
    try:
        data = await file.read()
        if file.filename is None and data == b"":
            raise ValueError("No file uploaded.")
        # empty file is allowed
        result = ext.des_encrypt(data, bytes.fromhex(key), mode)
        original_name = _safe_download_name(file.filename or 'file')
        hash_name, digest = file_encryption.hash_file_data(data, hash_algorithm)
        payload = {
            'algorithm': 'DES',
            'version': 1,
            'mode': mode.upper(),
            'original_filename': original_name,
            'original_size': len(data),
            'ciphertext': result['ciphertext'],
            'iv': result.get('iv'),
            'hash_algorithm': hash_name,
            'hash': digest,
            'integrity': {'algorithm': hash_name, 'value': digest}
        }
        return Response(
            content=json.dumps(payload),
            media_type='application/json',
            headers={'Content-Disposition': f'attachment; filename="{original_name}.des.json"'}
        )
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/des/decrypt', tags=['File Encryption'])
async def file_des_decrypt(file: UploadFile = File(...), key: str = Form(...)):
    """Decrypt a DES encrypted package and return the original file as a download."""
    try:
        raw = await file.read()
        bundle = json.loads(raw.decode('utf-8'))
        if not isinstance(bundle, dict):
            raise ValueError("Encrypted package must be a JSON object.")
        for field in ('ciphertext', 'mode'):
            if field not in bundle:
                raise ValueError(f"Corrupted or incomplete package. Missing field: {field}")
        data = ext.des_decrypt(
            bundle['ciphertext'], bytes.fromhex(key), bundle['mode'],
            iv_hex=bundle.get('iv'),
        )
        integrity = bundle.get('integrity') or {}
        expected = bundle.get('hash') or bundle.get('sha256') or integrity.get('value')
        hash_algorithm = bundle.get('hash_algorithm') or integrity.get('algorithm')
        if not hash_algorithm and 'sha256' in bundle:
            hash_algorithm = 'sha256'
        if not expected or not hash_algorithm:
            raise ValueError('Encrypted package is missing file integrity metadata.')
        _, actual = file_encryption.hash_file_data(data, hash_algorithm, allow_legacy=True)
        if actual != expected:
            raise ValueError('Integrity verification failed: decrypted file hash does not match the package.')
        name = _safe_download_name(bundle.get('original_filename', 'decrypted_file'))
        return Response(
            content=data,
            media_type='application/octet-stream',
            headers={'Content-Disposition': f'attachment; filename="{name}"'}
        )
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Encrypted package must be a valid UTF-8 JSON file.")
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/hybrid/encrypt', tags=['File Encryption'])
async def file_hybrid_encrypt(
    file: UploadFile = File(...),
    public_key_pem: str = Form(None),
    hash_algorithm: str = Form('sha1'),
):
    """Hybrid encrypt a file (RSA-OAEP + DES-CBC).

    - Generates a random DES session key and encrypts the file with DES.
    - Encrypts the DES session key with the RSA public key.
    - Returns a downloadable JSON package. The RSA private key is NEVER stored inside the package.
    - If no public_key_pem is provided, a demo RSA keypair is generated and the private key is
      returned separately in the response JSON (not inside 'package').
    """
    try:
        data = await file.read()
        original_name = _safe_download_name(file.filename or 'file')
        result = file_encryption.hybrid_encrypt_file(
            data, original_filename=original_name,
            rsa_public_key_pem=public_key_pem, hash_algorithm=hash_algorithm,
        )
        package = result['bundle']
        response_payload = {
            'package': package,
            'package_is_downloadable': True,
            'private_key_pem': result.get('generated_private_key_pem'),
            'note': result.get('note', 'Private key was not stored in the package. Use your own private key for decryption.')
        }
        # Return as downloadable JSON. The private key (if generated) is separate top-level field, not inside package.
        return Response(
            content=json.dumps(response_payload),
            media_type='application/json',
            headers={'Content-Disposition': f'attachment; filename="{original_name}.hybrid.json"'}
        )
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/hybrid/decrypt', tags=['File Encryption'])
async def file_hybrid_decrypt(file: UploadFile = File(...), private_key_pem: str = Form(...)):
    """Decrypt a hybrid encrypted package using a separately provided RSA private key."""
    try:
        raw = await file.read()
        payload = json.loads(raw.decode('utf-8'))
        # Accept either {package: {...}} or legacy/direct bundle shape (but without private key).
        bundle = payload.get('package') if isinstance(payload, dict) and 'package' in payload else payload
        if not isinstance(bundle, dict):
            raise ValueError("Encrypted package must be a JSON object.")
        # Security: do not read private key from package.
        result = file_encryption.hybrid_decrypt_file(bundle, private_key_pem=private_key_pem)
        name = _safe_download_name(result['original_filename'])
        return Response(
            content=result['data'],
            media_type='application/octet-stream',
            headers={
                'Content-Disposition': f'attachment; filename="{name}"',
                'X-Integrity-Verified': 'true',
                'X-Hash-Algorithm': result['hash_algorithm'],
                'X-Integrity-Hash': result['hash']
            }
        )
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail="Encrypted package must be a valid UTF-8 JSON file.")
    except (ValueError, KeyError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=400, detail=str(e))

@router.post('/api/v1/files/hash', tags=['File Encryption'])
async def file_hash(file: UploadFile = File(...), algorithm: str = Form('sha1')):
    """Compute an MD5 or SHA-1 digest of an uploaded file."""
    try:
        data = await file.read()
        name = _safe_download_name(file.filename or 'file')
        full_name, digest = file_encryption.hash_file_data(data, algorithm)
        return {
            'algorithm': full_name,
            'filename': name,
            'size': len(data),
            'hash': digest,
            'hash_length': len(digest)
        }
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))


def _file_hash_value(data: bytes, algo: str):
    return file_encryption.hash_file_data(data, algo)


@router.post('/api/v1/files/encrypt-authenticated', tags=['File Encryption'])
async def file_encrypt_authenticated(
    file: UploadFile = File(...),
    encryption: str = Form('des'),
    key: str = Form(None),
    mode: str = Form('CBC'),
    hash_algorithm: str = Form('sha1'),
    hash_target: str = Form('plaintext'),
    sign: bool = Form(False)
):
    """Encrypt+Hash/Sign file mode (e.g., Encrypt-then-MAC style).

    - encryption: 'des' or 'hybrid'
    - hash_target: 'plaintext' (hash before encryption) or 'ciphertext' (Encrypt-then-Hash)
    - sign=True adds an educational DSS signature over the selected hash digest string.
    - For DES, provide `key` (16 hex chars). For hybrid, provide RSA `public_key_pem` in `key`
      or omit it to generate a demo keypair (private key returned separately, never bundled).
    """
    try:
        data = await file.read()
        name = _safe_download_name(file.filename or 'file')
        enc = encryption.lower().strip()
        if hash_target not in ('plaintext', 'ciphertext'):
            raise ValueError("hash_target must be 'plaintext' or 'ciphertext'.")
        hash_name, digest = _file_hash_value(data if hash_target == 'plaintext' else b'', hash_algorithm)

        package = {
            'algorithm': f'{enc.upper()}+{hash_name}',
            'mode': 'encrypt-authenticated',
            'original_filename': name,
            'original_size': len(data),
            'encryption': enc,
            'hash_algorithm': hash_name,
            'hash_target': hash_target,
            'hash': digest,
            'integrity': {'algorithm': hash_name, 'value': digest, 'target': hash_target}
        }
        response_payload = {'package': package}
        private_pem = None

        if enc == 'des':
            key_bytes = bytes.fromhex(str(key or ''))
            if len(key_bytes) != 8:
                raise ValueError('DES key must be exactly 8 bytes (16 hex chars).')
            result = ext.des_encrypt(data, key_bytes, mode.upper())
            package.update({'ciphertext': result['ciphertext'], 'iv': result.get('iv'), 'des_mode': mode.upper()})
            if hash_target != 'plaintext':
                hash_name, digest = _file_hash_value(bytes.fromhex(result['ciphertext']), hash_algorithm)
                package.update({'hash_algorithm': hash_name, 'hash': digest,
                                'integrity': {'algorithm': hash_name, 'value': digest, 'target': 'ciphertext'}})
        elif enc == 'hybrid':
            hybrid = file_encryption.hybrid_encrypt_file(
                data, original_filename=name,
                rsa_public_key_pem=(key or None), hash_algorithm=hash_algorithm,
            )
            bundle = hybrid['bundle']
            private_pem = hybrid.get('generated_private_key_pem')
            package.update({
                'ciphertext': bundle['ciphertext'],
                'encrypted_key': bundle['encrypted_key'],
                'iv': bundle.get('iv'),
                'rsa_public_key': bundle.get('public_key')
            })
            if hash_target != 'plaintext':
                hash_name, digest = _file_hash_value(bytes.fromhex(bundle['ciphertext']), hash_algorithm)
                package.update({'hash_algorithm': hash_name, 'hash': digest,
                                'integrity': {'algorithm': hash_name, 'value': digest, 'target': 'ciphertext'}})
            if private_pem:
                response_payload['note'] = hybrid.get('note', 'Private key returned separately; never inside package.')
        else:
            raise ValueError('Unsupported encryption mode. Use des or hybrid.')

        if sign:
            keys = algorithms.dss_keygen()
            signature = algorithms.dss_sign(package['hash'], keys['private_key'])
            package['signature'] = signature.hex()
            package['dss_public_key'] = keys['public_key']
            response_payload['dss_private_key'] = keys['private_key']

        response_payload['private_key_pem'] = private_pem
        return Response(
            content=json.dumps(response_payload),
            media_type='application/json',
            headers={'Content-Disposition': f'attachment; filename="{name}.auth.json"'}
        )
    except (ValueError, TypeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


@router.post('/api/v1/files/decrypt-authenticated', tags=['File Encryption'])
async def file_decrypt_authenticated(
    file: UploadFile = File(...),
    key: str = Form(None),
    private_key_pem: str = Form(None)
):
    """Decrypt an Encrypt+Hash/Sign package with integrity verification before returning the file."""
    try:
        raw = await file.read()
        payload = json.loads(raw.decode('utf-8'))
        package = payload.get('package') if isinstance(payload, dict) and 'package' in payload else payload
        if not isinstance(package, dict):
            raise ValueError('Encrypted package must be a JSON object.')
        for field in ('ciphertext', 'encryption', 'hash', 'integrity'):
            if field not in package:
                raise ValueError(f'Corrupted or incomplete package. Missing field: {field}')

        enc = str(package.get('encryption', '')).lower()
        hash_target = package.get('hash_target') or package.get('integrity', {}).get('target', 'plaintext')

        # Verify signature if present (educational DSS).
        if 'signature' in package:
            signature = bytes.fromhex(package['signature'])
            ok = algorithms.dss_verify(
                package['hash'], signature, package['dss_public_key']
            )
            if not ok:
                raise ValueError('DSS signature verification failed.')

        if enc == 'des':
            key_bytes = bytes.fromhex(str(key or ''))
            if len(key_bytes) != 8:
                raise ValueError('DES key must be exactly 8 bytes (16 hex chars).')
            data = ext.des_decrypt(
                package['ciphertext'], key_bytes, package.get('des_mode', 'CBC'),
                iv_hex=package.get('iv'),
            )
        elif enc == 'hybrid':
            if not private_key_pem:
                raise ValueError('private_key_pem is required for hybrid decryption.')
            result = file_encryption.hybrid_decrypt_file(
                package, private_key_pem=private_key_pem, verify_integrity=False
            )
            data = result['data']
        else:
            raise ValueError('Unsupported encryption mode in package.')

        target_data = data if hash_target == 'plaintext' else bytes.fromhex(package['ciphertext'])
        stored_algorithm = package.get('hash_algorithm') or package.get('integrity', {}).get('algorithm')
        if not stored_algorithm and 'sha256' in package:
            stored_algorithm = 'sha256'
        if not stored_algorithm:
            raise ValueError('Encrypted package is missing its integrity algorithm.')
        _, actual = file_encryption.hash_file_data(target_data, stored_algorithm, allow_legacy=True)
        if actual != package['hash']:
            raise ValueError('Integrity verification failed: hash mismatch.')

        name = _safe_download_name(package.get('original_filename', 'decrypted_file'))
        return Response(
            content=data,
            media_type='application/octet-stream',
            headers={
                'Content-Disposition': f'attachment; filename="{name}"',
                'X-Integrity-Verified': 'true',
                'X-Hash-Algorithm': stored_algorithm.upper().replace('SHA1', 'SHA-1').replace('SHA256', 'SHA-256')
            }
        )
    except UnicodeDecodeError:
        raise HTTPException(status_code=400, detail='Encrypted package must be a valid UTF-8 JSON file.')
    except (ValueError, KeyError, TypeError, json.JSONDecodeError) as e:
        raise HTTPException(status_code=400, detail=str(e))


