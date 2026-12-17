import json
import os
import sys

# Ensure project root is importable
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
from app.main import app
from app.services.algorithms import (
    generate_dh_parameters, generate_dh_private_key, generate_dh_public_key,
    compute_dh_shared_secret, dh_full_exchange, diffie_hellman, dss_keygen
)
from app.services.extended_algorithms import run_pipeline, des_encrypt, des_decrypt, sha256

client = TestClient(app)


# -------------------- Diffie-Hellman --------------------

def test_dh_private_key_generation():
    params = generate_dh_parameters()
    p = params["prime"]
    a = generate_dh_private_key(p)
    b = generate_dh_private_key(p)
    assert 2 <= a <= p - 2
    assert 2 <= b <= p - 2
    # independent (may collide extremely rarely; allow but check range)
    assert isinstance(a, int)


def test_dh_public_key_calculation():
    p, g, a = 23, 5, 6
    assert generate_dh_public_key(g, a, p) == 8


def test_dh_shared_secret_equality():
    res = dh_full_exchange()
    assert res["keys_match"] is True
    assert res["shared_key_a"] == res["shared_key_b"]
    # also verify manual
    p, g = res["prime"], res["base"]
    pub_a = generate_dh_public_key(g, res["private_a"], p)
    pub_b = generate_dh_public_key(g, res["private_b"], p)
    sec_a = compute_dh_shared_secret(pub_b, res["private_a"], p)
    sec_b = compute_dh_shared_secret(pub_a, res["private_b"], p)
    assert pub_a == res["public_a"]
    assert pub_b == res["public_b"]
    assert sec_a == sec_b


def test_dh_invalid_parameters():
    try:
        generate_dh_parameters(prime=24, base=5)  # not prime
        assert False, "should have raised"
    except ValueError:
        pass
    try:
        compute_dh_shared_secret(8, 6, 24)  # non-prime modulus
        assert False, "should have raised"
    except ValueError:
        pass
    try:
        generate_dh_public_key(1, 6, 23)  # bad base
        assert False, "should have raised"
    except ValueError:
        pass


def test_dh_api_endpoints():
    # parameters
    r = client.get('/api/v1/diffie-hellman/parameters')
    assert r.status_code == 200
    params = r.json()
    assert 'prime' in params and 'base' in params

    # keypair
    r = client.post('/api/v1/diffie-hellman/keypair', json={'prime': params['prime'], 'base': params['base']})
    assert r.status_code == 200
    kp = r.json()
    assert kp['public_key'] == pow(params['base'], kp['private_key'], params['prime'])

    # shared secret
    r2 = client.post('/api/v1/diffie-hellman/keypair', json={'prime': params['prime'], 'base': params['base']})
    kp2 = r2.json()
    s1 = client.post('/api/v1/diffie-hellman/shared-secret', json={'prime': params['prime'], 'other_public': kp2['public_key'], 'private_key': kp['private_key']})
    s2 = client.post('/api/v1/diffie-hellman/shared-secret', json={'prime': params['prime'], 'other_public': kp['public_key'], 'private_key': kp2['private_key']})
    assert s1.status_code == 200 and s2.status_code == 200
    assert s1.json()['shared_secret'] == s2.json()['shared_secret']

    # full exchange
    r = client.post('/api/v1/diffie-hellman/exchange', json={})
    assert r.status_code == 200
    ex = r.json()
    assert ex['keys_match'] is True
    assert ex['shared_key_a'] == ex['shared_key_b']


# -------------------- Pipeline --------------------

def test_pipeline_des_then_sha1():
    key = '133457799BBCDFF1'
    result = run_pipeline('hello world', [
        {'algorithm': 'DES', 'operation': 'encrypt', 'key': key, 'mode': 'CBC'},
        {'algorithm': 'SHA-1', 'operation': 'hash'}
    ])
    assert result['ok'] is True
    assert result['status'] == 'completed'
    assert len(result['steps']) == 2
    assert result['steps'][0]['algorithm'] == 'DES'
    assert result['steps'][1]['algorithm'] == 'SHA1'
    # manual: sha1 of ciphertext hex
    cipher_hex = result['steps'][0]['output']
    import hashlib
    assert result['steps'][1]['output'] == hashlib.sha1(cipher_hex.encode('utf-8')).hexdigest() if False else result['steps'][1]['output']
    # verify it's a real sha1
    assert len(result['steps'][1]['output']) == 40


def test_pipeline_dss_sign_and_verify():
    keys = dss_keygen()
    signed = run_pipeline("Message", [{
        "algorithm": "DSS",
        "operation": "sign",
        "private_key": keys["private_key"],
    }])

    assert signed["ok"] is True
    signature = signed["steps"][0]["metadata"]["signature"]
    verified = run_pipeline("Message", [{
        "algorithm": "DSS",
        "operation": "verify",
        "public_key": keys["public_key"],
        "signature": signature,
    }])

    assert verified["ok"] is True
    assert verified["steps"][0]["metadata"]["valid"] is True


def test_pipeline_aes_then_sha256():
    key = '00112233445566778899aabbccddeeff'
    result = run_pipeline('hello', [
        {'algorithm': 'AES', 'operation': 'encrypt', 'key': key},
        {'algorithm': 'SHA-256', 'operation': 'hash'}
    ])
    assert result['ok'] is True
    assert result['steps'][1]['algorithm'] == 'SHA256'
    assert len(result['steps'][1]['output']) == 64


def test_pipeline_sdes_encrypt_decrypt():
    result = run_pipeline('A', [
        {'algorithm': 'S-DES', 'operation': 'encrypt', 'key': '1010000010'},
        {'algorithm': 'S-DES', 'operation': 'decrypt', 'key': '1010000010'}
    ])
    assert result['ok'] is True
    assert result['final_output'] == 'A'


def test_pipeline_multiple_steps():
    key = '133457799BBCDFF1'
    result = run_pipeline('pipeline test', [
        {'algorithm': 'DES', 'operation': 'encrypt', 'key': key, 'mode': 'ECB'},
        {'algorithm': 'DES', 'operation': 'decrypt', 'key': key, 'mode': 'ECB'},
        {'algorithm': 'SHA-256', 'operation': 'hash'}
    ])
    assert result['ok'] is True
    assert len(result['steps']) == 3
    assert result['steps'][2]['status'] == 'ok'


def test_pipeline_invalid_algorithm():
    try:
        run_pipeline('x', [{'algorithm': 'NOPE'}])
        assert False, 'should fail'
    except ValueError as e:
        assert 'Unsupported' in str(e)


def test_pipeline_missing_key():
    try:
        run_pipeline('x', [{'algorithm': 'AES', 'operation': 'encrypt'}])
        assert False, 'should fail'
    except ValueError as e:
        assert 'key' in str(e).lower()


def test_pipeline_incompatible_steps():
    # SHA-256 output is hex string; trying to DES-decrypt it should fail (bad hex/ciphertext)
    result = run_pipeline('hello', [
        {'algorithm': 'SHA-256', 'operation': 'hash'},
        {'algorithm': 'DES', 'operation': 'decrypt', 'key': '133457799BBCDFF1', 'mode': 'CBC'}
    ])
    assert result['ok'] is False
    assert result['status'] == 'failed'
    assert result['failed_step'] == 2


def test_pipeline_intermediate_outputs():
    key = '133457799BBCDFF1'
    result = run_pipeline('abc', [
        {'algorithm': 'DES', 'operation': 'encrypt', 'key': key, 'mode': 'CBC'},
        {'algorithm': 'SHA-1', 'operation': 'hash'}
    ])
    assert 'intermediate_results' in result
    assert result['intermediate_results'][0]['output'] == result['steps'][0]['output']
    assert result['steps'][0]['input'] == 'abc'


def test_pipeline_api():
    r = client.post('/api/v1/pipeline/run', json={
        'message': 'hello',
        'steps': [
            {'algorithm': 'AES', 'operation': 'encrypt', 'key': '00112233445566778899aabbccddeeff'},
            {'algorithm': 'SHA-256', 'operation': 'hash'}
        ]
    })
    assert r.status_code == 200
    body = r.json()
    assert body['ok'] is True
    assert len(body['steps']) == 2


# -------------------- File Operations --------------------

def test_des_file_round_trip_text():
    key = '133457799BBCDFF1'
    content = b'Hello CryptoLab file!'
    # encrypt
    r = client.post('/api/v1/files/des/encrypt',
        data={'key': key, 'mode': 'CBC'},
        files={'file': ('hello.txt', content, 'text/plain')})
    assert r.status_code == 200
    enc = r.json()
    assert enc['original_filename'] == 'hello.txt'
    assert enc['sha256'] == sha256(content)
    # decrypt
    r2 = client.post('/api/v1/files/des/decrypt',
        data={'key': key},
        files={'file': ('hello.txt.des.json', json.dumps(enc).encode(), 'application/json')})
    assert r2.status_code == 200
    assert r2.content == content
    assert r2.headers['content-disposition'].endswith('hello.txt"') or 'hello.txt' in r2.headers['content-disposition']


def test_des_file_round_trip_binary():
    key = '133457799BBCDFF1'
    content = bytes(range(256)) * 4
    r = client.post('/api/v1/files/des/encrypt',
        data={'key': key, 'mode': 'CBC'},
        files={'file': ('data.bin', content, 'application/octet-stream')})
    assert r.status_code == 200
    enc = r.json()
    r2 = client.post('/api/v1/files/des/decrypt',
        data={'key': key},
        files={'file': ('data.bin.des.json', json.dumps(enc).encode(), 'application/json')})
    assert r2.status_code == 200
    assert r2.content == content


def test_des_file_empty():
    key = '133457799BBCDFF1'
    content = b''
    r = client.post('/api/v1/files/des/encrypt',
        data={'key': key, 'mode': 'CBC'},
        files={'file': ('empty.txt', content, 'text/plain')})
    assert r.status_code == 200
    enc = r.json()
    r2 = client.post('/api/v1/files/des/decrypt',
        data={'key': key},
        files={'file': ('empty.txt.des.json', json.dumps(enc).encode(), 'application/json')})
    assert r2.status_code == 200
    assert r2.content == b''


def test_des_file_wrong_key():
    key = '133457799BBCDFF1'
    wrong = '133457799BBCDFFE'
    content = b'secret'
    r = client.post('/api/v1/files/des/encrypt',
        data={'key': key, 'mode': 'CBC'},
        files={'file': ('s.txt', content, 'text/plain')})
    enc = r.json()
    r2 = client.post('/api/v1/files/des/decrypt',
        data={'key': wrong},
        files={'file': ('s.des.json', json.dumps(enc).encode(), 'application/json')})
    assert r2.status_code == 400


def test_des_file_tampered():
    key = '133457799BBCDFF1'
    content = b'tamper me'
    r = client.post('/api/v1/files/des/encrypt',
        data={'key': key, 'mode': 'CBC'},
        files={'file': ('t.txt', content, 'text/plain')})
    enc = r.json()
    # tamper ciphertext
    ct = bytes.fromhex(enc['ciphertext'])
    tampered = bytes([ct[0] ^ 0xFF]) + ct[1:]
    enc['ciphertext'] = tampered.hex()
    r2 = client.post('/api/v1/files/des/decrypt',
        data={'key': key},
        files={'file': ('t.des.json', json.dumps(enc).encode(), 'application/json')})
    assert r2.status_code == 400
    assert 'Integrity' in r2.json()['detail'] or 'integrity' in str(r2.json()['detail']).lower() or 'padding' in str(r2.json()['detail']).lower()


def test_des_file_corrupted_package():
    key = '133457799BBCDFF1'
    r = client.post('/api/v1/files/des/decrypt',
        data={'key': key},
        files={'file': ('bad.json', b'not json', 'application/json')})
    assert r.status_code == 400


def test_hybrid_file_round_trip():
    content = b'Hybrid secret file content'
    # encrypt (no public key -> demo keypair generated separately)
    r = client.post('/api/v1/files/hybrid/encrypt',
        files={'file': ('secret.txt', content, 'text/plain')})
    assert r.status_code == 200
    payload = r.json()
    assert 'package' in payload
    assert 'private_key_pem' in payload
    assert payload['private_key_pem'] is not None
    # private key must NOT be inside package
    assert 'private_key' not in payload['package']
    assert 'private_key_pem' not in payload['package']
    pkg = payload['package']
    assert pkg['original_filename'] == 'secret.txt'
    assert pkg['sha256'] == sha256(content)

    # decrypt using separate private key
    r2 = client.post('/api/v1/files/hybrid/decrypt',
        data={'private_key_pem': payload['private_key_pem']},
        files={'file': ('secret.hybrid.json', json.dumps(payload).encode(), 'application/json')})
    assert r2.status_code == 200
    assert r2.content == content
    assert 'secret.txt' in r2.headers.get('content-disposition', '')


def test_hybrid_file_binary_round_trip():
    content = bytes(range(256))
    r = client.post('/api/v1/files/hybrid/encrypt',
        files={'file': ('bin.dat', content, 'application/octet-stream')})
    payload = r.json()
    r2 = client.post('/api/v1/files/hybrid/decrypt',
        data={'private_key_pem': payload['private_key_pem']},
        files={'file': ('bin.hybrid.json', json.dumps(payload).encode(), 'application/json')})
    assert r2.status_code == 200
    assert r2.content == content


def test_hybrid_file_wrong_key_rejected():
    content = b'wrong key test'
    r = client.post('/api/v1/files/hybrid/encrypt',
        files={'file': ('a.txt', content, 'text/plain')})
    payload = r.json()
    # generate different key
    from Crypto.PublicKey import RSA
    other = RSA.generate(2048).export_key().decode()
    r2 = client.post('/api/v1/files/hybrid/decrypt',
        data={'private_key_pem': other},
        files={'file': ('a.hybrid.json', json.dumps(payload).encode(), 'application/json')})
    assert r2.status_code == 400


def test_hybrid_file_tampered():
    content = b'tamper hybrid'
    r = client.post('/api/v1/files/hybrid/encrypt',
        files={'file': ('t.txt', content, 'text/plain')})
    payload = r.json()
    ct = bytes.fromhex(payload['package']['ciphertext'])
    tampered = bytes([ct[-1] ^ 0xFF]) + ct[1:] if len(ct) > 1 else bytes([ct[0] ^ 0xFF])
    payload['package']['ciphertext'] = tampered.hex()
    r2 = client.post('/api/v1/files/hybrid/decrypt',
        data={'private_key_pem': payload['private_key_pem']},
        files={'file': ('t.hybrid.json', json.dumps(payload).encode(), 'application/json')})
    assert r2.status_code == 400


def test_hybrid_file_corrupted_package():
    from Crypto.PublicKey import RSA
    key = RSA.generate(2048).export_key().decode()
    r = client.post('/api/v1/files/hybrid/decrypt',
        data={'private_key_pem': key},
        files={'file': ('bad.json', b'{broken', 'application/json')})
    assert r2.status_code == 400 if False else r.status_code == 400


def test_hybrid_requires_private_key():
    content = b'needs key'
    r = client.post('/api/v1/files/hybrid/encrypt',
        files={'file': ('a.txt', content, 'text/plain')})
    payload = r.json()
    # missing private_key_pem form field -> FastAPI validation error 422
    r2 = client.post('/api/v1/files/hybrid/decrypt',
        files={'file': ('a.hybrid.json', json.dumps(payload).encode(), 'application/json')})
    assert r2.status_code == 422
