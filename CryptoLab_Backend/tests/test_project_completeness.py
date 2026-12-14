import json
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from fastapi.testclient import TestClient
from app.main import app
from app.services.algorithms import md5
from app.services.sha1_dss import sha1

client = TestClient(app)


def test_sdes_keygen_endpoint():
    r = client.post('/api/v1/sdes/keygen')
    assert r.status_code == 200
    body = r.json()
    assert len(body['key']) == 10
    assert set(body['key']) <= {'0', '1'}
    assert len(body['k1']) == 8 and len(body['k2']) == 8


def test_des_round_keys_endpoint():
    r = client.post('/api/v1/des/round-keys', json={'key': '133457799BBCDFF1'})
    assert r.status_code == 200
    body = r.json()
    assert body['count'] == 16
    assert len(body['round_keys']) == 16
    assert body['round_keys'][0]['round'] == 1
    assert len(body['round_keys'][0]['key']) == 48


def test_file_hash_endpoints_binary_safe():
    content = bytes(range(256))
    cases = [
        ('md5', md5(content)),
        ('sha1', sha1(content)),
        ('sha256', __import__('hashlib').sha256(content).hexdigest()),
    ]
    for algo, expected in cases:
        r = client.post('/api/v1/files/hash', data={'algorithm': algo}, files={'file': ('data.bin', content, 'application/octet-stream')})
        assert r.status_code == 200
        assert r.json()['hash'] == expected


def test_encrypt_authenticated_des_round_trip():
    content = b'Authenticated lab file'
    key = '133457799BBCDFF1'
    r = client.post('/api/v1/files/encrypt-authenticated',
        data={'encryption': 'des', 'key': key, 'hash_algorithm': 'sha256', 'hash_target': 'ciphertext'},
        files={'file': ('auth.txt', content, 'text/plain')})
    assert r.status_code == 200
    payload = r.json()
    package = payload['package']
    assert package['hash_target'] == 'ciphertext'
    assert package['original_filename'] == 'auth.txt'

    r2 = client.post('/api/v1/files/decrypt-authenticated',
        data={'key': key},
        files={'file': ('auth.auth.json', json.dumps(payload).encode(), 'application/json')})
    assert r2.status_code == 200
    assert r2.content == content
    assert r2.headers['x-integrity-verified'] == 'true'


def test_encrypt_authenticated_tamper_rejected():
    content = b'tamper authenticated'
    key = '133457799BBCDFF1'
    r = client.post('/api/v1/files/encrypt-authenticated',
        data={'encryption': 'des', 'key': key, 'hash_algorithm': 'sha256', 'hash_target': 'plaintext'},
        files={'file': ('t.txt', content, 'text/plain')})
    payload = r.json()
    payload['package']['hash'] = '0' * 64
    r2 = client.post('/api/v1/files/decrypt-authenticated',
        data={'key': key},
        files={'file': ('t.auth.json', json.dumps(payload).encode(), 'application/json')})
    assert r2.status_code == 400
