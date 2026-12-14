import json, os, sys
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if ROOT not in sys.path: sys.path.insert(0, ROOT)
from fastapi.testclient import TestClient
from app.main import app
client = TestClient(app)

def test_simulation_md5_format_restored():
    r = client.post('/api/v1/simulate', json={'algorithm':'md5','message':'abc'})
    assert r.status_code == 200
    b = r.json()
    assert b['algorithm'] == 'md5'
    assert isinstance(b['result'], str)
    assert b['result'] == '900150983cd24fb0d6963f7d28e17f72'
    assert isinstance(b['steps'], list) and len(b['steps']) > 0
    for s in b['steps']:
        assert set(s.keys()) == {'title','explanation','input','output'}
        assert all(isinstance(s[k], str) for k in s)

def test_simulation_sdes_uses_message_field():
    r = client.post('/api/v1/simulate', json={'algorithm':'s-des','message':'hello','key':'1010000010'})
    assert r.status_code == 200
    b = r.json()
    assert b['algorithm'] == 's-des'
    assert isinstance(b['result'], str)
    assert len(b['steps']) > 0

def test_simulation_rsa_uses_message_field():
    r = client.post('/api/v1/simulate', json={'algorithm':'rsa','message':'65','p':53,'q':59,'e':3})
    assert r.status_code == 200
    b = r.json()
    assert b['algorithm'] == 'rsa'
    assert b['result'] == '65'
    assert any('RSA key generation' == s['title'] for s in b['steps'])

def test_simulation_dh_result_is_string_and_legacy_fields_present():
    r = client.post('/api/v1/simulate', json={'algorithm':'diffie-hellman','prime':23,'base':5,'private_a':6,'private_b':15})
    assert r.status_code == 200
    b = r.json()
    assert b['algorithm'] == 'diffie-hellman'
    assert b['result'] == '2'  # string, not dict
    assert b['shared_key_a'] == 2 and b['shared_key_b'] == 2
    assert b['keys_match'] is True
    assert b['public_a'] == 8 and b['public_b'] == 19

def test_simulation_all_algorithms():
    cases = [
        ({'algorithm':'md5','message':'abc'}, 'md5'),
        ({'algorithm':'s-des','message':'hello','key':'1010000010'}, 's-des'),
        ({'algorithm':'des','message':'hello','key':'133457799BBCDFF1','mode':'CBC'}, 'des'),
        ({'algorithm':'aes','message':'hello','key':'00112233445566778899aabbccddeeff'}, 'aes'),
        ({'algorithm':'rsa','message':'65','p':53,'q':59,'e':3}, 'rsa'),
        ({'algorithm':'diffie-hellman','prime':23,'base':5,'private_a':6,'private_b':15}, 'diffie-hellman'),
        ({'algorithm':'sha-1','message':'hello'}, 'sha-1'),
        ({'algorithm':'sha-256','message':'hello'}, 'sha-256'),
        ({'algorithm':'dss','message':'hello'}, 'dss'),
    ]
    for payload, expected in cases:
        r = client.post('/api/v1/simulate', json=payload)
        assert r.status_code == 200, (payload, r.text)
        b = r.json()
        assert b['algorithm'] == expected
        assert isinstance(b['result'], str) and b['result'] != ''
        assert isinstance(b['steps'], list) and len(b['steps']) >= 3
        for s in b['steps']:
            assert {'title','explanation','input','output'} == set(s.keys())

def test_des_encrypt_decrypt_round_trip_cbc():
    enc = client.post('/api/v1/des/encrypt', json={'message':'hello world','key':'133457799BBCDFF1','mode':'CBC'})
    assert enc.status_code == 200
    payload = enc.json()['result']
    assert payload['mode'] == 'CBC' and payload['iv']
    dec = client.post('/api/v1/des/decrypt', json={'ciphertext': payload['ciphertext'], 'key':'133457799BBCDFF1', 'mode':'CBC'})
    assert dec.status_code == 200
    assert dec.json()['result'] == 'hello world'

def test_des_decrypt_accepts_separate_iv():
    enc = client.post('/api/v1/des/encrypt', json={'message':'hello','key':'133457799BBCDFF1','mode':'CBC'}).json()['result']
    # pass ciphertext_only + iv separately
    dec = client.post('/api/v1/des/decrypt', json={'ciphertext': enc['ciphertext_only'], 'iv': enc['iv'], 'key':'133457799BBCDFF1','mode':'CBC'})
    assert dec.status_code == 200
    assert dec.json()['result'] == 'hello'

def test_des_ecb_round_trip():
    enc = client.post('/api/v1/des/encrypt', json={'message':'hello','key':'133457799BBCDFF1','mode':'ECB'}).json()['result']
    dec = client.post('/api/v1/des/decrypt', json={'ciphertext': enc['ciphertext'], 'key':'133457799BBCDFF1','mode':'ECB'})
    assert dec.status_code == 200
    assert dec.json()['result'] == 'hello'

def test_aes_encrypt_decrypt_round_trip():
    key='00112233445566778899aabbccddeeff'
    enc = client.post('/api/v1/aes/encrypt', json={'message':'hello aes','key':key})
    assert enc.status_code == 200
    payload = enc.json()['result']
    dec = client.post('/api/v1/aes/decrypt', json={'ciphertext': payload['ciphertext'], 'key':key})
    assert dec.status_code == 200
    assert dec.json()['result'] == 'hello aes'

def test_aes_decrypt_accepts_separate_iv():
    key='00112233445566778899aabbccddeeff'
    enc = client.post('/api/v1/aes/encrypt', json={'message':'hello','key':key}).json()['result']
    dec = client.post('/api/v1/aes/decrypt', json={'ciphertext': enc['ciphertext_only'], 'iv': enc['iv'], 'key':key})
    assert dec.status_code == 200
    assert dec.json()['result'] == 'hello'

def test_des_decrypt_wrong_key_returns_400():
    enc = client.post('/api/v1/des/encrypt', json={'message':'hello','key':'133457799BBCDFF1','mode':'CBC'}).json()['result']
    dec = client.post('/api/v1/des/decrypt', json={'ciphertext': enc['ciphertext'], 'key':'133457799BBCDFFE','mode':'CBC'})
    assert dec.status_code == 400
    assert dec.json()['detail']

def test_aes_decrypt_bad_ciphertext_returns_400():
    dec = client.post('/api/v1/aes/decrypt', json={'ciphertext':'zzzz','key':'00112233445566778899aabbccddeeff'})
    assert dec.status_code == 400

def test_rsa_round_trip():
    kg = client.post('/api/v1/keygen', json={})
    assert kg.status_code == 200
    body = kg.json()
    pub, priv = body['public_key'], body['private_key']
    enc = client.post('/api/v1/encrypt', json={'algorithm':'rsa','message':'123','key':'','p':None,'q':None,'e':None})
    # generic encrypt uses server keygen; but test specific round trip via simulate/explicit endpoints
    # use /api/v1/encrypt with RSA params
    enc = client.post('/api/v1/encrypt', json={'algorithm':'rsa','message':'42','key':'','p':53,'q':59,'e':3})
    assert enc.status_code == 200
    c = enc.json()['result']
    dec = client.post('/api/v1/decrypt', json={'algorithm':'rsa','message':str(c),'key':'','p':53,'q':59,'e':3})
    assert dec.status_code == 200
    assert dec.json()['result'] == '42'

def test_sdes_text_round_trip():
    enc = client.post('/api/v1/encrypt-text', json={'message':'hello','key':'1010000010'})
    assert enc.status_code == 200
    b = enc.json()
    assert b['original_length'] == 5
    assert b['encoding'] == 'utf-8'
    dec = client.post('/api/v1/decrypt-text', json={'message': b['result'], 'key':'1010000010'})
    assert dec.status_code == 200
    assert dec.json()['result'] == 'hello'

def test_des_file_round_trip():
    content = b'file content\r\nline2'
    enc = client.post('/api/v1/files/des/encrypt', data={'key':'133457799BBCDFF1','mode':'CBC'}, files={'file':('note.txt', content, 'text/plain')})
    assert enc.status_code == 200
    pkg = enc.json()
    assert pkg['original_filename'] == 'note.txt'
    dec = client.post('/api/v1/files/des/decrypt', data={'key':'133457799BBCDFF1'}, files={'file':('note.txt.des.json', json.dumps(pkg).encode(), 'application/json')})
    assert dec.status_code == 200
    assert dec.content == content
    assert 'note.txt' in dec.headers.get('content-disposition','')

def test_hybrid_file_round_trip():
    content = b'hybrid file bytes'
    enc = client.post('/api/v1/files/hybrid/encrypt', files={'file':('secret.txt', content, 'text/plain')})
    assert enc.status_code == 200
    payload = enc.json()
    assert 'private_key_pem' in payload and payload['private_key_pem']
    assert 'private_key' not in json.dumps(payload['package']).lower() or 'private_key_pem' not in payload['package']
    dec = client.post('/api/v1/files/hybrid/decrypt', data={'private_key_pem': payload['private_key_pem']}, files={'file':('secret.hybrid.json', json.dumps(payload).encode(), 'application/json')})
    assert dec.status_code == 200
    assert dec.content == content

def test_file_integrity_mismatch_and_invalid_signature():
    content = b'tamper me'
    enc = client.post('/api/v1/files/des/encrypt', data={'key':'133457799BBCDFF1','mode':'CBC'}, files={'file':('a.txt', content, 'text/plain')})
    pkg = enc.json()
    pkg['sha256'] = '0'*64
    dec = client.post('/api/v1/files/des/decrypt', data={'key':'133457799BBCDFF1'}, files={'file':('a.des.json', json.dumps(pkg).encode(), 'application/json')})
    assert dec.status_code == 400

    # invalid signature case
    enc2 = client.post('/api/v1/files/encrypt-authenticated', data={'encryption':'des','key':'133457799BBCDFF1','hash_algorithm':'sha256','hash_target':'plaintext','sign':'true'}, files={'file':('a.txt', content, 'text/plain')})
    payload = enc2.json()
    payload['package']['signature']['r'] = 999999
    dec2 = client.post('/api/v1/files/decrypt-authenticated', data={'key':'133457799BBCDFF1'}, files={'file':('a.auth.json', json.dumps(payload).encode(), 'application/json')})
    assert dec2.status_code == 400
