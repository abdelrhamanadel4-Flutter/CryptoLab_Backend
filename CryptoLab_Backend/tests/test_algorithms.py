import hashlib

from app.services.algorithms import (
    md5, sdes_encrypt, sdes_decrypt, rsa_keys, rsa_encrypt, rsa_decrypt,
    diffie_hellman, modular_exponentiation_trace
)
from app.algorithms.sha1 import sha1
from app.services.algorithms import dss_keygen, dss_sign, dss_verify
from app.simulation.md5_simulation import md5_simulation
from app.simulation.sdes_simulation import sdes_simulation


def test_md5_known_value():
    assert md5("abc") == "900150983cd24fb0d6963f7d28e17f72"


def test_sha1_known_values_and_binary_input():
    assert sha1("abc") == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert sha1(b"") == "da39a3ee5e6b4b0d3255bfef95601890afd80709"
    assert sha1(bytearray(b"abc")) == sha1("abc")
    for length in (55, 56, 63, 64, 65, 1000):
        message = b"a" * length
        assert sha1(message) == hashlib.sha1(message).hexdigest()


def test_sdes_round_trip():
    key = "1010000010"
    plain = "10100010"
    cipher = sdes_encrypt(plain, key)
    assert cipher == "01100011"
    assert sdes_decrypt(cipher, key) == plain


def test_rsa_round_trip():
    public, private = rsa_keys(53, 59, 3)
    cipher = rsa_encrypt(65, public)
    assert rsa_decrypt(cipher, private) == 65


def test_diffie_hellman_shared_key():
    result = diffie_hellman(23, 5, 6, 15)
    assert result["keys_match"] is True
    assert result["shared_key_a"] == result["shared_key_b"]


def test_dss_sign_and_verify():
    keys = dss_keygen()
    signature = dss_sign("Message", keys["private_key"])

    assert dss_verify("Message", signature, keys["public_key"])
    assert not dss_verify("Different message", signature, keys["public_key"])
    assert not dss_verify("Message", b"\x00" * len(signature), keys["public_key"])


def test_algorithm_traces_match_computed_outputs():
    simulation = md5_simulation("abc")
    assert simulation["result"] == md5("abc")
    assert any(step["title"] == "Block 1, round 4" for step in simulation["steps"])

    sdes_trace = sdes_simulation("A", "1010000010")
    expected_ciphertext = bytes([
        int(sdes_encrypt(format(ord("A"), "08b"), "1010000010"), 2)
    ]).hex()
    assert sdes_trace["result"] == expected_ciphertext
    assert sdes_trace["steps"][-1]["output"] == expected_ciphertext

    for base, exponent, modulus in ((65, 3, 3127), (2576, 2011, 3127), (0, 0, 3127)):
        traced_result, steps = modular_exponentiation_trace(base, exponent, modulus)
        assert traced_result == pow(base, exponent, modulus)
        if exponent:
            assert steps
