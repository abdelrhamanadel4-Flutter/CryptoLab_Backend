from app.services.algorithms import (
    md5, sdes_encrypt, sdes_decrypt, rsa_keys, rsa_encrypt, rsa_decrypt,
    diffie_hellman, md5_with_trace, modular_exponentiation_trace,
    sdes_block_trace
)


def test_md5_known_value():
    assert md5("abc") == "900150983cd24fb0d6963f7d28e17f72"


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


def test_algorithm_traces_match_computed_outputs():
    digest, md5_steps = md5_with_trace("abc")
    assert digest == md5("abc")
    assert any(step["title"] == "Block 1, round 4" for step in md5_steps)

    block_result, sdes_steps = sdes_block_trace("10100010", "1010000010")
    assert block_result == sdes_encrypt("10100010", "1010000010")
    assert sdes_steps[-1]["output"] == block_result

    for base, exponent, modulus in ((65, 3, 3127), (2576, 2011, 3127), (0, 0, 3127)):
        traced_result, steps = modular_exponentiation_trace(base, exponent, modulus)
        assert traced_result == pow(base, exponent, modulus)
        if exponent:
            assert steps
