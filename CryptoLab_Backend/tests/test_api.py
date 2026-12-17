from fastapi.testclient import TestClient

from app.main import app
from app.services.algorithms import rsa_keys, sdes_encrypt


client = TestClient(app)
SDES_KEY = "1010000010"


def test_health_and_algorithm_catalog():
    assert client.get("/health").json()["status"] == "ok"
    response = client.get("/api/v1/algorithms")
    assert response.status_code == 200
    assert set(response.json()["simulation"]) == {
        "MD5", "S-DES", "DES", "AES", "RSA", "Diffie-Hellman", "SHA-1", "SHA-256", "DSS"
    }


def test_hash_and_single_block_endpoints_keep_their_contracts():
    hashed = client.post("/api/v1/hash", json={"algorithm": "md5", "message": "abc"})
    assert hashed.status_code == 200
    assert hashed.json() == {
        "algorithm": "MD5",
        "input": "abc",
        "hash": "900150983cd24fb0d6963f7d28e17f72",
        "hash_length": 32,
    }
    assert client.post(
        "/api/v1/hash", json={"algorithm": "sha256", "message": "abc"}
    ).status_code == 400
    oversized_utf8 = client.post(
        "/api/v1/hash", json={"algorithm": "md5", "message": "é" * 32769}
    )
    assert oversized_utf8.status_code == 400
    assert "65536 bytes" in oversized_utf8.json()["detail"]

    sha1_response = client.post(
        "/api/v1/hash/sha1", json={"message": "abc"}
    )
    assert sha1_response.status_code == 200
    assert sha1_response.json() == {
        "algorithm": "SHA-1",
        "hash": "a9993e364706816aba3e25717850c26c9cd0d89d",
        "hash_length": 40,
    }

    encrypted = client.post(
        "/api/v1/encrypt",
        json={"algorithm": "sdes", "message": "10100010", "key": SDES_KEY},
    )
    assert encrypted.status_code == 200
    assert encrypted.json() == {
        "algorithm": "S-DES",
        "result": "01100011",
        "public_key": None,
        "private_key": None,
    }
    decrypted = client.post(
        "/api/v1/decrypt",
        json={"algorithm": "sdes", "message": "01100011", "key": SDES_KEY},
    )
    assert decrypted.status_code == 200
    assert decrypted.json()["result"] == "10100010"

    rsa_decrypted = client.post(
        "/api/v1/decrypt",
        json={"algorithm": "rsa", "message": "2576", "p": 53, "q": 59, "e": 3},
    )
    assert rsa_decrypted.status_code == 200
    assert rsa_decrypted.json()["result"] == "65"


def test_sdes_text_round_trip_uses_utf8_hex_and_no_padding():
    message = "café"
    encrypted = client.post(
        "/api/v1/encrypt-text",
        json={"message": message, "key": SDES_KEY},
    )
    assert encrypted.status_code == 200
    encrypted_body = encrypted.json()
    assert encrypted_body["algorithm"] == "s-des"
    assert encrypted_body["block_count"] == len(message.encode("utf-8"))
    assert len(encrypted_body["result"]) == encrypted_body["block_count"] * 2

    decrypted = client.post(
        "/api/v1/decrypt-text",
        json={"message": encrypted_body["result"].upper(), "key": SDES_KEY},
    )
    assert decrypted.status_code == 200
    assert decrypted.json() == {
        "algorithm": "s-des",
        "result": message,
        "block_count": len(message.encode("utf-8")),
    }


def test_sdes_text_rejects_empty_message_bad_key_and_malformed_ciphertext():
    assert client.post(
        "/api/v1/encrypt-text", json={"message": "", "key": SDES_KEY}
    ).status_code == 422
    assert client.post(
        "/api/v1/encrypt-text", json={"message": "hello", "key": "bad"}
    ).status_code == 422
    for malformed in ("!", "0", ""):
        assert client.post(
            "/api/v1/decrypt-text",
            json={"message": malformed, "key": SDES_KEY},
        ).status_code in (400, 422)


def test_sdes_text_rejects_decrypted_non_utf8_bytes():
    ciphertext = sdes_encrypt(format(0xFF, "08b"), SDES_KEY)
    response = client.post(
        "/api/v1/decrypt-text",
        json={"message": format(int(ciphertext, 2), "02x"), "key": SDES_KEY},
    )
    assert response.status_code == 400
    assert "UTF-8" in response.json()["detail"]


def test_rsa_keygen_explicit_and_generated_parameters():
    explicit = client.post(
        "/api/v1/keygen",
        json={"algorithm": "rsa", "p": 53, "q": 59, "e": 3},
    )
    assert explicit.status_code == 200
    assert explicit.json() == {
        "algorithm": "rsa",
        "public_key": {"e": 3, "n": 3127},
        "private_key": {"d": 2011, "n": 3127},
        "parameters": {"p": 53, "q": 59, "phi": 3016},
    }

    generated = client.post("/api/v1/keygen", json={"algorithm": "rsa"})
    assert generated.status_code == 200
    body = generated.json()
    p, q = body["parameters"]["p"], body["parameters"]["q"]
    assert p != q
    assert body["public_key"]["n"] == p * q
    assert body["parameters"]["phi"] == (p - 1) * (q - 1)
    assert (body["public_key"]["e"] * body["private_key"]["d"]) % body["parameters"]["phi"] == 1


def test_rsa_keygen_rejects_incomplete_composite_or_invalid_exponent():
    assert client.post("/api/v1/keygen", json={"p": 53}).status_code == 422
    assert client.post(
        "/api/v1/keygen", json={"p": 53, "q": 53, "e": 3}
    ).status_code == 400
    assert client.post(
        "/api/v1/keygen", json={"p": 53, "q": 59, "e": 2}
    ).status_code == 400


def test_dss_keygen_sign_and_verify_endpoints():
    keys_response = client.post("/api/v1/dss/keygen")
    assert keys_response.status_code == 200
    keys = keys_response.json()
    assert keys["algorithm"] == "DSS"
    assert keys["curve"] == "NIST192p"
    assert "BEGIN" in keys["private_key"]
    assert "BEGIN" in keys["public_key"]

    signed = client.post(
        "/api/v1/dss/sign",
        json={"message": "Message", "private_key": keys["private_key"]},
    )
    assert signed.status_code == 200
    signature = signed.json()["signature"]

    verified = client.post(
        "/api/v1/dss/verify",
        json={
            "message": "Message",
            "signature": signature,
            "public_key": keys["public_key"],
        },
    )
    assert verified.status_code == 200
    assert verified.json()["valid"] is True

    tampered = client.post(
        "/api/v1/dss/verify",
        json={
            "message": "Tampered",
            "signature": signature,
            "public_key": keys["public_key"],
        },
    )
    assert tampered.status_code == 200
    assert tampered.json()["valid"] is False


def test_dss_simulation_returns_steps_and_verified_signature():
    response = client.post(
        "/api/v1/simulate",
        json={"algorithm": "dss", "message": "Message"},
    )

    assert response.status_code == 200
    body = response.json()
    assert body["algorithm"] == "dss"
    assert [step["title"] for step in body["steps"]] == [
        "UTF-8 encoding",
        "Key generation",
        "Digital signature",
        "Signature verification",
    ]
    assert '"verified": true' in body["result"]


def test_sha1_simulation_uses_algorithm_module():
    response = client.post(
        "/api/v1/simulate",
        json={"algorithm": "sha1", "message": "abc"},
    )

    assert response.status_code == 200
    assert response.json()["result"] == "a9993e364706816aba3e25717850c26c9cd0d89d"
    assert any(
        step["title"].startswith("Block 1, rounds")
        for step in response.json()["steps"]
    )


def test_simulate_md5_sdes_rsa_and_legacy_diffie_hellman():
    md5_response = client.post(
        "/api/v1/simulate", json={"algorithm": "md5", "message": "abc"}
    )
    assert md5_response.status_code == 200
    assert md5_response.json()["result"] == "900150983cd24fb0d6963f7d28e17f72"
    assert [step["title"] for step in md5_response.json()["steps"]][:3] == [
        "UTF-8 encoding",
        "MD5 padding",
        "512-bit block division",
    ]

    sdes_response = client.post(
        "/api/v1/simulate",
        json={"algorithm": "s-des", "message": "A", "key": SDES_KEY},
    )
    text_response = client.post(
        "/api/v1/encrypt-text", json={"message": "A", "key": SDES_KEY}
    )
    assert sdes_response.status_code == 200
    assert sdes_response.json()["result"] == text_response.json()["result"]
    assert any("Round 1" in step["title"] for step in sdes_response.json()["steps"])
    assert any("Round 2" in step["title"] for step in sdes_response.json()["steps"])

    rsa_response = client.post(
        "/api/v1/simulate",
        json={"algorithm": "rsa", "message": "65", "p": 53, "q": 59, "e": 3},
    )
    assert rsa_response.status_code == 200
    assert rsa_response.json()["result"] == "65"
    assert any(step["title"] == "RSA key generation" for step in rsa_response.json()["steps"])
    assert any(step["title"] == "RSA encryption result" for step in rsa_response.json()["steps"])

    dh_response = client.post(
        "/api/v1/simulate",
        json={"prime": 23, "base": 5, "private_a": 6, "private_b": 15},
    )
    assert dh_response.status_code == 200
    body = dh_response.json()
    assert {
        "public_a": body["public_a"],
        "public_b": body["public_b"],
        "shared_key_a": body["shared_key_a"],
        "shared_key_b": body["shared_key_b"],
        "keys_match": body["keys_match"],
    } == {
        "public_a": 8,
        "public_b": 19,
        "shared_key_a": 2,
        "shared_key_b": 2,
        "keys_match": True,
    }
    assert body["result"] == "2"
    assert any(step["title"] == "Public value exchange" for step in body["steps"])


def test_simulation_rejects_missing_or_unsupported_inputs():
    assert client.post("/api/v1/simulate", json={"algorithm": "md5"}).status_code == 400
    assert client.post(
        "/api/v1/simulate", json={"algorithm": "not-supported"}
    ).status_code == 400
    assert client.post(
        "/api/v1/simulate", json={"algorithm": "s-des", "message": "A", "key": "bad"}
    ).status_code == 400


def test_openapi_documents_request_and_response_examples():
    schema = app.openapi()
    request_models = (
        "HashRequest",
        "EncryptRequest",
        "DecryptRequest",
        "EncryptTextRequest",
        "DecryptTextRequest",
        "RSAKeygenRequest",
        "SimulationRequest",
    )
    response_models = (
        "HashResponse",
        "CryptoResponse",
        "EncryptTextResponse",
        "DecryptTextResponse",
        "RSAKeygenResponse",
        "SimulationResponse",
    )
    for model in request_models + response_models:
        assert schema["components"]["schemas"][model].get("examples")
    for path in (
        "/api/v1/hash",
        "/api/v1/encrypt",
        "/api/v1/decrypt",
        "/api/v1/encrypt-text",
        "/api/v1/decrypt-text",
        "/api/v1/keygen",
        "/api/v1/simulate",
    ):
        operation = schema["paths"][path]["post"]
        assert "requestBody" in operation
        assert "200" in operation["responses"]
    assert schema["paths"]["/health"]["get"]["responses"]["200"]["content"]["application/json"]["example"]


def test_existing_rsa_integer_encryption_contract():
    public_key, _ = rsa_keys(53, 59, 3)
    response = client.post(
        "/api/v1/encrypt",
        json={"algorithm": "rsa", "message": "65", "p": 53, "q": 59, "e": 3},
    )
    assert response.status_code == 200
    assert response.json()["result"] == str(pow(65, public_key["e"], public_key["n"]))
