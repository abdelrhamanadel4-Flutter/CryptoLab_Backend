from app.algorithms.md5 import md5
from app.simulation.md5_simulation import md5_simulation


def test_md5_known_vectors():
    cases = {
        "": "d41d8cd98f00b204e9800998ecf8427e",
        "abc": "900150983cd24fb0d6963f7d28e17f72",
        "hello world": "5eb63bbbe01eeed093cb22bb8f5acdc3",
        "123 !@#$%^&*()": "021503dfba1964785d0fad1c31090d40",
        "مرحبا بالعالم": "6dae813a78afab836a3eb6023d07281e",
        "a" * 1000: "cabe45dcc9ae5b66ba86600cca6b8ba8",
    }
    for message, expected in cases.items():
        assert md5(message) == expected


def test_md5_simulation_returns_digest_and_round_steps():
    simulation = md5_simulation("abc")
    assert simulation["result"] == "900150983cd24fb0d6963f7d28e17f72"
    assert simulation["steps"][-1]["title"] == "Final digest"
    assert any(step["title"] == "Block 1, round 4" for step in simulation["steps"])
