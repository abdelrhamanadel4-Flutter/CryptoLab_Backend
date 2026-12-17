"""Diffie-Hellman simulation steps."""

from app.algorithms.dh import (
    generate_dh_parameters,
    generate_private_key,
    generate_public_key,
    compute_shared_secret,
)


def dh_full_exchange(prime=None, base=None):
    params = generate_dh_parameters(prime, base)
    p, g = params["prime"], params["base"]

    a = generate_private_key(p)
    b = generate_private_key(p)
    public_a = generate_public_key(g, a, p)
    public_b = generate_public_key(g, b, p)
    shared_a = compute_shared_secret(public_b, a, p)
    shared_b = compute_shared_secret(public_a, b, p)

    return {
        "prime": p,
        "base": g,
        "private_a": a,
        "private_b": b,
        "public_a": public_a,
        "public_b": public_b,
        "shared_key_a": shared_a,
        "shared_key_b": shared_b,
        "keys_match": shared_a == shared_b,
        "note": "Educational demonstration only; these small parameters are not secure for production.",
    }


def dh_steps(prime=None, base=None, private_a=None, private_b=None):
    params = generate_dh_parameters(prime, base)
    p, g = params["prime"], params["base"]
    a = generate_private_key(p) if private_a is None else int(private_a)
    b = generate_private_key(p) if private_b is None else int(private_b)

    public_a = generate_public_key(g, a, p)
    public_b = generate_public_key(g, b, p)
    shared_a = compute_shared_secret(public_b, a, p)
    shared_b = compute_shared_secret(public_a, b, p)

    steps = [
        {"title": "Generate public parameters", "explanation": "Generate prime p and primitive root g. Both are public.", "input": "p and g", "output": f"p={p}, g={g}"},
        {"title": "Choose private keys", "explanation": "Alice and Bob choose private values a and b. They do not exchange them.", "input": "Private values", "output": f"a={a}, b={b}"},
        {"title": "Calculate public keys", "explanation": "A = g^a mod p and B = g^b mod p.", "input": f"A={g}^{a} mod {p}; B={g}^{b} mod {p}", "output": f"A={public_a}, B={public_b}"},
        {"title": "Public value exchange", "explanation": "Alice and Bob exchange public keys A and B.", "input": f"A={public_a}; B={public_b}", "output": f"Alice receives B={public_b}; Bob receives A={public_a}"},
        {"title": "Calculate shared secret", "explanation": "Alice calculates B^a mod p and Bob calculates A^b mod p.", "input": f"{public_b}^{a} mod {p}; {public_a}^{b} mod {p}", "output": f"Alice={shared_a}, Bob={shared_b}, equal={shared_a == shared_b}"},
    ]

    result = {
        "prime": p, "base": g, "private_a": a, "private_b": b,
        "public_a": public_a, "public_b": public_b,
        "shared_key_a": shared_a, "shared_key_b": shared_b,
        "keys_match": shared_a == shared_b,
        "note": "Educational demonstration only; these small parameters are not secure for production.",
    }
    return {"steps": steps, "result": result}
