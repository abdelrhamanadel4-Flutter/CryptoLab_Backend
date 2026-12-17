
import math
import random


def is_prime(num):
    if num < 2:
        return False

    for i in range(2, int(math.sqrt(num)) + 1):
        if num % i == 0:
            return False

    return True


def generate_prime(bits):
    while True:
        num = random.getrandbits(bits) 
        if is_prime(num):
            return num


def gcd(a, b):
    while b:
        a, b = b, a % b

    return a


def key_generation(bit_length=16):
    p = generate_prime(bit_length)
    q = generate_prime(bit_length)

    while p == q:
        q = generate_prime(bit_length)

    n = p * q ## public key 

    euler = (p - 1) * (q - 1) ## private key    

    e = random.randrange(2, euler)

    while gcd(e, euler) != 1:
        e = random.randrange(2, euler)

    for i in range(1, euler):
        if (i * e) % euler == 1:
            d = i
            break

    public_key = (e, n)
    private_key = (d, n)

    return public_key, private_key


def encrypt(message, public_key):
    e, n = public_key

    message_ascii = [ord(ch) for ch in message]##message_ascii = [65, 66, 67]

    cipher = [(m ** e) % n for m in message_ascii] ##** POWER

    return cipher


def decrypt(cipher, private_key):
    d, n = private_key

    decrypted = [(c ** d) % n for c in cipher]

    decrypted_text = ''.join(chr(num) for num in decrypted)

    return decrypted_text
