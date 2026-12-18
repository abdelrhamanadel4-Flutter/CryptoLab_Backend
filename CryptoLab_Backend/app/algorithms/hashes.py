"""Educational MD5, SHA-1 and SHA-256 implementations with optional traces.

These algorithms are provided for learning and compatibility demonstrations.
Do not use MD5 or SHA-1 for security-sensitive applications.
"""

import math
import struct

_MASK = 0xFFFFFFFF


def _rol(value, amount):
    value &= _MASK
    return ((value << amount) | (value >> (32 - amount))) & _MASK


def _ror(value, amount):
    value &= _MASK
    return ((value >> amount) | (value << (32 - amount))) & _MASK


def _to_bytes(message):
    if isinstance(message, str):
        return message.encode("utf-8")
    if isinstance(message, (bytes, bytearray, memoryview)):
        return bytes(message)
    return str(message).encode("utf-8")


def _pad(data, byteorder):
    bit_length = (len(data) * 8) & 0xFFFFFFFFFFFFFFFF
    zeros = (55 - len(data)) % 64
    return data + b"\x80" + b"\x00" * zeros + bit_length.to_bytes(8, byteorder)


_MD5_S = [7, 12, 17, 22] * 4 + [5, 9, 14, 20] * 4 + [4, 11, 16, 23] * 4 + [6, 10, 15, 21] * 4
_MD5_K = [int(abs(math.sin(i + 1)) * 2**32) & _MASK for i in range(64)]


def _md5_core(message, on_round=None):
    # بنحول الرسالة إلى Bytes، وبعدها بنضيف Padding عشان تبقى جاهزة لمعالجة MD5
    data = _pad(_to_bytes(message), "little")

    # القيم الابتدائية الثابتة لخوارزمية MD5، وهنستخدمها في الحسابات
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476]

    # بنقسم الداتا إلى بلوكات، كل بلوك حجمه 64 Bytes
    # block_number رقم البلوك، و offset مكان بداية البلوك في الداتا
    for block_number, offset in enumerate(range(0, len(data), 64), 1):

        # بنحول البلوك الحالي (64 Bytes) إلى 16 رقم، كل رقم 32 Bit
        words = struct.unpack_from("<16I", data, offset)

        # بنوزع القيم الابتدائية على 4 متغيرات هنشتغل عليهم في الحسابات
        a, b, c, d = state

        # بنكرر 64 Round على كل بلوك
        for i in range(64):

            # أول 16 Round: بنستخدم أول Function لاختيار العمليات على البتات
            if i < 16:
                f, g = (b & c) | (~b & d), i

            # من Round 16 إلى 31: بنستخدم Function تانية وطريقة مختلفة لاختيار Word
            elif i < 32:
                f, g = (d & b) | (~d & c), (5 * i + 1) % 16

            # من Round 32 إلى 47: بنستخدم XOR بين المتغيرات
            elif i < 48:
                f, g = b ^ c ^ d, (3 * i + 5) % 16

            # من Round 48 إلى 63: بنستخدم Function رابعة
            else:
                f, g = c ^ (b | (~d & _MASK)), (7 * i) % 16

            # بنجمع القيم المطلوبة، ونستخدم Word من الـ 16 Words
            # و & _MASK بيضمن إن الناتج يفضل 32 Bit
            f = (f + a + _MD5_K[i] + words[g]) & _MASK

            # بنحدث قيم a و b و c و d بعد كل Round
            # وبنعمل Left Rotation للقيمة f بمقدار محدد
            a, d, c, b = d, c, b, (b + _rol(f, _MD5_S[i])) & _MASK
            if on_round and (i + 1) % 16 == 0:
                on_round(block_number, (i + 1) // 16, a, b, c, d)

        state = [(x + y) & _MASK for x, y in zip(state, (a, b, c, d))]

    return struct.pack("<4I", *state).hex()


def md5(message, on_round=None):
    return _md5_core(message, on_round)


def _sha1_core(message, on_round=None):
    data = _pad(_to_bytes(message), "big")
    state = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0]
    for block_number, offset in enumerate(range(0, len(data), 64), 1):
        words = list(struct.unpack_from(">16I", data, offset))
        for i in range(16, 80):
            words.append(_rol(words[i - 3] ^ words[i - 8] ^ words[i - 14] ^ words[i - 16], 1))
        a, b, c, d, e = state
        for i in range(80):
            if i < 20:
                f, k = (b & c) | (~b & d), 0x5A827999
            elif i < 40:
                f, k = b ^ c ^ d, 0x6ED9EBA1
            elif i < 60:
                f, k = (b & c) | (b & d) | (c & d), 0x8F1BBCDC
            else:
                f, k = b ^ c ^ d, 0xCA62C1D6
            a, b, c, d, e = (_rol(a, 5) + f + e + k + words[i]) & _MASK, a, _rol(b, 30), c, d
            if on_round and (i + 1) % 20 == 0:
                on_round(block_number, (i + 1) // 20, a, b, c, d, e)
        state = [(x + y) & _MASK for x, y in zip(state, (a, b, c, d, e))]
    return struct.pack(">5I", *state).hex()


def sha1(message, on_round=None):
    return _sha1_core(message, on_round)


def _root_bits(n, root):
    x, target = 0, n << (32 * root)
    for bit in range(40, -1, -1):
        candidate = x | (1 << bit)
        if candidate**root <= target:
            x = candidate
    return x & _MASK


_PRIMES = [p for p in range(2, 312) if all(p % q for q in range(2, p))]
_SHA256_H = [_root_bits(p, 2) for p in _PRIMES[:8]]
_SHA256_K = [_root_bits(p, 3) for p in _PRIMES[:64]]


def _sha256_core(message, on_round=None):
    data = _pad(_to_bytes(message), "big")
    state = list(_SHA256_H)
    for block_number, offset in enumerate(range(0, len(data), 64), 1):
        words = list(struct.unpack_from(">16I", data, offset))
        for i in range(16, 64):
            x, y = words[i - 15], words[i - 2]
            s0 = _ror(x, 7) ^ _ror(x, 18) ^ (x >> 3)
            s1 = _ror(y, 17) ^ _ror(y, 19) ^ (y >> 10)
            words.append((words[i - 16] + s0 + words[i - 7] + s1) & _MASK)
        a, b, c, d, e, f, g, h = state
        for i in range(64):
            big1 = _ror(e, 6) ^ _ror(e, 11) ^ _ror(e, 25)
            choose = (e & f) ^ (~e & g)
            t1 = (h + big1 + choose + _SHA256_K[i] + words[i]) & _MASK
            big0 = _ror(a, 2) ^ _ror(a, 13) ^ _ror(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            t2 = (big0 + majority) & _MASK
            a, b, c, d, e, f, g, h = (t1 + t2) & _MASK, a, b, c, (d + t1) & _MASK, e, f, g
            if on_round and (i + 1) % 16 == 0:
                on_round(block_number, (i + 1) // 16, a, b, c, d, e, f, g, h)
        state = [(x + y) & _MASK for x, y in zip(state, (a, b, c, d, e, f, g, h))]
    return struct.pack(">8I", *state).hex()


def sha256(message, on_round=None):
    return _sha256_core(message, on_round)


HASHES = {"MD5": md5, "SHA-1": sha1, "SHA-256": sha256}
