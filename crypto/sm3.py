"""SM3 cryptographic hash (GB/T 32905-2016)."""


def _rotl(value: int, bits: int) -> int:
    bits &= 31
    return ((value << bits) | (value >> (32 - bits))) & 0xFFFFFFFF


def _p0(value: int) -> int:
    return value ^ _rotl(value, 9) ^ _rotl(value, 17)


def _p1(value: int) -> int:
    return value ^ _rotl(value, 15) ^ _rotl(value, 23)


def _ff(index: int, x: int, y: int, z: int) -> int:
    if index < 16:
        return x ^ y ^ z
    return (x & y) | (x & z) | (y & z)


def _gg(index: int, x: int, y: int, z: int) -> int:
    if index < 16:
        return x ^ y ^ z
    return (x & y) | ((~x & 0xFFFFFFFF) & z)


_IV = [
    0x7380166F, 0x4914B2B9, 0x172442D7, 0xDA8A0600,
    0xA96F30BC, 0x163138AA, 0xE38DEE4D, 0xB0FB0E4E,
]
_T = [0x79CC4519 if index < 16 else 0x7A879D8A for index in range(64)]


def sm3(data: bytes) -> bytes:
    """Return the 32-byte SM3 digest of data."""
    message = bytearray(data)
    bit_length = len(message) * 8
    message.append(0x80)
    while (len(message) % 64) != 56:
        message.append(0)
    message += bit_length.to_bytes(8, "big")

    state = _IV[:]
    for offset in range(0, len(message), 64):
        block = message[offset:offset + 64]
        words = [int.from_bytes(block[i:i + 4], "big") for i in range(0, 64, 4)]
        for index in range(16, 68):
            words.append(
                _p1(words[index - 16] ^ words[index - 9] ^ _rotl(words[index - 3], 15))
                ^ _rotl(words[index - 13], 7)
                ^ words[index - 6]
            )
        words_prime = [words[index] ^ words[index + 4] for index in range(64)]
        a, b, c, d, e, f, g, h = state
        for index in range(64):
            ss1 = _rotl(
                (_rotl(a, 12) + e + _rotl(_T[index], index % 32)) & 0xFFFFFFFF,
                7,
            )
            ss2 = ss1 ^ _rotl(a, 12)
            tt1 = (_ff(index, a, b, c) + d + ss2 + words_prime[index]) & 0xFFFFFFFF
            tt2 = (_gg(index, e, f, g) + h + ss1 + words[index]) & 0xFFFFFFFF
            d = c
            c = _rotl(b, 9)
            b = a
            a = tt1
            h = g
            g = _rotl(f, 19)
            f = e
            e = _p0(tt2)
        state = [
            state[i] ^ value
            for i, value in enumerate((a, b, c, d, e, f, g, h))
        ]
    return b"".join(value.to_bytes(4, "big") for value in state)
