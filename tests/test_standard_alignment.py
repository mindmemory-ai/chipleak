"""Published-vector checks for the simulated algorithms.

The hashes are SHA-256 of the ML-DSA-44 reference outputs for seed
D0F728A0…70259A0B: the pq-crystals encoding of pk, sk, and the deterministic
signatures of the empty message and the 33-byte message below.
"""
import hashlib
import struct

import pytest

MLDSA_SEED = bytes.fromhex("d0f728a03ca7f8dc7402f96b7fe331ed04054c146225e6c2d0162faf70259a0b")
MLDSA_MESSAGE = bytes.fromhex("6357b5d537cbf2130eec1ccba5772132377a5a594820a941658b59284def633e8f")
MLDSA_RHO = bytes.fromhex("22252fefb20a93d084189191ccb472eaf870bdb83831c59099dda7265292ca7f")
MLDSA_DIGESTS = {
    "pk": "e64d9c84b763d073c89f376d907e2e4fc8817b8237b5039fd7c0d21b15e279be",
    "sk": "02f2fb7a40ebf0c4e34837d84cb26e4b30fd0919b13caa5574b15083060ac1dd",
    "empty": "2845550549e3e78348edac97a4c88cad7491d62c88b3986557c351444f0f8ee8",
    "message": "2417c067c0df622352586e790c4e8d99c551d709ef6aff421911a7a2b4a19435",
}

SM2_D = 0x3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8
SM2_X = 0x09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020
SM2_Y = 0xCCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13
SM2_ZA = bytes.fromhex("b2e14c5c79c6df5b85f4fe7ed8db7a262b9da7e07ccb0ea9f4747b8ccda8a4f3")
SM2_E = bytes.fromhex("f0b43e94ba45accaace692ed534382eb17e6ab5a19ce7b31f4486fdfc0d28640")
SM2_K = 0x59276E27D506861A16680F3AD9C02DCCEF3CC1FA3CDBE4CE6D54B80DEAC1BC21
SM2_X1 = 0x04EBFC718E8D1798620432268E77FEB6415E2EDE0E073C0F4F640ECD2E149A73
SM2_Y1 = 0xE858F9D81E5430A57B36DAAB8F950A3C64E6EE6A63094D99283AFF767E124DF0
SM2_R = 0xF5A03B0648D2C4630EEAC513E1BB81A15944DA3827D5B74143AC7EACEEE720B3
SM2_S = 0xB1B6AA29DF212FD8763182BC0D421CA1BB9038FD1F7F42D4840B69C485BBC1AA
SM4_BLOCK = bytes.fromhex("681edf34d206965e86b3e94f536e4246")
SM4_KEY = bytes.fromhex("0123456789abcdeffedcba9876543210")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _prime(value: int) -> bool:
    if value < 3 or value % 2 == 0:
        return False
    witnesses = (2, 3, 5, 7, 11, 13, 23, 29)
    degree = value - 1
    shift = 0
    while degree % 2 == 0:
        degree //= 2
        shift += 1
    for witness in witnesses:
        powered = pow(witness, degree, value)
        if powered in (1, value - 1):
            continue
        for _ in range(shift - 1):
            powered = pow(powered, 2, value)
            if powered == value - 1:
                break
        else:
            return False
    return True


def test_mldsa44_matches_the_reference_vectors(monkeypatch):
    import crypto.dilithium_signature as module
    from crypto.dilithium_signature import DilithiumSignature

    monkeypatch.setattr(module.secrets, "token_bytes", lambda _count: MLDSA_SEED)
    signer = DilithiumSignature()
    private_key, public_key = signer.generate_keypair()
    empty = signer.sign(b"")
    message = signer.sign(MLDSA_MESSAGE)

    assert public_key[:32] == MLDSA_RHO
    assert len(public_key) == 1312
    assert len(private_key) == 2560
    assert len(empty) == len(message) == 2420
    assert _sha256(public_key) == MLDSA_DIGESTS["pk"]
    assert _sha256(private_key) == MLDSA_DIGESTS["sk"]
    assert _sha256(empty) == MLDSA_DIGESTS["empty"]
    assert _sha256(message) == MLDSA_DIGESTS["message"]

    verifier = DilithiumSignature(public_key=public_key)
    assert verifier.verify(b"", empty)
    assert verifier.verify(MLDSA_MESSAGE, message)
    assert verifier.verify(b"other", empty) is False


def test_dilithium_power_uses_the_standard_eta_sample():
    from crypto.dilithium_signature import DilithiumSignature
    from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation

    message, key = 0x03, 0x3C
    signer = DilithiumSignature()
    polynomial = signer._sample_eta_polynomial(bytes([message, key]), 0)
    simulator = DilithiumPowerSimulation(enable_noise=False)
    assert simulator.ntt_butterflies(message, key)[-1] == signer._ntt(polynomial)[0]


def test_sm2_matches_the_gmt_recommended_curve_example():
    from crypto.power_simulation.sm2_power import SM2PowerSimulation
    from crypto.sm2_signature import SM2Signature

    signer = SM2Signature()
    assert signer._point_multiply(SM2_D, (signer.GX, signer.GY)) == (SM2_X, SM2_Y)
    assert signer._point_multiply(SM2_K, (signer.GX, signer.GY)) == (SM2_X1, SM2_Y1)
    assert signer._za_value(b"1234567812345678", (SM2_X, SM2_Y)) == SM2_ZA
    digest = signer._sm3_hash(SM2_ZA + b"message digest")
    assert digest == SM2_E
    element = int.from_bytes(digest, "big")
    assert (element + SM2_X1) % signer.N == SM2_R
    inverse = signer._mod_inverse(1 + SM2_D, signer.N)
    assert (inverse * (SM2_K - SM2_R * SM2_D)) % signer.N == SM2_S

    signer._public_key_point = (SM2_X, SM2_Y)
    signature = SM2_R.to_bytes(32, "big") + SM2_S.to_bytes(32, "big")
    assert signer.verify(b"message digest", signature, b"1234567812345678")

    power = SM2PowerSimulation(enable_noise=False)
    private = SM2_D.to_bytes(32, "big")
    operations = power._generate_sm2_timeline(b"\x5a" + b"message digest", private, b"id")
    again = power._generate_sm2_timeline(b"\x01", private, b"id")
    results = [value for _time, name, value in operations if name == "RESULT"]
    leak = (SM2_X ^ SM2_Y ^ (SM2_X >> 8)) & 0xFF
    assert operations == again
    assert len(results) == 32
    assert results[-1] == power.point_double_power + leak
    assert power.result_leak_byte(0x5A, SM2_D & 0xFF) == power.result_leak_byte(0, SM2_D & 0xFF)
    assert power.result_leak_byte(0, SM2_D & 0xFF) != leak


def test_sm4_power_follows_the_standard_block():
    from crypto.power_simulation.sm4_power import SM4PowerSimulation
    from crypto.sm4_cipher import SM4Cipher

    cipher = SM4Cipher(SM4_KEY)
    simulator = SM4PowerSimulation(enable_noise=False)
    assert cipher._encrypt_block(SM4_KEY) == SM4_BLOCK
    assert simulator._generate_round_keys(SM4_KEY) == cipher.round_keys

    words = list(struct.unpack(">4I", SM4_KEY))
    expected = []
    for round_key in cipher.round_keys:
        mixed = words[1] ^ words[2] ^ words[3] ^ round_key
        for shift in (24, 16, 8, 0):
            byte = (mixed >> shift) & 0xFF
            expected.append(simulator.sbox_power * (bin(simulator.SM4_SBOX[byte]).count("1") / 8.0))
        updated = cipher._sm4_round(words[0], words[1], words[2], words[3], round_key)
        words = [words[1], words[2], words[3], updated]
    pulses = [
        power for _time, name, power in simulator._generate_sm4_timeline(SM4_KEY, SM4_KEY)
        if name == "NONLINEAR"
    ]
    assert pulses == expected
    assert len(pulses) == 128


def test_rsa_power_uses_a_real_modulus():
    from crypto.power_simulation.rsa_power import RSAPowerSimulation

    simulator = RSAPowerSimulation(enable_noise=False)
    prime_p = RSAPowerSimulation._RSA_PRIME_P
    prime_q = RSAPowerSimulation._RSA_PRIME_Q
    modulus = simulator.RSA_MODULUS
    assert modulus.bit_length() == 512
    assert modulus == prime_p * prime_q == simulator.WIDE_MODULUS
    assert _prime(prime_p) and _prime(prime_q)
    assert simulator.square_and_multiply(5, 0x53)[-1][1] == pow(5, 0x53, modulus)
    simulator.wide_square_and_multiply(b"\x02\x03", b"\x04\x05")
    assert simulator._wide_result == pow(0x0203, 0x0405, modulus)

    public = 65537
    private = pow(public, -1, (prime_p - 1) * (prime_q - 1))
    message = 0x010203
    assert pow(pow(message, public, modulus), private, modulus) == message


@pytest.mark.parametrize("rounds", [2, 31, 33])
def test_sm4_power_rejects_a_nonstandard_round_count(rounds):
    from crypto.power_simulation.sm4_power import SM4PowerSimulation

    simulator = SM4PowerSimulation(enable_noise=False)
    with pytest.raises(ValueError, match="1 或 32"):
        simulator._generate_sm4_timeline(SM4_KEY, SM4_KEY, rounds=rounds)
