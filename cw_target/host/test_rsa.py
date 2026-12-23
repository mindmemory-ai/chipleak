import ctypes
import os
import subprocess
import tempfile

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RSA_DIR = os.path.join(CW_TARGET_ROOT, "rsa")
PLATFORM_DIR = os.path.join(CW_TARGET_ROOT, "platform")
COMMON_DIR = os.path.join(CW_TARGET_ROOT, "common")

_HAL_H = """\
#ifndef HAL_H
#define HAL_H
#include <stdint.h>
void platform_init(void);
void init_uart(void);
void trigger_setup(void);
void trigger_high(void);
void trigger_low(void);
#endif
"""

_SIMPLESERIAL_H = """\
#ifndef SIMPLESERIAL_H
#define SIMPLESERIAL_H
#include <stdint.h>
void simpleserial_init(void);
int simpleserial_addcmd(char c, unsigned int len, uint8_t (*fp)(uint8_t*, uint8_t));
void simpleserial_get(void);
void simpleserial_put(char c, uint8_t size, uint8_t* output);
#endif
"""

_STUBS_C = """\
#include <stdint.h>
#include <string.h>

int trigger_high_count;
int trigger_low_count;
int put_count;
int trigger_high_seq;
int trigger_low_seq;
int put_seq;
char put_cmd;
uint8_t put_len;
uint8_t put_data[32];

static int event_seq;

void trigger_high(void) {
    trigger_high_count++;
    trigger_high_seq = ++event_seq;
}

void trigger_low(void) {
    trigger_low_count++;
    trigger_low_seq = ++event_seq;
}

void simpleserial_put(char c, uint8_t size, uint8_t* output) {
    put_count++;
    put_seq = ++event_seq;
    put_cmd = c;
    put_len = size;
    if (output != 0 && size <= sizeof(put_data)) {
        memcpy(put_data, output, size);
    }
}

void platform_init(void) {}
void init_uart(void) {}
void trigger_setup(void) {}
void simpleserial_init(void) {}
int simpleserial_addcmd(char c, unsigned int len, uint8_t (*fp)(uint8_t*, uint8_t)) {
    (void)c;
    (void)len;
    (void)fp;
    return 0;
}
void simpleserial_get(void) {}
"""

_KAT_BRIDGE_C = """\
#include "kat_key.h"
#include <string.h>

uint8_t host_kat_key[256];
uint8_t host_kat_plaintext[128];

void host_load_kat(void) {
    memcpy(host_kat_key, rsa_key, sizeof(host_kat_key));
    memcpy(host_kat_plaintext, kat_plaintext, sizeof(host_kat_plaintext));
}
"""


class RSAContext(ctypes.Structure):
    _fields_ = [
        ("n", ctypes.c_uint32 * 32),
        ("e", ctypes.c_uint32),
        ("d", ctypes.c_uint32 * 32),
        ("key_loaded", ctypes.c_uint8),
    ]


def _bytes(data):
    return (ctypes.c_uint8 * len(data))(*data)


def _sym_int(lib, name):
    return ctypes.c_int.in_dll(lib, name).value


def _key_buf(lib):
    return (ctypes.c_uint8 * 256).in_dll(lib, "rsa_key_buf")


def _frame(index, first):
    return bytes([index, first]) + bytes([0x11] * 31)


def _load_rsa():
    tmp = tempfile.mkdtemp(prefix="cw-rsa-host-")
    stub_inc = os.path.join(tmp, "inc")
    os.makedirs(stub_inc)
    with open(os.path.join(stub_inc, "hal.h"), "w", encoding="utf-8") as handle:
        handle.write(_HAL_H)
    with open(os.path.join(stub_inc, "simpleserial.h"), "w", encoding="utf-8") as handle:
        handle.write(_SIMPLESERIAL_H)
    stubs_c = os.path.join(tmp, "host_stubs.c")
    with open(stubs_c, "w", encoding="utf-8") as handle:
        handle.write(_STUBS_C)
    bridge_c = os.path.join(tmp, "kat_bridge.c")
    with open(bridge_c, "w", encoding="utf-8") as handle:
        handle.write(_KAT_BRIDGE_C)
    so_path = os.path.join(tmp, "rsa_host.so")
    result = subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-O2",
            "-I",
            stub_inc,
            "-I",
            RSA_DIR,
            "-I",
            PLATFORM_DIR,
            "-I",
            COMMON_DIR,
            "-o",
            so_path,
            os.path.join(RSA_DIR, "rsa_impl.c"),
            os.path.join(RSA_DIR, "main.c"),
            os.path.join(COMMON_DIR, "chunk.c"),
            stubs_c,
            bridge_c,
        ],
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode()
    lib = ctypes.CDLL(so_path)
    for name in ("rsa_cmd_key", "rsa_cmd_message", "rsa_cmd_read"):
        fn = getattr(lib, name)
        fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
        fn.restype = ctypes.c_uint8
    lib.RSA_Impl_Init.argtypes = [ctypes.POINTER(RSAContext)]
    lib.RSA_Impl_Init.restype = None
    lib.RSA_Impl_LoadKey.argtypes = [
        ctypes.POINTER(RSAContext),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint32,
    ]
    lib.RSA_Impl_LoadKey.restype = None
    lib.RSA_Impl_Encrypt.argtypes = [
        ctypes.POINTER(RSAContext),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.RSA_Impl_Encrypt.restype = None
    lib.RSA_Impl_Decrypt.argtypes = [
        ctypes.POINTER(RSAContext),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.RSA_Impl_Decrypt.restype = None
    lib.host_load_kat.argtypes = []
    lib.host_load_kat.restype = None
    return lib


def _kat(lib):
    lib.host_load_kat()
    key = bytes((ctypes.c_uint8 * 256).in_dll(lib, "host_kat_key"))
    plain = bytes((ctypes.c_uint8 * 128).in_dll(lib, "host_kat_plaintext"))
    return key, plain


def _encrypt_decrypt(lib, key, plain):
    ctx = RSAContext()
    ciphertext = (ctypes.c_uint8 * 128)()
    recovered = (ctypes.c_uint8 * 128)()
    lib.RSA_Impl_Init(ctypes.byref(ctx))
    lib.RSA_Impl_LoadKey(ctypes.byref(ctx), _bytes(key), 256)
    lib.RSA_Impl_Encrypt(ctypes.byref(ctx), _bytes(plain), ciphertext)
    lib.RSA_Impl_Decrypt(ctypes.byref(ctx), ciphertext, recovered)
    return bytes(ciphertext), bytes(recovered)


# The firmware kat key's private exponent ends in 0xb2 and cannot invert
# 65537, which is why this test uses this pair instead of kat_key.h.
# p and q are hardcoded 512-bit primes; n = p*q has bit length 1024.
# e stays 65537 and d is its inverse modulo (p-1)*(q-1).
_RSA_P = (1 << 512) - 569
_RSA_Q = (1 << 512) - 629
_RSA_E = 65537
_RSA_MESSAGE = bytes.fromhex(
    "010102030405060708090a0b0c0d0e0f"
    "101112131415161718191a1b1c1d1e1f"
    "202122232425262728292a2b2c2d2e2f"
    "303132333435363738393a3b3c3d3e3f"
    "404142434445464748494a4b4c4d4e4f"
    "505152535455565758595a5b5c5d5e5f"
    "606162636465666768696a6b6c6d6e6f"
    "707172737475767778797a7b7c7d7e7f"
)
_RSA_KEY = bytes.fromhex(
    "ffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffff"
    "fffffffffffffffffffffffffffffb52"
    "00000000000000000000000000000000"
    "00000000000000000000000000000000"
    "00000000000000000000000000000000"
    "0000000000000000000000000005760d"
    "55f3aa0c55f3aa0c55f3aa0c55f3aa0c"
    "55f3aa0c55f3aa0c55f3aa0c55f3aa0c"
    "55f3aa0c55f3aa0c55f3aa0c55f3aa0c"
    "55f3aa0c55f3aa0c55f3aa0c55f3a879"
    "6fc690396fc690396fc690396fc69039"
    "6fc690396fc690396fc690396fc69039"
    "6fc690396fc690396fc690396fc69039"
    "6fc690396fc690396fc690396fc86731"
)


def test_rsa_roundtrip():
    n = _RSA_P * _RSA_Q
    d = pow(_RSA_E, -1, (_RSA_P - 1) * (_RSA_Q - 1))
    message = _RSA_MESSAGE
    m = int.from_bytes(message, "big")
    assert _RSA_P.bit_length() == 512
    assert _RSA_Q.bit_length() == 512
    assert n.bit_length() == 1024
    assert n >= 2**1023
    assert d % 2 == 1
    assert m < n
    assert pow(pow(m, _RSA_E, n), d, n) == m
    key = n.to_bytes(128, "big") + d.to_bytes(128, "big")
    assert key == _RSA_KEY
    assert len(key) == 256
    assert len(message) == 128

    lib = _load_rsa()
    ciphertext, recovered = _encrypt_decrypt(lib, _RSA_KEY, message)
    assert ciphertext != message
    assert recovered == message


def test_rsa_key_index_stops_at_eight_pieces():
    lib = _load_rsa()
    buf = _key_buf(lib)
    assert lib.rsa_cmd_key(_bytes(_frame(0, 0x5A)), 33) == 0x00
    before = buf[0]
    assert before == 0x5A

    assert lib.rsa_cmd_key(_bytes(_frame(8, 0xBB)), 33) == 0x10
    assert buf[0] == before

    assert lib.rsa_cmd_message(_bytes(_frame(0, 0x22)), 33) == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0


def test_rsa_key_bad_length_does_not_write():
    lib = _load_rsa()
    buf = _key_buf(lib)
    assert lib.rsa_cmd_key(_bytes(bytes([0x7E]) + bytes([0xFF] * 31)), 32) == 0x12
    assert buf[0] == 0


def test_rsa_rejected_message_does_not_trigger():
    lib = _load_rsa()
    assert lib.rsa_cmd_message(_bytes(_frame(4, 0x01)), 33) == 0x10
    assert lib.rsa_cmd_message(_bytes(bytes(10)), 10) == 0x12
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "trigger_low_count") == 0


def test_rsa_read_rejects_bad_length_and_index_without_trigger():
    lib = _load_rsa()
    assert lib.rsa_cmd_read(_bytes(bytes([0, 0])), 2) == 0x12
    assert lib.rsa_cmd_read(_bytes(bytes([4])), 1) == 0x10
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "put_count") == 0


def test_rsa_message_decrypts_inside_trigger_and_read_returns_output():
    lib = _load_rsa()
    key, plain = _kat(lib)
    ciphertext, recovered = _encrypt_decrypt(lib, key, plain)
    assert _sym_int(lib, "trigger_high_count") == 0

    for index in range(8):
        piece = key[index * 32:(index + 1) * 32]
        assert lib.rsa_cmd_key(_bytes(bytes([index]) + piece), 33) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 0

    for index in range(3):
        piece = ciphertext[index * 32:(index + 1) * 32]
        assert lib.rsa_cmd_message(_bytes(bytes([index]) + piece), 33) == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0

    last = ciphertext[96:128]
    assert lib.rsa_cmd_message(_bytes(bytes([3]) + last), 33) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_count") == 1
    assert _sym_int(lib, "put_count") == 0
    assert _sym_int(lib, "trigger_low_seq") == _sym_int(lib, "trigger_high_seq") + 1

    for index in range(4):
        assert lib.rsa_cmd_read(_bytes(bytes([index])), 1) == 0x00
        assert ctypes.c_char.in_dll(lib, "put_cmd").value == b"r"
        assert ctypes.c_uint8.in_dll(lib, "put_len").value == 32
        got = bytes((ctypes.c_uint8 * 32).in_dll(lib, "put_data"))
        assert got == recovered[index * 32:(index + 1) * 32]
        assert got != ciphertext[index * 32:(index + 1) * 32]
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_seq") < _sym_int(lib, "put_seq")


def _send_key(lib, key):
    for index in range(8):
        piece = key[index * 32:(index + 1) * 32]
        assert lib.rsa_cmd_key(_bytes(bytes([index]) + piece), 33) == 0x00


def _read_rsa_output(lib):
    output = bytearray()
    for index in range(4):
        assert lib.rsa_cmd_read(_bytes(bytes([index])), 1) == 0x00
        output += bytes((ctypes.c_uint8 * 32).in_dll(lib, "put_data"))
    return bytes(output)


def test_rsa_second_message_triggers_once_and_matches_decrypt():
    lib = _load_rsa()
    second_plain = bytes([0x02]) + _RSA_MESSAGE[1:]
    assert int.from_bytes(second_plain, "big") < _RSA_P * _RSA_Q
    first_cipher, _first_plain = _encrypt_decrypt(lib, _RSA_KEY, _RSA_MESSAGE)
    second_cipher, second_recovered = _encrypt_decrypt(lib, _RSA_KEY, second_plain)
    assert second_recovered == second_plain

    _send_key(lib, _RSA_KEY)
    for index in range(3):
        piece = first_cipher[index * 32:(index + 1) * 32]
        assert lib.rsa_cmd_message(_bytes(bytes([index]) + piece), 33) == 0x11
    assert lib.rsa_cmd_message(_bytes(bytes([3]) + first_cipher[96:128]), 33) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1

    before = _sym_int(lib, "trigger_high_count")
    for index in range(3):
        piece = second_cipher[index * 32:(index + 1) * 32]
        assert lib.rsa_cmd_message(_bytes(bytes([index]) + piece), 33) == 0x11
        assert _sym_int(lib, "trigger_high_count") == before
    assert lib.rsa_cmd_message(_bytes(bytes([3]) + second_cipher[96:128]), 33) == 0x00
    assert _sym_int(lib, "trigger_high_count") == before + 1
    assert _sym_int(lib, "trigger_low_count") == before + 1

    ctx = RSAContext()
    decrypted = (ctypes.c_uint8 * 128)()
    lib.RSA_Impl_Init(ctypes.byref(ctx))
    lib.RSA_Impl_LoadKey(ctypes.byref(ctx), _bytes(_RSA_KEY), 256)
    lib.RSA_Impl_Decrypt(ctypes.byref(ctx), _bytes(second_cipher), decrypted)
    assert _read_rsa_output(lib) == bytes(decrypted) == second_plain
    assert _sym_int(lib, "trigger_high_count") == before + 1


def test_rsa_message_pieces_before_key_do_not_mix():
    lib = _load_rsa()
    modulus = _RSA_P * _RSA_Q
    stale_plain = bytes([0x02]) + _RSA_MESSAGE[1:]
    stale_cipher = pow(int.from_bytes(stale_plain, "big"), _RSA_E, modulus).to_bytes(128, "big")
    fresh_cipher = pow(int.from_bytes(_RSA_MESSAGE, "big"), _RSA_E, modulus).to_bytes(128, "big")

    for index in range(4):
        piece = stale_cipher[index * 32:(index + 1) * 32]
        assert lib.rsa_cmd_message(_bytes(bytes([index]) + piece), 33) == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0

    _send_key(lib, _RSA_KEY)
    assert _sym_int(lib, "trigger_high_count") == 0

    for index in range(3):
        piece = fresh_cipher[index * 32:(index + 1) * 32]
        assert lib.rsa_cmd_message(_bytes(bytes([index]) + piece), 33) == 0x11
        assert _sym_int(lib, "trigger_high_count") == 0
    assert lib.rsa_cmd_message(_bytes(bytes([3]) + fresh_cipher[96:128]), 33) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _read_rsa_output(lib) == _RSA_MESSAGE
