import ctypes
import os
import subprocess
import tempfile

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ECC_DIR = os.path.join(CW_TARGET_ROOT, "ecc")
PLATFORM_DIR = os.path.join(CW_TARGET_ROOT, "platform")

# Little-endian limbs, copied from cw_target/ecc/ecc_impl.c (NIST P-256).
P256_P_LIMBS = (
    0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF, 0x00000000,
    0x00000000, 0x00000000, 0x00000001, 0xFFFFFFFF,
)
P256_B_LIMBS = (
    0x27D2604B, 0x3BCE3C3E, 0xCC53B0F6, 0x651D06B0,
    0x769886BC, 0xB3EBBD55, 0xAA3A93E7, 0x5AC635D8,
)

PRIV = bytes([0x01]) + bytes(31)
HASH = bytes([0x11]) * 32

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
uint8_t put_data[64];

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

_SIZES_C = """\
#include "ecc_impl.h"

const int host_ecc_context_size = (int)sizeof(ECC_Impl_Context);
const int host_ecc_point_size = (int)sizeof(ECC_Point);
"""


class ECCPoint(ctypes.Structure):
    _fields_ = [
        ("x", ctypes.c_uint32 * 8),
        ("y", ctypes.c_uint32 * 8),
        ("infinity", ctypes.c_uint8),
    ]


class ECCContext(ctypes.Structure):
    _fields_ = [
        ("private_key", ctypes.c_uint32 * 8),
        ("public_key", ECCPoint),
        ("key_loaded", ctypes.c_uint8),
    ]


def _bytes(data):
    return (ctypes.c_uint8 * len(data))(*data)


def _sym_int(lib, name):
    return ctypes.c_int.in_dll(lib, name).value


def _limbs_to_int(limbs):
    value = 0
    for index, word in enumerate(limbs):
        value |= int(word) << (32 * index)
    return value


def _limbs_to_be(limbs):
    out = bytearray(32)
    for index, word in enumerate(limbs):
        dst = (7 - index) * 4
        word = int(word)
        out[dst] = (word >> 24) & 0xFF
        out[dst + 1] = (word >> 16) & 0xFF
        out[dst + 2] = (word >> 8) & 0xFF
        out[dst + 3] = word & 0xFF
    return bytes(out)


def _load_ecc():
    tmp = tempfile.mkdtemp(prefix="cw-ecc-host-")
    stub_inc = os.path.join(tmp, "inc")
    os.makedirs(stub_inc)
    with open(os.path.join(stub_inc, "hal.h"), "w", encoding="utf-8") as handle:
        handle.write(_HAL_H)
    with open(os.path.join(stub_inc, "simpleserial.h"), "w", encoding="utf-8") as handle:
        handle.write(_SIMPLESERIAL_H)
    stubs_c = os.path.join(tmp, "host_stubs.c")
    with open(stubs_c, "w", encoding="utf-8") as handle:
        handle.write(_STUBS_C)
    sizes_c = os.path.join(tmp, "ecc_sizes.c")
    with open(sizes_c, "w", encoding="utf-8") as handle:
        handle.write(_SIZES_C)
    so_path = os.path.join(tmp, "ecc_host.so")
    result = subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-O2",
            "-I",
            stub_inc,
            "-I",
            ECC_DIR,
            "-I",
            PLATFORM_DIR,
            "-o",
            so_path,
            os.path.join(ECC_DIR, "ecc_impl.c"),
            os.path.join(ECC_DIR, "main.c"),
            stubs_c,
            sizes_c,
        ],
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode()
    lib = ctypes.CDLL(so_path)
    lib.ecc_cmd_key.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.ecc_cmd_key.restype = ctypes.c_uint8
    lib.ecc_cmd_sign.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.ecc_cmd_sign.restype = ctypes.c_uint8
    lib.ECC_Impl_Init.argtypes = [ctypes.POINTER(ECCContext)]
    lib.ECC_Impl_Init.restype = None
    lib.ECC_Impl_LoadKey.argtypes = [
        ctypes.POINTER(ECCContext),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.ECC_Impl_LoadKey.restype = None
    lib.ECC_Impl_ComputePublicKey.argtypes = [ctypes.POINTER(ECCContext)]
    lib.ECC_Impl_ComputePublicKey.restype = None
    lib.ECC_Impl_Verify.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.ECC_Impl_Verify.restype = ctypes.c_int
    assert ctypes.sizeof(ECCContext) == _sym_int(lib, "host_ecc_context_size")
    assert ctypes.sizeof(ECCPoint) == _sym_int(lib, "host_ecc_point_size")
    return lib


def expected_device_signature():
    lib = _load_ecc()
    if lib.ecc_cmd_key(_bytes(PRIV), 32) != 0x00:
        raise RuntimeError("ECC 主机密钥装入失败")
    if lib.ecc_cmd_sign(_bytes(HASH), 32) != 0x00:
        raise RuntimeError("ECC 主机签名失败")
    return bytes((ctypes.c_uint8 * 64).in_dll(lib, "put_data"))


def test_ecc_signature_verifies():
    lib = _load_ecc()
    assert lib.ecc_cmd_key(_bytes(PRIV), 31) == 0x12
    assert lib.ecc_cmd_sign(_bytes(HASH), 33) == 0x12
    assert _sym_int(lib, "trigger_high_count") == 0

    assert lib.ecc_cmd_sign(_bytes(HASH), 32) == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "trigger_low_count") == 0
    assert _sym_int(lib, "put_count") == 0

    assert lib.ecc_cmd_key(_bytes(PRIV), 32) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 0

    assert lib.ecc_cmd_sign(_bytes(HASH), 32) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_count") == 1
    assert _sym_int(lib, "put_count") == 1
    assert _sym_int(lib, "trigger_high_seq") < _sym_int(lib, "trigger_low_seq")
    assert _sym_int(lib, "trigger_low_seq") < _sym_int(lib, "put_seq")
    assert ctypes.c_char.in_dll(lib, "put_cmd").value == b"r"
    assert ctypes.c_uint8.in_dll(lib, "put_len").value == 64
    signature = bytes((ctypes.c_uint8 * 64).in_dll(lib, "put_data"))
    assert len(signature) == 64

    ctx = ECCContext()
    lib.ECC_Impl_Init(ctypes.byref(ctx))
    lib.ECC_Impl_LoadKey(ctypes.byref(ctx), _bytes(PRIV))
    lib.ECC_Impl_ComputePublicKey(ctypes.byref(ctx))
    assert ctx.public_key.infinity == 0
    assert ctx.key_loaded == 1

    p = _limbs_to_int(P256_P_LIMBS)
    b = _limbs_to_int(P256_B_LIMBS)
    x = _limbs_to_int(ctx.public_key.x)
    y = _limbs_to_int(ctx.public_key.y)
    assert (y * y - ((x * x * x) - 3 * x + b)) % p == 0

    pubkey = _limbs_to_be(ctx.public_key.x) + _limbs_to_be(ctx.public_key.y)
    assert len(pubkey) == 64
    assert lib.ECC_Impl_Verify(_bytes(pubkey), _bytes(HASH), _bytes(signature)) == 1
