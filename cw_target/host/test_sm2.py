import ctypes
import os
import subprocess
import tempfile

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SM2_DIR = os.path.join(CW_TARGET_ROOT, "sm2")
PLATFORM_DIR = os.path.join(CW_TARGET_ROOT, "platform")

GMT_PRIVATE = bytes.fromhex(
    "3945208F7B2144B13F36E38AC6D39F95889393692860B51A42FB81EF4DF7C5B8"
)
GMT_X = bytes.fromhex(
    "09F9DF311E5421A150DD7D161E4BC5C672179FAD1833FC076BB08FF356F35020"
)
GMT_Y = bytes.fromhex(
    "CCEA490CE26775A52DC6EA718CC1AA600AED05FBF35E084A6632F6072DA9AD13"
)
TEST_HASH = bytes.fromhex(
    "F0B43E94BA45ACCAACE692ED534382EB17E6AB5A19CE7B31F4486FDFC0D28640"
)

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
int trigger_high_seq;
int trigger_low_seq;

#define PUT_MAX 2
int put_count;
int put_seq;
char put_cmd[PUT_MAX];
uint8_t put_len[PUT_MAX];
uint8_t put_data[PUT_MAX][64];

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
    int idx = put_count % PUT_MAX;
    put_count++;
    put_seq = ++event_seq;
    put_cmd[idx] = c;
    put_len[idx] = size;
    if (output != 0 && size <= 64) {
        memcpy(put_data[idx], output, size);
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


def _load_sm2():
    tmp = tempfile.mkdtemp(prefix="cw-sm2-host-")
    stub_inc = os.path.join(tmp, "inc")
    os.makedirs(stub_inc)
    with open(os.path.join(stub_inc, "hal.h"), "w", encoding="utf-8") as handle:
        handle.write(_HAL_H)
    with open(os.path.join(stub_inc, "simpleserial.h"), "w", encoding="utf-8") as handle:
        handle.write(_SIMPLESERIAL_H)
    stubs_c = os.path.join(tmp, "host_stubs.c")
    with open(stubs_c, "w", encoding="utf-8") as handle:
        handle.write(_STUBS_C)
    so_path = os.path.join(tmp, "sm2_host.so")
    subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-I", stub_inc,
            "-I", SM2_DIR,
            "-I", PLATFORM_DIR,
            "-o", so_path,
            os.path.join(SM2_DIR, "sm2_impl.c"),
            os.path.join(SM2_DIR, "main.c"),
            stubs_c,
        ],
        check=True,
    )
    lib = ctypes.CDLL(so_path)
    lib.sm2_cmd_key.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.sm2_cmd_key.restype = ctypes.c_uint8
    lib.sm2_cmd_sign.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.sm2_cmd_sign.restype = ctypes.c_uint8
    lib.sm2_cmd_public.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.sm2_cmd_public.restype = ctypes.c_uint8
    lib.SM2_Impl_Verify.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.SM2_Impl_Verify.restype = ctypes.c_int
    return lib


def _bytes(data):
    return (ctypes.c_uint8 * len(data))(*data)


def _sym_int(lib, name):
    return ctypes.c_int.in_dll(lib, name).value


def expected_device_signature():
    lib = _load_sm2()
    if lib.sm2_cmd_key(_bytes(GMT_PRIVATE), 32) != 0x00:
        raise RuntimeError("SM2 主机密钥装入失败")
    if lib.sm2_cmd_sign(_bytes(TEST_HASH), 32) != 0x00:
        raise RuntimeError("SM2 主机签名失败")
    return bytes((ctypes.c_uint8 * 64).in_dll(lib, "put_data"))


def test_sm2_public_key_matches_gmt():
    lib = _load_sm2()
    assert lib.sm2_cmd_key(_bytes(GMT_PRIVATE), 32) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 0

    null_ptr = ctypes.POINTER(ctypes.c_uint8)()
    assert lib.sm2_cmd_public(null_ptr, 0) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_count") == 1
    assert _sym_int(lib, "put_count") == 2
    assert _sym_int(lib, "trigger_high_seq") < _sym_int(lib, "trigger_low_seq")
    assert _sym_int(lib, "trigger_low_seq") < _sym_int(lib, "put_seq")
    cmds = (ctypes.c_char * 2).in_dll(lib, "put_cmd")
    assert cmds[0] == b"x"
    assert cmds[1] == b"y"
    raw = bytes((ctypes.c_uint8 * 128).in_dll(lib, "put_data"))
    x = raw[0:32]
    y = raw[64:96]
    assert x == GMT_X
    assert y == GMT_Y


def test_sm2_sign_then_verify():
    lib = _load_sm2()
    assert lib.sm2_cmd_key(_bytes(GMT_PRIVATE), 32) == 0x00
    assert lib.sm2_cmd_sign(_bytes(TEST_HASH), 32) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_count") == 1
    assert _sym_int(lib, "put_count") == 1
    assert _sym_int(lib, "trigger_high_seq") < _sym_int(lib, "trigger_low_seq")
    assert _sym_int(lib, "trigger_low_seq") < _sym_int(lib, "put_seq")
    assert ctypes.c_char.in_dll(lib, "put_cmd").value == b"r"
    assert ctypes.c_uint8.in_dll(lib, "put_len").value == 64
    signature = bytes((ctypes.c_uint8 * 64).in_dll(lib, "put_data"))
    pubkey = GMT_X + GMT_Y
    assert lib.SM2_Impl_Verify(_bytes(pubkey), _bytes(TEST_HASH), _bytes(signature)) == 1


def test_sm2_public_without_key_does_not_trigger():
    lib = _load_sm2()
    null_ptr = ctypes.POINTER(ctypes.c_uint8)()
    assert lib.sm2_cmd_public(null_ptr, 0) == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "trigger_low_count") == 0
    assert _sym_int(lib, "put_count") == 0


def test_sm2_sign_without_key_does_not_trigger():
    lib = _load_sm2()
    assert lib.sm2_cmd_sign(_bytes(TEST_HASH), 32) == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "trigger_low_count") == 0
    assert _sym_int(lib, "put_count") == 0


def test_sm2_bad_length_returns_0x12():
    lib = _load_sm2()
    assert lib.sm2_cmd_key(_bytes(GMT_PRIVATE), 31) == 0x12
    assert lib.sm2_cmd_sign(_bytes(TEST_HASH), 31) == 0x12
    assert lib.sm2_cmd_sign(_bytes(TEST_HASH), 32) == 0x11
    null_ptr = ctypes.POINTER(ctypes.c_uint8)()
    assert lib.sm2_cmd_public(null_ptr, 1) == 0x12
    assert _sym_int(lib, "trigger_high_count") == 0
