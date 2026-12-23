import ctypes
import os
import subprocess
import tempfile

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SM4_DIR = os.path.join(CW_TARGET_ROOT, "sm4")
PLATFORM_DIR = os.path.join(CW_TARGET_ROOT, "platform")

GB_KEY = bytes.fromhex("0123456789abcdeffedcba9876543210")
GB_PT = bytes.fromhex("0123456789abcdeffedcba9876543210")
GB_CT = bytes.fromhex("681edf34d206965e86b3e94f536e4246")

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
uint8_t put_data[16];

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


def _load_sm4():
    tmp = tempfile.mkdtemp(prefix="cw-sm4-host-")
    stub_inc = os.path.join(tmp, "inc")
    os.makedirs(stub_inc)
    with open(os.path.join(stub_inc, "hal.h"), "w", encoding="utf-8") as handle:
        handle.write(_HAL_H)
    with open(os.path.join(stub_inc, "simpleserial.h"), "w", encoding="utf-8") as handle:
        handle.write(_SIMPLESERIAL_H)
    stubs_c = os.path.join(tmp, "host_stubs.c")
    with open(stubs_c, "w", encoding="utf-8") as handle:
        handle.write(_STUBS_C)
    so_path = os.path.join(tmp, "sm4_host.so")
    subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-I",
            stub_inc,
            "-I",
            SM4_DIR,
            "-I",
            PLATFORM_DIR,
            "-o",
            so_path,
            os.path.join(SM4_DIR, "sm4_impl.c"),
            os.path.join(SM4_DIR, "main.c"),
            stubs_c,
        ],
        check=True,
    )
    lib = ctypes.CDLL(so_path)
    lib.sm4_cmd_key.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.sm4_cmd_key.restype = ctypes.c_uint8
    lib.sm4_cmd_pt.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.sm4_cmd_pt.restype = ctypes.c_uint8
    return lib


def _bytes(data):
    return (ctypes.c_uint8 * len(data))(*data)


def _sym_int(lib, name):
    return ctypes.c_int.in_dll(lib, name).value


def test_sm4_gb_block():
    lib = _load_sm4()
    assert lib.sm4_cmd_key(_bytes(GB_KEY), 16) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 0

    assert lib.sm4_cmd_pt(_bytes(GB_PT), 16) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_count") == 1
    assert _sym_int(lib, "put_count") == 1
    assert _sym_int(lib, "trigger_high_seq") < _sym_int(lib, "trigger_low_seq")
    assert _sym_int(lib, "trigger_low_seq") < _sym_int(lib, "put_seq")
    assert ctypes.c_char.in_dll(lib, "put_cmd").value == b"r"
    assert ctypes.c_uint8.in_dll(lib, "put_len").value == 16
    reply = bytes((ctypes.c_uint8 * 16).in_dll(lib, "put_data"))
    assert reply == GB_CT


def test_sm4_plaintext_before_key_does_not_trigger():
    lib = _load_sm4()
    status = lib.sm4_cmd_pt(_bytes(GB_PT), 16)
    assert status == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "trigger_low_count") == 0
    assert _sym_int(lib, "put_count") == 0


def test_sm4_bad_length_returns_0x12():
    lib = _load_sm4()
    assert lib.sm4_cmd_key(_bytes(GB_KEY), 15) == 0x12
    assert lib.sm4_cmd_pt(_bytes(GB_PT), 0) == 0x12
    assert _sym_int(lib, "trigger_high_count") == 0
    assert lib.sm4_cmd_pt(_bytes(GB_PT), 16) == 0x11
