import ctypes
import os
import subprocess
import tempfile

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
AES_DIR = os.path.join(CW_TARGET_ROOT, "aes")
PLATFORM_DIR = os.path.join(CW_TARGET_ROOT, "platform")

NIST_KEY = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
NIST_PT = bytes.fromhex("00112233445566778899aabbccddeeff")
NIST_CT = bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")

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


def _load_aes():
    tmp = tempfile.mkdtemp(prefix="cw-aes-host-")
    stub_inc = os.path.join(tmp, "inc")
    os.makedirs(stub_inc)
    with open(os.path.join(stub_inc, "hal.h"), "w", encoding="utf-8") as handle:
        handle.write(_HAL_H)
    with open(os.path.join(stub_inc, "simpleserial.h"), "w", encoding="utf-8") as handle:
        handle.write(_SIMPLESERIAL_H)
    stubs_c = os.path.join(tmp, "host_stubs.c")
    with open(stubs_c, "w", encoding="utf-8") as handle:
        handle.write(_STUBS_C)
    so_path = os.path.join(tmp, "aes_host.so")
    subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-I",
            stub_inc,
            "-I",
            AES_DIR,
            "-I",
            PLATFORM_DIR,
            "-o",
            so_path,
            os.path.join(AES_DIR, "aes_impl.c"),
            os.path.join(AES_DIR, "main.c"),
            stubs_c,
        ],
        check=True,
    )
    lib = ctypes.CDLL(so_path)
    lib.aes_cmd_key.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.aes_cmd_key.restype = ctypes.c_uint8
    lib.aes_cmd_pt.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
    lib.aes_cmd_pt.restype = ctypes.c_uint8
    return lib


def _bytes(data):
    return (ctypes.c_uint8 * len(data))(*data)


def _sym_int(lib, name):
    return ctypes.c_int.in_dll(lib, name).value


def test_aes_nist_block():
    lib = _load_aes()
    assert lib.aes_cmd_key(_bytes(NIST_KEY), 16) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 0

    assert lib.aes_cmd_pt(_bytes(NIST_PT), 16) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_count") == 1
    assert _sym_int(lib, "put_count") == 1
    assert _sym_int(lib, "trigger_high_seq") < _sym_int(lib, "trigger_low_seq")
    assert _sym_int(lib, "trigger_low_seq") < _sym_int(lib, "put_seq")
    assert ctypes.c_char.in_dll(lib, "put_cmd").value == b"r"
    assert ctypes.c_uint8.in_dll(lib, "put_len").value == 16
    reply = bytes((ctypes.c_uint8 * 16).in_dll(lib, "put_data"))
    assert reply == NIST_CT


def test_aes_plaintext_before_key_does_not_trigger():
    lib = _load_aes()
    status = lib.aes_cmd_pt(_bytes(NIST_PT), 16)
    assert status == 0x11
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "trigger_low_count") == 0
    assert _sym_int(lib, "put_count") == 0


def test_aes_bad_length_returns_0x12():
    lib = _load_aes()
    assert lib.aes_cmd_key(_bytes(NIST_KEY), 15) == 0x12
    assert lib.aes_cmd_pt(_bytes(NIST_PT), 0) == 0x12
    assert _sym_int(lib, "trigger_high_count") == 0
    assert lib.aes_cmd_pt(_bytes(NIST_PT), 16) == 0x11
