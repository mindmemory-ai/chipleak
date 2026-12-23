import ctypes
import os
import subprocess
import tempfile

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DILITHIUM_DIR = os.path.join(CW_TARGET_ROOT, "dilithium")
PLATFORM_DIR = os.path.join(CW_TARGET_ROOT, "platform")

DILITHIUM_SIG_SIZE = 2336
SIG_PIECES = 73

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
int put_count;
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


class _Poly(ctypes.Structure):
    _fields_ = [("coeffs", ctypes.c_int32 * 256)]


class _PolyVec(ctypes.Structure):
    _fields_ = [("vec", _Poly * 4)]


class DilithiumContext(ctypes.Structure):
    _fields_ = [
        ("rho", ctypes.c_uint8 * 32),
        ("key", ctypes.c_uint8 * 32),
        ("tr", ctypes.c_uint8 * 64),
        ("s1", _PolyVec),
        ("s2", _PolyVec),
        ("t0", _PolyVec),
        ("key_loaded", ctypes.c_uint8),
    ]


def _bytes(data):
    return (ctypes.c_uint8 * len(data))(*data)


def _sym_int(lib, name):
    return ctypes.c_int.in_dll(lib, name).value


def _load_dilithium():
    tmp = tempfile.mkdtemp(prefix="cw-dilithium-host-")
    stub_inc = os.path.join(tmp, "inc")
    os.makedirs(stub_inc)
    with open(os.path.join(stub_inc, "hal.h"), "w", encoding="utf-8") as handle:
        handle.write(_HAL_H)
    with open(os.path.join(stub_inc, "simpleserial.h"), "w", encoding="utf-8") as handle:
        handle.write(_SIMPLESERIAL_H)
    stubs_c = os.path.join(tmp, "host_stubs.c")
    with open(stubs_c, "w", encoding="utf-8") as handle:
        handle.write(_STUBS_C)
    so_path = os.path.join(tmp, "dilithium_host.so")
    result = subprocess.run(
        [
            "gcc",
            "-shared",
            "-fPIC",
            "-O2",
            "-I", stub_inc,
            "-I", DILITHIUM_DIR,
            "-I", PLATFORM_DIR,
            "-o", so_path,
            os.path.join(DILITHIUM_DIR, "dilithium_impl.c"),
            os.path.join(DILITHIUM_DIR, "fips202.c"),
            os.path.join(DILITHIUM_DIR, "packing.c"),
            os.path.join(DILITHIUM_DIR, "main.c"),
            stubs_c,
        ],
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode()
    lib = ctypes.CDLL(so_path)
    for name in ("dilithium_cmd_key", "dilithium_cmd_sign", "dilithium_cmd_read"):
        fn = getattr(lib, name)
        fn.argtypes = [ctypes.POINTER(ctypes.c_uint8), ctypes.c_uint8]
        fn.restype = ctypes.c_uint8
    lib.Dilithium_LoadKey.argtypes = [
        ctypes.POINTER(DilithiumContext),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.Dilithium_LoadKey.restype = None
    lib.Dilithium_Sign.argtypes = [
        ctypes.POINTER(DilithiumContext),
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.POINTER(ctypes.c_uint8),
    ]
    lib.Dilithium_Sign.restype = None
    return lib


def expected_device_signature(seed, message):
    lib = _load_dilithium()
    padded = bytes(message) + bytes(32 - len(message))
    ctx = DilithiumContext()
    host_sig = (ctypes.c_uint8 * DILITHIUM_SIG_SIZE)()
    lib.Dilithium_LoadKey(ctypes.byref(ctx), _bytes(seed))
    lib.Dilithium_Sign(ctypes.byref(ctx), _bytes(padded), host_sig)
    return bytes(host_sig)


def test_dilithium_sign_matches_host():
    lib = _load_dilithium()
    seed = bytes([0x03] * 32)
    message = bytes([0x11] * 16)
    padded = message + bytes(16)

    ctx = DilithiumContext()
    host_sig = (ctypes.c_uint8 * DILITHIUM_SIG_SIZE)()
    lib.Dilithium_LoadKey(ctypes.byref(ctx), _bytes(seed))
    lib.Dilithium_Sign(ctypes.byref(ctx), _bytes(padded), host_sig)
    host_bytes = bytes(host_sig)
    assert len(host_bytes) == DILITHIUM_SIG_SIZE
    assert any(host_bytes)

    assert _sym_int(lib, "trigger_high_count") == 0
    assert lib.dilithium_cmd_key(_bytes(seed), 32) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 0
    assert _sym_int(lib, "trigger_low_count") == 0

    assert lib.dilithium_cmd_sign(_bytes(message), 16) == 0x00
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "trigger_low_count") == 1
    assert _sym_int(lib, "trigger_high_seq") < _sym_int(lib, "trigger_low_seq")
    assert _sym_int(lib, "put_count") == 0

    pieces = []
    for index in range(SIG_PIECES):
        assert lib.dilithium_cmd_read(_bytes([index]), 1) == 0x00
        assert ctypes.c_char.in_dll(lib, "put_cmd").value == b"r"
        assert ctypes.c_uint8.in_dll(lib, "put_len").value == 32
        pieces.append(bytes((ctypes.c_uint8 * 32).in_dll(lib, "put_data")))
    device_bytes = b"".join(pieces)
    assert len(device_bytes) == DILITHIUM_SIG_SIZE
    assert device_bytes == host_bytes
    assert _sym_int(lib, "trigger_high_count") == 1
    assert _sym_int(lib, "put_count") == SIG_PIECES

    puts_before = _sym_int(lib, "put_count")
    assert lib.dilithium_cmd_read(_bytes([SIG_PIECES]), 1) == 0x10
    assert _sym_int(lib, "put_count") == puts_before


def test_device_image_omits_verify():
    elf = os.path.join(DILITHIUM_DIR, "simpleserial-dilithium-CWLITEARM.elf")
    main_c = os.path.join(DILITHIUM_DIR, "main.c")
    if os.path.isfile(elf):
        result = subprocess.run(
            ["arm-none-eabi-nm", elf],
            check=True,
            capture_output=True,
            text=True,
        )
        assert "Dilithium_Verify" not in result.stdout
    else:
        with open(main_c, encoding="utf-8") as handle:
            assert "Dilithium_Verify" not in handle.read()
