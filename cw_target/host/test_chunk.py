import ctypes
import os
import subprocess
import tempfile

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
COMMON_DIR = os.path.join(CW_TARGET_ROOT, "common")
CHUNK_C = os.path.join(COMMON_DIR, "chunk.c")


def _load_chunk():
    so_path = os.path.join(tempfile.mkdtemp(prefix="cw-chunk-host-"), "chunk.so")
    subprocess.run(
        ["gcc", "-shared", "-fPIC", "-o", so_path, CHUNK_C],
        check=True,
    )
    lib = ctypes.CDLL(so_path)
    lib.cw_piece_store.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint,
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint8,
    ]
    lib.cw_piece_store.restype = ctypes.c_uint8
    lib.cw_piece_ready.argtypes = [
        ctypes.POINTER(ctypes.c_uint8),
        ctypes.c_uint,
    ]
    lib.cw_piece_ready.restype = ctypes.c_uint
    return lib


_CHUNK = None


def chunk():
    global _CHUNK
    if _CHUNK is None:
        _CHUNK = _load_chunk()
    return _CHUNK


def test_rewriting_index_zero_replaces_bytes():
    dst = (ctypes.c_uint8 * 64)()
    lib = chunk()

    frame1 = (ctypes.c_uint8 * 33)(*[0] + [0x11] * 32)
    assert lib.cw_piece_store(dst, 2, frame1, 33) == 0x00

    frame2 = (ctypes.c_uint8 * 33)(*[0] + [0x22] * 32)
    assert lib.cw_piece_store(dst, 2, frame2, 33) == 0x00

    assert all(b == 0x22 for b in dst[:32])


def test_rejects_a_long_frame():
    dst = (ctypes.c_uint8 * 64)()
    lib = chunk()

    frame = (ctypes.c_uint8 * 49)(*[0] + [0xAA] * 48)
    assert lib.cw_piece_store(dst, 2, frame, 49) == 0x12
    assert all(b == 0 for b in dst)


def test_index_past_end():
    dst = (ctypes.c_uint8 * 256)()
    lib = chunk()

    frame = (ctypes.c_uint8 * 33)(*[8] + [0xBB] * 32)
    assert lib.cw_piece_store(dst, 8, frame, 33) == 0x10
    assert all(b == 0 for b in dst)


def test_piece_ready_when_all_seen():
    lib = chunk()
    seen = (ctypes.c_uint8 * 4)(1, 1, 1, 1)
    assert lib.cw_piece_ready(seen, 4) == 1


def test_piece_ready_when_some_missing():
    lib = chunk()
    seen = (ctypes.c_uint8 * 4)(1, 0, 1, 1)
    assert lib.cw_piece_ready(seen, 4) == 0


def test_piece_ready_empty_pieces():
    lib = chunk()
    seen = (ctypes.c_uint8 * 1)(0)
    assert lib.cw_piece_ready(seen, 0) == 1
