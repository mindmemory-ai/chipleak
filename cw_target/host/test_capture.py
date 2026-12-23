import pytest

from capture import build_command, plan_dilithium_reads, plan_rsa_key
from device_test import _frame


def test_command_line_is_hex():
    assert build_command("p", bytes.fromhex("0011")) == b"p0011\n"


def test_rejects_non_single_character_opcode():
    with pytest.raises(ValueError):
        build_command("ab", bytes.fromhex("00"))
    with pytest.raises(ValueError):
        build_command("", bytes.fromhex("00"))


def test_rejects_non_ascii_opcode():
    with pytest.raises(ValueError):
        build_command("\u00ff", b"\x00")


def test_accepts_64_byte_payload():
    payload = bytes(range(64))
    assert build_command("p", payload) == b"p" + payload.hex().encode("ascii") + b"\n"


def test_empty_payload_is_opcode_and_newline():
    assert build_command("p", b"") == b"p\n"


def test_rejects_65_byte_payload():
    with pytest.raises(ValueError):
        build_command("p", bytes(65))


def test_rsa_plan_has_eight_frames():
    key = bytes(range(256))
    frames = plan_rsa_key(key)
    assert len(frames) == 8
    for i, frame in enumerate(frames):
        assert len(frame) == 33
        assert frame[0] == i
        assert frame[1:] == key[i * 32 : (i + 1) * 32]


def test_rsa_plan_rejects_wrong_key_length():
    with pytest.raises(ValueError):
        plan_rsa_key(bytes(255))
    with pytest.raises(ValueError):
        plan_rsa_key(bytes(257))


def test_dilithium_plan_has_73_reads():
    frames = plan_dilithium_reads()
    assert len(frames) == 73
    for i, frame in enumerate(frames):
        assert frame == bytes([i])


def test_missing_frame_is_runtime_error():
    with pytest.raises(RuntimeError, match="SM2 公钥帧缺失"):
        _frame(None, "SM2 公钥")
