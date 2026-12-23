import os

CW_TARGET_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def test_linker_script_memory_and_stack():
    linker_path = os.path.join(CW_TARGET_ROOT, "platform", "LinkerScript.ld")
    with open(linker_path, "r") as f:
        content = f.read()
    assert "LENGTH = 64K" in content
    assert "LENGTH = 384K" in content
    assert "_estack = 0x20010000" in content


def test_power_hook_is_empty_inline():
    hook_path = os.path.join(CW_TARGET_ROOT, "platform", "power_hook.h")
    with open(hook_path, "r") as f:
        content = f.read()
    # power_emit_sbox must be the one-argument form used by firmware callers.
    assert "void power_emit_sbox(uint8_t sbox_out)" in content
    for name in (
        "power_session_active",
        "power_session_begin",
        "power_set_budget",
        "power_op_begin",
        "power_emit_weight",
        "power_emit_idle",
        "power_finish",
    ):
        assert name in content


def test_power_config_contents():
    config_path = os.path.join(CW_TARGET_ROOT, "platform", "power_config.h")
    with open(config_path, "r") as f:
        content = f.read()
    assert "POWER_TPL_MIX" in content
    assert "POWER_SAMPLES_PER_CYCLE" in content
    assert "POWER_AES_ROUNDS" not in content
