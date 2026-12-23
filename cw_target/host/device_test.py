"""Program one cw_target image, run its known-answer command, and save the power trace.

The trace comes from the ChipWhisperer ADC while the firmware holds the trigger
around one cryptographic call. This script opens the board. It is not part of
the host pytest suite.
"""

import sys
import time
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
HOST = Path(__file__).resolve().parent
sys.path.insert(0, str(HOST))

from test_aes import NIST_CT, NIST_KEY, NIST_PT
from test_dilithium import expected_device_signature as dilithium_signature
from test_ecc import HASH as ECC_HASH
from test_ecc import PRIV as ECC_PRIV
from test_ecc import expected_device_signature as ecc_signature
from test_rsa import _RSA_E, _RSA_KEY, _RSA_MESSAGE, _RSA_P, _RSA_Q
from test_sm2 import GMT_PRIVATE, GMT_X, GMT_Y, TEST_HASH
from test_sm2 import expected_device_signature as sm2_signature
from test_sm4 import GB_CT, GB_KEY, GB_PT

TRACE_DIR = ROOT / "traces"
SAMPLES = 5000


def _register_chip():
    from chipwhisperer.hardware.naeusb.programmer_stm32fserial import supported_stm32f

    class STM32F303xD:
        signature = 0x446
        name = "STM32F302xD/F303xD"

    if not any(getattr(item, "signature", None) == 0x446 for item in supported_stm32f):
        supported_stm32f.append(STM32F303xD())


def _frames(blob, pieces):
    if len(blob) != pieces * 32:
        raise ValueError(len(blob))
    return [bytes([index]) + blob[index * 32:(index + 1) * 32] for index in range(pieces)]


def _status(target, timeout):
    packet = target.simpleserial_read("z", 1, timeout=timeout, ack=False)
    if packet is None or len(packet) != 1:
        raise RuntimeError("没有收到状态字节")
    return packet[0]


def _reply(target, code, length, timeout):
    packet = target.simpleserial_read(code, length, timeout=timeout, ack=False)
    if packet is None or len(packet) != length:
        raise RuntimeError("没有收到完整返回")
    if _status(target, 5000) != 0x00:
        raise RuntimeError("返回状态不是 0x00")
    return bytes(packet)


def _frame(packet, label):
    if packet is None:
        raise RuntimeError(f"{label}帧缺失")
    return bytes(packet)


def _capture(scope, target, command, payload):
    target.flush()
    scope.arm()
    target.simpleserial_write(command, bytearray(payload))
    if scope.capture():
        raise RuntimeError("触发没有到来，ADC 超时")
    trace = np.array(scope.get_last_trace(), dtype=np.float64)
    if trace.size < 1000 or float(np.std(trace)) == 0.0:
        raise RuntimeError("轨迹为空或没有变化")
    return trace


def _program(scope, hex_path):
    import chipwhisperer as cw

    cw.program_target(scope, cw.programmers.STM32FProgrammer, str(hex_path))
    time.sleep(0.25)


def _open():
    import chipwhisperer as cw

    _register_chip()
    scope = cw.scope()
    target = cw.target(scope)
    scope.default_setup()
    scope.adc.samples = SAMPLES
    target.baud = 38400
    return scope, target


def _save(name, trace):
    TRACE_DIR.mkdir(parents=True, exist_ok=True)
    path = TRACE_DIR / f"{name}.npy"
    np.save(path, trace)
    print(f"{name}: 轨迹 {trace.size} 点，标准差 {float(np.std(trace)):.2f}，已写入 {path}")


def _run_block(scope, target, name, key, block, expected):
    _program(scope, ROOT / name / f"simpleserial-{name}-CWLITEARM.hex")
    target.flush()
    target.simpleserial_write("k", bytearray(key))
    if _status(target, 5000) != 0x00:
        raise RuntimeError(f"{name} 装入密钥失败")
    trace = _capture(scope, target, "p", block)
    reply = target.simpleserial_read("r", 16, timeout=5000)
    if bytes(reply) != expected:
        raise RuntimeError(f"{name} 密文不符: {bytes(reply).hex()}")
    _save(name, trace)


def run_aes(scope, target):
    _run_block(scope, target, "aes", NIST_KEY, NIST_PT, NIST_CT)


def run_sm4(scope, target):
    _run_block(scope, target, "sm4", GB_KEY, GB_PT, GB_CT)


def run_rsa(scope, target):
    modulus = _RSA_P * _RSA_Q
    message = int.from_bytes(_RSA_MESSAGE, "big")
    ciphertext = pow(message, _RSA_E, modulus).to_bytes(128, "big")
    _program(scope, ROOT / "rsa" / "simpleserial-rsa-CWLITEARM.hex")
    target.flush()
    for frame in _frames(_RSA_KEY, 8):
        target.simpleserial_write("k", bytearray(frame))
        if _status(target, 5000) != 0x00:
            raise RuntimeError("RSA 密钥分片失败")
    frames = _frames(ciphertext, 4)
    for frame in frames[:-1]:
        target.simpleserial_write("p", bytearray(frame))
        if _status(target, 5000) != 0x11:
            raise RuntimeError("RSA 明文未齐时应返回 0x11")
    print("RSA 解密已触发，等待设备算完 1024 位模幂", flush=True)
    trace = _capture(scope, target, "p", frames[-1])
    if _status(target, 1200000) != 0x00:
        raise RuntimeError("RSA 解密状态不是 0x00")
    plain = bytearray()
    for index in range(4):
        target.simpleserial_write("o", bytearray([index]))
        plain.extend(_reply(target, "r", 32, 5000))
    if bytes(plain) != _RSA_MESSAGE:
        raise RuntimeError("RSA 解密结果与明文不符")
    _save("rsa", trace)


def run_ecc(scope, target):
    expected = ecc_signature()
    _program(scope, ROOT / "ecc" / "simpleserial-ecc-CWLITEARM.hex")
    target.flush()
    target.simpleserial_write("k", bytearray(ECC_PRIV))
    if _status(target, 5000) != 0x00:
        raise RuntimeError("ECC 装入密钥失败")
    print("P-256 签名已触发，等待设备算完标量乘", flush=True)
    trace = _capture(scope, target, "p", ECC_HASH)
    signature = _reply(target, "r", 64, 5400000)
    if signature != expected:
        raise RuntimeError("ECC 签名与主机结果不符")
    _save("ecc", trace)


def run_sm2(scope, target):
    expected = sm2_signature()
    _program(scope, ROOT / "sm2" / "simpleserial-sm2-CWLITEARM.hex")
    target.flush()
    target.simpleserial_write("k", bytearray(GMT_PRIVATE))
    if _status(target, 5000) != 0x00:
        raise RuntimeError("SM2 装入密钥失败")
    print("SM2 公钥已触发，等待设备算完标量乘", flush=True)
    target.flush()
    scope.arm()
    target.simpleserial_write("g", bytearray())
    if scope.capture():
        raise RuntimeError("SM2 公钥命令没有触发")
    trace = np.array(scope.get_last_trace(), dtype=np.float64)
    x_coord = _frame(
        target.simpleserial_read("x", 32, timeout=5400000, ack=False),
        "SM2 公钥",
    )
    y_coord = _frame(
        target.simpleserial_read("y", 32, timeout=5000, ack=False),
        "SM2 公钥",
    )
    if _status(target, 5000) != 0x00:
        raise RuntimeError("SM2 公钥状态不是 0x00")
    if x_coord != GMT_X or y_coord != GMT_Y:
        raise RuntimeError("SM2 公钥与 GM/T 示例不符")
    if trace.size < 1000 or float(np.std(trace)) == 0.0:
        raise RuntimeError("SM2 轨迹为空")
    _save("sm2", trace)
    sign_trace = _capture(scope, target, "p", TEST_HASH)
    signature = _reply(target, "r", 64, 5400000)
    if signature != expected:
        raise RuntimeError("SM2 签名与主机结果不符")
    _save("sm2-sign", sign_trace)


def run_dilithium(scope, target):
    seed = bytes([0x03]) * 32
    message = bytes([0x11]) * 16
    expected = dilithium_signature(seed, message)
    _program(scope, ROOT / "dilithium" / "simpleserial-dilithium-CWLITEARM.hex")
    target.flush()
    target.simpleserial_write("k", bytearray(seed))
    if _status(target, 120000) != 0x00:
        raise RuntimeError("Dilithium 装入密钥失败")
    print("Dilithium 签名已触发，等待设备算完", flush=True)
    trace = _capture(scope, target, "p", message)
    if _status(target, 1800000) != 0x00:
        raise RuntimeError("Dilithium 签名状态不是 0x00")
    signature = bytearray()
    for index in range(73):
        target.simpleserial_write("o", bytearray([index]))
        signature.extend(_reply(target, "r", 32, 5000))
    if bytes(signature) != expected:
        raise RuntimeError("Dilithium 签名与主机结果不符")
    _save("dilithium", trace)


RUNNERS = {
    "aes": run_aes,
    "sm4": run_sm4,
    "rsa": run_rsa,
    "ecc": run_ecc,
    "sm2": run_sm2,
    "dilithium": run_dilithium,
}


def main(names):
    scope, target = _open()
    failed = []
    try:
        for name in names:
            print(f"=== {name} ===", flush=True)
            started = time.time()
            try:
                RUNNERS[name](scope, target)
                print(f"{name}: 通过，用时 {time.time() - started:.1f} 秒", flush=True)
            except Exception as exc:
                failed.append(name)
                print(f"{name}: 失败，{exc}", flush=True)
    finally:
        target.dis()
        scope.dis()
    if failed:
        raise SystemExit(f"未通过: {', '.join(failed)}")


if __name__ == "__main__":
    chosen = sys.argv[1:] or list(RUNNERS)
    unknown = [name for name in chosen if name not in RUNNERS]
    if unknown:
        raise SystemExit(f"未知目标: {unknown}")
    main(chosen)
