#!/usr/bin/env python3
"""Smoke-test / capture a CW-Lite crypto target (flash + run).

用法: cw_smoke.py <algo> smoke     # 刷写 + keygen 冒烟验证
      cw_smoke.py <algo> capture   # 刷写 + keygen + 触发采集一条轨迹

只覆盖有 SimpleSerial 协议的 PQC 算法 (dilithium/kyber/hqc/sphincs)。
"""
import os
import sys
import time

import numpy as np
import chipwhisperer as cw

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 逐算法配置: seed 长度 / 采集前的 setup 命令(或 None) / 采集命令(触发)
PQC = {
    "dilithium": dict(seed=32, setup=None,       cap=("p", 16)),
    "kyber":     dict(seed=32, setup=("p", 32),  cap=("d", 1)),
    "hqc":       dict(seed=32, setup=("p", 32),  cap=("d", 1)),
    "sphincs":   dict(seed=48, setup=("p", 32),  cap=("d", 1)),
}


def flash(scope, algo):
    fw = os.path.join(ROOT, "cw_target", algo, f"simpleserial-{algo}-CWLITEARM.hex")
    if not os.path.exists(fw):
        raise SystemExit(f"固件未编译: {fw} (先运行 ops build {algo})")
    print(f"[flash] {algo}", flush=True)
    cw.program_target(scope, cw.programmers.STM32FProgrammer, fw)
    print("FLASH OK", flush=True)


def keygen(target, algo):
    seed = bytes(range(1, PQC[algo]["seed"] + 1))
    t0 = time.time()
    target.simpleserial_write("k", seed)
    ack = target.simpleserial_wait_ack(timeout=300000)
    print(f"[keygen] {algo}: ack={ack} ({time.time() - t0:.1f}s)", flush=True)
    return ack == 0


def do_smoke(algo, scope, target):
    ok = keygen(target, algo)
    print("SMOKE " + ("OK" if ok else "FAIL"), flush=True)
    return ok


def do_capture(algo, scope, target):
    cfg = PQC[algo]
    if not keygen(target, algo):
        return False
    if cfg["setup"]:
        c, n = cfg["setup"]
        msg = bytes(range(0x40, 0x40 + n))
        target.simpleserial_write(c, msg)
        target.simpleserial_wait_ack(timeout=300000)
    c, n = cfg["cap"]
    scope.adc.samples = 24400
    scope.adc.timeout = 10
    scope.arm()
    target.simpleserial_write(c, bytes([0]) * n)
    ret = scope.capture()  # True=超时, False=成功(触发抓到)
    tr = np.asarray(scope.get_last_trace(), dtype=np.int16)
    out = os.path.join(ROOT, "data", f"{algo}_trace.npy")
    os.makedirs(os.path.dirname(out), exist_ok=True)
    np.save(out, tr)
    print(f"[capture] {algo}: ret={ret} samples={len(tr)} "
          f"mean={tr.mean():.1f} std={tr.std():.1f} -> {out}", flush=True)
    return ret is False  # False = 采集成功


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in PQC or sys.argv[2] not in ("smoke", "capture"):
        print(__doc__, file=sys.stderr)
        sys.exit(2)
    algo, mode = sys.argv[1], sys.argv[2]

    scope = cw.scope()
    scope.default_setup()
    flash(scope, algo)
    target = cw.target(scope)

    ok = do_smoke(algo, scope, target) if mode == "smoke" else do_capture(algo, scope, target)
    scope.dis()
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
