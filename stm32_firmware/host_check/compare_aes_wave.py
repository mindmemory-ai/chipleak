#!/usr/bin/env python3
"""Compare a firmware AES trace with AESWaveformSimulator plus 50 mW."""

import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from crypto.power_simulation.aes_power import AESWaveformSimulator


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: compare_aes_wave.py samples.bin")
        return 1
    key = bytes(range(16))
    pt = bytes([
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF,
    ])
    wave = AESWaveformSimulator().simulate_encryption_waveform(pt, key)
    ref = np.rint((wave + 50.0) * 10.0).astype(np.int32)
    got = np.fromfile(sys.argv[1], dtype="<i2").astype(np.int32)
    if got.shape != ref.shape:
        print(f"length firmware={got.size} python={ref.size}")
        return 1
    delta = int(np.max(np.abs(got - ref)))
    if delta > 1:
        idx = int(np.argmax(np.abs(got - ref)))
        print(f"max diff {delta} at {idx}: firmware={got[idx]} python={ref[idx]}")
        return 1
    print(f"PASS aes waveform align samples={got.size} max_diff={delta}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
