#!/usr/bin/env python3
"""End-to-end validation: generate synthetic traces → CPA attack → verify key recovery."""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import numpy as np
from crypto.power_simulation.aes_power import AESWaveformSimulator, _AES_SBOX


def run_cpa_attack(traces, plaintexts, key, max_samples=500):
    """Run CPA on each key byte and report recovery rate."""
    n_bytes = len(key)
    recovered = 0
    n_samples = min(max_samples, traces.shape[1])

    for byte_idx in range(n_bytes):
        correct = key[byte_idx]
        cors = np.zeros(256)
        for k in range(256):
            hw_pred = np.array([
                bin(_AES_SBOX[pt[byte_idx] ^ k]).count('1')
                for pt in plaintexts
            ])
            cors[k] = np.max(np.abs([
                np.corrcoef(hw_pred, traces[:, i])[0, 1]
                for i in range(n_samples)
            ]))
        best = np.argmax(cors)
        if best == correct:
            recovered += 1
        else:
            ranked = np.argsort(cors)[::-1]
            rank = np.where(ranked == correct)[0][0] + 1
            print(f"  byte {byte_idx:2d}: guessed 0x{best:02x}, "
                  f"correct 0x{correct:02x} (rank #{rank})")

    return recovered


def main():
    # AES-128 test vector from NIST FIPS 197
    key = bytes([0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c])

    sim = AESWaveformSimulator()
    n_traces = 200
    rng = np.random.RandomState(42)

    pts = np.array([rng.randint(0, 256, 16, dtype=np.uint8)
                    for _ in range(n_traces)])
    traces = sim.simulate_dataset(pts, key, noise_std=0.3)

    print(f"Generated {n_traces} traces, {traces.shape[1]} samples each")
    print(f"Running CPA on {n_traces} synthetic AES traces...")
    print()

    recovered = run_cpa_attack(traces, pts, key)

    print(f"\nResult: {recovered}/16 bytes recovered")
    if recovered >= 14:
        print("PASS: CPA successfully recovers key from synthetic traces")
        return 0
    else:
        print(f"FAIL: only {recovered}/16 bytes recovered")
        return 1


if __name__ == "__main__":
    sys.exit(main())
