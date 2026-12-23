#!/usr/bin/env python3
"""End-to-end validation of the unified trace-generation pipeline.

Runs the pipeline under several countermeasure/noise scenarios and confirms
first-order CPA recovers the key on clean traces and fails on masked/shuffled
traces — proving the chip/noise/countermeasure chain is actually wired in.
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import numpy as np

from chip import load_pipeline_config, run_pipeline
from chip.config import PipelineConfig, NoiseConfig
from chip.countermeasures import CountermeasureConfig
from crypto.power_simulation.aes_power import _AES_SBOX


def cpa_recover_byte(traces, pt_byte, key_byte, sbox, byte_idx=0):
    """Recover one key byte via first-order CPA. Returns (guessed, corr)."""
    T = traces - traces.mean(axis=0, keepdims=True)
    t_norm = np.sqrt((T ** 2).sum(axis=0))
    t_norm[t_norm == 0] = 1.0

    best_corr, best_k = -1.0, None
    for k in range(256):
        p = np.array([bin(sbox[b ^ k]).count("1")
                      for b in pt_byte], dtype=float)
        p -= p.mean()
        p_norm = np.sqrt((p ** 2).sum())
        if p_norm == 0:
            continue
        corr = (p @ T) / (p_norm * t_norm)
        c = float(np.max(np.abs(corr)))
        if c > best_corr:
            best_corr, best_k = c, k
    return best_k, best_corr


def run_scenario(label, config):
    data = run_pipeline(config)
    key = data["key"]
    traces = data["traces"]
    plaintexts = data["plaintexts"]
    recovered = [
        cpa_recover_byte(traces, plaintexts[:, i], key[i], _AES_SBOX)[0]
        for i in range(1)
    ]
    guessed, corr = cpa_recover_byte(
        traces, plaintexts[:, 0], key[0], _AES_SBOX
    )
    recovered = guessed == key[0] and corr > 0.8
    verdict = "RECOVERED" if recovered else "DEFEATED"
    print(f"[{label}] key[0]=0x{key[0]:02x} "
          f"guessed=0x{guessed:02x} corr={corr:.4f} -> {verdict}")
    return recovered, corr


def main():
    base = load_pipeline_config("schemes/aes_pipeline.yaml")
    failed = 0

    # 1. Clean traces -> CPA must recover the key.
    recovered, _corr = run_scenario("clean", base)
    if not recovered:
        failed += 1

    # 2. First-order Boolean masking -> CPA must fail.
    masked = PipelineConfig.from_dict(base.to_dict())
    masked.countermeasures = CountermeasureConfig(
        masking_enabled=True, masking_order=1
    )
    recovered, _corr = run_scenario("masked-d1", masked)
    if recovered:
        failed += 1

    # 3. Shuffling -> temporal desync defeats CPA.
    shuffled = PipelineConfig.from_dict(base.to_dict())
    shuffled.countermeasures = CountermeasureConfig(shuffling_enabled=True)
    recovered, _corr = run_scenario("shuffled", shuffled)
    if recovered:
        failed += 1

    # 4. WDDL hiding -> constant total power defeats CPA.
    hidden = PipelineConfig.from_dict(base.to_dict())
    hidden.countermeasures = CountermeasureConfig(hiding_enabled=True)
    recovered, _corr = run_scenario("hidden-wddl", hidden)
    if recovered:
        failed += 1

    # 5. Realistic noise model path (must at least run end-to-end).
    realistic = PipelineConfig.from_dict(base.to_dict())
    realistic.noise = NoiseConfig(model="realistic")
    data = run_pipeline(realistic)
    print(f"[realistic-noise] traces={data['traces'].shape} "
          f"mean={data['traces'].mean():.2f} "
          f"std={data['traces'].std():.2f}")

    print("\nPipeline validation complete.")
    if failed:
        print(f"{failed} scenario(s) did not match the expected CPA result")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
