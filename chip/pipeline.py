#!/usr/bin/env python3
"""Unified synthetic trace generation pipeline.

Orchestrates the full chain: chip model -> algorithm waveform simulation ->
countermeasure application -> noise injection -> dataset assembly/export.

This is the single entry point that ties together the previously decoupled
chip/ modules (chip_config, countermeasures, noise_model) with the
operation-level power waveform simulator.
"""

import numpy as np
from typing import Dict, Any, Optional
from dataclasses import asdict

from .config import PipelineConfig
from crypto.power_simulation.aes_power import AESWaveformSimulator


class TraceGenerationPipeline:
    """Generate synthetic side-channel traces from a unified PipelineConfig.

    Supports one algorithm (AES) for now; the framework is structured so
    additional algorithms can be added by extending ``_build_simulator``.
    """

    def __init__(self, config: PipelineConfig):
        self.config = config
        self._validate()

    def _validate(self) -> None:
        if self.config.algorithm != "aes":
            raise NotImplementedError(
                f"Unsupported algorithm '{self.config.algorithm}'. "
                "Currently only 'aes' is wired into the pipeline."
            )
        if self.config.num_traces <= 0:
            raise ValueError("num_traces must be positive")
        if self.config.noise.model not in ("gaussian", "realistic"):
            raise ValueError(
                f"Unknown noise model '{self.config.noise.model}'. "
                "Use 'gaussian' or 'realistic'."
            )

    # -- component builders -------------------------------------------------

    def _build_simulator(self) -> AESWaveformSimulator:
        from crypto.power_simulation.pulse_templates import ClockConfig

        clock_hz = float(self.config.chip.clock_frequency)
        return AESWaveformSimulator(
            base_power_mw=self.config.chip.base_power_mw,
            clock=ClockConfig(clock_freq_hz=clock_hz, sample_rate_hz=1e9),
        )

    def _build_noise_model(self):
        if self.config.noise.model != "realistic":
            return None
        from .noise_model import RealisticPowerModel
        chip = self.config.chip
        chip_dict = asdict(chip)
        chip_dict["chip_type"] = chip.chip_type.value
        chip_dict["protection_features"] = {
            "masking_enabled": bool(chip.masking_enabled),
            "randomization_enabled": bool(chip.randomization_enabled),
            "clock_gating_enabled": bool(chip.clock_gating_enabled),
            "power_gating_enabled": bool(chip.power_gating_enabled),
            "dvfs_enabled": bool(chip.dvfs_enabled),
        }
        return RealisticPowerModel(chip_dict)

    # -- main entry ---------------------------------------------------------

    def run(self) -> Dict[str, Any]:
        """Generate the full dataset and return it (optionally saving)."""
        cfg = self.config
        cm = cfg.countermeasures
        rng = np.random.RandomState(cfg.seed)

        # Seed the global RNG used by RealisticPowerModel for reproducibility.
        noise_seed = cfg.noise.seed if cfg.noise.seed is not None else cfg.seed
        if noise_seed is not None:
            np.random.seed(noise_seed)

        sim = self._build_simulator()
        noise_model = self._build_noise_model()

        masking_order = cm.masking_order if cm.masking_enabled else 0
        if cfg.chip.masking_enabled and masking_order <= 0:
            masking_order = max(int(cm.masking_order), 1)
        shuffle = bool(cm.shuffling_enabled or cfg.chip.randomization_enabled)
        key = bytes(rng.randint(0, 256, 16, dtype=np.uint8))

        traces: list = []
        plaintexts: list = []
        for _ in range(cfg.num_traces):
            pt = bytes(rng.randint(0, 256, 16, dtype=np.uint8))
            plaintexts.append(pt)

            wave = sim.simulate_encryption_waveform(
                pt, key,
                masking_order=masking_order,
                shuffle=shuffle,
                hiding=cm.hiding_enabled,
                rng=rng,
            )

            # Chip base power offset (DC level from the chip model).
            wave = wave + cfg.chip.base_power_mw

            # Noise injection.
            if noise_model is not None:
                wave, _ = noise_model.add_chip_noise(wave)
            elif cfg.noise.gaussian_std > 0:
                wave = wave + rng.normal(0, cfg.noise.gaussian_std, len(wave))

            traces.append(wave)

        # Pad to uniform length.
        max_len = max(len(t) for t in traces)
        trace_array = np.array([
            np.pad(t, (0, max_len - len(t)), mode="constant")
            for t in traces
        ], dtype=np.float64)

        data = {
            "traces": trace_array,
            "plaintexts": np.array(
                [[b for b in pt] for pt in plaintexts], dtype=np.uint8
            ),
            "key": np.array([b for b in key], dtype=np.uint8),
            "config": cfg.to_dict(),
        }

        if cfg.output.path:
            self._save(data, cfg.output.path)

        return data

    def _save(self, data: Dict[str, Any], path: str) -> None:
        import os
        d = os.path.dirname(path)
        if d:
            os.makedirs(d, exist_ok=True)
        if self.config.output.format == "npz":
            import json
            stored = {key: value for key, value in data.items() if key != "config"}
            if "config" in data:
                stored["config_json"] = json.dumps(data["config"])
            np.savez_compressed(path, **stored)
        else:
            raise ValueError(
                f"Unsupported output format '{self.config.output.format}'"
            )


def run_pipeline(config: PipelineConfig) -> Dict[str, Any]:
    """Convenience wrapper: run a single pipeline with a given config."""
    return TraceGenerationPipeline(config).run()
