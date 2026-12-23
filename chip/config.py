#!/usr/bin/env python3
"""Unified pipeline configuration.

A single configuration object drives the whole synthetic-trace pipeline:
algorithm, chip model, countermeasures, noise, and output. Loadable from
YAML or JSON so experiments are reproducible and self-documenting.
"""

from dataclasses import dataclass, field, asdict
from typing import Optional, Any, Dict
import json
import os

from .chip_config import ChipConfig, ChipType
from .countermeasures import CountermeasureConfig


@dataclass
class OutputConfig:
    """Where and how the generated dataset is written."""
    path: str = "data/aes_dataset.npz"
    format: str = "npz"


@dataclass
class NoiseConfig:
    """Noise injection strategy."""
    model: str = "gaussian"        # "gaussian" | "realistic"
    gaussian_std: float = 0.5      # used only when model == "gaussian"
    seed: Optional[int] = None     # independent noise RNG seed


@dataclass
class PipelineConfig:
    """Top-level configuration for one trace-generation run."""
    algorithm: str = "aes"
    seed: Optional[int] = None
    num_traces: int = 500
    output: OutputConfig = field(default_factory=OutputConfig)
    chip: ChipConfig = field(default_factory=ChipConfig)
    countermeasures: CountermeasureConfig = field(
        default_factory=CountermeasureConfig
    )
    noise: NoiseConfig = field(default_factory=NoiseConfig)

    @classmethod
    def from_dict(cls, d: Dict[str, Any]) -> "PipelineConfig":
        """Build a PipelineConfig from a (possibly nested) plain dict."""
        d = dict(d)
        return cls(
            algorithm=d.get("algorithm", "aes"),
            seed=d.get("seed"),
            num_traces=d.get("num_traces", 500),
            output=OutputConfig(**d.get("output", {})),
            chip=_coerce_chip_config(d.get("chip", {})),
            countermeasures=CountermeasureConfig(
                **d.get("countermeasures", {})
            ),
            noise=NoiseConfig(**d.get("noise", {})),
        )

    def to_dict(self) -> Dict[str, Any]:
        """Export to a plain (JSON-serializable) dict for metadata."""
        d = asdict(self)
        d["chip"]["chip_type"] = self.chip.chip_type.value
        return d


def _coerce_chip_config(d: Dict[str, Any]) -> ChipConfig:
    """Build a ChipConfig, converting string enums to ChipType instances."""
    d = dict(d)
    if isinstance(d.get("chip_type"), str):
        d["chip_type"] = ChipType(d["chip_type"])
    return ChipConfig(**d)


def load_pipeline_config(path: str) -> PipelineConfig:
    """Load a PipelineConfig from a YAML or JSON file."""
    if not os.path.exists(path):
        raise FileNotFoundError(f"Config file not found: {path}")

    with open(path, "r", encoding="utf-8") as f:
        if path.endswith((".yaml", ".yml")):
            import yaml
            data = yaml.safe_load(f)
        else:
            data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError(f"Config must be a mapping, got {type(data).__name__}")

    return PipelineConfig.from_dict(data)
