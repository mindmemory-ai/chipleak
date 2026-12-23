#!/usr/bin/env python3
"""Backward-compatible synthetic trace generator entry point.

``generate_aes_dataset`` delegates to :class:`TraceGenerationPipeline`, which
owns the full chip -> waveform -> countermeasure -> noise chain. The
``GenerationConfig`` dataclass here is kept for callers that predate the
unified pipeline.
"""

from typing import Dict, Any, Optional
from dataclasses import dataclass, asdict

from .config import PipelineConfig, OutputConfig, NoiseConfig
from .pipeline import TraceGenerationPipeline


@dataclass
class GenerationConfig:
    """Legacy configuration for trace dataset generation."""
    algorithm: str = "aes"
    num_traces: int = 500
    noise_std: float = 0.5
    seed: Optional[int] = None
    masking_enabled: bool = False
    masking_order: int = 1
    shuffling_enabled: bool = False
    hiding_enabled: bool = False


def generate_aes_dataset(config: GenerationConfig = None,
                         output_file: Optional[str] = None) -> Dict[str, Any]:
    """Generate a complete dataset of AES-128 power traces.

    Args:
        config: Generation parameters.
        output_file: If provided, save to this .npz path.

    Returns:
        Dict with keys: traces (N,T), plaintexts (N,16), key (16,), config.
    """
    if config is None:
        config = GenerationConfig()

    pipeline_config = PipelineConfig(
        algorithm=config.algorithm,
        seed=config.seed,
        num_traces=config.num_traces,
        output=OutputConfig(path=output_file or ""),
        countermeasures=_countermeasures_from(config),
        noise=NoiseConfig(model="gaussian", gaussian_std=config.noise_std),
    )

    return TraceGenerationPipeline(pipeline_config).run()


def _countermeasures_from(config: GenerationConfig):
    from .countermeasures import CountermeasureConfig
    return CountermeasureConfig(
        masking_enabled=config.masking_enabled,
        masking_order=config.masking_order,
        shuffling_enabled=config.shuffling_enabled,
        hiding_enabled=config.hiding_enabled,
    )
