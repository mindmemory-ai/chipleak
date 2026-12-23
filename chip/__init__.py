#!/usr/bin/env python3
"""Virtual chip simulation package.

Exposes the chip model, noise model, countermeasures, and the unified
trace-generation pipeline.
"""

from .chip_config import ChipConfig, ChipType, AlgorithmType, ProcessNode, CryptoChip
from .countermeasures import CountermeasureConfig
from .config import (
    PipelineConfig, OutputConfig, NoiseConfig, load_pipeline_config,
)
from .pipeline import TraceGenerationPipeline, run_pipeline
from .trace_generator import GenerationConfig, generate_aes_dataset

__all__ = [
    "ChipConfig",
    "ChipType",
    "AlgorithmType",
    "ProcessNode",
    "CryptoChip",
    "CountermeasureConfig",
    "PipelineConfig",
    "OutputConfig",
    "NoiseConfig",
    "load_pipeline_config",
    "TraceGenerationPipeline",
    "run_pipeline",
    "GenerationConfig",
    "generate_aes_dataset",
]
