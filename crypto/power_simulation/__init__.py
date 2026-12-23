#!/usr/bin/env python3
"""
Cryptographic algorithm power waveform simulation.

Two generations coexist:
- Legacy scalar model: PowerSimulationBase, *PowerSimulation classes
- New waveform model: WaveformPowerSimBase, *WaveformSimulator classes
"""

from .base import PowerSimulationBase, WaveformPowerSimBase
from .aes_power import AESPowerSimulation, AESWaveformSimulator
from .sm4_power import SM4PowerSimulation
from .rsa_power import RSAPowerSimulation
from .ecc_power import ECCPowerSimulation
from .sm2_power import SM2PowerSimulation
from .dilithium_power import DilithiumPowerSimulation
from .pulse_templates import PulseTemplate, ClockConfig
from .factory import PowerSimulationFactory, simulate_algorithm_power

__all__ = [
    # Legacy
    'PowerSimulationBase',
    'AESPowerSimulation',
    'SM4PowerSimulation',
    'RSAPowerSimulation',
    'ECCPowerSimulation',
    'SM2PowerSimulation',
    'DilithiumPowerSimulation',
    # New waveform model
    'WaveformPowerSimBase',
    'AESWaveformSimulator',
    'PulseTemplate',
    'ClockConfig',
    # Factory
    'PowerSimulationFactory',
    'simulate_algorithm_power',
]

__version__ = "3.0.0"
