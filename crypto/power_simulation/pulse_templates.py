#!/usr/bin/env python3
"""
Pulse template generators for operation-level power waveform simulation.

Each cryptographic operation (S-box lookup, MixColumn, modular multiply, etc.)
produces a power pulse with configurable rise/steady/fall phases. The pulse
amplitude is modulated by the Hamming weight of the intermediate value to
create data-dependent leakage.
"""

import numpy as np
from dataclasses import dataclass
from typing import Optional


@dataclass
class PulseTemplate:
    """A single power pulse with rise/steady/fall phases.

    Attributes:
        rise_time: Samples from baseline to peak.
        steady_time: Samples held at peak.
        fall_time: Samples from peak back to baseline.
        peak_power: Normalized peak amplitude (mW). Actual amplitude is
                    peak_power * hamming_weight(data).
    """
    rise_time: int = 3
    steady_time: int = 4
    fall_time: int = 3
    peak_power: float = 1.0

    @property
    def total_samples(self) -> int:
        return self.rise_time + self.steady_time + self.fall_time


@dataclass
class ClockConfig:
    """Clock-driven sampling parameters for realistic timing.

    Maps chip clock cycles to oscilloscope sample points.

    Attributes:
        clock_freq_hz: Chip clock frequency (e.g., 72e6 for STM32F4).
        sample_rate_hz: Virtual oscilloscope sample rate.
    """
    clock_freq_hz: float = 72e6
    sample_rate_hz: float = 1e9

    @property
    def samples_per_cycle(self) -> int:
        return max(1, int(self.sample_rate_hz / self.clock_freq_hz))

    @property
    def cycle_period_ns(self) -> float:
        return 1e9 / self.clock_freq_hz


def generate_pulse(template: PulseTemplate, amplitude: float) -> np.ndarray:
    """Generate a single power pulse waveform.

    The pulse shape is piecewise linear: ramp up, hold steady, ramp down.

    Args:
        template: Pulse shape parameters.
        amplitude: Amplitude multiplier (typically HW of intermediate value).

    Returns:
        1D numpy array of sample values.
    """
    peak = template.peak_power * amplitude
    rise = np.linspace(0, peak, template.rise_time)
    steady = np.full(template.steady_time, peak)
    fall = np.linspace(peak, 0, template.fall_time)
    return np.concatenate([rise, steady, fall])


def generate_clocked_pulse(template: PulseTemplate, amplitude: float,
                           clock: ClockConfig) -> np.ndarray:
    """Generate a pulse padded to a full clock cycle boundary.

    If the pulse duration is shorter than one clock cycle (as sampled
    by the oscilloscope), pad with zeros so each operation occupies
    exactly one clock cycle worth of samples.

    Args:
        template: Pulse shape parameters.
        amplitude: Amplitude multiplier.
        clock: Clock configuration.

    Returns:
        1D numpy array of sample values, length = clock.samples_per_cycle.
    """
    pulse = generate_pulse(template, amplitude)
    if len(pulse) < clock.samples_per_cycle:
        pad = clock.samples_per_cycle - len(pulse)
        pulse = np.concatenate([pulse, np.zeros(pad)])
    elif len(pulse) > clock.samples_per_cycle:
        pulse = pulse[:clock.samples_per_cycle]
    return pulse


def idle_level(duration_samples: int) -> np.ndarray:
    """Generate a baseline (idle) period of zero power deviation.

    Args:
        duration_samples: Number of samples to generate.

    Returns:
        1D numpy array of zeros.
    """
    return np.zeros(duration_samples)


def add_gaussian_noise(waveform: np.ndarray, stddev: float,
                       seed: Optional[int] = None) -> np.ndarray:
    """Add Gaussian white noise to a waveform.

    Args:
        waveform: Clean power waveform.
        stddev: Noise standard deviation.
        seed: Optional RNG seed for reproducibility.

    Returns:
        Waveform with added noise.
    """
    rng = np.random.RandomState(seed)
    noise = rng.normal(0, stddev, len(waveform))
    return waveform + noise
