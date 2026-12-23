#!/usr/bin/env python3
"""
Countermeasure simulation for cryptographic chip side-channel evaluation.

Implements three standard countermeasure families:
1. Boolean masking — randomizes intermediate values so first-order CPA fails
2. Operation shuffling — randomizes operation order to break temporal alignment
3. WDDL-style hiding — complementary power draw flattens total consumption
"""

import numpy as np
from dataclasses import dataclass, field
from typing import Optional, Tuple, List


@dataclass
class CountermeasureConfig:
    """Configuration for all countermeasures on a chip.

    Attributes:
        masking_enabled: Apply Boolean masking.
        masking_order: d-th order masking (1 = first-order).
        shuffling_enabled: Randomize operation order within rounds.
        hiding_enabled: WDDL-style complementary power draw.
    """
    masking_enabled: bool = False
    masking_order: int = 1
    shuffling_enabled: bool = False
    hiding_enabled: bool = False


def apply_boolean_mask(value: int, order: int = 1,
                       seed: Optional[int] = None) -> Tuple[int, List[int]]:
    """Apply d-th order Boolean masking.

    For order d: masked = value XOR m1 XOR m2 XOR ... XOR md
    where m1..md are independent uniform random bytes.

    The masked value has zero first-order correlation with the original
    value — CPA using HW(masked) as leakage model will fail.

    Args:
        value: Original intermediate value (0-255).
        order: Masking order (1 = first-order, default).
        seed: Optional RNG seed.

    Returns:
        Tuple of (masked_value, [mask1, mask2, ...]).
    """
    rng = np.random.RandomState(seed)
    masks = [rng.randint(0, 256) for _ in range(order)]
    masked = value
    for m in masks:
        masked ^= m
    return masked, masks


def apply_hiding(value: int, max_hw: int = 8) -> Tuple[float, float]:
    """Apply WDDL-style hiding.

    Computes complementary power draw so that total consumption is
    constant regardless of the data value:
        P_main = HW(value) * P_unit
        P_comp = (max_hw - HW(value)) * P_unit
        P_total = P_main + P_comp = max_hw * P_unit (constant)

    This eliminates first-order data-dependent power variation.

    Args:
        value: Intermediate value (0-255).
        max_hw: Maximum possible Hamming weight (8 for 8-bit values).

    Returns:
        Tuple of (main_power, complementary_power).
    """
    hw = bin(value & 0xFF).count('1')
    main_power = float(hw)
    comp_power = float(max_hw - hw)
    return main_power, comp_power


def shuffle_operation_order(num_ops: int,
                            seed: Optional[int] = None) -> List[int]:
    """Generate a randomized operation order.

    Used to reorder independent operations (like the 16 S-box lookups
    per AES round) so that CPA cannot align traces by byte position.

    Args:
        num_ops: Number of operations to shuffle.
        seed: Optional RNG seed.

    Returns:
        List of indices in randomized order.
    """
    rng = np.random.RandomState(seed)
    order = list(range(num_ops))
    rng.shuffle(order)
    return order
