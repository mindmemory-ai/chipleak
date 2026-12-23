"""Leakage of the firmware power collector.

RSA, ECC and SM2 traces are square-and-multiply or binary scalar
multiplication. Each operation is one 13-sample pulse. The key bit decides
whether the multiply or point-add pulse is present. Dilithium emits the
Hamming weight of a coefficient's low byte.
"""

from typing import List, Optional, Sequence

import numpy as np

SLOT = 13
MUL = 25
SQR = 20
MOD = 15
ADD = 25
DBL = 20
POLY = 15


def synthesize_pulse(peak: int, weight: int) -> np.ndarray:
    """One firmware pulse, same shape as power_emit_weight."""
    amp = int(peak) * int(weight) * 10
    rise = [0, amp // 2, amp]
    steady = [amp] * 4
    fall = [amp, amp // 2, 0]
    pad = [0] * (SLOT - 10)
    return np.asarray(rise + steady + fall + pad, dtype=np.float64)


def _slots(trace: np.ndarray) -> List[np.ndarray]:
    values = np.asarray(trace, dtype=np.float64).ravel()
    count = len(values) // SLOT
    return [values[index * SLOT:(index + 1) * SLOT] for index in range(count)]


def _amplitude(window: np.ndarray) -> float:
    baseline = float(np.median(window[-3:]))
    steady = float(np.max(window[3:7]))
    return steady - baseline


def _peak_of(amplitude: float) -> Optional[int]:
    if amplitude < 40:
        return None
    scored = []
    for peak in (POLY, SQR, MUL):
        weight = amplitude / (peak * 10)
        if -0.35 <= weight <= 8.35:
            scored.append((abs(weight - round(weight)), peak))
    if not scored:
        return None
    scored.sort()
    if scored[0][0] > 0.2:
        return None
    if len(scored) > 1 and scored[1][0] < 0.05:
        return None
    return scored[0][1]


def pulse_peaks(trace: np.ndarray) -> List[Optional[int]]:
    return [_peak_of(_amplitude(window)) for window in _slots(trace)]


def _ratio(left: float, right: float) -> Optional[float]:
    if right < 40:
        return None
    return left / right


def _near(value: Optional[float], target: float) -> bool:
    return value is not None and abs(value - target) / target < 0.12


def rsa_exponent_bits(trace: np.ndarray) -> List[int]:
    """Low bit first, the order modular_exp scans each limb."""
    windows = _slots(trace)
    amplitudes = [_amplitude(window) for window in windows]
    bits = []
    index = 0
    while index + 1 < len(amplitudes):
        pair = _ratio(amplitudes[index], amplitudes[index + 1])
        if index + 3 < len(amplitudes):
            follow = _ratio(amplitudes[index + 2], amplitudes[index + 3])
            if _near(pair, MUL / MOD) and _near(follow, SQR / MOD):
                bits.append(1)
                index += 4
                continue
        if _near(pair, SQR / MOD):
            bits.append(0)
            index += 2
            continue
        break
    if not bits:
        raise ValueError("这条轨迹里没有固件的平方、乘、约简脉冲")
    return bits


def ecc_scalar_bits(trace: np.ndarray, nbits: int = 256) -> List[Optional[int]]:
    """Binary scalar bits, low bit first.

    The first 1-bit adds the point at infinity and emits no add pulse.
    The next 1-bit is the first visible add. Bits before that add stay
    unknown unless only one position is possible. A slot that is not a
    point-add or point-double stays in place and ends the parse, so later
    bits are not moved forward into its position.
    """
    peaks = pulse_peaks(trace)
    if not any(peak in (ADD, DBL) for peak in peaks):
        raise ValueError("这条轨迹里没有固件的点加或点倍脉冲")
    if ADD not in peaks:
        raise ValueError("只有点倍脉冲。第一个 1 比特的位置无法从这条轨迹里分开")
    second = peaks.index(ADD)
    if any(peak not in (DBL, None) for peak in peaks[:second]):
        raise ValueError("点加前面出现了不像点倍的脉冲")
    if second < 1 or second + 1 >= len(peaks) or peaks[second + 1] != DBL:
        raise ValueError("点加没有落在点倍后面，不像固件的二进制标量乘")
    if second == 1:
        bits: List[Optional[int]] = [1, 1]
    else:
        bits = [None] * second + [1]
    index = second + 2
    while len(bits) < nbits and index < len(peaks):
        peak = peaks[index]
        if peak == ADD:
            if index + 1 >= len(peaks) or peaks[index + 1] != DBL:
                break
            bits.append(1)
            index += 2
        elif peak == DBL:
            bits.append(0)
            index += 1
        else:
            break
    return bits[:nbits]


def polynomial_weights(trace: np.ndarray) -> List[int]:
    """One weight per slot, through the last pulse that rises above the baseline.

    A quiet slot between two pulses is weight 0. An amplitude that matches
    two templates stops the read instead of being skipped.
    """
    amplitudes = [_amplitude(window) for window in _slots(trace)]
    last = -1
    for index, amplitude in enumerate(amplitudes):
        if amplitude >= 40:
            last = index
    if last < 0:
        raise ValueError("这条轨迹里没有固件的多项式脉冲")
    weights = []
    for amplitude in amplitudes[:last + 1]:
        if amplitude < 40:
            weights.append(0)
            continue
        weight = int(round(amplitude / (POLY * 10)))
        if not 0 <= weight <= 8 or abs(amplitude - weight * POLY * 10) >= 30:
            raise ValueError("多项式脉冲幅度对不上汉明重量，后面的系数不再顺延")
        weights.append(weight)
    return weights


def lsb_byte_views(bits: Sequence[Optional[int]]) -> List[dict]:
    """Little-endian bytes. A byte with any unknown bit is not a guess."""
    views = []
    total = (len(bits) + 7) // 8
    for byte_index in range(total):
        chunk = []
        for shift in range(8):
            pos = byte_index * 8 + shift
            chunk.append(None if pos >= len(bits) else bits[pos])
        if all(bit is None for bit in chunk):
            continue
        if any(bit is None for bit in chunk):
            known = [f"bit{shift}={int(bit)}" for shift, bit in enumerate(chunk) if bit is not None]
            views.append({
                "byte": byte_index,
                "guess": None,
                "partial": True,
                "note": "、".join(known),
            })
            continue
        value = 0
        for shift, bit in enumerate(chunk):
            if bit:
                value |= 1 << shift
        views.append({"byte": byte_index, "guess": value, "partial": False, "note": ""})
    return views


def bits_to_bytes(bits: Sequence[Optional[int]]) -> List[Optional[int]]:
    """Limbs are 32 bits, low limb first. Each limb is stored big-endian."""
    known = [0 if bit is None else int(bit) for bit in bits]
    total = ((len(bits) + 31) // 32) * 32
    padded = known + [0] * (total - len(known))
    mask = [bit is not None for bit in bits] + [False] * (total - len(bits))
    out: List[Optional[int]] = []
    limbs = total // 32
    for limb in range(limbs):
        word = 0
        limb_known = True
        for shift in range(32):
            pos = limb * 32 + shift
            if not mask[pos]:
                limb_known = False
            elif padded[pos]:
                word |= 1 << shift
        raw = word.to_bytes(4, "big")
        for offset in range(4):
            bit_start = limb * 32 + (3 - offset) * 8
            if all(mask[bit_start + step] for step in range(8)):
                out.append(raw[offset])
            else:
                out.append(None)
        if not limb_known and all(item is None for item in out[-4:]):
            continue
    # Low limb was produced first. Big-endian integer has that limb at the end.
    grouped = []
    for limb in range(limbs):
        grouped.append(out[limb * 4:(limb + 1) * 4])
    ordered: List[Optional[int]] = []
    for limb in range(limbs - 1, -1, -1):
        ordered.extend(grouped[limb])
    while ordered and ordered[0] is None:
        ordered.pop(0)
    return ordered


def lsb_bytes(values: Sequence[Optional[int]]) -> List[Optional[int]]:
    return list(reversed(list(values)))
