#!/usr/bin/env python3
"""
AES power waveform simulation.

Generates time-domain power traces for AES-128 encryption by modeling each
operation (SubBytes, MixColumns, AddRoundKey) as a power pulse sequence.
The primary leakage comes from SubBytes S-box lookups — pulse amplitude is
proportional to HW(Sbox(state_byte XOR round_key_byte)).
"""

import numpy as np
from .base import WaveformPowerSimBase
from .pulse_templates import PulseTemplate, ClockConfig

AES_ROUNDS = 10
AES_BLOCK_SIZE = 16

# Standard AES S-box (FIPS 197)
_AES_SBOX = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16
]

# AES round constants
_RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36]


class AESWaveformSimulator(WaveformPowerSimBase):
    """Generate time-domain power waveforms for AES-128 encryption.

    The waveform models the complete encryption: initial AddRoundKey plus
    10 rounds. Each round consists of SubBytes (16 S-box lookups) →
    ShiftRows (data movement, negligible power) → MixColumns (4 column
    operations, skipped in final round) → AddRoundKey (16 XOR operations).

    Leakage model: SubBytes pulse amplitudes = HW(Sbox(state[i] XOR rk[i])).
    This is the standard "S-box output, Hamming weight" leakage model used
    in CPA literature — the correct key hypothesis produces the highest
    Pearson correlation between predicted HW and measured power.
    """

    def __init__(self, base_power_mw: float = 50.0,
                 clock: ClockConfig = None):
        super().__init__(base_power_mw, clock)

        # Operation-specific pulse templates
        self.sbox_pulse = PulseTemplate(
            rise_time=2, steady_time=3, fall_time=2, peak_power=15.0
        )
        self.mixcol_pulse = PulseTemplate(
            rise_time=3, steady_time=5, fall_time=3, peak_power=10.0
        )
        self.addroundkey_pulse = PulseTemplate(
            rise_time=1, steady_time=2, fall_time=1, peak_power=5.0
        )

    def simulate_encryption_waveform(self, plaintext: bytes,
                                     key: bytes,
                                     masking_order: int = 0,
                                     shuffle: bool = False,
                                     hiding: bool = False,
                                     rng=None) -> np.ndarray:
        """Generate AES-128 encryption power waveform.

        Args:
            plaintext: 16-byte plaintext block.
            key: 16-byte AES-128 key.
            masking_order: d-th order Boolean masking (0 = unmasked).
                Leakage becomes HW(Sbox(x) XOR m1 XOR ... XOR md).
            shuffle: Randomize the order of the 16 S-box lookups per round.
            hiding: WDDL-style hiding — emit a complementary pulse so the
                per-operation total power is data-independent.
            rng: numpy RandomState (or module) for countermeasure randomness.

        Returns:
            1D numpy array of power sample values.
        """
        if rng is None:
            rng = np.random
        waveform = []
        state = bytearray(plaintext)

        # Expand key schedule to get all 11 round keys
        round_keys = self._key_expansion(key)

        # Initial AddRoundKey
        for i in range(16):
            state[i] ^= round_keys[0][i]
        waveform.append(self._idle(cycles=2))

        # 10 AES rounds
        for round_num in range(1, AES_ROUNDS + 1):
            rk = round_keys[round_num]

            # SubBytes — PRIMARY LEAKAGE POINT
            # Each of the 16 S-box lookups creates a power pulse whose
            # amplitude is proportional to the Hamming weight of the
            # S-box output.
            sbox_order = list(range(16))
            if shuffle:
                sbox_order = list(rng.permutation(16))
            for i in sbox_order:
                state[i] = _AES_SBOX[state[i]]
                if masking_order > 0:
                    # Each share is uniform. Their XOR is the S-box output,
                    # but no single pulse carries that output.
                    from chip.countermeasures import apply_boolean_mask
                    masked, masks = apply_boolean_mask(
                        state[i], masking_order, seed=int(rng.randint(0, 2**31 - 1))
                    )
                    shares = list(masks) + [masked]
                    for share in shares:
                        waveform.append(
                            self._make_pulse(
                                amplitude=float(self._hamming_weight(share)),
                                template=self.sbox_pulse,
                            )
                        )
                else:
                    if hiding:
                        from chip.countermeasures import apply_hiding
                        main_power, complementary = apply_hiding(state[i])
                        amplitude = main_power + complementary
                    else:
                        amplitude = float(self._hamming_weight(state[i]))
                    waveform.append(
                        self._make_pulse(amplitude=amplitude,
                                         template=self.sbox_pulse)
                    )

            # ShiftRows — data movement only, negligible power
            _shift_rows(state)
            waveform.append(self._idle(cycles=1))

            # MixColumns — 4 column ops (skip last round per AES spec)
            if round_num < AES_ROUNDS:
                col_order = list(range(4))
                if shuffle:
                    col_order = list(rng.permutation(4))
                for col in col_order:
                    i = col * 4
                    if masking_order > 0 or hiding:
                        _mix_column(state, col)
                        amplitude = 8.0
                    else:
                        old = bytes(state[i:i + 4])
                        _mix_column(state, col)
                        new = bytes(state[i:i + 4])
                        amplitude = float(sum(
                            self._hamming_weight(a ^ b) for a, b in zip(old, new)
                        ))
                    waveform.append(
                        self._make_pulse(amplitude=amplitude,
                                         template=self.mixcol_pulse)
                    )

            # AddRoundKey — 16 XOR operations
            for i in range(16):
                state[i] ^= rk[i]
            waveform.append(self._idle(cycles=1))

        return np.concatenate(waveform).astype(np.float64)

    def simulate_dataset(self, plaintexts: np.ndarray, key: bytes,
                         noise_std: float = 0.5,
                         masking_order: int = 0,
                         shuffle: bool = False,
                         hiding: bool = False,
                         seed: int = None) -> np.ndarray:
        """Generate a batch of waveforms with optional noise.

        Args:
            plaintexts: Array of plaintexts, shape (N, 16).
            key: Fixed 16-byte key.
            noise_std: Gaussian noise standard deviation (0 = clean).
            masking_order: d-th order Boolean masking (0 = unmasked).
            shuffle: Randomize S-box order per round.
            hiding: WDDL-style complementary pulse hiding.
            seed: Optional RNG seed for reproducibility.

        Returns:
            Array of power waveforms, shape (N, T) where T is trace length.
        """
        rng = np.random.RandomState(seed)
        traces = []
        for pt_bytes in plaintexts:
            wave = self.simulate_encryption_waveform(
                bytes(pt_bytes), key,
                masking_order=masking_order,
                shuffle=shuffle, hiding=hiding, rng=rng,
            )
            if noise_std > 0:
                wave = wave + rng.normal(0, noise_std, len(wave))
            traces.append(wave)

        max_len = max(len(t) for t in traces)
        padded = np.array([
            np.pad(t, (0, max_len - len(t)), mode='constant') for t in traces
        ])
        return padded

    def _key_expansion(self, key: bytes) -> list:
        """AES-128 key expansion: 16-byte key → 11 round keys of 16 bytes.

        Standard AES key schedule per FIPS 197 Section 5.2.
        """
        Nk = 4
        Nr = 10
        Nb = 4

        w = []
        for i in range(Nk):
            w.append(int.from_bytes(key[4 * i:4 * i + 4], 'big'))

        for i in range(Nk, Nb * (Nr + 1)):
            temp = w[i - 1]
            if i % Nk == 0:
                temp = _sub_word(_rot_word(temp)) ^ (_RCON[i // Nk - 1] << 24)
            w.append(w[i - Nk] ^ temp)

        round_keys = []
        for r in range(Nr + 1):
            rk = bytearray()
            for c in range(Nb):
                word = w[r * Nb + c]
                rk.extend(word.to_bytes(4, 'big'))
            round_keys.append(bytes(rk))
        return round_keys


def _rot_word(word: int) -> int:
    """Rotate 32-bit word left by 8 bits."""
    return ((word << 8) | (word >> 24)) & 0xFFFFFFFF


def _sub_word(word: int) -> int:
    """Apply AES S-box to each byte of a 32-bit word."""
    b0 = _AES_SBOX[(word >> 24) & 0xFF]
    b1 = _AES_SBOX[(word >> 16) & 0xFF]
    b2 = _AES_SBOX[(word >> 8) & 0xFF]
    b3 = _AES_SBOX[word & 0xFF]
    return (b0 << 24) | (b1 << 16) | (b2 << 8) | b3


def _shift_rows(state: bytearray):
    """AES ShiftRows — cyclic left shift of rows 1,2,3."""
    state[1], state[5], state[9], state[13] = \
        state[5], state[9], state[13], state[1]
    state[2], state[6], state[10], state[14] = \
        state[10], state[14], state[2], state[6]
    state[3], state[7], state[11], state[15] = \
        state[15], state[3], state[7], state[11]


def _mix_column(state: bytearray, col: int):
    """AES MixColumns on one column using GF(2^8) arithmetic."""
    i = col * 4
    s0, s1, s2, s3 = state[i], state[i + 1], state[i + 2], state[i + 3]

    state[i]     = _gf_mul(2, s0) ^ _gf_mul(3, s1) ^ s2 ^ s3
    state[i + 1] = s0 ^ _gf_mul(2, s1) ^ _gf_mul(3, s2) ^ s3
    state[i + 2] = s0 ^ s1 ^ _gf_mul(2, s2) ^ _gf_mul(3, s3)
    state[i + 3] = _gf_mul(3, s0) ^ s1 ^ s2 ^ _gf_mul(2, s3)


# Backward-compatible alias — AESPowerSimulation is the old scalar model.
# New code should use AESWaveformSimulator directly.
class AESPowerSimulation:
    """Legacy scalar AES power simulation. Use AESWaveformSimulator instead."""
    def __init__(self, base_power: float = 50.0, enable_noise: bool = True):
        self.algorithm_name = "AES"
        self.base_power = base_power
        self.enable_noise = enable_noise
        self.trace_length = 1000
        self.noise_stddev = 2.0
        self.power_mean = 0.0
        self.power_std = 0.0
        self.power_range = (0.0, 0.0)
        self.snr = 0.0

    def simulate_operation_power(self, plaintext: bytes, key: bytes,
                                 **kwargs) -> np.ndarray:
        sim = AESWaveformSimulator(base_power_mw=self.base_power)
        return sim.simulate_encryption_waveform(plaintext, key)


def _gf_mul(a: int, b: int) -> int:
    """Multiply in GF(2^8) with AES polynomial x^8 + x^4 + x^3 + x + 1."""
    p = 0
    for _ in range(8):
        if b & 1:
            p ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= 0x1B
        b >>= 1
    return p
