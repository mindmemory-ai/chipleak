"""
ML-DSA-44 digital signatures, FIPS 204.

Parameters match ML-DSA-44: n = 256, q = 8380417, k = l = 4, eta = 2,
tau = 39, gamma1 = 2^17, gamma2 = (q - 1) / 88, d = 13, omega = 80.
Signing is deterministic: the hedged random seed is all zeros.
The STM32 firmware still uses its own signature layout.
"""
import hashlib
import secrets
from typing import List, Optional, Tuple

try:
    from .base_crypto import SignatureAlgorithm
except ImportError:
    from base_crypto import SignatureAlgorithm


class DilithiumSignature(SignatureAlgorithm):
    """FIPS 204 ML-DSA-44."""

    Q = 8380417
    N = 256
    K = 4
    L = 4
    ETA = 2
    TAU = 39
    BETA = 78
    GAMMA1 = 1 << 17
    GAMMA2 = (Q - 1) // 88
    D = 13
    OMEGA = 80
    CTILDE_BYTES = 32
    T1_BITS = 10
    ETA_BITS = 3
    T0_BITS = 13
    Z_BITS = 18
    W1_BITS = 6
    T1_BYTES = (N * T1_BITS) // 8
    ETA_BYTES = (N * ETA_BITS) // 8
    T0_BYTES = (N * T0_BITS) // 8
    Z_POLY_BYTES = (N * Z_BITS) // 8

    def __init__(self, private_key: Optional[bytes] = None, public_key: Optional[bytes] = None):
        self._private_key_data = private_key
        self._public_key_data = public_key
        super().__init__(private_key, public_key)

    def _shake128(self, data: bytes, output_length: int) -> bytes:
        return hashlib.shake_128(data).digest(output_length)

    def _shake256(self, data: bytes, output_length: int) -> bytes:
        return hashlib.shake_256(data).digest(output_length)

    @property
    def packed_poly_bytes(self) -> int:
        """One public t1 polynomial, 10 bits per coefficient."""
        return self.T1_BYTES

    @property
    def response_bytes(self) -> int:
        return self.L * self.Z_POLY_BYTES

    @property
    def hint_bytes(self) -> int:
        return self.OMEGA + self.K

    def _centered(self, value: int) -> int:
        value %= self.Q
        if value > self.Q // 2:
            return value - self.Q
        return value

    def _pack_bits(self, values: List[int], bits: int) -> bytes:
        mask = (1 << bits) - 1
        acc = 0
        width = 0
        out = bytearray()
        for value in values:
            acc |= (int(value) & mask) << width
            width += bits
            while width >= 8:
                out.append(acc & 0xFF)
                acc >>= 8
                width -= 8
        if width:
            out.append(acc & 0xFF)
        return bytes(out)

    def _unpack_bits(self, data: bytes, bits: int, count: int) -> List[int]:
        mask = (1 << bits) - 1
        acc = 0
        width = 0
        index = 0
        values = []
        for _ in range(count):
            while width < bits:
                if index >= len(data):
                    raise ValueError("truncated bit packing")
                acc |= data[index] << width
                index += 1
                width += 8
            values.append(acc & mask)
            acc >>= bits
            width -= bits
        return values

    def _polynomial_to_bytes(self, poly: List[int]) -> bytes:
        """Pack one t1 polynomial. Coefficients are taken modulo 2^10."""
        return self._pack_bits([int(coeff) & ((1 << self.T1_BITS) - 1) for coeff in poly[:self.N]], self.T1_BITS)

    def _polynomial_from_bytes(self, data: bytes) -> List[int]:
        if len(data) == self.T1_BYTES:
            return self._unpack_bits(data, self.T1_BITS, self.N)
        poly = []
        for offset in range(0, len(data), 4):
            if offset + 4 <= len(data):
                poly.append(int.from_bytes(data[offset:offset + 4], "little") % self.Q)
        poly.extend([0] * (self.N - len(poly)))
        return poly[:self.N]

    def _polynomial_add(self, left: List[int], right: List[int]) -> List[int]:
        return [(left[index] + right[index]) % self.Q for index in range(self.N)]

    def _polynomial_subtract(self, left: List[int], right: List[int]) -> List[int]:
        return [(left[index] - right[index]) % self.Q for index in range(self.N)]

    def _zetas(self) -> List[int]:
        cached = getattr(self, "_zeta_table", None)
        if cached is not None:
            return cached

        def bit_reverse(index: int) -> int:
            reversed_index = 0
            for _ in range(8):
                reversed_index = (reversed_index << 1) | (index & 1)
                index >>= 1
            return reversed_index

        cached = [pow(1753, bit_reverse(index), self.Q) for index in range(self.N)]
        self._zeta_table = cached
        return cached

    def _ntt(self, poly: List[int]) -> List[int]:
        """Negacyclic NTT over Z_q[x]/(x^256+1), primitive 512th root 1753."""
        values = [int(coeff) % self.Q for coeff in poly]
        zetas = self._zetas()
        index = 1
        length = 128
        while length >= 1:
            start = 0
            while start < self.N:
                zeta = zetas[index]
                index += 1
                for offset in range(start, start + length):
                    product = zeta * values[offset + length] % self.Q
                    values[offset + length] = (values[offset] - product) % self.Q
                    values[offset] = (values[offset] + product) % self.Q
                start += 2 * length
            length >>= 1
        return values

    def _intt(self, poly: List[int]) -> List[int]:
        values = [int(coeff) % self.Q for coeff in poly]
        zetas = self._zetas()
        length = 1
        while length <= 128:
            index = self.N // (2 * length)
            start = 0
            while start < self.N:
                zeta = pow(zetas[index], self.Q - 2, self.Q)
                index += 1
                for offset in range(start, start + length):
                    total = values[offset]
                    values[offset] = (total + values[offset + length]) % self.Q
                    values[offset + length] = (
                        zeta * ((total - values[offset + length]) % self.Q)
                    ) % self.Q
                start += 2 * length
            length *= 2
        scale = pow(self.N, self.Q - 2, self.Q)
        return [(coeff * scale) % self.Q for coeff in values]

    def _pointwise(self, left: List[int], right: List[int]) -> List[int]:
        """Ring product via NTT."""
        left_hat = self._ntt(left)
        right_hat = self._ntt(right)
        return self._intt([
            (left_hat[index] * right_hat[index]) % self.Q for index in range(self.N)
        ])

    def _ntt_product(self, left_hat: List[int], right_hat: List[int]) -> List[int]:
        return self._intt([
            (left_hat[index] * right_hat[index]) % self.Q for index in range(self.N)
        ])

    def _sample_uniform_polynomial(self, seed: bytes, nonce: int) -> List[int]:
        """ExpandA. The sampled coefficients are already in the NTT domain."""
        column = nonce & 0xFF
        row = (nonce >> 8) & 0xFF
        domain = seed + bytes((column, row))
        length = self.N * 3
        while True:
            stream = self._shake128(domain, length)
            poly = []
            offset = 0
            while offset + 3 <= len(stream) and len(poly) < self.N:
                coeff = int.from_bytes(stream[offset:offset + 3], "little") & 0x7FFFFF
                offset += 3
                if coeff < self.Q:
                    poly.append(coeff)
            if len(poly) == self.N:
                return poly
            length += 168

    def _sample_eta_polynomial(self, seed: bytes, nonce: int) -> List[int]:
        """ExpandS, eta = 2. Four-bit chunks below 15 map to {-2, ..., 2}."""
        domain = seed + nonce.to_bytes(2, "little")
        length = self.N
        while True:
            stream = self._shake256(domain, length)
            poly = []
            for byte in stream:
                for nibble in (byte & 0x0F, byte >> 4):
                    if nibble < 15:
                        poly.append((self.ETA - (nibble % 5)) % self.Q)
                        if len(poly) == self.N:
                            return poly
            length += 136

    def _sample_challenge_polynomial(self, seed: bytes) -> List[int]:
        """SampleInBall: exactly tau coefficients in {1, -1}."""
        stream = self._shake256(seed, 8 + self.TAU * 2)
        signs = int.from_bytes(stream[:8], "little")
        poly = [0] * self.N
        offset = 8
        for index in range(self.N - self.TAU, self.N):
            while True:
                if offset >= len(stream):
                    stream += self._shake256(seed, len(stream) + 128)[len(stream):]
                choice = stream[offset]
                offset += 1
                if choice <= index:
                    break
            poly[index] = poly[choice]
            poly[choice] = (1 - 2 * (signs & 1)) % self.Q
            signs >>= 1
        return poly

    def _expand_mask(self, seed: bytes, nonce: int) -> List[int]:
        raw = self._shake256(seed + nonce.to_bytes(2, "little"), self.Z_POLY_BYTES)
        return [
            (self.GAMMA1 - value) % self.Q
            for value in self._unpack_bits(raw, self.Z_BITS, self.N)
        ]

    def _power2round(self, value: int) -> Tuple[int, int]:
        value %= self.Q
        remainder = value & ((1 << self.D) - 1)
        if remainder > (1 << (self.D - 1)):
            remainder -= 1 << self.D
        return (value - remainder) >> self.D, remainder

    def _decompose(self, value: int) -> Tuple[int, int]:
        value %= self.Q
        low = value % (2 * self.GAMMA2)
        if low > self.GAMMA2:
            low -= 2 * self.GAMMA2
        if value - low == self.Q - 1:
            return 0, low - 1
        return (value - low) // (2 * self.GAMMA2), low

    def _high_bits(self, value: int) -> int:
        high, _low = self._decompose(value)
        return high

    def _low_bits(self, value: int) -> int:
        _high, low = self._decompose(value)
        return low

    def _make_hint(self, adjust: int, value: int) -> int:
        return int(self._high_bits(value) != self._high_bits((value + adjust) % self.Q))

    def _use_hint(self, hint: int, value: int) -> int:
        high, low = self._decompose(value)
        if hint == 0:
            return high
        modulus = (self.Q - 1) // (2 * self.GAMMA2)
        if low > 0:
            return (high + 1) % modulus
        return (high - 1) % modulus

    def _infinity_norm(self, poly: List[int]) -> int:
        return max(abs(self._centered(coeff)) for coeff in poly)

    def _pack_eta(self, poly: List[int]) -> bytes:
        return self._pack_bits([self.ETA - self._centered(coeff) for coeff in poly], self.ETA_BITS)

    def _unpack_eta(self, data: bytes) -> List[int]:
        return [(self.ETA - value) % self.Q for value in self._unpack_bits(data, self.ETA_BITS, self.N)]

    def _pack_t0(self, poly: List[int]) -> bytes:
        half = 1 << (self.D - 1)
        return self._pack_bits([half - self._centered(coeff) for coeff in poly], self.T0_BITS)

    def _unpack_t0(self, data: bytes) -> List[int]:
        half = 1 << (self.D - 1)
        return [(half - value) % self.Q for value in self._unpack_bits(data, self.T0_BITS, self.N)]

    def _pack_t1(self, poly: List[int]) -> bytes:
        return self._pack_bits(poly, self.T1_BITS)

    def _unpack_t1(self, data: bytes) -> List[int]:
        return self._unpack_bits(data, self.T1_BITS, self.N)

    def _pack_z(self, vectors: List[List[int]]) -> bytes:
        out = bytearray()
        for poly in vectors:
            out += self._pack_bits(
                [self.GAMMA1 - self._centered(coeff) for coeff in poly],
                self.Z_BITS,
            )
        return bytes(out)

    def _unpack_z(self, data: bytes) -> List[List[int]]:
        vectors = []
        for index in range(self.L):
            start = index * self.Z_POLY_BYTES
            values = self._unpack_bits(data[start:start + self.Z_POLY_BYTES], self.Z_BITS, self.N)
            vectors.append([(self.GAMMA1 - value) % self.Q for value in values])
        return vectors

    def _pack_w1(self, vectors: List[List[int]]) -> bytes:
        return b"".join(self._pack_bits(poly, self.W1_BITS) for poly in vectors)

    def _pack_hints(self, hints: List[List[int]]) -> bytes:
        packed = bytearray(self.hint_bytes)
        cursor = 0
        for row, poly in enumerate(hints):
            for position, bit in enumerate(poly):
                if bit:
                    if cursor >= self.OMEGA:
                        raise ValueError("too many hints")
                    packed[cursor] = position
                    cursor += 1
            packed[self.OMEGA + row] = cursor
        return bytes(packed)

    def _unpack_hints(self, data: bytes) -> Optional[List[List[int]]]:
        if len(data) != self.hint_bytes:
            return None
        hints = []
        previous = 0
        for row in range(self.K):
            cursor = data[self.OMEGA + row]
            if cursor < previous or cursor > self.OMEGA:
                return None
            poly = [0] * self.N
            last = -1
            for index in range(previous, cursor):
                position = data[index]
                if position >= self.N or position <= last:
                    return None
                last = position
                poly[position] = 1
            hints.append(poly)
            previous = cursor
        for index in range(previous, self.OMEGA):
            if data[index] != 0:
                return None
        return hints

    def _expand_matrix(self, rho: bytes) -> List[List[List[int]]]:
        return [
            [self._sample_uniform_polynomial(rho, (row << 8) + col) for col in range(self.L)]
            for row in range(self.K)
        ]

    def _matrix_vector(self, matrix_hat: List[List[List[int]]], vector_hat: List[List[int]]) -> List[List[int]]:
        rows = []
        for row in matrix_hat:
            acc = [0] * self.N
            for column, entry in zip(vector_hat, row):
                acc = [(acc[index] + entry[index] * column[index]) % self.Q for index in range(self.N)]
            rows.append(self._intt(acc))
        return rows

    def generate_keypair(self) -> Tuple[bytes, bytes]:
        zeta = secrets.token_bytes(32)
        seed = self._shake256(zeta + bytes((self.K, self.L)), 128)
        rho, rho_prime, key = seed[:32], seed[32:96], seed[96:128]
        s1 = [self._sample_eta_polynomial(rho_prime, index) for index in range(self.L)]
        s2 = [self._sample_eta_polynomial(rho_prime, self.L + index) for index in range(self.K)]
        matrix = self._expand_matrix(rho)
        product = self._matrix_vector(matrix, [self._ntt(poly) for poly in s1])
        t = [self._polynomial_add(product[row], s2[row]) for row in range(self.K)]
        t1 = []
        t0 = []
        for poly in t:
            high = []
            low = []
            for coeff in poly:
                coeff_high, coeff_low = self._power2round(coeff)
                high.append(coeff_high)
                low.append(coeff_low % self.Q)
            t1.append(high)
            t0.append(low)
        public_key = rho + b"".join(self._pack_t1(poly) for poly in t1)
        tr = self._shake256(public_key, 64)
        private_key = rho + key + tr
        private_key += b"".join(self._pack_eta(poly) for poly in s1)
        private_key += b"".join(self._pack_eta(poly) for poly in s2)
        private_key += b"".join(self._pack_t0(poly) for poly in t0)
        self._private_key_data = private_key
        self._public_key_data = public_key
        self.private_key = private_key
        self.public_key = public_key
        return private_key, public_key

    def _unpack_private(self):
        data = self._private_key_data
        rho, key, tr = data[:32], data[32:64], data[64:128]
        offset = 128
        s1 = []
        for _ in range(self.L):
            s1.append(self._unpack_eta(data[offset:offset + self.ETA_BYTES]))
            offset += self.ETA_BYTES
        s2 = []
        for _ in range(self.K):
            s2.append(self._unpack_eta(data[offset:offset + self.ETA_BYTES]))
            offset += self.ETA_BYTES
        t0 = []
        for _ in range(self.K):
            t0.append(self._unpack_t0(data[offset:offset + self.T0_BYTES]))
            offset += self.T0_BYTES
        return rho, key, tr, s1, s2, t0

    def _unpack_public(self):
        data = self._public_key_data
        rho = data[:32]
        t1 = []
        offset = 32
        for _ in range(self.K):
            t1.append(self._unpack_t1(data[offset:offset + self.T1_BYTES]))
            offset += self.T1_BYTES
        return rho, t1

    def _message_representative(self, tr: bytes, message: bytes) -> bytes:
        """Pure ML-DSA with an empty context: 0x00 || 0x00 || message."""
        return self._shake256(tr + b"\x00\x00" + message, 64)

    def sign(self, message: bytes) -> bytes:
        if self._private_key_data is None:
            raise ValueError("Private key not available for signing")
        rho, key, tr, s1, s2, t0 = self._unpack_private()
        matrix = self._expand_matrix(rho)
        s1_hat = [self._ntt(poly) for poly in s1]
        s2_hat = [self._ntt(poly) for poly in s2]
        t0_hat = [self._ntt(poly) for poly in t0]
        mu = self._message_representative(tr, message)
        rho_prime = self._shake256(key + bytes(32) + mu, 64)
        kappa = 0
        for _attempt in range(256):
            y = [self._expand_mask(rho_prime, kappa + index) for index in range(self.L)]
            kappa += self.L
            w = self._matrix_vector(matrix, [self._ntt(poly) for poly in y])
            w1 = [[self._high_bits(coeff) for coeff in poly] for poly in w]
            ctilde = self._shake256(mu + self._pack_w1(w1), self.CTILDE_BYTES)
            challenge = self._sample_challenge_polynomial(ctilde)
            challenge_hat = self._ntt(challenge)
            z = [
                self._polynomial_add(y[col], self._ntt_product(challenge_hat, s1_hat[col]))
                for col in range(self.L)
            ]
            if any(self._infinity_norm(poly) >= self.GAMMA1 - self.BETA for poly in z):
                continue
            cs2 = [self._ntt_product(challenge_hat, s2_hat[row]) for row in range(self.K)]
            w_minus = [self._polynomial_subtract(w[row], cs2[row]) for row in range(self.K)]
            if any(abs(self._low_bits(coeff)) >= self.GAMMA2 - self.BETA for poly in w_minus for coeff in poly):
                continue
            ct0 = [self._ntt_product(challenge_hat, t0_hat[row]) for row in range(self.K)]
            if any(self._infinity_norm(poly) >= self.GAMMA2 for poly in ct0):
                continue
            hints = []
            for row in range(self.K):
                hints.append([
                    int(self._high_bits(
                        (w_minus[row][index] + ct0[row][index]) % self.Q
                    ) != w1[row][index])
                    for index in range(self.N)
                ])
            if sum(bit for poly in hints for bit in poly) > self.OMEGA:
                continue
            return ctilde + self._pack_z(z) + self._pack_hints(hints)
        raise RuntimeError("ML-DSA signature was not found")

    def verify(self, message: bytes, signature: bytes) -> bool:
        if self._public_key_data is None:
            return False
        expected = self.CTILDE_BYTES + self.response_bytes + self.hint_bytes
        if len(signature) != expected:
            return False
        try:
            rho, t1 = self._unpack_public()
            ctilde = signature[:self.CTILDE_BYTES]
            z = self._unpack_z(signature[self.CTILDE_BYTES:self.CTILDE_BYTES + self.response_bytes])
            hints = self._unpack_hints(signature[-self.hint_bytes:])
            if hints is None:
                return False
            if any(self._infinity_norm(poly) >= self.GAMMA1 - self.BETA for poly in z):
                return False
            tr = self._shake256(self._public_key_data, 64)
            mu = self._message_representative(tr, message)
            challenge = self._sample_challenge_polynomial(ctilde)
            challenge_hat = self._ntt(challenge)
            matrix = self._expand_matrix(rho)
            az = self._matrix_vector(matrix, [self._ntt(poly) for poly in z])
            scale = 1 << self.D
            recovered = []
            for row in range(self.K):
                ct1 = self._ntt_product(challenge_hat, self._ntt([(coeff * scale) % self.Q for coeff in t1[row]]))
                approx = self._polynomial_subtract(az[row], ct1)
                recovered.append([self._use_hint(hints[row][index], approx[index]) for index in range(self.N)])
            expected_tilde = self._shake256(mu + self._pack_w1(recovered), self.CTILDE_BYTES)
            return expected_tilde == ctilde
        except (ValueError, IndexError):
            return False

    def get_public_key(self) -> bytes:
        if self._public_key_data is None:
            raise ValueError("Public key not available")
        return self._public_key_data
