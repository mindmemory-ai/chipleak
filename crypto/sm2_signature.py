"""
SM2 digital signature implementation.
"""
import struct
from typing import Tuple, Optional
try:
    from .base_crypto import SignatureAlgorithm
except ImportError:
    from base_crypto import SignatureAlgorithm


class SM2Signature(SignatureAlgorithm):
    """SM2 digital signature implementation."""
    
    # SM2 curve parameters (recommended curve)
    P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
    A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
    B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93
    N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
    GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
    GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
    
    def __init__(self, private_key: Optional[bytes] = None, public_key: Optional[bytes] = None):
        """
        Initialize SM2 signature.
        
        Args:
            private_key: Private key (32 bytes)
            public_key: Public key (64 bytes, uncompressed format)
        """
        self._private_key_int = None
        self._public_key_point = None
        
        if private_key:
            self._private_key_int = int.from_bytes(private_key, 'big')
            # Generate public key from private key
            self._public_key_point = self._point_multiply(self._private_key_int, (self.GX, self.GY))
        elif public_key:
            if len(public_key) != 64:
                raise ValueError("Public key must be 64 bytes (uncompressed format)")
            x = int.from_bytes(public_key[:32], 'big')
            y = int.from_bytes(public_key[32:], 'big')
            self._public_key_point = (x, y)
        
        super().__init__(private_key, public_key)
    
    def _mod_inverse(self, a: int, m: int) -> int:
        """Compute modular inverse using extended Euclidean algorithm."""
        if a < 0:
            a = (a % m + m) % m
        
        # Extended Euclidean Algorithm
        def extended_gcd(a, b):
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        gcd, x, _ = extended_gcd(a, m)
        if gcd != 1:
            raise ValueError("Modular inverse does not exist")
        return (x % m + m) % m
    
    def _point_add(self, p1: Tuple[int, int], p2: Tuple[int, int]) -> Tuple[int, int]:
        """Add two points on the elliptic curve."""
        if p1 is None:
            return p2
        if p2 is None:
            return p1
        
        x1, y1 = p1
        x2, y2 = p2
        
        if x1 == x2:
            if y1 == y2:
                # Point doubling
                s = (3 * x1 * x1 + self.A) * self._mod_inverse(2 * y1, self.P) % self.P
            else:
                return None  # Point at infinity
        else:
            s = (y2 - y1) * self._mod_inverse(x2 - x1, self.P) % self.P
        
        x3 = (s * s - x1 - x2) % self.P
        y3 = (s * (x1 - x3) - y1) % self.P
        
        return (x3, y3)
    
    def _point_multiply(self, k: int, point: Tuple[int, int]) -> Tuple[int, int]:
        """Multiply a point by a scalar using double-and-add method."""
        if k == 0:
            return None
        if k == 1:
            return point
        
        result = None
        addend = point
        
        while k:
            if k & 1:
                result = self._point_add(result, addend)
            addend = self._point_add(addend, addend)
            k >>= 1
        
        return result
    
    def _sm3_hash(self, data: bytes) -> bytes:
        """SM3 hash (GB/T 32905)."""
        try:
            from .sm3 import sm3
        except ImportError:
            from sm3 import sm3
        return sm3(data)
    
    def _za_value(self, user_id: bytes, public_key_point: Tuple[int, int]) -> bytes:
        """Calculate ZA value for SM2 signature."""
        if not user_id:
            user_id = b"1234567812345678"  # Default user ID
        
        # ENTL: two-byte length of user ID in bits
        entl = len(user_id) * 8
        entl_bytes = struct.pack('>H', entl)
        
        # Curve parameters
        a_bytes = self.A.to_bytes(32, 'big')
        b_bytes = self.B.to_bytes(32, 'big')
        gx_bytes = self.GX.to_bytes(32, 'big')
        gy_bytes = self.GY.to_bytes(32, 'big')
        
        # Public key coordinates
        px_bytes = public_key_point[0].to_bytes(32, 'big')
        py_bytes = public_key_point[1].to_bytes(32, 'big')
        
        # Concatenate all data
        za_data = entl_bytes + user_id + a_bytes + b_bytes + gx_bytes + gy_bytes + px_bytes + py_bytes
        
        return self._sm3_hash(za_data)
    
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate SM2 key pair.
        
        Returns:
            Tuple of (private_key, public_key)
        """
        import secrets
        
        # Generate random private key
        while True:
            private_key_int = secrets.randbelow(self.N - 1) + 1
            if 1 <= private_key_int <= self.N - 1:
                break
        
        # Calculate public key
        public_key_point = self._point_multiply(private_key_int, (self.GX, self.GY))
        
        private_key_bytes = private_key_int.to_bytes(32, 'big')
        public_key_bytes = (public_key_point[0].to_bytes(32, 'big') + 
                           public_key_point[1].to_bytes(32, 'big'))
        
        self._private_key_int = private_key_int
        self._public_key_point = public_key_point
        self.private_key = private_key_bytes
        self.public_key = public_key_bytes
        
        return private_key_bytes, public_key_bytes
    
    def sign(self, message: bytes, user_id: Optional[bytes] = None) -> bytes:
        """
        Sign a message using SM2.
        
        Args:
            message: Message to sign
            user_id: User identifier (optional)
            
        Returns:
            Digital signature (r || s, 64 bytes)
        """
        if self._private_key_int is None or self._public_key_point is None:
            raise ValueError("Private key not available for signing")
        
        # Calculate ZA
        za = self._za_value(user_id or b"1234567812345678", self._public_key_point)
        
        # Calculate message digest
        m_prime = za + message
        e = int.from_bytes(self._sm3_hash(m_prime), 'big')
        
        import secrets
        
        while True:
            # Generate random k
            k = secrets.randbelow(self.N - 1) + 1
            
            # Calculate (x1, y1) = k * G
            point = self._point_multiply(k, (self.GX, self.GY))
            if point is None:
                continue
            
            x1, _ = point
            
            # Calculate r = (e + x1) mod n
            r = (e + x1) % self.N
            if r == 0 or (r + k) % self.N == 0:
                continue
            
            # Calculate s = (1 + dA)^(-1) * (k - r * dA) mod n
            da_inv = self._mod_inverse(1 + self._private_key_int, self.N)
            s = (da_inv * (k - r * self._private_key_int)) % self.N
            if s == 0:
                continue
            
            break
        
        # Return signature as r || s
        return r.to_bytes(32, 'big') + s.to_bytes(32, 'big')
    
    def verify(self, message: bytes, signature: bytes, user_id: Optional[bytes] = None) -> bool:
        """
        Verify SM2 signature.
        
        Args:
            message: Original message
            signature: Signature to verify (64 bytes)
            user_id: User identifier (optional)
            
        Returns:
            True if signature is valid, False otherwise
        """
        if self._public_key_point is None:
            raise ValueError("Public key not available for verification")
        
        if len(signature) != 64:
            return False
        
        try:
            # Parse signature
            r = int.from_bytes(signature[:32], 'big')
            s = int.from_bytes(signature[32:], 'big')
            
            # Check signature range
            if not (1 <= r <= self.N - 1) or not (1 <= s <= self.N - 1):
                return False
            
            # Calculate ZA
            za = self._za_value(user_id or b"1234567812345678", self._public_key_point)
            
            # Calculate message digest
            m_prime = za + message
            e = int.from_bytes(self._sm3_hash(m_prime), 'big')
            
            # Calculate t = (r + s) mod n
            t = (r + s) % self.N
            if t == 0:
                return False
            
            # Calculate (x1', y1') = s * G + t * PA
            point1 = self._point_multiply(s, (self.GX, self.GY))
            point2 = self._point_multiply(t, self._public_key_point)
            point_sum = self._point_add(point1, point2)
            
            if point_sum is None:
                return False
            
            x1_prime, _ = point_sum
            
            # Calculate R = (e + x1') mod n
            R = (e + x1_prime) % self.N
            
            return R == r
        
        except Exception:
            return False
    
    def get_public_key(self) -> bytes:
        """
        Get the public key.
        
        Returns:
            Public key (64 bytes, uncompressed format)
        """
        if self._public_key_point is None:
            raise ValueError("Public key not available")
        
        x, y = self._public_key_point
        return x.to_bytes(32, 'big') + y.to_bytes(32, 'big')
