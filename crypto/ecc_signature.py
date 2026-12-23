"""
ECC (Elliptic Curve) digital signature implementation.
"""
try:
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.backends import default_backend
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False
    
from typing import Tuple, Optional
try:
    from .base_crypto import SignatureAlgorithm
except ImportError:
    from base_crypto import SignatureAlgorithm


class ECCSignature(SignatureAlgorithm):
    """ECC digital signature implementation using ECDSA."""
    
    # 配置开关：是否使用cryptography库
    USE_CRYPTOGRAPHY = True  # 默认使用cryptography库
    
    def __init__(self, private_key: Optional[bytes] = None, public_key: Optional[bytes] = None, curve_name: str = 'secp256r1'):
        """
        Initialize ECC signature.
        
        Args:
            private_key: Private key in PEM format (for cryptography) or None
            public_key: Public key in PEM format (for cryptography) or None
            curve_name: Elliptic curve name (secp256r1, secp384r1, secp521r1)
        """
        self.curve_name = curve_name
        self._private_key_obj = None
        self._public_key_obj = None
        self._native_ecc = None
        self._native_private_key = None
        self._native_public_key = None
        
        # 检查是否可以使用cryptography库
        if self.USE_CRYPTOGRAPHY and not CRYPTOGRAPHY_AVAILABLE:
            raise ImportError("cryptography library not available but USE_CRYPTOGRAPHY is True")
        
        # 初始化原生ECC（总是初始化，以便切换）
        if curve_name != 'secp256r1':
            if not (self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE):
                raise ValueError(f"Native implementation only supports secp256r1, got {curve_name}")
        
        try:
            from .native_ecc import NativeECC
        except ImportError:
            from native_ecc import NativeECC
        self._native_ecc = NativeECC()
        
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
            self.curve = self._get_curve(curve_name)
            if private_key:
                self._private_key_obj = serialization.load_pem_private_key(
                    private_key, password=None, backend=default_backend()
                )
                self._public_key_obj = self._private_key_obj.public_key()
            elif public_key:
                self._public_key_obj = serialization.load_pem_public_key(
                    public_key, backend=default_backend()
                )
        
        super().__init__(private_key, public_key)
    
    def _get_curve(self, curve_name: str):
        """Get curve object by name."""
        curves = {
            'secp256r1': ec.SECP256R1(),
            'secp384r1': ec.SECP384R1(),
            'secp521r1': ec.SECP521R1(),
            'secp256k1': ec.SECP256K1()
        }
        
        if curve_name not in curves:
            raise ValueError(f"Unsupported curve: {curve_name}")
        
        return curves[curve_name]
    
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate ECC key pair.
        
        Returns:
            Tuple of (private_key_pem, public_key_pem) or (private_key_bytes, public_key_bytes)
        """
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
            return self._generate_keypair_cryptography()
        else:
            return self._generate_keypair_native()
    
    def _generate_keypair_cryptography(self) -> Tuple[bytes, bytes]:
        """使用cryptography库生成密钥对"""
        private_key = ec.generate_private_key(self.curve, default_backend())
        
        private_pem = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        
        public_key = private_key.public_key()
        public_pem = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        self._private_key_obj = private_key
        self._public_key_obj = public_key
        self.private_key = private_pem
        self.public_key = public_pem
        
        return private_pem, public_pem
    
    def _generate_keypair_native(self) -> Tuple[bytes, bytes]:
        """使用原生实现生成密钥对"""
        private_key, public_key = self._native_ecc.generate_keypair()
        
        # 保存密钥
        self._native_private_key = private_key
        self._native_public_key = public_key
        
        # 转换为字节格式
        private_key_bytes = str(private_key).encode()
        public_key_bytes = self._native_ecc.point_to_bytes(public_key)
        
        self.private_key = private_key_bytes
        self.public_key = public_key_bytes
        
        return private_key_bytes, public_key_bytes
    
    def sign(self, message: bytes) -> bytes:
        """
        Sign a message using ECDSA with SHA-256.
        
        Args:
            message: Message to sign
            
        Returns:
            Digital signature
        """
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
            return self._sign_cryptography(message)
        else:
            return self._sign_native(message)
    
    def _sign_cryptography(self, message: bytes) -> bytes:
        """使用cryptography库签名"""
        if self._private_key_obj is None:
            raise ValueError("Private key not available for signing")
        
        signature = self._private_key_obj.sign(
            message,
            ec.ECDSA(hashes.SHA256())
        )
        
        return signature
    
    def _sign_native(self, message: bytes) -> bytes:
        """使用原生实现签名"""
        if self._native_ecc is None or self._native_private_key is None:
            raise ValueError("Native ECC not initialized or private key not available")
        
        signature = self._native_ecc.sign(message, self._native_private_key)
        return self._native_ecc.signature_to_bytes(signature)
    
    def verify(self, message: bytes, signature: bytes) -> bool:
        """
        Verify ECDSA signature.
        
        Args:
            message: Original message
            signature: Signature to verify
            
        Returns:
            True if signature is valid, False otherwise
        """
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
            return self._verify_cryptography(message, signature)
        else:
            return self._verify_native(message, signature)
    
    def _verify_cryptography(self, message: bytes, signature: bytes) -> bool:
        """使用cryptography库验证签名"""
        if self._public_key_obj is None:
            raise ValueError("Public key not available for verification")
        
        try:
            self._public_key_obj.verify(
                signature,
                message,
                ec.ECDSA(hashes.SHA256())
            )
            return True
        except Exception:
            return False
    
    def _verify_native(self, message: bytes, signature: bytes) -> bool:
        """使用原生实现验证签名"""
        if self._native_ecc is None or self._native_public_key is None:
            raise ValueError("Native ECC not initialized or public key not available")
        
        try:
            signature_tuple = self._native_ecc.bytes_to_signature(signature)
            return self._native_ecc.verify(message, signature_tuple, self._native_public_key)
        except Exception:
            return False
    
    def get_public_key(self) -> bytes:
        """
        Get the public key in PEM format.
        
        Returns:
            Public key in PEM format
        """
        if self._public_key_obj is None:
            raise ValueError("Public key not available")
        
        return self._public_key_obj.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
