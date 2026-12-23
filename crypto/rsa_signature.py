"""
RSA digital signature implementation.
"""
try:
    from cryptography.hazmat.primitives.asymmetric import rsa, padding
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


class RSASignature(SignatureAlgorithm):
    """RSA digital signature implementation."""
    
    # 配置开关：是否使用cryptography库
    USE_CRYPTOGRAPHY = True  # 默认使用cryptography库
    
    def __init__(self, private_key: Optional[bytes] = None, public_key: Optional[bytes] = None, key_size: int = 2048):
        """
        Initialize RSA signature.
        
        Args:
            private_key: Private key in PEM format (for cryptography) or None
            public_key: Public key in PEM format (for cryptography) or None
            key_size: Key size in bits (default 2048)
        """
        self.key_size = key_size
        self._private_key_obj = None
        self._public_key_obj = None
        self._native_rsa = None
        
        # 检查是否可以使用cryptography库
        if self.USE_CRYPTOGRAPHY and not CRYPTOGRAPHY_AVAILABLE:
            raise ImportError("cryptography library not available but USE_CRYPTOGRAPHY is True")
        
        # 初始化原生RSA（总是初始化，以便切换）
        try:
            from .native_rsa import NativeRSA
        except ImportError:
            from native_rsa import NativeRSA
        self._native_rsa = NativeRSA()
        
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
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
    
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate RSA key pair.
        
        Returns:
            Tuple of (private_key_pem, public_key_pem) or (private_key_bytes, public_key_bytes)
        """
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
            return self._generate_keypair_cryptography()
        else:
            return self._generate_keypair_native()
    
    def _generate_keypair_cryptography(self) -> Tuple[bytes, bytes]:
        """使用cryptography库生成密钥对"""
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=self.key_size,
            backend=default_backend()
        )
        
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
        public_key, private_key = self._native_rsa.generate_keypair(self.key_size)
        
        # 简单的密钥格式（实际应用中应该使用标准格式）
        private_key_bytes = f"n={private_key[0]},d={private_key[1]}".encode()
        public_key_bytes = f"n={public_key[0]},e={public_key[1]}".encode()
        
        self.private_key = private_key_bytes
        self.public_key = public_key_bytes
        
        return private_key_bytes, public_key_bytes
    
    def sign(self, message: bytes) -> bytes:
        """
        Sign a message using RSA with SHA-256.
        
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
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return signature
    
    def _sign_native(self, message: bytes) -> bytes:
        """使用原生实现签名"""
        if self._native_rsa is None:
            raise ValueError("Native RSA not initialized")
        
        return self._native_rsa.sign_bytes(message, 'sha256')
    
    def verify(self, message: bytes, signature: bytes) -> bool:
        """
        Verify RSA signature.
        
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
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except Exception:
            return False
    
    def _verify_native(self, message: bytes, signature: bytes) -> bool:
        """使用原生实现验证签名"""
        if self._native_rsa is None:
            raise ValueError("Native RSA not initialized")
        
        return self._native_rsa.verify_bytes(signature, message, 'sha256')
    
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
