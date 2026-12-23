"""
Base classes for unified cryptographic interface.
"""
from abc import ABC, abstractmethod
from typing import Union, Optional, Tuple
import numpy as np


class SymmetricCipher(ABC):
    """Base class for symmetric encryption algorithms."""
    
    def __init__(self, key: bytes, mode: str = 'ECB'):
        """
        Initialize symmetric cipher.
        
        Args:
            key: Encryption key
            mode: Cipher mode (ECB, CBC, CTR, etc.)
        """
        self.key = key
        self.mode = mode.upper() if isinstance(mode, str) else mode
        self.enable_power_simulation = False  # 是否启用功耗仿真
        self._validate_key()
    
    @abstractmethod
    def _validate_key(self) -> None:
        """Validate the key length and format."""
        pass
    
    @abstractmethod
    def encrypt(self, plaintext: bytes, iv: Optional[bytes] = None) -> bytes:
        """
        Encrypt plaintext.
        
        Args:
            plaintext: Data to encrypt
            iv: Initialization vector (for modes that require it)
            
        Returns:
            Encrypted data
        """
        pass
    
    @abstractmethod
    def decrypt(self, ciphertext: bytes, iv: Optional[bytes] = None) -> bytes:
        """
        Decrypt ciphertext.
        
        Args:
            ciphertext: Data to decrypt
            iv: Initialization vector (for modes that require it)
            
        Returns:
            Decrypted data
        """
        pass
    
    def simulate_power_trace(self, plaintext: bytes, **kwargs) -> Optional[np.ndarray]:
        """
        仿真功耗轨迹
        
        Args:
            plaintext: 明文数据
            **kwargs: 其他参数
            
        Returns:
            功耗轨迹数组，如果未启用仿真则返回None
        """
        if not self.enable_power_simulation:
            return None
        
        try:
            try:
                from .power_simulation import PowerSimulationFactory
            except ImportError:
                from power_simulation import PowerSimulationFactory
            simulator = PowerSimulationFactory.create_simulator(self.__class__.__name__.replace('Cipher', '').lower())
            return simulator.simulate_operation_power(plaintext, self.key, **kwargs)
        except Exception:
            return None


class SignatureAlgorithm(ABC):
    """Base class for digital signature algorithms."""
    
    def __init__(self, private_key: Optional[bytes] = None, public_key: Optional[bytes] = None):
        """
        Initialize signature algorithm.
        
        Args:
            private_key: Private key for signing
            public_key: Public key for verification
        """
        self.private_key = private_key
        self.public_key = public_key
        self.enable_power_simulation = False  # 是否启用功耗仿真
    
    @abstractmethod
    def generate_keypair(self) -> Tuple[bytes, bytes]:
        """
        Generate a new key pair.
        
        Returns:
            Tuple of (private_key, public_key)
        """
        pass
    
    @abstractmethod
    def sign(self, message: bytes) -> bytes:
        """
        Sign a message.
        
        Args:
            message: Message to sign
            
        Returns:
            Digital signature
        """
        pass
    
    @abstractmethod
    def verify(self, message: bytes, signature: bytes) -> bool:
        """
        Verify a signature.
        
        Args:
            message: Original message
            signature: Signature to verify
            
        Returns:
            True if signature is valid, False otherwise
        """
        pass
    
    @abstractmethod
    def get_public_key(self) -> bytes:
        """
        Get the public key.
        
        Returns:
            Public key bytes
        """
        pass
    
    def simulate_power_trace(self, message: bytes, **kwargs) -> Optional[np.ndarray]:
        """
        仿真签名功耗轨迹
        
        Args:
            message: 消息数据
            **kwargs: 其他参数
            
        Returns:
            功耗轨迹数组，如果未启用仿真则返回None
        """
        if not self.enable_power_simulation:
            return None
        
        try:
            try:
                from .power_simulation import PowerSimulationFactory
            except ImportError:
                from power_simulation import PowerSimulationFactory
            algorithm_name = self.__class__.__name__.replace('Signature', '').lower()
            simulator = PowerSimulationFactory.create_simulator(algorithm_name)
            key_data = self.private_key if self.private_key else b'default_key'
            return simulator.simulate_operation_power(message, key_data, **kwargs)
        except Exception:
            return None
