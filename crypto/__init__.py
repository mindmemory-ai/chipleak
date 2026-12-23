"""
SCAR - Side Channel Attack Research Library
Unified cryptographic interface for symmetric encryption and digital signatures.
"""

from .base_crypto import SymmetricCipher, SignatureAlgorithm
from .aes_cipher import AESCipher
from .sm4_cipher import SM4Cipher
from .rsa_signature import RSASignature
from .ecc_signature import ECCSignature
from .sm2_signature import SM2Signature
from .dilithium_signature import DilithiumSignature

__version__ = "1.0.0"
__author__ = "SCAR Team"

__all__ = [
    'SymmetricCipher',
    'SignatureAlgorithm',
    'AESCipher',
    'SM4Cipher',
    'RSASignature',
    'ECCSignature',
    'SM2Signature',
    'DilithiumSignature'
]
