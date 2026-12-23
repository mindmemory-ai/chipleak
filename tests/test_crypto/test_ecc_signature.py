"""
Test cases for ECC signature implementation.
"""
import unittest
import os
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ecc_signature import ECCSignature


class TestECCSignature(unittest.TestCase):
    """Test cases for ECC signature."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.message = b"Hello, World! This is a test message for ECC signature."
        self.ecc_sig = ECCSignature(curve_name='secp256r1')
    
    def test_key_generation(self):
        """Test ECC key pair generation."""
        private_key, public_key = self.ecc_sig.generate_keypair()
        
        self.assertIsInstance(private_key, bytes)
        self.assertIsInstance(public_key, bytes)
        self.assertTrue(private_key.startswith(b'-----BEGIN PRIVATE KEY-----'))
        self.assertTrue(public_key.startswith(b'-----BEGIN PUBLIC KEY-----'))
    
    def test_sign_and_verify(self):
        """Test signing and verification."""
        # Generate keys
        private_key, public_key = self.ecc_sig.generate_keypair()
        
        # Sign message
        signature = self.ecc_sig.sign(self.message)
        self.assertIsInstance(signature, bytes)
        
        # Verify signature
        is_valid = self.ecc_sig.verify(self.message, signature)
        self.assertTrue(is_valid)
        
        # Verify with wrong message
        wrong_message = b"Wrong message"
        is_valid_wrong = self.ecc_sig.verify(wrong_message, signature)
        self.assertFalse(is_valid_wrong)
    
    def test_compatibility_with_standard_library(self):
        """Test compatibility with cryptography library."""
        # Generate keys with our implementation
        private_pem, public_pem = self.ecc_sig.generate_keypair()
        
        # Load keys with standard library
        std_private_key = serialization.load_pem_private_key(
            private_pem, password=None, backend=default_backend()
        )
        std_public_key = serialization.load_pem_public_key(
            public_pem, backend=default_backend()
        )
        
        # Sign with our implementation
        our_signature = self.ecc_sig.sign(self.message)
        
        # Verify with standard library
        try:
            std_public_key.verify(
                our_signature,
                self.message,
                ec.ECDSA(hashes.SHA256())
            )
            std_verification_passed = True
        except Exception:
            std_verification_passed = False
        
        self.assertTrue(std_verification_passed)
        
        # Sign with standard library
        std_signature = std_private_key.sign(
            self.message,
            ec.ECDSA(hashes.SHA256())
        )
        
        # Verify with our implementation
        our_verification = self.ecc_sig.verify(self.message, std_signature)
        self.assertTrue(our_verification)
    
    def test_different_curves(self):
        """Test different elliptic curves."""
        curves = ['secp256r1', 'secp384r1', 'secp521r1']
        
        for curve_name in curves:
            ecc_sig = ECCSignature(curve_name=curve_name)
            private_key, public_key = ecc_sig.generate_keypair()
            
            signature = ecc_sig.sign(self.message)
            is_valid = ecc_sig.verify(self.message, signature)
            self.assertTrue(is_valid, f"Failed for curve {curve_name}")
    
    def test_key_loading(self):
        """Test loading existing keys."""
        # Generate keys
        private_pem, public_pem = self.ecc_sig.generate_keypair()
        
        # Create new instance with existing keys
        ecc_with_private = ECCSignature(private_key=private_pem)
        ecc_with_public = ECCSignature(public_key=public_pem)
        
        # Test signing with private key
        signature = ecc_with_private.sign(self.message)
        
        # Test verification with public key
        is_valid = ecc_with_public.verify(self.message, signature)
        self.assertTrue(is_valid)
    
    def test_get_public_key(self):
        """Test getting public key."""
        private_pem, expected_public_pem = self.ecc_sig.generate_keypair()
        
        actual_public_pem = self.ecc_sig.get_public_key()
        self.assertEqual(actual_public_pem, expected_public_pem)
    
    def test_invalid_curve(self):
        """Test invalid curve name."""
        with self.assertRaises(ValueError):
            ECCSignature(curve_name='invalid_curve')


if __name__ == '__main__':
    unittest.main()
