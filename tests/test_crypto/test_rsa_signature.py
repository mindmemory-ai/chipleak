"""
Test cases for RSA signature implementation.
"""
import unittest
import os
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.backends import default_backend
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from rsa_signature import RSASignature


class TestRSASignature(unittest.TestCase):
    """Test cases for RSA signature."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.message = b"Hello, World! This is a test message for RSA signature."
        self.rsa_sig = RSASignature(key_size=2048)
    
    def test_key_generation(self):
        """Test RSA key pair generation."""
        private_key, public_key = self.rsa_sig.generate_keypair()
        
        self.assertIsInstance(private_key, bytes)
        self.assertIsInstance(public_key, bytes)
        self.assertTrue(private_key.startswith(b'-----BEGIN PRIVATE KEY-----'))
        self.assertTrue(public_key.startswith(b'-----BEGIN PUBLIC KEY-----'))
    
    def test_sign_and_verify(self):
        """Test signing and verification."""
        # Generate keys
        private_key, public_key = self.rsa_sig.generate_keypair()
        
        # Sign message
        signature = self.rsa_sig.sign(self.message)
        self.assertIsInstance(signature, bytes)
        
        # Verify signature
        is_valid = self.rsa_sig.verify(self.message, signature)
        self.assertTrue(is_valid)
        
        # Verify with wrong message
        wrong_message = b"Wrong message"
        is_valid_wrong = self.rsa_sig.verify(wrong_message, signature)
        self.assertFalse(is_valid_wrong)
    
    def test_compatibility_with_standard_library(self):
        """Test compatibility with cryptography library."""
        # Generate keys with our implementation
        private_pem, public_pem = self.rsa_sig.generate_keypair()
        
        # Load keys with standard library
        std_private_key = serialization.load_pem_private_key(
            private_pem, password=None, backend=default_backend()
        )
        std_public_key = serialization.load_pem_public_key(
            public_pem, backend=default_backend()
        )
        
        # Sign with our implementation
        our_signature = self.rsa_sig.sign(self.message)
        
        # Verify with standard library
        try:
            std_public_key.verify(
                our_signature,
                self.message,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            std_verification_passed = True
        except Exception:
            std_verification_passed = False
        
        self.assertTrue(std_verification_passed)
        
        # Sign with standard library
        std_signature = std_private_key.sign(
            self.message,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        # Verify with our implementation
        our_verification = self.rsa_sig.verify(self.message, std_signature)
        self.assertTrue(our_verification)
    
    def test_key_loading(self):
        """Test loading existing keys."""
        # Generate keys
        private_pem, public_pem = self.rsa_sig.generate_keypair()
        
        # Create new instance with existing keys
        rsa_with_private = RSASignature(private_key=private_pem)
        rsa_with_public = RSASignature(public_key=public_pem)
        
        # Test signing with private key
        signature = rsa_with_private.sign(self.message)
        
        # Test verification with public key
        is_valid = rsa_with_public.verify(self.message, signature)
        self.assertTrue(is_valid)
    
    def test_get_public_key(self):
        """Test getting public key."""
        private_pem, expected_public_pem = self.rsa_sig.generate_keypair()
        
        actual_public_pem = self.rsa_sig.get_public_key()
        self.assertEqual(actual_public_pem, expected_public_pem)
    
    def test_different_key_sizes(self):
        """Test different RSA key sizes."""
        for key_size in [1024, 2048, 3072]:
            rsa_sig = RSASignature(key_size=key_size)
            private_key, public_key = rsa_sig.generate_keypair()
            
            signature = rsa_sig.sign(self.message)
            is_valid = rsa_sig.verify(self.message, signature)
            self.assertTrue(is_valid)


if __name__ == '__main__':
    unittest.main()
