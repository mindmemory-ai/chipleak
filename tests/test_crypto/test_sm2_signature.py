"""
Test cases for SM2 signature implementation.
"""
import unittest
import os
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sm2_signature import SM2Signature


class TestSM2Signature(unittest.TestCase):
    """Test cases for SM2 signature."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.message = b"Hello, World! This is a test message for SM2 signature."
        self.sm2_sig = SM2Signature()
    
    def test_key_generation(self):
        """Test SM2 key pair generation."""
        private_key, public_key = self.sm2_sig.generate_keypair()
        
        self.assertIsInstance(private_key, bytes)
        self.assertIsInstance(public_key, bytes)
        self.assertEqual(len(private_key), 32)  # 256 bits
        self.assertEqual(len(public_key), 64)   # Uncompressed format
    
    def test_sign_and_verify(self):
        """Test signing and verification."""
        # Generate keys
        private_key, public_key = self.sm2_sig.generate_keypair()
        
        # Sign message
        signature = self.sm2_sig.sign(self.message)
        self.assertIsInstance(signature, bytes)
        self.assertEqual(len(signature), 64)  # r || s
        
        # Verify signature
        is_valid = self.sm2_sig.verify(self.message, signature)
        self.assertTrue(is_valid)
        
        # Verify with wrong message
        wrong_message = b"Wrong message"
        is_valid_wrong = self.sm2_sig.verify(wrong_message, signature)
        self.assertFalse(is_valid_wrong)
    
    def test_key_loading(self):
        """Test loading existing keys."""
        # Generate keys
        private_key, public_key = self.sm2_sig.generate_keypair()
        
        # Create new instance with existing keys
        sm2_with_private = SM2Signature(private_key=private_key)
        sm2_with_public = SM2Signature(public_key=public_key)
        
        # Test signing with private key
        signature = sm2_with_private.sign(self.message)
        
        # Test verification with public key
        is_valid = sm2_with_public.verify(self.message, signature)
        self.assertTrue(is_valid)
    
    def test_get_public_key(self):
        """Test getting public key."""
        private_key, expected_public_key = self.sm2_sig.generate_keypair()
        
        actual_public_key = self.sm2_sig.get_public_key()
        self.assertEqual(actual_public_key, expected_public_key)
    
    def test_point_operations(self):
        """Test elliptic curve point operations."""
        # Test point addition
        p1 = (self.sm2_sig.GX, self.sm2_sig.GY)
        p2 = self.sm2_sig._point_add(p1, p1)  # Point doubling
        self.assertIsNotNone(p2)
        self.assertIsInstance(p2[0], int)
        self.assertIsInstance(p2[1], int)
        
        # Test point multiplication
        k = 123456789
        result = self.sm2_sig._point_multiply(k, p1)
        self.assertIsNotNone(result)
    
    def test_modular_inverse(self):
        """Test modular inverse calculation."""
        a = 12345
        m = self.sm2_sig.N
        inv = self.sm2_sig._mod_inverse(a, m)
        self.assertEqual((a * inv) % m, 1)
    
    def test_za_value_calculation(self):
        """Test ZA value calculation."""
        # Generate keys
        private_key, public_key = self.sm2_sig.generate_keypair()
        
        user_id = b"testuser"
        za = self.sm2_sig._za_value(user_id, self.sm2_sig._public_key_point)
        
        self.assertIsInstance(za, bytes)
        self.assertEqual(len(za), 32)  # SHA-256 output length
    
    def test_signature_with_custom_user_id(self):
        """Test signature with custom user ID."""
        # Generate keys
        private_key, public_key = self.sm2_sig.generate_keypair()
        
        user_id = b"custom_user_id"
        
        # Sign with custom user ID
        signature = self.sm2_sig.sign(self.message, user_id)
        
        # Verify with same user ID
        is_valid = self.sm2_sig.verify(self.message, signature, user_id)
        self.assertTrue(is_valid)
        
        # Verify with different user ID should fail
        is_valid_wrong = self.sm2_sig.verify(self.message, signature, b"wrong_id")
        self.assertFalse(is_valid_wrong)


if __name__ == '__main__':
    unittest.main()
