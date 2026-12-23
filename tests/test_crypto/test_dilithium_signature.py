"""
Test cases for Dilithium signature implementation.
"""
import unittest
import os
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from dilithium_signature import DilithiumSignature


class TestDilithiumSignature(unittest.TestCase):
    """Test cases for Dilithium signature."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.message = b"Hello, World! This is a test message for Dilithium signature."
        self.dilithium_sig = DilithiumSignature()
    
    def test_key_generation(self):
        """Test Dilithium key pair generation."""
        private_key, public_key = self.dilithium_sig.generate_keypair()
        
        self.assertIsInstance(private_key, bytes)
        self.assertIsInstance(public_key, bytes)
        self.assertGreater(len(private_key), 0)
        self.assertGreater(len(public_key), 0)
    
    def test_sign_and_verify(self):
        """Test signing and verification."""
        # Generate keys
        private_key, public_key = self.dilithium_sig.generate_keypair()
        
        # Sign message
        signature = self.dilithium_sig.sign(self.message)
        self.assertIsInstance(signature, bytes)
        self.assertGreaterEqual(len(signature), 64)  # At least hash + nonce
        
        # Verify signature
        is_valid = self.dilithium_sig.verify(self.message, signature)
        self.assertTrue(is_valid)
        
        # Verify with wrong message
        wrong_message = b"Wrong message"
        is_valid_wrong = self.dilithium_sig.verify(wrong_message, signature)
        self.assertFalse(is_valid_wrong)
    
    def test_key_loading(self):
        """Test loading existing keys."""
        # Generate keys
        private_key, public_key = self.dilithium_sig.generate_keypair()
        
        # Create new instance with existing keys
        dilithium_with_private = DilithiumSignature(private_key=private_key)
        dilithium_with_public = DilithiumSignature(public_key=public_key)
        
        # Test signing with private key
        signature = dilithium_with_private.sign(self.message)
        
        # Test verification with public key
        is_valid = dilithium_with_public.verify(self.message, signature)
        self.assertTrue(is_valid)
    
    def test_get_public_key(self):
        """Test getting public key."""
        private_key, expected_public_key = self.dilithium_sig.generate_keypair()
        
        actual_public_key = self.dilithium_sig.get_public_key()
        self.assertEqual(actual_public_key, expected_public_key)
    
    def test_polynomial_operations(self):
        """Test polynomial operations."""
        # Test polynomial from/to bytes conversion
        test_data = b"test data for polynomial conversion"
        poly = self.dilithium_sig._polynomial_from_bytes(test_data)
        self.assertEqual(len(poly), self.dilithium_sig.N)
        
        # Test polynomial arithmetic
        poly1 = [1, 2, 3, 4] + [0] * (self.dilithium_sig.N - 4)
        poly2 = [5, 6, 7, 8] + [0] * (self.dilithium_sig.N - 4)
        
        result_add = self.dilithium_sig._polynomial_add(poly1, poly2)
        self.assertEqual(result_add[0], 6)
        self.assertEqual(result_add[1], 8)
        
        result_sub = self.dilithium_sig._polynomial_subtract(poly1, poly2)
        self.assertEqual(result_sub[0], (1 - 5) % self.dilithium_sig.Q)
    
    def test_shake256_function(self):
        """Test SHAKE256 function."""
        test_input = b"test input"
        output1 = self.dilithium_sig._shake256(test_input, 32)
        output2 = self.dilithium_sig._shake256(test_input, 64)
        
        self.assertEqual(len(output1), 32)
        self.assertEqual(len(output2), 64)
        
        # Same input should produce same output
        output3 = self.dilithium_sig._shake256(test_input, 32)
        self.assertEqual(output1, output3)
    
    def test_sampling_functions(self):
        """Test polynomial sampling functions."""
        seed = os.urandom(32)
        
        # Test uniform sampling
        uniform_poly = self.dilithium_sig._sample_uniform_polynomial(seed, 0)
        self.assertEqual(len(uniform_poly), self.dilithium_sig.N)
        
        # Test eta sampling
        eta_poly = self.dilithium_sig._sample_eta_polynomial(seed, 0)
        self.assertEqual(len(eta_poly), self.dilithium_sig.N)
        
        # Test challenge sampling
        challenge_poly = self.dilithium_sig._sample_challenge_polynomial(seed)
        self.assertEqual(len(challenge_poly), self.dilithium_sig.N)
        
        # Count non-zero elements in challenge polynomial
        non_zero_count = sum(1 for x in challenge_poly if x != 0)
        self.assertLessEqual(non_zero_count, self.dilithium_sig.TAU)


if __name__ == '__main__':
    unittest.main()
