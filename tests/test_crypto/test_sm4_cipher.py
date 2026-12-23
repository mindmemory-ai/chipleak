"""
Test cases for SM4 cipher implementation.
"""
import unittest
import os
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from sm4_cipher import SM4Cipher


class TestSM4Cipher(unittest.TestCase):
    """Test cases for SM4 cipher."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.key = os.urandom(16)
        self.plaintext = b"Hello, World! This is a test message for SM4 encryption."
        self.short_plaintext = b"Hello!"
        
        # Known test vector for SM4
        self.test_key = bytes.fromhex('0123456789abcdeffedcba9876543210')
        self.test_plaintext = bytes.fromhex('0123456789abcdeffedcba9876543210')
        self.expected_ciphertext = bytes.fromhex('681edf34d206965e86b3e94f536e4246')
    
    def test_key_validation(self):
        """Test key validation."""
        # Valid key
        SM4Cipher(self.key)
        
        # Invalid key lengths
        with self.assertRaises(ValueError):
            SM4Cipher(os.urandom(15))
        with self.assertRaises(ValueError):
            SM4Cipher(os.urandom(17))
    
    def test_known_vector(self):
        """Test with known SM4 test vector."""
        cipher = SM4Cipher(self.test_key, 'ECB')
        
        # Test single block encryption
        result = cipher._encrypt_block(self.test_plaintext)
        self.assertEqual(result, self.expected_ciphertext)
        
        # Test single block decryption
        decrypted = cipher._decrypt_block(self.expected_ciphertext)
        self.assertEqual(decrypted, self.test_plaintext)
    
    def test_ecb_mode(self):
        """Test ECB mode encryption/decryption."""
        cipher = SM4Cipher(self.key, 'ECB')
        
        # Encrypt
        ciphertext = cipher.encrypt(self.plaintext)
        
        # Decrypt
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.plaintext)
    
    def test_cbc_mode(self):
        """Test CBC mode encryption/decryption."""
        cipher = SM4Cipher(self.key, 'CBC')
        
        # Test with auto-generated IV
        ciphertext = cipher.encrypt(self.plaintext)
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.plaintext)
        
        # Test with provided IV
        iv = os.urandom(16)
        ciphertext_with_iv = cipher.encrypt(self.plaintext, iv)
        decrypted_with_iv = cipher.decrypt(ciphertext_with_iv, iv)
        self.assertEqual(decrypted_with_iv, self.plaintext)
    
    def test_short_plaintext(self):
        """Test encryption of short plaintext."""
        cipher = SM4Cipher(self.key, 'CBC')
        ciphertext = cipher.encrypt(self.short_plaintext)
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.short_plaintext)
    
    def test_empty_plaintext(self):
        """Test encryption of empty plaintext."""
        cipher = SM4Cipher(self.key, 'CBC')
        ciphertext = cipher.encrypt(b'')
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, b'')
    
    def test_padding(self):
        """Test PKCS7 padding functionality."""
        cipher = SM4Cipher(self.key, 'ECB')
        
        # Test padding
        data = b"Hello"
        padded = cipher._pad_pkcs7(data)
        self.assertEqual(len(padded) % 16, 0)
        
        # Test unpadding
        unpadded = cipher._unpad_pkcs7(padded)
        self.assertEqual(unpadded, data)
    
    def test_round_keys(self):
        """Test key expansion."""
        cipher = SM4Cipher(self.test_key, 'ECB')
        self.assertEqual(len(cipher.round_keys), 32)
        self.assertIsInstance(cipher.round_keys[0], int)


if __name__ == '__main__':
    unittest.main()
