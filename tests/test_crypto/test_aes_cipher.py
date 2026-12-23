"""
Test cases for AES cipher implementation.
"""
import unittest
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.backends import default_backend
import sys
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from aes_cipher import AESCipher


class TestAESCipher(unittest.TestCase):
    """Test cases for AES cipher."""
    
    def setUp(self):
        """Set up test fixtures."""
        self.key_128 = os.urandom(16)
        self.key_192 = os.urandom(24)
        self.key_256 = os.urandom(32)
        self.plaintext = b"Hello, World! This is a test message for AES encryption."
        self.short_plaintext = b"Hello!"
    
    def test_key_validation(self):
        """Test key validation."""
        # Valid keys
        AESCipher(self.key_128)
        AESCipher(self.key_192)
        AESCipher(self.key_256)
        
        # Invalid key length
        with self.assertRaises(ValueError):
            AESCipher(os.urandom(15))
        with self.assertRaises(ValueError):
            AESCipher(os.urandom(17))
    
    def test_ecb_mode(self):
        """Test ECB mode encryption/decryption."""
        cipher = AESCipher(self.key_128, 'ECB')
        
        # Encrypt
        ciphertext = cipher.encrypt(self.plaintext)
        
        # Decrypt
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.plaintext)
        
        # Compare with standard library
        std_cipher = Cipher(algorithms.AES(self.key_128), modes.ECB(), backend=default_backend())
        std_encryptor = std_cipher.encryptor()
        
        padder = padding.PKCS7(128).padder()
        padded_data = padder.update(self.plaintext) + padder.finalize()
        std_ciphertext = std_encryptor.update(padded_data) + std_encryptor.finalize()
        
        self.assertEqual(ciphertext, std_ciphertext)
    
    def test_cbc_mode(self):
        """Test CBC mode encryption/decryption."""
        cipher = AESCipher(self.key_128, 'CBC')
        
        # Test with auto-generated IV
        ciphertext = cipher.encrypt(self.plaintext)
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.plaintext)
        
        # Test with provided IV
        iv = os.urandom(16)
        ciphertext_with_iv = cipher.encrypt(self.plaintext, iv)
        decrypted_with_iv = cipher.decrypt(ciphertext_with_iv, iv)
        self.assertEqual(decrypted_with_iv, self.plaintext)
    
    def test_ctr_mode(self):
        """Test CTR mode encryption/decryption."""
        cipher = AESCipher(self.key_128, 'CTR')
        
        ciphertext = cipher.encrypt(self.plaintext)
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.plaintext)
    
    def test_gcm_mode(self):
        """Test GCM mode encryption/decryption."""
        cipher = AESCipher(self.key_128, 'GCM')
        
        ciphertext = cipher.encrypt(self.plaintext)
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.plaintext)
    
    def test_different_key_sizes(self):
        """Test different AES key sizes."""
        for key in [self.key_128, self.key_192, self.key_256]:
            cipher = AESCipher(key, 'CBC')
            ciphertext = cipher.encrypt(self.plaintext)
            decrypted = cipher.decrypt(ciphertext)
            self.assertEqual(decrypted, self.plaintext)
    
    def test_short_plaintext(self):
        """Test encryption of short plaintext."""
        cipher = AESCipher(self.key_128, 'CBC')
        ciphertext = cipher.encrypt(self.short_plaintext)
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, self.short_plaintext)
    
    def test_empty_plaintext(self):
        """Test encryption of empty plaintext."""
        cipher = AESCipher(self.key_128, 'CBC')
        ciphertext = cipher.encrypt(b'')
        decrypted = cipher.decrypt(ciphertext)
        self.assertEqual(decrypted, b'')


if __name__ == '__main__':
    unittest.main()
