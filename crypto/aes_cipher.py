"""AES symmetric encryption implementation."""
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.backends import default_backend
    from cryptography.hazmat.primitives import padding
    CRYPTOGRAPHY_AVAILABLE = True
except ImportError:
    CRYPTOGRAPHY_AVAILABLE = False
    
import hmac
import os
from typing import Optional
try:
    from .base_crypto import SymmetricCipher
except ImportError:
    from base_crypto import SymmetricCipher


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(first ^ second for first, second in zip(left, right))


def _pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def _pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data:
        raise ValueError("Invalid padding")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Invalid padding")
    return data[:-pad_len]


def _gf128_mul(left: int, right: int) -> int:
    reduction = 0xE1000000000000000000000000000000
    result = 0
    value = right
    for shift in range(128):
        if (left >> (127 - shift)) & 1:
            result ^= value
        if value & 1:
            value = (value >> 1) ^ reduction
        else:
            value >>= 1
    return result


def _ghash(hash_key: int, *parts: bytes) -> int:
    state = 0
    for part in parts:
        padded = part + b"\x00" * ((16 - len(part) % 16) % 16)
        for offset in range(0, len(padded), 16):
            block = int.from_bytes(padded[offset:offset + 16], "big")
            state = _gf128_mul(state ^ block, hash_key)
    return state


def _inc32(block: bytes) -> bytes:
    counter = (int.from_bytes(block[-4:], "big") + 1) & 0xFFFFFFFF
    return block[:-4] + counter.to_bytes(4, "big")


def _gcm_j0(aes, iv: bytes, hash_key: int) -> bytes:
    if len(iv) < 1:
        raise ValueError("GCM IV must be at least 1 byte")
    if len(iv) == 12:
        return iv + b"\x00\x00\x00\x01"
    padded = iv + b"\x00" * ((16 - len(iv) % 16) % 16)
    lengths = (0).to_bytes(8, "big") + (len(iv) * 8).to_bytes(8, "big")
    return _ghash(hash_key, padded, lengths).to_bytes(16, "big")


class AESCipher(SymmetricCipher):
    """AES encryption implementation."""
    
    BLOCK_SIZE = 16  # AES block size in bytes
    VALID_KEY_SIZES = [16, 24, 32]  # 128, 192, 256 bits
    
    # 配置开关：是否使用cryptography库
    USE_CRYPTOGRAPHY = True  # 默认使用cryptography库
    
    def __init__(self, key: bytes, mode: str = 'CBC'):
        """
        Initialize AES cipher.
        
        Args:
            key: AES key (16, 24, or 32 bytes)
            mode: Cipher mode (ECB, CBC, CTR, GCM)
        """
        self.mode = mode.upper()
        
        # 检查是否可以使用cryptography库
        if self.USE_CRYPTOGRAPHY and not CRYPTOGRAPHY_AVAILABLE:
            raise ImportError("cryptography library not available but USE_CRYPTOGRAPHY is True")
        
        super().__init__(key, mode)
    
    def _validate_key(self) -> None:
        """Validate AES key length."""
        if len(self.key) not in self.VALID_KEY_SIZES:
            raise ValueError(f"Invalid AES key size. Must be one of {self.VALID_KEY_SIZES} bytes")
    
    def _get_cipher_mode(self, iv: Optional[bytes] = None):
        """Get cipher mode object based on mode string."""
        if self.mode == 'ECB':
            return modes.ECB()
        elif self.mode == 'CBC':
            if iv is None:
                iv = os.urandom(self.BLOCK_SIZE)
            return modes.CBC(iv), iv
        elif self.mode == 'CTR':
            if iv is None:
                iv = os.urandom(self.BLOCK_SIZE)
            return modes.CTR(iv), iv
        elif self.mode == 'GCM':
            if iv is None:
                iv = os.urandom(12)  # GCM typically uses 96-bit IV
            return modes.GCM(iv), iv
        else:
            raise ValueError(f"Unsupported mode: {self.mode}")
    
    def encrypt(self, plaintext: bytes, iv: Optional[bytes] = None) -> bytes:
        """
        Encrypt plaintext using AES.
        
        Args:
            plaintext: Data to encrypt
            iv: Initialization vector
            
        Returns:
            Encrypted data (IV + ciphertext for modes that need IV)
        """
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
            return self._encrypt_with_cryptography(plaintext, iv)
        else:
            return self._encrypt_native(plaintext, iv)
    
    def _encrypt_with_cryptography(self, plaintext: bytes, iv: Optional[bytes] = None) -> bytes:
        """使用cryptography库加密"""
        if self.mode == 'ECB':
            cipher_mode = self._get_cipher_mode()
            generated_iv = None
            user_provided_iv = False
        else:
            user_provided_iv = (iv is not None)
            cipher_mode, generated_iv = self._get_cipher_mode(iv)
        
        cipher = Cipher(algorithms.AES(self.key), cipher_mode, backend=default_backend())
        encryptor = cipher.encryptor()
        
        # Add PKCS7 padding for block modes
        if self.mode in ['ECB', 'CBC']:
            padder = padding.PKCS7(self.BLOCK_SIZE * 8).padder()
            padded_data = padder.update(plaintext)
            padded_data += padder.finalize()
            ciphertext = encryptor.update(padded_data) + encryptor.finalize()
        else:
            ciphertext = encryptor.update(plaintext) + encryptor.finalize()
        
        # For GCM mode, append the authentication tag
        if self.mode == 'GCM':
            ciphertext += encryptor.tag
        
        # Prepend IV for modes that use it (只有自动生成IV时才前置)
        if generated_iv is not None and not user_provided_iv:
            return generated_iv + ciphertext
        else:
            return ciphertext
    
    def _native_block_cipher(self):
        try:
            from .native_aes import NativeAES
        except ImportError:
            from native_aes import NativeAES
        return NativeAES(self.key)

    def _encrypt_native(self, plaintext: bytes, iv: Optional[bytes] = None) -> bytes:
        """使用原生Python实现加密。"""
        aes = self._native_block_cipher()
        if self.mode == "ECB":
            return aes.encrypt(plaintext)
        if self.mode not in ("CBC", "CTR", "GCM"):
            raise ValueError(f"Unsupported mode: {self.mode}")
        generated = iv is None
        if generated:
            iv = os.urandom(12 if self.mode == "GCM" else self.BLOCK_SIZE)
        ciphertext = self._encrypt_native_with_iv(aes, plaintext, iv)
        if generated:
            return iv + ciphertext
        return ciphertext

    def _encrypt_native_with_iv(self, aes, plaintext: bytes, iv: bytes) -> bytes:
        if self.mode == "CBC":
            if len(iv) != self.BLOCK_SIZE:
                raise ValueError("CBC IV must be 16 bytes")
            padded = _pkcs7_pad(plaintext, self.BLOCK_SIZE)
            previous = iv
            output = bytearray()
            for offset in range(0, len(padded), self.BLOCK_SIZE):
                block = _xor_bytes(padded[offset:offset + self.BLOCK_SIZE], previous)
                previous = aes.encrypt_block(block)
                output.extend(previous)
            return bytes(output)
        if self.mode == "CTR":
            if len(iv) != self.BLOCK_SIZE:
                raise ValueError("CTR nonce must be 16 bytes")
            counter = int.from_bytes(iv, "big")
            output = bytearray()
            for offset in range(0, len(plaintext), self.BLOCK_SIZE):
                stream = aes.encrypt_block(counter.to_bytes(self.BLOCK_SIZE, "big"))
                chunk = plaintext[offset:offset + self.BLOCK_SIZE]
                output.extend(_xor_bytes(chunk, stream[:len(chunk)]))
                counter = (counter + 1) % (1 << 128)
            return bytes(output)
        hash_key = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
        j0 = _gcm_j0(aes, iv, hash_key)
        counter = _inc32(j0)
        body = bytearray()
        for offset in range(0, len(plaintext), self.BLOCK_SIZE):
            stream = aes.encrypt_block(counter)
            chunk = plaintext[offset:offset + self.BLOCK_SIZE]
            body.extend(_xor_bytes(chunk, stream[:len(chunk)]))
            counter = _inc32(counter)
        ciphertext = bytes(body)
        digest = _ghash(
            hash_key,
            ciphertext,
            (0).to_bytes(8, "big") + (len(ciphertext) * 8).to_bytes(8, "big"),
        )
        tag = (digest ^ int.from_bytes(aes.encrypt_block(j0), "big")).to_bytes(16, "big")
        return ciphertext + tag
    
    def decrypt(self, ciphertext: bytes, iv: Optional[bytes] = None) -> bytes:
        """
        Decrypt ciphertext using AES.
        
        Args:
            ciphertext: Data to decrypt (may include IV at the beginning)
            iv: Initialization vector (if not included in ciphertext)
            
        Returns:
            Decrypted plaintext
        """
        if self.USE_CRYPTOGRAPHY and CRYPTOGRAPHY_AVAILABLE:
            return self._decrypt_with_cryptography(ciphertext, iv)
        else:
            return self._decrypt_native(ciphertext, iv)
    
    def _decrypt_with_cryptography(self, ciphertext: bytes, iv: Optional[bytes] = None) -> bytes:
        """使用cryptography库解密"""
        if self.mode == 'ECB':
            cipher_mode = self._get_cipher_mode()
            actual_ciphertext = ciphertext
        else:
            if iv is None:
                # Extract IV from the beginning of ciphertext
                if self.mode == 'GCM':
                    iv_size = 12
                else:
                    iv_size = self.BLOCK_SIZE
                iv = ciphertext[:iv_size]
                actual_ciphertext = ciphertext[iv_size:]
            else:
                actual_ciphertext = ciphertext
            
            cipher_mode, _ = self._get_cipher_mode(iv)
        
        # For GCM mode, extract the authentication tag
        if self.mode == 'GCM':
            tag = actual_ciphertext[-16:]  # GCM tag is 16 bytes
            actual_ciphertext = actual_ciphertext[:-16]
            cipher_mode = modes.GCM(iv, tag)
        
        cipher = Cipher(algorithms.AES(self.key), cipher_mode, backend=default_backend())
        decryptor = cipher.decryptor()
        
        plaintext = decryptor.update(actual_ciphertext) + decryptor.finalize()
        
        # Remove PKCS7 padding for block modes
        if self.mode in ['ECB', 'CBC']:
            unpadder = padding.PKCS7(self.BLOCK_SIZE * 8).unpadder()
            plaintext = unpadder.update(plaintext) + unpadder.finalize()
        
        return plaintext
    
    def _decrypt_native(self, ciphertext: bytes, iv: Optional[bytes] = None) -> bytes:
        """使用原生Python实现解密。"""
        aes = self._native_block_cipher()
        if self.mode == "ECB":
            return aes.decrypt(ciphertext)
        if self.mode not in ("CBC", "CTR", "GCM"):
            raise ValueError(f"Unsupported mode: {self.mode}")
        if iv is None:
            iv_size = 12 if self.mode == "GCM" else self.BLOCK_SIZE
            iv, ciphertext = ciphertext[:iv_size], ciphertext[iv_size:]
        if self.mode == "CBC":
            if len(iv) != self.BLOCK_SIZE:
                raise ValueError("CBC IV must be 16 bytes")
            if len(ciphertext) % self.BLOCK_SIZE:
                raise ValueError("Ciphertext length must be a multiple of 16")
            previous = iv
            output = bytearray()
            for offset in range(0, len(ciphertext), self.BLOCK_SIZE):
                block = ciphertext[offset:offset + self.BLOCK_SIZE]
                output.extend(_xor_bytes(aes.decrypt_block(block), previous))
                previous = block
            return _pkcs7_unpad(bytes(output), self.BLOCK_SIZE)
        if self.mode == "CTR":
            return self._encrypt_native_with_iv(aes, ciphertext, iv)
        if len(ciphertext) < 16:
            raise ValueError("GCM ciphertext is missing its tag")
        body, tag = ciphertext[:-16], ciphertext[-16:]
        hash_key = int.from_bytes(aes.encrypt_block(b"\x00" * 16), "big")
        j0 = _gcm_j0(aes, iv, hash_key)
        digest = _ghash(
            hash_key,
            body,
            (0).to_bytes(8, "big") + (len(body) * 8).to_bytes(8, "big"),
        )
        expected = (digest ^ int.from_bytes(aes.encrypt_block(j0), "big")).to_bytes(16, "big")
        if not hmac.compare_digest(tag, expected):
            raise ValueError("Invalid GCM tag")
        counter = _inc32(j0)
        output = bytearray()
        for offset in range(0, len(body), self.BLOCK_SIZE):
            stream = aes.encrypt_block(counter)
            chunk = body[offset:offset + self.BLOCK_SIZE]
            output.extend(_xor_bytes(chunk, stream[:len(chunk)]))
            counter = _inc32(counter)
        return bytes(output)
