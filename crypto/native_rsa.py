#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
原生RSA算法实现
包括密钥生成、加密、解密、签名和验证
"""

import secrets
import hashlib
import struct
from typing import Tuple, Optional


class NativeRSA:
    """原生RSA算法实现"""
    
    def __init__(self, n: Optional[int] = None, e: Optional[int] = None, d: Optional[int] = None, 
                 p: Optional[int] = None, q: Optional[int] = None):
        """
        初始化RSA
        
        Args:
            n: 模数
            e: 公钥指数
            d: 私钥指数
            p, q: 素数因子
        """
        self.n = n
        self.e = e
        self.d = d
        self.p = p
        self.q = q
        
        # 计算CRT参数
        if p and q and d:
            self.dp = d % (p - 1)
            self.dq = d % (q - 1)
            self.qinv = self._mod_inverse(q, p)
    
    @staticmethod
    def _is_prime(n: int, k: int = 10) -> bool:
        """Miller-Rabin素性测试"""
        if n < 2:
            return False
        if n == 2 or n == 3:
            return True
        if n % 2 == 0:
            return False
        
        # 写成 n-1 = d * 2^r 的形式
        r = 0
        d = n - 1
        while d % 2 == 0:
            r += 1
            d //= 2
        
        # Miller-Rabin测试
        for _ in range(k):
            a = secrets.randbelow(n - 3) + 2
            x = pow(a, d, n)
            
            if x == 1 or x == n - 1:
                continue
            
            for _ in range(r - 1):
                x = pow(x, 2, n)
                if x == n - 1:
                    break
            else:
                return False
        
        return True
    
    @staticmethod
    def _generate_prime(bits: int) -> int:
        """生成指定位数的素数"""
        while True:
            # 生成奇数
            n = secrets.randbits(bits)
            n |= (1 << bits - 1) | 1  # 设置最高位和最低位为1
            
            if NativeRSA._is_prime(n):
                return n
    
    @staticmethod
    def _gcd(a: int, b: int) -> int:
        """计算最大公约数"""
        while b:
            a, b = b, a % b
        return a
    
    @staticmethod
    def _extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
        """扩展欧几里得算法"""
        if a == 0:
            return b, 0, 1
        
        gcd, x1, y1 = NativeRSA._extended_gcd(b % a, a)
        x = y1 - (b // a) * x1
        y = x1
        
        return gcd, x, y
    
    @staticmethod
    def _mod_inverse(a: int, m: int) -> int:
        """计算模逆"""
        gcd, x, _ = NativeRSA._extended_gcd(a, m)
        if gcd != 1:
            raise ValueError("Modular inverse does not exist")
        return (x % m + m) % m
    
    def generate_keypair(self, key_size: int = 2048) -> Tuple[Tuple[int, int], Tuple[int, int]]:
        """
        生成RSA密钥对
        
        Args:
            key_size: 密钥长度（位）
            
        Returns:
            ((n, e), (n, d)): 公钥和私钥
        """
        # 生成两个素数
        p = self._generate_prime(key_size // 2)
        q = self._generate_prime(key_size // 2)
        
        # 确保p != q
        while p == q:
            q = self._generate_prime(key_size // 2)
        
        # 计算n和φ(n)
        n = p * q
        phi_n = (p - 1) * (q - 1)
        
        # 选择公钥指数e
        e = 65537  # 常用的公钥指数
        if self._gcd(e, phi_n) != 1:
            # 如果65537与φ(n)不互质，选择其他值
            e = 3
            while self._gcd(e, phi_n) != 1:
                e += 2
        
        # 计算私钥指数d
        d = self._mod_inverse(e, phi_n)
        
        # 保存参数
        self.n = n
        self.e = e
        self.d = d
        self.p = p
        self.q = q
        self.dp = d % (p - 1)
        self.dq = d % (q - 1)
        self.qinv = self._mod_inverse(q, p)
        
        return ((n, e), (n, d))
    
    def _mod_exp(self, base: int, exp: int, mod: int) -> int:
        """模幂运算（快速幂）"""
        result = 1
        base = base % mod
        
        while exp > 0:
            if exp % 2 == 1:
                result = (result * base) % mod
            exp = exp >> 1
            base = (base * base) % mod
        
        return result
    
    def _crt_decrypt(self, ciphertext: int) -> int:
        """使用中国剩余定理加速解密"""
        if not all([self.p, self.q, self.dp, self.dq, self.qinv]):
            raise ValueError("CRT parameters not available")
        
        # 计算 m1 = c^dp mod p 和 m2 = c^dq mod q
        m1 = self._mod_exp(ciphertext, self.dp, self.p)
        m2 = self._mod_exp(ciphertext, self.dq, self.q)
        
        # 使用CRT合并结果
        h = (self.qinv * (m1 - m2)) % self.p
        m = m2 + h * self.q
        
        return m
    
    def encrypt(self, plaintext: int) -> int:
        """RSA加密"""
        if not self.n or not self.e:
            raise ValueError("Public key not set")
        
        if plaintext >= self.n:
            raise ValueError("Plaintext too large")
        
        return self._mod_exp(plaintext, self.e, self.n)
    
    def decrypt(self, ciphertext: int) -> int:
        """RSA解密"""
        if not self.n or not self.d:
            raise ValueError("Private key not set")
        
        if ciphertext >= self.n:
            raise ValueError("Ciphertext too large")
        
        # 如果有CRT参数，使用CRT加速
        if all([self.p, self.q, self.dp, self.dq, self.qinv]):
            return self._crt_decrypt(ciphertext)
        else:
            return self._mod_exp(ciphertext, self.d, self.n)
    
    def sign(self, message_hash: int) -> int:
        """RSA签名（实际上是用私钥"解密"）"""
        return self.decrypt(message_hash)
    
    def verify(self, signature: int, message_hash: int) -> bool:
        """RSA验证签名"""
        try:
            decrypted_hash = self.encrypt(signature)
            return decrypted_hash == message_hash
        except Exception:
            return False
    
    def _pkcs1_pad(self, message: bytes, key_size: int, block_type: int = 2) -> bytes:
        """PKCS#1 v1.5填充"""
        if len(message) > key_size - 11:
            raise ValueError("Message too long for key size")
        
        padding_length = key_size - len(message) - 3
        
        if block_type == 1:  # 签名填充
            padding = b'\xff' * padding_length
        elif block_type == 2:  # 加密填充
            padding = bytes(secrets.randbelow(255) + 1 for _ in range(padding_length))
        else:
            raise ValueError("Invalid block type")
        
        return b'\x00' + bytes([block_type]) + padding + b'\x00' + message
    
    def _pkcs1_unpad(self, padded_message: bytes, block_type: int = 2) -> bytes:
        """PKCS#1 v1.5去填充"""
        if len(padded_message) < 11:
            raise ValueError("Invalid padded message length")
        
        if padded_message[0] != 0:
            raise ValueError("Invalid padding")
        
        if padded_message[1] != block_type:
            raise ValueError("Invalid block type")
        
        # 找到填充结束位置
        separator_index = -1
        for i in range(2, len(padded_message)):
            if padded_message[i] == 0:
                separator_index = i
                break
        
        if separator_index == -1 or separator_index < 10:
            raise ValueError("Invalid padding")

        padding = padded_message[2:separator_index]
        if block_type == 1 and padding != b"\xff" * len(padding):
            raise ValueError("Invalid padding")
        if block_type == 2 and any(byte == 0 for byte in padding):
            raise ValueError("Invalid padding")
        
        return padded_message[separator_index + 1:]
    
    def encrypt_bytes(self, plaintext: bytes) -> bytes:
        """加密字节数据"""
        if not self.n:
            raise ValueError("Key not set")
        
        key_size = (self.n.bit_length() + 7) // 8
        
        # PKCS#1填充
        padded = self._pkcs1_pad(plaintext, key_size, block_type=2)
        
        # 转换为整数并加密
        plaintext_int = int.from_bytes(padded, 'big')
        ciphertext_int = self.encrypt(plaintext_int)
        
        # 转换回字节
        return ciphertext_int.to_bytes(key_size, 'big')
    
    def decrypt_bytes(self, ciphertext: bytes) -> bytes:
        """解密字节数据"""
        if not self.n:
            raise ValueError("Key not set")
        
        # 转换为整数并解密
        ciphertext_int = int.from_bytes(ciphertext, 'big')
        plaintext_int = self.decrypt(ciphertext_int)
        
        # 转换回字节并去填充
        key_size = (self.n.bit_length() + 7) // 8
        padded = plaintext_int.to_bytes(key_size, 'big')
        
        return self._pkcs1_unpad(padded, block_type=2)
    
    def sign_bytes(self, message: bytes, hash_algorithm: str = 'sha256') -> bytes:
        """签名字节数据"""
        # 计算消息哈希
        if hash_algorithm == 'sha256':
            hash_obj = hashlib.sha256(message)
        elif hash_algorithm == 'sha1':
            hash_obj = hashlib.sha1(message)
        else:
            raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}")
        
        message_hash = hash_obj.digest()
        
        # 添加ASN.1 DigestInfo结构（简化版）
        if hash_algorithm == 'sha256':
            digest_info = b'\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20' + message_hash
        elif hash_algorithm == 'sha1':
            digest_info = b'\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14' + message_hash
        else:
            digest_info = message_hash
        
        key_size = (self.n.bit_length() + 7) // 8
        
        # PKCS#1填充
        padded = self._pkcs1_pad(digest_info, key_size, block_type=1)
        
        # 转换为整数并签名
        padded_int = int.from_bytes(padded, 'big')
        signature_int = self.sign(padded_int)
        
        # 转换回字节
        return signature_int.to_bytes(key_size, 'big')
    
    def verify_bytes(self, signature: bytes, message: bytes, hash_algorithm: str = 'sha256') -> bool:
        """验证字节数据的签名"""
        try:
            # 转换签名为整数
            signature_int = int.from_bytes(signature, 'big')
            
            # 验证签名（用公钥"加密"）
            decrypted_int = self.encrypt(signature_int)
            
            # 转换回字节并去填充
            key_size = (self.n.bit_length() + 7) // 8
            padded = decrypted_int.to_bytes(key_size, 'big')
            digest_info = self._pkcs1_unpad(padded, block_type=1)
            
            # 计算消息哈希
            if hash_algorithm == 'sha256':
                hash_obj = hashlib.sha256(message)
                expected_digest_info = b'\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20' + hash_obj.digest()
            elif hash_algorithm == 'sha1':
                hash_obj = hashlib.sha1(message)
                expected_digest_info = b'\x30\x21\x30\x09\x06\x05\x2b\x0e\x03\x02\x1a\x05\x00\x04\x14' + hash_obj.digest()
            else:
                expected_digest_info = hash_obj.digest()
            
            return digest_info == expected_digest_info
        
        except Exception:
            return False


def test_native_rsa():
    """测试原生RSA实现"""
    print("测试原生RSA实现...")
    
    # 创建RSA实例并生成密钥对
    rsa = NativeRSA()
    public_key, private_key = rsa.generate_keypair(1024)  # 使用较小的密钥用于测试
    
    print(f"公钥: (n={public_key[0]}, e={public_key[1]})")
    print(f"私钥: (n={private_key[0]}, d={private_key[1]})")
    
    # 测试整数加密/解密
    plaintext_int = 12345
    ciphertext_int = rsa.encrypt(plaintext_int)
    decrypted_int = rsa.decrypt(ciphertext_int)
    
    print(f"\n整数加密测试:")
    print(f"原文: {plaintext_int}")
    print(f"密文: {ciphertext_int}")
    print(f"解密: {decrypted_int}")
    print(f"整数测试: {'通过' if plaintext_int == decrypted_int else '失败'}")
    
    # 测试字节加密/解密
    plaintext_bytes = b"Hello, RSA!"
    ciphertext_bytes = rsa.encrypt_bytes(plaintext_bytes)
    decrypted_bytes = rsa.decrypt_bytes(ciphertext_bytes)
    
    print(f"\n字节加密测试:")
    print(f"原文: {plaintext_bytes}")
    print(f"密文长度: {len(ciphertext_bytes)} bytes")
    print(f"解密: {decrypted_bytes}")
    print(f"字节测试: {'通过' if plaintext_bytes == decrypted_bytes else '失败'}")
    
    # 测试签名/验证
    message = b"This is a test message for RSA signature."
    signature = rsa.sign_bytes(message)
    is_valid = rsa.verify_bytes(signature, message)
    
    print(f"\n签名测试:")
    print(f"消息: {message}")
    print(f"签名长度: {len(signature)} bytes")
    print(f"验证结果: {is_valid}")
    print(f"签名测试: {'通过' if is_valid else '失败'}")
    
    # 测试错误消息的验证
    wrong_message = b"This is a wrong message."
    is_valid_wrong = rsa.verify_bytes(signature, wrong_message)
    print(f"错误消息验证: {'通过' if not is_valid_wrong else '失败'}")


if __name__ == "__main__":
    test_native_rsa()
