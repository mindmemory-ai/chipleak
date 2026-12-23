#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
原生ECC (椭圆曲线密码学) 算法实现
实现secp256r1 (P-256) 椭圆曲线上的ECDSA签名算法
"""

import hashlib
import secrets
import struct
from typing import Tuple, Optional


class Point:
    """椭圆曲线上的点"""
    
    def __init__(self, x: Optional[int], y: Optional[int]):
        self.x = x
        self.y = y
        self.is_infinity = (x is None and y is None)
    
    def __eq__(self, other):
        if not isinstance(other, Point):
            return False
        return self.x == other.x and self.y == other.y and self.is_infinity == other.is_infinity
    
    def __repr__(self):
        if self.is_infinity:
            return "Point(∞)"
        return f"Point({self.x}, {self.y})"


class NativeECC:
    """原生ECC算法实现 - secp256r1 (P-256)"""
    
    # secp256r1 参数
    P = 0xffffffff00000001000000000000000000000000ffffffffffffffffffffffff
    A = 0xffffffff00000001000000000000000000000000fffffffffffffffffffffffc
    B = 0x5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b
    N = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551
    GX = 0x6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296
    GY = 0x4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5
    
    def __init__(self):
        """初始化ECC"""
        self.G = Point(self.GX, self.GY)  # 基点
    
    def _mod_inverse(self, a: int, m: int) -> int:
        """计算模逆"""
        def extended_gcd(a: int, b: int) -> Tuple[int, int, int]:
            if a == 0:
                return b, 0, 1
            gcd, x1, y1 = extended_gcd(b % a, a)
            x = y1 - (b // a) * x1
            y = x1
            return gcd, x, y
        
        gcd, x, _ = extended_gcd(a % m, m)
        if gcd != 1:
            raise ValueError("Modular inverse does not exist")
        return (x % m + m) % m
    
    def _point_double(self, point: Point) -> Point:
        """椭圆曲线点倍乘"""
        if point.is_infinity:
            return Point(None, None)
        
        if point.y == 0:
            return Point(None, None)
        
        # λ = (3x₁² + a) / (2y₁)
        numerator = (3 * point.x * point.x + self.A) % self.P
        denominator = (2 * point.y) % self.P
        lambda_val = (numerator * self._mod_inverse(denominator, self.P)) % self.P
        
        # x₃ = λ² - 2x₁
        x3 = (lambda_val * lambda_val - 2 * point.x) % self.P
        
        # y₃ = λ(x₁ - x₃) - y₁
        y3 = (lambda_val * (point.x - x3) - point.y) % self.P
        
        return Point(x3, y3)
    
    def _point_add(self, p1: Point, p2: Point) -> Point:
        """椭圆曲线点加法"""
        if p1.is_infinity:
            return p2
        if p2.is_infinity:
            return p1
        
        if p1.x == p2.x:
            if p1.y == p2.y:
                return self._point_double(p1)
            else:
                return Point(None, None)  # 无穷远点
        
        # λ = (y₂ - y₁) / (x₂ - x₁)
        numerator = (p2.y - p1.y) % self.P
        denominator = (p2.x - p1.x) % self.P
        lambda_val = (numerator * self._mod_inverse(denominator, self.P)) % self.P
        
        # x₃ = λ² - x₁ - x₂
        x3 = (lambda_val * lambda_val - p1.x - p2.x) % self.P
        
        # y₃ = λ(x₁ - x₃) - y₁
        y3 = (lambda_val * (p1.x - x3) - p1.y) % self.P
        
        return Point(x3, y3)
    
    def _scalar_multiply(self, k: int, point: Point) -> Point:
        """标量乘法 k*P"""
        if k == 0:
            return Point(None, None)
        
        if k == 1:
            return point
        
        # 使用二进制方法
        result = Point(None, None)  # 无穷远点
        addend = point
        
        while k:
            if k & 1:
                result = self._point_add(result, addend)
            addend = self._point_double(addend)
            k >>= 1
        
        return result
    
    def generate_keypair(self) -> Tuple[int, Point]:
        """
        生成ECC密钥对
        
        Returns:
            (private_key, public_key): 私钥是整数，公钥是椭圆曲线上的点
        """
        # 生成随机私钥
        private_key = secrets.randbelow(self.N - 1) + 1
        
        # 计算公钥 Q = d*G
        public_key = self._scalar_multiply(private_key, self.G)
        
        return private_key, public_key
    
    def _hash_to_int(self, message: bytes, hash_algorithm: str = 'sha256') -> int:
        """将消息哈希转换为整数"""
        if hash_algorithm == 'sha256':
            hash_obj = hashlib.sha256(message)
        elif hash_algorithm == 'sha1':
            hash_obj = hashlib.sha1(message)
        else:
            raise ValueError(f"Unsupported hash algorithm: {hash_algorithm}")
        
        hash_bytes = hash_obj.digest()
        hash_int = int.from_bytes(hash_bytes, 'big')
        
        # 如果哈希值比曲线阶数大，截断到曲线阶数的位长度
        bit_length = self.N.bit_length()
        if hash_int.bit_length() > bit_length:
            hash_int >>= (hash_int.bit_length() - bit_length)
        
        return hash_int
    
    def sign(self, message: bytes, private_key: int, hash_algorithm: str = 'sha256') -> Tuple[int, int]:
        """
        ECDSA签名
        
        Args:
            message: 要签名的消息
            private_key: 私钥
            hash_algorithm: 哈希算法
            
        Returns:
            (r, s): 签名对
        """
        # 计算消息哈希
        z = self._hash_to_int(message, hash_algorithm)
        
        while True:
            # 生成随机数k
            k = secrets.randbelow(self.N - 1) + 1
            
            # 计算 (x₁, y₁) = k*G
            point = self._scalar_multiply(k, self.G)
            if point.is_infinity:
                continue
            
            # r = x₁ mod n
            r = point.x % self.N
            if r == 0:
                continue
            
            # s = k⁻¹(z + r*d) mod n
            k_inv = self._mod_inverse(k, self.N)
            s = (k_inv * (z + r * private_key)) % self.N
            if s == 0:
                continue
            
            return r, s
    
    def verify(self, message: bytes, signature: Tuple[int, int], public_key: Point, 
               hash_algorithm: str = 'sha256') -> bool:
        """
        ECDSA签名验证
        
        Args:
            message: 原始消息
            signature: 签名对 (r, s)
            public_key: 公钥点
            hash_algorithm: 哈希算法
            
        Returns:
            True if signature is valid, False otherwise
        """
        try:
            r, s = signature
            
            # 检查签名参数范围
            if not (1 <= r < self.N and 1 <= s < self.N):
                return False
            
            # 计算消息哈希
            z = self._hash_to_int(message, hash_algorithm)
            
            # 计算 w = s⁻¹ mod n
            w = self._mod_inverse(s, self.N)
            
            # 计算 u₁ = zw mod n 和 u₂ = rw mod n
            u1 = (z * w) % self.N
            u2 = (r * w) % self.N
            
            # 计算 (x₁, y₁) = u₁*G + u₂*Q
            point1 = self._scalar_multiply(u1, self.G)
            point2 = self._scalar_multiply(u2, public_key)
            point = self._point_add(point1, point2)
            
            if point.is_infinity:
                return False
            
            # 验证 r ≡ x₁ (mod n)
            return r == (point.x % self.N)
        
        except Exception:
            return False
    
    def point_to_bytes(self, point: Point, compressed: bool = False) -> bytes:
        """将椭圆曲线点转换为字节"""
        if point.is_infinity:
            return b'\x00'
        
        if compressed:
            # 压缩格式：0x02/0x03 + x坐标
            prefix = 0x02 if point.y % 2 == 0 else 0x03
            return bytes([prefix]) + point.x.to_bytes(32, 'big')
        else:
            # 未压缩格式：0x04 + x坐标 + y坐标
            return b'\x04' + point.x.to_bytes(32, 'big') + point.y.to_bytes(32, 'big')
    
    def bytes_to_point(self, data: bytes) -> Point:
        """将字节转换为椭圆曲线点"""
        if len(data) == 1 and data[0] == 0x00:
            return Point(None, None)  # 无穷远点
        
        if len(data) == 33 and data[0] in [0x02, 0x03]:
            # 压缩格式
            x = int.from_bytes(data[1:], 'big')
            
            # 计算 y² = x³ + ax + b
            y_squared = (x * x * x + self.A * x + self.B) % self.P
            
            # 计算平方根
            y = pow(y_squared, (self.P + 1) // 4, self.P)
            
            # 选择正确的y值
            if (y % 2) != (data[0] - 0x02):
                y = self.P - y
            
            return Point(x, y)
        
        elif len(data) == 65 and data[0] == 0x04:
            # 未压缩格式
            x = int.from_bytes(data[1:33], 'big')
            y = int.from_bytes(data[33:65], 'big')
            return Point(x, y)
        
        else:
            raise ValueError("Invalid point format")
    
    def signature_to_bytes(self, signature: Tuple[int, int]) -> bytes:
        """将签名转换为字节（DER格式简化版）"""
        r, s = signature
        r_bytes = r.to_bytes(32, 'big')
        s_bytes = s.to_bytes(32, 'big')
        return r_bytes + s_bytes
    
    def bytes_to_signature(self, data: bytes) -> Tuple[int, int]:
        """将字节转换为签名"""
        if len(data) != 64:
            raise ValueError("Invalid signature length")
        
        r = int.from_bytes(data[:32], 'big')
        s = int.from_bytes(data[32:], 'big')
        return r, s


def test_native_ecc():
    """测试原生ECC实现"""
    print("测试原生ECC实现...")
    
    # 创建ECC实例
    ecc = NativeECC()
    
    # 生成密钥对
    private_key, public_key = ecc.generate_keypair()
    
    print(f"私钥: {private_key}")
    print(f"公钥: {public_key}")
    
    # 测试签名和验证
    message = b"Hello, ECC!"
    signature = ecc.sign(message, private_key)
    is_valid = ecc.verify(message, signature, public_key)
    
    print(f"\n签名测试:")
    print(f"消息: {message}")
    print(f"签名: r={signature[0]}, s={signature[1]}")
    print(f"验证结果: {is_valid}")
    print(f"签名测试: {'通过' if is_valid else '失败'}")
    
    # 测试错误消息的验证
    wrong_message = b"Wrong message"
    is_valid_wrong = ecc.verify(wrong_message, signature, public_key)
    print(f"错误消息验证: {'通过' if not is_valid_wrong else '失败'}")
    
    # 测试点的序列化和反序列化
    public_key_bytes = ecc.point_to_bytes(public_key)
    recovered_public_key = ecc.bytes_to_point(public_key_bytes)
    
    print(f"\n点序列化测试:")
    print(f"原始公钥: {public_key}")
    print(f"序列化长度: {len(public_key_bytes)} bytes")
    print(f"恢复公钥: {recovered_public_key}")
    print(f"序列化测试: {'通过' if public_key == recovered_public_key else '失败'}")
    
    # 测试签名的序列化和反序列化
    signature_bytes = ecc.signature_to_bytes(signature)
    recovered_signature = ecc.bytes_to_signature(signature_bytes)
    
    print(f"\n签名序列化测试:")
    print(f"原始签名: {signature}")
    print(f"序列化长度: {len(signature_bytes)} bytes")
    print(f"恢复签名: {recovered_signature}")
    print(f"序列化测试: {'通过' if signature == recovered_signature else '失败'}")


if __name__ == "__main__":
    test_native_ecc()
