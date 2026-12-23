#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
简化的椭圆曲线数学库
用于功耗仿真的小模数椭圆曲线实现

支持的曲线：
- Tiny Curve (64-bit)
- secp128r1 (128-bit)
- secp160r1 (160-bit)

优点：
1. 小模数便于快速计算
2. 真实的椭圆曲线点运算
3. 保持侧信道泄漏特性
"""

import secrets
from typing import Tuple, Optional


class SimplifiedECCPoint:
    """简化的椭圆曲线点"""
    
    def __init__(self, x: Optional[int], y: Optional[int], curve: 'SimplifiedECCCurve'):
        """
        初始化椭圆曲线点
        
        Args:
            x: x坐标（None表示无穷远点）
            y: y坐标
            curve: 所属曲线
        """
        self.x = x
        self.y = y
        self.curve = curve
        self.is_infinity = (x is None)
    
    def __repr__(self):
        if self.is_infinity:
            return "Point(∞)"
        return f"Point({hex(self.x)[:16]}, {hex(self.y)[:16]})"
    
    def double(self) -> 'SimplifiedECCPoint':
        """点倍乘：2P"""
        if self.is_infinity:
            return self
        
        curve = self.curve
        if self.y % curve.p == 0:
            return SimplifiedECCPoint(None, None, curve)
        
        # 计算斜率 λ = (3x² + a) / (2y) mod p
        numerator = (3 * self.x * self.x + curve.a) % curve.p
        denominator = (2 * self.y) % curve.p
        if denominator == 0:
            return SimplifiedECCPoint(None, None, curve)
        denominator_inv = pow(denominator, curve.p - 2, curve.p)  # 费马小定理
        lambda_val = (numerator * denominator_inv) % curve.p
        
        # 计算新点坐标
        x3 = (lambda_val * lambda_val - 2 * self.x) % curve.p
        y3 = (lambda_val * (self.x - x3) - self.y) % curve.p
        
        return SimplifiedECCPoint(x3, y3, curve)
    
    def add(self, other: 'SimplifiedECCPoint') -> 'SimplifiedECCPoint':
        """点加法：P + Q"""
        if self.curve != other.curve:
            raise ValueError("Points must be on the same curve")
        
        # 无穷远点处理
        if self.is_infinity:
            return other
        if other.is_infinity:
            return self
        
        # 相同点的加法就是倍乘
        if self.x == other.x and self.y == other.y:
            return self.double()
        
        # 互为逆元的点相加得无穷远点
        if self.x == other.x:
            return SimplifiedECCPoint(None, None, self.curve)
        
        curve = self.curve
        
        # 计算斜率 λ = (y2 - y1) / (x2 - x1) mod p
        numerator = (other.y - self.y) % curve.p
        denominator = (other.x - self.x) % curve.p
        denominator_inv = pow(denominator, curve.p - 2, curve.p)
        lambda_val = (numerator * denominator_inv) % curve.p
        
        # 计算新点坐标
        x3 = (lambda_val * lambda_val - self.x - other.x) % curve.p
        y3 = (lambda_val * (self.x - x3) - self.y) % curve.p
        
        return SimplifiedECCPoint(x3, y3, curve)
    
    def scalar_multiply(self, k: int) -> 'SimplifiedECCPoint':
        """
        标量乘法：k*P (Double-and-Add算法)
        
        这是ECC中最关键的操作，也是侧信道攻击的主要目标
        """
        if k == 0 or self.is_infinity:
            return SimplifiedECCPoint(None, None, self.curve)
        
        if k < 0:
            raise ValueError("Scalar must be non-negative")
        
        # Double-and-Add算法
        result = SimplifiedECCPoint(None, None, self.curve)  # 无穷远点
        addend = self
        
        while k:
            if k & 1:  # 如果当前位是1，执行点加法
                result = result.add(addend)
            addend = addend.double()  # 每次都执行点倍乘
            k >>= 1
        
        return result
    
    def get_x_bytes(self, byte_length: int = 16) -> bytes:
        """获取x坐标的字节表示"""
        if self.is_infinity:
            return b'\x00' * byte_length
        return self.x.to_bytes(byte_length, 'big')
    
    def get_y_bytes(self, byte_length: int = 16) -> bytes:
        """获取y坐标的字节表示"""
        if self.is_infinity:
            return b'\x00' * byte_length
        return self.y.to_bytes(byte_length, 'big')


class SimplifiedECCCurve:
    """简化的椭圆曲线"""
    
    def __init__(self, name: str, p: int, a: int, b: int, gx: int, gy: int, n: int):
        """
        初始化椭圆曲线参数
        
        Args:
            name: 曲线名称
            p: 有限域模数
            a, b: 曲线方程 y² = x³ + ax + b
            gx, gy: 基点G的坐标
            n: 基点的阶
        """
        self.name = name
        self.p = p
        self.a = a
        self.b = b
        self.gx = gx
        self.gy = gy
        self.n = n
        self.G = SimplifiedECCPoint(gx, gy, self)
        self.bit_length = p.bit_length()
        self.byte_length = (self.bit_length + 7) // 8
    
    def __repr__(self):
        return f"Curve({self.name}, {self.bit_length}-bit)"
    
    def is_on_curve(self, point: SimplifiedECCPoint) -> bool:
        """验证点是否在曲线上"""
        if point.is_infinity:
            return True
        
        # 验证 y² = x³ + ax + b (mod p)
        left = (point.y * point.y) % self.p
        right = (point.x ** 3 + self.a * point.x + self.b) % self.p
        return left == right
    
    def random_private_key(self) -> int:
        """生成随机私钥"""
        return secrets.randbelow(self.n - 1) + 1
    
    def generate_keypair(self) -> Tuple[int, SimplifiedECCPoint]:
        """生成密钥对"""
        private_key = self.random_private_key()
        public_key = self.G.scalar_multiply(private_key)
        return private_key, public_key


# 预定义的小曲线参数

def _sqrt_mod(value: int, prime: int) -> Optional[int]:
    value %= prime
    if value == 0:
        return 0
    if pow(value, (prime - 1) // 2, prime) != 1:
        return None
    if prime % 4 == 3:
        return pow(value, (prime + 1) // 4, prime)
    quotient = prime - 1
    shift = 0
    while quotient % 2 == 0:
        quotient //= 2
        shift += 1
    nonresidue = 2
    while pow(nonresidue, (prime - 1) // 2, prime) != prime - 1:
        nonresidue += 1
    remaining = shift
    root = pow(nonresidue, quotient, prime)
    trace = pow(value, quotient, prime)
    result = pow(value, (quotient + 1) // 2, prime)
    while trace != 1:
        index = 1
        squared = (trace * trace) % prime
        while squared != 1:
            squared = (squared * squared) % prime
            index += 1
        step = pow(root, 1 << (remaining - index - 1), prime)
        remaining = index
        root = (step * step) % prime
        trace = (trace * root) % prime
        result = (result * step) % prime
    return result


_TINY_CURVE: Optional[SimplifiedECCCurve] = None


def get_tiny_curve() -> SimplifiedECCCurve:
    """
    小素数测试曲线。基点在 y^2 = x^3 + 7 上，n 是该点的阶。
    """
    global _TINY_CURVE
    if _TINY_CURVE is not None:
        return _TINY_CURVE

    prime = 65521
    coefficient_a = 0
    coefficient_b = 7
    base_x = base_y = None
    for x in range(1, prime):
        y = _sqrt_mod((pow(x, 3, prime) + coefficient_b) % prime, prime)
        if y is not None:
            base_x, base_y = x, y
            break
    curve = SimplifiedECCCurve("tiny64", prime, coefficient_a, coefficient_b, base_x, base_y, 1)
    current = curve.G
    order = 1
    while order <= prime + 1:
        current = current.add(curve.G)
        order += 1
        if current.is_infinity:
            break
    curve.n = order
    _TINY_CURVE = curve
    return curve


def get_secp128r1() -> SimplifiedECCCurve:
    """
    secp128r1 - NIST推荐的128位曲线
    适合功耗仿真：计算快，但保持真实ECC特性
    """
    # secp128r1 参数（来自SECG标准）
    p = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFF
    a = 0xFFFFFFFDFFFFFFFFFFFFFFFFFFFFFFFC
    b = 0xE87579C11079F43DD824993C2CEE5ED3
    gx = 0x161FF7528B899B2D0C28607CA52C5B86
    gy = 0xCF5AC8395BAFEB13C02DA292DDED7A83
    n = 0xFFFFFFFE0000000075A30D1B9038A115
    
    return SimplifiedECCCurve("secp128r1", p, a, b, gx, gy, n)


def get_secp160r1() -> SimplifiedECCCurve:
    """
    secp160r1 - 160位曲线
    平衡计算速度和真实性
    """
    # secp160r1 参数
    p = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFF
    a = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF7FFFFFFC
    b = 0x1C97BEFC54BD7A8B65ACF89F81D4D4ADC565FA45
    gx = 0x4A96B5688EF573284664698968C38BB913CBFC82
    gy = 0x23A628553168947D59DCC912042351377AC5FB32
    n = 0x0100000000000000000001F4C8F927AED3CA752257
    
    return SimplifiedECCCurve("secp160r1", p, a, b, gx, gy, n)


# 便捷函数

def get_curve(name: str = "secp128r1") -> SimplifiedECCCurve:
    """
    获取指定曲线
    
    Args:
        name: 曲线名称 ("tiny64", "secp128r1", "secp160r1")
    
    Returns:
        SimplifiedECCCurve对象
    """
    curves = {
        "tiny64": get_tiny_curve,
        "secp128r1": get_secp128r1,
        "secp160r1": get_secp160r1,
    }
    
    if name not in curves:
        raise ValueError(f"Unknown curve: {name}. Available: {list(curves.keys())}")
    
    return curves[name]()


# 测试代码
if __name__ == "__main__":
    print("=" * 60)
    print("简化椭圆曲线数学库测试")
    print("=" * 60)
    
    # 测试secp128r1
    curve = get_secp128r1()
    print(f"\n曲线: {curve}")
    print(f"模数位数: {curve.bit_length}")
    print(f"基点: {curve.G}")
    print(f"基点在曲线上: {curve.is_on_curve(curve.G)}")
    
    # 测试标量乘法
    print("\n测试标量乘法:")
    k = 12345
    Q = curve.G.scalar_multiply(k)
    print(f"{k} * G = {Q}")
    print(f"结果在曲线上: {curve.is_on_curve(Q)}")
    
    # 测试Double-and-Add的每一步
    print("\n测试Double-and-Add算法:")
    k = 5  # 二进制: 101
    print(f"k = {k} = 0b{bin(k)[2:]}")
    
    result = SimplifiedECCPoint(None, None, curve)
    addend = curve.G
    step = 0
    
    while k:
        print(f"\nStep {step}: k={k}, bit={k&1}")
        if k & 1:
            result = result.add(addend)
            print(f"  执行点加法: result = result + addend")
        addend = addend.double()
        print(f"  执行点倍乘: addend = 2 * addend")
        k >>= 1
        step += 1
    
    print(f"\n最终结果: {result}")
    print(f"验证: {curve.is_on_curve(result)}")
    
    # 性能测试
    print("\n性能测试:")
    import time
    
    for curve_name in ["tiny64", "secp128r1", "secp160r1"]:
        curve = get_curve(curve_name)
        k = curve.random_private_key() % 1000  # 限制在1000以内加速测试
        
        start = time.time()
        Q = curve.G.scalar_multiply(k)
        elapsed = time.time() - start
        
        print(f"{curve_name:12s}: {k}*G 耗时 {elapsed*1000:.2f}ms")
