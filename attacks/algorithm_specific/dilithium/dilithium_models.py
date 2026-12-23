#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DilithiumAlgorithm的泄漏模型
定义Dilithium各个操作的Power泄漏特征
"""

import numpy as np
from typing import Dict, Any, List, Tuple


class DilithiumLeakageModels:
    """Dilithium泄漏模型集合"""
    
    # DilithiumParameters（Dilithium2）
    DILITHIUM_Q = 8380417  # 模数
    DILITHIUM_D = 13       # 舍入Parameters
    DILITHIUM_TAU = 39     # 挑战权重
    DILITHIUM_GAMMA1 = (1 << 17)  # 系数范围
    DILITHIUM_GAMMA2 = ((DILITHIUM_Q - 1) // 88)  # Hint范围
    DILITHIUM_K = 4        # Matrix维度
    DILITHIUM_L = 4        # Matrix维度
    DILITHIUM_ETA = 2      # Key系数范围
    
    @staticmethod
    def hamming_weight(value: int) -> int:
        """Calculate汉明权重"""
        return bin(value).count('1')
    
    @staticmethod
    def hamming_distance(a: int, b: int) -> int:
        """CalculateHamming distance"""
        return DilithiumLeakageModels.hamming_weight(a ^ b)
    
    @staticmethod
    def _bit_reverse(index: int, bits: int) -> int:
        reversed_index = 0
        for _ in range(bits):
            reversed_index = (reversed_index << 1) | (index & 1)
            index >>= 1
        return reversed_index

    @classmethod
    def _negacyclic_psi(cls, length: int, modulus: int, omega: int = None) -> int:
        if omega is not None:
            return int(omega) % modulus
        if length > 256 or 256 % length != 0:
            raise ValueError("negacyclic NTT length must divide 256")
        return pow(1753, 256 // length, modulus)

    @classmethod
    def _negacyclic_zetas(cls, length: int, modulus: int, psi: int) -> List[int]:
        bits = length.bit_length() - 1
        return [
            pow(psi, cls._bit_reverse(index, bits), modulus)
            for index in range(length)
        ]

    @classmethod
    def ntt_transform_model(cls, coeffs: List[int], q: int = None, omega: int = None) -> List[int]:
        """Negacyclic NTT over Z_q[x]/(x^n+1). n=256 matches the signature implementation."""
        if q is None:
            q = cls.DILITHIUM_Q
        values = [int(coeff) % q for coeff in coeffs]
        length_total = len(values)
        if length_total <= 1:
            return values
        if length_total & (length_total - 1):
            raise ValueError("NTT length must be a power of two")
        zetas = cls._negacyclic_zetas(length_total, q, cls._negacyclic_psi(length_total, q, omega))
        index = 1
        length = length_total // 2
        while length >= 1:
            start = 0
            while start < length_total:
                zeta = zetas[index]
                index += 1
                for offset in range(start, start + length):
                    product = zeta * values[offset + length] % q
                    values[offset + length] = (values[offset] - product) % q
                    values[offset] = (values[offset] + product) % q
                start += 2 * length
            length >>= 1
        return values

    @classmethod
    def inv_ntt_transform_model(cls, coeffs: List[int], q: int = None, omega: int = None) -> List[int]:
        """Inverse of ntt_transform_model, including the 1/n scaling."""
        if q is None:
            q = cls.DILITHIUM_Q
        values = [int(coeff) % q for coeff in coeffs]
        length_total = len(values)
        if length_total <= 1:
            return values
        if length_total & (length_total - 1):
            raise ValueError("NTT length must be a power of two")
        zetas = cls._negacyclic_zetas(length_total, q, cls._negacyclic_psi(length_total, q, omega))
        length = 1
        while length <= length_total // 2:
            index = length_total // (2 * length)
            start = 0
            while start < length_total:
                zeta = pow(zetas[index], q - 2, q)
                index += 1
                for offset in range(start, start + length):
                    total = values[offset]
                    values[offset] = (total + values[offset + length]) % q
                    values[offset + length] = (
                        zeta * ((total - values[offset + length]) % q)
                    ) % q
                start += 2 * length
            length *= 2
        scale = pow(length_total, q - 2, q)
        return [(coeff * scale) % q for coeff in values]

    @classmethod
    def inverse_ntt_model(cls, coeffs: List[int], q: int = None, omega: int = None) -> List[int]:
        return cls.inv_ntt_transform_model(coeffs, q, omega)

    @classmethod
    def polynomial_multiplication_model(cls, a: List[int], b: List[int], q: int = None) -> List[int]:
        """Product in Z_q[x]/(x^256+1). Shorter inputs are padded."""
        if q is None:
            q = cls.DILITHIUM_Q
        degree = 256
        result = [0] * degree
        for i, coeff_a in enumerate(a):
            for j, coeff_b in enumerate(b):
                product = int(coeff_a) * int(coeff_b)
                index = i + j
                if index < degree:
                    result[index] = (result[index] + product) % q
                else:
                    result[index - degree] = (result[index - degree] - product) % q
        return result
    
    @classmethod
    def rejection_sampling_model(cls, z: List[int], bound: int) -> bool:
        """
        拒绝Sampling泄漏模型
        
        Args:
            z: 候选Vector
            bound: 边界值
            
        Returns:
            YesNo接受
        """
        # CalculateNo穷范数
        max_coeff = max(abs(coeff) for coeff in z)
        return max_coeff < bound
    
    @classmethod
    def hint_generation_model(cls, w: List[int], r: List[int], q: int, gamma2: int) -> List[int]:
        """
        HintGenerate泄漏模型
        
        Args:
            w: wVector
            r: rVector
            q: 模数
            gamma2: Parameters
            
        Returns:
            HintVector
        """
        hints = []
        for i in range(len(w)):
            # 简化的HintGenerate
            if abs(r[i]) > gamma2:
                hints.append(1)
            else:
                hints.append(0)
        
        return hints
    
    @classmethod
    def challenge_generation_model(cls, commitment: bytes, message: bytes) -> List[int]:
        """
        挑战Generate泄漏模型
        
        Args:
            commitment: 承诺值
            message: 消息
            
        Returns:
            挑战多项式
        """
        # 简化的挑战Generate（实际UseSHAKE256）
        seed = commitment + message
        challenge = []
        
        # 简化的伪随机Generate
        for i in range(256):  # Dilithium多项式长度
            val = (sum(seed) + i) % 3 - 1  # Generate{-1, 0, 1}
            challenge.append(val)
        
        return challenge
    
    @classmethod
    def power_of_two_rounding_model(cls, r: int, d: int, q: int) -> Tuple[int, int]:
        """
        2的幂次舍入泄漏模型
        
        Args:
            r: Input值
            d: 舍入Parameters
            q: 模数
            
        Returns:
            (r1, r0) 高位And低位
        """
        r = r % q
        r0 = r % (1 << d)
        if r0 > (1 << (d - 1)):
            r0 -= (1 << d)
        
        r1 = (r - r0) // (1 << d)
        return (r1, r0)
    
    @classmethod
    def decompose_model(cls, r: int, q: int, gamma2: int) -> Tuple[int, int]:
        """
        分解泄漏模型
        
        Args:
            r: Input值
            q: 模数
            gamma2: Parameters
            
        Returns:
            (r1, r0) 分解Result
        """
        r = r % q
        r0 = r % (2 * gamma2)
        if r0 > gamma2:
            r0 -= 2 * gamma2
        
        r1 = (r - r0) // (2 * gamma2)
        return (r1, r0)
    
    @classmethod
    def signature_generation_model(cls, message: bytes, private_key: Dict[str, Any],
                                 nonce: bytes) -> Tuple[List[int], List[int], List[int]]:
        """
        Dilithium签名Generate泄漏模型（简化版）
        
        Args:
            message: 消息
            private_key: 私钥
            nonce: 随机数
            
        Returns:
            签名(c, z, h)
        """
        # 简化的签名Generate过程
        # 实际Dilithium签名更复杂
        
        # 1. Generatey
        y = [int.from_bytes(nonce[i:i+4], 'little') % cls.DILITHIUM_Q 
             for i in range(0, min(len(nonce), 1024), 4)]
        if len(y) < 256:
            y.extend([0] * (256 - len(y)))
        y = y[:256]
        
        # 2. Calculatew = Ay（简化）
        w = [(sum(y) + i) % cls.DILITHIUM_Q for i in range(256)]
        
        # 3. Generate挑战c
        commitment = bytes(w[:32])  # 简化的承诺
        c = cls.challenge_generation_model(commitment, message)
        
        # 4. Calculatez = y + cs（简化）
        s = private_key.get('s', [1] * 256)  # 简化的私钥
        z = [(y[i] + c[i] * s[i]) % cls.DILITHIUM_Q for i in range(256)]
        
        # 5. GenerateHinth（简化）
        h = cls.hint_generation_model(w, z, cls.DILITHIUM_Q, cls.DILITHIUM_GAMMA2)
        
        return (c, z, h)
    
    @classmethod
    def verification_model(cls, message: bytes, signature: Tuple[List[int], List[int], List[int]],
                          public_key: Dict[str, Any]) -> bool:
        """
        DilithiumVerify泄漏模型（简化版）
        
        Args:
            message: 消息
            signature: 签名(c, z, h)
            public_key: 公钥
            
        Returns:
            VerifyResult
        """
        c, z, h = signature
        
        # 简化的Verify过程
        # 1. Checkz的范数
        if not cls.rejection_sampling_model(z, cls.DILITHIUM_GAMMA1):
            return False
        
        # 2. 重新Calculate挑战（简化）
        w_prime = [(sum(z) - c[i]) % cls.DILITHIUM_Q for i in range(len(c))]
        commitment = bytes(w_prime[:32])
        c_prime = cls.challenge_generation_model(commitment, message)
        
        # 3. Compare挑战
        return c == c_prime
    
    @classmethod
    def get_intermediate_functions(cls) -> Dict[str, Any]:
        """获取Intermediate valueCalculateFunction"""
        return {
            'ntt_transform': cls.ntt_transform_model,
            'inv_ntt_transform': cls.inv_ntt_transform_model,
            'polynomial_multiplication': cls.polynomial_multiplication_model,
            'rejection_sampling': cls.rejection_sampling_model,
            'hint_generation': cls.hint_generation_model,
            'challenge_generation': cls.challenge_generation_model,
            'power_of_two_rounding': cls.power_of_two_rounding_model,
            'decompose': cls.decompose_model,
            'signature_generation': cls.signature_generation_model,
            'verification': cls.verification_model,
        }
    
    @classmethod
    def get_leakage_models(cls) -> Dict[str, Any]:
        """获取泄漏表示模型"""
        return {
            'value': lambda x: x,
            'hamming_weight': cls.hamming_weight,
            'hamming_distance': cls.hamming_distance,
            'bit_value': lambda x, bit_pos: (x >> bit_pos) & 1,
        }
    
    @classmethod
    def get_target_operations(cls) -> List[str]:
        """获取可Attack的目标操作"""
        return [
            'ntt_transform',
            'polynomial_multiplication',
            'rejection_sampling',
            'hint_generation',
            'challenge_generation',
            'signature_generation',
            'verification',
            'rounding_operation',
            'decomposition',
            'matrix_vector_mult'
        ]
    
    @classmethod
    def get_operation_to_intermediate_mapping(cls) -> Dict[str, str]:
        """获取目标操作ToIntermediate valueFunction的Mapping"""
        return {
            'ntt_transform': 'ntt_transform',
            'polynomial_multiplication': 'polynomial_multiplication',
            'rejection_sampling': 'rejection_sampling',
            'hint_generation': 'hint_generation',
            'challenge_generation': 'challenge_generation',
            'signature_generation': 'signature_generation',
            'verification': 'verification',
            'rounding_operation': 'power_of_two_rounding',
            'decomposition': 'decompose',
            'matrix_vector_mult': 'polynomial_multiplication',
        }
    
