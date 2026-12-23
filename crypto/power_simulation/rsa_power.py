#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSA功耗仿真实现
基于RSA_Power_Simulation.md文档的理论模型
"""

import numpy as np
from typing import List, Tuple
from .base import PowerSimulationBase


class RSAPowerSimulation(PowerSimulationBase):
    """RSA功耗仿真 - 基于四层架构理论模型"""
    
    def __init__(self, base_power: float = 50.0, enable_noise: bool = True):
        super().__init__("RSA", base_power, enable_noise)
        self.trace_length = 2200
        
        # 实现层参数 (基于文档)
        self.mult_power = 25.0      # 乘法操作功耗增量 (mW)
        self.square_power = 20.0    # 平方操作功耗增量 (mW)
        self.mod_power = 15.0       # 模约简功耗增量 (mW)
        
        # 统计特性 (基于文档)
        self.power_mean = 67.5      # 均值 (mW)
        self.power_std = 18.3       # 标准差 (mW)
        self.power_range = (45, 120) # 功耗范围 (mW)
        self.snr = 3.0              # 信噪比 (较低，需要更多轨迹)
    
    def simulate_operation_power(self, message: bytes, key: bytes, **kwargs) -> np.ndarray:
        """
        仿真RSA模幂运算功耗 - 基于理论层功耗模型
        
        Args:
            message: 消息数据
            key: 密钥数据 (用于模拟密钥位)
            **kwargs: 其他参数 (key_size等)
            
        Returns:
            RSA功耗轨迹
        """
        self._fit_trace(key)
        # 生成基础轨迹
        trace = self._generate_base_trace(self.trace_length)
        
        # 获取密钥长度
        key_size = kwargs.get('key_size', 1024)
        
        # 生成RSA模幂操作时间线
        operations = self._generate_rsa_timeline(message, key, key_size)
        
        # 添加操作功耗到基础轨迹
        power_trace = self._add_operation_power(trace, operations)
        
        # 计算统计特性
        self.calculate_statistics(power_trace)
        
        return power_trace
    
    def _generate_rsa_timeline(self, message: bytes, key: bytes, key_size: int) -> List[Tuple[int, str, float]]:
        """
        生成RSA模幂操作时间映射
        基于square-and-multiply算法
        
        改进：添加真实的密钥相关泄漏
        """
        operations = []
        
        num_key_bytes = min(len(key), 256)
        
        # 对每个密钥字节生成操作
        for byte_idx in range(num_key_bytes):
            slot = self._get_operation_duration("SQUARE")
            base_time = 50 + byte_idx * slot * 17
            key_byte = key[byte_idx]
            msg_byte = message[byte_idx] if byte_idx < len(message) else 0x00
            for step, (name, value) in enumerate(self.square_and_multiply(msg_byte, key_byte)):
                if name == "SQUARE":
                    power = self.calculate_rsa_square_power_with_key(value, key_byte)
                else:
                    power = self.calculate_rsa_multiply_power_with_key(value, key_byte)
                operations.append((base_time + step * slot, name, power))
            leak = self.exponent_leak_byte(msg_byte, key_byte)
            operations.append((base_time + 16 * slot, "RESULT", self.square_power + leak))

        wide_base = 50 + num_key_bytes * slot * 17
        key_byte = key[0] if key else 0
        for step, (name, value) in enumerate(self.wide_square_and_multiply(message, key)):
            if name == "SQUARE":
                power = self.calculate_rsa_square_power_with_key(value, key_byte)
            else:
                power = self.calculate_rsa_multiply_power_with_key(value, key_byte)
            operations.append((wide_base + step * slot, name, power))
        
        return operations

    def _fit_trace(self, key: bytes) -> None:
        slot = self._get_operation_duration("SQUARE")
        nbytes = min(len(key), 256)
        nbits = min(max(len(key), 1) * 8, 2048)
        end = 50 + nbytes * slot * 17 + nbits * 2 * slot + slot
        self.trace_length = max(self.trace_length, end)

    # 512-bit RSA modulus n = p*q. Both the one-byte window and the full
    # exponent use this modulus, so the accumulator is a real RSA residue.
    _RSA_PRIME_P = 0xcd5135e7890540f82bf3cd87842a5c766cc4799a7d015ab890d91ee5e59f33eb
    _RSA_PRIME_Q = 0xe03b0857495b3db288cfac15c345f1034c581b87ddb9ca915149f277e46856fb
    RSA_MODULUS = _RSA_PRIME_P * _RSA_PRIME_Q
    WIDE_MODULUS = RSA_MODULUS

    def wide_square_and_multiply(self, message: bytes, key: bytes):
        """整段密钥在 RSA 模数 n=p*q 上做平方乘。返回值的低 8 位进入功耗。"""
        modulus = self.RSA_MODULUS
        base = int.from_bytes(message or b"\x01", "big") % modulus
        exponent = int.from_bytes(key or b"\x00", "big")
        bits = bin(exponent)[2:] if exponent else "0"
        bits = bits[:2048]
        result = 1
        steps = []
        for bit in bits:
            result = (result * result) % modulus
            steps.append(("SQUARE", result & 0xFF))
            if bit == "1":
                result = (result * base) % modulus
                steps.append(("MULTIPLY", result & 0xFF))
        self._wide_result = result
        return steps

    def exponent_leak_byte(self, base: int, exponent: int) -> int:
        """把整段平方乘折成一个字节。攻击假设用同一个字节，避免只看最终 pow 时指数撞车。"""
        folded = 0
        for index, (_name, value) in enumerate(self.square_and_multiply(base, exponent)):
            folded = (folded * 33 + int(value) + index) & 0xFF
        return folded

    def square_and_multiply(self, base: int, exponent: int, modulus: int = None):
        """从高位到低位的平方-乘。模数默认是 RSA 模数 n=p*q。最后一步等于 pow(base, exponent, modulus)。"""
        if modulus is None:
            modulus = self.RSA_MODULUS
        result = 1 % modulus
        steps = []
        base %= modulus
        for shift in range(7, -1, -1):
            result = (result * result) % modulus
            steps.append(("SQUARE", result))
            if exponent & (1 << shift):
                result = (result * base) % modulus
                steps.append(("MULTIPLY", result))
        return steps
    
    def _get_key_bit(self, message: bytes, key: bytes, bit_pos: int) -> bool:
        """
        获取密钥位 (使用消息内容模拟)
        在实际应用中，这里会是真实的密钥位
        """
        if bit_pos < 0 or bit_pos >= len(key) * 8:
            return False
        byte_idx, bit_idx = divmod(bit_pos, 8)
        return bool(key[byte_idx] & (1 << bit_idx))
    
    def calculate_rsa_square_power(self, bit_pos: int, message: bytes) -> float:
        """
        计算RSA平方操作的数据相关功耗
        基于汉明权重模型（旧方法，保留兼容性）
        """
        # 模拟操作数
        if bit_pos < len(message):
            operand = message[bit_pos]
        else:
            operand = (bit_pos * 17) % 256  # 伪随机操作数
        
        # 平方功耗与汉明权重相关
        hw_factor = self.calculate_hamming_weight_factor(operand, 0.12)
        
        return self.square_power * hw_factor
    
    def calculate_rsa_square_power_with_key(self, intermediate: int, key_byte: int) -> float:
        """
        计算RSA平方操作的密钥相关功耗（改进版）
        
        Args:
            intermediate: 中间值（模幂运算的中间结果）
            key_byte: 密钥字节
            
        Returns:
            功耗值
        """
        # 计算中间值和密钥的汉明权重
        hw_intermediate = bin(intermediate).count('1')
        hw_key = bin(key_byte).count('1')
        
        # 功耗与中间值和密钥的汉明权重相关
        # 增强泄漏信号以便CPA攻击能够成功
        hw_factor = 1.0 + (hw_intermediate / 8.0) * 0.5 + (hw_key / 8.0) * 0.4
        
        return self.square_power * hw_factor
    
    def calculate_rsa_multiply_power(self, bit_pos: int, message: bytes) -> float:
        """
        计算RSA乘法操作的数据相关功耗
        基于操作数汉明权重的线性关系（旧方法，保留兼容性）
        """
        # 模拟两个操作数
        if bit_pos < len(message):
            operand_a = message[bit_pos]
        else:
            operand_a = (bit_pos * 23) % 256
        
        operand_b = (bit_pos * 31) % 256
        
        # 乘法功耗与操作数汉明权重相关（线性关系更准确）
        hw_a = bin(operand_a).count('1')
        hw_b = bin(operand_b).count('1')
        
        hw_factor = 1.0 + (hw_a + hw_b) / 128 * 0.15
        
        return self.mult_power * hw_factor
    
    def calculate_rsa_multiply_power_with_key(self, msg_byte: int, key_byte: int) -> float:
        """
        计算RSA乘法操作的密钥相关功耗（改进版）
        
        Args:
            msg_byte: 消息字节
            key_byte: 密钥字节
            
        Returns:
            功耗值
        """
        hw_intermediate = bin(int(msg_byte) & 0xFF).count('1')
        hw_key = bin(int(key_byte) & 0xFF).count('1')
        hw_factor = 1.0 + (hw_intermediate / 8.0) * 0.5 + (hw_key / 8.0) * 0.4
        return self.mult_power * hw_factor
    
    def calculate_modular_reduction_power(self, operand: int, modulus_size: int) -> float:
        """
        计算模约简操作功耗
        P_mod(a,n) = δ·HW(a mod n) + ε·HW(a div n) + ζ·HW(n)
        """
        # 模拟模约简复杂度
        complexity_factor = 1.0 + (modulus_size / 1024) * 0.2
        
        # 基于操作数汉明权重
        hw_factor = self.calculate_hamming_weight_factor(operand, 0.08)
        
        return self.mod_power * complexity_factor * hw_factor
    
    def get_rsa_leakage_models(self):
        """RSA标准泄漏模型 (基于文档)"""
        return {
            'square_operation': lambda x: bin(x * x).count('1'),
            'multiply_operation': lambda x, y: bin(x * y).count('1'),
            'modular_reduction': lambda x, n: bin(x % n).count('1'),
            'intermediate_value': lambda x: bin(x).count('1'),
            'key_bit_pattern': lambda ops: self._analyze_operation_pattern(ops)
        }
    
    def _analyze_operation_pattern(self, operations: List[str]) -> List[int]:
        """分析操作模式以重构密钥位"""
        key_bits = []
        for op in operations:
            if op == 'S':  # Square only
                key_bits.append(0)
            elif op == 'SM':  # Square and Multiply
                key_bits.append(1)
        return key_bits
    
    def simulate_spa_attack(self, power_trace: np.ndarray) -> List[int]:
        """
        模拟简单功耗分析(SPA)攻击
        通过分析功耗峰值模式重构密钥位
        """
        # 检测功耗峰值
        peaks = self._detect_power_peaks(power_trace)
        
        # 分析操作模式
        operations = []
        threshold_square = 15  # 平方操作阈值
        
        for i in range(len(peaks) - 1):
            interval = peaks[i+1] - peaks[i]
            if interval < threshold_square:
                operations.append('S')  # Square only
            else:
                operations.append('SM')  # Square and Multiply
        
        # 重构密钥位
        return self._analyze_operation_pattern(operations)
    
    def _detect_power_peaks(self, trace: np.ndarray) -> List[int]:
        """检测功耗轨迹中的峰值"""
        # 简化的峰值检测
        threshold = np.mean(trace) + 1.5 * np.std(trace)
        peaks = []
        
        for i in range(1, len(trace) - 1):
            if (trace[i] > threshold and 
                trace[i] > trace[i-1] and 
                trace[i] > trace[i+1]):
                peaks.append(i)
        
        return peaks
    
    def get_implementation_params(self):
        """获取实现层参数"""
        return {
            'base_power': self.base_power,
            'mult_power': self.mult_power,
            'square_power': self.square_power,
            'mod_power': self.mod_power,
            'trace_length': self.trace_length,
            'noise_stddev': self.noise_stddev
        }
    
    def get_theoretical_params(self):
        """获取理论层参数"""
        return {
            'alpha': 1.5,      # 乘法交叉项权重
            'beta': 0.8,       # 乘法线性项权重
            'gamma': 0.1,      # 长度相关权重
            'delta': 1.2,      # 模约简结果权重
            'epsilon': 0.6,    # 模约简商权重
            'zeta': 0.3,       # 模数权重
            'eta': 2.0,        # 平方二次项权重
            'theta': 0.9,      # 平方线性项权重
            'kappa': 0.15      # 平方长度权重
        }
