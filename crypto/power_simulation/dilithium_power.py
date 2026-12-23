#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Dilithium功耗仿真实现
基于Dilithium_Power_Simulation.md文档的理论模型
"""

import numpy as np
from typing import List, Tuple
from .base import PowerSimulationBase


class DilithiumPowerSimulation(PowerSimulationBase):
    """Dilithium功耗仿真 - 基于四层架构理论模型"""
    
    def __init__(self, base_power: float = 50.0, enable_noise: bool = True):
        super().__init__("Dilithium", base_power, enable_noise)
        self.trace_length = 1800
        
        # 实现层参数 (基于文档)
        self.ntt_power = 20.0           # NTT变换功耗 (mW)
        self.poly_mult_power = 15.0     # 多项式乘法功耗 (mW)
        self.rejection_power = 5.0      # 拒绝采样功耗 (mW)
        self.mod_reduction_power = 8.0  # 模约简功耗 (mW)
        
        # 统计特性 (基于文档)
        self.power_mean = 78.4          # 均值 (mW)
        self.power_std = 22.1           # 标准差 (mW)
        self.power_range = (52, 145)    # 功耗范围 (mW)
        self.snr = 3.5                  # 信噪比 (较低，需要更多轨迹)
        
        # Dilithium参数
        self.DILITHIUM_Q = 8380417      # 模数 (23位素数)
        self.DILITHIUM_G = 1753         # 原根
        self.polynomial_degree = 256    # 多项式次数
        
        # 安全级别参数
        self.security_level = 'dilithium2'  # dilithium2, dilithium3, dilithium5
        self.dimensions = self._get_dimensions()
    
    def _get_dimensions(self) -> Tuple[int, int]:
        """获取维度参数 (k, l)"""
        if self.security_level == 'dilithium2':
            return (4, 4)
        elif self.security_level == 'dilithium3':
            return (6, 5)
        elif self.security_level == 'dilithium5':
            return (8, 7)
        else:
            return (4, 4)  # 默认
    
    def simulate_operation_power(self, message: bytes, key: bytes, **kwargs) -> np.ndarray:
        """
        仿真Dilithium签名功耗 - 基于理论层功耗模型
        
        Args:
            message: 消息数据
            key: 密钥数据
            **kwargs: 其他参数 (security_level等)
            
        Returns:
            Dilithium功耗轨迹
        """
        self._fit_trace(key)
        # 生成基础轨迹
        trace = self._generate_base_trace(self.trace_length)
        
        # 设置安全级别
        self.security_level = kwargs.get('security_level', 'dilithium2')
        self.dimensions = self._get_dimensions()
        
        # 生成Dilithium签名操作时间线
        operations = self._generate_dilithium_timeline(message, key)
        
        # 添加操作功耗到基础轨迹
        power_trace = self._add_operation_power(trace, operations)
        
        # 计算统计特性
        self.calculate_statistics(power_trace)
        
        return power_trace
    
    def _generate_dilithium_timeline(self, message: bytes, key: bytes) -> List[Tuple[int, str, float]]:
        """
        生成Dilithium签名操作时间映射
        改进：添加真实的密钥相关泄漏
        """
        operations = []
        
        num_key_bytes = min(len(key), 256)
        
        # 对每个密钥字节生成操作
        for byte_idx in range(num_key_bytes):
            slot = self._get_operation_duration("NTT")
            base_time = 50 + byte_idx * slot * 8
            key_byte = key[byte_idx]
            msg_byte = message[byte_idx] if byte_idx < len(message) else 0x00
            for step, value in enumerate(self.ntt_butterflies(msg_byte, key_byte)):
                operations.append((base_time + step * slot, 'NTT', self.ntt_power + float(value)))
        
        return operations

    def _fit_trace(self, key: bytes) -> None:
        slot = self._get_operation_duration("NTT")
        nbytes = min(len(key), 256)
        end = 50 + nbytes * slot * 8 + slot
        self.trace_length = max(self.trace_length, end)

    def _dilithium_zetas(self) -> List[int]:
        cached = getattr(self, "_zeta_table", None)
        if cached is not None:
            return cached

        def bit_reverse(index: int) -> int:
            reversed_index = 0
            for _ in range(8):
                reversed_index = (reversed_index << 1) | (index & 1)
                index >>= 1
            return reversed_index

        cached = [pow(self.DILITHIUM_G, bit_reverse(index), self.DILITHIUM_Q) for index in range(256)]
        self._zeta_table = cached
        return cached

    def ntt_butterflies(self, msg_byte: int, key_byte: int) -> List[int]:
        """256 点负循环 NTT。多项式来自 ML-DSA 的 eta 采样，旋转因子和签名实现相同。"""
        modulus = self.DILITHIUM_Q
        signer = getattr(self, "_eta_signer", None)
        if signer is None:
            from crypto.dilithium_signature import DilithiumSignature
            signer = DilithiumSignature()
            self._eta_signer = signer
        values = signer._sample_eta_polynomial(
            bytes([int(msg_byte) & 0xFF, int(key_byte) & 0xFF]), 0
        )
        zetas = self._dilithium_zetas()
        outputs = []
        zeta_index = 1
        length = 128
        while length >= 1:
            start = 0
            while start < 256:
                zeta = zetas[zeta_index]
                zeta_index += 1
                for offset in range(start, start + length):
                    product = zeta * values[offset + length] % modulus
                    values[offset + length] = (values[offset] - product) % modulus
                    values[offset] = (values[offset] + product) % modulus
                start += 2 * length
            outputs.append(values[0])
            length >>= 1
        return outputs
    
    def calculate_dilithium_ntt_power_with_key(self, intermediate: int, key_byte: int) -> float:
        """
        计算Dilithium NTT变换的密钥相关功耗（改进版）
        
        Args:
            intermediate: 中间值
            key_byte: 密钥字节
            
        Returns:
            功耗值
        """
        # 计算中间值和密钥的汉明权重
        hw_intermediate = bin(intermediate).count('1')
        hw_key = bin(key_byte).count('1')
        
        # 功耗与中间值和密钥的汉明权重相关（增强泄漏信号）
        hw_factor = 1.0 + (hw_intermediate / 8.0) * 0.5 + (hw_key / 8.0) * 0.4
        
        return self.ntt_power * hw_factor
    
    def calculate_dilithium_poly_power_with_key(self, msg_byte: int, key_byte: int) -> float:
        """
        计算Dilithium多项式操作的密钥相关功耗（改进版）
        
        Args:
            msg_byte: 消息字节
            key_byte: 密钥字节
            
        Returns:
            功耗值
        """
        # 计算消息和密钥的汉明权重
        hw_msg = bin(msg_byte).count('1')
        hw_key = bin(key_byte).count('1')
        
        # 功耗与消息和密钥字节的XOR结果相关（增强泄漏信号）
        xor_result = msg_byte ^ key_byte
        hw_xor = bin(xor_result).count('1')
        
        hw_factor = 1.0 + (hw_msg + hw_key) / 16.0 * 0.4 + hw_xor / 8.0 * 0.3
        
        return self.poly_mult_power * hw_factor

    def _generate_rejection_sampling_ops(self, message: bytes) -> List[Tuple[int, str, float]]:
        """生成拒绝采样操作"""
        operations = []
        
        # 模拟拒绝采样的重试次数 (基于消息内容)
        retry_count = self._estimate_rejection_attempts(message)
        
        for rejection_round in range(retry_count):
            rejection_time = 500 + rejection_round * 50
            
            # 拒绝采样功耗
            rejection_power = self.calculate_rejection_sampling_power(rejection_round)
            operations.append((rejection_time, 'CONTROL', rejection_power))
        
        return operations
    
    def _estimate_rejection_attempts(self, message: bytes) -> int:
        """估计拒绝采样重试次数"""
        # 基于消息内容模拟重试次数
        if len(message) > 0:
            # 使用消息的汉明权重影响重试次数
            total_hw = sum(bin(b).count('1') for b in message)
            # 平均重试次数约为2次，根据消息调整
            attempts = 2 + (total_hw % 3)
        else:
            attempts = 2  # 默认重试次数
        
        return min(attempts, 5)  # 最大5次重试
    
    def calculate_ntt_butterfly_power(self, position: int, ntt_round: int) -> float:
        """
        计算NTT蝶形运算功耗
        P_butterfly = α·HW(ω·b mod q) + β·HW(ω)·HW(b) + γ·log2(q)
        """
        # 模拟蝶形运算的操作数
        a_val = (position * 17 + ntt_round * 23) % self.DILITHIUM_Q
        b_val = (position * 31 + ntt_round * 37) % self.DILITHIUM_Q
        omega = (self.DILITHIUM_G ** (position + 1)) % self.DILITHIUM_Q
        
        # 模乘运算: ω × b
        mult_result = (omega * b_val) % self.DILITHIUM_Q
        mult_power = 12.0 * (1 + bin(mult_result).count('1') * 0.05)
        
        # 模加运算: a + ωb
        add_result = (a_val + mult_result) % self.DILITHIUM_Q
        add_power = 8.0 * (1 + bin(add_result).count('1') * 0.03)
        
        # 模减运算: a - ωb
        sub_result = (a_val - mult_result) % self.DILITHIUM_Q
        sub_power = 8.0 * (1 + bin(sub_result).count('1') * 0.03)
        
        return mult_power + add_power + sub_power
    
    def calculate_polynomial_multiply_power(self) -> float:
        """
        计算多项式乘法功耗
        P_polymult = P_ntt(f) + P_ntt(g) + P_pointwise + P_intt(h)
        """
        k, l = self.dimensions
        
        # 基础多项式乘法功耗
        base_power = self.poly_mult_power
        
        # 维度影响因子
        dimension_factor = 1.0 + (k + l) / 10 * 0.2
        
        return base_power * dimension_factor * 2  # 乘以2表示复杂的多项式运算
    
    def calculate_rejection_sampling_power(self, attempt: int) -> float:
        """
        计算拒绝采样功耗
        P_rejection = Σ[P_norm_check + P_restart]
        """
        # 基础拒绝采样功耗
        base_power = self.rejection_power
        
        # 重试次数影响 (每次重试功耗略有增加)
        attempt_factor = 1.0 + attempt * 0.1
        
        return base_power * attempt_factor
    
    def get_dilithium_leakage_models(self):
        """Dilithium标准泄漏模型 (基于文档)"""
        return {
            'ntt_coefficients': lambda poly: [bin(coeff).count('1') for coeff in poly],
            'butterfly_operation': lambda a, b, omega: bin((omega * b) % self.DILITHIUM_Q).count('1'),
            'polynomial_norm': lambda poly: sum(abs(coeff) for coeff in poly),
            'rejection_attempts': lambda attempts: attempts,
            'modular_reduction': lambda x: bin(x % self.DILITHIUM_Q).count('1'),
            'secret_polynomial': lambda s: sum(bin(coeff).count('1') for coeff in s)
        }
    
    def simulate_cpa_attack(self, power_traces: List[np.ndarray], messages: List[bytes],
                           key_hypothesis: int) -> float:
        """每一层蝶形输出单独和轨迹相关。分数是八层里最弱的一层。密钥只取低 8 位。"""
        key_byte = int(key_hypothesis) & 0xFF
        stages = []
        for message in messages:
            msg_byte = message[0] if message else 0
            stages.append(self.ntt_butterflies(msg_byte, key_byte))
        values = np.asarray(stages, dtype=float)
        traces = np.vstack([np.asarray(trace, dtype=float) for trace in power_traces])
        weakest = 1.0
        for stage in range(values.shape[1]):
            series = values[:, stage]
            if float(np.std(series)) == 0.0:
                return 0.0
            centered_series = series - series.mean()
            series_scale = np.sqrt(np.dot(centered_series, centered_series))
            centered = traces - traces.mean(axis=0)
            trace_scale = np.sqrt((centered * centered).sum(axis=0))
            correlation = (centered_series @ centered) / (series_scale * trace_scale)
            finite = np.abs(correlation[np.isfinite(correlation)])
            best = float(finite.max()) if finite.size else 0.0
            weakest = min(weakest, best)
        return weakest

    def simulate_timing_attack(self, power_traces: List[np.ndarray]) -> List[int]:
        """
        Dilithium拒绝采样时间攻击
        """
        # 分析轨迹长度变化
        trace_lengths = [len(trace) for trace in power_traces]
        
        # 检测拒绝采样模式
        rejection_patterns = []
        for trace in power_traces:
            # 寻找拒绝采样的功耗特征
            rejection_points = self._detect_rejection_sampling(trace)
            attempts = len(rejection_points)
            rejection_patterns.append(attempts)
        
        return rejection_patterns
    
    def _detect_rejection_sampling(self, trace: np.ndarray) -> List[int]:
        """检测拒绝采样的功耗特征"""
        # 在拒绝采样时间窗口内寻找特征
        rejection_window = trace[500:700] if len(trace) > 700 else trace[500:]
        
        # 检测功耗峰值
        threshold = np.mean(rejection_window) + 0.8 * np.std(rejection_window)
        rejection_points = []
        
        for i in range(1, len(rejection_window) - 1):
            if (rejection_window[i] > threshold and
                rejection_window[i] > rejection_window[i-1] and
                rejection_window[i] > rejection_window[i+1]):
                rejection_points.append(i + 500)
        
        return rejection_points
    
    def get_implementation_params(self):
        """获取实现层参数"""
        return {
            'base_power': self.base_power,
            'ntt_power': self.ntt_power,
            'poly_mult_power': self.poly_mult_power,
            'rejection_power': self.rejection_power,
            'mod_reduction_power': self.mod_reduction_power,
            'trace_length': self.trace_length,
            'noise_stddev': self.noise_stddev,
            'security_level': self.security_level,
            'dimensions': self.dimensions
        }
    
    def get_theoretical_params(self):
        """获取理论层参数"""
        return {
            'alpha': 1.5,       # NTT模乘权重
            'beta': 0.8,        # NTT交叉项权重
            'gamma': 0.2,       # NTT复杂度权重
            'delta': 2.0,       # 多项式乘法权重
            'epsilon': 1.0,     # 拒绝采样权重
            'zeta': 0.6,        # 范数检查权重
            'eta': 0.3,         # 重试开销权重
            'theta': 1.2        # 模约简权重
        }
