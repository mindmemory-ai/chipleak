#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SM2功耗仿真实现
基于SM2_Power_Simulation.md文档的理论模型
"""

import numpy as np
from typing import List, Tuple
from .ecc_power import ECCPowerSimulation


class SM2PowerSimulation(ECCPowerSimulation):
    """SM2功耗仿真 - 基于ECC的国密椭圆曲线实现"""
    
    def __init__(self, base_power: float = 50.0, enable_noise: bool = True):
        # 父类需要一个曲线对象。泄漏走真实 SM2，不再加载 secp160r1。
        super().__init__("tiny64", base_power, enable_noise)
        self.curve_name = "sm2"
        self.curve_bits = 256
        self.algorithm_name = "SM2"
        
        # SM2特有的功耗参数 (基于文档)
        self.sm3_hash_power = 10.0      # SM3哈希功耗增量 (mW)
        self.user_id_power = 5.0        # 用户标识处理功耗 (mW)
        self.modular_inv_power = 30.0   # 模逆运算功耗 (mW)
        
        # 统计特性 (基于文档)
        self.power_mean = 68.9          # 均值 (mW)
        self.power_std = 14.7           # 标准差 (mW)
        self.power_range = (46, 105)    # 功耗范围 (mW)
        self.snr = 4.5                  # 信噪比
        
        self.SM2_ORDER = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123
    
    def simulate_operation_power(self, message: bytes, key: bytes, **kwargs) -> np.ndarray:
        """
        仿真SM2签名功耗 - 基于理论层功耗模型
        
        Args:
            message: 消息数据
            key: 私钥数据
            **kwargs: 其他参数 (user_id等)
            
        Returns:
            SM2功耗轨迹
        """
        if len(key) > 1:
            nbytes = min(len(key), 32)
            # 每个比特最多倍点和加点各一次，每个字节再记一次结果。
            self.trace_length = max(self.trace_length, 50 + nbytes * (8 * 16 + 8) + 16)
        else:
            nbytes = min(len(key), 256)
            self.trace_length = max(self.trace_length, 50 + nbytes * 8 * 16 + 8)
        # 生成基础轨迹
        trace = self._generate_base_trace(self.trace_length)
        
        # 获取用户标识
        user_id = kwargs.get('user_id', b"1234567812345678")
        
        # 生成SM2签名操作时间线
        operations = self._generate_sm2_timeline(message, key, user_id)
        
        # 添加操作功耗到基础轨迹
        power_trace = self._add_operation_power(trace, operations)
        
        # 计算统计特性
        self.calculate_statistics(power_trace)
        
        return power_trace
    
    def _generate_sm2_timeline(self, message: bytes, key: bytes, user_id: bytes) -> List[Tuple[int, str, float]]:
        """
        生成SM2签名操作时间映射
        改进：添加真实的密钥相关泄漏
        """
        if len(key) > 1:
            return self._standard_scalar_timeline(message, key[:32])
        operations = []
        
        # 单字节密钥就是完整标量，保持 8 位倍点加。
        num_key_bytes = min(len(key), 256)
        
        # 对每个密钥字节生成操作
        for byte_idx in range(num_key_bytes):
            slot = 8
            base_time = 50 + byte_idx * slot * 16
            key_byte = key[byte_idx]
            msg_byte = message[byte_idx] if byte_idx < len(message) else 0x00
            for step, (name, power) in enumerate(self._compute_byte_leakage(msg_byte, key_byte, byte_idx)):
                operations.append((base_time + step * slot, name, power))
        
        return operations

    def _standard_scalar_timeline(self, message: bytes, key: bytes) -> List[Tuple[int, str, float]]:
        """多字节私钥是一个大端标量，计算 k·G。消息不缩放基点。"""
        del message
        from attacks.algorithm_specific.sm2.sm2_models import SM2LeakageModels

        prime = SM2LeakageModels.SM2_P
        base_x, base_y = SM2LeakageModels.SM2_GX, SM2LeakageModels.SM2_GY
        scalar = int.from_bytes(key, "big")
        bits = f"{scalar:0{8 * len(key)}b}"
        operations = []
        slot = 8
        cursor = 50
        point_x = point_y = None
        started = False
        for index, bit in enumerate(bits):
            if not started:
                if bit == "1":
                    point_x, point_y = base_x, base_y
                    started = True
            else:
                previous = point_x
                point_x, point_y = SM2LeakageModels.sm2_point_doubling_model(point_x, point_y, prime)
                operations.append((cursor, "POINT_DOUBLE", self._sm2_coord_power(previous, point_x)))
                cursor += slot
                if bit == "1":
                    previous = point_x
                    point_x, point_y = SM2LeakageModels.sm2_point_addition_model(
                        point_x, point_y, base_x, base_y, prime
                    )
                    operations.append((cursor, "POINT_ADD", self._sm2_coord_power(previous, point_x)))
                    cursor += slot
            if (index + 1) % 8 == 0:
                if point_x is None:
                    leak = 0
                else:
                    leak = (int(point_x) ^ int(point_y or 0) ^ (int(point_x) >> 8)) & 0xFF
                operations.append((cursor, "RESULT", self.point_double_power + leak))
                cursor += slot
        return operations

    def _compute_byte_leakage(self, msg_byte: int, key_byte: int, byte_idx: int):
        """密钥字节的 8 位倍点加，点在真实 SM2 曲线上。"""
        from attacks.algorithm_specific.sm2.sm2_models import SM2LeakageModels

        del msg_byte
        scalar = int(key_byte) & 0xFF
        leak = self.result_leak_byte(0, scalar)
        if scalar == 0:
            return [("RESULT", self.point_double_power + leak)]
        base_x, base_y = SM2LeakageModels.SM2_GX, SM2LeakageModels.SM2_GY
        prime = SM2LeakageModels.SM2_P
        point_x, point_y = base_x, base_y
        leakages = []
        for bit in bin(scalar)[2:][1:]:
            previous = point_x
            point_x, point_y = SM2LeakageModels.sm2_point_doubling_model(point_x, point_y, prime)
            leakages.append(("POINT_DOUBLE", self._sm2_coord_power(previous, point_x)))
            if bit == "1":
                previous = point_x
                point_x, point_y = SM2LeakageModels.sm2_point_addition_model(
                    point_x, point_y, base_x, base_y, prime
                )
                leakages.append(("POINT_ADD", self._sm2_coord_power(previous, point_x)))
        leakages.append(("RESULT", self.point_double_power + leak))
        return leakages

    def result_leak_byte(self, msg_byte: int, key_byte: int) -> int:
        """8 位标量乘 G 的坐标字节。消息不参与。标量 0 是 0，标量 1 是基点。"""
        del msg_byte
        from attacks.algorithm_specific.sm2.sm2_models import SM2LeakageModels

        scalar = int(key_byte) & 0xFF
        if scalar == 0:
            return 0
        base_x, base_y = SM2LeakageModels.SM2_GX, SM2LeakageModels.SM2_GY
        prime = SM2LeakageModels.SM2_P
        point_x, point_y = base_x, base_y
        for bit in bin(scalar)[2:][1:]:
            point_x, point_y = SM2LeakageModels.sm2_point_doubling_model(point_x, point_y, prime)
            if bit == "1":
                point_x, point_y = SM2LeakageModels.sm2_point_addition_model(
                    point_x, point_y, base_x, base_y, prime
                )
        if point_x is None:
            return 0
        mixed = int(point_x) ^ int(point_y or 0) ^ (int(point_x) >> 8)
        return mixed & 0xFF

    def _sm2_coord_power(self, before: int, after: int) -> float:
        weight = bin(((after or 0) ^ (before or 0)) & 0xFF).count("1")
        return self.point_double_power * (0.8 + weight / 8.0 * 0.4)

    def sm2_byte_point(self, scalar_byte: int):
        """8 位标量乘在真实 SM2 曲线上。逐字节功耗循环不跑完整 256 位私钥。"""
        from attacks.algorithm_specific.sm2.sm2_models import SM2LeakageModels

        return SM2LeakageModels.sm2_scalar_multiplication_model(
            int(scalar_byte) & 0xFF,
            SM2LeakageModels.SM2_GX,
            SM2LeakageModels.SM2_GY,
            SM2LeakageModels.SM2_P,
        )
    
    def calculate_sm2_user_id_power(self, user_id: bytes) -> float:
        """
        计算SM2用户标识处理功耗
        基于用户标识长度和内容
        """
        # ENTLA计算
        entla_power = 1.0
        
        # 数据拼接功耗
        concat_data_size = 2 + len(user_id) + 32 * 6  # ENTLA + IDA + curve_params + public_key
        concat_power = concat_data_size * 0.01
        
        # 基础用户标识处理功耗
        base_power = self.user_id_power
        
        return base_power + entla_power + concat_power
    
    def calculate_sm3_hash_power(self, message: bytes, user_id: bytes) -> float:
        """
        计算SM3哈希函数功耗
        P_sm3(M) = δ·Σ HW(W_i) + ε·Σ HW(FF_i) + ζ·|M|
        """
        # 基础SM3功耗
        base_power = self.sm3_hash_power
        
        # 消息长度影响
        message_length_factor = 1.0 + len(message) / 1024 * 0.1
        
        # 用户标识影响
        user_id_factor = 1.0 + len(user_id) / 64 * 0.05
        
        return base_power * message_length_factor * user_id_factor
    
    def calculate_sm2_modular_inverse_power(self, private_key: bytes) -> float:
        """
        计算SM2模逆运算功耗
        P_inv(x,n) = η·log2(n)·HW(x) + θ·iterations
        """
        # 基础模逆功耗
        base_power = self.modular_inv_power
        
        # 私钥相关的复杂度
        if len(private_key) > 0:
            key_complexity = bin(private_key[0]).count('1') / 8
        else:
            key_complexity = 0.5
        
        complexity_factor = 1.0 + key_complexity * 0.15
        
        return base_power * complexity_factor
    
    def calculate_sm2_scalar_power_with_key(self, intermediate: int, key_byte: int) -> float:
        """
        计算SM2标量乘法的密钥相关功耗（改进版）
        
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
        
        return 20.0 * hw_factor  # 基础功耗20mW
    
    def calculate_sm2_point_power_with_key(self, msg_byte: int, key_byte: int) -> float:
        """
        计算SM2点操作的密钥相关功耗（改进版）
        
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
        
        return 25.0 * hw_factor  # 基础功耗25mW
    
    def get_sm2_leakage_models(self):
        """SM2标准泄漏模型 (基于文档)"""
        return {
            'random_k_scalar': lambda k, G: self._scalar_mult_leakage(k, G),
            'private_key_inverse': lambda d: bin(self._mod_inverse(1 + d, self.SM2_ORDER)).count('1'),
            'user_identity_za': lambda za: bin(za).count('1') if isinstance(za, int) else sum(bin(b).count('1') for b in za),
            'sm3_compression': lambda w: sum(bin(wi).count('1') for wi in w),
            'signature_r_calculation': lambda e, x1: bin((e + x1) % self.SM2_ORDER).count('1'),
            'signature_s_calculation': lambda k, r, d: bin((k - r * d) % self.SM2_ORDER).count('1')
        }
    
    def _mod_inverse(self, value: int, modulus: int) -> int:
        return pow(int(value) % int(modulus), -1, int(modulus))

    def _scalar_mult_leakage(self, k: int, G: Tuple[int, int]) -> int:
        """8 位标量在真实曲线上的坐标字节。G 不参与，避免把基点换成调用方传入的点。"""
        del G
        return self.result_leak_byte(0, int(k) & 0xFF)

    def simulate_sm2_cpa_attack(self, power_traces: List[np.ndarray], messages: List[bytes],
                               user_ids: List[bytes], key_hypothesis: int) -> float:
        """用时间线的坐标字节做相关。假设只取低 8 位。"""
        del user_ids
        hypothetical_values = []
        for message in messages:
            msg_byte = message[0] if message else 0
            hypothetical_values.append(self.result_leak_byte(msg_byte, int(key_hypothesis) & 0xFF))
        if len(set(hypothetical_values)) < 2:
            return 0.0
        
        # 计算相关系数
        correlations = []
        for time_point in range(len(power_traces[0])):
            power_values = [trace[time_point] for trace in power_traces]
            correlation = np.corrcoef(power_values, hypothetical_values)[0, 1]
            if not np.isnan(correlation):
                correlations.append(abs(correlation))
        
        return max(correlations) if correlations else 0.0
    
    def simulate_nonce_attack(self, power_traces: List[np.ndarray]) -> List[int]:
        """
        SM2随机数k攻击建模
        分析[k]G计算的功耗模式
        """
        k_patterns = []
        for trace in power_traces:
            # 提取标量乘法部分的功耗 (基于时间线)
            scalar_mult_trace = trace[140:600]
            
            # 分析功耗峰值模式
            pattern = self._analyze_scalar_mult_pattern(scalar_mult_trace)
            k_patterns.append(pattern)
        
        return k_patterns
    
    def _analyze_scalar_mult_pattern(self, trace: np.ndarray) -> List[int]:
        """分析标量乘法功耗模式"""
        # 检测峰值
        peaks = self._detect_power_peaks(trace)
        
        # 分析操作模式
        pattern = []
        for i in range(len(peaks) - 1):
            interval = peaks[i+1] - peaks[i]
            if interval > 2:  # 阈值
                pattern.append(1)  # 点加操作
            else:
                pattern.append(0)  # 仅点倍操作
        
        return pattern
    
    def get_implementation_params(self):
        """获取实现层参数"""
        params = super().get_implementation_params()
        params.update({
            'sm3_hash_power': self.sm3_hash_power,
            'user_id_power': self.user_id_power,
            'modular_inv_power': self.modular_inv_power,
            'curve_bits': self.curve_bits
        })
        return params
    
    def get_theoretical_params(self):
        """获取理论层参数"""
        return {
            'alpha': 1.0,       # 基础椭圆曲线权重
            'beta': 1.5,        # 有限域操作权重
            'gamma': 0.8,       # SM2特有操作权重
            'delta': 1.2,       # SM3压缩函数权重
            'epsilon': 0.6,     # SM3轮函数权重
            'zeta': 0.1,        # 消息长度权重
            'eta': 2.0,         # 模逆迭代权重
            'theta': 0.3        # 模逆复杂度权重
        }
