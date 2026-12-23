#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SM4功耗仿真实现
基于SM4_Power_Simulation.md文档的理论模型
"""

import numpy as np
from typing import List, Tuple
from .base import PowerSimulationBase


class SM4PowerSimulation(PowerSimulationBase):
    """SM4功耗仿真 - 基于四层架构理论模型"""
    
    def __init__(self, base_power: float = 50.0, enable_noise: bool = True):
        super().__init__("SM4", base_power, enable_noise)
        
        # 实现层参数 (基于文档)
        # 注意：为了提高CPA攻击的信号强度，增大了S-box功耗增量
        self.sbox_power = 50.0      # S-box操作功耗增量 (mW) - 增大以提高SNR
        self.linear_power = 8.0     # 线性变换功耗增量 (mW)
        self.roundkey_power = 5.0   # 轮密钥加功耗增量 (mW)
        
        # 统计特性 (基于文档)
        self.power_mean = 56.8      # 均值 (mW)
        self.power_std = 9.6        # 标准差 (mW)
        self.power_range = (42, 78) # 功耗范围 (mW)
        self.snr = 6.0              # 信噪比
        
        # SM4 S-box常量表 (不可变，用于精确建模)
        self.SM4_SBOX = (
            0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
            0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
            0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
            0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
            0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
            0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
            0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
            0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
            0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
            0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
            0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
            0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
            0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
            0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
            0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
            0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48
        )
    
    def simulate_operation_power(self, plaintext: bytes, key: bytes, **kwargs) -> np.ndarray:
        """
        仿真 SM4 加密功耗。默认按 GB/T 32907 跑满 32 轮。
        rounds=1 只保留第一轮，供单独查看第一轮泄漏。
        """
        rounds = int(kwargs.get("rounds", 32) or 32)
        operations = self._generate_sm4_timeline(
            plaintext, key,
            masking_order=int(kwargs.get("masking_order", 0) or 0),
            hiding=bool(kwargs.get("hiding", False)),
            rng=kwargs.get("rng"),
            rounds=rounds,
        )
        length = self.trace_length
        if operations:
            end = max(time for time, _name, _power in operations)
            end += self._get_operation_duration("NONLINEAR")
            length = max(length, end + 1)
        trace = self._generate_base_trace(length)
        
        # 添加操作功耗到基础轨迹
        power_trace = self._add_operation_power(trace, operations)
        
        # 计算统计特性
        self.calculate_statistics(power_trace)
        
        return power_trace
    
    def _generate_sm4_timeline(self, plaintext: bytes, key: bytes, masking_order: int = 0,
                               hiding: bool = False, rng=None, rounds: int = 32) -> List[Tuple[int, str, float]]:
        """32 轮标准轮函数，或 rounds=1 时只保留第一轮。每个 S 盒字节一个脉冲。"""
        if rounds not in (1, 32):
            raise ValueError("SM4 轮数只能是 1 或 32")
        state = [int.from_bytes(plaintext[i * 4:(i + 1) * 4], "big") for i in range(4)]
        round_keys = self._generate_round_keys(key)
        operations = []
        slot = self._get_operation_duration("NONLINEAR")
        cursor = 50
        for round_index in range(rounds):
            mixed = state[1] ^ state[2] ^ state[3] ^ round_keys[round_index]
            for value in mixed.to_bytes(4, "big"):
                sbox_output = self.SM4_SBOX[value]
                if masking_order > 0:
                    from chip.countermeasures import apply_boolean_mask
                    seed = None if rng is None else int(rng.randint(0, 2**31 - 1))
                    masked, masks = apply_boolean_mask(sbox_output, masking_order, seed=seed)
                    shares = list(masks) + [masked]
                elif hiding:
                    from chip.countermeasures import apply_hiding
                    main_power, complementary = apply_hiding(sbox_output)
                    operations.append((
                        cursor, "NONLINEAR",
                        self.sbox_power * ((main_power + complementary) / 8.0),
                    ))
                    cursor += slot
                    continue
                else:
                    shares = [sbox_output]
                for share in shares:
                    power = self.sbox_power * (bin(int(share) & 0xFF).count("1") / 8.0)
                    operations.append((cursor, "NONLINEAR", power))
                    cursor += slot
            if rounds == 32:
                updated = state[0] ^ self._linear_transform_l(self._tau_transform(mixed))
                state = [state[1], state[2], state[3], updated]
        return operations
    
    def calculate_sm4_sbox_power_with_key(self, sbox_input: int, sbox_output: int, key_byte: int) -> float:
        """
        计算SM4 S-box的密钥相关功耗（改进版）
        
        Args:
            sbox_input: S-box输入
            sbox_output: S-box输出
            key_byte: 密钥字节
            
        Returns:
            功耗值
        """
        # 计算各部分的汉明权重
        hw_input = bin(sbox_input).count('1')
        hw_output = bin(sbox_output).count('1')
        hw_key = bin(key_byte).count('1')
        
        # 功耗与S-box输入输出和密钥的汉明权重相关（增强泄漏）
        hw_factor = 1.0 + (hw_output / 8.0) * 0.5 + (hw_input / 8.0) * 0.3 + (hw_key / 8.0) * 0.2
        
        return self.sbox_power * hw_factor
    
    def _generate_sm4_timeline_original(self, plaintext: bytes, key: bytes) -> List[Tuple[int, str, float]]:
        """
        原始的SM4操作时间映射（32轮完整实现，保留备用）
        """
        operations = []
        
        # 生成轮密钥 (简化版，实际应该有完整的密钥调度)
        round_keys = self._generate_round_keys(key)
        
        # 将明文转换为4个32位字
        X = [int.from_bytes(plaintext[i*4:(i+1)*4], 'big') for i in range(4)]
        
        # 32轮SM4操作
        for round_num in range(32):
            base_time = 50 + round_num * 25
            rk = round_keys[round_num]
            
            # SM4轮函数: X[i+4] = X[i] ⊕ T(X[i+1] ⊕ X[i+2] ⊕ X[i+3] ⊕ rk[i])
            # 注意：SM4使用滑动窗口，所以始终使用X[1], X[2], X[3]
            
            # 1. 轮密钥加 (t+0)
            temp = X[1] ^ X[2] ^ X[3] ^ rk
            operations.append((base_time, 'ROUNDKEY', self.roundkey_power))
            
            # 2. 非线性变换τ (4个并行S-box) (t+5)
            for byte_pos in range(4):
                sbox_time = base_time + 5 + byte_pos * 2
                
                # 提取字节并进行S-box变换
                input_byte = (temp >> (24 - byte_pos * 8)) & 0xFF
                
                # 所有轮次使用相同的功耗模型（不区别对待）
                # 这样可以保证多轮攻击时信号强度一致
                sbox_power = self.calculate_sm4_sbox_power(input_byte)
                operations.append((sbox_time, 'NONLINEAR', sbox_power))
            
            # 3. 线性变换L (t+15)
            linear_power = self.calculate_sm4_linear_power(round_num)
            operations.append((base_time + 15, 'LINEAR', linear_power))
            
            # 更新状态 (正确的SM4 Feistel结构)
            # 计算完整的轮函数: T = L(τ(temp))
            t_tau = self._tau_transform(temp)  # 非线性变换τ (4个并行S-box)
            t_L = self._linear_transform_l(t_tau)  # 线性变换L
            X_new = X[0] ^ t_L  # X[i+4] = X[i] ⊕ T(...)
            
            # 滑动窗口 (Feistel结构的核心)
            X[0], X[1], X[2], X[3] = X[1], X[2], X[3], X_new
        
        return operations
    
    def _generate_round_keys(self, key: bytes) -> List[int]:
        """
        生成SM4轮密钥 (简化版)
        实际的SM4密钥调度更复杂，这里提供基本功能
        """
        # 将128位密钥分为4个32位字
        MK = [int.from_bytes(key[i*4:(i+1)*4], 'big') for i in range(4)]
        
        # 系统参数FK
        FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc]
        
        # 固定参数CK (SM4标准常量)
        CK = [
            0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
            0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
            0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
            0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
            0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
            0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
            0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
            0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279
        ]
        
        # 生成轮密钥
        K = [MK[i] ^ FK[i] for i in range(4)]
        rk = []
        
        for i in range(32):
            temp = K[(i+1) % 4] ^ K[(i+2) % 4] ^ K[(i+3) % 4] ^ CK[i]
            temp = self._key_schedule_transform(temp)
            K[i % 4] = K[i % 4] ^ temp
            rk.append(K[i % 4])
        
        return rk
    
    def _key_schedule_transform(self, x: int) -> int:
        """密钥调度中的变换函数 (简化版)"""
        # 应用S-box变换但不进行线性变换L
        result = 0
        for i in range(4):
            byte_val = (x >> (24 - i * 8)) & 0xFF
            sbox_out = self.SM4_SBOX[byte_val]
            result |= (sbox_out << (24 - i * 8))
        
        # 密钥调度的线性变换L' (简化)
        return result ^ self._rotl(result, 13) ^ self._rotl(result, 23)
    
    def calculate_sm4_sbox_power(self, input_byte: int) -> float:
        """
        计算SM4 S-box操作的实际功耗
        基于汉明权重泄漏模型（改进版 - 增强泄漏信号）
        """
        sbox_output = self.SM4_SBOX[input_byte]
        
        # 计算S-box输入和输出的汉明权重
        hw_input = bin(input_byte).count('1')
        hw_output = bin(sbox_output).count('1')
        
        # 增强泄漏信号：功耗与输入输出的汉明权重相关
        # 系数从0.06提升到0.5/0.4以增强泄漏
        hw_factor = 1.0 + (hw_output / 8.0) * 0.5 + (hw_input / 8.0) * 0.3
        
        return self.sbox_power * hw_factor
    
    def calculate_sm4_linear_power(self, round_num: int) -> float:
        """
        计算SM4线性变换L的功耗
        L(B) = B ⊕ (B ≪ 2) ⊕ (B ≪ 10) ⊕ (B ≪ 18) ⊕ (B ≪ 24)
        """
        # 模拟线性变换的复杂度
        # 基于轮数的变化模拟不同的中间值
        complexity_factor = 1.0 + (round_num % 8) * 0.05
        
        return self.linear_power * complexity_factor
    
    def get_sm4_leakage_models(self):
        """SM4标准泄漏模型 (基于文档)"""
        return {
            'sbox_output': lambda x: self.SM4_SBOX[x],
            'linear_transform': lambda b: self._linear_transform_l(b),
            'round_function': lambda x1, x2, x3, rk: self._tau_transform(x1 ^ x2 ^ x3 ^ rk),
            'hamming_weight': lambda x: bin(x).count('1'),
            'hamming_distance': lambda x, y: bin(x ^ y).count('1'),
            # 注意：SM4的first_round泄漏模型需要完整的明文和密钥来计算temp
            # 这个简化版本不适用于真实攻击，仅用于演示
            'first_round_simple': lambda pt, k: self.SM4_SBOX[pt ^ k]
        }
    
    def calculate_round_leakage(self, plaintext: bytes, key: bytes, round_num: int = 0, byte_index: int = 0):
        """
        计算SM4指定轮次的泄漏值（通用多轮支持）
        
        Args:
            plaintext: 16字节明文
            key: 16字节密钥
            round_num: 轮次索引 (0-31)
            byte_index: 目标字节索引 (0-3，对应temp的4个字节)
            
        Returns:
            S-box输出的汉明权重
        """
        # 将明文转换为4个32位字
        X = [int.from_bytes(plaintext[i*4:(i+1)*4], 'big') for i in range(4)]
        
        # 生成轮密钥
        round_keys = self._generate_round_keys(key)
        
        # 执行前round_num轮，得到当前轮的状态
        for r in range(round_num):
            rk = round_keys[r]
            temp = X[1] ^ X[2] ^ X[3] ^ rk
            
            # 完整的轮函数
            t_tau = self._tau_transform(temp)
            t_L = self._linear_transform_l(t_tau)
            X_new = X[0] ^ t_L
            
            # 滑动窗口
            X[0], X[1], X[2], X[3] = X[1], X[2], X[3], X_new
        
        # 计算目标轮的temp值
        rk_target = round_keys[round_num]
        temp = X[1] ^ X[2] ^ X[3] ^ rk_target
        
        # 提取目标字节
        sbox_input_byte = (temp >> (24 - byte_index * 8)) & 0xFF
        sbox_output = self.SM4_SBOX[sbox_input_byte]
        
        # 返回汉明权重
        return bin(sbox_output).count('1')
    
    def calculate_first_round_leakage(self, plaintext: bytes, key: bytes, byte_index: int = 0):
        """
        计算SM4第一轮的泄漏值（向后兼容方法）
        
        Args:
            plaintext: 16字节明文
            key: 16字节密钥
            byte_index: 目标字节索引 (0-3)
            
        Returns:
            S-box输出的汉明权重
        """
        return self.calculate_round_leakage(plaintext, key, round_num=0, byte_index=byte_index)
    
    def _linear_transform_l(self, b: int) -> int:
        """SM4线性变换L的简化实现"""
        # L(B) = B ⊕ (B ≪ 2) ⊕ (B ≪ 10) ⊕ (B ≪ 18) ⊕ (B ≪ 24)
        b = b & 0xFFFFFFFF  # 确保32位
        return b ^ self._rotl(b, 2) ^ self._rotl(b, 10) ^ self._rotl(b, 18) ^ self._rotl(b, 24)
    
    def _tau_transform(self, x: int) -> int:
        """SM4非线性变换τ (4个并行S-box)"""
        result = 0
        for i in range(4):
            byte_val = (x >> (24 - i * 8)) & 0xFF
            sbox_out = self.SM4_SBOX[byte_val]
            result |= (sbox_out << (24 - i * 8))
        return result
    
    def _rotl(self, value: int, shift: int) -> int:
        """32位循环左移"""
        value = value & 0xFFFFFFFF
        shift = shift % 32
        return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF
    
    def get_implementation_params(self):
        """获取实现层参数"""
        return {
            'base_power': self.base_power,
            'sbox_power': self.sbox_power,
            'linear_power': self.linear_power,
            'roundkey_power': self.roundkey_power,
            'trace_length': self.trace_length,
            'noise_stddev': self.noise_stddev
        }
    
    def get_theoretical_params(self):
        """获取理论层参数"""
        return {
            'alpha': 0.7,      # S-box输出权重
            'beta': 1.1,       # S-box转换权重
            'gamma': 0.25,     # S-box输入权重
            'delta': 0.8,      # 线性变换权重
            'epsilon': 0.3,    # 循环移位权重
            'zeta': 0.15,      # 输入权重
            'eta': 0.6,        # 轮密钥加权重
            'theta': 0.2,      # 密钥相关权重
            'kappa': 0.9,      # Feistel权重
            'lambda_': 0.35    # 状态权重 (避免与Python关键字冲突)
        }
