#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Power simulation base classes.

Two generations:
- PowerSimulationBase: Legacy scalar power model (kept for backward compat).
- WaveformPowerSimBase: Pulse-based time-domain waveform model (new default).
"""

import numpy as np
from typing import List, Dict, Any, Optional, Tuple
from abc import ABC, abstractmethod
from .pulse_templates import (
    PulseTemplate, ClockConfig,
    generate_clocked_pulse, idle_level, add_gaussian_noise
)


class WaveformPowerSimBase(ABC):
    """Base class for operation-level power waveform simulation.

    Models power consumption as a time-domain waveform. Each cryptographic
    operation produces a power pulse whose amplitude is modulated by the
    Hamming weight of the intermediate value — creating data-dependent leakage
    that CPA/DPA can exploit.

    This is the NEW generation base class. Use this for all new simulators.
    """

    def __init__(self, base_power_mw: float = 50.0,
                 clock: Optional[ClockConfig] = None):
        self.base_power_mw = base_power_mw
        self.clock = clock or ClockConfig()
        self.default_pulse = PulseTemplate(
            rise_time=3, steady_time=4, fall_time=3
        )

    @abstractmethod
    def simulate_encryption_waveform(self, plaintext: bytes,
                                     key: bytes) -> np.ndarray:
        """Generate complete power waveform for one encryption operation."""
        pass

    def _make_pulse(self, amplitude: float,
                    template: Optional[PulseTemplate] = None) -> np.ndarray:
        """Create a single clocked power pulse."""
        tpl = template or self.default_pulse
        return generate_clocked_pulse(tpl, amplitude, self.clock)

    def _idle(self, cycles: int = 1) -> np.ndarray:
        """Create an idle period of N clock cycles."""
        return idle_level(cycles * self.clock.samples_per_cycle)

    def _hamming_weight(self, data) -> int:
        """Compute Hamming weight of a byte, bytes, or int."""
        if isinstance(data, int):
            return bin(data & 0xFF).count('1')
        if isinstance(data, (bytes, bytearray)):
            return sum(bin(b).count('1') for b in data)
        return 0

    def _hamming_distance(self, a, b) -> int:
        """Compute Hamming distance between two bytes or ints."""
        if isinstance(a, int) and isinstance(b, int):
            return bin((a ^ b) & 0xFF).count('1')
        return 0


class PowerSimulationBase(ABC):
    """功耗仿真基类 - 基于统一功耗框架"""
    
    def __init__(self, algorithm_name: str, base_power: float = 50.0, enable_noise: bool = True):
        """
        初始化功耗仿真
        
        Args:
            algorithm_name: 算法名称
            base_power: 基础功耗 (mW, 默认50.0)
            enable_noise: 是否启用噪声生成 (默认True)
        """
        self.algorithm_name = algorithm_name
        self.enable_noise = enable_noise
        
        # 标准化参数 (基于文档)
        self.base_power = base_power    # 基础功耗 (mW)
        self.trace_length = 1000        # 轨迹长度 (samples)
        self.noise_stddev = 2.0         # 噪声标准差 (mW)
        
        # 统计特性
        self.power_mean = 0.0       # 功耗均值
        self.power_std = 0.0        # 功耗标准差
        self.power_range = (0.0, 0.0)  # 功耗范围
        self.snr = 0.0              # 信噪比
        
    @abstractmethod
    def simulate_operation_power(self, data: bytes, key: bytes, **kwargs) -> np.ndarray:
        """
        仿真操作功耗 - 统一功耗框架
        P_total(t) = P_base + Σ P_op_i(t) + P_noise(t)
        
        Args:
            data: 输入数据
            key: 密钥
            **kwargs: 其他参数
            
        Returns:
            功耗轨迹数组
        """
        pass
    
    def _generate_base_trace(self, length: int) -> np.ndarray:
        """
        生成基础功耗轨迹
        P_base = constant + noise (可选)
        """
        # 基础功耗 (常数项)
        base_trace = np.full(length, self.base_power)
        
        # 根据噪声开关决定是否添加噪声
        if self.enable_noise:
            # 添加高斯白噪声
            noise = np.random.normal(0, self.noise_stddev, length)
            return base_trace + noise
        else:
            # 返回无噪声的纯功耗轨迹
            return base_trace
    
    def _add_operation_power(self, base_trace: np.ndarray, 
                           operations: List[Tuple[int, str, float]]) -> np.ndarray:
        """
        在基础轨迹上添加操作功耗
        
        Args:
            base_trace: 基础功耗轨迹
            operations: 操作列表 [(时间点, 操作类型, 功耗增量), ...]
            
        Returns:
            包含操作功耗的轨迹
        """
        trace = base_trace.copy()
        
        for time_point, operation_type, power_delta in operations:
            if 0 <= time_point < len(trace):
                # 根据操作类型确定持续时间
                duration = self._get_operation_duration(operation_type)
                
                # 添加功耗峰值
                for i in range(duration):
                    if time_point + i < len(trace):
                        # 功耗峰值衰减模型
                        decay = self._get_power_decay(i, operation_type)
                        trace[time_point + i] += power_delta * decay
        
        return trace
    
    def _get_operation_duration(self, operation_type: str) -> int:
        """获取操作持续时间"""
        duration_map = {
            'NONLINEAR': 8,     # 非线性操作 (S-box等)
            'LINEAR': 5,        # 线性操作 (XOR, 移位等)
            'ROUNDKEY': 3,      # 轮密钥加操作
            'ARITHMETIC': 12,   # 算术操作 (乘法, 加法等)
            'CONSTANT': 1       # 常数操作
        }
        return duration_map.get(operation_type, 6)
    
    def _get_power_decay(self, time_offset: int, operation_type: str) -> float:
        """获取功耗衰减因子"""
        if operation_type == 'ARITHMETIC':
            # 算术操作衰减较慢
            return np.exp(-time_offset / 4.0)
        elif operation_type == 'NONLINEAR':
            # 非线性操作衰减中等
            return np.exp(-time_offset / 3.0)
        else:
            # 线性操作衰减较快
            return np.exp(-time_offset / 2.0)
    
    def calculate_hamming_weight_factor(self, value: int, base_factor: float = 0.06) -> float:
        """
        计算汉明权重影响因子
        基于实际测量数据的标准化模型
        
        Args:
            value: 输入值
            base_factor: 基础影响因子
            
        Returns:
            汉明权重影响因子
        """
        hamming_weight = bin(value).count('1')
        # 标准化：以4为中心的线性模型
        return 1.0 + (hamming_weight - 4) * base_factor
    
    def calculate_statistics(self, trace: np.ndarray) -> Dict[str, float]:
        """
        计算功耗轨迹统计特性
        
        Args:
            trace: 功耗轨迹
            
        Returns:
            统计特性字典
        """
        self.power_mean = float(np.mean(trace))
        self.power_std = float(np.std(trace))
        self.power_range = (float(np.min(trace)), float(np.max(trace)))
        
        # 计算信噪比 (信号功耗 / 噪声功耗)
        signal_power = self.power_std ** 2
        noise_power = self.noise_stddev ** 2
        self.snr = signal_power / noise_power if noise_power > 0 else 0.0
        
        return {
            'mean': self.power_mean,
            'std': self.power_std,
            'min': self.power_range[0],
            'max': self.power_range[1],
            'snr': self.snr
        }
    
    def get_algorithm_info(self) -> Dict[str, Any]:
        """获取算法信息"""
        return {
            'name': self.algorithm_name,
            'base_power': self.base_power,
            'trace_length': self.trace_length,
            'noise_stddev': self.noise_stddev,
            'enable_noise': self.enable_noise,
            'statistics': {
                'mean': self.power_mean,
                'std': self.power_std,
                'range': self.power_range,
                'snr': self.snr
            }
        }
