#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
功耗仿真工厂类
提供统一的功耗仿真器创建接口
"""

from typing import List, Dict, Any
from .base import PowerSimulationBase
from .aes_power import AESPowerSimulation
from .sm4_power import SM4PowerSimulation
from .rsa_power import RSAPowerSimulation
from .ecc_power import ECCPowerSimulation
from .sm2_power import SM2PowerSimulation
from .dilithium_power import DilithiumPowerSimulation


class PowerSimulationFactory:
    """功耗仿真工厂类 - 基于新架构实现"""
    
    _simulators = {
        'aes': AESPowerSimulation,
        'sm4': SM4PowerSimulation,
        'rsa': RSAPowerSimulation,
        'ecc': ECCPowerSimulation,
        'sm2': SM2PowerSimulation,
        'dilithium': DilithiumPowerSimulation
    }
    
    @classmethod
    def create_simulator(cls, algorithm: str, **kwargs) -> PowerSimulationBase:
        """
        创建功耗仿真器
        
        Args:
            algorithm: 算法名称
            **kwargs: 算法特定参数 (包括enable_noise)
            
        Returns:
            功耗仿真器实例
            
        Raises:
            ValueError: 不支持的算法
        """
        algorithm = algorithm.lower()
        if algorithm not in cls._simulators:
            raise ValueError(f"Unsupported algorithm: {algorithm}. "
                           f"Supported algorithms: {list(cls._simulators.keys())}")
        
        # 提取基础功耗参数
        base_power = kwargs.pop('base_power', 50.0)
        
        # 提取噪声开关参数
        enable_noise = kwargs.pop('enable_noise', True)
        
        # 创建仿真器实例（ECC需要特殊处理）
        if algorithm == 'ecc':
            curve_name = kwargs.pop('curve_name', 'secp128r1')
            simulator = cls._simulators[algorithm](
                curve_name=curve_name, 
                base_power=base_power, 
                enable_noise=enable_noise
            )
        else:
            simulator = cls._simulators[algorithm](base_power=base_power, enable_noise=enable_noise)
        
        # 应用算法特定配置
        cls._configure_simulator(simulator, algorithm, **kwargs)
        
        return simulator
    
    @classmethod
    def _configure_simulator(cls, simulator: PowerSimulationBase, algorithm: str, **kwargs):
        """配置算法特定参数"""
        
        if algorithm == 'aes':
            # AES特定配置
            if 'key_size' in kwargs:
                # 根据密钥长度调整参数
                key_size = kwargs['key_size']
                if key_size == 192:
                    simulator.trace_length = 1200  # AES-192需要更长轨迹
                elif key_size == 256:
                    simulator.trace_length = 1400  # AES-256需要更长轨迹
        
        elif algorithm == 'sm4':
            # SM4特定配置
            pass  # SM4参数已在类中设置
        
        elif algorithm == 'rsa':
            # RSA特定配置
            if 'key_size' in kwargs:
                key_size = kwargs['key_size']
                # 根据密钥长度调整轨迹长度
                simulator.trace_length = max(1000, key_size + 100)
        
        elif algorithm in ['ecc', 'sm2']:
            # ECC/SM2特定配置
            if 'curve_bits' in kwargs:
                curve_bits = kwargs['curve_bits']
                simulator.trace_length = max(1000, curve_bits * 3)
            
            if 'curve_name' in kwargs:
                # curve_name已在创建时处理
                pass
            
            if 'coordinate_system' in kwargs:
                simulator.coordinate_system = kwargs['coordinate_system']
        
        elif algorithm == 'dilithium':
            # Dilithium特定配置
            if 'security_level' in kwargs:
                simulator.security_level = kwargs['security_level']
                simulator.dimensions = simulator._get_dimensions()
                
                # 根据安全级别调整轨迹长度
                if simulator.security_level == 'dilithium3':
                    simulator.trace_length = 1200
                elif simulator.security_level == 'dilithium5':
                    simulator.trace_length = 1500
    
    @classmethod
    def get_supported_algorithms(cls) -> List[str]:
        """获取支持的算法列表"""
        return list(cls._simulators.keys())
    
    @classmethod
    def get_algorithm_info(cls, algorithm: str) -> Dict[str, Any]:
        """
        获取算法信息
        
        Args:
            algorithm: 算法名称
            
        Returns:
            算法信息字典
        """
        algorithm = algorithm.lower()
        if algorithm not in cls._simulators:
            raise ValueError(f"Unsupported algorithm: {algorithm}")
        
        # 创建临时实例获取信息
        temp_simulator = cls._simulators[algorithm]()
        
        info = {
            'name': temp_simulator.algorithm_name,
            'type': cls._get_algorithm_type(algorithm),
            'description': cls._get_algorithm_description(algorithm),
            'default_params': temp_simulator.get_implementation_params(),
            'theoretical_params': temp_simulator.get_theoretical_params(),
            'supported_attacks': cls._get_supported_attacks(algorithm),
            'leakage_models': list(temp_simulator.get_aes_leakage_models().keys()) if hasattr(temp_simulator, 'get_aes_leakage_models') else []
        }
        
        return info
    
    @classmethod
    def _get_algorithm_type(cls, algorithm: str) -> str:
        """获取算法类型"""
        type_map = {
            'aes': 'Symmetric Cipher',
            'sm4': 'Symmetric Cipher (National Standard)',
            'rsa': 'Asymmetric Cipher',
            'ecc': 'Elliptic Curve Cryptography',
            'sm2': 'Elliptic Curve Cryptography (National Standard)',
            'dilithium': 'Post-Quantum Digital Signature'
        }
        return type_map.get(algorithm, 'Unknown')
    
    @classmethod
    def _get_algorithm_description(cls, algorithm: str) -> str:
        """获取算法描述"""
        desc_map = {
            'aes': 'Advanced Encryption Standard - 128/192/256-bit block cipher',
            'sm4': 'SM4 Block Cipher - Chinese national standard 128-bit cipher',
            'rsa': 'RSA Public Key Cryptosystem - Modular exponentiation based',
            'ecc': 'Elliptic Curve Cryptography - Point multiplication based',
            'sm2': 'SM2 Elliptic Curve Cryptography - Chinese national standard',
            'dilithium': 'Dilithium Post-Quantum Signature - Lattice-based cryptography'
        }
        return desc_map.get(algorithm, 'Unknown algorithm')
    
    @classmethod
    def _get_supported_attacks(cls, algorithm: str) -> List[str]:
        """获取支持的攻击类型"""
        attack_map = {
            'aes': ['CPA', 'DPA', 'SPA', 'Template'],
            'sm4': ['CPA', 'DPA', 'SPA', 'Template'],
            'rsa': ['SPA', 'DPA', 'Timing'],
            'ecc': ['SPA', 'DPA', 'Invalid Point'],
            'sm2': ['SPA', 'DPA', 'Nonce Attack'],
            'dilithium': ['CPA', 'Timing', 'Rejection Sampling']
        }
        return attack_map.get(algorithm, [])
    
    @classmethod
    def compare_algorithms(cls, algorithms: List[str]) -> Dict[str, Any]:
        """
        比较多个算法的特性
        
        Args:
            algorithms: 算法名称列表
            
        Returns:
            比较结果字典
        """
        comparison = {
            'algorithms': [],
            'power_characteristics': {},
            'security_levels': {},
            'performance_metrics': {}
        }
        
        for algo in algorithms:
            if algo.lower() in cls._simulators:
                simulator = cls.create_simulator(algo)
                info = cls.get_algorithm_info(algo)
                
                comparison['algorithms'].append(algo)
                comparison['power_characteristics'][algo] = {
                    'mean_power': simulator.power_mean,
                    'power_std': simulator.power_std,
                    'power_range': simulator.power_range,
                    'snr': simulator.snr
                }
                comparison['security_levels'][algo] = info['type']
                comparison['performance_metrics'][algo] = {
                    'trace_length': simulator.trace_length,
                    'base_power': simulator.base_power,
                    'noise_stddev': simulator.noise_stddev
                }
        
        return comparison


def simulate_algorithm_power(algorithm: str, data: bytes, key: bytes, **kwargs) -> 'np.ndarray':
    """
    便捷函数：仿真指定算法的功耗
    
    Args:
        algorithm: 算法名称
        data: 输入数据
        key: 密钥
        **kwargs: 其他参数
        
    Returns:
        功耗轨迹数组
    """
    simulator = PowerSimulationFactory.create_simulator(algorithm, **kwargs)
    return simulator.simulate_operation_power(data, key, **kwargs)
