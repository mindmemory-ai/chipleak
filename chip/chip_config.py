#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
加密芯片模拟器
用于模拟各种加密芯片的行为，为侧信道攻击研究提供支持
"""

import copy
import os
import time
from typing import Dict, Any, Optional, Callable, List
from dataclasses import dataclass, field
from enum import Enum

# 导入加密算法实现
from crypto.aes_cipher import AESCipher
from crypto.sm4_cipher import SM4Cipher
from crypto.rsa_signature import RSASignature
from crypto.ecc_signature import ECCSignature
from crypto.sm2_signature import SM2Signature
from crypto.dilithium_signature import DilithiumSignature


class ChipType(Enum):
    """芯片类型枚举"""
    GENERIC = "generic"          # 通用芯片
    STM32 = "stm32"             # STM32系列
    ARM_CORTEX = "arm_cortex"   # ARM Cortex系列
    FPGA = "fpga"               # FPGA实现
    ASIC = "asic"               # 专用集成电路
    SECURE_ELEMENT = "secure_element"  # 安全元件


class AlgorithmType(Enum):
    """算法类型枚举"""
    AES = "aes"
    SM4 = "sm4"
    RSA = "rsa"
    ECC = "ecc"
    SM2 = "sm2"
    DILITHIUM = "dilithium"


class ProcessNode(Enum):
    """工艺节点枚举"""
    NODE_180NM = "180nm"
    NODE_90NM = "90nm"
    NODE_65NM = "65nm"
    NODE_40NM = "40nm"
    NODE_28NM = "28nm"
    NODE_14NM = "14nm"
    NODE_7NM = "7nm"


@dataclass
class ChipConfig:
    """芯片配置参数"""
    chip_type: ChipType = ChipType.GENERIC
    clock_frequency: int = 72_000_000  # 时钟频率 (Hz)
    voltage: float = 3.3  # 工作电压 (V)
    temperature: float = 25.0  # 工作温度 (°C)
    
    # 工艺节点特性
    process_node: str = "40nm"  # 工艺节点: 180nm, 90nm, 65nm, 40nm, 28nm, 14nm, 7nm
    
    # 时序特性
    processing_delay: float = 1e-3  # 处理延迟 (s)
    
    # 功耗特性 (基础参数，不含噪声模拟)
    base_power_mw: float = 50.0  # 基础功耗 (mW)
    
    # 防护措施
    masking_enabled: bool = False  # 是否启用掩码防护
    randomization_enabled: bool = False  # 是否启用随机化
    clock_gating_enabled: bool = False  # 是否启用时钟门控
    power_gating_enabled: bool = False  # 是否启用电源门控
    dvfs_enabled: bool = False  # 是否启用动态调频调压
    
    # 芯片架构特性
    pipeline_stages: int = 3  # 流水线级数
    cache_size_kb: int = 32  # 缓存大小 (KB)
    
    # 密码学库支持
    cryptography_support: bool = True  # 是否支持cryptography库加速 (对应USE_CRYPTOGRAPHY)
    
    # 自定义参数
    custom_params: Dict[str, Any] = field(default_factory=dict)
    
    def __post_init__(self):
        """初始化后验证参数合法性"""
        self.validate_parameters()
    
    def validate_parameters(self) -> None:
        """
        验证配置参数的合法性
        
        Raises:
            ValueError: 当参数不合法时抛出异常
        """
        # 验证工艺节点
        valid_process_nodes = [node.value for node in ProcessNode]
        if self.process_node not in valid_process_nodes:
            raise ValueError(f"Invalid process_node '{self.process_node}'. "
                           f"Must be one of: {valid_process_nodes}")
        
        # 验证时钟频率
        if self.clock_frequency <= 0:
            raise ValueError(f"clock_frequency must be positive, got {self.clock_frequency}")
        
        # 验证电压
        if self.voltage <= 0:
            raise ValueError(f"voltage must be positive, got {self.voltage}")
        
        # 验证处理延迟
        if self.processing_delay < 0:
            raise ValueError(f"processing_delay must be non-negative, got {self.processing_delay}")
        
        # 验证基础功耗
        if self.base_power_mw < 0:
            raise ValueError(f"base_power_mw must be non-negative, got {self.base_power_mw}")
        
        # 验证流水线级数
        if self.pipeline_stages <= 0:
            raise ValueError(f"pipeline_stages must be positive, got {self.pipeline_stages}")
        
        # 验证缓存大小
        if self.cache_size_kb < 0:
            raise ValueError(f"cache_size_kb must be non-negative, got {self.cache_size_kb}")
        
        # 验证芯片类型
        if not isinstance(self.chip_type, ChipType):
            raise ValueError(f"chip_type must be a ChipType enum, got {type(self.chip_type)}")


class CryptoChip:
    """加密芯片模拟器"""
    
    def __init__(self, config: ChipConfig):
        """
        初始化加密芯片
        
        Args:
            config: 芯片配置参数
        """
        self.config = config
        self.algorithms = {}
        self.is_initialized = False
        
        # 操作回调函数
        self.pre_operation_callback: Optional[Callable] = None
        self.post_operation_callback: Optional[Callable] = None
        
        self._initialize_algorithms()
    
    def _initialize_algorithms(self):
        """初始化支持的算法"""
        # 对称加密算法工厂
        self.symmetric_factories = {
            AlgorithmType.AES: lambda key, mode='CBC': AESCipher(key, mode),
            AlgorithmType.SM4: lambda key, mode='CBC': SM4Cipher(key, mode)
        }
        
        # 签名算法工厂
        self.signature_factories = {
            AlgorithmType.RSA: lambda key_size=2048: RSASignature(key_size=key_size),
            AlgorithmType.ECC: lambda curve='secp256r1': ECCSignature(curve_name=curve),
            AlgorithmType.SM2: lambda: SM2Signature(),
            AlgorithmType.DILITHIUM: lambda: DilithiumSignature()
        }
        
        self.is_initialized = True
    
    def configure_algorithm(self, algorithm_type: AlgorithmType, **kwargs) -> str:
        """
        配置加密算法
        
        Args:
            algorithm_type: 算法类型
            **kwargs: 算法参数
            
        Returns:
            算法实例ID
        """
        if not self.is_initialized:
            raise RuntimeError("Chip not initialized")
        
        algorithm_id = f"{algorithm_type.value}_{len(self.algorithms)}"
        
        if algorithm_type in self.symmetric_factories:
            # 对称加密算法
            key = kwargs.get('key', os.urandom(32 if algorithm_type == AlgorithmType.AES else 16))
            mode = kwargs.get('mode', 'CBC')
            algorithm = self.symmetric_factories[algorithm_type](key, mode)
            
        elif algorithm_type in self.signature_factories:
            # 签名算法
            if algorithm_type == AlgorithmType.RSA:
                key_size = kwargs.get('key_size', 2048)
                algorithm = self.signature_factories[algorithm_type](key_size)
            elif algorithm_type == AlgorithmType.ECC:
                curve = kwargs.get('curve', 'secp256r1')
                algorithm = self.signature_factories[algorithm_type](curve)
            else:
                algorithm = self.signature_factories[algorithm_type]()
            
            # 生成密钥对
            private_key, public_key = algorithm.generate_keypair()
            
        else:
            raise ValueError(f"Unsupported algorithm type: {algorithm_type}")
        
        self.algorithms[algorithm_id] = {
            'type': algorithm_type,
            'instance': algorithm,
            'config': kwargs
        }
        
        return algorithm_id
    
    def encrypt(self, algorithm_id: str, plaintext: bytes, **kwargs) -> bytes:
        """
        执行加密操作
        
        Args:
            algorithm_id: 算法ID
            plaintext: 明文
            **kwargs: 额外参数
            
        Returns:
            密文
        """
        if algorithm_id not in self.algorithms:
            raise ValueError(f"Algorithm {algorithm_id} not configured")
        
        algorithm_info = self.algorithms[algorithm_id]
        algorithm = algorithm_info['instance']
        
        # 调用操作前回调
        pre_result = None
        if self.pre_operation_callback:
            pre_result = self.pre_operation_callback('encrypt', algorithm_id, plaintext)
        
        # 模拟芯片处理延迟
        time.sleep(self.config.processing_delay)
        
        # 执行加密
        iv = kwargs.get('iv')
        ciphertext = algorithm.encrypt(plaintext, iv)
        
        # 调用操作后回调
        if self.post_operation_callback:
            self.post_operation_callback('encrypt', algorithm_id, plaintext, ciphertext, pre_result)
        
        return ciphertext
    
    def decrypt(self, algorithm_id: str, ciphertext: bytes, **kwargs) -> bytes:
        """
        执行解密操作
        
        Args:
            algorithm_id: 算法ID
            ciphertext: 密文
            **kwargs: 额外参数
            
        Returns:
            明文
        """
        if algorithm_id not in self.algorithms:
            raise ValueError(f"Algorithm {algorithm_id} not configured")
        
        algorithm_info = self.algorithms[algorithm_id]
        algorithm = algorithm_info['instance']
        
        # 调用操作前回调
        pre_result = None
        if self.pre_operation_callback:
            pre_result = self.pre_operation_callback('decrypt', algorithm_id, ciphertext)
        
        # 模拟芯片处理延迟
        time.sleep(self.config.processing_delay)
        
        # 执行解密
        iv = kwargs.get('iv')
        plaintext = algorithm.decrypt(ciphertext, iv)
        
        # 调用操作后回调
        if self.post_operation_callback:
            self.post_operation_callback('decrypt', algorithm_id, ciphertext, plaintext, pre_result)
        
        return plaintext
    
    def sign(self, algorithm_id: str, message: bytes, **kwargs) -> bytes:
        """
        执行签名操作
        
        Args:
            algorithm_id: 算法ID
            message: 消息
            **kwargs: 额外参数
            
        Returns:
            签名
        """
        if algorithm_id not in self.algorithms:
            raise ValueError(f"Algorithm {algorithm_id} not configured")
        
        algorithm_info = self.algorithms[algorithm_id]
        algorithm = algorithm_info['instance']
        
        # 调用操作前回调
        pre_result = None
        if self.pre_operation_callback:
            pre_result = self.pre_operation_callback('sign', algorithm_id, message)
        
        # 模拟芯片处理延迟
        time.sleep(self.config.processing_delay)
        
        # 执行签名
        if algorithm_info['type'] == AlgorithmType.SM2:
            user_id = kwargs.get('user_id', b'1234567812345678')
            signature = algorithm.sign(message, user_id)
        else:
            signature = algorithm.sign(message)
        
        # 调用操作后回调
        if self.post_operation_callback:
            self.post_operation_callback('sign', algorithm_id, message, signature, pre_result)
        
        return signature
    
    def verify(self, algorithm_id: str, message: bytes, signature: bytes, **kwargs) -> bool:
        """
        执行验签操作
        
        Args:
            algorithm_id: 算法ID
            message: 消息
            signature: 签名
            **kwargs: 额外参数
            
        Returns:
            验证结果
        """
        if algorithm_id not in self.algorithms:
            raise ValueError(f"Algorithm {algorithm_id} not configured")
        
        algorithm_info = self.algorithms[algorithm_id]
        algorithm = algorithm_info['instance']
        
        # 调用操作前回调
        pre_result = None
        if self.pre_operation_callback:
            pre_result = self.pre_operation_callback('verify', algorithm_id, message + signature)
        
        # 模拟芯片处理延迟
        time.sleep(self.config.processing_delay)
        
        # 执行验签
        if algorithm_info['type'] == AlgorithmType.SM2:
            user_id = kwargs.get('user_id', b'1234567812345678')
            result = algorithm.verify(message, signature, user_id)
        else:
            result = algorithm.verify(message, signature)
        
        # 调用操作后回调
        if self.post_operation_callback:
            self.post_operation_callback('verify', algorithm_id, message + signature, result, pre_result)
        
        return result
    
    def get_public_key(self, algorithm_id: str) -> bytes:
        """
        获取公钥
        
        Args:
            algorithm_id: 算法ID
            
        Returns:
            公钥数据
        """
        if algorithm_id not in self.algorithms:
            raise ValueError(f"Algorithm {algorithm_id} not configured")
        
        algorithm_info = self.algorithms[algorithm_id]
        algorithm = algorithm_info['instance']
        
        return algorithm.get_public_key()
    
    def set_operation_callbacks(self, 
                               pre_callback: Optional[Callable] = None,
                               post_callback: Optional[Callable] = None):
        """
        设置操作前后的回调函数
        
        Args:
            pre_callback: 操作前回调函数，签名为 (operation: str, algorithm_id: str, data: bytes) -> Any
            post_callback: 操作后回调函数，签名为 (operation: str, algorithm_id: str, data: bytes, result: Any, pre_result: Any) -> None
        """
        self.pre_operation_callback = pre_callback
        self.post_operation_callback = post_callback

    def get_cryptography_supported_algorithms(self) -> List[str]:
        """
        获取支持cryptography库的算法列表
        
        Returns:
            支持cryptography库的算法名称列表
        """
        # 定义支持cryptography库的算法
        cryptography_algorithms = ['aes', 'rsa', 'ecc']
        
        if not self.config.cryptography_support:
            return []
        
        # 返回当前芯片支持且cryptography库也支持的算法
        supported = []
        for alg_id, alg_info in self.algorithms.items():
            if alg_info['type'].value in cryptography_algorithms:
                supported.append(alg_info['type'].value)
        
        return supported
    
    def should_use_cryptography(self, algorithm: str) -> bool:
        """
        判断指定算法是否应该使用cryptography库
        
        Args:
            algorithm: 算法名称
            
        Returns:
            True if should use cryptography, False otherwise
        """
        return (self.config.cryptography_support and 
                algorithm.lower() in self.get_cryptography_supported_algorithms())

    def get_chip_info(self) -> Dict[str, Any]:
        """获取芯片信息"""
        return {
            'chip_type': self.config.chip_type.value,
            'process_node': self.config.process_node,
            'clock_frequency': self.config.clock_frequency,
            'voltage': self.config.voltage,
            'temperature': self.config.temperature,
            'base_power_mw': self.config.base_power_mw,
            'processing_delay': self.config.processing_delay,
            'pipeline_stages': self.config.pipeline_stages,
            'cache_size_kb': self.config.cache_size_kb,
            'protection_features': {
                'masking_enabled': self.config.masking_enabled,
                'randomization_enabled': self.config.randomization_enabled,
                'clock_gating_enabled': self.config.clock_gating_enabled,
                'power_gating_enabled': self.config.power_gating_enabled,
                'dvfs_enabled': self.config.dvfs_enabled
            },
            'cryptography_support': self.config.cryptography_support,
            'cryptography_algorithms': self.get_cryptography_supported_algorithms(),
            'algorithms': {aid: info['type'].value for aid, info in self.algorithms.items()}
        }
    


# 预定义的芯片配置
CHIP_CONFIGS = {
    'stm32f4': ChipConfig(
        chip_type=ChipType.STM32,
        process_node="40nm",
        clock_frequency=168_000_000,
        voltage=3.3,
        base_power_mw=80.0,
        processing_delay=5e-4,
        pipeline_stages=3,
        cache_size_kb=64,
        clock_gating_enabled=True,
        cryptography_support=True  # 高性能ARM Cortex-M4支持硬件加速
    ),
    
    'arm_cortex_m4': ChipConfig(
        chip_type=ChipType.ARM_CORTEX,
        process_node="65nm",
        clock_frequency=100_000_000,
        voltage=1.8,
        base_power_mw=45.0,
        processing_delay=3e-4,
        pipeline_stages=3,
        cache_size_kb=32,
        clock_gating_enabled=True,
        cryptography_support=True  # ARM Cortex-M4支持硬件加速
    ),
    
    'fpga_xilinx': ChipConfig(
        chip_type=ChipType.FPGA,
        process_node="28nm",
        clock_frequency=200_000_000,
        voltage=1.2,
        base_power_mw=150.0,
        processing_delay=1e-4,
        pipeline_stages=5,
        cache_size_kb=128,
        clock_gating_enabled=True,
        power_gating_enabled=True,
        dvfs_enabled=True,
        cryptography_support=True  # FPGA可配置硬件加速器
    ),
    
    'secure_element': ChipConfig(
        chip_type=ChipType.SECURE_ELEMENT,
        process_node="180nm",
        clock_frequency=50_000_000,
        voltage=3.3,
        base_power_mw=25.0,
        processing_delay=1e-3,
        pipeline_stages=2,
        cache_size_kb=16,
        masking_enabled=True,
        randomization_enabled=True,
        clock_gating_enabled=True,
        power_gating_enabled=True,
        cryptography_support=False  # 安全芯片通常使用原生实现避免侧信道
    ),
    
    # 新增基于 realistic_power_model.py 的配置
    'avr_8bit': ChipConfig(
        chip_type=ChipType.GENERIC,
        process_node="180nm",
        clock_frequency=16_000_000,
        voltage=5.0,
        base_power_mw=20.0,
        processing_delay=2e-3,
        pipeline_stages=1,
        cache_size_kb=2,
        cryptography_support=False  # 8位MCU资源有限，使用原生实现
    ),
    
    'asic_crypto': ChipConfig(
        chip_type=ChipType.ASIC,
        process_node="14nm",
        clock_frequency=1_000_000_000,
        voltage=0.9,
        base_power_mw=200.0,
        processing_delay=1e-5,
        pipeline_stages=8,
        cache_size_kb=512,
        masking_enabled=True,
        randomization_enabled=True,
        clock_gating_enabled=True,
        power_gating_enabled=True,
        dvfs_enabled=True,
        cryptography_support=True  # 专用加密ASIC支持硬件加速
    )
}


def create_chip(chip_name: str = 'generic', **kwargs) -> CryptoChip:
    """
    创建加密芯片实例
    
    Args:
        chip_name: 芯片名称或配置名
        **kwargs: 额外配置参数
        
    Returns:
        加密芯片实例
    """
    if chip_name in CHIP_CONFIGS:
        config = copy.deepcopy(CHIP_CONFIGS[chip_name])
        for key, value in kwargs.items():
            if hasattr(config, key):
                setattr(config, key, value)
    else:
        config = ChipConfig(**kwargs)
    
    return CryptoChip(config)
