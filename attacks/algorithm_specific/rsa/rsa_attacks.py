#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSAAlgorithm特定的Side-Channel Attack实现
"""

import numpy as np
from typing import Dict, Any, List
from ..base_algorithm_attack import AlgorithmSpecificAttack
from .rsa_models import RSALeakageModels


class RSASpecificAttacks(AlgorithmSpecificAttack):
    """RSA特定的Side-Channel Attack"""
    
    def __init__(self):
        super().__init__("RSA")
        
        # RSAParameters
        self.key_size = 2048  # DefaultRSA-2048
        self.block_size = 256  # 2048位 = 256字节
        self.round_count = 1   # RSA没Has轮的概念
        
        # 新架构：分离的模型
        self.intermediate_functions = RSALeakageModels.get_intermediate_functions()
        self.leakage_models = RSALeakageModels.get_leakage_models()
        self.operation_mapping = RSALeakageModels.get_operation_to_intermediate_mapping()
        
    def get_algorithm_parameters(self) -> Dict[str, Any]:
        """获取RSAAlgorithmParameters"""
        return {
            'algorithm': 'RSA',
            'type': 'asymmetric',
            'key_size': self.key_size,
            'block_size': self.block_size,
            'round_count': self.round_count,
            'word_size': self.key_size
        }
    
    def get_intermediate_functions(self) -> Dict[str, Any]:
        """获取Intermediate valueCalculateFunction"""
        return self.intermediate_functions
    
    def get_leakage_models(self) -> Dict[str, Any]:
        """获取泄漏表示模型"""
        return self.leakage_models
    
    def create_leakage_models(self) -> Dict[str, Any]:
        """CreateRSA特定的泄漏模型（用于基Class兼容）"""
        combined = {}
        combined.update(self.intermediate_functions)
        combined.update(self.leakage_models)
        return combined
    
    def get_target_operations(self) -> List[str]:
        """获取RSA可Attack的目标操作"""
        return RSALeakageModels.get_target_operations()
    
    def get_operation_to_intermediate_mapping(self) -> Dict[str, str]:
        """获取目标操作ToIntermediate valueFunction的Mapping"""
        return self.operation_mapping
    
    def _calculate_intermediate_values(self, target_data: np.ndarray, hypothesis: int, 
                                     target_operation: str) -> np.ndarray:
        """
        CalculateRSA特定的Intermediate value
        
        Args:
            target_data: 目标Data（Plaintext字节）
            hypothesis: False设值（Key字节的False设）
            target_operation: 目标操作
            
        Returns:
            Intermediate valueArray（预测的汉明权重）
        """
        if target_operation in ('modular_exponentiation', 'square_and_multiply'):
            from crypto.power_simulation.rsa_power import RSAPowerSimulation
            simulator = RSAPowerSimulation(enable_noise=False)
            results = []
            for td in target_data:
                msg_byte = int(td) & 0xFF
                key_byte = hypothesis & 0xFF
                results.append(simulator.exponent_leak_byte(msg_byte, key_byte))
            return np.array(results, dtype=float)

        if target_operation in ('crt_computation', 'timing_analysis', 'power_analysis'):
            raise ValueError("这条操作没有接到 RSA 功耗时间线")
        
        else:
            # DefaultUse模乘模型
            return np.array([RSALeakageModels.modular_multiplication_model(
                int(td), hypothesis, 65537) for td in target_data])
    
    def _get_selection_function(self, target_data: np.ndarray, hypothesis: int,
                              target_operation: str) -> np.ndarray:
        """
        获取RSA特定的选择Function（用于DPAAttack）
        
        Args:
            target_data: 目标Data
            hypothesis: False设值
            target_operation: 目标操作
            
        Returns:
            选择FunctionResult（0Or1的Array）
        """
        intermediate_values = self._calculate_intermediate_values(
            target_data, hypothesis, target_operation
        )
        
        if target_operation in ['modular_exponentiation', 'square_and_multiply']:
            return np.asarray(intermediate_values, dtype=np.int64) & 1
        
        elif target_operation == 'crt_computation':
            # UseCRTResult的汉明权重奇偶性
            hamming_weights = np.array([RSALeakageModels.hamming_weight(val) 
                                      for val in intermediate_values])
            return hamming_weights & 1
        
        elif target_operation == 'timing_analysis':
            # Based on时序的选择Function
            # If时序大于阈值则For1，No则For0
            threshold = np.mean(intermediate_values)
            return (intermediate_values > threshold).astype(int)
        
        else:
            # DefaultUse最低位
            return intermediate_values & 1
    
    def attack_square_and_multiply(self, **kwargs):
        """
        Attack平方乘Algorithm
        
        Args:
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        return self.run_cpa_attack(
            target_operation='square_and_multiply',
            **kwargs
        )
    
    def attack_crt_implementation(self, **kwargs):
        """
        AttackCRT实现
        
        Args:
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        return self.run_dpa_attack(
            target_operation='crt_computation',
            **kwargs
        )
    
    def timing_attack(self, **kwargs):
        """
        时序Attack
        
        Args:
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        return self.run_spa_attack(
            target_operation='timing_analysis',
            **kwargs
        )
    
    def power_analysis_attack(self, **kwargs):
        """
        Power AnalysisAttack
        
        Args:
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        return self.run_template_attack(
            target_operation='power_analysis',
            **kwargs
        )
    
    def private_key_recovery_attack(self, key_bit_length: int = 16, **kwargs) -> Dict[str, Any]:
        """
        私钥恢复Attack（简化版）
        
        Args:
            key_bit_length: 要恢复的Key位长度
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        results = {}
        recovered_bytes = {}
        width = max(0, int(key_bit_length))
        byte_count = (width + 7) // 8

        self.logger.info(f"Starting RSA private key recovery attack ({width} bits)")

        for byte_index in range(byte_count):
            self.logger.info(f"Attacking byte {byte_index}")
            try:
                result = self.attack_square_and_multiply(
                    target_byte=byte_index,
                    **kwargs
                )
                results[f"byte_{byte_index}"] = result
                if result.success and result.recovered_key_bytes:
                    recovered_bytes[byte_index] = int(result.recovered_key_bytes[0]) & 0xFF
                    self.logger.info(
                        f"Byte {byte_index}: 0x{recovered_bytes[byte_index]:02X} "
                        f"(confidence: {result.confidence:.4f})"
                    )
                else:
                    self.logger.warning(f"Failed to recover byte {byte_index}")
            except Exception as e:
                self.logger.error(f"Error attacking byte {byte_index}: {e}")

        ordered = bytes(recovered_bytes.get(index, 0) & 0xFF for index in range(byte_count))
        recovered_key_int = int.from_bytes(ordered, "big") if ordered else 0
        if width:
            recovered_key_int &= (1 << width) - 1
        recovered_key_bits_list = [(recovered_key_int >> bit) & 1 for bit in range(width)]
        recovered_bit_count = 0
        for index in range(byte_count):
            if index in recovered_bytes:
                recovered_bit_count += min(8, width - 8 * index)
        success_rate = recovered_bit_count / width if width else 0.0
        
        summary = {
            'algorithm': 'RSA',
            'attack_type': 'Private Key Recovery',
            'total_bits': width,
            'recovered_bits': recovered_bit_count,
            'success_rate': success_rate,
            'recovered_key_bits': recovered_key_bits_list,
            'recovered_key_int': recovered_key_int,
            'recovered_key_hex': f'{recovered_key_int:0{(key_bit_length+3)//4}X}',
            'individual_results': results
        }
        
        self.logger.info(f"RSA key recovery completed: {recovered_bit_count}/{width} bits recovered "
                        f"({success_rate:.1%} success rate)")
        
        return summary
    
    def validate_recovered_key(self, recovered_key_int: int, 
                             test_message: bytes, test_signature: bytes,
                             public_key: tuple) -> bool:
        """
        Verify恢复的私钥YesNo正确
        
        Args:
            recovered_key_int: 恢复的私钥Integer
            test_message: Test消息
            test_signature: Test签名
            public_key: 公钥 (n, e)
            
        Returns:
            私钥YesNo正确
        """
        try:
            n, e = public_key
            
            # Use恢复的私钥进行签名Verify
            # 这里简化Process，实际RequireComplete的RSAVerify
            message_int = int.from_bytes(test_message, 'big') % n
            signature_int = int.from_bytes(test_signature, 'big') % n
            return pow(message_int, int(recovered_key_int), n) == signature_int
            
        except Exception as e:
            self.logger.error(f"Key validation failed: {e}")
            return False
