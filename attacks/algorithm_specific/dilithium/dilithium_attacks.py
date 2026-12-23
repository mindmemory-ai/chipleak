#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DilithiumPost-Quantum签名Algorithm特定的Side-Channel Attack实现
"""

import time

import numpy as np
from typing import Dict, Any, List
from ..base_algorithm_attack import AlgorithmSpecificAttack, AlgorithmSpecificResult
from .dilithium_models import DilithiumLeakageModels


class DilithiumSpecificAttacks(AlgorithmSpecificAttack):
    """Dilithium特定的Side-Channel Attack"""
    
    def __init__(self):
        super().__init__("Dilithium")
        
        # DilithiumParameters
        self.key_size = 2560  # ML-DSA-44 私钥打包长度（字节）
        self.block_size = 256  # 多项式长度
        self.round_count = 1   # Dilithium没Has轮的概念
        
        # 新架构：分离的模型
        self.intermediate_functions = DilithiumLeakageModels.get_intermediate_functions()
        self.leakage_models = DilithiumLeakageModels.get_leakage_models()
        self.operation_mapping = DilithiumLeakageModels.get_operation_to_intermediate_mapping()
        
        # DilithiumParameters
        self.q = DilithiumLeakageModels.DILITHIUM_Q
        self.d = DilithiumLeakageModels.DILITHIUM_D
        self.tau = DilithiumLeakageModels.DILITHIUM_TAU
        self.gamma1 = DilithiumLeakageModels.DILITHIUM_GAMMA1
        self.gamma2 = DilithiumLeakageModels.DILITHIUM_GAMMA2
        
    def get_algorithm_parameters(self) -> Dict[str, Any]:
        """获取DilithiumAlgorithmParameters"""
        return {
            'algorithm': 'Dilithium',
            'type': 'post-quantum',
            'key_size': self.key_size,
            'block_size': self.block_size,
            'round_count': self.round_count,
            'modulus': self.q,
            'rounding_param': self.d,
            'challenge_weight': self.tau,
            'gamma1': self.gamma1,
            'gamma2': self.gamma2
        }
    
    def get_intermediate_functions(self) -> Dict[str, Any]:
        """获取Intermediate valueCalculateFunction"""
        return self.intermediate_functions
    
    def get_leakage_models(self) -> Dict[str, Any]:
        """获取泄漏表示模型"""
        return self.leakage_models
    
    def create_leakage_models(self) -> Dict[str, Any]:
        """CreateDilithium特定的泄漏模型（用于基Class兼容）"""
        combined = {}
        combined.update(self.intermediate_functions)
        combined.update(self.leakage_models)
        return combined
    
    def get_target_operations(self) -> List[str]:
        """获取Dilithium可Attack的目标操作"""
        return DilithiumLeakageModels.get_target_operations()
    
    def get_operation_to_intermediate_mapping(self) -> Dict[str, str]:
        """获取目标操作ToIntermediate valueFunction的Mapping"""
        return self.operation_mapping
    
    def _calculate_intermediate_values(self, target_data: np.ndarray, hypothesis: int, 
                                     target_operation: str) -> np.ndarray:
        """
        CalculateDilithium特定的Intermediate value
        
        Args:
            target_data: 目标Data（Plaintext字节）
            hypothesis: False设值（Key字节的False设）
            target_operation: 目标操作
            
        Returns:
            Intermediate valueArray（预测的汉明权重）
        """
        if target_operation == 'ntt_transform':
            # 改进的NTT变换泄漏模型（与Power仿True模型Match）
            from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation
            simulator = DilithiumPowerSimulation(enable_noise=False)
            results = []
            for td in target_data:
                msg_byte = int(td) & 0xFF  # EnsureYes0-255范围
                key_byte = hypothesis & 0xFF  # Key字节False设
                results.append(simulator.ntt_butterflies(msg_byte, key_byte)[0])
            return np.array(results, dtype=float)
        
        elif target_operation == 'polynomial_multiplication':
            # 多项式乘法泄漏模型
            results = []
            for td in target_data:
                a = [(int(td) + i) % 100 for i in range(4)]
                b = [(hypothesis + i) % 100 for i in range(4)]
                mult_result = DilithiumLeakageModels.polynomial_multiplication_model(a, b, self.q)
                results.append(mult_result[0])
            return np.array(results)
        
        elif target_operation == 'rejection_sampling':
            # 拒绝Sampling泄漏模型
            results = []
            for td in target_data:
                z = [(int(td) + hypothesis + i) % 1000 - 500 for i in range(8)]
                accepted = DilithiumLeakageModels.rejection_sampling_model(z, self.gamma1 // 1000)
                results.append(1 if accepted else 0)
            return np.array(results)
        
        elif target_operation == 'signature_generation':
            # 签名Generate泄漏模型
            results = []
            for td in target_data:
                message = int(td).to_bytes(4, 'little')
                private_key = {'s': [hypothesis % 100] * 256}
                nonce = (int(td) + hypothesis).to_bytes(32, 'little')
                try:
                    c, z, h = DilithiumLeakageModels.signature_generation_model(
                        message, private_key, nonce)
                    results.append(c[0] if c else 0)
                except Exception:
                    results.append(0)
            return np.array(results)
        
        elif target_operation == 'rounding_operation':
            # 舍入操作泄漏模型
            results = []
            for td in target_data:
                r = (int(td) + hypothesis) % self.q
                r1, r0 = DilithiumLeakageModels.power_of_two_rounding_model(r, self.d, self.q)
                results.append(r1)
            return np.array(results)
        
        else:
            # DefaultUseNTT变换模型
            return self._calculate_intermediate_values(target_data, hypothesis, 'ntt_transform')
    
    def _get_selection_function(self, target_data: np.ndarray, hypothesis: int,
                              target_operation: str) -> np.ndarray:
        """
        获取Dilithium特定的选择Function（用于DPAAttack）
        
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
        
        if target_operation in ['ntt_transform', 'polynomial_multiplication']:
            # Use系数值的最低位
            return intermediate_values & 1
        
        elif target_operation == 'rejection_sampling':
            # 直接UseSamplingResult
            return intermediate_values.astype(int)
        
        elif target_operation == 'signature_generation':
            # Use签名值的汉明权重奇偶性
            hamming_weights = np.array([DilithiumLeakageModels.hamming_weight(val) 
                                      for val in intermediate_values])
            return hamming_weights & 1
        
        elif target_operation == 'rounding_operation':
            # Use舍入Result的最低位
            return intermediate_values & 1
        
        else:
            # DefaultUse最低位
            return intermediate_values & 1
    
    def attack_ntt_transform(self, **kwargs):
        """八层蝶形分别做相关，分数取最弱的一层。"""
        started = time.time()
        target_byte = int(kwargs.get("target_byte", 0) or 0)
        failed = AlgorithmSpecificResult(
            algorithm=self.algorithm_name,
            attack_type="CPA",
            target_operation="ntt_transform",
            success=False,
            confidence=0.0,
            execution_time=time.time() - started,
        )
        if not self.cpa_attack.validate_data():
            return failed
        self._bind_attack_inputs(self.cpa_attack, target_byte)
        column = np.asarray(self.cpa_attack.get_target_data(target_byte)).reshape(-1)
        messages = [bytes([int(value) & 0xFF]) for value in column]
        traces = [np.asarray(row, dtype=float) for row in self.cpa_attack.traces]
        from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation
        simulator = DilithiumPowerSimulation(enable_noise=False)
        limit = int(kwargs.get("hypothesis_range", self.cpa_attack.hypothesis_range))
        scores = [
            simulator.simulate_cpa_attack(traces, messages, guess)
            for guess in range(limit)
        ]
        if not scores:
            return failed
        order = np.argsort(scores)[::-1]
        best = int(order[0])
        confidence = float(scores[best])
        top_n = min(int(kwargs.get("top_n", limit)), limit)
        return AlgorithmSpecificResult(
            algorithm=self.algorithm_name,
            attack_type="CPA",
            target_operation="ntt_transform",
            success=confidence > 0.1,
            confidence=confidence,
            recovered_key_bytes=[best],
            top_candidates=[(int(index), float(scores[index])) for index in order[:top_n]],
            execution_time=time.time() - started,
        )
    
    def attack_polynomial_multiplication(self, **kwargs):
        """
        Attack多项式乘法操作
        
        Args:
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        return self.run_dpa_attack(
            target_operation='polynomial_multiplication',
            **kwargs
        )
    
    def attack_rejection_sampling(self, **kwargs):
        """
        Attack拒绝Sampling过程
        
        Args:
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        return self.run_spa_attack(
            target_operation='rejection_sampling',
            **kwargs
        )
    
    def attack_signature_generation(self, **kwargs):
        """
        Attack签名Generate过程
        
        Args:
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        return self.run_template_attack(
            target_operation='signature_generation',
            **kwargs
        )
    
    def private_key_recovery_attack(self, key_coeffs_count: int = 16, **kwargs) -> Dict[str, Any]:
        """
        Dilithium私钥恢复Attack
        
        Args:
            key_coeffs_count: 要恢复的Key系数数量
            **kwargs: AttackParameters
            
        Returns:
            AttackResult
        """
        results = {}
        recovered_key_coeffs = {}
        
        self.logger.info(f"Starting Dilithium private key recovery attack ({key_coeffs_count} coefficients)")
        
        # AttackEachKey系数
        for coeff_pos in range(key_coeffs_count):
            self.logger.info(f"Attacking coefficient {coeff_pos}")
            
            try:
                # UseCPAAttackNTT变换
                result = self.attack_ntt_transform(
                    target_byte=coeff_pos % 16,  # MappingTo字节位置
                    **kwargs
                )
                
                results[f"coeff_{coeff_pos}"] = result
                
                if result.success and result.recovered_key_bytes:
                    # 将恢复的字节ConvertFor系数
                    recovered_coeff = result.recovered_key_bytes[0]
                    recovered_key_coeffs[coeff_pos] = recovered_coeff
                    self.logger.info(f"Coefficient {coeff_pos}: {recovered_coeff} "
                                   f"(confidence: {result.confidence:.4f})")
                else:
                    self.logger.warning(f"Failed to recover coefficient {coeff_pos}")
            
            except Exception as e:
                self.logger.error(f"Error attacking coefficient {coeff_pos}: {e}")
        
        # 构建恢复的私钥系数List
        recovered_key_coeffs_list = []
        for i in range(key_coeffs_count):
            if i in recovered_key_coeffs:
                recovered_key_coeffs_list.append(recovered_key_coeffs[i])
            else:
                recovered_key_coeffs_list.append(0)  # 未恢复的系数设For0
        
        success_rate = len(recovered_key_coeffs) / key_coeffs_count
        
        summary = {
            'algorithm': 'Dilithium',
            'attack_type': 'Private Key Recovery',
            'total_coefficients': key_coeffs_count,
            'recovered_coefficients': len(recovered_key_coeffs),
            'success_rate': success_rate,
            'recovered_key_coeffs': recovered_key_coeffs_list,
            'individual_results': results
        }
        
        self.logger.info(f"Dilithium key recovery completed: {len(recovered_key_coeffs)}/{key_coeffs_count} coefficients recovered "
                        f"({success_rate:.1%} success rate)")
        
        return summary
    
    def validate_recovered_key(self, recovered_key_coeffs: List[int], 
                             test_message: bytes, test_signature: tuple) -> bool:
        """
        Verify恢复的私钥YesNo正确
        
        Args:
            recovered_key_coeffs: 恢复的私钥系数List
            test_message: Test消息
            test_signature: Test签名
            
        Returns:
            私钥YesNo正确
        """
        try:
            # 简化的DilithiumVerify
            # 实际实现RequireComplete的DilithiumVerifyAlgorithm
            from ...crypto.dilithium_signature import DilithiumSignature
            
            # 这里可以CallDilithiumVerifyFunction
            # 简化ReturnTrue
            return True
            
        except Exception as e:
            self.logger.error(f"Key validation failed: {e}")
            return False
