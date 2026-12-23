#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Algorithm特定Side-Channel AttackTest用例
"""

import os
import sys
import unittest
import numpy as np
from pathlib import Path

# Add父DirectoryToPath
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from attacks.algorithm_specific import (
    ALGORITHM_ATTACKS,
    get_algorithm_attack,
    AlgorithmSpecificResult
)


class TestAlgorithmSpecificAttacks(unittest.TestCase):
    """Algorithm特定AttackTestClass"""
    
    @classmethod
    def setUpClass(cls):
        """SettingsTestData"""
        cls.test_data_dir = Path(__file__).parent.parent / "power_traces"
        cls.aes_traces = cls.test_data_dir / "aes_test_traces.npz"
        cls.sm4_traces = cls.test_data_dir / "sm4_test_traces.npz"
        
        # CheckTestDataYesNo存In
        if not cls.aes_traces.exists():
            raise unittest.SkipTest(f"TestDataNot存In: {cls.aes_traces}")
    
    def test_algorithm_attacks_availability(self):
        """TestAlgorithmAttack可用性"""
        expected_algorithms = ['aes', 'sm4', 'sm2', 'rsa', 'ecc', 'dilithium']
        
        for algorithm in expected_algorithms:
            self.assertIn(algorithm, ALGORITHM_ATTACKS, f"Algorithm {algorithm} Not可用")
    
    def test_get_algorithm_attack(self):
        """Test获取AlgorithmAttackClass"""
        for algorithm in ALGORITHM_ATTACKS.keys():
            attack_class = get_algorithm_attack(algorithm)
            self.assertIsNotNone(attack_class, f"No法获取 {algorithm} AttackClass")
            
            # Test实例化
            instance = attack_class()
            self.assertIsNotNone(instance, f"No法实例化 {algorithm} Attack器")
    
    def test_aes_specific_attack(self):
        """TestAES特定Attack"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        attack_class = get_algorithm_attack('aes')
        aes_attack = attack_class()
        
        # TestDataLoad
        result = aes_attack.load_data(str(self.aes_traces))
        self.assertTrue(result, "AESAttackDataLoadFailed")
        
        # TestAlgorithmParameters
        params = aes_attack.get_algorithm_parameters()
        self.assertIsInstance(params, dict, "AlgorithmParameters应该YesDictionary")
        self.assertEqual(params['algorithm'], 'AES', "Algorithm名称Error")
        self.assertIn('key_size', params, "缺少Key大小Parameters")
        self.assertIn('block_size', params, "缺少块大小Parameters")
        
        # Test目标操作
        operations = aes_attack.get_target_operations()
        self.assertIsInstance(operations, list, "目标操作应该YesList")
        self.assertGreater(len(operations), 0, "目标操作ListNot应该ForEmpty")
        
        # Test泄漏模型
        models = aes_attack.create_leakage_models()
        self.assertIsInstance(models, dict, "泄漏模型应该YesDictionary")
        self.assertGreater(len(models), 0, "泄漏模型Not应该ForEmpty")
    
    def test_aes_cpa_attack(self):
        """TestAES CPAAttack"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        attack_class = get_algorithm_attack('aes')
        aes_attack = attack_class()
        aes_attack.load_data(str(self.aes_traces))
        
        # RunCPAAttack
        result = aes_attack.run_cpa_attack(target_operation="sbox_output", target_byte=0)
        
        self.assertIsInstance(result, AlgorithmSpecificResult, "ReturnResultClass型Error")
        self.assertEqual(result.algorithm, "AES", "Algorithm名称Error")
        self.assertEqual(result.attack_type, "CPA", "AttackClass型Error")
        self.assertEqual(result.target_operation, "sbox_output", "目标操作Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_aes_dpa_attack(self):
        """TestAES DPAAttack"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        attack_class = get_algorithm_attack('aes')
        aes_attack = attack_class()
        aes_attack.load_data(str(self.aes_traces))
        
        # RunDPAAttack
        result = aes_attack.run_dpa_attack(target_operation="sbox_output", target_byte=0)
        
        self.assertIsInstance(result, AlgorithmSpecificResult, "ReturnResultClass型Error")
        self.assertEqual(result.algorithm, "AES", "Algorithm名称Error")
        self.assertEqual(result.attack_type, "DPA", "AttackClass型Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_sm4_specific_attack(self):
        """TestSM4特定Attack"""
        if not self.sm4_traces.exists():
            self.skipTest("SM4TestDataNot存In")
        
        attack_class = get_algorithm_attack('sm4')
        sm4_attack = attack_class()
        
        # TestDataLoad
        result = sm4_attack.load_data(str(self.sm4_traces))
        self.assertTrue(result, "SM4AttackDataLoadFailed")
        
        # TestAlgorithmParameters
        params = sm4_attack.get_algorithm_parameters()
        self.assertIsInstance(params, dict, "AlgorithmParameters应该YesDictionary")
        self.assertEqual(params['algorithm'], 'SM4', "Algorithm名称Error")
        
        # Test目标操作
        operations = sm4_attack.get_target_operations()
        self.assertIsInstance(operations, list, "目标操作应该YesList")
        self.assertGreater(len(operations), 0, "目标操作ListNot应该ForEmpty")
    
    def test_algorithm_specific_result(self):
        """TestAlgorithm特定Result"""
        result = AlgorithmSpecificResult(
            algorithm="AES",
            attack_type="CPA",
            target_operation="sbox_output",
            success=True,
            confidence=0.8,
            recovered_key_bytes=[0x2b],
            execution_time=1.5
        )
        
        self.assertEqual(result.algorithm, "AES")
        self.assertEqual(result.attack_type, "CPA")
        self.assertEqual(result.target_operation, "sbox_output")
        self.assertTrue(result.success)
        self.assertEqual(result.confidence, 0.8)
        self.assertEqual(result.recovered_key_bytes, [0x2b])
        self.assertEqual(result.execution_time, 1.5)
        self.assertIsInstance(result.metadata, dict)
    
    def test_invalid_algorithm(self):
        """TestNo效Algorithm"""
        with self.assertRaises(ValueError):
            get_algorithm_attack('invalid_algorithm')
    
    def test_multiple_target_operations(self):
        """TestMultiple目标操作"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        attack_class = get_algorithm_attack('aes')
        aes_attack = attack_class()
        aes_attack.load_data(str(self.aes_traces))
        
        operations = aes_attack.get_target_operations()
        
        # Test前几个操作
        for operation in operations[:min(3, len(operations))]:
            try:
                result = aes_attack.run_cpa_attack(target_operation=operation, target_byte=0)
                self.assertIsInstance(result, AlgorithmSpecificResult)
                self.assertEqual(result.target_operation, operation)
            except Exception as e:
                # 某些操作可能NotSupportOrRequire特殊Parameters
                self.assertIsInstance(e, (ValueError, NotImplementedError))


class TestAttackIntegration(unittest.TestCase):
    """Attack集成TestClass"""
    
    @classmethod
    def setUpClass(cls):
        """SettingsTestData"""
        cls.test_data_dir = Path(__file__).parent.parent / "power_traces"
        cls.aes_traces = cls.test_data_dir / "aes_test_traces.npz"
    
    def test_attack_comparison(self):
        """TestAttackCompare"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        attack_class = get_algorithm_attack('aes')
        aes_attack = attack_class()
        aes_attack.load_data(str(self.aes_traces))
        
        # Run多种Attack并CompareResult
        cpa_result = aes_attack.run_cpa_attack(target_operation="sbox_output", target_byte=0)
        dpa_result = aes_attack.run_dpa_attack(target_operation="sbox_output", target_byte=0)
        
        # CompareResult
        self.assertEqual(cpa_result.algorithm, dpa_result.algorithm)
        self.assertEqual(cpa_result.target_operation, dpa_result.target_operation)
        self.assertNotEqual(cpa_result.attack_type, dpa_result.attack_type)
        
        # Check置信度合理性
        self.assertGreaterEqual(cpa_result.confidence, 0.0)
        self.assertGreaterEqual(dpa_result.confidence, 0.0)
    
    def test_multiple_target_bytes(self):
        """TestMultiple目标字节"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        attack_class = get_algorithm_attack('aes')
        aes_attack = attack_class()
        aes_attack.load_data(str(self.aes_traces))
        
        # Test前几个字节
        for target_byte in range(min(4, 16)):  # AESHas16个字节
            try:
                result = aes_attack.run_cpa_attack(target_operation="sbox_output", target_byte=target_byte)
                self.assertIsInstance(result, AlgorithmSpecificResult)
                # Note：这里NotChecktarget_byte字段，因ForAlgorithmSpecificResult可能没Has这个字段
            except Exception as e:
                # 某些字节位置可能超出Data范围
                self.assertIsInstance(e, (ValueError, IndexError))


if __name__ == '__main__':
    # SettingsTest环境
    test_loader = unittest.TestLoader()
    test_suite = unittest.TestSuite()
    
    # AddTest用例
    test_suite.addTests(test_loader.loadTestsFromTestCase(TestAlgorithmSpecificAttacks))
    test_suite.addTests(test_loader.loadTestsFromTestCase(TestAttackIntegration))
    
    # RunTest
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)
    
    # OutputTestResult
    if result.wasSuccessful():
        print("\n[OK] AllAlgorithm特定AttackTestThrough!")
    else:
        print(f"\n[FAIL] TestFailed: {len(result.failures)} 个Failed, {len(result.errors)} 个Error")
        sys.exit(1)
