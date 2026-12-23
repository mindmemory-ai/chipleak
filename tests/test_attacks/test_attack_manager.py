#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Attack管理器Test用例
"""

import os
import sys
import unittest
import tempfile
import json
from pathlib import Path

# Add父DirectoryToPath
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from attacks.manager import SideChannelAttackManager, create_attack_manager, AttackConfiguration
from attacks.base import AttackResult
from attacks.algorithm_specific import AlgorithmSpecificResult


class TestAttackManager(unittest.TestCase):
    """Attack管理器TestClass"""
    
    @classmethod
    def setUpClass(cls):
        """SettingsTestData"""
        cls.test_data_dir = Path(__file__).parent.parent / "power_traces"
        cls.aes_traces = cls.test_data_dir / "aes_test_traces.npz"
        cls.sm4_traces = cls.test_data_dir / "sm4_test_traces.npz"
        
        # CheckTestDataYesNo存In
        if not cls.aes_traces.exists():
            raise unittest.SkipTest(f"TestDataNot存In: {cls.aes_traces}")
    
    def setUp(self):
        """EachTest前的Settings"""
        self.manager = SideChannelAttackManager(log_level="WARNING")  # 减少日志Output
    
    def test_manager_initialization(self):
        """Test管理器Initialize"""
        self.assertIsNotNone(self.manager.basic_attacks)
        self.assertIsNotNone(self.manager.algorithm_attacks)
        self.assertIn('cpa', self.manager.basic_attacks)
        self.assertIn('dpa', self.manager.basic_attacks)
        self.assertIn('spa', self.manager.basic_attacks)
        self.assertIn('template', self.manager.basic_attacks)
    
    def test_data_loading(self):
        """TestDataLoad"""
        result = self.manager.load_data(str(self.aes_traces))
        self.assertTrue(result, "DataLoadFailed")
        
        self.assertIsNotNone(self.manager.traces, "TraceData未Load")
        self.assertIsNotNone(self.manager.plaintexts, "PlaintextData未Load")
        self.assertIsNotNone(self.manager.keys, "KeyData未Load")
        self.assertEqual(self.manager.algorithm, "aes", "AlgorithmClass型Error")
    
    def test_data_loading_with_algorithm(self):
        """Test指定Algorithm的DataLoad"""
        result = self.manager.load_data(str(self.aes_traces), algorithm="aes")
        self.assertTrue(result, "指定AlgorithmDataLoadFailed")
        self.assertEqual(self.manager.algorithm, "aes", "指定AlgorithmClass型Error")
    
    def test_basic_cpa_attack(self):
        """Test基础CPAAttack"""
        self.manager.load_data(str(self.aes_traces))
        result = self.manager.run_basic_attack('cpa', target_byte=0)
        
        self.assertIsInstance(result, AttackResult, "ReturnResultClass型Error")
        self.assertEqual(result.attack_type, "CPA", "AttackClass型Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_basic_dpa_attack(self):
        """Test基础DPAAttack"""
        self.manager.load_data(str(self.aes_traces))
        result = self.manager.run_basic_attack('dpa', target_byte=0)
        
        self.assertIsInstance(result, AttackResult, "ReturnResultClass型Error")
        self.assertEqual(result.attack_type, "DPA", "AttackClass型Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_algorithm_specific_cpa_attack(self):
        """TestAlgorithm特定CPAAttack"""
        self.manager.load_data(str(self.aes_traces))
        result = self.manager.run_algorithm_specific_attack('cpa', target_operation="sbox_output")
        
        self.assertIsInstance(result, AlgorithmSpecificResult, "ReturnResultClass型Error")
        self.assertEqual(result.algorithm, "AES", "Algorithm名称Error")
        self.assertEqual(result.attack_type, "CPA", "AttackClass型Error")
        self.assertEqual(result.target_operation, "sbox_output", "目标操作Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_comprehensive_attack(self):
        """Test综合Attack"""
        self.manager.load_data(str(self.aes_traces))
        results = self.manager.run_comprehensive_attack(target_byte=0, attack_types=['cpa', 'dpa'])
        
        self.assertIsInstance(results, dict, "综合AttackResult应该YesDictionary")
        self.assertIn('algorithm', results, "缺少Algorithm字段")
        self.assertIn('basic_attacks', results, "缺少基础AttackResult")
        self.assertIn('algorithm_specific_attacks', results, "缺少Algorithm特定AttackResult")
        self.assertIn('summary', results, "缺少摘要Information")
        
        # Check摘要Information
        summary = results['summary']
        self.assertIn('basic_attacks_success', summary)
        self.assertIn('algorithm_specific_success', summary)
        self.assertIn('overall_success_rate', summary)
        
        # CheckSuccess率
        self.assertGreaterEqual(summary['overall_success_rate'], 0.0)
        self.assertLessEqual(summary['overall_success_rate'], 1.0)
    
    def test_save_results(self):
        """TestResultSave"""
        self.manager.load_data(str(self.aes_traces))
        result = self.manager.run_basic_attack('cpa', target_byte=0)
        
        with tempfile.TemporaryDirectory() as temp_dir:
            filepath = self.manager.save_results(result, output_dir=temp_dir)
            
            self.assertTrue(os.path.exists(filepath), "ResultFile未Save")
            
            # VerifyFile内容
            with open(filepath, 'r', encoding='utf-8') as f:
                saved_data = json.load(f)
            
            self.assertEqual(saved_data['attack_type'], "CPA")
            self.assertIn('confidence', saved_data)
            self.assertIn('execution_time', saved_data)
    
    def test_get_available_algorithms(self):
        """Test获取可用Algorithm"""
        algorithms = self.manager.get_available_algorithms()
        self.assertIsInstance(algorithms, list, "AlgorithmList应该YesList")
        self.assertIn('aes', algorithms, "应该IncludeAESAlgorithm")
        self.assertIn('sm4', algorithms, "应该IncludeSM4Algorithm")
    
    def test_get_available_attacks(self):
        """Test获取可用Attack"""
        attacks = self.manager.get_available_attacks()
        self.assertIsInstance(attacks, list, "AttackList应该YesList")
        self.assertIn('cpa', attacks, "应该IncludeCPAAttack")
        self.assertIn('dpa', attacks, "应该IncludeDPAAttack")
    
    def test_get_algorithm_info(self):
        """Test获取AlgorithmInformation"""
        self.manager.load_data(str(self.aes_traces))
        info = self.manager.get_algorithm_info()
        
        self.assertIsInstance(info, dict, "AlgorithmInformation应该YesDictionary")
        self.assertIn('algorithm', info, "缺少Algorithm字段")
        self.assertIn('parameters', info, "缺少Parameters字段")
        self.assertIn('target_operations', info, "缺少目标操作字段")
        self.assertIn('leakage_models', info, "缺少泄漏模型字段")
    
    def test_invalid_attack_type(self):
        """TestNo效AttackClass型"""
        self.manager.load_data(str(self.aes_traces))
        
        with self.assertRaises(ValueError):
            self.manager.run_basic_attack('invalid_attack')
        
        with self.assertRaises(ValueError):
            self.manager.run_algorithm_specific_attack('invalid_attack')
    
    def test_no_data_loaded(self):
        """Test未LoadData的情况"""
        with self.assertRaises(ValueError):
            self.manager.run_basic_attack('cpa')
    
    def test_sm4_data_loading(self):
        """TestSM4DataLoad"""
        if not self.sm4_traces.exists():
            self.skipTest("SM4TestDataNot存In")
        
        result = self.manager.load_data(str(self.sm4_traces))
        self.assertTrue(result, "SM4DataLoadFailed")
        self.assertEqual(self.manager.algorithm, "sm4", "SM4AlgorithmClass型Error")


class TestAttackConfiguration(unittest.TestCase):
    """AttackConfigurationTestClass"""
    
    def test_default_configuration(self):
        """TestDefaultConfiguration"""
        config = AttackConfiguration()
        
        self.assertEqual(config.algorithm, "aes")
        self.assertEqual(config.attack_type, "cpa")
        self.assertEqual(config.target_byte, 0)
        self.assertEqual(config.target_operation, "sbox_output")
        self.assertEqual(config.threshold, 0.1)
        self.assertFalse(config.verbose)
        self.assertTrue(config.save_results)
        self.assertEqual(config.output_dir, "attack_results")
    
    def test_custom_configuration(self):
        """Test自定义Configuration"""
        config = AttackConfiguration(
            algorithm="sm4",
            attack_type="dpa",
            target_byte=1,
            target_operation="sbox_input",
            threshold=0.2,
            verbose=True,
            save_results=False,
            output_dir="custom_results"
        )
        
        self.assertEqual(config.algorithm, "sm4")
        self.assertEqual(config.attack_type, "dpa")
        self.assertEqual(config.target_byte, 1)
        self.assertEqual(config.target_operation, "sbox_input")
        self.assertEqual(config.threshold, 0.2)
        self.assertTrue(config.verbose)
        self.assertFalse(config.save_results)
        self.assertEqual(config.output_dir, "custom_results")


class TestCreateAttackManager(unittest.TestCase):
    """CreateAttack管理器TestClass"""
    
    @classmethod
    def setUpClass(cls):
        """SettingsTestData"""
        cls.test_data_dir = Path(__file__).parent.parent / "power_traces"
        cls.aes_traces = cls.test_data_dir / "aes_test_traces.npz"
    
    def test_create_attack_manager(self):
        """TestCreateAttack管理器便捷Function"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        manager = create_attack_manager(str(self.aes_traces), log_level="WARNING")
        
        self.assertIsInstance(manager, SideChannelAttackManager)
        self.assertEqual(manager.algorithm, "aes")
        self.assertIsNotNone(manager.traces)
    
    def test_create_attack_manager_with_algorithm(self):
        """Test指定AlgorithmCreateAttack管理器"""
        if not self.aes_traces.exists():
            self.skipTest("AESTestDataNot存In")
        
        manager = create_attack_manager(str(self.aes_traces), algorithm="aes", log_level="WARNING")
        
        self.assertIsInstance(manager, SideChannelAttackManager)
        self.assertEqual(manager.algorithm, "aes")
    
    def test_create_attack_manager_invalid_file(self):
        """TestNo效FileCreateAttack管理器"""
        with self.assertRaises(RuntimeError):
            create_attack_manager("nonexistent_file.npz", log_level="WARNING")


if __name__ == '__main__':
    # SettingsTest环境
    test_loader = unittest.TestLoader()
    test_suite = unittest.TestSuite()
    
    # AddTest用例
    test_suite.addTests(test_loader.loadTestsFromTestCase(TestAttackManager))
    test_suite.addTests(test_loader.loadTestsFromTestCase(TestAttackConfiguration))
    test_suite.addTests(test_loader.loadTestsFromTestCase(TestCreateAttackManager))
    
    # RunTest
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)
    
    # OutputTestResult
    if result.wasSuccessful():
        print("\n[OK] AllAttack管理器TestThrough!")
    else:
        print(f"\n[FAIL] TestFailed: {len(result.failures)} 个Failed, {len(result.errors)} 个Error")
        sys.exit(1)
