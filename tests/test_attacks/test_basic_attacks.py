#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
基础Side-Channel AttackTest用例
"""

import os
import sys
import unittest
import numpy as np
from pathlib import Path

# Add父DirectoryToPath
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from attacks.base import AttackResult
from attacks.cpa import CPAAttack
from attacks.dpa import DPAAttack
from attacks.spa import SPAAttack
from attacks.template import TemplateAttack


class TestBasicAttacks(unittest.TestCase):
    """基础AttackTestClass"""
    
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
        self.cpa = CPAAttack()
        self.dpa = DPAAttack()
        self.spa = SPAAttack()
        self.template = TemplateAttack()
    
    def test_cpa_attack_data_loading(self):
        """TestCPAAttackDataLoad"""
        result = self.cpa.load_data(str(self.aes_traces))
        self.assertTrue(result, "CPAAttackDataLoadFailed")
        self.assertIsNotNone(self.cpa.traces, "TraceData未Load")
        self.assertIsNotNone(self.cpa.plaintexts, "PlaintextData未Load")
        self.assertIsNotNone(self.cpa.keys, "KeyData未Load")
    
    def test_cpa_attack_execution(self):
        """TestCPAAttackExecute"""
        self.cpa.load_data(str(self.aes_traces))
        result = self.cpa.attack(target_byte=0)
        
        self.assertIsInstance(result, AttackResult, "ReturnResultClass型Error")
        self.assertEqual(result.attack_type, "CPA", "AttackClass型Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertLessEqual(result.confidence, 1.0, "置信度应该Not超过1")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_dpa_attack_data_loading(self):
        """TestDPAAttackDataLoad"""
        result = self.dpa.load_data(str(self.aes_traces))
        self.assertTrue(result, "DPAAttackDataLoadFailed")
        self.assertIsNotNone(self.dpa.traces, "TraceData未Load")
        self.assertIsNotNone(self.dpa.plaintexts, "PlaintextData未Load")
    
    def test_dpa_attack_execution(self):
        """TestDPAAttackExecute"""
        self.dpa.load_data(str(self.aes_traces))
        result = self.dpa.attack(target_byte=0)
        
        self.assertIsInstance(result, AttackResult, "ReturnResultClass型Error")
        self.assertEqual(result.attack_type, "DPA", "AttackClass型Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_spa_attack_data_loading(self):
        """TestSPAAttackDataLoad"""
        result = self.spa.load_data(str(self.aes_traces))
        self.assertTrue(result, "SPAAttackDataLoadFailed")
        self.assertIsNotNone(self.spa.traces, "TraceData未Load")
    
    def test_spa_attack_execution(self):
        """TestSPAAttackExecute"""
        self.spa.load_data(str(self.aes_traces))
        result = self.spa.attack(target_byte=0)
        
        self.assertIsInstance(result, AttackResult, "ReturnResultClass型Error")
        self.assertEqual(result.attack_type, "SPA", "AttackClass型Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_template_attack_data_loading(self):
        """TestTemplate AttackDataLoad"""
        result = self.template.load_data(str(self.aes_traces))
        self.assertTrue(result, "Template AttackDataLoadFailed")
        self.assertIsNotNone(self.template.traces, "TraceData未Load")
    
    def test_template_attack_execution(self):
        """TestTemplate AttackExecute"""
        self.template.load_data(str(self.aes_traces))
        result = self.template.attack(target_byte=0)
        
        self.assertIsInstance(result, AttackResult, "ReturnResultClass型Error")
        self.assertEqual(result.attack_type, "Template", "AttackClass型Error")
        self.assertGreaterEqual(result.confidence, 0.0, "置信度应该非负")
        self.assertGreater(result.execution_time, 0, "Execute时间应该大于0")
    
    def test_data_validation(self):
        """TestDataVerify"""
        # Test未LoadData的情况
        self.assertFalse(self.cpa.validate_data(), "未LoadData时Verify应该Failed")
        
        # LoadData后Verify
        self.cpa.load_data(str(self.aes_traces))
        self.assertTrue(self.cpa.validate_data(), "LoadData后Verify应该Success")
    
    def test_target_data_extraction(self):
        """Test目标DataExtract"""
        self.cpa.load_data(str(self.aes_traces))
        
        # TestNot同目标字节
        for target_byte in [0, 1, 2]:
            try:
                target_data = self.cpa.get_target_data(target_byte)
                self.assertIsInstance(target_data, np.ndarray, "目标Data应该YesnumpyArray")
                self.assertGreater(len(target_data), 0, "目标DataNot应该ForEmpty")
            except ValueError:
                # If目标字节超出范围，应该抛出ValueError
                pass
    
    def test_intermediate_values_calculation(self):
        """TestIntermediate valueCalculate"""
        self.cpa.load_data(str(self.aes_traces))
        target_data = self.cpa.get_target_data(0)
        
        for hypothesis in [0x00, 0x55, 0xAA, 0xFF]:
            intermediate = self.cpa.calculate_intermediate_values(target_data, hypothesis)
            self.assertIsInstance(intermediate, np.ndarray, "Intermediate value应该YesnumpyArray")
            self.assertEqual(len(intermediate), len(target_data), "Intermediate value长度应该与目标Data一致")
    
    def test_correlation_calculation(self):
        """Test相关性Calculate"""
        self.cpa.load_data(str(self.aes_traces))
        target_data = self.cpa.get_target_data(0)
        intermediate = self.cpa.calculate_intermediate_values(target_data, 0x00)
        
        # Calculate汉明权重
        hamming_weights = np.array([bin(val).count('1') for val in intermediate])
        
        # TestNot同Sampling点的相关性
        for sample_point in [0, 100, 500]:
            if sample_point < self.cpa.traces.shape[1]:
                corr = self.cpa.calculate_correlation(hamming_weights, sample_point)
                self.assertIsInstance(corr, (int, float), "相关性应该Yes数值")
                self.assertGreaterEqual(abs(corr), 0.0, "相关性绝对值应该非负")
                self.assertLessEqual(abs(corr), 1.0, "相关性绝对值应该Not超过1")


class TestAttackResults(unittest.TestCase):
    """AttackResultTestClass"""
    
    def test_attack_result_creation(self):
        """TestAttackResultCreate"""
        result = AttackResult(
            attack_type="CPA",
            target_byte=0,
            execution_time=1.0,
            success=True,
            confidence=0.5,
            best_hypothesis=42
        )
        
        self.assertEqual(result.attack_type, "CPA")
        self.assertEqual(result.target_byte, 0)
        self.assertEqual(result.execution_time, 1.0)
        self.assertTrue(result.success)
        self.assertEqual(result.confidence, 0.5)
        self.assertEqual(result.best_hypothesis, 42)
        self.assertIsInstance(result.metadata, dict)
    
    def test_attack_result_metadata(self):
        """TestAttackResult元Data"""
        metadata = {"test_key": "test_value", "correlations": np.array([1, 2, 3])}
        result = AttackResult(
            attack_type="CPA",
            target_byte=0,
            execution_time=1.0,
            success=True,
            confidence=0.5,
            metadata=metadata
        )
        
        self.assertEqual(result.metadata["test_key"], "test_value")
        self.assertIn("correlations", result.metadata)


if __name__ == '__main__':
    # SettingsTest环境
    test_loader = unittest.TestLoader()
    test_suite = unittest.TestSuite()
    
    # AddTest用例
    test_suite.addTests(test_loader.loadTestsFromTestCase(TestBasicAttacks))
    test_suite.addTests(test_loader.loadTestsFromTestCase(TestAttackResults))
    
    # RunTest
    runner = unittest.TextTestRunner(verbosity=2)
    result = runner.run(test_suite)
    
    # OutputTestResult
    if result.wasSuccessful():
        print("\n[OK] AllTestThrough!")
    else:
        print(f"\n[FAIL] TestFailed: {len(result.failures)} 个Failed, {len(result.errors)} 个Error")
        sys.exit(1)
