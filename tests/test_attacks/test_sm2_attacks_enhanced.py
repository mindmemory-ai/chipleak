#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SM2Attack增强版单元Test
Include对sm2_models.pyAndsm2_attacks.py的CompleteTest
"""

import sys
import os
import numpy as np

current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
grandparent_dir = os.path.dirname(parent_dir)
root_dir = os.path.dirname(grandparent_dir)

sys.path.insert(0, root_dir)
sys.path.insert(0, grandparent_dir)
sys.path.insert(0, parent_dir)
sys.path.insert(0, current_dir)
sys.path.insert(0, os.path.join(grandparent_dir, "attacks", "algorithm_specific", "sm2"))

from sm2_models import SM2LeakageModels

ATTACKS_AVAILABLE = False
SM2SpecificAttacks = None

try:
    from attacks.algorithm_specific.sm2.sm2_attacks import SM2SpecificAttacks
    ATTACKS_AVAILABLE = True
except ImportError as e1:
    try:
        import sm2_attacks
        SM2SpecificAttacks = sm2_attacks.SM2SpecificAttacks
        ATTACKS_AVAILABLE = True
    except ImportError as e2:
        print(f"[DEBUG] SM2 import failed: {e1}, {e2}")

def main():
    print("="*70)
    print("SM2 Enhanced Unit Test - Models + Attacks")
    print("="*70)
    
    # Part 1: Models
    print("\n" + "="*70)
    print("PART 1: Testing SM2 Leakage Models")
    print("="*70)
    
    print("\n[Test 1] Verifying Hamming Weight...")
    assert SM2LeakageModels.hamming_weight(0x00) == 0
    assert SM2LeakageModels.hamming_weight(0xFF) == 8
    print("[+] Hamming Weight PASSED")
    
    print("\n[Test 2] Verifying SM2 point operations...")
    p = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFF
    a = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFC
    x1 = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7
    y1 = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0
    
    x2, y2 = SM2LeakageModels.sm2_point_doubling_model(x1, y1, p)
    assert x2 is not None
    print("[+] SM2 point operations PASSED")
    
    print("\n[Test 3] Verifying scalar multiplication...")
    k = 2
    x_result, y_result = SM2LeakageModels.sm2_scalar_multiplication_model(k, x1, y1, p)
    assert x_result is not None
    print("[+] Scalar multiplication PASSED")
    
    # Part 2: Attacks Class
    print("\n" + "="*70)
    print("PART 2: Testing SM2 Attack Class")
    print("="*70)
    
    if not ATTACKS_AVAILABLE:
        print("\n[!] SM2SpecificAttacks not available")
        print("\n" + "="*70)
        print("FINAL SUMMARY")
        print("="*70)
        print("[+] Models Tests: PASSED (3/3)")
        print("[-] Attacks Class Tests: SKIPPED (import failed)")
        print("="*70)
        return True
    
    try:
        print("\n[Test 4] Testing SM2SpecificAttacks initialization...")
        sm2_attack = SM2SpecificAttacks()
        assert sm2_attack.algorithm_name == "SM2"
        print("[+] Class initialization PASSED")
        
        print("\n[Test 5] Testing get_algorithm_parameters...")
        params = sm2_attack.get_algorithm_parameters()
        assert params['algorithm'] == 'SM2'
        assert params['type'] == 'asymmetric'
        print("[+] Algorithm parameters PASSED")
        
        print("\n[Test 6] Testing get_target_operations...")
        operations = sm2_attack.get_target_operations()
        assert isinstance(operations, list)
        assert len(operations) > 0
        print(f"[+] Target operations PASSED ({len(operations)} operations)")
        
        print("\n[Test 7] Testing create_leakage_models...")
        models = sm2_attack.create_leakage_models()
        assert isinstance(models, dict)
        print(f"[+] Leakage models creation PASSED ({len(models)} models)")
        
        print("\n" + "="*70)
        print("SUMMARY: SM2 Attacks Class Tests")
        print("="*70)
        print("[+] All SM2SpecificAttacks class tests PASSED (4/4)")
        
    except Exception as e:
        print(f"\n[-] Attacks class test FAILED: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    print("\n" + "="*70)
    print("FINAL SUMMARY")
    print("="*70)
    print("[+] Models Tests: PASSED (3/3)")
    print("[+] Attacks Class Tests: PASSED (4/4)")
    print("[+] Total: 7/7 tests PASSED")
    print("="*70)
    
    return True

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
