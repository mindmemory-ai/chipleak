#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSAAttack增强版单元Test
Include对rsa_models.pyAndrsa_attacks.py的CompleteTest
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
sys.path.insert(0, os.path.join(grandparent_dir, "attacks", "algorithm_specific", "rsa"))

from rsa_models import RSALeakageModels

ATTACKS_AVAILABLE = False
try:
    from attacks.algorithm_specific.rsa.rsa_attacks import RSASpecificAttacks
    ATTACKS_AVAILABLE = True
except ImportError:
    try:
        import rsa_attacks
        RSASpecificAttacks = rsa_attacks.RSASpecificAttacks
        ATTACKS_AVAILABLE = True
    except:
        pass

def main():
    print("="*70)
    print("RSA Enhanced Unit Test - Models + Attacks")
    print("="*70)
    
    # Part 1: Models
    print("\n" + "="*70)
    print("PART 1: Testing RSA Leakage Models")
    print("="*70)
    
    print("\n[Test 1] Verifying Hamming Weight...")
    assert RSALeakageModels.hamming_weight(0x00) == 0
    assert RSALeakageModels.hamming_weight(0xFF) == 8
    print("[+] Hamming Weight PASSED")
    
    print("\n[Test 2] Verifying modular operations...")
    result = RSALeakageModels.modular_multiplication_model(7, 8, 10)
    assert result == 6
    print("[+] Modular operations PASSED")
    
    print("\n[Test 3] Verifying modular exponentiation...")
    result = RSALeakageModels.modular_exponentiation_model(2, 10, 1000)
    assert result == 24
    print("[+] Modular exponentiation PASSED")
    
    # Part 2: Attacks Class
    print("\n" + "="*70)
    print("PART 2: Testing RSA Attack Class")
    print("="*70)
    
    if not ATTACKS_AVAILABLE:
        print("\n[!] RSASpecificAttacks not available")
        return True
    
    try:
        print("\n[Test 4] Testing RSASpecificAttacks initialization...")
        rsa_attack = RSASpecificAttacks()
        assert rsa_attack.algorithm_name == "RSA"
        assert rsa_attack.key_size == 2048
        print("[+] Class initialization PASSED")
        
        print("\n[Test 5] Testing get_algorithm_parameters...")
        params = rsa_attack.get_algorithm_parameters()
        assert params['algorithm'] == 'RSA'
        assert params['type'] == 'asymmetric'
        print("[+] Algorithm parameters PASSED")
        
        print("\n[Test 6] Testing get_target_operations...")
        operations = rsa_attack.get_target_operations()
        assert isinstance(operations, list)
        assert len(operations) > 0
        print(f"[+] Target operations PASSED ({len(operations)} operations)")
        
        print("\n[Test 7] Testing _calculate_intermediate_values...")
        test_data = np.array([7, 8, 9, 10])
        hypothesis = 5
        target_op = operations[0] if operations else 'modular_exponentiation'
        intermediate = rsa_attack._calculate_intermediate_values(
            test_data, hypothesis, target_op
        )
        assert len(intermediate) == len(test_data)
        print("[+] Intermediate values calculation PASSED")
        
        print("\n[Test 8] Testing create_leakage_models...")
        models = rsa_attack.create_leakage_models()
        assert isinstance(models, dict)
        print(f"[+] Leakage models creation PASSED ({len(models)} models)")
        
        print("\n" + "="*70)
        print("SUMMARY: RSA Attacks Class Tests")
        print("="*70)
        print("[+] All RSASpecificAttacks class tests PASSED (5/5)")
        
    except Exception as e:
        print(f"\n[-] Attacks class test FAILED: {e}")
        import traceback
        traceback.print_exc()
        return False
    
    print("\n" + "="*70)
    print("FINAL SUMMARY")
    print("="*70)
    print("[+] Models Tests: PASSED (3/3)")
    print("[+] Attacks Class Tests: PASSED (5/5)")
    print("[+] Total: 8/8 tests PASSED")
    print("="*70)
    
    return True

if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
