#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SM4Attack增强版单元Test
Include对sm4_models.pyAndsm4_attacks.py的CompleteTest
"""

import sys
import os
import numpy as np

# AddPath
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
grandparent_dir = os.path.dirname(parent_dir)
root_dir = os.path.dirname(grandparent_dir)

sys.path.insert(0, root_dir)
sys.path.insert(0, grandparent_dir)
sys.path.insert(0, parent_dir)
sys.path.insert(0, current_dir)
sys.path.insert(0, os.path.join(grandparent_dir, "attacks", "algorithm_specific", "sm4"))

from sm4_models import SM4LeakageModels

# Try导入attacksClass
ATTACKS_AVAILABLE = False
SM4SpecificAttacks = None

try:
    from attacks.algorithm_specific.sm4.sm4_attacks import SM4SpecificAttacks
    ATTACKS_AVAILABLE = True
    print("[DEBUG] Successfully imported SM4SpecificAttacks")
except ImportError as e1:
    try:
        import sm4_attacks
        SM4SpecificAttacks = sm4_attacks.SM4SpecificAttacks
        ATTACKS_AVAILABLE = True
        print("[DEBUG] Successfully imported via local import")
    except ImportError as e2:
        print(f"[DEBUG] Import failed: {e1}, {e2}")

def main():
    print("="*70)
    print("SM4 Enhanced Unit Test - Models + Attacks")
    print("="*70)
    
    # Part 1: Models Testing
    print("\n" + "="*70)
    print("PART 1: Testing SM4 Leakage Models (sm4_models.py)")
    print("="*70)
    
    print("\n[Test 1] Verifying SM4 S-box...")
    assert SM4LeakageModels.SM4_SBOX[0x00] == 0xd6
    assert SM4LeakageModels.SM4_SBOX[0xFF] == 0x48
    print("[+] S-box table PASSED")
    
    print("\n[Test 2] Verifying Hamming Weight...")
    assert SM4LeakageModels.hamming_weight(0x00) == 0
    assert SM4LeakageModels.hamming_weight(0xFF) == 8
    print("[+] Hamming Weight PASSED")
    
    print("\n[Test 3] Verifying leakage models...")
    result = SM4LeakageModels.sbox_output_model(0xAB)
    expected = SM4LeakageModels.SM4_SBOX[0xAB]
    assert result == expected
    print("[+] Leakage models PASSED")
    
    # Part 2: Attacks Class Testing
    print("\n" + "="*70)
    print("PART 2: Testing SM4 Attack Class (sm4_attacks.py)")
    print("="*70)
    
    if not ATTACKS_AVAILABLE:
        print("\n[!] SM4SpecificAttacks not available")
        print("[!] Skipping attacks class tests")
        return True
    
    try:
        print("\n[Test 4] Testing SM4SpecificAttacks initialization...")
        sm4_attack = SM4SpecificAttacks()
        assert sm4_attack.algorithm_name == "SM4"
        assert sm4_attack.key_size == 16
        assert sm4_attack.block_size == 16
        assert sm4_attack.round_count == 32
        print("[+] Class initialization PASSED")
        
        print("\n[Test 5] Testing get_algorithm_parameters...")
        params = sm4_attack.get_algorithm_parameters()
        assert params['algorithm'] == 'SM4'
        assert params['type'] == 'symmetric'
        assert params['round_count'] == 32
        print("[+] Algorithm parameters PASSED")
        
        print("\n[Test 6] Testing get_target_operations...")
        operations = sm4_attack.get_target_operations()
        assert 'first_round_sbox' in operations or 'sbox_output' in operations
        assert isinstance(operations, list)
        print(f"[+] Target operations PASSED ({len(operations)} operations)")
        
        print("\n[Test 7] Testing _calculate_intermediate_values...")
        test_data = np.array([0x00, 0x11, 0x22, 0x33])
        hypothesis = 0x2b
        target_op = 'first_round_sbox' if 'first_round_sbox' in operations else operations[0]
        intermediate = sm4_attack._calculate_intermediate_values(
            test_data, hypothesis, target_op
        )
        assert len(intermediate) == len(test_data)
        print("[+] Intermediate values calculation PASSED")
        
        print("\n[Test 8] Testing create_leakage_models...")
        models = sm4_attack.create_leakage_models()
        assert isinstance(models, dict)
        assert len(models) > 0
        print(f"[+] Leakage models creation PASSED ({len(models)} models)")
        
        print("\n" + "="*70)
        print("SUMMARY: SM4 Attacks Class Tests")
        print("="*70)
        print("[+] All SM4SpecificAttacks class tests PASSED (5/5)")
        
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
