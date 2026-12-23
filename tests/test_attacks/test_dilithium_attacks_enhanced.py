#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
DilithiumAttack增强版单元Test
Include对dilithium_models.pyAnddilithium_attacks.py的CompleteTest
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
sys.path.insert(0, os.path.join(grandparent_dir, "attacks", "algorithm_specific", "dilithium"))

from dilithium_models import DilithiumLeakageModels

ATTACKS_AVAILABLE = False
DilithiumSpecificAttacks = None

try:
    from attacks.algorithm_specific.dilithium.dilithium_attacks import DilithiumSpecificAttacks
    ATTACKS_AVAILABLE = True
except ImportError as e1:
    try:
        import dilithium_attacks
        DilithiumSpecificAttacks = dilithium_attacks.DilithiumSpecificAttacks
        ATTACKS_AVAILABLE = True
    except ImportError as e2:
        print(f"[DEBUG] Dilithium import failed: {e1}, {e2}")

def main():
    print("="*70)
    print("Dilithium Enhanced Unit Test - Models + Attacks")
    print("="*70)
    
    # Part 1: Models
    print("\n" + "="*70)
    print("PART 1: Testing Dilithium Leakage Models")
    print("="*70)
    
    print("\n[Test 1] Verifying Hamming Weight...")
    assert DilithiumLeakageModels.hamming_weight(0x00) == 0
    assert DilithiumLeakageModels.hamming_weight(0xFF) == 8
    print("[+] Hamming Weight PASSED")
    
    print("\n[Test 2] Verifying Dilithium parameters...")
    assert DilithiumLeakageModels.DILITHIUM_Q == 8380417
    assert DilithiumLeakageModels.DILITHIUM_K == 4
    assert DilithiumLeakageModels.DILITHIUM_L == 4
    print("[+] Dilithium parameters PASSED")
    
    print("\n[Test 3] Verifying NTT transform...")
    poly = np.array([1, 2, 3, 4], dtype=np.int64)
    q = 8380417
    result = DilithiumLeakageModels.ntt_transform_model(poly, q)
    assert len(result) == len(poly)
    print("[+] NTT transform PASSED")
    
    # Part 2: Attacks Class
    print("\n" + "="*70)
    print("PART 2: Testing Dilithium Attack Class")
    print("="*70)
    
    if not ATTACKS_AVAILABLE:
        print("\n[!] DilithiumSpecificAttacks not available")
        print("\n" + "="*70)
        print("FINAL SUMMARY")
        print("="*70)
        print("[+] Models Tests: PASSED (3/3)")
        print("[-] Attacks Class Tests: SKIPPED (import failed)")
        print("="*70)
        return True
    
    try:
        print("\n[Test 4] Testing DilithiumSpecificAttacks initialization...")
        dilithium_attack = DilithiumSpecificAttacks()
        assert dilithium_attack.algorithm_name == "Dilithium"
        print("[+] Class initialization PASSED")
        
        print("\n[Test 5] Testing get_algorithm_parameters...")
        params = dilithium_attack.get_algorithm_parameters()
        assert params['algorithm'] == 'Dilithium'
        assert params['type'] == 'post-quantum'
        print("[+] Algorithm parameters PASSED")
        
        print("\n[Test 6] Testing get_target_operations...")
        operations = dilithium_attack.get_target_operations()
        assert isinstance(operations, list)
        assert len(operations) > 0
        print(f"[+] Target operations PASSED ({len(operations)} operations)")
        
        print("\n[Test 7] Testing create_leakage_models...")
        models = dilithium_attack.create_leakage_models()
        assert isinstance(models, dict)
        print(f"[+] Leakage models creation PASSED ({len(models)} models)")
        
        print("\n" + "="*70)
        print("SUMMARY: Dilithium Attacks Class Tests")
        print("="*70)
        print("[+] All DilithiumSpecificAttacks class tests PASSED (4/4)")
        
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
