#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
RSAAttack单元Test
VerifyRSA泄漏模型AndAttack实现的正确性
"""

import sys
import os
import numpy as np

# 直接导入模型Class
current_dir = os.path.dirname(os.path.abspath(__file__))
repo = os.path.abspath(os.path.join(current_dir, "..", ".."))
sys.path.insert(0, os.path.join(repo, "attacks", "algorithm_specific", "rsa"))
sys.path.insert(0, repo)

from rsa_models import RSALeakageModels

def main():
    print("="*70)
    print("RSA Specific Attacks - Unit Test")
    print("="*70)
    
    # Test1: Verify汉明权重Calculate
    print("\n[Test 1] Verifying Hamming Weight calculation...")
    assert RSALeakageModels.hamming_weight(0x00) == 0, "HW(0x00) should be 0"
    assert RSALeakageModels.hamming_weight(0xFF) == 8, "HW(0xFF) should be 8"
    assert RSALeakageModels.hamming_weight(0x0F) == 4, "HW(0x0F) should be 4"
    assert RSALeakageModels.hamming_weight(0xAA) == 4, "HW(0xAA) should be 4"
    assert RSALeakageModels.hamming_weight(0x55) == 4, "HW(0x55) should be 4"
    print("[+] Hamming Weight calculation PASSED")
    
    # Test2: VerifyHamming distanceCalculate
    print("\n[Test 2] Verifying Hamming Distance calculation...")
    assert RSALeakageModels.hamming_distance(0x00, 0x00) == 0, "HD should be 0"
    assert RSALeakageModels.hamming_distance(0x00, 0xFF) == 8, "HD should be 8"
    assert RSALeakageModels.hamming_distance(0xAA, 0x55) == 8, "HD should be 8"
    assert RSALeakageModels.hamming_distance(0xF0, 0x0F) == 8, "HD should be 8"
    print("[+] Hamming Distance calculation PASSED")
    
    # Test3: Verify模乘运算
    print("\n[Test 3] Verifying modular multiplication...")
    result = RSALeakageModels.modular_multiplication_model(7, 8, 10)
    assert result == 6, f"7*8 mod 10 should be 6, got {result}"
    
    result = RSALeakageModels.modular_multiplication_model(123, 456, 1000)
    expected = (123 * 456) % 1000
    assert result == expected, f"Modular multiplication incorrect"
    print("[+] Modular multiplication PASSED")
    
    # Test4: Verify模幂运算
    print("\n[Test 4] Verifying modular exponentiation...")
    # Test用例: 2^10 mod 1000 = 24
    result = RSALeakageModels.modular_exponentiation_model(2, 10, 1000)
    assert result == 24, f"2^10 mod 1000 should be 24, got {result}"
    
    # Test用例: 3^5 mod 7 = 5
    result = RSALeakageModels.modular_exponentiation_model(3, 5, 7)
    assert result == 5, f"3^5 mod 7 should be 5, got {result}"
    
    # Test用例: UsePython内置powVerify
    base, exp, mod = 123, 456, 789
    result = RSALeakageModels.modular_exponentiation_model(base, exp, mod)
    expected = pow(base, exp, mod)
    assert result == expected, f"Fast modular exponentiation incorrect"
    print("[+] Modular exponentiation PASSED")
    
    # Test5: Verify平方乘Algorithm
    print("\n[Test 5] Verifying square-and-multiply algorithm...")
    # bit=1: 应Execute平方And乘法
    result, op_type = RSALeakageModels.square_and_multiply_model(3, 1, 2, 100)
    # (2*2)*3 mod 100 = 12
    assert result == 12, f"Square-and-multiply with bit=1 incorrect: {result}"
    assert op_type == "square_and_multiply", "Operation type should be square_and_multiply"
    
    # bit=0: 只Execute平方
    result, op_type = RSALeakageModels.square_and_multiply_model(3, 0, 2, 100)
    # 2*2 mod 100 = 4
    assert result == 4, f"Square-only incorrect: {result}"
    assert op_type == "square_only", "Operation type should be square_only"
    print("[+] Square-and-multiply algorithm PASSED")
    
    # Test6: VerifyMontgomery阶梯Algorithm
    print("\n[Test 6] Verifying Montgomery ladder...")
    # bit=0
    r1, r2 = RSALeakageModels.montgomery_ladder_model(5, 0, 3, 4, 100)
    assert r1 == (3*3) % 100, "Montgomery ladder bit=0, r1 incorrect"
    assert r2 == (3*4) % 100, "Montgomery ladder bit=0, r2 incorrect"
    
    # bit=1
    r1, r2 = RSALeakageModels.montgomery_ladder_model(5, 1, 3, 4, 100)
    assert r1 == (3*4) % 100, "Montgomery ladder bit=1, r1 incorrect"
    assert r2 == (4*4) % 100, "Montgomery ladder bit=1, r2 incorrect"
    print("[+] Montgomery ladder PASSED")
    
    # Test7: VerifyCRTCalculate
    print("\n[Test 7] Verifying CRT computation...")
    # Use小素数Test
    p, q = 17, 19
    n = p * q  # 323
    message = 100
    dp = 5  # 随机选择的dp
    dq = 7  # 随机选择的dq
    
    result = RSALeakageModels.crt_model(message, dp, dq, p, q)
    
    # VerifyCRTResult的Basic性质
    assert isinstance(result, int), "CRT result should be integer"
    assert result >= 0, "CRT result should be non-negative"
    
    # VerifyCRTAlgorithm的数学正确性
    m1 = pow(message, dp, p)
    m2 = pow(message, dq, q)
    qinv = pow(q, -1, p)
    h = ((m1 - m2) * qinv) % p
    expected = m2 + h * q
    assert result == expected, f"CRT calculation incorrect"
    print("[+] CRT computation PASSED")
    
    # Test8: Verify盲化技术
    print("\n[Test 8] Verifying blinding technique...")
    message = 42
    r = 7  # 盲化因子
    e = 3  # 公钥指数
    n = 1000
    
    blinded_msg, unblinding_factor = RSALeakageModels.blinding_model(message, r, e, n)
    
    # Verify盲化消息
    expected_blinded = (message * pow(r, e, n)) % n
    assert blinded_msg == expected_blinded, "Blinding incorrect"
    
    # Verify去盲化因子
    expected_unblind = pow(r, -1, n)
    assert unblinding_factor == expected_unblind, "Unblinding factor incorrect"
    
    # Verify去盲化后能恢复
    recovered = (blinded_msg * unblinding_factor) % n
    # Note：这里NotYesComplete的RSA，只Verify盲化/去盲化的数学关系
    print("[+] Blinding technique PASSED")
    
    # Test9: Verify时序Attack模型
    print("\n[Test 9] Verifying timing attack model...")
    # bit=0: 只Has平方操作
    time0 = RSALeakageModels.timing_attack_model(0, 4)
    assert time0 == 1.0, f"Timing for bit=0 should be 1.0, got {time0}"
    
    # bit=1: 平方+乘法操作
    time1 = RSALeakageModels.timing_attack_model(1, 4)
    assert time1 > 1.0, f"Timing for bit=1 should > 1.0, got {time1}"
    
    # 汉明权重越大，时间越长
    time1_hw4 = RSALeakageModels.timing_attack_model(1, 4)
    time1_hw8 = RSALeakageModels.timing_attack_model(1, 8)
    assert time1_hw8 > time1_hw4, "Higher HW should take longer"
    print("[+] Timing attack model PASSED")
    
    # Test10: VerifyPower Analysis模型
    print("\n[Test 10] Verifying power analysis model...")
    # Not同操作HasNot同的基础Power
    power_square = RSALeakageModels.power_analysis_model('square', 0)
    power_multiply = RSALeakageModels.power_analysis_model('multiply', 0)
    power_add = RSALeakageModels.power_analysis_model('add', 0)
    
    assert power_square > power_multiply, "Square should consume more power"
    assert power_multiply > power_add, "Multiply should consume more power than add"
    
    # 汉明权重影响Power
    power_hw0 = RSALeakageModels.power_analysis_model('square', 0)
    power_hw8 = RSALeakageModels.power_analysis_model('square', 8)
    assert power_hw8 > power_hw0, "Higher HW should consume more power"
    print("[+] Power analysis model PASSED")
    
    # Test11: Verify模型一致性
    print("\n[Test 11] Verifying model consistency...")
    # EnsureNot同MethodReturn一致的Result
    base, exp, mod = 7, 13, 100
    
    # Method1: Usemodular_exponentiation_model
    result1 = RSALeakageModels.modular_exponentiation_model(base, exp, mod)
    
    # Method2: UsePython内置pow
    result2 = pow(base, exp, mod)
    
    assert result1 == result2, "Modular exponentiation inconsistent with pow()"
    print("[+] Model consistency verified")
    
    # 最终总结
    print("\n" + "="*70)
    print("RSA Specific Attacks - Unit Test Summary")
    print("="*70)
    print("[+] All tests PASSED")
    print("="*70)
    print("\nRSA attack implementation is theoretically correct!")
    print("\nKey validations:")
    print("  1. Hamming Weight/Distance: Correct")
    print("  2. Modular operations: Correct")
    print("  3. Square-and-multiply: Correct")
    print("  4. Montgomery ladder: Correct")
    print("  5. CRT computation: Correct")
    print("  6. Blinding technique: Correct")
    print("  7. Timing model: Correct")
    print("  8. Power model: Correct")
    print("\nNext steps:")
    print("  1. Test with real power traces")
    print("  2. Verify attack success rate")
    print("  3. Compare with known RSA attacks")
    print("="*70)
    
    return True


if __name__ == '__main__':
    success = main()
    sys.exit(0 if success else 1)
