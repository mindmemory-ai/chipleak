#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
测试SM4功耗仿真的泄漏模型修复
"""

import sys
import os
sys.path.insert(0, '/home/ga4ss/workspace/j0ker/xchip')

from crypto.power_simulation.sm4_power import SM4PowerSimulation
import numpy as np

print("="*80)
print("测试SM4功耗仿真修复")
print("="*80)

# 创建仿真器
simulator = SM4PowerSimulation(base_power=50.0, enable_noise=False)

# 测试数据
plaintext = bytes.fromhex('00112233445566778899aabbccddeeff')
key = bytes.fromhex('0123456789abcdeffedcba9876543210')

print("\n1. 测试calculate_first_round_leakage方法")
print("-" * 80)
for byte_idx in range(4):
    hw = simulator.calculate_first_round_leakage(plaintext, key, byte_idx)
    print(f"   字节{byte_idx}的汉明权重: {hw}")

print("\n2. 测试temp计算的正确性")
print("-" * 80)
# 手动计算
X = [int.from_bytes(plaintext[i*4:(i+1)*4], 'big') for i in range(4)]
round_keys = simulator._generate_round_keys(key)
rk0 = round_keys[0]
temp_manual = X[1] ^ X[2] ^ X[3] ^ rk0

print(f"   明文的X状态: {[hex(x) for x in X]}")
print(f"   轮密钥0: {hex(rk0)}")
print(f"   temp = X[1]⊕X[2]⊕X[3]⊕rk0 = {hex(temp_manual)}")

# 验证每个字节
for byte_idx in range(4):
    sbox_input = (temp_manual >> (24 - byte_idx * 8)) & 0xFF
    sbox_output = simulator.SM4_SBOX[sbox_input]
    hw_expected = bin(sbox_output).count('1')
    hw_actual = simulator.calculate_first_round_leakage(plaintext, key, byte_idx)
    
    match = "✅" if hw_expected == hw_actual else "❌"
    print(f"   字节{byte_idx}: S-in=0x{sbox_input:02x}, S-out=0x{sbox_output:02x}, "
          f"HW_expected={hw_expected}, HW_actual={hw_actual} {match}")

print("\n3. 测试功耗轨迹生成")
print("-" * 80)
trace = simulator.simulate_operation_power(plaintext, key)
print(f"   轨迹长度: {len(trace)}")
print(f"   功耗范围: [{trace.min():.2f}, {trace.max():.2f}] mW")
print(f"   时间点55功耗: {trace[55]:.2f} mW")

print("\n4. 验证与多条轨迹的相关性")
print("-" * 80)
N = 30
traces_list = []
hw_list = []

for i in range(N):
    pt = os.urandom(16)
    tr = simulator.simulate_operation_power(pt, key)
    hw = simulator.calculate_first_round_leakage(pt, key, byte_index=0)
    
    traces_list.append(tr)
    hw_list.append(hw)

traces = np.array(traces_list)
hw_array = np.array(hw_list)

# 计算时间点55的相关系数
corr_55 = np.corrcoef(hw_array, traces[:, 55])[0, 1]
print(f"   时间点55的相关系数: {corr_55:.6f}")

# 扫描最佳时间点
best_corr = -1
best_time = -1
for t in range(50, 70):
    if traces[:, t].std() > 0:
        corr = np.corrcoef(hw_array, traces[:, t])[0, 1]
        if abs(corr) > abs(best_corr):
            best_corr = corr
            best_time = t

print(f"   最佳相关时间点: {best_time}, 相关系数: {best_corr:.6f}")

print("\n" + "="*80)
print("测试结果总结")
print("="*80)

if abs(best_corr) > 0.7:
    print("✅ SM4功耗仿真修复成功！")
    print(f"   - calculate_first_round_leakage方法工作正常")
    print(f"   - temp计算使用正确的X[1]⊕X[2]⊕X[3]⊕rk")
    print(f"   - 汉明权重与功耗的相关系数达到 {best_corr:.6f}")
    print(f"   - CPA攻击应该能够成功恢复密钥")
else:
    print("❌ 还存在问题，需要进一步调试")
    print(f"   当前相关系数: {best_corr:.6f}")

print()
