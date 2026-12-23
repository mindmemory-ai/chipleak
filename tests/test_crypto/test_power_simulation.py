#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
功耗仿真模块测试脚本
验证新架构的功能和向后兼容性
"""

import sys
import os

# 添加上级目录到Python路径
current_dir = os.path.dirname(os.path.abspath(__file__))
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, parent_dir)

# 导入功耗仿真模块
from power_simulation import (
    PowerSimulationFactory,
    AESPowerSimulation,
    SM4PowerSimulation,
    RSAPowerSimulation,
    ECCPowerSimulation,
    DilithiumPowerSimulation,
    simulate_algorithm_power
)
import numpy as np


def test_factory_creation():
    """测试工厂类创建功能"""
    print("🔧 测试工厂类创建功能")
    
    algorithms = ['aes', 'sm4', 'rsa', 'ecc', 'dilithium']
    
    for algo in algorithms:
        try:
            simulator = PowerSimulationFactory.create_simulator(algo)
            print(f"✅ {algo.upper()}: 创建成功 - {type(simulator).__name__}")
        except Exception as e:
            print(f"❌ {algo.upper()}: 创建失败 - {e}")
    
    print()


def test_power_simulation():
    """测试功耗仿真功能"""
    print("📊 测试功耗仿真功能")
    
    # 测试数据
    plaintext = b"Hello, World!!!!"
    key = b"1234567890123456"
    message = b"Test message for RSA"
    
    test_cases = [
        ('aes', plaintext, key, {}),
        ('sm4', plaintext, key, {}),
        ('rsa', message, key, {'key_size': 1024}),
        ('ecc', message, key, {'curve_bits': 256}),
        ('dilithium', message, key, {'security_level': 'dilithium2'})
    ]
    
    results = {}
    
    for algo, data, key_data, kwargs in test_cases:
        try:
            trace = simulate_algorithm_power(algo, data, key_data, **kwargs)
            
            stats = {
                'length': len(trace),
                'min': float(np.min(trace)),
                'max': float(np.max(trace)),
                'mean': float(np.mean(trace)),
                'std': float(np.std(trace))
            }
            
            results[algo] = stats
            
            print(f"✅ {algo.upper()}:")
            print(f"   轨迹长度: {stats['length']}")
            print(f"   功耗范围: {stats['min']:.2f} - {stats['max']:.2f} mW")
            print(f"   均值: {stats['mean']:.2f} mW")
            print(f"   标准差: {stats['std']:.2f} mW")
            
        except Exception as e:
            print(f"❌ {algo.upper()}: 仿真失败 - {e}")
            results[algo] = None
    
    print()
    return results


def test_direct_class_usage():
    """测试直接使用类的功能"""
    print("🎯 测试直接类使用")
    
    plaintext = b"Hello, World!!!!"
    key = b"1234567890123456"
    
    # 测试AES
    try:
        aes_sim = AESPowerSimulation()
        aes_trace = aes_sim.simulate_operation_power(plaintext, key)
        print(f"✅ AES直接使用: 轨迹长度 {len(aes_trace)}, 均值 {np.mean(aes_trace):.2f} mW")
    except Exception as e:
        print(f"❌ AES直接使用失败: {e}")
    
    # 测试SM4
    try:
        sm4_sim = SM4PowerSimulation()
        sm4_trace = sm4_sim.simulate_operation_power(plaintext, key)
        print(f"✅ SM4直接使用: 轨迹长度 {len(sm4_trace)}, 均值 {np.mean(sm4_trace):.2f} mW")
    except Exception as e:
        print(f"❌ SM4直接使用失败: {e}")
    
    print()


def test_parameter_variations():
    """测试参数变化的影响"""
    print("⚙️ 测试参数变化")
    
    plaintext = b"Hello, World!!!!"
    key = b"1234567890123456"
    
    # 测试不同AES密钥长度
    for key_size in [128, 192, 256]:
        try:
            key_bytes = key[:key_size//8] if len(key) >= key_size//8 else key + b'\x00' * (key_size//8 - len(key))
            trace = simulate_algorithm_power('aes', plaintext, key_bytes)
            print(f"✅ AES-{key_size}: 轨迹长度 {len(trace)}, 均值 {np.mean(trace):.2f} mW")
        except Exception as e:
            print(f"❌ AES-{key_size} 失败: {e}")
    
    # 测试不同RSA密钥长度
    message = b"Test message"
    for key_size in [1024, 2048]:
        try:
            trace = simulate_algorithm_power('rsa', message, key, key_size=key_size)
            print(f"✅ RSA-{key_size}: 轨迹长度 {len(trace)}, 均值 {np.mean(trace):.2f} mW")
        except Exception as e:
            print(f"❌ RSA-{key_size} 失败: {e}")
    
    print()


def test_algorithm_comparison():
    """测试算法比较功能"""
    print("📈 算法功耗特性比较")
    
    plaintext = b"Hello, World!!!!"
    key = b"1234567890123456"
    
    symmetric_algos = ['aes', 'sm4']
    
    print("对称算法比较:")
    for algo in symmetric_algos:
        try:
            trace = simulate_algorithm_power(algo, plaintext, key)
            snr = np.var(trace) / 4.0  # 假设噪声方差为4
            print(f"  {algo.upper()}: 均值={np.mean(trace):.2f}mW, "
                  f"标准差={np.std(trace):.2f}mW, 估计SNR={snr:.2f}")
        except Exception as e:
            print(f"  {algo.upper()}: 测试失败 - {e}")
    
    print()


def main():
    """主测试函数"""
    print("🚀 XChip功耗仿真模块测试")
    print("=" * 50)
    
    # 运行所有测试
    test_factory_creation()
    results = test_power_simulation()
    test_direct_class_usage()
    test_parameter_variations()
    test_algorithm_comparison()
    
    # 总结
    print("📋 测试总结")
    print("=" * 30)
    
    success_count = sum(1 for r in results.values() if r is not None)
    total_count = len(results)
    
    print(f"算法测试: {success_count}/{total_count} 通过")
    
    if success_count == total_count:
        print("🎉 所有测试通过！功耗仿真模块工作正常")
        return 0
    else:
        print("⚠️ 部分测试失败，请检查实现")
        return 1


if __name__ == "__main__":
    exit_code = main()
    sys.exit(exit_code)
