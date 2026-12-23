#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
加密算法功耗仿真模块
为各种加密算法生成标准的功耗轨迹
基于新架构实现
"""

# 直接导入新架构模块
try:
    # 作为模块导入时使用相对导入
    from .power_simulation.base import PowerSimulationBase
    from .power_simulation.aes_power import AESPowerSimulation
    from .power_simulation.sm4_power import SM4PowerSimulation
    from .power_simulation.rsa_power import RSAPowerSimulation
    from .power_simulation.ecc_power import ECCPowerSimulation
    from .power_simulation.sm2_power import SM2PowerSimulation
    from .power_simulation.dilithium_power import DilithiumPowerSimulation
    from .power_simulation.factory import PowerSimulationFactory, simulate_algorithm_power
except ImportError:
    # 作为脚本运行时使用绝对导入
    from power_simulation.base import PowerSimulationBase
    from power_simulation.aes_power import AESPowerSimulation
    from power_simulation.sm4_power import SM4PowerSimulation
    from power_simulation.rsa_power import RSAPowerSimulation
    from power_simulation.ecc_power import ECCPowerSimulation
    from power_simulation.sm2_power import SM2PowerSimulation
    from power_simulation.dilithium_power import DilithiumPowerSimulation
    from power_simulation.factory import PowerSimulationFactory, simulate_algorithm_power


# 为了保持接口兼容，重新导出主要类和函数
__all__ = [
    'PowerSimulationBase',
    'AESPowerSimulation', 
    'SM4PowerSimulation',
    'RSAPowerSimulation',
    'ECCPowerSimulation', 
    'SM2PowerSimulation',
    'DilithiumPowerSimulation',
    'PowerSimulationFactory',
    'simulate_algorithm_power'
]


if __name__ == "__main__":
    # 测试功耗仿真
    print("🔧 测试功耗仿真模块 - 新架构")
    
    # 测试数据
    plaintext = b"Hello, World!!!!"
    key = b"1234567890123456"
    
    # 测试支持的算法
    supported_algorithms = PowerSimulationFactory.get_supported_algorithms()
    print(f"支持的算法: {supported_algorithms}")
    
    # 测试AES功耗仿真
    print("\n📊 测试AES功耗仿真:")
    aes_trace = simulate_algorithm_power("aes", plaintext, key)
    print(f"AES功耗轨迹长度: {len(aes_trace)}")
    print(f"AES功耗范围: {aes_trace.min():.2f} - {aes_trace.max():.2f} mW")
    print(f"AES功耗均值: {aes_trace.mean():.2f} mW")
    print(f"AES功耗标准差: {aes_trace.std():.2f} mW")
    
    # 测试SM4功耗仿真
    print("\n📊 测试SM4功耗仿真:")
    sm4_trace = simulate_algorithm_power("sm4", plaintext, key)
    print(f"SM4功耗轨迹长度: {len(sm4_trace)}")
    print(f"SM4功耗范围: {sm4_trace.min():.2f} - {sm4_trace.max():.2f} mW")
    print(f"SM4功耗均值: {sm4_trace.mean():.2f} mW")
    print(f"SM4功耗标准差: {sm4_trace.std():.2f} mW")
    
    # 测试RSA功耗仿真
    print("\n📊 测试RSA功耗仿真:")
    message = b"Test message"
    rsa_key = b"rsa_key_data"
    rsa_trace = simulate_algorithm_power("rsa", message, rsa_key, key_size=1024)
    print(f"RSA功耗轨迹长度: {len(rsa_trace)}")
    print(f"RSA功耗范围: {rsa_trace.min():.2f} - {rsa_trace.max():.2f} mW")
    print(f"RSA功耗均值: {rsa_trace.mean():.2f} mW")
    print(f"RSA功耗标准差: {rsa_trace.std():.2f} mW")
    
    print("\n✅ 功耗仿真测试完成!")
    
    # 可选：绘制轨迹图
    try:
        import matplotlib.pyplot as plt
        
        plt.figure(figsize=(15, 10))
        
        # AES轨迹
        plt.subplot(3, 1, 1)
        plt.plot(aes_trace[:500], 'b-', linewidth=0.8)
        plt.title("AES Power Simulation Trace")
        plt.xlabel("Time Points")
        plt.ylabel("Power (mW)")
        plt.grid(True, alpha=0.3)
        
        # SM4轨迹
        plt.subplot(3, 1, 2)
        plt.plot(sm4_trace[:500], 'r-', linewidth=0.8)
        plt.title("SM4 Power Simulation Trace")
        plt.xlabel("Time Points")
        plt.ylabel("Power (mW)")
        plt.grid(True, alpha=0.3)
        
        # RSA轨迹
        plt.subplot(3, 1, 3)
        plt.plot(rsa_trace[:500], 'g-', linewidth=0.8)
        plt.title("RSA Power Simulation Trace")
        plt.xlabel("Time Points")
        plt.ylabel("Power (mW)")
        plt.grid(True, alpha=0.3)
        
        plt.tight_layout()
        plt.show()
        
    except ImportError:
        print("📝 matplotlib未安装，跳过图形显示")
