#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
真实芯片功耗噪声模型
为采集到的原始功耗轨迹添加基于芯片特性的噪声
"""

import numpy as np
import matplotlib.pyplot as plt
from typing import Dict, List, Tuple, Any
from dataclasses import dataclass
from enum import Enum

class NoiseType(Enum):
    """噪声类型"""
    LEAKAGE = "leakage"           # 漏电流（增加）
    SWITCHING = "switching"       # 开关噪声（增加）
    CROSSTALK = "crosstalk"      # 串扰（增加）
    POWER_SUPPLY = "power_supply" # 电源噪声（增加）
    CLOCK_GATING = "clock_gating" # 时钟门控（减少）
    POWER_GATING = "power_gating" # 电源门控（减少）
    DVFS = "dvfs"                # 动态调频（减少）
    PIPELINE_STALL = "pipeline_stall" # 流水线停顿（减少）

@dataclass
class NoiseSource:
    """噪声源配置"""
    noise_type: NoiseType
    amplitude: float      # 噪声幅度
    frequency: float      # 噪声频率
    probability: float    # 发生概率
    correlation: float    # 与数据的相关性 (-1到1)
    
class RealisticPowerModel:
    """真实芯片功耗噪声模型"""
    
    def __init__(self, chip_config: Dict[str, Any] = None):
        """
        初始化功耗噪声模型
        
        Args:
            chip_config: 来自 chip.py 的芯片配置字典
        """
        self.chip_config = chip_config or {}
        
        # 定义各种噪声源
        self.noise_sources = self._generate_adaptive_noise_sources()
    
    def _generate_adaptive_noise_sources(self) -> Dict[NoiseType, NoiseSource]:
        """
        根据芯片配置动态生成噪声源
        使用数学模型基于芯片特性调整噪声参数
        """
        # 提取芯片配置参数
        chip_type = self.chip_config.get('chip_type', 'generic')
        process_node = self.chip_config.get('process_node', '40nm')
        clock_frequency = self.chip_config.get('clock_frequency', 72_000_000)  # Hz
        voltage = self.chip_config.get('voltage', 3.3)  # V
        base_power_mw = self.chip_config.get('base_power_mw', 50.0)  # mW
        pipeline_stages = self.chip_config.get('pipeline_stages', 3)
        cache_size_kb = self.chip_config.get('cache_size_kb', 32)
        protection_features = self.chip_config.get('protection_features', {})
        
        # 计算基础系数
        freq_factor = self._calculate_frequency_factor(clock_frequency)
        voltage_factor = self._calculate_voltage_factor(voltage)
        process_factor = self._calculate_process_factor(process_node)
        chip_type_factor = self._calculate_chip_type_factor(chip_type)
        power_factor = self._calculate_power_factor(base_power_mw)
        architecture_factor = self._calculate_architecture_factor(pipeline_stages, cache_size_kb)
        protection_factor = self._calculate_protection_factor(protection_features)
        
        # 生成噪声源配置
        noise_sources = {}
        
        # 漏电噪声 - 主要受工艺节点和电压影响
        leakage_amplitude = 5.0 * process_factor * (voltage_factor ** 2) * power_factor
        noise_sources[NoiseType.LEAKAGE] = NoiseSource(
            NoiseType.LEAKAGE,
            amplitude=leakage_amplitude,
            frequency=0.0,  # 直流成分
            probability=1.0,  # 总是存在
            correlation=0.1 * chip_type_factor
        )
        
        # 开关噪声 - 主要受频率和电压影响
        switching_amplitude = 15.0 * freq_factor * voltage_factor * chip_type_factor * architecture_factor
        switching_frequency = min(clock_frequency / 1_000_000, 1000.0)  # 转换为MHz，限制最大值
        noise_sources[NoiseType.SWITCHING] = NoiseSource(
            NoiseType.SWITCHING,
            amplitude=switching_amplitude,
            frequency=switching_frequency,
            probability=0.8 * freq_factor,
            correlation=0.6 * chip_type_factor
        )
        
        # 串扰噪声 - 受频率、工艺节点和架构复杂度影响
        crosstalk_amplitude = 8.0 * freq_factor * process_factor * architecture_factor
        crosstalk_frequency = switching_frequency * 0.5
        noise_sources[NoiseType.CROSSTALK] = NoiseSource(
            NoiseType.CROSSTALK,
            amplitude=crosstalk_amplitude,
            frequency=crosstalk_frequency,
            probability=0.6 * architecture_factor,
            correlation=0.3 * chip_type_factor
        )
        
        # 电源噪声 - 受功耗和电压影响
        power_supply_amplitude = 12.0 * power_factor * voltage_factor
        noise_sources[NoiseType.POWER_SUPPLY] = NoiseSource(
            NoiseType.POWER_SUPPLY,
            amplitude=power_supply_amplitude,
            frequency=1.0,  # 1MHz纹波
            probability=1.0,
            correlation=0.0  # 与数据无关
        )
        
        # 时钟门控噪声 - 受防护措施影响
        if protection_features.get('clock_gating_enabled', False):
            clock_gating_amplitude = -20.0 * freq_factor * protection_factor
            clock_gating_probability = 0.6  # 启用时概率更高
        else:
            clock_gating_amplitude = -5.0 * freq_factor  # 未启用时效果较小
            clock_gating_probability = 0.2
        
        noise_sources[NoiseType.CLOCK_GATING] = NoiseSource(
            NoiseType.CLOCK_GATING,
            amplitude=clock_gating_amplitude,
            frequency=switching_frequency * 0.1,
            probability=clock_gating_probability,
            correlation=-0.4 * chip_type_factor
        )
        
        # 电源门控噪声 - 受防护措施和功耗影响
        if protection_features.get('power_gating_enabled', False):
            power_gating_amplitude = -35.0 * power_factor * protection_factor
            power_gating_probability = 0.4
        else:
            power_gating_amplitude = -8.0 * power_factor
            power_gating_probability = 0.1
        
        noise_sources[NoiseType.POWER_GATING] = NoiseSource(
            NoiseType.POWER_GATING,
            amplitude=power_gating_amplitude,
            frequency=1.0,
            probability=power_gating_probability,
            correlation=-0.6 * chip_type_factor
        )
        
        # DVFS噪声 - 受防护措施和频率影响
        if protection_features.get('dvfs_enabled', False):
            dvfs_amplitude = -25.0 * freq_factor * protection_factor
            dvfs_probability = 0.5
        else:
            dvfs_amplitude = -5.0 * freq_factor
            dvfs_probability = 0.1
        
        noise_sources[NoiseType.DVFS] = NoiseSource(
            NoiseType.DVFS,
            amplitude=dvfs_amplitude,
            frequency=0.1,  # 低频调节
            probability=dvfs_probability,
            correlation=-0.5 * chip_type_factor
        )
        
        # 流水线停顿噪声 - 受架构复杂度影响
        pipeline_stall_amplitude = -18.0 * architecture_factor * freq_factor
        pipeline_stall_frequency = switching_frequency * 0.2
        pipeline_stall_probability = 0.25 * architecture_factor
        
        noise_sources[NoiseType.PIPELINE_STALL] = NoiseSource(
            NoiseType.PIPELINE_STALL,
            amplitude=pipeline_stall_amplitude,
            frequency=pipeline_stall_frequency,
            probability=pipeline_stall_probability,
            correlation=-0.3 * chip_type_factor
        )
        
        return noise_sources
    
    def _calculate_frequency_factor(self, clock_frequency: int) -> float:
        """根据时钟频率计算系数"""
        # 基准频率 100MHz
        base_freq = 100_000_000
        return min(clock_frequency / base_freq, 10.0)  # 限制最大10倍
    
    def _calculate_voltage_factor(self, voltage: float) -> float:
        """根据电压计算系数"""
        # 基准电压 3.3V
        base_voltage = 3.3
        return voltage / base_voltage
    
    def _calculate_process_factor(self, process_node: str) -> float:
        """根据工艺节点计算系数"""
        process_factors = {
            "180nm": 0.7,
            "90nm": 0.9,
            "65nm": 1.0,
            "40nm": 1.2,
            "28nm": 1.4,
            "14nm": 1.8,
            "7nm": 2.2
        }
        return process_factors.get(process_node, 1.0)
    
    def _calculate_chip_type_factor(self, chip_type: str) -> float:
        """根据芯片类型计算系数"""
        chip_type_factors = {
            "generic": 0.8,
            "stm32": 1.0,
            "arm_cortex": 1.0,
            "fpga": 1.5,
            "asic": 0.6,
            "secure_element": 0.4
        }
        return chip_type_factors.get(chip_type, 1.0)
    
    def _calculate_power_factor(self, base_power_mw: float) -> float:
        """根据基础功耗计算系数"""
        # 基准功耗 50mW
        base_power = 50.0
        return min(base_power_mw / base_power, 5.0)  # 限制最大5倍
    
    def _calculate_architecture_factor(self, pipeline_stages: int, cache_size_kb: int) -> float:
        """根据架构复杂度计算系数"""
        # 流水线复杂度系数
        pipeline_factor = min(pipeline_stages / 3.0, 3.0)  # 基准3级，最大3倍
        
        # 缓存复杂度系数
        cache_factor = min(cache_size_kb / 32.0, 4.0)  # 基准32KB，最大4倍
        
        # 综合架构系数
        return (pipeline_factor + cache_factor) / 2.0
    
    def _calculate_protection_factor(self, protection_features: Dict[str, bool]) -> float:
        """根据防护措施计算系数"""
        protection_count = sum([
            protection_features.get('masking_enabled', False),
            protection_features.get('randomization_enabled', False),
            protection_features.get('clock_gating_enabled', False),
            protection_features.get('power_gating_enabled', False),
            protection_features.get('dvfs_enabled', False)
        ])
        
        # 防护措施越多，效果越好
        return 1.0 + (protection_count * 0.2)  # 每个防护措施增加20%效果
    
    def get_noise_characteristics(self) -> Dict[str, float]:
        """
        根据芯片配置计算噪声特性系数
        
        Returns:
            包含各种噪声系数的字典
        """
        # 不同芯片类型的噪声特性
        chip_factors = {
            "stm32": 1.0,      # 标准ARM Cortex-M
            "arm_cortex": 1.0, # ARM Cortex系列
            "generic": 0.8,    # 通用/8位MCU，噪声较小
            "fpga": 1.5,       # FPGA噪声较大
            "asic": 0.6,       # 专用芯片噪声最小
            "secure_element": 0.4  # 安全元件噪声最小
        }
        
        # 不同工艺节点的噪声特性
        process_factors = {
            "180nm": 0.7,      # 老工艺，漏电小
            "90nm": 0.9,
            "65nm": 1.0,       # 基准
            "40nm": 1.2,       # 漏电增加
            "28nm": 1.4,
            "14nm": 1.8,       # 漏电显著增加
            "7nm": 2.2         # 漏电很大
        }
        
        chip_type = self.chip_config.get('chip_type', 'generic')
        process_node = self.chip_config.get('process_node', '40nm')
        
        chip_factor = chip_factors.get(chip_type, 1.0)
        process_factor = process_factors.get(process_node, 1.0)
        
        # 基于防护措施调整噪声
        protection_features = self.chip_config.get('protection_features', {})
        protection_factor = 1.0
        
        if protection_features.get('masking_enabled', False):
            protection_factor *= 0.8  # 掩码减少噪声相关性
        if protection_features.get('randomization_enabled', False):
            protection_factor *= 0.7  # 随机化减少噪声相关性
        if protection_features.get('clock_gating_enabled', False):
            protection_factor *= 0.9  # 时钟门控减少功耗噪声
        if protection_features.get('power_gating_enabled', False):
            protection_factor *= 0.8  # 电源门控显著减少功耗噪声
        if protection_features.get('dvfs_enabled', False):
            protection_factor *= 0.85  # DVFS减少功耗噪声
        
        return {
            'chip_factor': chip_factor,
            'process_factor': process_factor,
            'protection_factor': protection_factor,
            'combined_noise_multiplier': chip_factor * process_factor * protection_factor,
            'leakage_factor': process_factor,  # 漏电主要受工艺影响
            'switching_factor': chip_factor,   # 开关噪声主要受芯片类型影响
            'power_efficiency': 1.0 / (chip_factor * process_factor)  # 功耗效率
        }
    
    def add_chip_noise(self, raw_power_traces: np.ndarray) -> Tuple[np.ndarray, Dict]:
        """
        为原始功耗轨迹添加基于芯片配置的噪声
        
        Args:
            raw_power_traces: 来自 power_collector.py 的原始功耗轨迹
            
        Returns:
            带噪声的功耗信号和噪声统计
        """
        noisy_signal = raw_power_traces.copy()
        noise_stats = {}
        
        # 根据芯片配置计算噪声特性
        noise_characteristics = self.get_noise_characteristics()
        noise_multiplier = noise_characteristics['combined_noise_multiplier']
        
        for noise_type, noise_source in self.noise_sources.items():
            # 生成噪声
            noise_component = self._generate_noise_component(
                raw_power_traces, noise_source, noise_multiplier
            )
            
            # 添加到信号中
            noisy_signal += noise_component
            
            # 统计噪声贡献
            noise_stats[noise_type.value] = {
                'mean_contribution': np.mean(noise_component),
                'std_contribution': np.std(noise_component),
                'max_contribution': np.max(noise_component),
                'min_contribution': np.min(noise_component)
            }
        
        return noisy_signal, noise_stats
    
    def add_noise_to_trace(self, power_trace: np.ndarray, chip_info: Dict[str, Any] = None) -> np.ndarray:
        """
        为功耗轨迹添加噪声 (兼容接口)
        
        Args:
            power_trace: 原始功耗轨迹
            chip_info: 芯片信息 (可选，已在初始化时设置)
            
        Returns:
            添加噪声后的功耗轨迹
        """
        noisy_trace, _ = self.add_chip_noise(power_trace)
        return noisy_trace
    
    def _generate_noise_component(self, signal: np.ndarray, 
                                noise_source: NoiseSource,
                                multiplier: float) -> np.ndarray:
        """生成单个噪声分量"""
        n_samples = len(signal)
        
        # 基础噪声幅度
        amplitude = noise_source.amplitude * multiplier
        
        # 生成时间序列
        t = np.arange(n_samples)
        
        # 频率分量
        if noise_source.frequency > 0:
            # 采样点按 1 ms 计。频率取模到奈奎斯特以下，避免整周期正弦在整数点上恒为 0。
            folded = noise_source.frequency % 500.0
            if folded == 0:
                folded = 1.0
            freq_component = np.sin(2 * np.pi * folded * t / 1000)
        else:
            freq_component = np.ones(n_samples)

        random_component = np.random.normal(0, 0.3, n_samples)
        occurrence_mask = np.random.random(n_samples) < noise_source.probability
        noise = amplitude * (0.7 * freq_component + 0.3 * random_component)
        noise = noise * occurrence_mask
        
        return noise
    
    def analyze_noise_impact(self, clean_signal: np.ndarray, 
                           noisy_signal: np.ndarray) -> Dict:
        """分析噪声对信号的影响"""
        
        # 计算信噪比
        signal_power = np.var(clean_signal)
        noise_power = np.var(noisy_signal - clean_signal)
        snr_linear = signal_power / (noise_power + 1e-10)
        snr_db = 10 * np.log10(snr_linear + 1e-10)
        
        # 计算功耗变化
        power_increase = np.mean(noisy_signal) - np.mean(clean_signal)
        power_variance_change = np.var(noisy_signal) - np.var(clean_signal)
        
        # 分析正负噪声贡献
        noise = noisy_signal - clean_signal
        positive_noise = noise[noise > 0]
        negative_noise = noise[noise < 0]
        
        analysis = {
            'snr_db': snr_db,
            'power_increase_mw': power_increase,
            'variance_change': power_variance_change,
            'positive_noise_ratio': len(positive_noise) / len(noise),
            'negative_noise_ratio': len(negative_noise) / len(noise),
            'positive_noise_mean': np.mean(positive_noise) if len(positive_noise) > 0 else 0,
            'negative_noise_mean': np.mean(negative_noise) if len(negative_noise) > 0 else 0,
            'max_power_increase': np.max(noise),
            'max_power_decrease': np.min(noise)
        }
        
        return analysis

def demo_realistic_power_model():
    """演示真实功耗噪声模型"""
    print("真实芯片功耗噪声分析")
    print("=" * 40)
    
    # 模拟来自 power_collector.py 的原始功耗轨迹
    np.random.seed(42)
    # 模拟CPU使用率数据作为原始功耗轨迹
    raw_traces = np.random.uniform(20, 80, 200)  # 20-80% CPU使用率
    
    # 测试不同芯片配置
    from chip import CHIP_CONFIGS, create_chip
    
    results = {}
    
    for chip_name, chip_config in CHIP_CONFIGS.items():
        print(f"\n--- {chip_name.upper()} ---")
        
        # 创建芯片实例并获取配置
        chip = create_chip(chip_name)
        chip_info = chip.get_chip_info()
        
        # 创建功耗噪声模型
        power_model = RealisticPowerModel(chip_info)
        
        # 添加芯片噪声
        noisy_signal, noise_stats = power_model.add_chip_noise(raw_traces)
        
        # 分析噪声影响
        impact_analysis = power_model.analyze_noise_impact(raw_traces, noisy_signal)
        
        # 获取噪声特性
        noise_characteristics = power_model.get_noise_characteristics()
        
        results[chip_name] = {
            'raw_traces': raw_traces,
            'noisy_signal': noisy_signal,
            'noise_stats': noise_stats,
            'impact_analysis': impact_analysis,
            'noise_characteristics': noise_characteristics
        }
        
        # 打印关键统计
        print(f"芯片类型: {chip_info['chip_type']}")
        print(f"工艺节点: {chip_info['process_node']}")
        print(f"综合噪声倍数: {noise_characteristics['combined_noise_multiplier']:.2f}")
        print(f"信噪比: {impact_analysis['snr_db']:.2f} dB")
        print(f"平均功耗变化: {impact_analysis['power_increase_mw']:.2f} mW")
        print(f"正噪声占比: {impact_analysis['positive_noise_ratio']:.1%}")
        print(f"负噪声占比: {impact_analysis['negative_noise_ratio']:.1%}")
        
        # 分析各噪声源贡献
        print("噪声源贡献:")
        for noise_type, stats in noise_stats.items():
            mean_contrib = stats['mean_contribution']
            print(f"  {noise_type:15s}: {mean_contrib:+6.2f} mW")
    
    return results

if __name__ == "__main__":
    results = demo_realistic_power_model()
    
    # 可视化结果
    import matplotlib.pyplot as plt
    
    fig, axes = plt.subplots(2, 2, figsize=(15, 10))
    axes = axes.flatten()
    
    for i, (config_name, data) in enumerate(results.items()):
        if i >= 4:
            break
            
        ax = axes[i]
        
        # 绘制信号对比
        x = np.arange(len(data['raw_traces'][:100]))
        ax.plot(x, data['raw_traces'][:100], 'b-', label='Raw Signal', linewidth=2)
        ax.plot(x, data['noisy_signal'][:100], 'r-', label='Noisy Signal', alpha=0.7)
        
        ax.set_title(f"{config_name.replace('_', ' ').upper()}")
        ax.set_xlabel("Sample Points")
        ax.set_ylabel("Power (mW)")
        ax.legend()
        ax.grid(True, alpha=0.3)
    
    plt.tight_layout()
    plt.savefig("realistic_power_noise_comparison.png", dpi=300, bbox_inches='tight')
    plt.show()
    
    print(f"\nVisualization results saved to: realistic_power_noise_comparison.png")
