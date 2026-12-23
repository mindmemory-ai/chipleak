#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
通用攻击结果展示模块
为所有算法提供统一的结果展示功能
"""

import json
import os
from datetime import datetime
from typing import Dict, Any, List
import numpy as np

class AttackResultDisplay:
    """攻击结果展示类"""
    
    def __init__(self):
        self.colors = {
            'header': '\033[95m',
            'blue': '\033[94m',
            'cyan': '\033[96m',
            'green': '\033[92m',
            'yellow': '\033[93m',
            'red': '\033[91m',
            'bold': '\033[1m',
            'underline': '\033[4m',
            'end': '\033[0m'
        }
    
    def colorize(self, text: str, color: str) -> str:
        """为文本添加颜色"""
        return f"{self.colors.get(color, '')}{text}{self.colors['end']}"
    
    def display_results(self, result_file: str) -> None:
        """
        展示攻击结果的主函数
        
        Args:
            result_file: 结果JSON文件路径
        """
        if not os.path.exists(result_file):
            print(f"❌ 结果文件不存在: {result_file}")
            return
        
        try:
            with open(result_file, 'r', encoding='utf-8') as f:
                results = json.load(f)
            
            self._display_header(results)
            self._display_experiment_info(results)
            self._display_configuration(results)
            self._display_attack_results(results)
            self._display_key_analysis(results)
            self._display_performance_metrics(results)
            self._display_summary(results)
            
        except Exception as e:
            print(f"❌ 读取结果文件失败: {e}")
    
    def _display_header(self, results: Dict[str, Any]) -> None:
        """显示标题头部"""
        algorithm = results.get('algorithm', 'Unknown')
        experiment_name = results.get('experiment_name', 'Unknown Experiment')
        
        print("\n" + "=" * 80)
        print(self.colorize(f"🎯 {algorithm} 侧信道攻击实验详细结果", 'bold'))
        print(self.colorize(f"📋 实验名称: {experiment_name}", 'cyan'))
        print("=" * 80)
    
    def _display_experiment_info(self, results: Dict[str, Any]) -> None:
        """显示实验基本信息"""
        print(self.colorize("\n📊 实验基本信息", 'header'))
        print("-" * 40)
        
        start_time = results.get('start_time', 'Unknown')
        end_time = results.get('end_time', 'Unknown')
        duration = results.get('total_duration', 0)
        
        print(f"⏰ 开始时间: {start_time}")
        print(f"⏰ 结束时间: {end_time}")
        print(f"⏱️  总耗时: {duration:.2f} 秒 ({duration/60:.1f} 分钟)")
    
    def _display_configuration(self, results: Dict[str, Any]) -> None:
        """显示配置信息"""
        config = results.get('config', {})
        
        print(self.colorize("\n⚙️ 实验配置", 'header'))
        print("-" * 40)
        
        # 轨迹生成配置
        trace_config = config.get('trace_generation', {})
        print(f"📈 轨迹数量: {trace_config.get('num_traces', 'N/A'):,}")
        print(f"📏 轨迹长度: {trace_config.get('trace_length', 'N/A'):,} 点")
        print(f"🔧 算法: {trace_config.get('algorithm', 'N/A').upper()}")
        print(f"💾 芯片类型: {trace_config.get('chip_type', 'N/A').upper()}")
        
        # 噪声配置
        noise_config = config.get('noise_config', {})
        basic_noise = noise_config.get('enable_basic_noise', False)
        realistic_noise = noise_config.get('enable_realistic_noise', False)
        print(f"🔊 基础噪声: {'✅ 启用' if basic_noise else '❌ 禁用'}")
        print(f"🔊 真实噪声: {'✅ 启用' if realistic_noise else '❌ 禁用'}")
        
        # 攻击配置
        attacks_config = config.get('attacks', {})
        enabled_attacks = attacks_config.get('enabled_attacks', [])
        target_bytes = attacks_config.get('target_bytes', [])
        print(f"⚔️ 启用攻击: {', '.join([a.upper() for a in enabled_attacks])}")
        print(f"🎯 目标字节: {len(target_bytes)} 个字节 (索引: {target_bytes[:5]}{'...' if len(target_bytes) > 5 else ''})")
    
    def _display_attack_results(self, results: Dict[str, Any]) -> None:
        """显示攻击结果"""
        attack_results = results.get('attack_results', {})
        
        print(self.colorize("\n⚔️ 攻击结果详情", 'header'))
        print("-" * 40)
        
        # 处理新格式的attack_results (字典包含CPA等键)
        if isinstance(attack_results, dict):
            for attack_type, attack_data in attack_results.items():
                print(f"\n🔍 {attack_type} 攻击:")
                
                # 如果attack_data是列表，处理为统计数据
                if isinstance(attack_data, list):
                    total_attacks = len(attack_data)
                    successful_attacks = sum(1 for item in attack_data if item.get('success', False))
                    success_rate = successful_attacks / total_attacks if total_attacks > 0 else 0
                    confidences = [item.get('confidence', 0) for item in attack_data]
                    avg_confidence = np.mean(confidences) if confidences else 0
                    total_time = sum(item.get('execution_time', 0) for item in attack_data)
                    
                    print(f"   📊 总攻击次数: {total_attacks}")
                    print(f"   ✅ 成功率: {success_rate:.1%}")
                    print(f"   📈 平均置信度: {avg_confidence:.4f}")
                    print(f"   ⏱️  总执行时间: {total_time:.2f} 秒")
                    
                    if confidences:
                        print(f"   📊 置信度范围: {min(confidences):.4f} - {max(confidences):.4f}")
                        print(f"   📊 置信度标准差: {np.std(confidences):.4f}")
                        
                # 如果attack_data是字典，使用原有逻辑
                elif isinstance(attack_data, dict):
                    total_attacks = attack_data.get('total_attacks', 0)
                    success_rate = attack_data.get('success_rate', 0)
                    avg_confidence = attack_data.get('average_confidence', 0)
                    total_time = attack_data.get('total_execution_time', 0)
                    
                    print(f"   📊 总攻击次数: {total_attacks}")
                    print(f"   ✅ 成功率: {success_rate:.1%}")
                    print(f"   📈 平均置信度: {avg_confidence:.4f}")
                    print(f"   ⏱️  总执行时间: {total_time:.2f} 秒")
                    
                    # 显示置信度分布
                    if 'byte_results' in attack_data:
                        confidences = [byte_result.get('confidence', 0) 
                                     for byte_result in attack_data['byte_results']]
                        if confidences:
                            print(f"   📊 置信度范围: {min(confidences):.4f} - {max(confidences):.4f}")
                            print(f"   📊 置信度标准差: {np.std(confidences):.4f}")
    
    def _display_key_analysis(self, results: Dict[str, Any]) -> None:
        """显示密钥分析"""
        key_analysis = results.get('key_analysis')
        
        print(self.colorize("\n🔑 密钥分析", 'header'))
        print("-" * 40)
        
        # 检查key_analysis是否为None或空字典
        if not key_analysis or not isinstance(key_analysis, dict):
            print("⚠️ 密钥分析数据不可用")
            return
        
        target_key = key_analysis.get('target_key', '')
        target_key_bytes = key_analysis.get('target_key_bytes', [])
        
        if not target_key:
            print("⚠️ 无目标密钥信息")
            return
        
        print(f"🎯 目标密钥: {target_key}")
        print(f"🎯 目标密钥字节: {target_key_bytes}")
        
        attack_results = key_analysis.get('attack_results', {})
        
        if not attack_results:
            print("⚠️ 无攻击结果数据")
            return
        
        for attack_type, attack_data in attack_results.items():
            if not attack_data or not isinstance(attack_data, dict):
                continue
            predicted_key = attack_data.get('predicted_key', '')
            predicted_key_bytes = attack_data.get('predicted_key_bytes', [])
            correct_predictions = attack_data.get('correct_predictions', 0)
            total_predictions = attack_data.get('total_predictions', 0)
            key_recovery_rate = attack_data.get('key_recovery_rate', 0)
            
            print(f"\n🔍 {attack_type} 密钥恢复:")
            print(f"   🔮 预测密钥: {predicted_key}")
            print(f"   🔮 预测密钥字节: {predicted_key_bytes}")
            print(f"   ✅ 正确预测: {correct_predictions}/{total_predictions}")
            print(f"   📊 密钥恢复率: {key_recovery_rate:.1%}")
            
            # 逐字节对比
            if target_key_bytes and predicted_key_bytes:
                print(f"   🔍 逐字节对比:")
                for i, (target, predicted) in enumerate(zip(target_key_bytes, predicted_key_bytes)):
                    status = "✅" if target == predicted else "❌"
                    print(f"      字节 {i:2d}: 目标={target:3d}(0x{target:02x}) 预测={predicted:3d}(0x{predicted:02x}) {status}")
    
    def _display_performance_metrics(self, results: Dict[str, Any]) -> None:
        """显示性能指标"""
        print(self.colorize("\n📈 性能指标", 'header'))
        print("-" * 40)
        
        total_duration = results.get('total_duration', 0)
        attack_results = results.get('attack_results', {})
        
        # 计算平均每次攻击时间
        total_attacks = 0
        if isinstance(attack_results, dict):
            for data in attack_results.values():
                if isinstance(data, list):
                    total_attacks += len(data)
                elif isinstance(data, dict):
                    total_attacks += data.get('total_attacks', 0)
        
        if total_attacks > 0:
            avg_time_per_attack = total_duration / total_attacks
            print(f"⚡ 平均每次攻击时间: {avg_time_per_attack:.2f} 秒")
        
        # 计算轨迹处理速度
        config = results.get('config', {})
        num_traces = config.get('trace_generation', {}).get('num_traces', 0)
        if num_traces > 0 and total_duration > 0:
            traces_per_second = num_traces / total_duration
            print(f"📊 轨迹处理速度: {traces_per_second:.1f} 轨迹/秒")
        
        # 显示内存使用情况（如果有的话）
        trace_length = config.get('trace_generation', {}).get('trace_length', 0)
        if num_traces > 0 and trace_length > 0:
            # 估算内存使用 (假设每个点8字节)
            estimated_memory_mb = (num_traces * trace_length * 8) / (1024 * 1024)
            print(f"💾 估算内存使用: {estimated_memory_mb:.1f} MB")
    
    def _display_summary(self, results: Dict[str, Any]) -> None:
        """显示结果摘要"""
        print(self.colorize("\n📋 实验摘要", 'header'))
        print("-" * 40)
        
        algorithm = results.get('algorithm', 'Unknown')
        attack_results = results.get('attack_results', {})
        key_analysis = results.get('key_analysis', {})
        
        # 总体成功率
        overall_success = False
        total_key_recovery_rate = 0
        attack_count = 0
        
        for attack_type, attack_data in key_analysis.get('attack_results', {}).items():
            key_recovery_rate = attack_data.get('key_recovery_rate', 0)
            total_key_recovery_rate += key_recovery_rate
            attack_count += 1
            if key_recovery_rate > 0.5:  # 50%以上认为成功
                overall_success = True
        
        avg_key_recovery_rate = total_key_recovery_rate / attack_count if attack_count > 0 else 0
        
        print(f"🎯 算法: {algorithm}")
        print(f"🏆 总体评估: {'✅ 攻击成功' if overall_success else '❌ 攻击失败'}")
        print(f"📊 平均密钥恢复率: {avg_key_recovery_rate:.1%}")
        
        # 安全性评估
        if avg_key_recovery_rate < 0.1:
            security_level = "🛡️ 高安全性"
            security_color = 'green'
        elif avg_key_recovery_rate < 0.3:
            security_level = "🔒 中等安全性"
            security_color = 'yellow'
        else:
            security_level = "⚠️ 低安全性"
            security_color = 'red'
        
        print(f"🔐 安全性评估: {self.colorize(security_level, security_color)}")
        
        # 建议
        print(f"\n💡 建议:")
        if avg_key_recovery_rate < 0.1:
            print("   - 算法对当前攻击方法具有良好的抗性")
            print("   - 可以考虑增加轨迹数量或尝试其他攻击方法")
        elif avg_key_recovery_rate < 0.5:
            print("   - 算法存在一定的侧信道泄漏")
            print("   - 建议增加防护措施，如掩码或随机化")
        else:
            print("   - 算法存在严重的侧信道漏洞")
            print("   - 强烈建议实施侧信道防护措施")
        
        print("\n" + "=" * 80)

def display_attack_results(result_file: str) -> None:
    """
    便捷函数：显示攻击结果
    
    Args:
        result_file: 结果JSON文件路径
    """
    display = AttackResultDisplay()
    display.display_results(result_file)

if __name__ == "__main__":
    import sys
    if len(sys.argv) > 1:
        display_attack_results(sys.argv[1])
    else:
        print("用法: python result_display.py <result_file.json>")
