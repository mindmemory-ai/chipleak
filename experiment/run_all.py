#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多算法侧信道攻击实验批量运行脚本
支持AES、RSA、ECC、SM4、SM2、Dilithium算法的批量测试
"""

import os
import sys
import json
import time
import argparse
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
import logging

class ExperimentRunner:
    """实验批量运行器"""
    
    def __init__(self, verbose: bool = False):
        """
        初始化实验运行器
        
        Args:
            verbose: 是否启用详细日志
        """
        self.verbose = verbose
        self.setup_logging()
        
        # 实验配置
        self.experiments = {
            'aes': {
                'script': 'pipeline.py',
                'config': '../schemes/aes_full_leakage_models.json',
                'description': 'AES leakage-model experiment'
            },
            'rsa': {
                'script': 'pipeline.py',
                'config': '../schemes/rsa_full_leakage_models.json',
                'description': 'RSA leakage-model experiment'
            },
            'ecc': {
                'script': 'pipeline.py',
                'config': '../schemes/ecc_full_leakage_models.json',
                'description': 'ECC leakage-model experiment'
            },
            'sm4': {
                'script': 'pipeline.py',
                'config': '../schemes/sm4_full_leakage_models.json',
                'description': 'SM4 leakage-model experiment'
            },
            'sm2': {
                'script': 'pipeline.py',
                'config': '../schemes/sm2_full_leakage_models.json',
                'description': 'SM2 leakage-model experiment'
            },
            'dilithium': {
                'script': 'pipeline.py',
                'config': '../schemes/dilithium_full_leakage_models.json',
                'description': 'Dilithium leakage-model experiment'
            }
        }
        
        self.base_dir = Path(__file__).parent
        self.results = {}
        
    def setup_logging(self):
        """设置日志系统"""
        log_level = logging.DEBUG if self.verbose else logging.INFO
        
        logging.basicConfig(
            level=log_level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.StreamHandler(),
                logging.FileHandler(f'experiment_runner_{datetime.now().strftime("%Y%m%d_%H%M%S")}.log')
            ]
        )
        
        self.logger = logging.getLogger('ExperimentRunner')
    
    def run_single_experiment(self, algorithm: str) -> Dict[str, Any]:
        """
        运行单个算法的实验
        
        Args:
            algorithm: 算法名称
            
        Returns:
            实验结果字典
        """
        if algorithm not in self.experiments:
            raise ValueError(f"不支持的算法: {algorithm}")
        
        exp_config = self.experiments[algorithm]
        script_path = self.base_dir / exp_config['script']
        config_path = self.base_dir / exp_config['config']
        
        self.logger.info(f"🚀 开始运行 {algorithm.upper()} 实验: {exp_config['description']}")
        
        # 检查文件是否存在
        if not script_path.exists():
            self.logger.error(f"❌ 脚本文件不存在: {script_path}")
            return {'success': False, 'error': f'Script not found: {script_path}'}
        
        if not config_path.exists():
            self.logger.error(f"❌ 配置文件不存在: {config_path}")
            return {'success': False, 'error': f'Config not found: {config_path}'}
        
        # 构建命令
        cmd = [
            sys.executable,
            str(script_path),
            str(config_path)
        ]
        
        if self.verbose:
            cmd.append('--verbose')
        
        # 运行实验
        start_time = time.time()
        try:
            self.logger.info(f"📊 执行命令: {' '.join(cmd)}")
            
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=1800  # 30分钟超时
            )
            
            end_time = time.time()
            duration = end_time - start_time
            
            if result.returncode == 0:
                self.logger.info(f"✅ {algorithm.upper()} 实验成功完成，耗时: {duration:.2f}秒")
                return {
                    'success': True,
                    'duration': duration,
                    'stdout': result.stdout,
                    'stderr': result.stderr,
                    'returncode': result.returncode
                }
            else:
                self.logger.error(f"❌ {algorithm.upper()} 实验失败，返回码: {result.returncode}")
                self.logger.error(f"错误输出: {result.stderr}")
                return {
                    'success': False,
                    'duration': duration,
                    'stdout': result.stdout,
                    'stderr': result.stderr,
                    'returncode': result.returncode,
                    'error': f'Process failed with return code {result.returncode}'
                }
                
        except subprocess.TimeoutExpired:
            self.logger.error(f"❌ {algorithm.upper()} 实验超时")
            return {
                'success': False,
                'duration': time.time() - start_time,
                'error': 'Experiment timeout (30 minutes)'
            }
        except Exception as e:
            self.logger.error(f"❌ {algorithm.upper()} 实验异常: {e}")
            return {
                'success': False,
                'duration': time.time() - start_time,
                'error': str(e)
            }
    
    def run_all_experiments(self, algorithms: Optional[List[str]] = None) -> Dict[str, Any]:
        """
        运行所有或指定的实验
        
        Args:
            algorithms: 要运行的算法列表，None表示运行所有
            
        Returns:
            所有实验结果
        """
        if algorithms is None:
            algorithms = list(self.experiments.keys())
        
        self.logger.info(f"🎯 开始批量运行实验，算法: {', '.join(algorithms)}")
        
        overall_start = time.time()
        results = {}
        
        for algorithm in algorithms:
            if algorithm not in self.experiments:
                self.logger.warning(f"⚠️ 跳过不支持的算法: {algorithm}")
                continue
            
            try:
                result = self.run_single_experiment(algorithm)
                results[algorithm] = result
                
                if result['success']:
                    self.logger.info(f"✅ {algorithm.upper()} 完成")
                else:
                    self.logger.error(f"❌ {algorithm.upper()} 失败: {result.get('error', 'Unknown error')}")
                
            except Exception as e:
                self.logger.error(f"❌ {algorithm.upper()} 运行异常: {e}")
                results[algorithm] = {
                    'success': False,
                    'error': str(e)
                }
        
        overall_duration = time.time() - overall_start
        
        # 生成总结报告
        summary = self.generate_summary(results, overall_duration)
        
        # 保存结果
        self.save_results(results, summary)
        
        return {
            'results': results,
            'summary': summary,
            'overall_duration': overall_duration
        }
    
    def generate_summary(self, results: Dict[str, Any], overall_duration: float) -> Dict[str, Any]:
        """生成实验总结报告"""
        successful = [alg for alg, result in results.items() if result.get('success', False)]
        failed = [alg for alg, result in results.items() if not result.get('success', False)]
        
        total_duration = sum(result.get('duration', 0) for result in results.values())
        
        summary = {
            'total_experiments': len(results),
            'successful_experiments': len(successful),
            'failed_experiments': len(failed),
            'success_rate': len(successful) / len(results) if results else 0,
            'successful_algorithms': successful,
            'failed_algorithms': failed,
            'total_experiment_duration': total_duration,
            'overall_duration': overall_duration,
            'timestamp': datetime.now().isoformat()
        }
        
        return summary
    
    def save_results(self, results: Dict[str, Any], summary: Dict[str, Any]):
        """保存实验结果"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        
        # 保存详细结果
        results_file = self.base_dir / f"batch_experiment_results_{timestamp}.json"
        with open(results_file, 'w', encoding='utf-8') as f:
            json.dump({
                'results': results,
                'summary': summary
            }, f, indent=2, ensure_ascii=False)
        
        self.logger.info(f"💾 实验结果保存到: {results_file}")
    
    def print_summary(self, summary: Dict[str, Any]):
        """打印实验总结"""
        print("\n" + "="*80)
        print("🎯 多算法侧信道攻击实验批量运行总结")
        print("="*80)
        print()
        print(f"📊 实验统计:")
        print(f"   - 总实验数: {summary['total_experiments']}")
        print(f"   - 成功实验: {summary['successful_experiments']}")
        print(f"   - 失败实验: {summary['failed_experiments']}")
        print(f"   - 成功率: {summary['success_rate']:.1%}")
        print()
        print(f"⏱️ 时间统计:")
        print(f"   - 实验总耗时: {summary['total_experiment_duration']:.2f}秒")
        print(f"   - 整体耗时: {summary['overall_duration']:.2f}秒")
        print()
        
        if summary['successful_algorithms']:
            print(f"✅ 成功的算法: {', '.join(summary['successful_algorithms'])}")
        
        if summary['failed_algorithms']:
            print(f"❌ 失败的算法: {', '.join(summary['failed_algorithms'])}")
        
        print("\n" + "="*80)

def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='多算法侧信道攻击实验批量运行')
    parser.add_argument('--algorithms', nargs='+', 
                       choices=['aes', 'rsa', 'ecc', 'sm4', 'sm2', 'dilithium'],
                       help='要运行的算法列表')
    parser.add_argument('--verbose', action='store_true', help='启用详细日志')
    
    args = parser.parse_args()
    
    try:
        # 创建实验运行器
        runner = ExperimentRunner(args.verbose)
        
        # 运行实验
        results = runner.run_all_experiments(args.algorithms)
        
        # 打印总结
        runner.print_summary(results['summary'])
        
        # 返回适当的退出码
        if results['summary']['failed_experiments'] > 0:
            print(f"\n⚠️ 有 {results['summary']['failed_experiments']} 个实验失败")
            return 1
        else:
            print("\n🎉 所有实验成功完成!")
            return 0
        
    except Exception as e:
        print(f"\n❌ 批量实验运行失败: {e}")
        return 1

if __name__ == "__main__":
    exit(main())
