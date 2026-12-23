#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
多算法CPA攻击实验批量运行脚本
基于AES的CPA模板为其他算法提供CPA攻击支持
"""

import os
import sys
import json
import argparse
import subprocess
import logging
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Any, Optional
from dataclasses import dataclass, asdict

@dataclass
class CPAExperimentResult:
    """CPA实验结果数据类"""
    algorithm: str
    experiment_name: str
    config_file: str
    start_time: str
    end_time: str
    duration: float
    success: bool
    error_message: Optional[str] = None
    output_files: List[str] = None

class CPAExperimentRunner:
    """CPA实验批量运行器"""
    
    def __init__(self, verbose: bool = False):
        self.verbose = verbose
        self.base_dir = Path(__file__).parent
        self.results = []
        
        # 支持的算法和对应的CPA配置文件
        self.algorithms = {
            'aes': '../schemes/aes_full_leakage_models.json',
            'rsa': '../schemes/rsa_full_leakage_models.json',
            'ecc': '../schemes/ecc_full_leakage_models.json',
            'sm4': '../schemes/sm4_full_leakage_models.json',
            'sm2': '../schemes/sm2_full_leakage_models.json',
            'dilithium': '../schemes/dilithium_full_leakage_models.json',
        }
        
        # 设置日志
        self.logger = self._setup_logging()
    
    def _setup_logging(self) -> logging.Logger:
        """设置日志记录器"""
        logger = logging.getLogger('CPAExperimentRunner')
        logger.setLevel(logging.DEBUG if self.verbose else logging.INFO)
        
        if not logger.handlers:
            handler = logging.StreamHandler()
            formatter = logging.Formatter(
                '%(asctime)s - %(name)s - %(levelname)s - %(message)s'
            )
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        
        return logger
    
    def run_single_experiment(self, algorithm: str) -> CPAExperimentResult:
        """运行单个CPA实验"""
        if algorithm not in self.algorithms:
            raise ValueError(f"不支持的算法: {algorithm}")
        
        config_file = self.algorithms[algorithm]
        config_path = self.base_dir / config_file
        
        if not config_path.exists():
            error_msg = f"配置文件不存在: {config_path}"
            self.logger.error(f"❌ {error_msg}")
            return CPAExperimentResult(
                algorithm=algorithm,
                experiment_name=f"{algorithm.upper()} CPA Attack",
                config_file=str(config_path),
                start_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                end_time=datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                duration=0.0,
                success=False,
                error_message=error_msg
            )
        
        # 读取配置文件获取实验名称
        try:
            with open(config_path, 'r', encoding='utf-8') as f:
                config = json.load(f)
            experiment_name = config.get('experiment', {}).get('name', f"{algorithm.upper()} CPA Attack")
        except Exception as e:
            experiment_name = f"{algorithm.upper()} CPA Attack"
            self.logger.warning(f"⚠️ 无法读取配置文件: {e}")
        
        self.logger.info(f"🚀 开始运行 {algorithm.upper()} CPA实验: {experiment_name}")
        
        # 构建命令
        script_path = self.base_dir / 'pipeline.py'
        cmd = [
            sys.executable,
            str(script_path),
            str(config_path)
        ]
        
        if self.verbose:
            cmd.append('--verbose')
        
        self.logger.info(f"📊 执行命令: {' '.join(cmd)}")
        
        # 执行实验
        start_time = datetime.now()
        start_time_str = start_time.strftime("%Y-%m-%d %H:%M:%S")
        
        try:
            result = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=1800  # 30分钟超时
            )
            
            end_time = datetime.now()
            end_time_str = end_time.strftime("%Y-%m-%d %H:%M:%S")
            duration = (end_time - start_time).total_seconds()
            
            if result.returncode == 0:
                self.logger.info(f"✅ {algorithm.upper()} CPA实验成功完成，耗时: {duration:.2f}秒")
                success = True
                error_message = None
            else:
                self.logger.error(f"❌ {algorithm.upper()} CPA实验失败，返回码: {result.returncode}")
                if result.stderr:
                    self.logger.error(f"错误输出: {result.stderr}")
                success = False
                error_message = result.stderr or f"Process failed with return code {result.returncode}"
            
            return CPAExperimentResult(
                algorithm=algorithm,
                experiment_name=experiment_name,
                config_file=str(config_path),
                start_time=start_time_str,
                end_time=end_time_str,
                duration=duration,
                success=success,
                error_message=error_message
            )
            
        except subprocess.TimeoutExpired:
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            error_msg = f"实验超时 (>{duration:.0f}秒)"
            self.logger.error(f"❌ {algorithm.upper()} {error_msg}")
            
            return CPAExperimentResult(
                algorithm=algorithm,
                experiment_name=experiment_name,
                config_file=str(config_path),
                start_time=start_time_str,
                end_time=end_time.strftime("%Y-%m-%d %H:%M:%S"),
                duration=duration,
                success=False,
                error_message=error_msg
            )
            
        except Exception as e:
            end_time = datetime.now()
            duration = (end_time - start_time).total_seconds()
            error_msg = f"执行异常: {e}"
            self.logger.error(f"❌ {algorithm.upper()} {error_msg}")
            
            return CPAExperimentResult(
                algorithm=algorithm,
                experiment_name=experiment_name,
                config_file=str(config_path),
                start_time=start_time_str,
                end_time=end_time.strftime("%Y-%m-%d %H:%M:%S"),
                duration=duration,
                success=False,
                error_message=error_msg
            )
    
    def run_batch_experiments(self, algorithms: List[str]) -> List[CPAExperimentResult]:
        """批量运行CPA实验"""
        self.logger.info(f"🎯 开始批量运行CPA实验，算法: {', '.join(algorithms)}")
        
        results = []
        total_start_time = datetime.now()
        
        for algorithm in algorithms:
            self.logger.info(f"✅ {algorithm.upper()} 完成")
            result = self.run_single_experiment(algorithm)
            results.append(result)
            
            if not result.success:
                self.logger.error(f"❌ {algorithm.upper()} 失败: {result.error_message}")
        
        total_end_time = datetime.now()
        total_duration = (total_end_time - total_start_time).total_seconds()
        
        # 保存结果
        self._save_batch_results(results, total_duration)
        
        # 打印总结
        self._print_summary(results, total_duration)
        
        return results
    
    def _save_batch_results(self, results: List[CPAExperimentResult], total_duration: float):
        """保存批量实验结果"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"cpa_batch_experiment_results_{timestamp}.json"
        filepath = self.base_dir / filename
        
        batch_result = {
            'experiment_type': 'CPA Batch Experiments',
            'timestamp': datetime.now().isoformat(),
            'total_duration': total_duration,
            'total_experiments': len(results),
            'successful_experiments': sum(1 for r in results if r.success),
            'failed_experiments': sum(1 for r in results if not r.success),
            'results': [asdict(result) for result in results]
        }
        
        with open(filepath, 'w', encoding='utf-8') as f:
            json.dump(batch_result, f, indent=2, ensure_ascii=False)
        
        self.logger.info(f"💾 CPA实验结果保存到: {filepath}")
    
    def _print_summary(self, results: List[CPAExperimentResult], total_duration: float):
        """打印实验总结"""
        successful = [r for r in results if r.success]
        failed = [r for r in results if not r.success]
        
        print("\n" + "="*80)
        print("🎯 多算法CPA攻击实验批量运行总结")
        print("="*80)
        print()
        print(f"📊 实验统计:")
        print(f"   - 总实验数: {len(results)}")
        print(f"   - 成功实验: {len(successful)}")
        print(f"   - 失败实验: {len(failed)}")
        print(f"   - 成功率: {len(successful)/len(results)*100:.1f}%")
        print()
        print(f"⏱️ 时间统计:")
        print(f"   - 实验总耗时: {sum(r.duration for r in results):.2f}秒")
        print(f"   - 整体耗时: {total_duration:.2f}秒")
        print()
        
        if successful:
            print(f"✅ 成功的算法: {', '.join(r.algorithm for r in successful)}")
        
        if failed:
            print(f"❌ 失败的算法: {', '.join(r.algorithm for r in failed)}")
        
        print("\n" + "="*80)
        
        if failed:
            print(f"\n⚠️ 有 {len(failed)} 个CPA实验失败")
        else:
            print("\n🎉 所有CPA实验成功完成!")

def main():
    """主函数"""
    parser = argparse.ArgumentParser(description='多算法CPA攻击实验批量运行')
    parser.add_argument(
        '--algorithms',
        nargs='+',
        choices=['aes', 'rsa', 'ecc', 'sm4', 'sm2', 'dilithium'],
        default=['aes', 'sm4', 'rsa'],
        help='要运行的算法列表'
    )
    parser.add_argument(
        '--verbose',
        action='store_true',
        help='启用详细日志'
    )
    
    args = parser.parse_args()
    
    try:
        runner = CPAExperimentRunner(verbose=args.verbose)
        results = runner.run_batch_experiments(args.algorithms)
        
        # 返回适当的退出码
        failed_count = sum(1 for r in results if not r.success)
        return 1 if failed_count > 0 else 0
        
    except KeyboardInterrupt:
        print("\n⚠️ 用户中断实验")
        return 130
    except Exception as e:
        print(f"\n❌ 实验运行失败: {e}")
        return 1

if __name__ == "__main__":
    exit(main())
