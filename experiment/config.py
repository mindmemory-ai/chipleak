#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
侧信道攻击数据采集配置文件
用户可以自定义各种采集参数
"""

import json
import os
from dataclasses import asdict, dataclass, fields
from typing import Optional, Dict, Any

@dataclass
class SideChannelConfig:
    """侧信道攻击数据采集配置"""
    
    # 采集参数
    num_traces: int = 1000  # 采集轨迹数量
    plaintext_length: int = 16  # 明文长度（字节）
    key_length: int = 16  # 密钥长度（字节）
    
    # 轨迹类型配置
    trace_type: str = "power_traces"  # 轨迹类型: "power_traces" 或 "time_traces"
    enable_timing_collection: bool = False  # 是否启用时序轨迹采集
    
    # 功耗仿真参数
    power_trace_length: int = 1000  # 功耗轨迹长度（采样点数）
    algorithm: str = "aes"  # 加密算法类型
    
    # 时序轨迹参数
    timing_precision: int = 9  # 时序精度（纳秒级别，9表示纳秒）
    timing_sample_points: int = 1000  # 时序采样点数量
    enable_operation_timing: bool = True  # 是否启用操作时序测量
    
    # 加密相关配置
    encryption_timeout: float = 0.1  # 加密超时时间（秒）
    trace_interval: float = 0.01  # 轨迹采集间隔（秒）
    
    # 输出配置
    output_dir: str = "power_traces"  # 输出目录
    filename_prefix: str = "power_traces"  # 文件名前缀
    
    # 时序轨迹输出配置
    timing_output_dir: str = "time_traces"  # 时序轨迹输出目录
    timing_filename_prefix: str = "time_traces"  # 时序轨迹文件名前缀
    
    # 日志配置
    log_level: str = "INFO"  # 日志级别
    log_file: str = "side_channel_collector.log"  # 日志文件
    
    # 高级配置
    enable_power_simulation: bool = True  # 是否启用功耗仿真
    
    # Mean Trace 配置
    enable_mean_trace: bool = False  # 是否启用平均轨迹模式
    mean_trace_group_size: int = 5  # 每组平均的轨迹数量
    
    # 噪声配置
    enable_noise_addition: bool = False  # 是否启用realistic噪声添加 (基于realistic_power_model)
    enable_base_noise: bool = False  # 是否启用基础噪声 (对应功耗仿真的enable_noise参数)
    chip_info: Optional[Dict[str, Any]] = None  # 芯片信息字典，用于噪声模型
    
    def validate(self) -> bool:
        """验证配置参数"""
        errors = []
        
        # 检查参数范围
        if self.num_traces <= 0:
            errors.append("轨迹数量必须大于0")
        
        if self.plaintext_length <= 0:
            errors.append("明文长度必须大于0")
        
        if self.key_length <= 0:
            errors.append("密钥长度必须大于0")
        
        if self.power_trace_length <= 0:
            errors.append("功耗轨迹长度必须大于0")
        
        if self.encryption_timeout <= 0:
            errors.append("加密超时时间必须大于0")
        
        # 检查轨迹类型
        valid_trace_types = ["power_traces", "time_traces"]
        if self.trace_type not in valid_trace_types:
            errors.append(f"轨迹类型必须是 {valid_trace_types} 之一")
        
        # 检查时序参数
        if self.enable_timing_collection:
            if self.timing_precision < 0 or self.timing_precision > 9:
                errors.append("时序精度必须在0-9之间")
            
            if self.timing_sample_points <= 0:
                errors.append("时序采样点数量必须大于0")
        
        # 检查Mean Trace配置
        if self.enable_mean_trace:
            if self.mean_trace_group_size <= 0:
                errors.append("平均轨迹组大小必须大于0")
            elif self.mean_trace_group_size > self.num_traces:
                errors.append("平均轨迹组大小不能大于总轨迹数量")
        
        # 检查噪声配置
        if self.enable_noise_addition:
            if self.chip_info is None:
                errors.append("启用噪声添加时，必须提供芯片信息 (chip_info)")
            elif not isinstance(self.chip_info, dict):
                errors.append("芯片信息 (chip_info) 必须是字典类型")
        
        if errors:
            for error in errors:
                print(f"配置错误: {error}")
            return False
        
        return True
    
    def create_output_dir(self) -> bool:
        """创建输出目录"""
        try:
            # 创建功耗轨迹输出目录
            if not os.path.exists(self.output_dir):
                os.makedirs(self.output_dir, exist_ok=True)
                print(f"创建功耗轨迹输出目录: {self.output_dir}")
            
            # 如果启用时序采集，创建时序轨迹输出目录
            if self.enable_timing_collection and not os.path.exists(self.timing_output_dir):
                os.makedirs(self.timing_output_dir, exist_ok=True)
                print(f"创建时序轨迹输出目录: {self.timing_output_dir}")
            
            return True
        except Exception as e:
            print(f"创建输出目录失败: {e}")
            return False
    
    def get_output_path(self, filename: str) -> str:
        """获取功耗轨迹输出文件完整路径"""
        return os.path.join(self.output_dir, filename)
    
    def get_timing_output_path(self, filename: str) -> str:
        """获取时序轨迹输出文件完整路径"""
        return os.path.join(self.timing_output_dir, filename)

# 预定义配置模板
def get_default_config() -> SideChannelConfig:
    """获取默认配置"""
    return SideChannelConfig()

def get_high_precision_config() -> SideChannelConfig:
    """获取高精度配置（更多轨迹，更长轨迹长度）"""
    config = SideChannelConfig()
    config.num_traces = 5000
    config.power_trace_length = 2000  # 更长的轨迹
    return config

def get_fast_config() -> SideChannelConfig:
    """获取快速配置（较少轨迹，较短轨迹长度）"""
    config = SideChannelConfig()
    config.num_traces = 100
    config.power_trace_length = 500  # 较短的轨迹
    config.trace_interval = 0.005    # 5ms轨迹间隔
    return config

def get_debug_config() -> SideChannelConfig:
    """获取调试配置（少量轨迹，详细日志）"""
    config = SideChannelConfig()
    config.num_traces = 10
    config.log_level = "DEBUG"
    config.enable_power_simulation = True
    return config

def get_timing_config() -> SideChannelConfig:
    """获取时序轨迹配置"""
    config = SideChannelConfig()
    config.trace_type = "time_traces"
    config.enable_timing_collection = True
    config.enable_operation_timing = True
    config.timing_precision = 9  # 纳秒精度
    config.timing_sample_points = 1000
    # 时序轨迹使用专用的输出配置
    config.timing_output_dir = "time_traces"
    config.timing_filename_prefix = "time_traces"
    return config

def get_mean_trace_config(group_size: int = 5, num_traces: int = 1000) -> SideChannelConfig:
    """
    获取平均轨迹配置
    
    Args:
        group_size: 每组平均的轨迹数量
        num_traces: 总轨迹数量
    """
    config = SideChannelConfig()
    config.enable_mean_trace = True
    config.mean_trace_group_size = group_size
    config.num_traces = num_traces
    
    # 确保轨迹数量能被组大小整除
    if num_traces % group_size != 0:
        adjusted_traces = (num_traces // group_size) * group_size
        if adjusted_traces == 0:
            print(f"警告: 轨迹数量 {num_traces} 小于组大小 {group_size}")
            print(f"调整组大小为 {num_traces}，禁用Mean Trace功能")
            config.mean_trace_group_size = num_traces
            config.enable_mean_trace = False
        else:
            print(f"警告: 轨迹数量 {num_traces} 不能被组大小 {group_size} 整除")
            print(f"自动调整为 {adjusted_traces} 条轨迹")
            config.num_traces = adjusted_traces
    
    return config

def get_noisy_power_config(chip_info: Optional[Dict[str, Any]] = None) -> SideChannelConfig:
    """
    获取带噪声的功耗轨迹配置
    
    Args:
        chip_info: 芯片信息字典，如果为None则使用默认STM32配置
    """
    config = SideChannelConfig()
    config.trace_type = "power_traces"
    config.enable_noise_addition = True
    config.num_traces = 1000
    
    # 如果没有提供芯片信息，使用默认的STM32配置
    if chip_info is None:
        config.chip_info = {
            'chip_type': 'stm32',
            'process_node': '40nm',
            'clock_frequency': 84000000,
            'voltage': 3.3,
            'temperature': 25.0,
            'base_power_mw': 50.0,
            'processing_delay': 0.001,
            'pipeline_stages': 3,
            'cache_size_kb': 64,
            'protection_features': {
                'masking_enabled': False,
                'randomization_enabled': False,
                'clock_gating_enabled': True,
                'power_gating_enabled': False,
            }
        }
    else:
        config.chip_info = chip_info
    
    return config

# 配置管理函数
def load_config_from_file(config_file: str) -> Optional[SideChannelConfig]:
    """从 JSON 文件加载配置。"""
    try:
        with open(config_file, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        known = {item.name for item in fields(SideChannelConfig)}
        return SideChannelConfig(**{key: value for key, value in data.items() if key in known})
    except Exception as e:
        print(f"加载配置文件失败: {e}")
        return None

def save_config_to_file(config: SideChannelConfig, config_file: str) -> bool:
    """把配置写成 JSON。"""
    try:
        with open(config_file, "w", encoding="utf-8") as handle:
            json.dump(asdict(config), handle, indent=2, ensure_ascii=False)
        return True
    except Exception as e:
        print(f"保存配置文件失败: {e}")
        return False

def get_config(config_name: str = "default") -> SideChannelConfig:
    """获取指定配置"""
    config_map = {
        "default": get_default_config,
        "fast": get_fast_config,
        "high_precision": get_high_precision_config,
        "debug": get_debug_config,
        "timing": get_timing_config,
        "mean_trace": get_mean_trace_config,
        "noisy_power": get_noisy_power_config
    }
    
    if config_name in config_map:
        return config_map[config_name]()
    else:
        print(f"未知配置名称: {config_name}，使用默认配置")
        return get_default_config()

def print_config(config: SideChannelConfig):
    """打印配置信息"""
    print("=== 侧信道攻击数据采集配置 ===")
    print(f"轨迹数量: {config.num_traces}")
    print(f"明文长度: {config.plaintext_length} 字节")
    print(f"密钥长度: {config.key_length} 字节")
    print(f"轨迹类型: {config.trace_type}")
    print(f"启用时序采集: {config.enable_timing_collection}")
    
    if config.enable_timing_collection:
        print(f"时序精度: {config.timing_precision} (纳秒级)")
        print(f"时序采样点: {config.timing_sample_points}")
        print(f"启用操作时序: {config.enable_operation_timing}")
    
    print(f"轨迹间隔: {config.trace_interval} 秒")
    print(f"加密超时: {config.encryption_timeout} 秒")
    
    if config.trace_type == "power_traces":
        print(f"功耗轨迹输出目录: {config.output_dir}")
        print(f"功耗轨迹文件前缀: {config.filename_prefix}")
    elif config.trace_type == "time_traces":
        print(f"时序轨迹输出目录: {config.timing_output_dir}")
        print(f"时序轨迹文件前缀: {config.timing_filename_prefix}")
    
    # 显示Mean Trace配置
    print(f"启用平均轨迹: {config.enable_mean_trace}")
    if config.enable_mean_trace:
        print(f"平均轨迹组大小: {config.mean_trace_group_size}")
        expected_output_traces = config.num_traces // config.mean_trace_group_size
        print(f"预期输出轨迹数: {expected_output_traces} (原始: {config.num_traces})")
    
    # 显示噪声配置（仅对功耗轨迹有效）
    if config.trace_type == "power_traces":
        print(f"启用噪声添加: {config.enable_noise_addition}")
        if config.enable_noise_addition and config.chip_info:
            print(f"芯片类型: {config.chip_info.get('chip_type', 'N/A')}")
            print(f"工艺节点: {config.chip_info.get('process_node', 'N/A')}")
            print(f"基础功耗: {config.chip_info.get('base_power_mw', 'N/A')} mW")
    
    print("=" * 40)

if __name__ == "__main__":
    # 测试配置
    print("测试默认配置:")
    default_config = get_default_config()
    print_config(default_config)
    
    print("\n测试高精度配置:")
    high_precision_config = get_high_precision_config()
    print_config(high_precision_config)
    
    print("\n测试快速配置:")
    fast_config = get_fast_config()
    print_config(fast_config)
    
    print("\n测试调试配置:")
    debug_config = get_debug_config()
    print_config(debug_config)
    
    print("\n测试时序轨迹配置:")
    timing_config = get_timing_config()
    print_config(timing_config)
    
    print("\n测试带噪声功耗轨迹配置:")
    noisy_power_config = get_noisy_power_config()
    print_config(noisy_power_config)
    
    # 验证配置
    print("\n验证配置:")
    if default_config.validate():
        print("默认配置验证通过")
    else:
        print("默认配置验证失败")
    
    if timing_config.validate():
        print("时序配置验证通过")
    else:
        print("时序配置验证失败")
    
    if noisy_power_config.validate():
        print("噪声功耗配置验证通过")
    else:
        print("噪声功耗配置验证失败")
