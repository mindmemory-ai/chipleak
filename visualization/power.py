#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SCAR Visualization Module
专用绘图模块，用于可视化功耗信息、统计数据和攻击分析结果
"""

import numpy as np
import matplotlib.pyplot as plt
import matplotlib.patches as patches
from matplotlib.colors import LinearSegmentedColormap
from typing import Dict, List, Any, Optional, Tuple, Union
from dataclasses import dataclass
from enum import Enum

# 设置绘图样式
try:
    plt.style.use('seaborn-v0_8')
except OSError:
    # 如果seaborn样式不可用，使用默认样式
    plt.style.use('default')


class PlotTheme(Enum):
    """绘图主题枚举"""
    LIGHT = "light"
    DARK = "dark"
    SCIENTIFIC = "scientific"
    PRESENTATION = "presentation"


@dataclass
class PlotConfig:
    """绘图配置"""
    theme: PlotTheme = PlotTheme.LIGHT
    figure_size: Tuple[int, int] = (12, 8)
    dpi: int = 100
    font_size: int = 12
    title_size: int = 14
    label_size: int = 10
    colormap: str = "viridis"
    save_format: str = "png"
    save_dpi: int = 300


class PowerVisualization:
    """Power Consumption Visualization"""
    
    def __init__(self, config: Optional[PlotConfig] = None):
        self.config = config or PlotConfig()
        self._setup_style()
    
    def _setup_style(self):
        """设置绘图样式"""
        plt.rcParams.update({
            'figure.figsize': self.config.figure_size,
            'figure.dpi': self.config.dpi,
            'font.size': self.config.font_size,
            'axes.titlesize': self.config.title_size,
            'axes.labelsize': self.config.label_size,
            'xtick.labelsize': self.config.label_size,
            'ytick.labelsize': self.config.label_size,
            'legend.fontsize': self.config.label_size
        })
    
    def plot_power_traces(self, traces: np.ndarray, 
                         timestamps: Optional[np.ndarray] = None,
                         highlight_traces: Optional[List[int]] = None,
                         title: str = "Power Consumption Traces",
                         save_path: Optional[str] = None) -> plt.Figure:
        """Plot power consumption traces"""
        
        fig, ax = plt.subplots(figsize=self.config.figure_size)
        
        if timestamps is None:
            timestamps = np.arange(traces.shape[1])
        
        # Plot all traces with transparency
        for i, trace in enumerate(traces):
            alpha = 0.7 if highlight_traces and i in highlight_traces else 0.1
            color = 'red' if highlight_traces and i in highlight_traces else 'blue'
            ax.plot(timestamps, trace, alpha=alpha, color=color, linewidth=1)
        
        # Plot mean trace
        mean_trace = np.mean(traces, axis=0)
        ax.plot(timestamps, mean_trace, 'black', linewidth=2, label='Mean Trace')
        
        ax.set_xlabel('Time (samples)')
        ax.set_ylabel('Power Consumption')
        ax.set_title(title)
        ax.legend()
        ax.grid(True, alpha=0.3)
        
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi, 
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig
    
    def plot_power_heatmap(self, traces: np.ndarray,
                          title: str = "Power Consumption Heatmap",
                          save_path: Optional[str] = None) -> plt.Figure:
        """Plot power consumption heatmap"""
        
        fig, ax = plt.subplots(figsize=self.config.figure_size)
        
        im = ax.imshow(traces, aspect='auto', cmap=self.config.colormap, 
                      interpolation='nearest')
        
        ax.set_xlabel('Time (samples)')
        ax.set_ylabel('Trace Index')
        ax.set_title(title)
        
        # Add colorbar
        cbar = plt.colorbar(im, ax=ax)
        cbar.set_label('Power Consumption')
        
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig
    
    def plot_power_statistics(self, traces: np.ndarray,
                             title: str = "Power Consumption Statistics",
                             save_path: Optional[str] = None) -> plt.Figure:
        """Plot power consumption statistics"""
        
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=self.config.figure_size)
        
        # Mean and std over time
        mean_trace = np.mean(traces, axis=0)
        std_trace = np.std(traces, axis=0)
        
        ax1.plot(mean_trace, 'b-', label='Mean')
        ax1.fill_between(range(len(mean_trace)), 
                        mean_trace - std_trace, 
                        mean_trace + std_trace, 
                        alpha=0.3, label='±1 Std')
        ax1.set_title('Mean ± Standard Deviation')
        ax1.set_xlabel('Time (samples)')
        ax1.set_ylabel('Power')
        ax1.legend()
        ax1.grid(True, alpha=0.3)
        
        # Power distribution histogram
        ax2.hist(traces.flatten(), bins=50, alpha=0.7, density=True)
        ax2.set_title('Power Distribution')
        ax2.set_xlabel('Power Level')
        ax2.set_ylabel('Density')
        ax2.grid(True, alpha=0.3)
        
        # Variance over time
        variance_trace = np.var(traces, axis=0)
        ax3.plot(variance_trace, 'g-')
        ax3.set_title('Variance Over Time')
        ax3.set_xlabel('Time (samples)')
        ax3.set_ylabel('Variance')
        ax3.grid(True, alpha=0.3)
        
        # SNR estimation
        snr = mean_trace / (std_trace + 1e-10)
        ax4.plot(snr, 'r-')
        ax4.set_title('Signal-to-Noise Ratio')
        ax4.set_xlabel('Time (samples)')
        ax4.set_ylabel('SNR')
        ax4.grid(True, alpha=0.3)
        
        plt.suptitle(title, fontsize=self.config.title_size)
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig


class AttackVisualization:
    """Side-Channel Attack Result Visualization"""
    
    def __init__(self, config: Optional[PlotConfig] = None):
        self.config = config or PlotConfig()
        self._setup_style()
    
    def _setup_style(self):
        """设置绘图样式"""
        plt.rcParams.update({
            'figure.figsize': self.config.figure_size,
            'figure.dpi': self.config.dpi,
            'font.size': self.config.font_size,
            'axes.titlesize': self.config.title_size,
            'axes.labelsize': self.config.label_size
        })
    
    def plot_cpa_results(self, correlations: np.ndarray, 
                        best_hypothesis: int,
                        title: str = "CPA Attack Results",
                        save_path: Optional[str] = None) -> plt.Figure:
        """Plot CPA attack results"""
        
        fig, (ax1, ax2) = plt.subplots(2, 1, figsize=self.config.figure_size)
        
        # Correlation heatmap
        im1 = ax1.imshow(np.abs(correlations), aspect='auto', cmap='hot', 
                        interpolation='nearest')
        ax1.set_title('Correlation Heatmap')
        ax1.set_xlabel('Sample Points')
        ax1.set_ylabel('Key Hypothesis')
        plt.colorbar(im1, ax=ax1, label='|Correlation|')
        
        # Best hypothesis correlation trace
        ax2.plot(np.abs(correlations[best_hypothesis, :]), 'b-', linewidth=2)
        ax2.set_title(f'Best Hypothesis (0x{best_hypothesis:02x}) Correlation')
        ax2.set_xlabel('Sample Points')
        ax2.set_ylabel('|Correlation|')
        ax2.grid(True, alpha=0.3)
        
        # Mark maximum correlation point
        max_point = np.argmax(np.abs(correlations[best_hypothesis, :]))
        max_corr = np.abs(correlations[best_hypothesis, max_point])
        ax2.plot(max_point, max_corr, 'ro', markersize=8, 
                label=f'Max: {max_corr:.4f}')
        ax2.legend()
        
        plt.suptitle(title, fontsize=self.config.title_size)
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig
    
    def plot_dpa_results(self, differential_traces: np.ndarray,
                        t_statistics: np.ndarray,
                        best_hypothesis: int,
                        title: str = "DPA Attack Results",
                        save_path: Optional[str] = None) -> plt.Figure:
        """Plot DPA attack results"""
        
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=self.config.figure_size)
        
        # Differential traces heatmap
        im1 = ax1.imshow(np.abs(differential_traces), aspect='auto', cmap='hot')
        ax1.set_title('Differential Traces')
        ax1.set_xlabel('Sample Points')
        ax1.set_ylabel('Key Hypothesis')
        plt.colorbar(im1, ax=ax1, label='|Differential|')
        
        # T-statistics heatmap
        im2 = ax2.imshow(np.abs(t_statistics), aspect='auto', cmap='viridis')
        ax2.set_title('T-Statistics')
        ax2.set_xlabel('Sample Points')
        ax2.set_ylabel('Key Hypothesis')
        plt.colorbar(im2, ax=ax2, label='|T-Statistic|')
        
        # Best hypothesis differential trace
        ax3.plot(differential_traces[best_hypothesis, :], 'b-', linewidth=2)
        ax3.set_title(f'Best Hypothesis (0x{best_hypothesis:02x}) Differential')
        ax3.set_xlabel('Sample Points')
        ax3.set_ylabel('Differential')
        ax3.grid(True, alpha=0.3)
        
        # Hypothesis ranking
        max_diffs = np.max(np.abs(differential_traces), axis=1)
        ax4.bar(range(len(max_diffs)), max_diffs, alpha=0.7)
        ax4.bar(best_hypothesis, max_diffs[best_hypothesis], color='red', alpha=0.8)
        ax4.set_title('Maximum Differential per Hypothesis')
        ax4.set_xlabel('Key Hypothesis')
        ax4.set_ylabel('Max |Differential|')
        ax4.grid(True, alpha=0.3)
        
        plt.suptitle(title, fontsize=self.config.title_size)
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig
    
    def plot_attack_comparison(self, results: Dict[str, Any],
                              title: str = "Attack Method Comparison",
                              save_path: Optional[str] = None) -> plt.Figure:
        """Plot comparison of different attack methods"""
        
        fig, ((ax1, ax2), (ax3, ax4)) = plt.subplots(2, 2, figsize=self.config.figure_size)
        
        attack_names = list(results.keys())
        confidences = [results[name].confidence for name in attack_names]
        execution_times = [results[name].execution_time for name in attack_names]
        success_flags = [results[name].success for name in attack_names]
        
        # Confidence comparison
        colors = ['green' if success else 'red' for success in success_flags]
        bars1 = ax1.bar(attack_names, confidences, color=colors, alpha=0.7)
        ax1.set_title('Attack Confidence Comparison')
        ax1.set_ylabel('Confidence')
        ax1.set_ylim(0, 1)
        ax1.grid(True, alpha=0.3)
        
        # Add confidence values on bars
        for bar, conf in zip(bars1, confidences):
            height = bar.get_height()
            ax1.text(bar.get_x() + bar.get_width()/2., height + 0.01,
                    f'{conf:.3f}', ha='center', va='bottom')
        
        # Execution time comparison
        ax2.bar(attack_names, execution_times, alpha=0.7, color='skyblue')
        ax2.set_title('Execution Time Comparison')
        ax2.set_ylabel('Time (seconds)')
        ax2.grid(True, alpha=0.3)
        
        # Success rate pie chart
        success_count = sum(success_flags)
        failure_count = len(success_flags) - success_count
        ax3.pie([success_count, failure_count], 
               labels=['Success', 'Failed'],
               colors=['green', 'red'],
               autopct='%1.1f%%',
               startangle=90)
        ax3.set_title('Overall Success Rate')
        
        # Radar chart for multi-dimensional comparison
        angles = np.linspace(0, 2 * np.pi, len(attack_names), endpoint=False)
        angles = np.concatenate((angles, [angles[0]]))
        
        confidences_norm = np.array(confidences) / max(confidences) if max(confidences) > 0 else np.array(confidences)
        confidences_norm = np.concatenate((confidences_norm, [confidences_norm[0]]))
        
        ax4.plot(angles, confidences_norm, 'o-', linewidth=2, label='Confidence')
        ax4.fill(angles, confidences_norm, alpha=0.25)
        ax4.set_xticks(angles[:-1])
        ax4.set_xticklabels(attack_names)
        ax4.set_ylim(0, 1)
        ax4.set_title('Attack Performance Radar')
        ax4.grid(True)
        
        plt.suptitle(title, fontsize=self.config.title_size)
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig


class PreprocessingVisualization:
    """Trace Preprocessing Comparison Visualization"""
    
    def __init__(self, config: Optional[PlotConfig] = None):
        self.config = config or PlotConfig()
        self._setup_style()
    
    def _setup_style(self):
        """设置绘图样式"""
        plt.rcParams.update({
            'figure.figsize': self.config.figure_size,
            'figure.dpi': self.config.dpi,
            'font.size': self.config.font_size
        })
    
    def plot_preprocessing_comparison(self, original_traces: np.ndarray,
                                     preprocessed_traces: np.ndarray,
                                     title: str = "Trace Preprocessing Comparison",
                                     save_path: Optional[str] = None) -> plt.Figure:
        """Plot comparison between original and preprocessed traces"""
        
        fig = plt.figure(figsize=(16, 12))
        gs = fig.add_gridspec(3, 2, hspace=0.3, wspace=0.3)
        
        # 确保轨迹数量匹配（处理异常值移除的情况）
        n_orig = original_traces.shape[0]
        n_proc = preprocessed_traces.shape[0]
        display_count = min(n_orig, n_proc, 50)  # 最多显示50条
        
        # 子图1: 原始轨迹
        ax1 = fig.add_subplot(gs[0, 0])
        for i in range(display_count):
            ax1.plot(original_traces[i], alpha=0.3, linewidth=0.5, color='blue')
        ax1.plot(np.mean(original_traces[:display_count], axis=0), 
                'red', linewidth=2, label='Mean')
        ax1.set_title('Original Traces', fontsize=12, fontweight='bold')
        ax1.set_xlabel('Time (samples)')
        ax1.set_ylabel('Power')
        ax1.legend()
        ax1.grid(True, alpha=0.3)
        
        # 子图2: 预处理后轨迹
        ax2 = fig.add_subplot(gs[0, 1])
        for i in range(min(display_count, len(preprocessed_traces))):
            ax2.plot(preprocessed_traces[i], alpha=0.3, linewidth=0.5, color='green')
        ax2.plot(np.mean(preprocessed_traces[:display_count], axis=0), 
                'red', linewidth=2, label='Mean')
        ax2.set_title('Preprocessed Traces', fontsize=12, fontweight='bold')
        ax2.set_xlabel('Time (samples)')
        ax2.set_ylabel('Power')
        ax2.legend()
        ax2.grid(True, alpha=0.3)
        
        # 子图3: 均值对比
        ax3 = fig.add_subplot(gs[1, 0])
        orig_mean = np.mean(original_traces[:display_count], axis=0)
        proc_mean = np.mean(preprocessed_traces[:display_count], axis=0)
        ax3.plot(orig_mean, 'b-', alpha=0.7, linewidth=1.5, label='Original Mean')
        ax3.plot(proc_mean, 'g-', alpha=0.7, linewidth=1.5, label='Preprocessed Mean')
        ax3.set_title('Mean Trace Comparison', fontsize=12, fontweight='bold')
        ax3.set_xlabel('Time (samples)')
        ax3.set_ylabel('Power')
        ax3.legend()
        ax3.grid(True, alpha=0.3)
        
        # 子图4: 标准差对比
        ax4 = fig.add_subplot(gs[1, 1])
        orig_std = np.std(original_traces[:display_count], axis=0)
        proc_std = np.std(preprocessed_traces[:display_count], axis=0)
        ax4.plot(orig_std, 'b-', alpha=0.7, linewidth=1.5, label='Original Std')
        ax4.plot(proc_std, 'g-', alpha=0.7, linewidth=1.5, label='Preprocessed Std')
        ax4.set_title('Standard Deviation Comparison', fontsize=12, fontweight='bold')
        ax4.set_xlabel('Time (samples)')
        ax4.set_ylabel('Std Dev')
        ax4.legend()
        ax4.grid(True, alpha=0.3)
        
        # 子图5: SNR对比
        ax5 = fig.add_subplot(gs[2, 0])
        orig_snr = orig_mean / (orig_std + 1e-10)
        proc_snr = proc_mean / (proc_std + 1e-10)
        ax5.plot(orig_snr, 'b-', alpha=0.7, linewidth=1.5, label='Original SNR')
        ax5.plot(proc_snr, 'g-', alpha=0.7, linewidth=1.5, label='Preprocessed SNR')
        ax5.set_title('Signal-to-Noise Ratio Comparison', fontsize=12, fontweight='bold')
        ax5.set_xlabel('Time (samples)')
        ax5.set_ylabel('SNR')
        ax5.legend()
        ax5.grid(True, alpha=0.3)
        
        # 子图6: 统计指标对比
        ax6 = fig.add_subplot(gs[2, 1])
        metrics = ['Mean\nPower', 'Std Dev', 'SNR\n(avg)', 'Peak-to-\nPeak']
        orig_metrics = [
            np.mean(orig_mean),
            np.mean(orig_std),
            np.mean(orig_snr[np.isfinite(orig_snr)]),
            np.ptp(orig_mean)
        ]
        proc_metrics = [
            np.mean(proc_mean),
            np.mean(proc_std),
            np.mean(proc_snr[np.isfinite(proc_snr)]),
            np.ptp(proc_mean)
        ]
        
        x = np.arange(len(metrics))
        width = 0.35
        ax6.bar(x - width/2, orig_metrics, width, label='Original', alpha=0.7, color='blue')
        ax6.bar(x + width/2, proc_metrics, width, label='Preprocessed', alpha=0.7, color='green')
        ax6.set_ylabel('Value')
        ax6.set_title('Statistical Metrics Comparison', fontsize=12, fontweight='bold')
        ax6.set_xticks(x)
        ax6.set_xticklabels(metrics, fontsize=9)
        ax6.legend()
        ax6.grid(True, alpha=0.3, axis='y')
        
        # 在每个柱子上标注数值
        for i, (om, pm) in enumerate(zip(orig_metrics, proc_metrics)):
            ax6.text(i - width/2, om, f'{om:.2f}', ha='center', va='bottom', fontsize=8)
            ax6.text(i + width/2, pm, f'{pm:.2f}', ha='center', va='bottom', fontsize=8)
        
        plt.suptitle(title, fontsize=14, fontweight='bold')
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig


class StatisticalVisualization:
    """Statistical Analysis Visualization"""
    
    def __init__(self, config: Optional[PlotConfig] = None):
        self.config = config or PlotConfig()
        self._setup_style()
    
    def _setup_style(self):
        """设置绘图样式"""
        plt.rcParams.update({
            'figure.figsize': self.config.figure_size,
            'figure.dpi': self.config.dpi,
            'font.size': self.config.font_size
        })
    
    def plot_hamming_weight_distribution(self, data: np.ndarray,
                                       title: str = "Hamming Weight Distribution",
                                       save_path: Optional[str] = None) -> plt.Figure:
        """Plot Hamming weight distribution"""
        
        fig, (ax1, ax2) = plt.subplots(1, 2, figsize=self.config.figure_size)
        
        # Calculate Hamming weights
        hamming_weights = np.array([bin(val).count('1') for val in data.flatten()])
        
        # Histogram
        ax1.hist(hamming_weights, bins=range(9), alpha=0.7, density=True, 
                edgecolor='black')
        ax1.set_title('Hamming Weight Histogram')
        ax1.set_xlabel('Hamming Weight')
        ax1.set_ylabel('Density')
        ax1.set_xticks(range(9))
        ax1.grid(True, alpha=0.3)
        
        # Box plot
        ax2.boxplot(hamming_weights)
        ax2.set_title('Hamming Weight Box Plot')
        ax2.set_ylabel('Hamming Weight')
        ax2.grid(True, alpha=0.3)
        
        plt.suptitle(title, fontsize=self.config.title_size)
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig
    
    def plot_correlation_matrix(self, data: np.ndarray,
                               labels: Optional[List[str]] = None,
                               title: str = "Correlation Matrix",
                               save_path: Optional[str] = None) -> plt.Figure:
        """Plot correlation matrix"""
        
        fig, ax = plt.subplots(figsize=self.config.figure_size)
        
        # Calculate correlation matrix
        corr_matrix = np.corrcoef(data)
        
        # Plot heatmap
        im = ax.imshow(corr_matrix, cmap='RdBu_r', vmin=-1, vmax=1)
        
        # Add colorbar
        cbar = plt.colorbar(im, ax=ax)
        cbar.set_label('Correlation Coefficient')
        
        # Set labels if provided
        if labels:
            ax.set_xticks(range(len(labels)))
            ax.set_yticks(range(len(labels)))
            ax.set_xticklabels(labels, rotation=45)
            ax.set_yticklabels(labels)
        
        ax.set_title(title)
        plt.tight_layout()
        
        if save_path:
            plt.savefig(save_path, dpi=self.config.save_dpi,
                       format=self.config.save_format, bbox_inches='tight')
        
        return fig


class ComprehensiveVisualizer:
    """Comprehensive Visualization Manager"""
    
    def __init__(self, config: Optional[PlotConfig] = None):
        self.config = config or PlotConfig()
        self.power_viz = PowerVisualization(config)
        self.attack_viz = AttackVisualization(config)
        self.stats_viz = StatisticalVisualization(config)
        self.preproc_viz = PreprocessingVisualization(config)
    
    def create_full_report(self, traces: np.ndarray,
                          attack_results: Dict[str, Any],
                          output_dir: str = "visualization_output") -> List[str]:
        """Create comprehensive visualization report"""
        
        import os
        os.makedirs(output_dir, exist_ok=True)
        
        saved_files = []
        
        # Power consumption visualizations
        power_files = [
            (self.power_viz.plot_power_traces, "power_traces.png"),
            (self.power_viz.plot_power_heatmap, "power_heatmap.png"),
            (self.power_viz.plot_power_statistics, "power_statistics.png")
        ]
        
        for plot_func, filename in power_files:
            filepath = os.path.join(output_dir, filename)
            plot_func(traces, save_path=filepath)
            saved_files.append(filepath)
            plt.close()
        
        # Attack result visualizations
        if attack_results:
            filepath = os.path.join(output_dir, "attack_comparison.png")
            self.attack_viz.plot_attack_comparison(attack_results, save_path=filepath)
            saved_files.append(filepath)
            plt.close()
        
        return saved_files
    
    def set_theme(self, theme: PlotTheme):
        """Set visualization theme"""
        self.config.theme = theme
        
        if theme == PlotTheme.DARK:
            plt.style.use('dark_background')
        elif theme == PlotTheme.SCIENTIFIC:
            try:
                plt.style.use('seaborn-v0_8-paper')
            except OSError:
                plt.style.use('default')
        elif theme == PlotTheme.PRESENTATION:
            try:
                plt.style.use('seaborn-v0_8-talk')
            except OSError:
                plt.style.use('default')
        else:
            try:
                plt.style.use('seaborn-v0_8')
            except OSError:
                plt.style.use('default')


# Convenience functions for quick plotting
def quick_plot_traces(traces: np.ndarray, title: str = "Power Traces", save_path: Optional[str] = None) -> plt.Figure:
    """Quick plot of power traces"""
    viz = PowerVisualization()
    return viz.plot_power_traces(traces, title=title, save_path=save_path)


def quick_plot_attack_results(results: Dict[str, Any], save_path: Optional[str] = None) -> plt.Figure:
    """Quick plot of attack results comparison"""
    viz = AttackVisualization()
    return viz.plot_attack_comparison(results, save_path=save_path)


def quick_plot_statistics(traces: np.ndarray, save_path: Optional[str] = None) -> plt.Figure:
    """Quick plot of power statistics"""
    viz = PowerVisualization()
    return viz.plot_power_statistics(traces, save_path=save_path)


# Export main classes and functions
__all__ = [
    'PlotConfig', 'PlotTheme',
    'PowerVisualization', 'AttackVisualization', 'StatisticalVisualization',
    'PreprocessingVisualization', 'ComprehensiveVisualizer',
    'quick_plot_traces', 'quick_plot_attack_results', 'quick_plot_statistics'
]
