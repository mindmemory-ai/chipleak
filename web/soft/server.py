#!/usr/bin/env python3
"""Side-channel bench: import NPZ traces, preprocess, visualize, and attack.

Waveform generation stays out of this bench. Power traces come from an uploaded
NPZ file. Preprocessing, plots, and attacks call the project libraries.
"""

import io
import json
import zipfile
import logging
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, unquote, urlparse

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from attacks.spa import SPAAttack
from attacks.algorithm_specific.aes.aes_models import AESLeakageModels
from attacks.algorithm_specific.sm4.sm4_models import SM4LeakageModels
from preprocessing.preprocessor import PreprocessingConfig, TracePreprocessor
from visualization.power import AttackVisualization, PlotConfig, PowerVisualization, PreprocessingVisualization

STATIC = Path(__file__).resolve().parent / "static"


def _is_inside(root, candidate) -> bool:
    try:
        Path(candidate).resolve().relative_to(Path(root).resolve())
    except ValueError:
        return False
    return True
HOST = "0.0.0.0"
PORT = 8765
MAX_UPLOAD = 80 * 1024 * 1024

logging.getLogger("TracePreprocessor").setLevel(logging.WARNING)
logging.getLogger("SCA").setLevel(logging.WARNING)

HW = np.array([bin(i).count("1") for i in range(256)], dtype=np.float64)
STEP_LABELS = {
    "baseline_correction": "基线校正",
    "alignment": "对齐",
    "filtering": "低通滤波",
    "denoising": "去噪",
    "normalization": "归一化",
    "outlier_removal": "离群轨迹",
    "resampling": "重采样",
    "fft_filtering": "频域滤波",
    "trace_pooling": "池化",
    "window_extraction": "时间窗",
    "pca": "PCA",
    "ica": "ICA",
    "poi": "兴趣点",
}
OPERATIONS = {
    "aes": {"sbox_output", "sbox_input", "first_round", "last_round"},
    "sm4": {"round_sbox"},
    "xor": {"xor"},
    "rsa": {"square_and_multiply"},
    "ecc": {"scalar_multiplication"},
    "sm2": {"scalar_multiplication"},
    "dilithium": {"polynomial"},
}
SCHEDULE_ALGORITHMS = {"rsa", "ecc", "sm2", "dilithium"}

_lock = threading.Lock()
_state = {
    "loaded": False,
    "rev": 0,
    "filename": "",
    "arrays": [],
    "raw_traces": None,
    "raw_plaintexts": None,
    "raw_ciphertexts": None,
    "raw_keys": None,
    "traces": None,
    "plaintexts": None,
    "ciphertexts": None,
    "keys": None,
    "fixed_key": None,
    "steps": [],
    "stats": {},
    "attack": None,
    "focus_corr": None,
    "focus_diff": None,
    "focus_t": None,
    "suggested_algorithm": None,
    "collected_op": None,
}


def _downsample(values, points=480):
    arr = np.asarray(values, dtype=np.float64).ravel()
    if arr.size == 0:
        return []
    if arr.size > points:
        idx = np.linspace(0, arr.size - 1, points).astype(int)
        arr = arr[idx]
    out = []
    for value in arr:
        number = float(value)
        out.append(0.0 if not np.isfinite(number) else round(number, 5))
    return out


def _as_uint8_matrix(arr, n_traces=None):
    arr = np.asarray(arr)
    if arr.dtype == object or arr.dtype.kind in ("S", "U", "O"):
        rows = []
        for item in arr:
            if isinstance(item, (bytes, bytearray)):
                rows.append(list(item))
            else:
                rows.append(np.asarray(item).astype(np.uint8).ravel().tolist())
        return np.array(rows, dtype=np.uint8)
    if arr.ndim == 1:
        # A 1-D buffer whose length is not the trace count is one message, not one byte per trace.
        if n_traces is not None and arr.size != n_traces:
            return arr.reshape(1, -1).astype(np.uint8)
        return arr.reshape(-1, 1).astype(np.uint8)
    if arr.ndim != 2:
        raise ValueError("无法识别明文或密文的形状")
    return arr.astype(np.uint8)


def _coerce_traces(arr):
    arr = np.asarray(arr)
    if arr.dtype == object:
        rows = [np.asarray(row, dtype=np.float64).ravel() for row in arr]
        if not rows:
            raise ValueError("轨迹是空的")
        width = max(len(row) for row in rows)
        out = np.zeros((len(rows), width), dtype=np.float64)
        for index, row in enumerate(rows):
            out[index, : len(row)] = row
        return out
    if arr.ndim == 1:
        return arr.reshape(1, -1).astype(np.float64)
    if arr.ndim != 2:
        raise ValueError("轨迹必须是二维数组")
    return np.asarray(arr, dtype=np.float64)


def _normalize_keys(keys, n_traces, field_name="key"):
    if keys is None:
        return None, None
    arr = np.asarray(keys)
    if arr.dtype == object or arr.dtype.kind in ("S", "U", "O"):
        arr = _as_uint8_matrix(arr)
    else:
        arr = arr.astype(np.uint8)
    if arr.ndim == 1:
        # `keys` with one entry per trace is a per-trace byte, including when that count is 16.
        # `key` is one fixed key and is repeated across traces.
        if field_name == "keys" and arr.size == n_traces:
            return arr.reshape(-1, 1), None
        fixed = arr.copy()
        return np.repeat(fixed.reshape(1, -1), n_traces, axis=0), fixed
    if arr.ndim != 2:
        raise ValueError("无法识别密钥数组的形状")
    if arr.shape[0] == 1:
        return np.repeat(arr, n_traces, axis=0), arr[0].copy()
    if arr.shape[0] != n_traces:
        raise ValueError("密钥行数与轨迹条数不一致")
    fixed = arr[0].copy() if np.all(arr == arr[0]) else None
    return arr, fixed


def _npz_text(data, name):
    if name not in data.files:
        return None
    value = np.asarray(data[name])
    if value.shape == ():
        item = value.item()
    elif value.size:
        item = value.reshape(-1)[0]
    else:
        return None
    if isinstance(item, bytes):
        item = item.decode("utf-8", "replace")
    text = str(item).strip().lower()
    return text or None


def _npz_op(data):
    if "op" not in data.files:
        return None
    values = np.asarray(data["op"]).reshape(-1)
    if values.size == 0 or not np.all(values == values[0]):
        return None
    return int(values[0])


def _pick_array(data, names):
    for name in names:
        if name in data.files:
            return data[name], name
    return None, None


def _empty_state():
    _state.update({
        "loaded": False,
        "filename": "",
        "arrays": [],
        "raw_traces": None,
        "raw_plaintexts": None,
        "raw_ciphertexts": None,
        "raw_keys": None,
        "traces": None,
        "plaintexts": None,
        "ciphertexts": None,
        "keys": None,
        "fixed_key": None,
        "steps": [],
        "stats": {},
        "attack": None,
        "focus_corr": None,
        "focus_diff": None,
        "focus_t": None,
        "suggested_algorithm": None,
        "collected_op": None,
    })


def _working():
    if not _state["loaded"] or _state["traces"] is None:
        raise RuntimeError("还没有轨迹。先导入 NPZ 文件。")
    return _state


def _require_rev(rev):
    if not _state["loaded"] or _state["rev"] != rev:
        raise RuntimeError("轨迹已经换过，这次计算作废。请再操作一次。")


def _preprocessor():
    return TracePreprocessor(PreprocessingConfig(
        enable_alignment=False,
        enable_filtering=False,
        enable_normalization=False,
        enable_denoising=False,
        enable_baseline_correction=False,
        enable_outlier_removal=False,
        enable_resampling=False,
        enable_pca=False,
        enable_ica=False,
        enable_fft_filtering=False,
        enable_trace_pooling=False,
        enable_window_extraction=False,
    ))


def _energy(traces):
    prep = _preprocessor()
    snr_db = float(prep._calculate_snr(traces))
    snr_curve = prep.compute_trace_snr_per_sample(traces)
    try:
        if traces.shape[1] >= 8:
            freqs, psd = prep.compute_power_spectrum(traces)
        else:
            freqs = np.zeros(0)
            psd = np.zeros(0)
    except Exception:
        freqs = np.zeros(0)
        psd = np.zeros(0)
    count = traces.shape[0]
    preview_idx = np.linspace(0, count - 1, min(3, count)).astype(int)
    mean = traces.mean(axis=0)
    std = traces.std(axis=0)
    return {
        "preview": [_downsample(traces[i]) for i in preview_idx],
        "mean": _downsample(mean),
        "std": _downsample(std),
        "snr": _downsample(snr_curve),
        "spectrum_freq": _downsample(freqs, 256),
        "spectrum_psd": _downsample(psd, 256),
        "snr_db": round(snr_db, 3) if np.isfinite(snr_db) else None,
    }


def _stats_public(stats):
    public = {"steps": [STEP_LABELS.get(step, step) for step in stats.get("preprocessing_steps", [])]}
    for key in ("snr_improvement", "original_snr", "processed_snr", "variance_reduction", "mean_shift"):
        if key in stats:
            number = float(stats[key])
            public[key] = round(number, 4) if np.isfinite(number) else None
    if "outliers_removed" in stats:
        public["outliers_removed"] = int(stats["outliers_removed"])
    if "poi_count" in stats:
        public["poi_count"] = int(stats["poi_count"])
    ratio = stats.get("pca_explained_variance")
    if ratio is not None:
        arr = np.asarray(ratio, dtype=float)
        if arr.size:
            public["pca_variance"] = round(float(np.nansum(arr)), 4)
    return public


def _public_view():
    if not _state["loaded"]:
        return {"loaded": False, "rev": _state["rev"]}
    traces = _state["traces"]
    plaintexts = _state["plaintexts"]
    fixed = _state["fixed_key"]
    view = {
        "loaded": True,
        "rev": _state["rev"],
        "filename": _state["filename"],
        "arrays": _state["arrays"],
        "trace_count": int(traces.shape[0]),
        "trace_length": int(traces.shape[1]),
        "plaintext_width": 0 if plaintexts is None else int(plaintexts.shape[1]),
        "has_plaintexts": plaintexts is not None,
        "has_ciphertexts": _state["ciphertexts"] is not None,
        "has_key": fixed is not None,
        "key_varying": _state["keys"] is not None and fixed is None,
        "key": None if fixed is None else bytes(fixed.tolist()).hex(),
        "steps": _stats_public(_state["stats"]).get("steps", []),
        "prep": _stats_public(_state["stats"]),
        "energy": _energy(traces),
        "attack": _state["attack"],
        "suggested_algorithm": _state.get("suggested_algorithm"),
        "collected_op": _state.get("collected_op"),
    }
    return view


MAX_UNCOMPRESSED = 512 * 1024 * 1024


def import_npz(raw, filename):
    if not raw:
        raise ValueError("没有收到文件")
    if len(raw) > MAX_UPLOAD:
        raise ValueError("文件超过 80MB")
    data = None
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as archive:
            if sum(info.file_size for info in archive.infolist()) > MAX_UNCOMPRESSED:
                raise ValueError("展开后的数据超过上限")
        data = np.load(io.BytesIO(raw), allow_pickle=False)
        traces, trace_name = _pick_array(data, ("traces", "power_traces", "cpu_usage"))
        if traces is None:
            raise ValueError("NPZ 里没有 traces、power_traces 或 cpu_usage")
        traces = np.nan_to_num(_coerce_traces(traces), nan=0.0, posinf=0.0, neginf=0.0)
        if traces.shape[0] < 1 or traces.shape[1] < 2:
            raise ValueError("至少需要 1 条轨迹，每条至少 2 个采样点")
        if traces.nbytes > 512 * 1024 * 1024:
            raise ValueError("展开后的轨迹超过 512MB")
        n_traces = int(traces.shape[0])

        plain_raw, _ = _pick_array(data, ("plaintexts", "plaintext"))
        plaintexts = None if plain_raw is None else _as_uint8_matrix(plain_raw, n_traces)
        if plaintexts is not None and plaintexts.shape[0] == 1 and n_traces > 1:
            plaintexts = np.repeat(plaintexts, n_traces, axis=0)
        if plaintexts is not None and plaintexts.shape[0] != n_traces:
            raise ValueError("明文条数与轨迹条数不一致")

        cipher_raw, _ = _pick_array(data, ("ciphertexts", "ciphertext", "outputs", "output"))
        ciphertexts = None if cipher_raw is None else _as_uint8_matrix(cipher_raw, n_traces)
        if ciphertexts is not None and ciphertexts.shape[0] == 1 and n_traces > 1:
            ciphertexts = np.repeat(ciphertexts, n_traces, axis=0)
        if ciphertexts is not None and ciphertexts.shape[0] != n_traces:
            raise ValueError("密文条数与轨迹条数不一致")

        key_raw, key_name = _pick_array(data, ("keys", "key"))
        keys, fixed = _normalize_keys(key_raw, traces.shape[0], key_name or "key")
        suggested = _npz_text(data, "algo")
        if suggested not in OPERATIONS:
            suggested = None
        collected_op = _npz_op(data)
    except ValueError as exc:
        text = str(exc).lower()
        if "pickle" in text or "object array" in text:
            raise ValueError("NPZ 里有 pickle 对象数组。请把明文、密钥和轨迹存成数值数组后再导入。") from exc
        raise
    except Exception as exc:
        raise ValueError("这不是可读的 NPZ 轨迹文件") from exc
    finally:
        if data is not None:
            data.close()

    with _lock:
        _empty_state()
        _state["rev"] += 1
        _state.update({
            "loaded": True,
            "filename": filename or "traces.npz",
            "arrays": [name for name in (trace_name, "plaintexts" if plaintexts is not None else None,
                                         "ciphertexts" if ciphertexts is not None else None,
                                         "keys" if keys is not None else None) if name],
            "raw_traces": traces,
            "raw_plaintexts": plaintexts,
            "raw_ciphertexts": ciphertexts,
            "raw_keys": keys,
            "traces": traces.copy(),
            "plaintexts": None if plaintexts is None else plaintexts.copy(),
            "ciphertexts": None if ciphertexts is None else ciphertexts.copy(),
            "keys": None if keys is None else keys.copy(),
            "fixed_key": fixed,
            "suggested_algorithm": suggested,
            "collected_op": collected_op,
        })
        return _public_view()


def _bool(body, key):
    return bool(body.get(key))


def _number(body, key, default, low, high, cast):
    value = body.get(key, default)
    if value is None or value == "":
        value = default
    number = cast(value)
    return max(low, min(high, number))


def _build_config(body):
    window_end = body.get("window_end")
    window_end = None if window_end is None or window_end == "" else int(window_end)
    cfg = PreprocessingConfig(
        enable_alignment=_bool(body, "alignment"),
        enable_filtering=_bool(body, "filtering"),
        enable_normalization=_bool(body, "normalization"),
        enable_denoising=_bool(body, "denoising"),
        enable_baseline_correction=_bool(body, "baseline"),
        enable_outlier_removal=_bool(body, "outliers"),
        enable_resampling=_bool(body, "resampling"),
        enable_pca=_bool(body, "pca"),
        enable_ica=_bool(body, "ica"),
        enable_fft_filtering=_bool(body, "fft"),
        enable_trace_pooling=_bool(body, "pooling"),
        enable_window_extraction=_bool(body, "window"),
        alignment_method=body.get("alignment_method") or "correlation",
        max_alignment_offset=_number(body, "alignment_offset", 50, 1, 500, int),
        filter_type="lowpass",
        filter_cutoff=_number(body, "filter_cutoff", 0.1, 0.01, 0.99, float),
        filter_order=_number(body, "filter_order", 4, 1, 8, int),
        normalization_method=body.get("normalization_method") or "zscore",
        denoising_method=body.get("denoising_method") or "moving_average",
        moving_avg_window=_number(body, "moving_avg_window", 5, 3, 51, int),
        outlier_method=body.get("outlier_method") or "zscore",
        outlier_threshold=_number(body, "outlier_threshold", 3.0, 1.0, 8.0, float),
        resample_factor=_number(body, "resample_factor", 1.0, 0.25, 4.0, float),
        fft_low_freq=_number(body, "fft_low", 0.0, 0.0, 0.49, float),
        fft_high_freq=_number(body, "fft_high", 0.5, 0.01, 0.5, float),
        pooling_method=body.get("pooling_method") or "average",
        pooling_size=_number(body, "pooling_size", 2, 2, 16, int),
        window_start=_number(body, "window_start", 0, 0, 10**9, int),
        window_end=window_end,
        pca_components=_number(body, "pca_components", 50, 2, 200, int),
        ica_components=_number(body, "ica_components", 20, 2, 80, int),
    )
    if cfg.alignment_method not in ("correlation", "dtw"):
        raise ValueError("对齐方式只能是 correlation 或 dtw")
    if cfg.normalization_method not in ("zscore", "minmax", "robust"):
        raise ValueError("归一化方式无法识别")
    if cfg.denoising_method not in ("moving_average", "wavelet"):
        raise ValueError("去噪方式无法识别")
    if cfg.outlier_method not in ("zscore", "iqr"):
        raise ValueError("离群检测方式无法识别")
    if cfg.pooling_method not in ("average", "max", "median"):
        raise ValueError("池化方式无法识别")
    if cfg.fft_low_freq >= cfg.fft_high_freq:
        raise ValueError("频域滤波的低频截止必须小于高频截止")
    return cfg


def apply_preprocess(body):
    with _lock:
        state = _working()
        rev = state["rev"]
        raw_traces = state["raw_traces"].copy()
        plaintexts = None if state["raw_plaintexts"] is None else state["raw_plaintexts"].copy()
        ciphertexts = None if state["raw_ciphertexts"] is None else state["raw_ciphertexts"].copy()
        keys = None if state["raw_keys"] is None else state["raw_keys"].copy()

    cfg = _build_config(body)
    prep = TracePreprocessor(cfg)
    processed, stats = prep.preprocess(raw_traces, plaintexts)
    processed = np.asarray(processed, dtype=np.float64)
    if "valid_indices" in stats and plaintexts is not None:
        valid = np.asarray(stats["valid_indices"], dtype=int)
        plaintexts = plaintexts[valid]
        if ciphertexts is not None:
            ciphertexts = ciphertexts[valid]
        if keys is not None and keys.shape[0] == raw_traces.shape[0]:
            keys = keys[valid]

    if _bool(body, "poi"):
        if plaintexts is None:
            raise ValueError("兴趣点选择需要明文")
        method = body.get("poi_method") or "variance"
        if method not in ("variance", "snr", "sost", "combined"):
            raise ValueError("兴趣点方法无法识别")
        count = _number(body, "poi_count", 100, 8, 800, int)
        count = min(count, processed.shape[1])
        poi = prep.select_points_of_interest(processed, plaintexts, num_poi=count, method=method)
        processed = processed[:, poi]
        stats["preprocessing_steps"].append("poi")
        stats["poi_count"] = int(len(poi))

    if processed.ndim != 2 or processed.shape[0] < 1 or processed.shape[1] < 2:
        raise ValueError("预处理之后轨迹太少，无法继续分析")

    with _lock:
        _require_rev(rev)
        state = _state
        state["rev"] += 1
        state["traces"] = processed
        state["plaintexts"] = plaintexts
        state["ciphertexts"] = ciphertexts
        state["keys"] = keys
        state["steps"] = list(stats.get("preprocessing_steps", []))
        state["stats"] = stats
        state["attack"] = None
        state["focus_corr"] = None
        state["focus_diff"] = None
        state["focus_t"] = None
        if keys is None:
            state["fixed_key"] = None
        else:
            _, fixed = _normalize_keys(keys, processed.shape[0])
            state["fixed_key"] = fixed
        return _public_view()


def reset_traces():
    with _lock:
        state = _working()
        state["rev"] += 1
        state["traces"] = state["raw_traces"].copy()
        state["plaintexts"] = None if state["raw_plaintexts"] is None else state["raw_plaintexts"].copy()
        state["ciphertexts"] = None if state["raw_ciphertexts"] is None else state["raw_ciphertexts"].copy()
        state["keys"] = None if state["raw_keys"] is None else state["raw_keys"].copy()
        _, fixed = _normalize_keys(state["keys"], state["traces"].shape[0])
        state["fixed_key"] = fixed
        state["steps"] = []
        state["stats"] = {}
        state["attack"] = None
        state["focus_corr"] = None
        state["focus_diff"] = None
        state["focus_t"] = None
        return _public_view()


def _column(matrix, byte):
    if matrix.ndim == 1:
        if byte != 0:
            raise ValueError("这份数据只有 1 个字节列")
        return matrix
    if byte < 0 or byte >= matrix.shape[1]:
        raise ValueError(f"字节 {byte} 超出宽度 {matrix.shape[1]}")
    return matrix[:, byte]


def _intermediates(column, algorithm, operation):
    pt = np.asarray(column, dtype=np.uint16).reshape(-1, 1)
    guesses = np.arange(256, dtype=np.uint16).reshape(1, -1)
    mixed = np.bitwise_xor(pt, guesses)
    if algorithm == "sm4":
        return SM4LeakageModels.SM4_SBOX[mixed]
    if algorithm == "xor" or operation == "sbox_input":
        return mixed
    if operation == "last_round":
        return mixed
    return AESLeakageModels.AES_SBOX[mixed]


def _leakage(column, algorithm, operation):
    return HW[_intermediates(column, algorithm, operation).astype(np.uint8)]


def _known_leakage(column, key_bytes, algorithm, operation):
    pt = np.asarray(column, dtype=np.uint16).ravel()
    key_bytes = np.asarray(key_bytes, dtype=np.uint16).ravel()
    if key_bytes.size == 1:
        key_bytes = np.full(pt.shape, int(key_bytes[0]), dtype=np.uint16)
    if key_bytes.shape != pt.shape:
        raise ValueError("密钥字节数与明文条数不一致")
    mixed = np.bitwise_xor(pt, key_bytes)
    if algorithm == "sm4":
        values = SM4LeakageModels.SM4_SBOX[mixed]
    elif algorithm == "xor" or operation == "sbox_input":
        values = mixed
    elif operation == "last_round":
        values = mixed
    else:
        values = AESLeakageModels.AES_SBOX[mixed]
    return HW[np.asarray(values, dtype=np.uint8)]


def _profiling_view(traces, source, keys, ratio=0.7):
    """兴趣点只看建模前缀，留出后面的轨迹给攻击阶段。"""
    count = len(traces)
    end = int(count * ratio)
    end = min(max(end, 2), count - 1) if count > 2 else count
    return traces[:end], source[:end], keys[:end]


def _leakage_poi(traces, column, key_bytes, algorithm, operation, count):
    """Pick samples that correlate with the known-key leakage, not raw variance."""
    hw = _known_leakage(column, key_bytes, algorithm, operation)
    hw_c = hw - hw.mean()
    hw_norm = float(np.sqrt((hw_c ** 2).sum()))
    if hw_norm < 1e-12:
        raise RuntimeError("已知密钥下泄漏值没有变化，无法选择兴趣点。")
    centered = traces - traces.mean(axis=0)
    numer = hw_c @ centered
    denom = hw_norm * np.sqrt((centered ** 2).sum(axis=0))
    corr = np.abs(numer / np.maximum(denom, 1e-12))
    count = min(int(count), traces.shape[1])
    return np.sort(np.argsort(corr)[-count:])


def _sm4_rk0(key):
    """First SM4 round key. Byte 0 is the most significant byte."""
    from attacks.algorithm_specific.sm4.sm4_key_schedule_reverse import SM4KeyScheduleReverse

    if len(key) < 16:
        return b""
    words = []
    for index in range(4):
        block = key[index * 4:(index + 1) * 4]
        words.append(int.from_bytes(block, "big") ^ SM4KeyScheduleReverse.FK[index])
    mixed = words[1] ^ words[2] ^ words[3] ^ SM4KeyScheduleReverse.CK[0]
    round_key = words[0] ^ SM4KeyScheduleReverse._key_schedule_transform(mixed)
    return (round_key & 0xFFFFFFFF).to_bytes(4, "big")


def _sm4_round_source(plaintexts):
    """Bytes of X1⊕X2⊕X3, the part of the first T input that does not include rk."""
    pts = np.asarray(plaintexts)
    if pts.ndim == 1:
        pts = pts.reshape(1, -1)
    if pts.shape[1] < 16:
        raise ValueError("SM4 首轮轮函数需要 16 字节明文")
    out = np.empty((pts.shape[0], 4), dtype=np.uint16)
    for index in range(pts.shape[0]):
        row = bytes(int(item) & 0xFF for item in pts[index, :16])
        words = [int.from_bytes(row[offset:offset + 4], "big") for offset in range(0, 16, 4)]
        mixed = words[1] ^ words[2] ^ words[3]
        out[index] = list(mixed.to_bytes(4, "big"))
    return out


def _sm4_rk0_matrix(keys):
    rows = np.asarray(keys)
    if rows.ndim == 1:
        rows = rows.reshape(1, -1)
    if rows.shape[1] < 16:
        raise ValueError("SM4 轮密钥对照需要 16 字节主密钥")
    out = np.empty((rows.shape[0], 4), dtype=np.uint8)
    for index in range(rows.shape[0]):
        material = bytes(int(item) & 0xFF for item in rows[index, :16])
        out[index] = list(_sm4_rk0(material))
    return out


def _source_matrix(state, operation):
    if operation == "round_sbox":
        if state["plaintexts"] is None:
            raise RuntimeError("攻击需要明文。NPZ 里要有 plaintexts。")
        return _sm4_round_source(state["plaintexts"]), "plaintext"
    if operation == "last_round" and state["ciphertexts"] is not None:
        return state["ciphertexts"], "ciphertext"
    if state["plaintexts"] is None:
        raise RuntimeError("攻击需要明文。NPZ 里要有 plaintexts。")
    return state["plaintexts"], "plaintext"


def _cpa_byte(traces, column, algorithm, operation):
    hw = _leakage(column, algorithm, operation)
    hw_c = hw - hw.mean(axis=0)
    tr_c = traces - traces.mean(axis=0)
    numer = hw_c.T @ tr_c
    denom = np.sqrt((hw_c ** 2).sum(axis=0))[:, None] * np.sqrt((tr_c ** 2).sum(axis=0))[None, :]
    corr = numer / np.maximum(denom, 1e-12)
    peak = np.max(np.abs(corr), axis=1)
    order = np.argsort(peak)[::-1]
    best = int(order[0])
    sample = int(np.argmax(np.abs(corr[best])))
    return corr, peak, best, sample, order


def _dpa_byte(traces, column, algorithm, operation):
    # Same split as DPAAttack._partition_by_threshold: Hamming weight against its median.
    inter = _intermediates(column, algorithm, operation)
    hw = HW[inter.astype(np.uint8)]
    median = np.median(hw, axis=0)
    sel = (hw >= median.reshape(1, -1)).astype(np.float64)
    n = float(traces.shape[0])
    n1 = sel.sum(axis=0)
    n0 = n - n1
    safe1 = np.maximum(n1, 1.0)[:, None]
    safe0 = np.maximum(n0, 1.0)[:, None]
    sum1 = sel.T @ traces
    sum0 = (1.0 - sel).T @ traces
    mean1 = sum1 / safe1
    mean0 = sum0 / safe0
    diff = mean1 - mean0
    sumsq1 = sel.T @ (traces ** 2)
    sumsq0 = (1.0 - sel).T @ (traces ** 2)
    var1 = np.maximum(sumsq1 / safe1 - mean1 ** 2, 0.0)
    var0 = np.maximum(sumsq0 / safe0 - mean0 ** 2, 0.0)
    tstat = diff / np.sqrt(np.maximum(var1 / safe1 + var0 / safe0, 1e-12))
    invalid = (n1 < 2) | (n0 < 2)
    diff[invalid] = 0.0
    tstat[invalid] = 0.0
    peak = np.max(np.abs(diff), axis=1)
    order = np.argsort(peak)[::-1]
    best = int(order[0])
    sample = int(np.argmax(np.abs(diff[best])))
    return diff, tstat, peak, best, sample, order


def _result_item(byte, guess, peak, order, correct, correlation):
    rank = None if correct is None else int(np.where(order == correct)[0][0])
    top = []
    for hypothesis in order[:8]:
        top.append({
            "guess": int(hypothesis),
            "score": round(float(peak[hypothesis]), 4),
        })
    return {
        "byte": int(byte),
        "guess": int(guess),
        "correct": None if correct is None else int(correct),
        "match": correct is not None and int(guess) == int(correct),
        "score": round(float(peak[guess]), 4),
        "correlation": round(float(correlation), 4),
        "rank": rank,
        "top": top,
    }


def _key_material(fixed):
    if isinstance(fixed, (bytes, bytearray)):
        return bytes(fixed[:32])
    material = np.asarray(fixed).reshape(-1)
    if material.dtype.kind in ("S", "U"):
        return bytes(material.reshape(-1)[0])[:32]
    return bytes(int(item) & 0xFF for item in material[:32])


def _correct_byte(fixed, byte, operation="sbox_output"):
    if fixed is None:
        return None
    if operation == "round_sbox":
        key = _key_material(fixed)
        round_key = _sm4_rk0(key)
        if len(round_key) != 4 or byte < 0 or byte >= 4:
            return None
        return int(round_key[byte])
    if operation == "last_round":
        key = _key_material(fixed)
        if len(key) not in (16, 24, 32) or byte < 0 or byte >= 16:
            return None
        from crypto.native_aes import NativeAES
        round_key = NativeAES(key).round_keys[-1]
        return int(round_key[byte])
    material = np.asarray(fixed).reshape(-1)
    if byte >= len(material):
        return None
    return int(material[byte])


def _pack_attack(method, algorithm, operation, source_kind, started, results, focus, summary, compares_key):
    matched = sum(1 for item in results if item["match"])
    tested_matches = sum(1 for item in results if item["correct"] is not None)
    fixed = _state["fixed_key"]
    return {
        "method": method,
        "algorithm": algorithm,
        "operation": operation,
        "source": source_kind,
        "elapsed_ms": round((time.perf_counter() - started) * 1000, 1),
        "recovered": matched,
        "tested": len(results),
        "known_tested": tested_matches,
        "compares_key": compares_key,
        "has_key": fixed is not None,
        "key": None if fixed is None else bytes(np.asarray(fixed).tolist()).hex(),
        "results": results,
        "focus": focus,
        "summary": summary,
    }


def _run_cpa_dpa(method, body, algorithm, operation):
    with _lock:
        state = _working()
        rev = state["rev"]
        traces = state["traces"].copy()
        source, source_kind = _source_matrix(state, operation)
        source = source.copy()
        fixed = None if state["fixed_key"] is None else state["fixed_key"].copy()
    width = 1 if source.ndim == 1 else source.shape[1]
    target = body.get("byte", 0)
    if target == "all" or target is None or target == "":
        indices = list(range(min(16, width)))
    else:
        indices = [max(0, min(width - 1, int(target)))]
    started = time.perf_counter()
    results = []
    focus = None
    focus_corr = focus_diff = focus_t = None
    for byte in indices:
        column = _column(source, byte)
        if method == "cpa":
            corr, peak, best, sample, order = _cpa_byte(traces, column, algorithm, operation)
            item = _result_item(byte, best, peak, order, _correct_byte(fixed, byte, operation), corr[best, sample])
            matrix = corr
            curve_src = corr
        else:
            diff, tstat, peak, best, sample, order = _dpa_byte(traces, column, algorithm, operation)
            item = _result_item(byte, best, peak, order, _correct_byte(fixed, byte, operation), diff[best, sample])
            matrix = tstat
            curve_src = diff
        item["sample_index"] = sample
        results.append(item)
        if focus is None:
            focus_corr = matrix
            if method == "dpa":
                focus_diff = diff
                focus_t = tstat
            kind = "correlation" if method == "cpa" else "differential"
            focus = {
                "byte": byte,
                "kind": kind,
                "peaks": [round(float(v), 4) for v in peak],
                "curve": _downsample(np.abs(curve_src[best])),
                "sample_index": sample,
                "trace_length": int(traces.shape[1]),
            }
    label = "CPA" if method == "cpa" else "DPA"
    summary = f"{label} · {algorithm} · {operation} · 输入来自{'密文' if source_kind == 'ciphertext' else '明文'}"
    if operation == "round_sbox":
        summary += "。格子是首轮轮密钥的字节，页面上的十六进制是主密钥"
    report = _pack_attack(method, algorithm, operation, source_kind, started, results, focus, summary, True)
    if operation == "round_sbox":
        report["byte_order"] = "round"
    with _lock:
        _require_rev(rev)
        _state["rev"] += 1
        _state["attack"] = report
        _state["focus_corr"] = None if focus_corr is None else np.asarray(focus_corr, dtype=np.float32)
        _state["focus_diff"] = None if focus_diff is None else np.asarray(focus_diff, dtype=np.float32)
        _state["focus_t"] = None if focus_t is None else np.asarray(focus_t, dtype=np.float32)
        report = dict(report)
        report["rev"] = _state["rev"]
    return report


def _scalar_intermediate(algorithm, operation):
    def func(plaintext, key, hypothesis):
        pt = int(plaintext) & 0xFF
        guess = key if key is not None else hypothesis
        mixed = pt ^ (int(guess) & 0xFF)
        if algorithm == "sm4":
            return int(SM4LeakageModels.SM4_SBOX[mixed])
        if algorithm == "xor" or operation == "sbox_input":
            return mixed
        if operation == "last_round":
            return int(AESLeakageModels.AES_INV_SBOX[mixed])
        return int(AESLeakageModels.AES_SBOX[mixed])
    return func


def _hamming(value):
    return bin(int(value) & 0xFF).count("1")


def _run_spa(body, algorithm, operation):
    with _lock:
        state = _working()
        if state["plaintexts"] is None:
            raise RuntimeError("SPA 需要明文")
        rev = state["rev"]
        traces = state["traces"]
        stride = max(1, int(np.ceil(traces.shape[1] / 900)))
        rows = min(traces.shape[0], 80)
        attack = SPAAttack()
        attack.traces = np.ascontiguousarray(traces[:rows, ::stride])
        attack.plaintexts = state["plaintexts"][:rows].copy()
        attack.hypothesis_range = 256
        byte = 0 if body.get("byte") in ("all", None, "") else int(body.get("byte"))
        byte = max(0, min(byte, attack.plaintexts.shape[1] - 1))
    started = time.perf_counter()
    result = attack.attack(target_byte=byte, top_n=8)
    top = [{"guess": int(guess), "score": round(float(score), 4)} for guess, score in (result.top_candidates or [])[:8]]
    patterns = result.metadata.get("patterns") or []
    anomalies = result.metadata.get("anomalies") or []
    item = {
        "byte": byte,
        "guess": None if result.best_hypothesis is None else int(result.best_hypothesis),
        "correct": None,
        "match": False,
        "score": round(float(result.confidence), 4),
        "correlation": round(float(result.confidence), 4),
        "rank": None,
        "top": top,
        "sample_index": None,
    }
    summary = (
        f"SPA 在 {rows} 条、步长 {stride} 的轨迹上找到 {len(patterns)} 个功耗模式、"
        f"{len(anomalies)} 条异常。这里只报告波形形态，不把明文频率当成密钥。"
    )
    report = _pack_attack("spa", algorithm, operation, "plaintext", started, [item], None, summary, False)
    report["patterns"] = len(patterns)
    report["anomalies"] = len(anomalies)
    with _lock:
        _require_rev(rev)
        _state["rev"] += 1
        _state["attack"] = report
        _state["focus_corr"] = None
        _state["focus_diff"] = None
        _state["focus_t"] = None
        report = dict(report)
        report["rev"] = _state["rev"]
    return report


def _run_template(body, algorithm, operation):
    with _lock:
        state = _working()
        if state["keys"] is None:
            raise RuntimeError("模板攻击需要 NPZ 里的 key 或 keys，用来建立模板。")
        rev = state["rev"]
        source, source_kind = _source_matrix(state, operation)
        traces = state["traces"].copy()
        source = source.copy()
        keys = state["keys"].copy()
        fixed = None if state["fixed_key"] is None else state["fixed_key"].copy()
    if operation == "round_sbox":
        keys = _sm4_rk0_matrix(keys)
    byte = 0 if body.get("byte") in ("all", None, "") else int(body.get("byte"))
    byte = max(0, min(byte, source.shape[1] - 1))
    poi_count = min(40, traces.shape[1])
    profile_traces, profile_source, profile_keys = _profiling_view(traces, source, keys)
    if operation == "last_round":
        profile_key_col = np.array([
            _correct_byte(row, byte, operation) or 0 for row in profile_keys
        ], dtype=np.uint16)
    else:
        profile_key_col = profile_keys[:, 0] if profile_keys.shape[1] == 1 else _column(profile_keys, byte)
    poi = _leakage_poi(
        profile_traces, _column(profile_source, byte), profile_key_col, algorithm, operation, poi_count
    )
    try:
        from attacks.template import TemplateAttack
    except ImportError as exc:
        raise RuntimeError("模板攻击需要 scikit-learn，当前环境没有安装。") from exc
    attack = TemplateAttack(_scalar_intermediate(algorithm, operation), _hamming)
    attack.traces = np.ascontiguousarray(traces[:, poi])
    attack.plaintexts = source
    attack.keys = keys
    attack.hypothesis_range = 256
    attack.profiling_ratio = 0.7
    attack.deterministic_split = True
    started = time.perf_counter()
    result = attack.attack(target_byte=byte, top_n=256)
    if result.best_hypothesis is None:
        detail = (result.metadata or {}).get("error")
        if detail:
            raise RuntimeError(f"模板攻击失败：{detail}")
        raise RuntimeError("模板攻击没有得到密钥假设。每个泄漏类别的样本可能不够。")
    order_scores = np.zeros(256, dtype=np.float64)
    for guess, score in result.top_candidates or []:
        if 0 <= int(guess) < 256:
            order_scores[int(guess)] = float(score)
    order = np.argsort(order_scores)[::-1]
    correct = _correct_byte(fixed, byte, operation)
    item = _result_item(byte, int(result.best_hypothesis), order_scores, order, correct, result.confidence)
    focus = {
        "byte": byte,
        "kind": "probability",
        "peaks": [round(float(v), 4) for v in order_scores],
        "curve": _downsample(order_scores),
        "sample_index": None,
        "trace_length": int(poi_count),
    }
    summary = f"模板攻击只在前 {len(profile_traces)} 条建模轨迹上选了 {poi_count} 个采样点。置信度来自留出的攻击轨迹。"
    if operation == "round_sbox":
        summary += "。格子是首轮轮密钥的字节，页面上的十六进制是主密钥"
    report = _pack_attack("template", algorithm, operation, source_kind, started, [item], focus, summary, True)
    if operation == "round_sbox":
        report["byte_order"] = "round"
    with _lock:
        _require_rev(rev)
        _state["rev"] += 1
        _state["attack"] = report
        _state["focus_corr"] = None
        _state["focus_diff"] = None
        _state["focus_t"] = None
        report = dict(report)
        report["rev"] = _state["rev"]
    return report


def _full_key(key):
    if key is None:
        return b""
    if isinstance(key, (bytes, bytearray)):
        return bytes(key)
    material = np.asarray(key).reshape(-1)
    if material.dtype.kind in ("S", "U"):
        return bytes(material.reshape(-1)[0])
    return bytes(int(item) & 0xFF for item in material)


def _expected_secret(algorithm, key, collected_op):
    material = _full_key(key)
    if algorithm == "rsa" and collected_op == 1:
        return (65537).to_bytes(128, "big")
    if algorithm == "rsa" and len(material) >= 256:
        return material[128:256]
    return material


def _byte_name(index):
    return "最低字节" if index == 0 else f"低+{index}"


def _agree_rows(rows, prefix_only):
    if prefix_only:
        width = min(len(row) for row in rows)
    else:
        width = max(len(row) for row in rows)
    agreed = []
    conflict = False
    for index in range(width):
        votes = [row[index] for row in rows if index < len(row)]
        if any(vote != votes[0] for vote in votes):
            if prefix_only:
                conflict = True
                break
            agreed.append(None)
            conflict = True
        else:
            agreed.append(votes[0])
    return agreed, conflict


def _run_collection_attack(algorithm, operation):
    from web.soft.collection_leakage import (
        ecc_scalar_bits,
        lsb_byte_views,
        lsb_bytes,
        polynomial_weights,
        rsa_exponent_bits,
    )

    with _lock:
        state = _working()
        if state.get("steps"):
            raise ValueError("固件脉冲要按 13 点一格读原始采样。先重置预处理。")
        rev = state["rev"]
        traces = state["traces"].copy()
        fixed = None if state["fixed_key"] is None else state["fixed_key"].copy()
        collected_op = state.get("collected_op")
    started = time.perf_counter()
    errors = []
    parses = []
    for row in traces:
        try:
            if algorithm == "rsa":
                parses.append(rsa_exponent_bits(row))
            elif algorithm == "dilithium":
                parses.append(polynomial_weights(row))
            else:
                parses.append(ecc_scalar_bits(row, 256))
        except ValueError as exc:
            errors.append(str(exc))
    if not parses:
        raise ValueError(errors[0] if errors else "没有能识别的能耗脉冲")
    values, conflict = _agree_rows(parses, algorithm == "dilithium")
    if algorithm == "dilithium":
        preview = " ".join(str(item) for item in values[:16])
        summary = f"Dilithium 多项式脉冲读出 {len(values)} 个系数汉明重量：{preview}"
        if len(parses) > 1:
            summary += f"。{len(parses)} 条轨迹对照过"
        if conflict:
            summary += "，对不齐的系数已停在第一个分歧"
        item = {
            "byte": 0,
            "guess": None,
            "correct": None,
            "match": False,
            "score": float(len(values)),
            "correlation": 0.0,
            "rank": None,
            "top": [],
            "sample_index": 0,
        }
        report = _pack_attack("schedule", algorithm, operation, "firmware", started, [item], None, summary, False)
        report["score_label"] = f"读出 {len(values)} 个系数汉明重量"
    else:
        recovered = lsb_byte_views(values)
        expected = lsb_bytes(_expected_secret(algorithm, fixed, collected_op))
        results = []
        for view in recovered:
            index = view["byte"]
            correct = expected[index] if index < len(expected) else None
            if view["partial"]:
                results.append({
                    "byte": index,
                    "guess": None,
                    "correct": None,
                    "match": False,
                    "partial": True,
                    "note": view["note"],
                    "score": 0.0,
                    "correlation": 0.0,
                    "rank": None,
                    "top": [],
                    "sample_index": 0,
                })
                continue
            guess = int(view["guess"])
            results.append({
                "byte": index,
                "guess": guess,
                "correct": None if correct is None else int(correct),
                "match": correct is not None and guess == int(correct),
                "score": 1.0,
                "correlation": 1.0,
                "rank": 0 if correct is not None and guess == int(correct) else None,
                "top": [{"guess": guess, "score": 1.0}],
                "sample_index": 0,
            })
        complete = [item for item in results if not item.get("partial")]
        if not results:
            raise ValueError("脉冲序列没有给出完整的密钥字节")
        label = "平方乘" if algorithm == "rsa" else "标量乘"
        summary = f"{label}脉冲恢复了 {len(complete)} 个密钥字节。字节编号从最低字节起，页面上的密钥十六进制从最高字节写起"
        partials = [item for item in results if item.get("partial")]
        if partials:
            notes = "；".join(f"{_byte_name(item['byte'])} {item['note']}" for item in partials[:4])
            summary += f"。未定字节不参与命中：{notes}"
        if len(parses) > 1:
            summary += f"。{len(parses)} 条轨迹对照过"
        if conflict:
            summary += "，对不齐的比特留空"
        report = _pack_attack("schedule", algorithm, operation, "firmware", started, results, None, summary, True)
        report["byte_order"] = "lsb"
        if report["known_tested"]:
            report["score_label"] = f"{report['recovered']}/{report['known_tested']} 字节命中"
        else:
            report["score_label"] = "没有完整字节，只标出未定比特"
    with _lock:
        _require_rev(rev)
        _state["rev"] += 1
        _state["attack"] = report
        _state["focus_corr"] = None
        _state["focus_diff"] = None
        _state["focus_t"] = None
        report = dict(report)
        report["rev"] = _state["rev"]
    return report


def run_attack(body):
    method = str(body.get("method") or "cpa").lower()
    algorithm = str(body.get("algorithm") or "aes").lower()
    operation = str(body.get("operation") or "sbox_output")
    if algorithm not in OPERATIONS:
        raise ValueError("算法只能是 aes、sm4、rsa、ecc、sm2、dilithium 或 xor")
    if operation not in OPERATIONS[algorithm]:
        raise ValueError("这个算法没有该泄漏点")
    if algorithm in SCHEDULE_ALGORITHMS:
        return _run_collection_attack(algorithm, operation)
    if method in ("cpa", "dpa", "template"):
        with _lock:
            count = 0 if _state["traces"] is None else int(_state["traces"].shape[0])
        if count < 2:
            raise ValueError("CPA、DPA 和模板攻击至少需要 2 条轨迹。这一份可以看能耗，也可以试 SPA。")
    if method in ("cpa", "dpa"):
        return _run_cpa_dpa(method, body, algorithm, operation)
    if method == "spa":
        return _run_spa(body, algorithm, operation)
    if method == "template":
        return _run_template(body, algorithm, operation)
    raise ValueError("攻击方法只能是 cpa、dpa、spa 或 template")


def _plot_config():
    return PlotConfig(figure_size=(8.2, 4.4), dpi=100, save_dpi=110)


def render_figure(kind):
    with _lock:
        state = _working()
        traces = state["traces"]
        raw = state["raw_traces"]
        corr = state["focus_corr"]
        diff = state["focus_diff"]
        tstat = state["focus_t"]
        attack = state["attack"] or {}
        if traces.shape[0] > 40:
            shown = traces[np.linspace(0, traces.shape[0] - 1, 40).astype(int)]
        else:
            shown = traces
        shown = shown.copy()
        stats_traces = traces
        if stats_traces.shape[1] > 4000:
            idx = np.linspace(0, stats_traces.shape[1] - 1, 4000).astype(int)
            stats_traces = stats_traces[:, idx]
        stats_traces = stats_traces.copy()
        raw_plot = raw.copy()
        proc_plot = traces.copy()
        focus_corr = None if corr is None else corr.copy()
        focus_diff = None if diff is None else diff.copy()
        focus_t = None if tstat is None else tstat.copy()
        best = 0
        if attack.get("results"):
            best = int(attack["results"][0]["guess"] or 0)

    cfg = _plot_config()
    if kind == "traces":
        fig = PowerVisualization(cfg).plot_power_traces(shown, title="Power traces")
    elif kind == "stats":
        fig = PowerVisualization(cfg).plot_power_statistics(stats_traces, title="Power statistics")
    elif kind == "compare":
        fig = PreprocessingVisualization(cfg).plot_preprocessing_comparison(raw_plot, proc_plot, title="Preprocessing")
    elif kind == "attack":
        if focus_corr is not None and attack.get("method") == "cpa":
            fig = AttackVisualization(cfg).plot_cpa_results(np.asarray(focus_corr), best, title="CPA")
        elif focus_diff is not None and focus_t is not None and attack.get("method") == "dpa":
            fig = AttackVisualization(cfg).plot_dpa_results(
                np.asarray(focus_diff), np.asarray(focus_t), best, title="DPA"
            )
        else:
            raise RuntimeError("当前结果没有相关或差分矩阵。先跑 CPA 或 DPA。")
    else:
        raise ValueError("图的类型无法识别")
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=110, bbox_inches="tight")
    plt.close(fig)
    return buf.getvalue()


def _json_body(raw):
    if not raw:
        return {}
    body = json.loads(raw.decode("utf-8"))
    if not isinstance(body, dict):
        raise ValueError("请求体必须是 JSON 对象")
    return body


def handle(method, path, raw, headers=None):
    headers = {key.lower(): value for key, value in (headers or {}).items()}
    parsed = urlparse(path)
    path = parsed.path
    if method == "GET":
        if path == "/api/health":
            return _pack(200, {"ok": True, "bench": "sca"})
        if path == "/api/catalog":
            return _pack(200, {
                "bench": "sca",
                "import": ["npz"],
                "preprocessing": list(STEP_LABELS.values()),
                "attacks": ["cpa", "dpa", "spa", "template"],
                "algorithms": ["aes", "sm4", "rsa", "ecc", "sm2", "dilithium", "xor"],
                "visualization": ["traces", "stats", "compare", "attack"],
            })
        if path == "/api/session":
            with _lock:
                return _pack(200, _public_view())
        if path == "/api/figure":
            query = parse_qs(parsed.query)
            kind = (query.get("kind") or ["stats"])[0]
            asked = (query.get("rev") or [None])[0]
            if asked is not None:
                with _lock:
                    current = _state["rev"]
                    loaded = _state["loaded"]
                try:
                    asked_rev = int(asked)
                except ValueError:
                    return _pack(400, {"error": "rev 无效"})
                if not loaded or asked_rev != current:
                    return _pack(409, {"error": "轨迹已更换，请刷新"})
            try:
                png = render_figure(kind)
            except (RuntimeError, ValueError) as exc:
                return _pack(400, {"error": str(exc)})
            return 200, "image/png", png
        if path in ("/", ""):
            path = "/index.html"
        rel = path.lstrip("/")
        file_path = (STATIC / rel).resolve()
        if not _is_inside(STATIC, file_path) or not file_path.is_file():
            return _pack(404, {"error": "未找到页面"})
        mime = {
            ".html": "text/html; charset=utf-8",
            ".css": "text/css; charset=utf-8",
            ".js": "text/javascript; charset=utf-8",
        }.get(file_path.suffix, "application/octet-stream")
        return 200, mime, file_path.read_bytes()

    if method == "POST":
        try:
            if path == "/api/import":
                name = headers.get("x-filename") or (parse_qs(parsed.query).get("name") or ["traces.npz"])[0]
                name = Path(unquote(name)).name or "traces.npz"
                return _pack(200, import_npz(raw, name))
            body = _json_body(raw)
            if path == "/api/preprocess":
                return _pack(200, apply_preprocess(body))
            if path == "/api/reset":
                return _pack(200, reset_traces())
            if path == "/api/attack":
                return _pack(200, run_attack(body))
        except (json.JSONDecodeError, ValueError, RuntimeError, TypeError) as exc:
            return _pack(400, {"error": str(exc)})
        return _pack(404, {"error": "未知接口"})
    return _pack(405, {"error": "不支持的方法"})


def _pack(status, payload):
    if isinstance(payload, (bytes, bytearray)):
        return status, "application/octet-stream", bytes(payload)
    body = json.dumps(payload, ensure_ascii=False, allow_nan=False).encode("utf-8")
    return status, "application/json; charset=utf-8", body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("%s - %s\n" % (self.address_string(), fmt % args))

    def _write(self, status, content_type, body):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        status, content_type, body = handle("GET", self.path, b"", {k.lower(): v for k, v in self.headers.items()})
        self._write(status, content_type, body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0") or 0)
        if length > MAX_UPLOAD:
            self._write(413, "application/json; charset=utf-8", '{"error":"请求体过大"}'.encode("utf-8"))
            return
        raw = self.rfile.read(length) if length > 0 else b""
        headers = {key.lower(): value for key, value in self.headers.items()}
        status, content_type, body = handle("POST", self.path, raw, headers)
        self._write(status, content_type, body)


def main():
    host = os.environ.get("CHIPLEAK_HOST", HOST)
    port = int(os.environ.get("CHIPLEAK_PORT", str(PORT)))
    server = ThreadingHTTPServer((host, port), Handler)
    if host in ("0.0.0.0", "::"):
        print(f"ChipLeak SCA  监听 {host}:{port}  本机 http://127.0.0.1:{port}/", flush=True)
    else:
        print(f"ChipLeak SCA  http://{host}:{port}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
