#!/usr/bin/env python3
"""Firmware bench: drive the six host-built chip images. No side-channel attacks."""

import ctypes
import io
import json
import os
import re
import struct
import subprocess
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
FW = Path(__file__).resolve().parent
STATIC = FW / "static"
LIBDIR = FW / "lib"
STM = ROOT / "stm32_firmware"
BRIDGE = STM / "host_bridge" / "chip_bridge.c"
POWER_SOURCES = [
    "power/power_config.c",
    "power/power_rng.c",
    "power/power_pulse.c",
    "power/power_cm.c",
    "power/power_noise.c",
    "power/power_io.c",
]

IMAGES = {
    "aes": {
        "define": "CHIP_AES",
        "include": "stm32_aes",
        "sources": ["stm32_aes/aes_impl.c", "stm32_aes/stm32f4xx_aes.c"],
    },
    "sm4": {
        "define": "CHIP_SM4",
        "include": "stm32_sm4",
        "sources": ["stm32_sm4/sm4_impl.c", "stm32_sm4/stm32f4xx_sm4.c"],
    },
    "rsa": {
        "define": "CHIP_RSA",
        "include": "stm32_rsa",
        "sources": ["stm32_rsa/rsa_impl.c", "stm32_rsa/stm32f4xx_rsa.c"],
    },
    "ecc": {
        "define": "CHIP_ECC",
        "include": "stm32_ecc",
        "sources": ["stm32_ecc/ecc_impl.c", "stm32_ecc/stm32f4xx_ecc.c"],
    },
    "sm2": {
        "define": "CHIP_SM2",
        "include": "stm32_sm2",
        "sources": ["stm32_sm2/sm2_impl.c", "stm32_sm2/stm32f4xx_sm2.c"],
    },
    "dilithium": {
        "define": "CHIP_DILITHIUM",
        "include": "stm32_dilithium",
        "sources": [
            "stm32_dilithium/dilithium_impl.c",
            "stm32_dilithium/stm32f4xx_dilithium.c",
            "stm32_dilithium/fips202.c",
            "stm32_dilithium/packing.c",
        ],
    },
}

DILITHIUM_SIG = 32 + 4 * 576

_lock = threading.Lock()
_libs = {}
_loaded_keys = {}
_capture = None


def _is_inside(root, candidate) -> bool:
    """True when candidate resolves inside root. A sibling such as root + '_extra' does not."""
    try:
        Path(candidate).resolve().relative_to(Path(root).resolve())
    except ValueError:
        return False
    return True


def _pack(status, payload, content_type=None):
    if isinstance(payload, bytes):
        mime = content_type or "application/octet-stream"
        return status, mime, payload
    body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
    return status, "application/json; charset=utf-8", body


def _hex(data):
    return data.hex()


def _unhex(text, what):
    raw = re.sub(r"[^0-9a-fA-F]", "", text or "")
    if len(raw) % 2:
        raise ValueError(f"{what}的十六进制长度必须是偶数")
    try:
        return bytes.fromhex(raw)
    except ValueError as exc:
        raise ValueError(f"{what}不是十六进制") from exc


def _c_bytes(header_name, symbol):
    text = (STM / "host_check" / header_name).read_text()
    match = re.search(rf"{symbol}\[\]\s*=\s*\{{(.*?)\}}", text, re.S)
    if not match:
        raise RuntimeError(f"找不到 {symbol}")
    nums = re.findall(r"0x([0-9a-fA-F]{2})", match.group(1))
    return bytes(int(item, 16) for item in nums)


def _examples():
    rsa_key = _c_bytes("rsa_kat.h", "rsa_key")
    rsa_plain = _c_bytes("rsa_kat.h", "rsa_plain")
    aes_key = bytes(range(16))
    aes_pt = bytes(range(0, 256, 17))
    sm4_key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    sm4_pt = sm4_key
    ecc_d = bytes(31) + bytes([1])
    ecc_hash = bytes(range(0x20, 0x40))
    sm2_d = bytes(31) + bytes([2])
    sm2_hash = bytes(range(0x11, 0x31))
    dil_seed = bytes(range(1, 33))
    dil_msg = bytes(range(0x40, 0x60))
    return {
        "aes": {"key": _hex(aes_key), "inputs": {"2": _hex(aes_pt), "3": ""}},
        "sm4": {"key": _hex(sm4_key), "inputs": {"0": _hex(sm4_pt), "1": ""}},
        "rsa": {"key": _hex(rsa_key), "inputs": {"0": _hex(rsa_plain), "1": ""}},
        "ecc": {
            "key": _hex(ecc_d),
            "inputs": {"1": _hex(ecc_hash)},
        },
        "sm2": {"key": _hex(sm2_d), "inputs": {"0": _hex(sm2_hash), "1": ""}},
        "dilithium": {"key": _hex(dil_seed), "inputs": {"0": _hex(dil_msg), "1": ""}},
    }


def catalog():
    return {
        "bench": "firmware",
        "attacks": [],
        "note": "调用主机编译的固件。能耗只生成轨迹，不做侧信道攻击。",
        "algorithms": [
            {
                "id": "aes",
                "name": "AES-128",
                "key_bytes": 16,
                "key_hint": "16 字节密钥。装载时写入 SetKey，并发送口令命令 0x01。",
                "slow": False,
                "ops": [
                    {"cmd": 2, "name": "加密", "hint": "明文，1 到 256 字节"},
                    {"cmd": 3, "name": "解密", "hint": "密文，按 16 字节对齐"},
                ],
            },
            {
                "id": "sm4",
                "name": "SM4",
                "key_bytes": 16,
                "key_hint": "16 字节密钥。",
                "slow": False,
                "ops": [
                    {"cmd": 0, "name": "加密", "hint": "明文，长度是 16 的倍数"},
                    {"cmd": 1, "name": "解密", "hint": "密文，长度是 16 的倍数"},
                ],
            },
            {
                "id": "rsa",
                "name": "RSA-1024",
                "key_bytes": 256,
                "key_hint": "256 字节：模数 N 128 字节接私钥 D 128 字节。公钥指数固定 65537。",
                "slow": True,
                "ops": [
                    {"cmd": 0, "name": "加密", "hint": "128 字节明文。私钥解密会慢很多。"},
                    {"cmd": 1, "name": "解密", "hint": "128 字节密文"},
                ],
            },
            {
                "id": "ecc",
                "name": "NIST P-256",
                "key_bytes": 32,
                "key_hint": "32 字节私钥。装载时计算公钥，标量乘需要一段时间。",
                "slow": True,
                "ops": [
                    {"cmd": 0, "name": "ECDH", "hint": "对方公钥 64 字节，x 接 y"},
                    {"cmd": 1, "name": "签名", "hint": "32 字节摘要。k 取摘要本身。"},
                    {"cmd": 2, "name": "验签", "hint": "公钥 64 字节 + 摘要 32 字节 + 签名 64 字节"},
                ],
            },
            {
                "id": "sm2",
                "name": "SM2",
                "key_bytes": 32,
                "key_hint": "32 字节私钥。装载时计算公钥。",
                "slow": True,
                "ops": [
                    {"cmd": 0, "name": "签名", "hint": "32 字节摘要"},
                    {"cmd": 1, "name": "验签", "hint": "公钥 64 字节 + 摘要 32 字节 + 签名 64 字节"},
                ],
            },
            {
                "id": "dilithium",
                "name": "Dilithium",
                "key_bytes": 32,
                "key_hint": "32 字节种子。验签用同一把已装载的密钥，不读外部公钥。",
                "slow": False,
                "ops": [
                    {"cmd": 0, "name": "签名", "hint": "32 字节消息"},
                    {"cmd": 1, "name": "验签", "hint": f"消息 32 字节 + 签名 {DILITHIUM_SIG} 字节"},
                ],
            },
        ],
    }


def _sources(algo):
    spec = IMAGES[algo]
    files = [BRIDGE]
    files.extend(STM / rel for rel in spec["sources"])
    files.extend(STM / rel for rel in POWER_SOURCES)
    return files


def _library(algo):
    with _lock:
        cached = _libs.get(algo)
        so = LIBDIR / f"libchip_{algo}.so"
        files = _sources(algo)
        newest = max(path.stat().st_mtime for path in files)
        if cached and so.is_file() and so.stat().st_mtime >= newest:
            return cached
        LIBDIR.mkdir(parents=True, exist_ok=True)
        spec = IMAGES[algo]
        cmd = [
            "gcc", "-shared", "-fPIC", "-O2",
            "-DHOST_CHECK", f"-D{spec['define']}",
            "-Wno-unused-function", "-Wno-unused-variable",
            "-Wno-unused-const-variable", "-Wno-unused-parameter",
            f"-I{STM / spec['include']}", f"-I{STM / 'power'}",
            "-o", str(so),
            *[str(path) for path in files],
        ]
        built = subprocess.run(cmd, capture_output=True, text=True)
        if built.returncode != 0:
            detail = (built.stderr or built.stdout or "编译失败").strip()
            raise RuntimeError(detail.splitlines()[-1][:400])
        lib = ctypes.CDLL(str(so))
        lib.chip_set_key.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
        lib.chip_set_key.restype = ctypes.c_int
        lib.chip_public_key.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        lib.chip_public_key.restype = ctypes.c_int
        lib.chip_exec.argtypes = [
            ctypes.c_uint8, ctypes.c_void_p, ctypes.c_uint32,
            ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32),
        ]
        lib.chip_exec.restype = ctypes.c_int
        lib.chip_copy_frames.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
        lib.chip_copy_frames.restype = ctypes.c_int
        _libs[algo] = lib
        return lib


def _call_bytes(fn, buf):
    arr = ctypes.create_string_buffer(buf, len(buf))
    return arr


def _preview(samples):
    if samples.size == 0:
        return []
    if samples.size <= 800:
        return samples.astype(int).tolist()
    idx = np.linspace(0, samples.size - 1, 800).astype(int)
    return samples[idx].astype(int).tolist()


def _frames(blob):
    frames = []
    offset = 0
    data = bytes(blob)
    while offset + 28 <= len(data):
        if data[offset:offset + 2] != b"\xa5\x5a" or data[offset + 2] != 1:
            break
        ns = struct.unpack_from("<I", data, offset + 10)[0]
        need = 24 + ns * 2 + 4
        if ns > 2_000_000 or offset + need > len(data):
            break
        body = data[offset + 24:offset + 24 + ns * 2]
        samples = np.frombuffer(body, dtype="<i2").copy()
        clip = struct.unpack_from("<H", data, offset + 24 + ns * 2)[0]
        frames.append({
            "samples": samples,
            "algo": data[offset + 3],
            "op": data[offset + 4],
            "cm_flags": data[offset + 5],
            "noise_model": data[offset + 6],
            "chip_preset": data[offset + 7],
            "trace_id": struct.unpack_from("<H", data, offset + 8)[0],
            "nsamples": int(ns),
            "clip_count": int(clip),
            "min": int(samples.min()) if ns else 0,
            "max": int(samples.max()) if ns else 0,
            "mean": round(float(samples.mean()), 2) if ns else 0,
            "preview": _preview(samples),
        })
        offset += need
    return frames


def _trace_bytes(spec):
    if not isinstance(spec, dict):
        raise ValueError("能耗配置必须是对象")
    mode = 1 if spec.get("mode") in (1, True, "1") else 0
    mask = bool(spec.get("mask"))
    order = int(spec.get("mask_order") or 1)
    if mask and not 1 <= order <= 4:
        raise ValueError("掩码阶数是 1 到 4")
    noise = int(spec.get("noise_model") or 0)
    if noise not in (0, 1, 2):
        raise ValueError("噪声模型是 0、1 或 2")
    std = int(spec.get("noise_std_x10") or 0)
    if not 0 <= std <= 255:
        raise ValueError("噪声标准差超出范围")
    preset = int(spec.get("chip_preset") or 0)
    if preset not in (0, 1):
        raise ValueError("芯片预设是 0 或 1")
    flags = (1 if mask else 0) | (2 if spec.get("shuffle") else 0) | (4 if spec.get("hide") else 0)
    prot = (1 if spec.get("prot_clock") else 0) | (2 if spec.get("prot_power") else 0) | (4 if spec.get("prot_dvfs") else 0)
    mask_seed = int(spec.get("mask_seed") or 0) & 0xFFFFFFFF
    noise_seed = int(spec.get("noise_seed") or 0) & 0xFFFFFFFF
    cfg = bytearray(16)
    cfg[0] = 1
    cfg[1] = mode
    cfg[2] = flags
    cfg[3] = order if mask else 0
    cfg[4] = noise
    cfg[5] = std
    cfg[6] = preset
    cfg[7] = prot
    struct.pack_into("<II", cfg, 8, mask_seed, noise_seed)
    return bytes(cfg)


def _exec(lib, cmd, payload):
    out = ctypes.create_string_buffer(8192)
    olen = ctypes.c_uint32(0)
    inbuf = ctypes.create_string_buffer(payload, len(payload)) if payload else None
    rc = lib.chip_exec(cmd, inbuf, len(payload), out, 8192, ctypes.byref(olen))
    produced = bytes(out.raw[:olen.value])
    frame_buf = ctypes.create_string_buffer(1024 * 1024)
    flen = ctypes.c_uint32(0)
    if lib.chip_copy_frames(frame_buf, len(frame_buf), ctypes.byref(flen)) != 0:
        raise RuntimeError("能耗帧超过 1 MiB")
    return rc, produced, _frames(frame_buf.raw[:flen.value])


def _remember_capture(algo, cmd, status, records):
    """Each record is one acquisition. Blocks of that input are joined into one row."""
    global _capture
    if not records or not any(record["frames"] for record in records):
        _capture = None
        return
    traces = []
    headers = []
    per_trace = []
    for record in records:
        parts = [frame["samples"] for frame in record["frames"]]
        traces.append(np.concatenate(parts) if parts else np.zeros(0, dtype=np.int16))
        per_trace.append(len(record["frames"]))
        headers.append(record["frames"][0] if record["frames"] else {})
    _capture = {
        "algo": algo,
        "cmd": int(cmd),
        "status": int(status),
        "inputs": [bytes(record["input"]) for record in records],
        "outputs": [bytes(record["output"]) for record in records],
        "traces": traces,
        "frames_per_trace": per_trace,
        "key": bytes(_loaded_keys.get(algo, b"")),
        "headers": headers,
    }


def _stack_bytes(rows):
    width = max((len(row) for row in rows), default=0)
    out = np.zeros((len(rows), width), dtype=np.uint8)
    lengths = np.empty(len(rows), dtype=np.int32)
    for index, row in enumerate(rows):
        out[index, :len(row)] = np.frombuffer(row, dtype=np.uint8)
        lengths[index] = len(row)
    return out, lengths


def export_npz():
    with _lock:
        cap = _capture
        if not cap or not cap["traces"]:
            raise ValueError("当前没有能耗轨迹")
        rows = [row.copy() for row in cap["traces"]]
        inputs = list(cap["inputs"])
        outputs = list(cap["outputs"])
        headers = list(cap["headers"])
        frames_per_trace = list(cap["frames_per_trace"])
        algo = cap["algo"]
        cmd = cap["cmd"]
        status = cap["status"]
        key = cap["key"]
    width = max(row.size for row in rows)
    traces = np.zeros((len(rows), width), dtype=np.int16)
    lengths = np.empty(len(rows), dtype=np.int32)
    for index, row in enumerate(rows):
        traces[index, :row.size] = row
        lengths[index] = row.size
    plaintexts, _ = _stack_bytes(inputs)
    ciphertexts, output_lengths = _stack_bytes(outputs)
    buf = io.BytesIO()
    np.savez_compressed(
        buf,
        traces=traces,
        trace_lengths=lengths,
        plaintexts=plaintexts,
        outputs=ciphertexts,
        output_lengths=output_lengths,
        frames_per_trace=np.array(frames_per_trace, dtype=np.uint16),
        key=np.frombuffer(key, dtype=np.uint8).copy(),
        clip_count=np.array([header.get("clip_count", 0) for header in headers], dtype=np.uint16),
        trace_id=np.array([header.get("trace_id", 0) for header in headers], dtype=np.uint16),
        op=np.array([header.get("op", 0) for header in headers], dtype=np.uint8),
        cm_flags=np.array([header.get("cm_flags", 0) for header in headers], dtype=np.uint8),
        noise_model=np.array([header.get("noise_model", 0) for header in headers], dtype=np.uint8),
        chip_preset=np.array([header.get("chip_preset", 0) for header in headers], dtype=np.uint8),
        algo=np.array(algo),
        cmd=np.int32(cmd),
        status=np.int32(status),
        lsb_mw=np.float64(0.1),
    )
    return buf.getvalue()


def load_key(body):
    algo = body.get("algo")
    if algo not in IMAGES:
        raise ValueError("未知固件")
    key = _unhex(body.get("key_hex"), "密钥")
    need = next(item["key_bytes"] for item in catalog()["algorithms"] if item["id"] == algo)
    if algo == "aes":
        if len(key) not in (0, 16):
            raise ValueError("AES 密钥是 16 字节；留空则使用固件默认密钥")
    elif len(key) != need:
        raise ValueError(f"密钥长度应为 {need} 字节")
    lib = _library(algo)
    started = time.perf_counter()
    with _lock:
        rc = lib.chip_set_key(ctypes.create_string_buffer(key, len(key)) if key else None, len(key))
        if rc == 0:
            _loaded_keys[algo] = bytes(key)
        pub = ctypes.create_string_buffer(64)
        pn = ctypes.c_uint32(0)
        pub_rc = lib.chip_public_key(pub, 64, ctypes.byref(pn))
    if rc != 0:
        raise RuntimeError("固件拒绝了这把密钥")
    elapsed = round((time.perf_counter() - started) * 1000, 1)
    return {
        "algo": algo,
        "status": 0,
        "elapsed_ms": elapsed,
        "public_key_hex": _hex(bytes(pub.raw[:pn.value])) if pub_rc == 0 and pn.value else "",
    }


def _payload_out(algo, cmd, produced):
    if algo == "aes" and cmd in (2, 3) and len(produced) >= 3 and produced[0] == 0:
        return produced[3:]
    return produced


def _trace_count(body):
    spec = body.get("trace")
    collecting = isinstance(spec, dict) and spec.get("mode") in (1, True, "1")
    count = int(body.get("count") or 1)
    if not collecting:
        return 1
    if not 1 <= count <= 1024:
        raise ValueError("轨迹条数是 1 到 1024")
    return count


def run_op(body):
    algo = body.get("algo")
    if algo not in IMAGES:
        raise ValueError("未知固件")
    cmd = int(body.get("cmd"))
    payload = _unhex(body.get("input_hex"), "输入")
    _check_input(algo, cmd, payload)
    count = _trace_count(body)
    payloads = [payload]
    payloads.extend(os.urandom(len(payload)) for _ in range(count - 1))
    lib = _library(algo)
    started = time.perf_counter()
    with _lock:
        trace_rc = None
        if "trace" in body and body["trace"] is not None:
            cfg = _trace_bytes(body["trace"])
            trace_rc, trace_out, _ = _exec(lib, 0x10, cfg)
            if trace_rc != 0:
                raise RuntimeError(f"能耗配置被拒绝，状态 0x{trace_out[0]:02x}" if trace_out else "能耗配置被拒绝")
        records = []
        rc = 0
        produced = b""
        for index, item in enumerate(payloads):
            rc, produced, frames = _exec(lib, cmd, item)
            if rc != 0:
                raise RuntimeError(f"第 {index + 1} 条被固件拒绝，状态 {rc}")
            records.append({
                "input": item,
                "output": _payload_out(algo, cmd, produced),
                "frames": frames,
            })
        _remember_capture(algo, cmd, rc, records)
        shown = records[0]["frames"]
        for record in records:
            for frame in record["frames"]:
                frame.pop("samples", None)
        first_out = records[0]["output"]
    elapsed = round((time.perf_counter() - started) * 1000, 1)
    return {
        "algo": algo,
        "cmd": cmd,
        "status": rc,
        "count": count,
        "trace_status": trace_rc,
        "elapsed_ms": elapsed,
        "output_hex": _hex(first_out),
        "raw_hex": _hex(produced if count == 1 else first_out),
        "frames": shown,
    }


def _check_input(algo, cmd, payload):
    n = len(payload)
    if n > 8192:
        raise ValueError("固件输入不超过 8192 字节")
    if algo == "aes" and cmd in (2, 3):
        if n < 1 or n > 256:
            raise ValueError("AES 输入是 1 到 256 字节")
        return
    if algo == "sm4" and cmd in (0, 1):
        if n == 0 or n % 16 or n > 256:
            raise ValueError("SM4 输入长度是 16 的倍数，且不超过 256 字节")
        return
    if algo == "rsa" and cmd in (0, 1):
        if n != 128:
            raise ValueError("RSA 输入是 128 字节")
        return
    if algo == "ecc" and cmd == 0 and n == 64:
        return
    if algo == "ecc" and cmd == 1 and n == 32:
        return
    if algo == "ecc" and cmd == 2 and n >= 160:
        return
    if algo == "sm2" and cmd == 0 and n == 32:
        return
    if algo == "sm2" and cmd == 1 and n >= 160:
        return
    if algo == "dilithium" and cmd == 0 and n == 32:
        return
    if algo == "dilithium" and cmd == 1 and n >= 32 + DILITHIUM_SIG:
        return
    raise ValueError("这条命令的输入长度不符合固件要求")


MAX_UPLOAD = 80 * 1024 * 1024


def handle(method, path, raw, headers=None):
    path = urlparse(path).path
    try:
        if method == "POST" and raw is not None and len(raw) > MAX_UPLOAD:
            return _pack(413, {"error": "请求体过大"})
        if method == "GET":
            if path == "/api/health":
                return _pack(200, {"ok": True, "bench": "firmware"})
            if path == "/api/catalog":
                return _pack(200, catalog())
            if path == "/api/examples":
                return _pack(200, _examples())
            if path == "/api/trace.npz":
                return _pack(200, export_npz())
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
        if method != "POST":
            return _pack(405, {"error": "不支持的方法"})
        body = json.loads(raw.decode("utf-8") or "{}")
        if not isinstance(body, dict):
            raise ValueError("请求体必须是 JSON 对象")
        if path == "/api/key":
            return _pack(200, load_key(body))
        if path == "/api/run":
            return _pack(200, run_op(body))
        return _pack(404, {"error": "未知接口"})
    except (json.JSONDecodeError, ValueError, RuntimeError, OSError) as exc:
        return _pack(400, {"error": str(exc)})
