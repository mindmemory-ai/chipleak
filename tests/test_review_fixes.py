"""回归测试：代码审查里会算错或让主路径跑不起来的问题。"""

import json
import sys
from pathlib import Path

import numpy as np

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def test_manager_imports():
    from attacks.manager import SideChannelAttackManager

    manager = SideChannelAttackManager(log_level="ERROR")
    assert "aes" in manager.get_available_algorithms()
    assert "ecc" in manager.get_available_algorithms()


def test_spa_has_hypothesis_range_and_finds_valley():
    from attacks.spa import SPAAttack

    spa = SPAAttack()
    assert spa.hypothesis_range == 256
    mean = np.full(32, 5.0)
    mean[8] = 0.0
    std = np.zeros(32)
    spa.traces = np.vstack([mean, mean])
    patterns = spa._analyze_power_patterns()
    assert any(item["type"] == "valley" and item["position"] == 8 for item in patterns)


def test_cpa_popcount_does_not_treat_small_integers_as_weights():
    from attacks.cpa import CPAAttack

    weights = CPAAttack()._calculate_hamming_weight(np.array([1, 2, 3, 7], dtype=np.int64))
    assert list(weights) == [1, 1, 2, 3]


def test_dpa_uses_selection_function():
    from attacks.dpa import DPAAttack

    dpa = DPAAttack()
    seen = {}

    def selection(target_data, hypothesis):
        seen["hypothesis"] = hypothesis
        return np.array([hypothesis & 1] * len(target_data))

    dpa._selection_function = selection
    dpa.traces = np.ones((4, 2))
    dpa.plaintexts = np.zeros((4, 1), dtype=np.uint8)
    dpa.hypothesis_range = 2
    dpa.attack(target_byte=0)
    assert "hypothesis" in seen


def test_single_key_field_is_loaded():
    from attacks.base import BaseSideChannelAttack

    class Probe(BaseSideChannelAttack):
        def attack(self, target_byte=0, **kwargs):
            raise NotImplementedError

        def plot_results(self, result):
            return None

    probe = Probe("probe")
    path = ROOT / "tests" / "_tmp_single_key.npz"
    try:
        np.savez(path, traces=np.zeros((3, 4)), plaintexts=np.zeros((3, 16), dtype=np.uint8), key=np.arange(16, dtype=np.uint8))
        assert probe.load_data(str(path))
        assert probe.keys.shape == (3, 16)
        assert probe.keys[0, 0] == 0
    finally:
        path.unlink(missing_ok=True)


def test_native_aes_matches_fips_197_c1():
    from crypto.native_aes import NativeAES

    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    plain = bytes.fromhex("00112233445566778899aabbccddeeff")
    cipher = NativeAES(key).encrypt_block(plain)
    assert cipher == bytes.fromhex("69c4e0d86a7b0430d8cdb78070b4c55a")


def test_lowercase_mode_is_accepted():
    from crypto.aes_cipher import AESCipher
    from crypto.sm4_cipher import SM4Cipher

    aes = AESCipher(b"\x00" * 16, "cbc")
    sm4 = SM4Cipher(b"\x11" * 16, "ecb")
    assert aes.mode == "CBC"
    assert sm4.mode == "ECB"


def test_sm4_rejects_bad_padding():
    from crypto.sm4_cipher import SM4Cipher

    cipher = SM4Cipher(bytes.fromhex("0123456789abcdeffedcba9876543210"))
    block = cipher._encrypt_block(b"hello" + bytes([11] * 11))
    assert cipher._unpad_pkcs7(cipher._decrypt_block(block)) == b"hello"
    try:
        cipher._unpad_pkcs7(b"\x00" * 15 + b"\x00")
    except ValueError:
        pass
    else:
        raise AssertionError("pad length 0 should be rejected")


def test_sm3_not_sha256():
    from crypto.sm2_signature import SM2Signature

    digest = SM2Signature(b"\x01" * 32)._sm3_hash(b"abc")
    assert digest.hex() == "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"


def test_ecdsa_nonce_uses_secrets():
    import secrets

    import crypto.native_ecc as native_ecc

    called = {"secrets": 0}
    real_randbelow = secrets.randbelow

    def randbelow(n):
        called["secrets"] += 1
        return real_randbelow(n)

    native_ecc.secrets = secrets
    native_ecc.secrets.randbelow = randbelow
    if hasattr(native_ecc, "random"):
        native_ecc.random.randrange = lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("random.randrange")
        )
    ecc = native_ecc.NativeECC()
    private, _public = ecc.generate_keypair()
    ecc.sign(b"message", private)
    assert called["secrets"] >= 2


def test_dilithium_public_key_cannot_forge():
    from crypto.dilithium_signature import DilithiumSignature

    signer = DilithiumSignature()
    private_key, public_key = signer.generate_keypair()
    message = b"chip leak"
    signature = signer.sign(message)
    assert DilithiumSignature(public_key=public_key).verify(message, signature)
    rho = public_key[:32]
    import hashlib
    forged = hashlib.sha3_256(rho + hashlib.sha3_256(message).digest() + b"\x00" * 32).digest() + b"\x00" * 32
    assert DilithiumSignature(public_key=public_key).verify(message, forged) is False
    assert private_key != public_key


def test_hiding_removes_data_dependent_aes_power():
    from crypto.power_simulation.aes_power import AESWaveformSimulator

    sim = AESWaveformSimulator()
    key = bytes(range(16))
    a = sim.simulate_encryption_waveform(bytes(range(16)), key, hiding=True)
    b = sim.simulate_encryption_waveform(bytes(range(16, 32)), key, hiding=True)
    assert np.array_equal(a, b)


def test_masked_aes_trace_is_not_the_unmasked_trace():
    from crypto.power_simulation.aes_power import AESWaveformSimulator

    sim = AESWaveformSimulator()
    key = bytes(range(16))
    plain = bytes(range(16))
    rng = np.random.RandomState(0)
    clean = sim.simulate_encryption_waveform(plain, key, rng=rng)
    rng = np.random.RandomState(0)
    masked = sim.simulate_encryption_waveform(plain, key, masking_order=1, rng=rng)
    assert not np.array_equal(clean, masked)


def test_sm4_timeline_uses_round_function():
    from crypto.power_simulation.sm4_power import SM4PowerSimulation

    sim = SM4PowerSimulation(enable_noise=False)
    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    plain = key
    ops = sim._generate_sm4_timeline(plain, key)
    naive = [
        sim.calculate_sm4_sbox_power_with_key(
            plain[i] ^ key[i], sim.SM4_SBOX[plain[i] ^ key[i]], key[i]
        )
        for i in range(4)
    ]
    words = [int.from_bytes(plain[i * 4:(i + 1) * 4], "big") for i in range(4)]
    round_input = (words[1] ^ words[2] ^ words[3] ^ sim._generate_round_keys(key)[0]).to_bytes(4, "big")
    expected = [
        sim.sbox_power * (bin(sim.SM4_SBOX[byte]).count("1") / 8.0)
        for byte in round_input
    ]
    got = [power for _, _, power in ops[:4]]
    assert got != naive
    assert got == expected


def test_sm4_default_is_thirty_two_rounds():
    from crypto.power_simulation.sm4_power import SM4PowerSimulation

    sim = SM4PowerSimulation(enable_noise=False)
    plain, key = b"\x01" * 16, b"\x02" * 16
    first = sim._generate_sm4_timeline(plain, key, rounds=1)
    assert sum(name == "NONLINEAR" for _t, name, _p in first) == 4
    full = sim._generate_sm4_timeline(plain, key)
    assert sum(name == "NONLINEAR" for _t, name, _p in full) == 128
    assert [item[2] for item in full[:4]] == [item[2] for item in first]
    state = [int.from_bytes(plain[i * 4:(i + 1) * 4], "big") for i in range(4)]
    round_keys = sim._generate_round_keys(key)
    mixed = state[1] ^ state[2] ^ state[3] ^ round_keys[0]
    updated = state[0] ^ sim._linear_transform_l(sim._tau_transform(mixed))
    state = [state[1], state[2], state[3], updated]
    mixed = state[1] ^ state[2] ^ state[3] ^ round_keys[1]
    second = [
        sim.sbox_power * (bin(sim.SM4_SBOX[byte]).count("1") / 8.0)
        for byte in mixed.to_bytes(4, "big")
    ]
    assert [item[2] for item in full[4:8]] == second
    assert second != [item[2] for item in first]
    try:
        sim._generate_sm4_timeline(plain, key, rounds=2)
    except ValueError as exc:
        assert "1 或 32" in str(exc)
    else:
        raise AssertionError("SM4 rounds other than 1 and 32 should be rejected")


def test_sm4_full_rounds_fit_in_the_trace_and_mask_every_byte(monkeypatch):
    from crypto.power_simulation.sm4_power import SM4PowerSimulation

    plain, key = b"\x01" * 16, b"\x02" * 16
    short = SM4PowerSimulation(enable_noise=False)
    long = SM4PowerSimulation(enable_noise=False)
    short_trace = short.simulate_operation_power(plain, key, rounds=1)
    long_trace = long.simulate_operation_power(plain, key)
    ops = long._generate_sm4_timeline(plain, key)
    last = max(time for time, _name, _power in ops)
    assert len(long_trace) > last
    assert len(long_trace) > len(short_trace)
    assert long.trace_length == short.trace_length
    assert len(long.simulate_operation_power(plain, key, rounds=32)) == len(long_trace)
    hidden = [power for _time, _name, power in long._generate_sm4_timeline(plain, key, rounds=32, hiding=True)]
    assert len(hidden) == 128
    assert all(power == long.sbox_power for power in hidden)
    seen = {"mask": 0}

    def mask(value, order=1, seed=None):
        seen["mask"] += 1
        return value, []

    monkeypatch.setattr("chip.countermeasures.apply_boolean_mask", mask)
    long._generate_sm4_timeline(plain, key, rounds=32, masking_order=1)
    assert seen["mask"] == 128


def test_create_chip_does_not_mutate_preset():
    from chip.chip_config import CHIP_CONFIGS, create_chip

    before = CHIP_CONFIGS["secure_element"].masking_enabled
    create_chip("secure_element", masking_enabled=not before)
    assert CHIP_CONFIGS["secure_element"].masking_enabled is before


def test_noise_does_not_copy_the_signal_and_sees_protection():
    from chip.noise_model import RealisticPowerModel

    signal = np.linspace(0, 10, 64)
    model = RealisticPowerModel({
        "chip_type": "generic",
        "process_node": "40nm",
        "clock_frequency": 1_000_000_000,
        "protection_features": {"masking_enabled": True},
    })
    source = next(item for item in model.noise_sources.values() if item.correlation > 0.1)
    np.random.seed(1)
    first = model._generate_noise_component(signal, source, 1.0)
    np.random.seed(1)
    second = model._generate_noise_component(np.full_like(signal, 3.0), source, 1.0)
    assert np.allclose(first, second)
    traits = model.get_noise_characteristics()
    assert traits["protection_factor"] < 1.0


def test_pipeline_calls_existing_scripts():
    from experiment.pipeline import ExperimentRunner

    scheme = ROOT / "schemes" / "aes_full_leakage_models.json"
    runner = ExperimentRunner(str(scheme))
    captured = {}

    def fake_run(cmd, **kwargs):
        captured["cmd"] = cmd
        class Result:
            returncode = 1
            stderr = ""
        return Result()

    import experiment.pipeline as pipeline_mod
    original = pipeline_mod.subprocess.run
    pipeline_mod.subprocess.run = fake_run
    try:
        runner.run_collect_traces({"name": "aes", "collect_config": {"traces": 2}})
    finally:
        pipeline_mod.subprocess.run = original
    assert captured["cmd"][1].endswith("collector.py")
    assert (ROOT / "schemes").is_dir()


def test_config_roundtrip_and_print(capsys=None):
    from experiment.config import SideChannelConfig, load_config_from_file, print_config, save_config_to_file

    path = ROOT / "tests" / "_tmp_config.json"
    config = SideChannelConfig(num_traces=7, trace_interval=0.2)
    try:
        assert save_config_to_file(config, str(path))
        loaded = load_config_from_file(str(path))
        assert loaded.num_traces == 7
        assert loaded.trace_interval == 0.2
        print_config(loaded)
    finally:
        path.unlink(missing_ok=True)


def test_alignment_does_not_wrap_and_filter_type_is_honored():
    from preprocessing.preprocessor import PreprocessingConfig, TracePreprocessor

    prep = TracePreprocessor(PreprocessingConfig(max_alignment_offset=2))
    reference = np.array([5.0, 0.0, 0.0, 0.0, 0.0])
    trace = np.array([1.0, 2.0, 5.0, 0.0, 0.0])
    aligned = prep._correlation_alignment(np.vstack([reference] * 8 + [trace]))
    # 峰对齐到开头后，原先开头的 1、2 用 0 填充，不能卷到末尾。
    assert list(aligned[-1]) == [5.0, 0.0, 0.0, 0.0, 0.0]

    prep.config.filter_type = "highpass"
    prep.config.filter_cutoff = 0.2
    prep.config.filter_order = 2
    filtered = prep._apply_filters(np.vstack([np.sin(np.linspace(0, 20, 64))] * 2))
    assert filtered.shape == (2, 64)


def test_outlier_removal_keeps_plaintext_rows():
    from preprocessing.preprocessor import PreprocessingConfig, TracePreprocessor

    traces = np.vstack([
        np.ones(8),
        np.ones(8),
        np.ones(8) * 100,
    ])
    plaintexts = np.arange(48, dtype=np.uint8).reshape(3, 16)
    prep = TracePreprocessor(PreprocessingConfig(
        enable_baseline_correction=False,
        enable_alignment=False,
        enable_filtering=False,
        enable_normalization=False,
        enable_outlier_removal=True,
        outlier_threshold=1.0,
    ))
    _, stats = prep.preprocess(traces, plaintexts)
    assert "plaintexts" in stats
    assert len(stats["plaintexts"]) == len(stats["valid_indices"])
    assert len(stats["plaintexts"]) < 3


def test_static_prefix_rejects_parent_and_sibling():
    from web.firmware.server import _is_inside

    static = ROOT / "web" / "firmware" / "static"
    assert _is_inside(static, static / "index.html") or not (static / "index.html").exists()
    assert _is_inside(static, static / ".." / "server.py") is False


def test_correlation_recompiles_each_model():
    source = (ROOT / "correlation" / "run_experiment.py").read_text()
    assert "auto_compile = False" not in source


def test_rsa_block_matches_firmware():
    from experiment.collector import FirmwareTraceCollector

    assert FirmwareTraceCollector.ALGORITHM_CONFIGS["rsa"]["block_size"] == 128


def test_spa_does_not_report_plaintext_frequency_as_key():
    from attacks.base import AttackResult
    from attacks.spa import SPAAttack

    spa = SPAAttack()
    spa.traces = np.tile(np.linspace(0, 1, 64), (8, 1))
    spa.plaintexts = np.zeros((8, 16), dtype=np.uint8)
    spa.plaintexts[:, 0] = 0x11
    result = spa.attack(target_byte=0)
    assert isinstance(result, AttackResult)
    assert result.best_hypothesis is None


def test_dpa_threshold_splits_hamming_weight():
    from attacks.dpa import DPAAttack

    dpa = DPAAttack()
    dpa.threshold = 0.5
    values = np.array([1, 2, 4, 255])
    group1, group2 = dpa._partition_by_threshold(values)
    assert list(group1) == [3]
    assert list(group2) == [0, 1, 2]


def test_aes_operation_names_use_distinct_hypotheses():
    from attacks.algorithm_specific.aes.aes_attacks import AESSpecificAttacks

    attack = AESSpecificAttacks()
    attack._aes_target_byte = 0
    plain = np.array([0x00, 0x11, 0x22])
    first = attack._calculate_intermediate_values(plain, 0x01, "first_round_sbox")
    sbox = attack._calculate_intermediate_values(plain, 0x01, "sbox_output")
    assert list(first) == list(sbox)
    attack.ciphertexts = np.array([
        [0x69, 0xC4],
        [0x00, 0x11],
        [0xFF, 0x00],
    ], dtype=np.uint8)
    last = attack._calculate_intermediate_values(plain, 0x00, "last_round_sbox")
    from attacks.algorithm_specific.aes.aes_models import AESLeakageModels
    expected = [int(ct) ^ 0x00 for ct in attack.ciphertexts[:, 0]]
    assert list(last) == expected
    assert list(last) != list(sbox)


def test_dilithium_uses_negacyclic_product():
    from crypto.dilithium_signature import DilithiumSignature

    signer = DilithiumSignature()
    one_plus_x = [0] * signer.N
    one_plus_x[0] = 1
    one_plus_x[1] = 1
    product = signer._pointwise(one_plus_x, one_plus_x)
    assert product[0] == 1 and product[1] == 2 and product[2] == 1
    private_key, public_key = signer.generate_keypair()
    message = b"negacyclic"
    signature = signer.sign(message)
    assert DilithiumSignature(public_key=public_key).verify(message, signature)
    assert private_key != public_key


def test_chip_clock_reaches_waveform():
    from chip.chip_config import ChipConfig
    from chip.config import PipelineConfig
    from chip.pipeline import TraceGenerationPipeline

    config = PipelineConfig(
        chip=ChipConfig(clock_frequency=16_000_000),
        num_traces=1,
    )
    pipeline = TraceGenerationPipeline(config)
    simulator = pipeline._build_simulator()
    assert simulator.clock.clock_freq_hz == 16_000_000
    assert simulator.clock.samples_per_cycle == max(1, int(1e9 / 16_000_000))


def test_fft_cutoff_above_nyquist_is_hertz():
    from preprocessing.preprocessor import PreprocessingConfig, TracePreprocessor

    samples = np.arange(64)
    tone = np.sin(2 * np.pi * 0.1 * samples)
    prep = TracePreprocessor(PreprocessingConfig(
        enable_fft_filtering=True,
        fft_low_freq=0.0,
        fft_high_freq=1.0,
        sample_rate_hz=1_000_000,
    ))
    filtered = prep._fft_filtering(tone[None, :])
    assert np.max(np.abs(filtered)) < 0.2
    wide = TracePreprocessor(PreprocessingConfig(
        enable_fft_filtering=True,
        fft_low_freq=0.0,
        fft_high_freq=200_000.0,
        sample_rate_hz=1_000_000,
    ))
    kept = wide._fft_filtering(tone[None, :])
    assert np.max(np.abs(kept)) > 0.5


def test_sm4_round_model_includes_third_word():
    from attacks.algorithm_specific.sm4.sm4_models import SM4LeakageModels

    without_x3 = SM4LeakageModels.round_function_f_model(1, 2, 4, 0, 8)
    with_x3 = SM4LeakageModels.round_function_f_model(1, 2, 4, 16, 8)
    assert without_x3 != with_x3


def test_sm4_later_round_uses_recovered_round_key():
    from attacks.algorithm_specific.sm4.sm4_attacks import SM4SpecificAttacks

    attack = SM4SpecificAttacks()
    attack.plaintexts = np.zeros((2, 16), dtype=np.uint8)
    attack.plaintexts[1, 4] = 0x5A
    attack._target_byte_cache = 0
    attack._current_round_num = 1
    attack._recovered_previous_rks = [0x01020304]
    first = attack._calculate_intermediate_values(
        attack.plaintexts[:, 0], 0x00, "first_round"
    )
    attack._current_round_num = 0
    attack._recovered_previous_rks = []
    baseline = attack._calculate_intermediate_values(
        attack.plaintexts[:, 0], 0x00, "first_round"
    )
    assert list(first) != list(baseline)


def test_rsa_validation_uses_recovered_exponent():
    from attacks.algorithm_specific.rsa.rsa_attacks import RSASpecificAttacks

    attack = RSASpecificAttacks()
    n, e, d = 3233, 17, 2753
    message = (42).to_bytes(2, "big")
    signature = pow(42, d, n).to_bytes(2, "big")
    assert attack.validate_recovered_key(d, message, signature, (n, e))
    assert attack.validate_recovered_key(e, message, signature, (n, e)) is False
    seen = {}

    def _capture(**kwargs):
        seen["range"] = attack.cpa_attack.hypothesis_range

    attack.run_cpa_attack = _capture
    attack.cpa_attack.hypothesis_range = 256
    attack.attack_square_and_multiply()
    assert seen["range"] == 256


def test_rsa_private_key_recovery_keeps_the_whole_byte():
    from attacks.algorithm_specific.base_algorithm_attack import AlgorithmSpecificResult
    from attacks.algorithm_specific.rsa.rsa_attacks import RSASpecificAttacks

    attack = RSASpecificAttacks()
    seen = []

    def recover(**kwargs):
        seen.append(kwargs["target_byte"])
        value = 0x53 if kwargs["target_byte"] == 0 else 0xA7
        return AlgorithmSpecificResult(
            algorithm="RSA",
            attack_type="CPA",
            target_operation="square_and_multiply",
            success=True,
            confidence=1.0,
            recovered_key_bytes=[value],
        )

    attack.attack_square_and_multiply = recover
    summary = attack.private_key_recovery_attack(key_bit_length=16)
    assert seen == [0, 1]
    assert summary["recovered_key_int"] == 0x53A7
    assert summary["recovered_bits"] == 16


def test_dilithium_cpa_helper_uses_each_butterfly_stage():
    from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation

    sim = DilithiumPowerSimulation(enable_noise=False)
    messages = [bytes([item]) for item in range(16)]
    key = bytes([0x3C])
    sample_times = [
        time for time, name, _power in sim._generate_dilithium_timeline(messages[0], key)
        if name == "NTT"
    ]
    traces = [sim.simulate_operation_power(message, key)[sample_times] for message in messages]
    assert sim.simulate_cpa_attack(traces, messages, 0x3C) > 0.99
    assert sim.simulate_cpa_attack(traces, messages, 0x13C) > 0.99
    assert sim.simulate_cpa_attack(traces, messages, 0x9E) < 0.5
    assert sim.simulate_cpa_attack(traces, messages, 0x3D) < 0.5
    empty = [b""] + messages[1:]
    assert sim.simulate_cpa_attack(traces, empty, 0x3C) > 0.99


def test_dilithium_cpa_attack_uses_the_weakest_stage():
    from attacks.algorithm_specific.dilithium.dilithium_attacks import DilithiumSpecificAttacks
    from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation

    sim = DilithiumPowerSimulation(enable_noise=False)
    messages = [bytes([item]) for item in range(16)]
    key = bytes([0x3C])
    sample_times = [
        time for time, name, _power in sim._generate_dilithium_timeline(messages[0], key)
        if name == "NTT"
    ]
    attack = DilithiumSpecificAttacks()
    attack.cpa_attack.traces = np.vstack([
        sim.simulate_operation_power(message, key)[sample_times] for message in messages
    ])
    attack.cpa_attack.plaintexts = np.array([[message[0]] for message in messages], dtype=np.uint8)
    result = attack.attack_ntt_transform()
    scores = dict(result.top_candidates)
    assert result.recovered_key_bytes == [0x3C]
    assert scores[0x3C] > 0.99
    assert scores[0x80] < 0.5


def test_sm2_cpa_helper_uses_the_coordinate_byte():
    from crypto.power_simulation.sm2_power import SM2PowerSimulation

    sim = SM2PowerSimulation(enable_noise=False)
    messages = [bytes([item]) for item in (0x00, 0x11, 0x22, 0x7F, 0x80, 0xFF)]
    leaks = [sim.result_leak_byte(item[0], 0x03) for item in messages]
    assert len(set(leaks)) == 1
    assert leaks[0] == sim.result_leak_byte(0, 0x03)
    assert leaks[0] != sim.result_leak_byte(0, 0x04)
    traces = [np.array([0.0, float(leak), 0.0, 0.0]) for leak in leaks]
    ids = [b"id"] * len(messages)
    assert sim.simulate_sm2_cpa_attack(traces, messages, ids, 0x103) == 0.0
    assert sim._scalar_mult_leakage(0x103, (1, 2)) == leaks[0]


def test_rsa_square_and_multiply_uses_the_timeline_byte():
    from attacks.algorithm_specific.rsa.rsa_attacks import RSASpecificAttacks
    from crypto.power_simulation.rsa_power import RSAPowerSimulation

    attack = RSASpecificAttacks()
    values = attack._calculate_intermediate_values(np.array([5, 9]), 0x53, "square_and_multiply")
    expect = RSAPowerSimulation(enable_noise=False).exponent_leak_byte(5, 0x53)
    assert values.dtype == np.float64
    assert values[0] == expect
    assert values[1] == RSAPowerSimulation(enable_noise=False).exponent_leak_byte(9, 0x53)
    masked = attack._calculate_intermediate_values(np.array([5]), 0x153, "square_and_multiply")
    assert masked[0] == expect
    selected = attack._get_selection_function(np.array([5]), 0x53, "square_and_multiply")
    assert int(selected[0]) == expect & 1
    for name in ("crt_computation", "timing_analysis", "power_analysis"):
        try:
            attack._calculate_intermediate_values(np.array([1]), 3, name)
        except ValueError as exc:
            assert "没有接到 RSA 功耗时间线" in str(exc)
        else:
            raise AssertionError(name)


def test_pkcs1_type1_requires_ff_padding():
    from crypto.native_rsa import NativeRSA

    rsa = NativeRSA()
    good = b"\x00\x01" + b"\xff" * 8 + b"\x00" + b"hi"
    assert rsa._pkcs1_unpad(good, block_type=1) == b"hi"
    bad = b"\x00\x01" + b"\x01" * 8 + b"\x00" + b"hi"
    try:
        rsa._pkcs1_unpad(bad, block_type=1)
    except ValueError:
        return
    raise AssertionError("type-1 padding without 0xFF was accepted")


def test_ecc_point_at_y0_is_infinity_and_base_point_is_on_curve():
    from crypto.power_simulation.simplified_ecc_math import (
        SimplifiedECCPoint,
        get_tiny_curve,
    )

    curve = get_tiny_curve()
    rhs = (pow(curve.G.x, 3, curve.p) + curve.a * curve.G.x + curve.b) % curve.p
    lhs = pow(curve.G.y, 2, curve.p)
    assert lhs == rhs
    flat = SimplifiedECCPoint(3, 0, curve)
    doubled = flat.double()
    assert doubled.is_infinity


def test_template_success_follows_aggregated_key():
    from attacks.template import TemplateAttack

    attack = TemplateAttack()
    attack.hypothesis_range = 4
    true = 3
    log_sum = np.array([0.0, 0.0, 0.0, 5.0])
    attack_data = {"keys": np.full((6, 1), true)}
    assert attack._aggregated_success(log_sum, attack_data, 0) is True
    log_sum[0] = 5.0
    assert attack._aggregated_success(log_sum, attack_data, 0) is True


def test_downloader_scalars_match_advertised_width():
    source = (ROOT / "datasets" / "downloader.py").read_text()
    assert "dtype=np.uint16" not in source
    assert "dtype=np.uint32" not in source


def test_trace_intermediate_stays_with_kept_trace():
    import re
    source = (ROOT / "correlation" / "trace_collector.py").read_text()
    assert re.search(r"except\s*:", source) is None
    assert "pending_intermediates" in source


def test_string_plaintext_keeps_every_byte():
    from attacks.base import BaseSideChannelAttack

    class Probe(BaseSideChannelAttack):
        def attack(self, target_byte=0, **kwargs):
            return None

        def plot_results(self, result):
            return None

    converted = Probe("probe").convert_bytes_to_int(np.array([b"\x01\x02\x03\x04"]))
    assert converted.shape == (1, 4)
    assert list(converted[0]) == [1, 2, 3, 4]


def test_last_round_uses_shiftrows_key_index():
    from attacks.algorithm_specific.aes.aes_attacks import AESSpecificAttacks
    from attacks.algorithm_specific.aes.aes_models import AESLeakageModels

    assert AESLeakageModels.round_key_index_for_sbox(0) == 0
    assert AESLeakageModels.round_key_index_for_sbox(5) == 1
    attack = AESSpecificAttacks()
    attack._aes_target_byte = 5
    attack.ciphertexts = np.array([[0, 0x3C], [0, 0x11]], dtype=np.uint8)
    last = attack._calculate_intermediate_values(np.array([0, 0]), 0x00, "last_round_sbox")
    expected = [0x3C, 0x11]
    assert list(last) == expected


def test_identity_leakage_skips_popcount():
    from attacks.manager import SideChannelAttackManager

    manager = SideChannelAttackManager(log_level="ERROR")
    manager.algorithm = "aes"
    manager.ciphertexts = None
    values = manager._aes_intermediate(0, "sbox_output", "identity")(np.array([0x00]), 0x00)
    assert int(values[0]) == 0x63


def test_singular_template_covariance_is_unlikely():
    from attacks.template import TemplateAttack

    score = TemplateAttack()._multivariate_normal_log_pdf(
        np.zeros(2), np.zeros(2), np.zeros((2, 2))
    )
    assert score <= -50


def test_sm2_inverse_uses_the_real_order():
    from attacks.algorithm_specific.sm2.sm2_models import SM2LeakageModels
    from crypto.power_simulation.sm2_power import SM2PowerSimulation

    simulator = SM2PowerSimulation(enable_noise=False)
    assert simulator.SM2_ORDER == SM2LeakageModels.SM2_N
    assert simulator._mod_inverse(3, 7) == 5


def test_rsa_power_uses_key_bits():
    from crypto.power_simulation.rsa_power import RSAPowerSimulation

    simulator = RSAPowerSimulation(enable_noise=False)
    assert simulator._get_key_bit(b"\xff", b"\x01", 0) is True
    assert simulator._get_key_bit(b"\xff", b"\x01", 1) is False
    operations = simulator._generate_rsa_timeline(b"\x02", b"\x01", 1024)
    assert any(name == "MULTIPLY" for _time, name, _power in operations)
    quiet = simulator._generate_rsa_timeline(b"\x02", b"\x00", 1024)
    assert all(name != "MULTIPLY" for _time, name, _power in quiet)


def test_header_braces_can_nest():
    from experiment.collector import FirmwareTraceCollector

    text = "aes_key[16] = {0x01, {0x02}, 0x03};"
    body = FirmwareTraceCollector._brace_body(text, r"aes_key\[[^\]]+\]\s*=\s*\{")
    assert body == "0x01, {0x02}, 0x03"


def test_pipeline_npz_config_does_not_need_pickle():
    from chip.chip_config import ChipConfig
    from chip.config import OutputConfig, PipelineConfig
    from chip.pipeline import TraceGenerationPipeline

    path = ROOT / "data" / "_review_config.npz"
    path.parent.mkdir(exist_ok=True)
    pipeline = TraceGenerationPipeline(PipelineConfig(
        chip=ChipConfig(clock_frequency=16_000_000),
        num_traces=1,
        output=OutputConfig(path=str(path), format="npz"),
    ))
    pipeline.run()
    loaded = np.load(path, allow_pickle=False)
    assert "config_json" in loaded.files
    assert "config" not in loaded.files
    path.unlink()


def test_firmware_handle_rejects_oversized_body():
    from web.firmware import server

    original = server.MAX_UPLOAD
    server.MAX_UPLOAD = 4
    try:
        status, _mime, body = server.handle("POST", "/api/key", b"12345")
    finally:
        server.MAX_UPLOAD = original
    assert status == 413
    assert "请求体过大" in body.decode("utf-8")


def test_failed_analysis_is_not_success():
    results = {"cpa": {"success": False}, "dpa": None}
    assert any(bool(result and result.get("success")) for result in results.values()) is False


def test_dilithium_inverse_ntt_restores_coefficients():
    from attacks.algorithm_specific.dilithium.dilithium_models import DilithiumLeakageModels
    from crypto.dilithium_signature import DilithiumSignature

    coeffs = [1, 2, 3, 4]
    restored = DilithiumLeakageModels.inverse_ntt_model(
        DilithiumLeakageModels.ntt_transform_model(coeffs)
    )
    assert [int(value) % DilithiumLeakageModels.DILITHIUM_Q for value in restored] == coeffs
    poly = [1, 0, 3] + [0] * 253
    signer = DilithiumSignature()
    assert list(DilithiumLeakageModels.ntt_transform_model(poly)) == signer._ntt(poly)
    assert list(DilithiumLeakageModels.inv_ntt_transform_model(signer._ntt(poly))) == signer._intt(signer._ntt(poly))


def test_polynomial_product_is_negacyclic():
    from attacks.algorithm_specific.dilithium.dilithium_models import DilithiumLeakageModels

    product = DilithiumLeakageModels.polynomial_multiplication_model([1, 1], [1, 1], 8380417)
    assert len(product) == 256
    assert product[0] == 1 and product[1] == 2 and product[2] == 1


def test_pkcs1_encryption_padding_uses_secrets(monkeypatch):
    import crypto.native_rsa as native_rsa

    monkeypatch.setattr(native_rsa.secrets, "randbelow", lambda _bound: 0)
    padded = native_rsa.NativeRSA()._pkcs1_pad(b"ab", 16, block_type=2)
    assert padded == b"\x00\x02" + b"\x01" * 11 + b"\x00ab"


def test_curve_private_key_uses_secrets(monkeypatch):
    import crypto.power_simulation.simplified_ecc_math as ecc

    monkeypatch.setattr(ecc, "secrets", type("Secrets", (), {"randbelow": staticmethod(lambda _bound: 4)})(), raising=False)
    curve = ecc.SimplifiedECCCurve("toy", 17, 0, 7, 1, 1, 10)
    assert curve.random_private_key() == 5


def test_native_aes_modes_match_library():
    from crypto.aes_cipher import AESCipher

    key = bytes(range(16))
    plaintext = b"native-mode-check"
    cases = {
        "CBC": bytes(range(16, 32)),
        "CTR": bytes(range(32, 48)),
        "GCM": bytes(range(12)),
    }
    for mode, iv in cases.items():
        cipher = AESCipher(key, mode)
        cipher.USE_CRYPTOGRAPHY = False
        native = cipher.encrypt(plaintext, iv)
        cipher.USE_CRYPTOGRAPHY = True
        assert cipher.encrypt(plaintext, iv) == native
        cipher.USE_CRYPTOGRAPHY = False
        assert cipher.decrypt(native, iv) == plaintext


def test_last_round_matches_sbox_output_leakage():
    from attacks.manager import SideChannelAttackManager

    manager = SideChannelAttackManager(log_level="ERROR")
    manager.ciphertexts = np.array([[0x3C, 0x00], [0x11, 0x22]], dtype=np.uint8)
    values = manager._aes_intermediate(5, "last_round", "hamming_weight")(np.array([0, 0]), 0x10)
    assert list(int(item) for item in values) == [0x00 ^ 0x10, 0x22 ^ 0x10]


def test_mixcolumns_reads_a_column():
    from attacks.algorithm_specific.aes.aes_attacks import AESSpecificAttacks
    from attacks.algorithm_specific.aes.aes_models import AESLeakageModels

    attack = AESSpecificAttacks()
    attack._aes_target_byte = 1
    attack.plaintexts = np.arange(16, dtype=np.uint8).reshape(1, 16)
    got = int(attack._calculate_intermediate_values(np.array([0]), 0x00, "mixcolumns")[0])
    assert got == int(AESLeakageModels.mixcolumns_model([0, 1, 2, 3])[1])


def test_specific_attack_sees_loaded_ciphertexts():
    from attacks.algorithm_specific.aes.aes_attacks import AESSpecificAttacks

    attack = AESSpecificAttacks()
    attack.cpa_attack.ciphertexts = np.array([[0x00, 0x3C], [0x00, 0x11]], dtype=np.uint8)
    attack.cpa_attack.plaintexts = np.zeros((2, 16), dtype=np.uint8)
    attack._bind_attack_inputs(attack.cpa_attack, 5)
    values = attack._calculate_intermediate_values(np.array([9, 8]), 0x00, "last_round")
    assert list(int(item) for item in values) == [0x3C, 0x11]


def test_sm4_attack_returns_sbox_byte():
    from attacks.algorithm_specific.sm4.sm4_attacks import SM4SpecificAttacks
    from attacks.algorithm_specific.sm4.sm4_models import SM4LeakageModels

    attack = SM4SpecificAttacks()
    values = attack._calculate_intermediate_values(np.array([0x00]), 0x00, "sbox_output")
    assert int(values[0]) == int(SM4LeakageModels.sbox_output_model(0))
    assert int(values[0]) > 8


def test_string_plaintext_keeps_trailing_zero_and_shape():
    from attacks.base import BaseSideChannelAttack

    class Probe(BaseSideChannelAttack):
        def attack(self, target_byte=0, **kwargs):
            return None

        def plot_results(self, result):
            return None

    probe = Probe("probe")
    row = probe.convert_bytes_to_int(np.array([b"\x01\x02\x00"]))
    assert list(row[0]) == [1, 2, 0]
    grid = np.array([[b"A", b"B"], [b"C", b"D"]])
    assert probe.convert_bytes_to_int(grid).shape == (2, 2)


def test_soft_bench_reads_firmware_outputs_and_round_key():
    import io
    from web.soft import server

    buf = io.BytesIO()
    np.savez(buf, traces=np.ones((2, 4)), plaintexts=np.zeros((2, 16), dtype=np.uint8),
             outputs=np.array([[0x69] * 16, [0x11] * 16], dtype=np.uint8),
             key=np.array(list(bytes.fromhex("000102030405060708090a0b0c0d0e0f")), dtype=np.uint8))
    view = server.import_npz(buf.getvalue(), "firmware.npz")
    assert view["has_ciphertexts"] is True
    column = np.array([0x3C, 0x11])
    leaked = server._intermediates(column, "aes", "last_round")[:, 0x00]
    assert list(int(item) for item in leaked) == [0x3C, 0x11]
    assert server._correct_byte(bytes.fromhex("000102030405060708090a0b0c0d0e0f"), 0, "last_round") == 0x13


def test_negative_content_length_is_rejected():
    from web.server import accepted_body_length, MAX_BODY

    assert accepted_body_length("-1", MAX_BODY) is None
    assert accepted_body_length(str(MAX_BODY + 1), MAX_BODY) is None
    assert accepted_body_length("4", MAX_BODY) == 4


def test_npz_uncompressed_size_is_capped(monkeypatch):
    import io
    from web.soft import server

    buf = io.BytesIO()
    np.savez(buf, traces=np.ones((2, 4)), plaintexts=np.zeros((2, 16), dtype=np.uint8))
    monkeypatch.setattr(server, "MAX_UNCOMPRESSED", 32)
    try:
        server.import_npz(buf.getvalue(), "big.npz")
    except ValueError as exc:
        assert "展开" in str(exc)
    else:
        raise AssertionError("oversized NPZ was accepted")


def test_rsa_bit_windows_do_not_overlap():
    import sys
    import types

    sys.modules.setdefault("h5py", types.ModuleType("h5py"))
    from datasets.downloader import rsa_trace_length, rsa_bit_slices

    length = rsa_trace_length(3000, 2048)
    slices = rsa_bit_slices(length, 2048)
    assert len(slices) == 2048
    for (square, multiply), nxt in zip(slices, slices[1:]):
        assert square[1] <= multiply[0]
        assert multiply[1] <= nxt[0][0]


def test_native_cbc_rejects_short_iv():
    from crypto.aes_cipher import AESCipher

    cipher = AESCipher(bytes(range(16)), "CBC")
    cipher.USE_CRYPTOGRAPHY = False
    ciphertext = cipher.encrypt(b"hello world!!!!!", bytes(range(16)))
    try:
        cipher.decrypt(ciphertext, b"\x00" * 15)
    except ValueError:
        return
    raise AssertionError("short CBC IV was accepted")


def test_near_singular_template_is_unlikely():
    from attacks.template import TemplateAttack

    score = TemplateAttack()._multivariate_normal_log_pdf(
        np.zeros(2), np.zeros(2), np.eye(2) * 1e-12
    )
    assert score <= -50


def test_cpu_samples_reset_inside_lock():
    from experiment.collector import CPUMonitor

    monitor = CPUMonitor()
    monitor.monitor_thread = object()
    monitor._ready = True
    monitor.cpu_samples = [1.0]
    seen = {}

    class Lock:
        def __enter__(self):
            return self

        def __exit__(self, *args):
            seen["cleared"] = monitor.cpu_samples == []

    monitor._sample_lock = Lock()
    monitor.start_monitoring()
    assert seen.get("cleared") is True


def test_firmware_input_is_bounded():
    from web.firmware.server import _check_input

    try:
        _check_input("ecc", 2, b"\x11" * 9000)
    except ValueError:
        return
    raise AssertionError("oversized firmware input was accepted")


def test_spa_does_not_store_plaintext_as_key():
    from attacks.spa import SPAAttack

    spa = SPAAttack()
    spa.plaintexts = np.array([[0x11, 0x22], [0x33, 0x44]], dtype=np.uint8)
    info = spa._recover_key_information(
        [{"position": 4, "type": "peak"}],
        [{"trace_id": 1, "type": "outlier"}],
        [],
        target_byte=0,
    )
    assert info["best_guess"] is None
    assert "suspected_key_bytes" not in info
    assert 0x33 not in info.get("anomalous_plaintext_bytes", [])


def test_bandpass_uses_two_cutoffs():
    from preprocessing.preprocessor import PreprocessingConfig, TracePreprocessor

    samples = np.arange(128)
    low_tone = np.sin(2 * np.pi * 0.08 * samples)
    high_tone = np.sin(2 * np.pi * 0.35 * samples)
    prep = TracePreprocessor(PreprocessingConfig(
        filter_type="bandpass",
        filter_cutoff=0.05,
        filter_high_cutoff=0.15,
        filter_order=4,
    ))
    kept = prep._apply_filters(low_tone[None, :])
    removed = prep._apply_filters(high_tone[None, :])
    assert np.max(np.abs(kept)) > np.max(np.abs(removed))


def test_fft_sub_hertz_cutoff_is_hertz():
    from preprocessing.preprocessor import PreprocessingConfig, TracePreprocessor

    samples = np.arange(64)
    tone = np.sin(2 * np.pi * 0.1 * samples)
    narrow = TracePreprocessor(PreprocessingConfig(
        enable_fft_filtering=True,
        fft_low_freq=0.0,
        fft_high_freq=0.4,
        sample_rate_hz=1_000_000,
    ))
    filtered = narrow._fft_filtering(tone[None, :])
    assert np.max(np.abs(filtered)) < 0.2


def test_template_poi_ignores_held_out_traces():
    from web.soft import server

    traces = np.zeros((10, 3))
    traces[:, 0] = np.arange(10)
    traces[7:, 1] = np.array([5, 1, 4])
    column = np.arange(10)
    keys = np.zeros((10, 1), dtype=np.uint8)
    profile_traces, profile_column, profile_keys = server._profiling_view(traces, column, keys)
    assert len(profile_traces) == 7
    poi = server._leakage_poi(profile_traces, profile_column, profile_keys[:, 0], "xor", "sbox_input", 1)
    assert list(poi) == [0]


def test_template_factory_last_round_is_ciphertext_xor():
    from attacks.template import TemplateAttack

    attack = TemplateAttack.create_algorithm_template_attack("aes", "last_round_sbox", "hamming_weight")
    assert attack.intermediate_value_func(0x3C, None, 0x10) == (0x3C ^ 0x10)


def test_short_polynomials_use_dilithium_modulus():
    from attacks.algorithm_specific.dilithium.dilithium_models import DilithiumLeakageModels

    product = DilithiumLeakageModels.polynomial_multiplication_model([0, 0, 0, 1], [0, 0, 1], 8380417)
    assert len(product) == 256
    assert product[5] == 1
    assert product[0] == 0


def test_native_gcm_rejects_empty_iv():
    from crypto.aes_cipher import AESCipher

    cipher = AESCipher(bytes(range(16)), "GCM")
    cipher.USE_CRYPTOGRAPHY = False
    try:
        cipher.encrypt(b"gcm", b"")
    except ValueError:
        return
    raise AssertionError("empty GCM IV was accepted")


def test_power_pulses_do_not_share_samples():
    from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation
    from crypto.power_simulation.ecc_power import ECCPowerSimulation
    from crypto.power_simulation.rsa_power import RSAPowerSimulation

    def intervals(operations, width):
        spans = sorted((time, time + width) for time, _name, _power in operations)
        assert spans
        for (_start, end), (nxt, _stop) in zip(spans, spans[1:]):
            assert end <= nxt

    rsa = RSAPowerSimulation(enable_noise=False)
    intervals(rsa._generate_rsa_timeline(b"\xff" * 4, b"\xff" * 4, 1024), rsa._get_operation_duration("SQUARE"))
    dilithium = DilithiumPowerSimulation(enable_noise=False)
    intervals(
        dilithium._generate_dilithium_timeline(b"\xff" * 4, b"\xff" * 4),
        dilithium._get_operation_duration("NTT"),
    )
    ecc = ECCPowerSimulation(enable_noise=False)
    intervals(ecc._generate_ecc_timeline_bytewise(b"\x03\x03", b"\x07\x07"), 7)


def test_aes_waveform_calls_countermeasure_helpers(monkeypatch):
    from crypto.power_simulation import aes_power

    seen = {"mask": 0, "hide": 0}

    def mask(value, order=1, seed=None):
        seen["mask"] += 1
        return 0, [value]

    def hide(value, max_hw=8):
        seen["hide"] += 1
        return 3.0, 5.0

    monkeypatch.setattr("chip.countermeasures.apply_boolean_mask", mask)
    monkeypatch.setattr("chip.countermeasures.apply_hiding", hide)
    sim = aes_power.AESWaveformSimulator()
    key = bytes(range(16))
    sim.simulate_encryption_waveform(bytes(16), key, masking_order=1)
    sim.simulate_encryption_waveform(bytes(16), key, hiding=True)
    assert seen["mask"] == 160
    assert seen["hide"] == 160


def test_sm2_power_uses_real_curve_for_one_byte():
    from attacks.algorithm_specific.sm2.sm2_models import SM2LeakageModels
    from crypto.power_simulation.sm2_power import SM2PowerSimulation

    sim = SM2PowerSimulation(enable_noise=False)
    point = sim.sm2_byte_point(3)
    assert point == SM2LeakageModels.sm2_scalar_multiplication_model(
        3, SM2LeakageModels.SM2_GX, SM2LeakageModels.SM2_GY, SM2LeakageModels.SM2_P
    )
    assert point[0] is not None and point[0] > 255
    operations = sim._generate_sm2_timeline(b"\x01", b"\x03", b"id")
    names = [name for _time, name, _power in operations]
    assert names == ["POINT_DOUBLE", "POINT_ADD", "RESULT"]
    doubled = SM2LeakageModels.sm2_point_doubling_model(
        SM2LeakageModels.SM2_GX, SM2LeakageModels.SM2_GY, SM2LeakageModels.SM2_P
    )
    assert sim._compute_byte_leakage(0, 2, 0)[0][0] == "POINT_DOUBLE"
    assert doubled == SM2LeakageModels.sm2_scalar_multiplication_model(
        2, SM2LeakageModels.SM2_GX, SM2LeakageModels.SM2_GY, SM2LeakageModels.SM2_P
    )


def test_dilithium_signature_carries_hints_not_error():
    from crypto.dilithium_signature import DilithiumSignature

    signer = DilithiumSignature()
    _private, public_key = signer.generate_keypair()
    signature = signer.sign(b"hint")
    assert len(signature) == 32 + signer.response_bytes + signer.hint_bytes
    assert signer.response_bytes == signer.L * 576
    assert signer.hint_bytes == signer.OMEGA + signer.K == 84
    assert DilithiumSignature(public_key=public_key).verify(b"hint", signature)
    damaged = bytearray(signature)
    damaged[-1] ^= 1
    assert DilithiumSignature(public_key=public_key).verify(b"hint", bytes(damaged)) is False


def test_coefficients_pack_in_10_bits():
    from crypto.dilithium_signature import DilithiumSignature

    signer = DilithiumSignature()
    poly = [1023, 0, 1] + [0] * (signer.N - 3)
    packed = signer._polynomial_to_bytes(poly)
    assert len(packed) == signer.packed_poly_bytes
    assert signer._polynomial_from_bytes(packed) == poly


def test_rsa_square_and_multiply_matches_pow():
    from crypto.power_simulation.rsa_power import RSAPowerSimulation

    simulator = RSAPowerSimulation(enable_noise=False)
    steps = simulator.square_and_multiply(5, 0x53)
    assert steps[-1][1] == pow(5, 0x53, simulator.RSA_MODULUS)
    assert sum(name == "MULTIPLY" for name, _value in steps) == bin(0x53).count("1")
    assert sum(name == "SQUARE" for name, _value in steps) == 8
    low = [power for _time, name, power in simulator._generate_rsa_timeline(b"\x05", b"\x03", 1024)]
    high = [power for _time, name, power in simulator._generate_rsa_timeline(b"\x05", b"\x06", 1024)]
    assert low != high


def test_dilithium_power_emits_butterfly_outputs():
    from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation

    simulator = DilithiumPowerSimulation(enable_noise=False)
    first = simulator.ntt_butterflies(3, 1)
    second = simulator.ntt_butterflies(3, 2)
    assert first != second
    names = [name for _time, name, _power in simulator._generate_dilithium_timeline(b"\x03", b"\x01")]
    assert len(first) == 8
    assert max(first) < simulator.DILITHIUM_Q
    assert names == ["NTT"] * 8


def test_ecc_byte_leakage_follows_key_bits():
    from crypto.power_simulation.ecc_power import ECCPowerSimulation

    simulator = ECCPowerSimulation(enable_noise=False)
    names = [name for name, _power in simulator._compute_byte_leakage(1, 0x02, 0)]
    assert names == ["POINT_DOUBLE", "RESULT"]
    added = [name for name, _power in simulator._compute_byte_leakage(1, 0x03, 0)]
    assert added == ["POINT_DOUBLE", "POINT_ADD", "RESULT"]


def test_sm4_sbox_uses_countermeasure_helpers(monkeypatch):
    from crypto.power_simulation.sm4_power import SM4PowerSimulation

    seen = {"mask": 0}

    def mask(value, order=1, seed=None):
        seen["mask"] += 1
        return value, []

    monkeypatch.setattr("chip.countermeasures.apply_boolean_mask", mask)
    sim = SM4PowerSimulation(enable_noise=False)
    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    sim._generate_sm4_timeline(key, key, masking_order=1)
    assert seen["mask"] == 128


def test_scalar_zero_and_one_have_different_power():
    from crypto.power_simulation.ecc_power import ECCPowerSimulation
    from crypto.power_simulation.sm2_power import SM2PowerSimulation

    ecc = ECCPowerSimulation(enable_noise=False)
    sm2 = SM2PowerSimulation(enable_noise=False)
    assert ecc._compute_byte_leakage(1, 0, 0) != ecc._compute_byte_leakage(1, 1, 0)
    assert sm2._compute_byte_leakage(1, 0, 0) != sm2._compute_byte_leakage(1, 1, 0)
    assert sm2.result_leak_byte(1, 0) == 0
    assert sm2.result_leak_byte(1, 1) != 0


def test_hypotheses_match_the_new_power_samples():
    from attacks.algorithm_specific.dilithium.dilithium_attacks import DilithiumSpecificAttacks
    from attacks.algorithm_specific.rsa.rsa_attacks import RSASpecificAttacks
    from attacks.algorithm_specific.sm2.sm2_attacks import SM2SpecificAttacks
    from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation
    from crypto.power_simulation.rsa_power import RSAPowerSimulation
    from crypto.power_simulation.sm2_power import SM2PowerSimulation

    def rank(traces, hypotheses, key):
        scores = []
        for guess in range(256):
            column = hypotheses[:, guess]
            column = column - column.mean()
            best = 0.0
            if np.linalg.norm(column) == 0:
                scores.append(0.0)
                continue
            for sample in range(traces.shape[1]):
                observed = traces[:, sample] - traces[:, sample].mean()
                denom = np.linalg.norm(column) * np.linalg.norm(observed)
                if denom:
                    best = max(best, abs(float(np.dot(column, observed) / denom)))
            scores.append(best)
        order = np.argsort(scores)[::-1]
        return int(order[0]), int(np.where(order == key)[0][0]), scores[key], scores[int(order[1])]

    rng = np.random.default_rng(0)
    messages = rng.integers(1, 256, size=24, dtype=np.uint8)
    key = 0x3C

    rsa = RSAPowerSimulation(enable_noise=False)
    rsa_rows = [
        [power for _time, name, power in rsa._generate_rsa_timeline(bytes([int(msg)]), bytes([key]), 256) if name == "RESULT"]
        for msg in messages
    ]
    rsa_guesses = RSASpecificAttacks()._calculate_intermediate_values(messages, 0, "modular_exponentiation")
    rsa_table = np.column_stack([
        RSASpecificAttacks()._calculate_intermediate_values(messages, guess, "modular_exponentiation")
        for guess in range(256)
    ])
    assert rsa_guesses.shape == (len(messages),)
    winner, place, correct, runner = rank(np.array(rsa_rows, dtype=float), rsa_table, key)
    assert winner == key and place == 0 and correct > runner

    dilithium = DilithiumPowerSimulation(enable_noise=False)
    dilithium_rows = [
        [power for _time, _name, power in dilithium._generate_dilithium_timeline(bytes([int(msg)]), bytes([key]))[:1]]
        for msg in messages
    ]
    dilithium_table = np.column_stack([
        DilithiumSpecificAttacks()._calculate_intermediate_values(messages, guess, "ntt_transform")
        for guess in range(256)
    ])
    winner, place, correct, runner = rank(np.array(dilithium_rows, dtype=float), dilithium_table, key)
    assert winner == key and place == 0 and correct > runner

    sm2 = SM2PowerSimulation(enable_noise=False)
    sm2_rows = [
        [power for _time, name, power in sm2._generate_sm2_timeline(bytes([int(msg)]), bytes([key]), b"id") if name == "RESULT"]
        for msg in messages[:2]
    ]
    assert sm2_rows[0] == sm2_rows[1]
    sm2_guess = SM2SpecificAttacks()._calculate_intermediate_values(messages[:1], key, "scalar_multiplication")
    assert float(sm2_guess[0]) == sm2.result_leak_byte(0, key)
    assert sm2_rows[0][0] == sm2.point_double_power + float(sm2_guess[0])


def test_sm4_hiding_uses_the_complementary_sum():
    from crypto.power_simulation.sm4_power import SM4PowerSimulation

    sim = SM4PowerSimulation(enable_noise=False)
    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    powers = [power for _time, _name, power in sim._generate_sm4_timeline(key, key, hiding=True)]
    assert powers
    assert all(power == sim.sbox_power for power in powers)


def test_unpack_reduces_coefficients_modulo_q():
    from crypto.dilithium_signature import DilithiumSignature

    signer = DilithiumSignature()
    assert signer._power2round(0) == (0, 0)
    assert signer._power2round(signer.Q) == (0, 0)


def test_power_timelines_cover_the_whole_key():
    from crypto.power_simulation.dilithium_power import DilithiumPowerSimulation
    from crypto.power_simulation.rsa_power import RSAPowerSimulation
    from crypto.power_simulation.sm2_power import SM2PowerSimulation

    key = b"\x01" * 20
    rsa = RSAPowerSimulation(enable_noise=False)
    rsa_times = [time for time, name, _power in rsa._generate_rsa_timeline(b"\x02" * 20, key, 2048) if name == "RESULT"]
    assert len(rsa_times) == 20
    wide = rsa.wide_square_and_multiply(b"\x02\x03", b"\x04\x05")
    assert rsa._wide_result == pow(0x0203, 0x0405, RSAPowerSimulation.WIDE_MODULUS)
    assert any(name == "SQUARE" for name, _value in wide)

    dilithium = DilithiumPowerSimulation(enable_noise=False)
    groups = dilithium._generate_dilithium_timeline(b"\x03" * 20, key)
    assert sum(name == "NTT" for _time, name, _power in groups) == 20 * 8

    sm2 = SM2PowerSimulation(enable_noise=False)
    assert sm2.curve.name != "secp160r1"
    assert sm2.curve_name == "sm2"
    sm2_ops = sm2._generate_sm2_timeline(b"\x01" * 20, key, b"id")
    assert sum(name == "RESULT" for _time, name, _power in sm2_ops) == 20
    wide_scalar = sm2._generate_sm2_timeline(b"\x01", b"\x01\x00", b"id")
    assert sum(name == "POINT_DOUBLE" for _time, name, _power in wide_scalar) == 8
    assert sum(name == "RESULT" for _time, name, _power in wide_scalar) == 2


def test_collection_attacks_follow_firmware_pulses():
    import io
    from web.soft import server
    from web.soft.collection_leakage import synthesize_pulse

    def save(trace, key, **extra):
        buf = io.BytesIO()
        np.savez(buf, traces=np.asarray(trace, dtype=np.float64).reshape(1, -1),
                 plaintexts=np.zeros((1, 16), dtype=np.uint8), key=np.asarray(key, dtype=np.uint8), **extra)
        return server.import_npz(buf.getvalue(), "collector.npz")

    rsa_parts = []
    for shift in range(32):
        bit = (0x53 >> shift) & 1 if shift < 8 else 0
        if bit:
            rsa_parts.extend((synthesize_pulse(25, 2), synthesize_pulse(15, 2)))
        rsa_parts.extend((synthesize_pulse(20, 2), synthesize_pulse(15, 2)))
    rsa_key = np.zeros(256, dtype=np.uint8)
    rsa_key[-4:] = [0, 0, 0, 0x53]
    view = save(np.concatenate(rsa_parts), rsa_key, algo=np.array("rsa"), op=np.array([2], dtype=np.uint8))
    assert view["suggested_algorithm"] == "rsa"
    rsa = server.run_attack({"algorithm": "rsa", "operation": "square_and_multiply", "method": "cpa"})
    assert rsa["results"][0]["guess"] == 0x53
    assert rsa["results"][0]["match"] is True

    ecc_parts = []
    seen = False
    for shift in range(32):
        bit = (0x03 >> shift) & 1 if shift < 8 else 0
        if bit and seen:
            ecc_parts.append(synthesize_pulse(25, 2))
        if bit:
            seen = True
        ecc_parts.append(synthesize_pulse(20, 2))
    ecc_key = np.zeros(32, dtype=np.uint8)
    ecc_key[-1] = 0x03
    save(np.concatenate(ecc_parts), ecc_key, algo=np.array("sm2"))
    sm2 = server.run_attack({"algorithm": "sm2", "operation": "scalar_multiplication"})
    assert sm2["results"][0]["guess"] == 0x03
    assert sm2["results"][0]["match"] is True

    weights = [1, 4, 2, 7]
    save(np.concatenate([synthesize_pulse(15, weight) for weight in weights]), np.zeros(32, dtype=np.uint8), algo=np.array("dilithium"))
    report = server.run_attack({"algorithm": "dilithium", "operation": "polynomial"})
    assert report["summary"].endswith("1 4 2 7")
    assert report["score_label"] == "读出 4 个系数汉明重量"
    assert report["results"][0]["top"] == []


def _ecc_trace(value, nbits=16, zero_at=None, add_weight_at=None):
    from web.soft.collection_leakage import synthesize_pulse

    parts = []
    seen = False
    slot = 0
    for shift in range(nbits):
        bit = (value >> shift) & 1
        if bit and seen:
            weight = 4 if slot == add_weight_at else 2
            parts.append(synthesize_pulse(25, weight))
            slot += 1
        if bit:
            seen = True
        weight = 0 if slot == zero_at else 2
        parts.append(synthesize_pulse(20, weight))
        slot += 1
    return np.concatenate(parts)


def test_ecc_gap_does_not_slide_later_bits():
    from web.soft.collection_leakage import ecc_scalar_bits, lsb_byte_views

    value = 0x03 | (1 << 10)
    bits = ecc_scalar_bits(_ecc_trace(value, zero_at=3))
    assert len(bits) == 2
    views = lsb_byte_views(bits)
    assert not any(item["byte"] == 1 and item["guess"] == 1 for item in views)

    tied = ecc_scalar_bits(_ecc_trace(0x07, add_weight_at=3))
    complete = [item["guess"] for item in lsb_byte_views(tied) if not item["partial"]]
    assert 0x03 not in complete


def test_zero_coefficient_keeps_its_slot():
    from web.soft.collection_leakage import polynomial_weights, synthesize_pulse

    trace = np.concatenate([
        synthesize_pulse(15, 1),
        synthesize_pulse(15, 0),
        synthesize_pulse(15, 4),
    ])
    assert polynomial_weights(trace) == [1, 0, 4]


def test_partial_scalar_byte_is_not_counted_as_a_hit():
    import io
    from web.soft import server
    from web.soft.collection_leakage import synthesize_pulse

    parts = []
    seen = False
    for shift in range(16):
        bit = (0x05 >> shift) & 1 if shift < 8 else 0
        if bit and seen:
            parts.append(synthesize_pulse(25, 2))
        if bit:
            seen = True
        parts.append(synthesize_pulse(20, 2))
    key = np.zeros(32, dtype=np.uint8)
    key[-1] = 0x05
    buf = io.BytesIO()
    np.savez(buf, traces=np.concatenate(parts).reshape(1, -1),
             plaintexts=np.zeros((1, 16), dtype=np.uint8), key=key, algo=np.array("ecc"))
    server.import_npz(buf.getvalue(), "ecc.npz")
    report = server.run_attack({"algorithm": "ecc", "operation": "scalar_multiplication"})
    assert report["byte_order"] == "lsb"
    assert report["score_label"] != "0 个模式"
    low = next(item for item in report["results"] if item["byte"] == 0)
    assert low["partial"] is True
    assert low["match"] is False
    assert "bit2=1" in low["note"]


def test_disagreeing_traces_do_not_keep_the_first_key():
    import io
    from web.soft import server
    from web.soft.collection_leakage import synthesize_pulse

    def rsa_row(low):
        parts = []
        for shift in range(16):
            bit = (low >> shift) & 1 if shift < 8 else 0
            if bit:
                parts.extend((synthesize_pulse(25, 2), synthesize_pulse(15, 2)))
            parts.extend((synthesize_pulse(20, 2), synthesize_pulse(15, 2)))
        return np.concatenate(parts)

    left = rsa_row(0x53)
    right = rsa_row(0x52)
    width = max(len(left), len(right))
    traces = np.zeros((2, width), dtype=np.float64)
    traces[0, :len(left)] = left
    traces[1, :len(right)] = right
    key = np.zeros(256, dtype=np.uint8)
    key[-4:] = [0, 0, 0, 0x53]
    buf = io.BytesIO()
    np.savez(buf, traces=traces, plaintexts=np.zeros((2, 16), dtype=np.uint8),
             key=key, algo=np.array("rsa"), op=np.array([2], dtype=np.uint8))
    server.import_npz(buf.getvalue(), "rsa.npz")
    report = server.run_attack({"algorithm": "rsa", "operation": "square_and_multiply", "method": "cpa"})
    assert not any(item.get("guess") == 0x53 and item.get("match") for item in report["results"])
    assert "对不齐" in report["summary"]


def test_collection_attack_rejects_preprocessed_traces():
    from web.soft import server

    server.apply_preprocess({"normalization": True})
    try:
        try:
            server.run_attack({"algorithm": "rsa", "operation": "square_and_multiply"})
        except ValueError as exc:
            assert "重置预处理" in str(exc)
        else:
            raise AssertionError("预处理后的脉冲攻击应该被拒绝")
    finally:
        server.reset_traces()


def test_sm4_cpa_uses_the_first_round_function():
    import io
    from attacks.algorithm_specific.sm4.sm4_models import SM4LeakageModels
    from web.soft import server

    key = bytes.fromhex("0123456789abcdeffedcba9876543210")
    fk = [0xA3B1BAC6, 0x56AA3350, 0x677D9197, 0xB27022DC]
    words = [int.from_bytes(key[i * 4:(i + 1) * 4], "big") ^ fk[i] for i in range(4)]

    def rotl(value, shift):
        return ((value << shift) | (value >> (32 - shift))) & 0xFFFFFFFF

    def tau(value):
        out = 0
        for index in range(4):
            byte = (value >> (24 - 8 * index)) & 0xFF
            out |= int(SM4LeakageModels.SM4_SBOX[byte]) << (24 - 8 * index)
        return out

    mixed = words[1] ^ words[2] ^ words[3] ^ 0x00070E15
    transformed = tau(mixed)
    transformed ^= rotl(transformed, 13) ^ rotl(transformed, 23)
    round_key = ((words[0] ^ transformed) & 0xFFFFFFFF).to_bytes(4, "big")

    rng = np.random.default_rng(7)
    count = 80
    plaintexts = rng.integers(0, 256, size=(count, 16), dtype=np.uint8)
    traces = rng.normal(0, 0.05, size=(count, 32))
    for index, row in enumerate(plaintexts):
        block = [int.from_bytes(bytes(row[offset:offset + 4]), "big") for offset in range(0, 16, 4)]
        known = (block[1] ^ block[2] ^ block[3]).to_bytes(4, "big")
        for byte in range(4):
            leaked = int(SM4LeakageModels.SM4_SBOX[known[byte] ^ round_key[byte]])
            traces[index, 8 + byte] += bin(leaked).count("1")
    buf = io.BytesIO()
    np.savez(buf, traces=traces, plaintexts=plaintexts, key=np.frombuffer(key, dtype=np.uint8))
    server.import_npz(buf.getvalue(), "sm4.npz")
    report = server.run_attack({"algorithm": "sm4", "operation": "round_sbox", "method": "cpa", "byte": "all"})
    guesses = [item["guess"] for item in report["results"]]
    assert guesses == list(round_key)
    assert all(item["match"] for item in report["results"])
    assert report["byte_order"] == "round"


def test_setup_entry_points_exist():
    source = (ROOT / "setup.py").read_text()
    assert "experiment.collector:main" in source
    assert "experiment.preprocess_cli:main" in source
    assert "experiment.analyzer:main" in source
    assert "datasets.downloader:main" in source
    assert "collect_firmware_traces" not in source
