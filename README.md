# ChipLeak

ChipLeak is a **pure-software cryptographic chip side-channel attack simulation platform**. It generates synthetic power traces with operation-level waveform simulation (pulse-based power modeling with Hamming-weight leakage), then evaluates side-channel resistance using CPA / DPA / SPA / Template attacks.

Unlike a "CPU usage as power proxy" approach, ChipLeak models power at the gate/operation level: each cryptographic operation (S-box lookup, MixColumn, modular multiply) emits a time-domain power pulse whose amplitude is modulated by the Hamming weight of the intermediate value.

## Quick Start

```bash
pip install -r requirements.txt   # if present
```

```python
from crypto.power_simulation.aes_power import AESWaveformSimulator, _AES_SBOX
from chip.trace_generator import generate_aes_dataset, GenerationConfig
import numpy as np

config = GenerationConfig(num_traces=200, noise_std=0.3)
data = generate_aes_dataset(config)

# CPA attack on byte 0
key   = bytes(data['key'])
pts   = data['plaintexts']
traces = data['traces']
best_k = np.argmax([
    np.max(np.abs([
        np.corrcoef([bin(_AES_SBOX[p[0] ^ k]).count('1') for p in pts], traces[:, i])[0, 1]
        for i in range(min(500, traces.shape[1]))
    ]))
    for k in range(256)
])
print(f'Recovered key[0]=0x{best_k:02x}, correct=0x{key[0]:02x}')
```

## Supported Algorithms

| Algorithm | Type | Software simulation | Firmware (F407 / F303) |
|-----------|------|:---:|:---:|
| AES-128 | symmetric | ✅ | ✅ |
| SM4 | symmetric | ✅ | ✅ |
| RSA | asymmetric | ✅ | ✅ |
| ECC (P-256) | asymmetric | ✅ | ✅ |
| SM2 | asymmetric | ✅ | ✅ |
| Dilithium | PQC signature | ✅ | ✅ |
| Kyber (ML-KEM-512) | PQC KEM | — | ✅ |
| HQC-128 | PQC KEM | — | ✅ |
| SPHINCS+-sha2-128s | PQC signature | — | ✅ |

## Architecture

```
crypto/                     # Cryptographic algorithm implementations
├── power_simulation/       # Power waveform generation (CORE)
│   ├── pulse_templates.py  # PulseTemplate, ClockConfig, pulse generators
│   ├── base.py             # WaveformPowerSimBase (new) + PowerSimulationBase (legacy)
│   ├── aes_power.py        # AES-128 waveform simulator with full key schedule
│   └── factory.py          # Factory for instantiating per-algorithm simulators

chip/                       # Virtual chip simulation
├── chip_config.py          # ChipConfig, ChipType, ProcessNode
├── noise_model.py          # RealisticPowerModel (leakage, switching, crosstalk)
├── countermeasures.py      # Boolean masking, operation shuffling, WDDL hiding
└── trace_generator.py      # Unified pipeline: waveform -> noise -> npz

attacks/                    # Side-channel attack framework
├── base.py, cpa.py, dpa.py, spa.py, template.py
├── manager.py              # SideChannelAttackManager
└── algorithm_specific/     # Per-algorithm leakage models and attacks

preprocessing/              # 12-step trace preprocessing pipeline
visualization/              # PowerVisualization, AttackVisualization, StatisticalVisualization
experiment/                 # Experiment pipeline, batch runner, HTML reports
correlation/                # Correlation analysis, comparison reports
datasets/                   # Real trace dataset downloader
schemes/                    # JSON experiment configuration files
```

## Key Design

### Power Trace Generation

Each cryptographic operation produces a power pulse with configurable rise / steady / fall phases. The pulse amplitude is modulated by the Hamming weight of the intermediate value — this creates the data-dependent leakage that CPA / DPA can exploit.

```
PulseTemplate(rise=2, steady=3, fall=2, peak=15.0)  # S-box lookup
PulseTemplate(rise=1, steady=2, fall=1, peak=5.0)   # XOR
```

AES encryption: 16 S-box pulses per round × 10 rounds = 160 primary leakage points per trace.

### Countermeasures

| Technique | Effect |
|-----------|--------|
| Boolean masking (d=1) | CPA recovers 0/16 bytes vs 16/16 on clean traces |
| Shuffling | Randomizes S-box order to break temporal alignment |
| Hiding (WDDL) | Complementary power draw for constant total consumption |

## Validation

| Scenario | Bytes recovered | Notes |
|----------|----------------|-------|
| Clean AES, 200 traces | 16/16 | corr=0.9999 |
| Masked AES (d=1), 500 traces | 0/16 | masking defeats 1st-order CPA |

## Hardware Targets (firmware)

The repository also ships firmware for on-chip synthetic traces (STM32F407 semihosting) and real-ADC capture (ChipWhisperer CW-Lite, STM32F303). See `ops/flash.sh` for flashing:

```bash
./ops/flash.sh list              # list algorithms
./ops/flash.sh flash kyber       # build + flash to CW-Lite
./ops/flash.sh smoke kyber       # flash + keygen smoke test
./ops/flash.sh capture kyber     # flash + capture a power trace
```

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
