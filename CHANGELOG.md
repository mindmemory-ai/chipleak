# Changelog

All notable changes to the S31-BSIM project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2025-10-22

### Added

#### Core Features
- Complete side-channel attack framework for 6 cryptographic algorithms
- Support for AES-128, SM4, RSA-2048, ECC P-256, SM2, and Dilithium
- Four attack methods: CPA, DPA, SPA, and Template attacks
- Automated trace collection from QEMU-emulated STM32 firmware
- Comprehensive trace preprocessing pipeline
- Statistical significance testing
- Fuzzy matching analysis with Top-N candidate ranking
- HTML report generation with interactive visualizations

#### Trace Collection
- `collect_firmware_traces.py`: High-frequency CPU monitoring for QEMU
- Support for all 6 algorithms with fixed operations per algorithm
- Automatic test data generation
- NPZ format output with metadata

#### Trace Preprocessing
- `preprocess_traces.py`: Command-line preprocessing tool
- `trace_preprocessing.py`: Preprocessing library module
- Baseline correction
- Trace alignment (correlation-based and DTW)
- Low-pass/band-pass/high-pass filtering
- Denoising (moving average and wavelet)
- Outlier removal (z-score and IQR methods)
- Normalization (z-score, min-max, robust)
- PCA/ICA dimensionality reduction
- Time window extraction
- FFT frequency domain filtering
- Trace pooling

#### Attack Framework
- `attack_manager.py`: Unified attack orchestration
- `cpa_attack.py`: Correlation Power Analysis
- `dpa_attack.py`: Differential Power Analysis
- `spa_attack.py`: Simple Power Analysis
- `template_attack.py`: Template-based attacks
- Algorithm-specific attack modules for all 6 algorithms
- Multiple leakage models (Hamming weight, Hamming distance, identity)
- Multiple target operations per algorithm

#### Dataset Management
- `download_real_traces.py`: Dataset download and generation
- Synthetic dataset generation for SM4, RSA, ECC, SM2, Dilithium
- DPA Contest V4 integration (AES real traces)
- ASCAD dataset support
- ChipWhisperer dataset support
- Unified NPZ format for all datasets

#### Experiment Pipeline
- `run_experiment.py`: Single experiment executor
- `run_batch_experiments.py`: Batch experiment executor
- JSON-based experiment configuration
- Automated end-to-end pipeline (collect → preprocess → analyze → report)
- Pre-configured experiment schemes for all algorithms

#### Analysis and Reporting
- `analyze_firmware_traces.py`: Main analysis tool
- `generate_experiment_report.py`: Report generator
- `report_html_generator.py`: HTML generation module
- Detailed JSON reports with byte-level analysis
- Statistical significance testing (binomial test, rank analysis)
- Fuzzy matching evaluation
- Comparative analysis across configurations

#### Visualization
- `plot_traces.py`: Trace visualization tool
- Power consumption trace plots
- Heatmaps
- Distribution histograms
- Statistical summaries

#### Utilities
- `generate_test_data.py`: Test data header file generator
- `compare_synthetic_vs_real.py`: Dataset comparison tool
- `verify_install.py`: Installation verification script

#### Documentation
- Comprehensive README.md (900+ lines)
- Detailed installation guide (INSTALL.md)
- This changelog
- Code examples in `side_channel_attacks/examples/`
- Pre-configured experiment schemes in `scheme/`

#### Testing
- Unit tests in `side_channel_attacks/tests/`
- Integration test script (`test_real_traces.sh`)
- Example scripts demonstrating framework usage

### Changed
- Replaced all unicode icons/emojis with ASCII text markers (e.g., ✓ → [OK])
- Updated all output messages to use consistent text-based status indicators
- Standardized error messages and logging across all modules

### Technical Details

#### Supported Algorithms
1. **AES-128** (Symmetric)
   - Target: S-box output, round operations
   - Attack: CPA with Hamming weight model
   - Dataset: DPA Contest V4 (80,000 real traces)
   - Expected: 80-100% exact match rate

2. **SM4** (Symmetric, Chinese National Standard)
   - Target: S-box output, round operations
   - Attack: CPA with Hamming weight model
   - Dataset: Synthetic (5,000 traces)
   - Expected: 80-100% exact match rate

3. **RSA-2048** (Asymmetric)
   - Target: Square-and-multiply modular exponentiation
   - Attack: SPA (timing analysis)
   - Dataset: Synthetic (2,000 traces)
   - Expected: 70-90% bit recovery rate

4. **ECC P-256** (Elliptic Curve)
   - Target: Double-and-add scalar multiplication
   - Attack: SPA (timing analysis)
   - Dataset: Synthetic (3,000 traces)
   - Expected: 70-90% bit recovery rate

5. **SM2** (Chinese ECC)
   - Target: Double-and-add scalar multiplication
   - Attack: SPA (timing analysis)
   - Dataset: Synthetic (3,000 traces)
   - Expected: 70-90% bit recovery rate

6. **Dilithium** (Post-Quantum Signature)
   - Target: NTT transform, polynomial multiplication
   - Attack: Template attack
   - Dataset: Synthetic (4,000 traces)
   - Expected: 60-80% coefficient recovery

#### Code Statistics
- Total Python files: 67
- Total code lines: ~6,000+
- Core modules: 15+
- Algorithm-specific modules: 18+
- Test files: 10+
- Example files: 5+

### Dependencies
- Python >= 3.8
- NumPy >= 1.20.0
- SciPy >= 1.7.0
- Matplotlib >= 3.3.0
- scikit-learn >= 0.24.0
- psutil >= 5.8.0
- h5py >= 3.1.0
- requests >= 2.25.0
- tqdm >= 4.60.0
- PyWavelets >= 1.1.1 (optional)

---

## [Unreleased]

### Planned Features (v2.0)

- [ ] ChipWhisperer hardware integration
- [ ] Kyber (post-quantum KEM) support
- [ ] Falcon (post-quantum signature) support
- [ ] GUI interface (Qt or web-based)
- [ ] Real-time attack monitoring
- [ ] Machine learning-based attacks (deep learning)
- [ ] Cloud-based experiment execution
- [ ] Enhanced visualization (3D plots, interactive)
- [ ] Docker containers for reproducibility
- [ ] Automated CI/CD pipeline
- [ ] Performance profiling and optimization
- [ ] Extended test coverage (>80%)

### Known Issues

- Dilithium attack implementation needs real-world validation
- DTW alignment is slow for large traces (optional dependency)
- Some synthetic datasets may not fully reflect hardware behavior
- Template attack requires significant computational resources

---

## Version Numbering

We use [Semantic Versioning](https://semver.org/):
- MAJOR version: Incompatible API changes
- MINOR version: New functionality (backward compatible)
- PATCH version: Bug fixes (backward compatible)

---

**Maintained by**: gA4ss (Wenbin Yan)  
**Contact**: wenbin.yan@colorado.edu  
**License**: Apache 2.0

