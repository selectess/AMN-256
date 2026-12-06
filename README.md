<p align="center">
  <img src="docs/assets/amn256_hero_banner.jpg" alt="AMN-256 Self-Healing 4-Branch Wire Codec Editorial Visual" width="100%" />
</p>

# AMN-256 — Beyond Static Cryptography
### Adaptive Morphic Nucleus · Self-Healing, Attack-Hardening Resilient Wire Codec (v1.0)

[![Interactive Portal](https://img.shields.io/badge/GitHub%20Pages-Live%20Interactive%20Portal-1D4ED8?style=flat-square)](https://selectess.github.io/AMN-256/)
[![Release v1.0.0](https://img.shields.io/badge/Release-v1.0.0%20(PDF%20%2B%20ZIP)-0F766E?style=flat-square)](https://github.com/selectess/AMN-256/releases/tag/v1.0.0)
[![Dual-OS CI](https://img.shields.io/github/actions/workflow/status/selectess/AMN-256/ci.yml?label=Dual-OS%20CI&style=flat-square)](https://github.com/selectess/AMN-256/actions)
[![License: Apache-2.0 / CC-BY-4.0](https://img.shields.io/badge/License-Apache--2.0%20%7C%20CC--BY--4.0-475569?style=flat-square)](LICENSE)

**Interactive Project Portal & Live $\mathbb{F}_2^{64}$ Simulator:** **[https://selectess.github.io/AMN-256/](https://selectess.github.io/AMN-256/)**  
**Author:** Mehdi Wahbi (*Independent*, Casablanca, Morocco · ORCID [`0009-0007-0110-9437`](https://orcid.org/0009-0007-0110-9437))  
**Date:** December 5, 2026  
**Frozen Core SHA-256 (`app_core_sdk/amn256_sdk.hpp`):** `42e542c1cf4d0da6e34a51fd745f62323cd976d6cb4690fa5f5fa178cf80388d`  
**Licenses:** Code [`Apache-2.0`](LICENSE) · Technical Monograph & Docs `CC-BY-4.0`

> **Experimental Research Notice:** `AMN-256` is an experimental research prototype in self-healing, attack-hardening wire coding. Its internal non-linear round mixer (`field_with_epoch()`) and 128-bit seal (`seal128()`) have **not** yet undergone independent third-party cryptanalysis, and production use requires both formal external review and an ephemeral post-quantum key-establishment layer (`X25519 + ML-KEM-768` or PAKE). See [`SECURITY.md`](SECURITY.md) for full threat-model boundaries.

---

## Technical Monograph (v1.0 — 49 Pages)

The complete 49-page technical monograph—including formal $\mathbb{F}_2^{64}$ invertibility proofs, 8-epoch ring-buffer jitter bounds, CPU anti-amplification analysis, 2026 state-of-the-art positioning, 10 data-driven vector figures, and dual-OS macOS/Linux verification tables—is provided in [`paper/`](paper/) and attached to [Release `v1.0.0`](https://github.com/selectess/AMN-256/releases/tag/v1.0.0):

- **Interactive Web Showcase & Live Simulator:** [https://selectess.github.io/AMN-256/](https://selectess.github.io/AMN-256/)
- **Compiled PDF (49 pages):** [`paper/AMN-256_Beyond_Static_Cryptography_v1.0.pdf`](paper/AMN-256_Beyond_Static_Cryptography_v1.0.pdf) ([direct release download](https://github.com/selectess/AMN-256/releases/download/v1.0.0/AMN-256_Beyond_Static_Cryptography_v1.0.pdf))
- **LaTeX Source & Figure Pipeline:** [`paper/AMN-256_Beyond_Static_Cryptography_v1.0.tex`](paper/AMN-256_Beyond_Static_Cryptography_v1.0.tex) & [`paper/generate_figures.py`](paper/generate_figures.py)
- **Linux Cross-Validation Log (`g++ 12.2.0` + `ASan/UBSan`):** [`docs/LINUX_GCC12_ASAN_VALIDATION_LOG.txt`](docs/LINUX_GCC12_ASAN_VALIDATION_LOG.txt)

---

## Visual & Empirical Highlights

| System Architecture & Closed-Loop Doubt Control | 4-Branch $\mathbb{F}_2^{64}$ Erasure Healing & `T_17` Cycle |
| :---: | :---: |
| ![Architecture Pipeline](docs/assets/charts/01_architecture_pipeline.png) | ![GF(2) Self-Healing](docs/assets/charts/03_gf2_self_healing.png) |
| **120 s Full-Duplex Warzone Telemetry (72,000 Packets)** | **Dual-OS Benchmarks (macOS Clang vs Linux GCC 12.2 + ASan)** |
| ![Warzone Telemetry](docs/assets/charts/05_warzone_telemetry.png) | ![Dual-OS Benchmarks](docs/assets/charts/07_dual_os_benchmarks.png) |
| **Statistical Quality (1 MB Zeros, 20k Diff Bias, Avalanche)** | **Wire Overhead & Voice Bitrate Elasticity Roadmap** |
| ![Crypto Quality](docs/assets/charts/06_crypto_quality.png) | ![Bandwidth Elasticity](docs/assets/charts/09_bandwidth_elasticity.png) |

---

## Executive Overview

Conventional secure transport stacks separate encryption, error correction, and transport into passive, independent layers: a single bit error rejects an entire packet and forces retransmission, while key rotation cadence remains blind to active tampering. **AMN-256** collapses these responsibilities into a zero-dependency C++17 single-header codec (`app_core_sdk/amn256_sdk.hpp`) built around a **naturally 8-byte-aligned 72-byte wire packet** (`sizeof(WirePacket) == 72`, `alignof == 8`, zero `#pragma pack(1)`):

1. **Per-Session 3-Way Authenticated Handshake (`56 B` `HELLO`)**: embedded FIPS 180-4 `SHA-256`, RFC 4231 `HMAC-SHA-256`, and RFC 8018 `PBKDF2-HMAC-SHA-256` (`200,000` iterations) exchange fresh 128-bit nonces to install a fresh 256-bit key, 128-bit salt, and 32-bit `session_tag` per session.
2. **4-Branch $\mathbb{F}_2^{64}$ Self-Healing Projection & Constant-Time 128-Bit Seal Oracle**: a 12-round 128-bit Feistel block `(cL, cR)` is projected onto four 64-bit branches (`B0 = cL`, `B1 = cR`, `B2 = cL ^ cR ^ m2`, `B3 = cL ^ rotl64(cR, 17) ^ m3`). Because `gcd(17, 64) = 1`, any 2 surviving branches algebraically reconstruct `(cL, cR)`, and the constant-time 128-bit seal disambiguates candidates while healing **up to 50% branch erasure or silent 1–2 branch corruption** with zero retransmission. All header fields except `valid_mask` (intentionally unsealed for link-layer erasure marking) are authenticated.
3. **Epoch-Granularity Forward Secrecy & 8-Epoch Receiver Ring Buffer**: `advance_epoch()` evolves `ck' = SHA-256("AMNrchv1" || ck || next_ep || dir)` alongside a Q24 bistable dynamical state. The sender overwrites keys in-place; the receiver maintains an 8-epoch sliding ring buffer (`EPOCH_CACHE = 8`, `secure_wipe()` on every eviction) aligned with a 128-bit sliding anti-replay window—achieving **0 packet drops** under 12-frame (72-packet) normal-mode jitter and 8-frame (48-packet) hardened-mode jitter.
4. **Wired Doubt Loop & Authenticated-Refill CPU Anti-Amplification**: sustained tampering automatically escalates `under_attack` (`escalate_if_needed()`), propagating sealed `regime_flag = 1` so the peer hardens epoch cadence `32 → 8` packets/epoch (relaxing back to `32` after 512 clean packets). The `spec_credit` budget (`SPEC_CREDIT_MAX = 144`, `SPEC_RESERVE = 16`, refilled only on authenticated packets) holds wasted epoch advances to **`0.001–0.003`** per forged packet under flood and **`0.776`** in mixed live traffic.

---

## Dual-OS Verified Benchmark Summary

Both platforms verified the exact frozen core SHA-256 `42e542c1cf4d0da6e34a51fd745f62323cd976d6cb4690fa5f5fa178cf80388d`:

| Suite | macOS (`Apple Clang`, `-O3` + UBSan) | Linux 6.12 x86_64 (`g++ 12.2.0`, `-O3` + **ASan/UBSan**) |
| :--- | :--- | :--- |
| `amn256_selftest` | **79 / 79 PASS** (`-O3` & UBSan) | **79 / 79 PASS** (`-O3` & **ASan/UBSan**) |
| `amn256_warzone_duplex` (120 s / 72,000 pkts) | **10 / 10 PASS** (`5,966/5,966` A→B, `5,975/5,975` B→A, `0` drops, `0/11,550` attacks, `1.63 s`) | **10 / 10 PASS** (**`0.23 s` `-O3`**, **`0.76 s` ASan/UBSan**, 0 leaks, 0 UB) |
| `amn256_telecom_redteam` (11 vectors) | **17 / 17 PASS** (`2,980/2,980` voice, V11 `0.003` adv/pkt) | **17 / 17 PASS** (`-O3` & **ASan/UBSan**) |
| `amn256_exhaustive_bench` | **5 / 5 PASS** (`H=7.99979/8`, $\chi^2=312.3$, `~4.4 MB/s` P-core) | **5 / 5 PASS** (**`7.08 MB/s` / `2.16 µs/pkt`** 1 MB; **`4.3 MB/s`** 5 MB UDP) |
| `amn256_verify_morphism` | **4 / 4 PASS** (`50.03%` `morph_u` avalanche, `0.0091` diff bias) | **4 / 4 PASS** |
| `test_p2p_2phones_direct` + `test_voice_sdk` + `forensic` | **16 / 16 PASS** (`SNR=23.22 dB`, `0` header leaks) | **16 / 16 PASS** |
| `organs_historical` (`6` modules) | **6 / 6 PASS** | **6 / 6 PASS** |

---

## 1-Command Reproduction

```bash
# Core verification: frozen SHA-256 check, lexical audit, all 7 C++17 suites (-O3 -Werror),
# 6 historical organ scripts, and strict UBSan (-fno-sanitize-recover=undefined)
./verify.sh

# Full Linux CI verification (+ 5 MB UDP exhaustive bench + ASan/UBSan across selftest, redteam, warzone)
./verify.sh --full
```

---

## Repository Layout

```text
AMN-256_Public_Lab/
├── app_core_sdk/
│   ├── amn256_sdk.hpp                  # Frozen single-header C++17 core (SHA-256: 42e542c1cf4d...)
│   ├── amn256_c_bridge.cpp             # Pure-C thread-safe ABI (LockedSession)
│   ├── amn256_testkit.hpp              # Deterministic RNG, speech/WAV synthesizer, test harness
│   ├── amn256_selftest.cpp             # 79 unit, KAT, ring-buffer, handshake, Doubt-Loop & thread tests
│   ├── amn256_verify_morphism.cpp      # Morphism avalanche, 20k differential/linear bias, SMS framing, 1 MB audit
│   ├── test_p2p_2phones_direct.cpp     # Direct UDP loopback handshake + bidirectional chat + voice test
│   └── test_voice_sdk.cpp              # 104.3 s (5,215 frames) stateless ADPCM voice test under 50% branch loss
├── crypto_lab/
│   ├── amn256_warzone_duplex.cpp       # 120 s / 72,000-pkt full-duplex jitter + 11,550-attack Warzone suite
│   ├── amn256_telecom_redteam.cpp      # 40<->40 chat + 3,000 voice frames + 11-vector Red-Team battery
│   ├── amn256_exhaustive_bench.cpp     # 1 MB audit, avalanche, 10k differential, 744 KB & 5.0 MB UDP tunnels
│   ├── amn256_forensic_trace.cpp       # Byte-level 72 B wire forensic walkthrough
│   └── organs_historical/              # 6 original signal-processing isolation studies + 1,024 B sample_1kb.txt
├── docs/
│   ├── index.html                      # Interactive GitHub Pages portal (live GF(2) simulator + Warzone explorer)
│   ├── .nojekyll                       # Direct static serving on GitHub Pages
│   ├── assets/                         # Editorial hero visual + 9 high-DPI empirical PNG charts
│   ├── AMN256_LAB_ARCHITECTURE.md      # Technical specification & dual-OS verification summary
│   ├── LINUX_GCC12_ASAN_VALIDATION_LOG.txt  # Verbatim Linux 6.12 / GCC 12.2 / ASan+UBSan validation log
│   └── amn256_architecture.svg         # Vector system architecture diagram
├── paper/
│   ├── AMN-256_Beyond_Static_Cryptography_v1.0.tex  # LaTeX monograph source
│   ├── AMN-256_Beyond_Static_Cryptography_v1.0.pdf  # Compiled ~50-page technical monograph (CC-BY-4.0)
│   ├── generate_figures.py             # Reproducible data-driven vector figure generator
│   └── figures/                        # 10 vector PDF figures
├── .github/workflows/ci.yml            # Dual-OS GitHub Actions workflow
├── Makefile                            # Build targets (test, bench, organs, ubsan, sanitizers, paper)
├── verify.sh                           # 1-command verification script
├── LICENSE                             # Apache-2.0 (code) + CC-BY-4.0 notice (monograph/docs)
├── SECURITY.md                         # Threat model, audit status & responsible disclosure
├── CITATION.cff                        # Citation metadata (ORCID 0009-0007-0110-9437)
└── .zenodo.json                        # Zenodo archival metadata
```

## Regenerating the monograph figures

The ten vector figures in `paper/figures/` are produced from real measurements of the frozen core:

```bash
cd paper/data && c++ -std=c++17 -O2 -pthread dump_empirical.cpp -o /tmp/dump && /tmp/dump   # writes the CSVs
cd .. && python3 generate_figures.py                                                          # needs matplotlib + numpy
```
