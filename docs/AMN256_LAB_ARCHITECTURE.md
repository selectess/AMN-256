# AMN-256 — Technical Lab Architecture & Dual-OS Verification Report

**Author:** Mehdi Wahbi (*Independent*, Casablanca, Morocco · ORCID `0009-0007-0110-9437`)  
**Date:** December 5, 2026  
**Core Technology:** `AMN-256` (*Adaptive Morphic Nucleus*, namespace `amn256::`)  
**Frozen Core SHA-256 (`app_core_sdk/amn256_sdk.hpp`):** `42e542c1cf4d0da6e34a51fd745f62323cd976d6cb4690fa5f5fa178cf80388d`  
**Scope:** Strictly autonomous pure-C++17 experimental resilient wire codec and verification laboratory.

> **Research & Security Notice:** `AMN-256` is an experimental research prototype. Its internal non-linear round mixer (`field_with_epoch()`) and 128-bit seal (`seal128()`) have not undergone independent third-party cryptanalysis. Production deployment requires external formal audit plus an ephemeral post-quantum key-establishment layer (`X25519 + ML-KEM-768` or PAKE).

---

## 1. Exact Static Memory & Wire Architecture (`app_core_sdk/amn256_sdk.hpp`)

- **Fixed-size, naturally aligned wire frame (`72 B`)**:
  - `sizeof(amn256::WirePacket) = 72 B`, `alignof(amn256::WirePacket) = 8 B` (zero padding, zero `#pragma pack(1)`, compile-time `static_assert` verified).
  - Header (`24 B`): `session_tag` (`0..3`), `dir` (`4`), `pkt_type` (`5`), `valid_mask` (`6`), `regime_flag` (`7`), `seq_id` (`8..15`), `epoch_id` (`16..23`).
  - `GF(2)` algebraic branches (`32 B`, offsets `24..55`): `B0 = cL`, `B1 = cR`, `B2 = cL ⊕ cR ⊕ m2`, `B3 = cL ⊕ rotl64(cR, 17) ⊕ m3`.
  - Constant-time 128-bit seal (`16 B`, offsets `56..71`): authenticates `(cL, cR, session_tag, seq_id, epoch_id, dir, pkt_type, regime_flag)` while **intentionally excluding `valid_mask`** so intermediate relays can mark erased branches without breaking authentication.
- **Static $O(1)$ session memory**:
  - `sizeof(amn256::EpochState) = 136 B` (`epoch_id`, chain key `ck[4]`, Q24 bistable state `g[4]`, `V[4]`, `morph_u[4]`).
  - `sizeof(amn256::Codec) = 1,240 B` (unidirectional codec, `EPOCH_CACHE = 8` receiver ring buffer with `secure_wipe()` on eviction, 128-bit sliding anti-replay window, `spec_credit` anti-amplification budget, Doubt Loop, IMA-ADPCM state).
  - `sizeof(amn256::Session) = 2,624 B` (bidirectional `tx`/`rx` + 3-way authenticated `HELLO` handshake + peer regime sync).
- **Embedded standard primitives (zero external dependencies)**: FIPS 180-4 `SHA-256`, RFC 2104 / RFC 4231 `HMAC-SHA-256`, RFC 8018 `PBKDF2-HMAC-SHA-256` (`200,000` iterations) — all validated against official test vectors.
- **Forward secrecy at epoch granularity**: `advance_epoch()` evolves `ck' = SHA-256("AMNrchv1" || ck || next_ep || dir)`. The sender advances `cur` in-place (zero old keys retained); the receiver evicts and `secure_wipe()`s every slot past the 8-epoch ring buffer (`256` packets in normal mode `epoch_size = 32`, `64` packets in hardened mode `epoch_size = 8`).
- **Wired Doubt Loop & CPU anti-amplification**:
  - Every rejected packet invokes `escalate_if_needed()`; at 25 net rejects, `under_attack = true`, advertising `regime_flag = 1` (sealed) so the peer switches cadence `32 → 8` and relaxes back to `32` after 512 clean packets.
  - `spec_credit` (`SPEC_CREDIT_MAX = 144`, `SPEC_RESERVE = 16`) refills **only on authenticated packets** (`+1 / 16` accepted) and refunds on authenticated jumps, capping wasted epoch advances to `0.001–0.003` under pure flood and `0.776` in mixed Warzone traffic while keeping small blackout recovery (`jump <= 16`) protected.
- **Stateless 20 ms voice framing**: `160` PCM16 samples (8 kHz) → `80 B` IMA-ADPCM + `5 B` embedded predictor header `(valprev, index, frame_ctr)` → `6 × 72 B = 432 B` / 20 ms (`172.8 kbit/s` wire rate). Whole-frame drops never desynchronize the decoder.

---

## 2. Dual-OS Cross-Verification Summary (macOS Clang + Linux GCC 12.2 + ASan/UBSan)

Full Linux validation log preserved verbatim in [LINUX_GCC12_ASAN_VALIDATION_LOG.txt](file:///Users/mehdiwhb/Desktop/Adaptive_Transmorphic_Crypto_Complete_Pack/AMN-256_Public_Lab/docs/LINUX_GCC12_ASAN_VALIDATION_LOG.txt).

| Benchmark / Suite | macOS (`Apple Clang`, `-O3` + UBSan) | Linux 6.12 x86_64 (`g++ 12.2.0`, `-O3` + **ASan/UBSan**) |
| :--- | :--- | :--- |
| `amn256_selftest` | **79 / 79 PASS** (`-O3` + UBSan) | **79 / 79 PASS** (`-O3` + **ASan/UBSan**) |
| `amn256_verify_morphism` | **4 / 4 PASS** (avalanche `50.03%`, diff bias `0.0091`, 1 MB `H=7.99984`, $\chi^2=227.8$) | **4 / 4 PASS** (identical deterministic stats) |
| `test_p2p_2phones_direct` | **6 / 6 PASS** (`40/40` UTF-8, `0/2,000` forged, `366/366` voice exact) | **6 / 6 PASS** |
| `test_voice_sdk` | **3 / 3 PASS** (`5,215/5,215` frames, `SNR=23.22 dB`, `0.12 ms/frame`) | **3 / 3 PASS** |
| `amn256_telecom_redteam` | **17 / 17 PASS** (`2,980/2,980` voice, 11 vectors `0` accepted, V11 `0.003`) | **17 / 17 PASS** (`-O3` + **ASan/UBSan**) |
| `amn256_forensic_trace` | **7 / 7 PASS** (50% erasure + silent MitM healed, `0` header leaks) | **7 / 7 PASS** |
| `amn256_warzone_duplex` (120 s / 72k pkts) | **10 / 10 PASS** (`5,966/5,966` A→B, `5,975/5,975` B→A, `0` drops, `0/11,550` attacks, `1.63 s` `-O3`, `0.62 s` UBSan) | **10 / 10 PASS** (`0.23 s` `-O3`, **`0.76 s` ASan/UBSan**, 0 leaks, 0 UB) |
| `amn256_exhaustive_bench` | **5 / 5 PASS** (1 MB `H=7.99979/8`, $\chi^2=312.3$, `~4.4 MB/s` P-core) | **5 / 5 PASS** (**`7.08 MB/s` / `2.16 µs/pkt`** 1 MB; **`4.3 MB/s`** 744 KB & 5.0 MB UDP tunnels) |
| `organs_historical` (`6` modules) | **6 / 6 PASS** on `sample_1kb.txt` (`1,024 B`) | **6 / 6 PASS** |

---

## 3. Historical Organ Isolation Provenance

See [crypto_lab/organs_historical/README.md](file:///Users/mehdiwhb/Desktop/Adaptive_Transmorphic_Crypto_Complete_Pack/AMN-256_Public_Lab/crypto_lab/organs_historical/README.md) for the exact accounting of the 6 exploratory floating-point signal-processing scripts (`trunk.cpp` discarded; `tor.cpp` RLS predictor replaced by the exact algebraic `GF(2)` solver in `amn256_sdk.hpp`).

---

## 4. Open Research Roadmap

1. **Ephemeral Post-Quantum Key Establishment (`X25519 + ML-KEM-768` / PAKE)**: replace pre-shared passphrase bootstrap to eliminate offline dictionary attacks against captured `HELLO` frames.
2. **Independent External Cryptanalysis**: formal differential, linear, algebraic, integral, and side-channel evaluation of `field_with_epoch()` and `seal128()`, or comparative evaluation of a formally vetted symmetric cipher / PRF beneath the 4-branch `GF(2)` self-healing wire layer.
3. **Wire Expansion & Low-Bitrate Voice**: explore synchronized residual coding, Doubt-Loop-driven `2 → 3 → 4` branch elasticity, and low-bitrate vocoders (Opus / Codec2, 6–16 kbps) paired with a stateless UDP NAT relay.
