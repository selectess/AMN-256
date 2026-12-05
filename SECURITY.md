# Security Policy — AMN-256 Public Research Lab

## Experimental Research Status

**AMN-256** (*Adaptive Morphic Nucleus*) is an **experimental research prototype** investigating unified self-healing wire coding, authenticated sealing, causal epoch ratcheting, and reactive tampering mitigation in zero-dependency C++17.

> **DO NOT USE IN PRODUCTION.**
> This repository is published for open technical review, cryptanalysis, and reproducible experimentation. It MUST NOT be deployed to protect sensitive or life-safety communications without independent formal cryptanalysis and a production-grade ephemeral key-establishment layer.

## Known Security Boundaries (Transparently Documented)

1. **No Independent Third-Party Cryptanalysis Yet**: The internal non-linear round mixer (`field_with_epoch()`) and 128-bit seal (`seal128()`) have passed empirical statistical, differential-bias, linear-parity, and red-team suites, but have **not** undergone formal third-party cryptanalysis (differential, linear, algebraic, integral, SAT/SMT, or side-channel evaluation).
2. **Pre-Shared Passphrase Bootstrap**: The prototype derives a 32-byte master secret via `PBKDF2-HMAC-SHA-256` (`200,000` iterations) followed by a 3-way authenticated `HELLO` handshake (`HMAC-SHA-256`). An attacker who captures a `HELLO` packet can perform offline dictionary attacks against weak passphrases. A production deployment requires an ephemeral authenticated key-exchange / PAKE layer (e.g., `X25519 + ML-KEM-768`).
3. **Side-Channel Hardening**: Although `ct_equal()` and bitwise seal comparison avoid short-circuit tag comparison, the 6-pair erasure recovery loop terminates on the first valid branch pair, and `field_with_epoch()` uses data-dependent shifts/clamps; constant-time hardware side-channel resistance is outside the scope of v1.0.
4. **Epoch-Granularity Forward Secrecy**: `tx` overwrites its previous chain key in-place at every epoch ratchet (`SHA-256("AMNrchv1" || ck || next_ep || dir)`), while `rx` retains an 8-epoch sliding ring buffer (`EPOCH_CACHE = 8`) with `secure_wipe()` on eviction to absorb multi-epoch UDP jitter. Past traffic older than 8 epochs cannot be recovered from receiver memory, whereas the most recent 8 epochs remain in `rx` RAM while active.

## Reporting Vulnerabilities & Cryptanalytic Findings

Cryptanalytic breaks, algebraic distinguishers, protocol-level attacks, memory-safety bugs, or implementation issues are actively welcomed and will be publicly credited (with author consent):

- **Author:** Mehdi Wahbi (ORCID `0009-0007-0110-9437`, Casablanca, Morocco)
- **Preferred Channel:** Open a private GitHub Security Advisory on the repository once published, or include a minimal reproducible C++17 PoC targeting `app_core_sdk/amn256_sdk.hpp` (frozen v1.0 SHA-256 `42e542c1cf4d0da6e34a51fd745f62323cd976d6cb4690fa5f5fa178cf80388d`).
- **Expected Response:** Acknowledgement within 7 days; confirmed vulnerabilities and cryptanalytic findings will be documented in `SECURITY.md` and the next revision of the monograph.
