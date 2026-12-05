// Shared helpers for the AMN-256 test-suite: deterministic RNG, synthetic speech, WAV container,
// tiny assertion macros. No external files are needed anywhere in the test-suite.
#pragma once
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>
#include "amn256_sdk.hpp"

namespace amn256_test {

struct Rng {  // xoshiro-like splitmix64: deterministic, platform independent
    uint64_t s;
    explicit Rng(uint64_t seed) : s(seed) {}
    uint64_t operator()() {
        uint64_t z = (s += 0x9e3779b97f4a7c15ULL);
        z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
        z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
        return z ^ (z >> 31);
    }
    void fill(uint8_t* p, size_t n) { for (size_t i = 0; i < n; ++i) p[i] = uint8_t((*this)() >> 24); }
};

// Speech-like PCM16 mono: vibrato f0 (90-180 Hz), formant-shaped harmonics, 3-5 Hz syllabic envelope,
// breath noise and pauses. Deterministic for a given (seconds, rate, seed), fast even at 44.1 kHz.
static inline std::vector<int16_t> synth_speech(double seconds, int rate = 8000, uint64_t seed = 7) {
    Rng rng(seed);
    size_t n = size_t(seconds * rate);
    std::vector<int16_t> pcm(n);
    double phase = 0.0, f0 = 135.0, syl = 0.5, pause = 1.0;
    double env[8]{};
    const double inv_rate = 1.0 / rate;
    for (size_t i = 0; i < n; ++i) {
        if ((i & 63) == 0) {   // pitch & formant envelopes vary slowly (<10 Hz): refresh every 64 samples
            double t = double(i) * inv_rate;
            syl = 0.5 + 0.5 * std::sin(2 * M_PI * 3.7 * t + 1.3 * std::sin(2 * M_PI * 0.31 * t));
            pause = (std::fmod(t, 5.3) > 4.6) ? 0.03 : 1.0;
            f0 = 135.0 + 40.0 * std::sin(2 * M_PI * 0.45 * t) + 6.0 * std::sin(2 * M_PI * 5.5 * t);
            for (int h = 1; h <= 8; ++h) {
                double fh = f0 * h;
                if (fh > rate * 0.45) { env[h - 1] = 0.0; continue; }
                double d1 = (fh - 700.0) / 450.0, d2 = (fh - 1700.0) / 700.0, d3 = (fh - 2900.0) / 900.0;
                env[h - 1] = (std::exp(-d1 * d1) + 0.7 * std::exp(-d2 * d2) + 0.25 * std::exp(-d3 * d3)) / h;
            }
        }
        phase += 2 * M_PI * f0 * inv_rate;
        if (phase > 2 * M_PI) phase -= 2 * M_PI;
        double s1 = std::sin(phase), c1 = std::cos(phase);
        double sh = s1, ch = c1, v = env[0] * sh;
        for (int h = 1; h < 8; ++h) {   // Chebyshev/angle-addition recurrence: 1 sin/cos per sample
            double ns = sh * c1 + ch * s1;
            double nc = ch * c1 - sh * s1;
            sh = ns; ch = nc;
            v += env[h] * sh;
        }
        double noise = (double(rng() >> 11) / 9007199254740992.0 - 0.5) * 0.06;
        double x = (v * 0.55 * syl + noise * (0.3 + syl)) * pause;
        pcm[i] = int16_t(std::lround(std::clamp(x, -1.0, 1.0) * 14000.0));
    }
    return pcm;
}

// Minimal RIFF/WAVE container (PCM16 mono) so the "real WAV file" code path is exercised in memory.
static inline std::vector<uint8_t> make_wav_bytes(const std::vector<int16_t>& pcm, int rate) {
    std::vector<uint8_t> w(44 + pcm.size() * 2);
    auto u32 = [&](size_t o, uint32_t v) { std::memcpy(&w[o], &v, 4); };
    auto u16 = [&](size_t o, uint16_t v) { std::memcpy(&w[o], &v, 2); };
    std::memcpy(&w[0], "RIFF", 4); u32(4, uint32_t(36 + pcm.size() * 2)); std::memcpy(&w[8], "WAVEfmt ", 8);
    u32(16, 16); u16(20, 1); u16(22, 1); u32(24, rate); u32(28, rate * 2); u16(32, 2); u16(34, 16);
    std::memcpy(&w[36], "data", 4); u32(40, uint32_t(pcm.size() * 2));
    std::memcpy(&w[44], pcm.data(), pcm.size() * 2);
    return w;
}

static inline std::vector<uint8_t> read_file(const char* path) {
    std::ifstream ifs(path, std::ios::binary);
    return std::vector<uint8_t>((std::istreambuf_iterator<char>(ifs)), {});
}

static inline double now_sec() {
    return std::chrono::duration<double>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

// ---- tiny assertion harness ----
struct Tally { int pass = 0, fail = 0; };
static inline Tally& tally() { static Tally t; return t; }
#define AMN_CHECK(cond, ...)                                                                   \
    do {                                                                                       \
        if (cond) { ++amn256_test::tally().pass; std::printf("  [PASS] "); }                  \
        else { ++amn256_test::tally().fail; std::printf("  [FAIL] "); }                       \
        std::printf(__VA_ARGS__); std::printf("\n");                                           \
    } while (0)
static inline int finish(const char* name) {
    std::printf("== %s: %d passed, %d failed ==\n", name, tally().pass, tally().fail);
    return tally().fail == 0 ? 0 : 1;
}

// Establish a handshaken Session pair through in-memory HELLO exchange. Nonces come from `rng`.
static inline bool connect(amn256::Session& A, amn256::Session& B, const char* passphrase, Rng& rng,
                           uint32_t kdf_iters = 1000) {
    uint8_t master[32];
    amn256::derive_master(reinterpret_cast<const uint8_t*>(passphrase), std::strlen(passphrase), master, kdf_iters);
    uint8_t na[16], nb[16], f[16];
    rng.fill(na, 16); rng.fill(nb, 16);
    A.begin(master, 0, na); B.begin(master, 1, nb);
    uint8_t h[amn256::HELLO_SIZE];
    A.make_hello(h);
    for (int round = 0; round < 8 && !(A.ready && B.ready); ++round) {
        rng.fill(f, 16);
        int rb = B.on_hello(h, f);
        if (rb & amn256::HS_REPLY) B.make_hello(h); else break;
        rng.fill(f, 16);
        int ra = A.on_hello(h, f);
        if (ra & amn256::HS_REPLY) A.make_hello(h); else break;
    }
    amn256::secure_wipe(master, 32);
    return A.ready && B.ready;
}

}  // namespace amn256_test
