// AMN-256 — Adaptive Morphic Nucleus (research prototype, NOT audited)
// Single-header C++17 SDK: resilient wire codec + session handshake + 20 ms voice framing.
//
//  * zero dependency (SHA-256 / HMAC / PBKDF2 are embedded and verified against RFC/NIST vectors)
//  * Codec    : 12-round Feistel + 4-branch GF(2) projection + 128-bit seal (self-healing 2-of-4)
//  * Session  : authenticated 3-way nonce handshake -> fresh (key, salt, tag) for every session
//  * Forward secrecy at epoch granularity: the per-epoch chain key is advanced with SHA-256
//    and the previous states are wiped; the long-term key is never stored inside the codec.
//
// This file is the single source of truth: crypto_lab/, app_core_sdk/ tests and the Android JNI
// layer all include it (android_studio_project/.../amn256_sdk.hpp is a byte-identical copy that
// `make check-sync` verifies).
#pragma once
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <utility>

namespace amn256 {

static inline uint64_t rotl64(uint64_t x, int k) { return (x << k) | (x >> (64 - k)); }

// Best-effort secret erasure (volatile writes are not optimised away).
static inline void secure_wipe(void* p, size_t n) {
    volatile uint8_t* v = static_cast<volatile uint8_t*>(p);
    while (n--) *v++ = 0;
}
// Constant-time equality for secrets / MACs.
static inline bool ct_equal(const void* a, const void* b, size_t n) {
    const uint8_t* x = static_cast<const uint8_t*>(a);
    const uint8_t* y = static_cast<const uint8_t*>(b);
    uint8_t d = 0;
    for (size_t i = 0; i < n; ++i) d |= static_cast<uint8_t>(x[i] ^ y[i]);
    return d == 0;
}

// ============================================================================================
// SHA-256 / HMAC-SHA-256 / PBKDF2-HMAC-SHA-256 (FIPS 180-4, RFC 2104, RFC 8018)
// ============================================================================================
struct Sha256 {
    uint32_t h[8]{};
    uint8_t buf[64]{};
    uint64_t total = 0;
    size_t fill = 0;

    Sha256() { reset(); }
    void reset() {
        static const uint32_t iv[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
        std::memcpy(h, iv, sizeof(iv));
        total = 0; fill = 0;
    }
    static uint32_t ror(uint32_t x, int k) { return (x >> k) | (x << (32 - k)); }
    void block(const uint8_t* p) {
        static const uint32_t K[64] = {
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
        uint32_t w[64];
        for (int i = 0; i < 16; ++i)
            w[i] = (uint32_t(p[4 * i]) << 24) | (uint32_t(p[4 * i + 1]) << 16) | (uint32_t(p[4 * i + 2]) << 8) | p[4 * i + 3];
        for (int i = 16; i < 64; ++i) {
            uint32_t s0 = ror(w[i - 15], 7) ^ ror(w[i - 15], 18) ^ (w[i - 15] >> 3);
            uint32_t s1 = ror(w[i - 2], 17) ^ ror(w[i - 2], 19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16] + s0 + w[i - 7] + s1;
        }
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
        for (int i = 0; i < 64; ++i) {
            uint32_t S1 = ror(e, 6) ^ ror(e, 11) ^ ror(e, 25);
            uint32_t ch = (e & f) ^ (~e & g);
            uint32_t t1 = hh + S1 + ch + K[i] + w[i];
            uint32_t S0 = ror(a, 2) ^ ror(a, 13) ^ ror(a, 22);
            uint32_t mj = (a & b) ^ (a & c) ^ (b & c);
            uint32_t t2 = S0 + mj;
            hh = g; g = f; f = e; e = d + t1; d = c; c = b; b = a; a = t1 + t2;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e; h[5] += f; h[6] += g; h[7] += hh;
    }
    void update(const void* data, size_t n) {
        const uint8_t* p = static_cast<const uint8_t*>(data);
        total += n;
        while (n > 0) {
            size_t take = std::min(n, size_t(64) - fill);
            std::memcpy(buf + fill, p, take);
            fill += take; p += take; n -= take;
            if (fill == 64) { block(buf); fill = 0; }
        }
    }
    void final(uint8_t out[32]) {
        uint64_t bits = total * 8;
        uint8_t pad = 0x80;
        update(&pad, 1);
        uint8_t z = 0;
        while (fill != 56) update(&z, 1);
        uint8_t len[8];
        for (int i = 0; i < 8; ++i) len[i] = static_cast<uint8_t>(bits >> (56 - 8 * i));
        update(len, 8);
        for (int i = 0; i < 8; ++i) {
            out[4 * i] = uint8_t(h[i] >> 24); out[4 * i + 1] = uint8_t(h[i] >> 16);
            out[4 * i + 2] = uint8_t(h[i] >> 8); out[4 * i + 3] = uint8_t(h[i]);
        }
    }
};

static inline void sha256(const void* data, size_t n, uint8_t out[32]) {
    Sha256 s; s.update(data, n); s.final(out);
}

// HMAC with precomputed ipad/opad contexts (cheap to reuse -> fast PBKDF2).
struct HmacSha256 {
    Sha256 in0, out0;
    HmacSha256() = default;
    HmacSha256(const void* key, size_t klen) { init(key, klen); }
    void init(const void* key, size_t klen) {
        uint8_t k[64]{};
        if (klen > 64) sha256(key, klen, k); else std::memcpy(k, key, klen);
        uint8_t ip[64], op[64];
        for (int i = 0; i < 64; ++i) { ip[i] = k[i] ^ 0x36; op[i] = k[i] ^ 0x5c; }
        in0.reset(); in0.update(ip, 64);
        out0.reset(); out0.update(op, 64);
        secure_wipe(k, sizeof(k)); secure_wipe(ip, sizeof(ip)); secure_wipe(op, sizeof(op));
    }
    // multi-part message: begin() -> update()* -> final()
    Sha256 ctx;
    void begin() { ctx = in0; }
    void update(const void* d, size_t n) { ctx.update(d, n); }
    void final(uint8_t out[32]) {
        uint8_t inner[32];
        ctx.final(inner);
        Sha256 o = out0; o.update(inner, 32); o.final(out);
        secure_wipe(inner, sizeof(inner));
    }
    void mac(const void* msg, size_t n, uint8_t out[32]) { begin(); update(msg, n); final(out); }
};

static inline void hmac_sha256(const void* key, size_t klen, const void* msg, size_t mlen, uint8_t out[32]) {
    HmacSha256 h(key, klen); h.mac(msg, mlen, out);
}

static inline void pbkdf2_hmac_sha256(const uint8_t* pw, size_t pwlen, const uint8_t* salt, size_t slen,
                                      uint32_t iterations, uint8_t* out, size_t outlen) {
    HmacSha256 prf(pw, pwlen);
    for (uint32_t blk = 1; outlen > 0; ++blk) {
        uint8_t ctr[4] = {uint8_t(blk >> 24), uint8_t(blk >> 16), uint8_t(blk >> 8), uint8_t(blk)};
        uint8_t u[32], t[32];
        prf.begin(); prf.update(salt, slen); prf.update(ctr, 4); prf.final(u);
        std::memcpy(t, u, 32);
        for (uint32_t i = 1; i < iterations; ++i) {
            uint8_t un[32];
            prf.mac(u, 32, un);
            std::memcpy(u, un, 32);
            for (int j = 0; j < 32; ++j) t[j] ^= u[j];
        }
        size_t take = std::min<size_t>(32, outlen);
        std::memcpy(out, t, take);
        out += take; outlen -= take;
        secure_wipe(u, 32); secure_wipe(t, 32);
    }
}

// Passphrase -> 32-byte master secret (stretching only; a PAKE / X25519+ML-KEM bootstrap is still
// required against an attacker who records a handshake and brute-forces the passphrase offline).
static constexpr uint32_t MASTER_KDF_ITERATIONS = 200000;
static inline void derive_master(const uint8_t* passphrase, size_t len, uint8_t master32[32],
                                 uint32_t iterations = MASTER_KDF_ITERATIONS) {
    static const uint8_t salt[] = "AMN256/v2/master";
    pbkdf2_hmac_sha256(passphrase, len, salt, sizeof(salt) - 1, iterations, master32, 32);
}

// ============================================================================================
// Wire format
// ============================================================================================
struct EpochState {
    uint64_t epoch_id = 0;
    uint64_t ck[4]{};      // epoch chain key: one-way ratchet (SHA-256); replaces the static key
    int64_t  g[4]{};
    int64_t  V[4]{};
    uint64_t morph_u[4]{};
};

// 72-byte fixed wire packet (naturally aligned, zero padding, exact ABI across C++17 / JNI / Kotlin)
struct WirePacket {
    uint32_t session_tag = 0;  // offset 0..3   public routing tag, SEALED
    uint8_t  dir = 0;          // offset 4      0=A->B, 1=B->A, SEALED
    uint8_t  pkt_type = 0;     // offset 5      1=CHAT 2=VOICE 3=SMS, SEALED
    uint8_t  valid_mask = 0x0F;// offset 6      erasure marker: deliberately NOT sealed
    uint8_t  regime_flag = 0;  // offset 7      "please harden the stream you send me", SEALED
    uint64_t seq_id = 0;       // offset 8..15  per-direction sequence, SEALED (tweak)
    uint64_t epoch_id = 0;     // offset 16..23 SEALED
    uint64_t branch[4]{};      // offset 24..55
    uint64_t seal0 = 0;        // offset 56..63
    uint64_t seal1 = 0;        // offset 64..71
};
static_assert(sizeof(WirePacket) == 72, "WirePacket must be exactly 72 bytes");
static_assert(alignof(WirePacket) == 8, "WirePacket must be naturally 8-byte aligned");
static_assert(offsetof(WirePacket, pkt_type) == 5, "pkt_type must be at byte offset 5");
static_assert(offsetof(WirePacket, regime_flag) == 7, "regime_flag must be at byte offset 7");
static_assert(offsetof(WirePacket, seq_id) == 8, "seq_id must be 8-byte aligned");

// Built-in IMA-ADPCM 4:1 codec (8 kHz PCM16, 20 ms frames).
struct ImaAdpcmState {
    int32_t valprev = 0;
    int32_t index = 0;

    static constexpr int8_t INDEX_TABLE[16] = {-1, -1, -1, -1, 2, 4, 6, 8, -1, -1, -1, -1, 2, 4, 6, 8};
    static constexpr int16_t STEP_TABLE[89] = {
        7, 8, 9, 10, 11, 12, 13, 14, 16, 17, 19, 21, 23, 25, 28, 31,
        34, 37, 41, 45, 50, 55, 60, 66, 73, 80, 88, 97, 107, 118, 130, 143,
        157, 173, 190, 209, 230, 253, 279, 307, 337, 371, 408, 449, 494, 544, 598, 658,
        724, 796, 876, 963, 1060, 1166, 1282, 1411, 1552, 1707, 1878, 2066, 2272, 2499, 2749, 3024,
        3327, 3660, 4026, 4428, 4871, 5358, 5894, 6484, 7132, 7845, 8630, 9493, 10442, 11487, 12635, 13899,
        15289, 16818, 18500, 20350, 22385, 24623, 27086, 29794, 32767};

    uint8_t encode_nibble(int16_t sample) {
        int32_t step = STEP_TABLE[index];
        int32_t diff = static_cast<int32_t>(sample) - valprev;
        uint8_t code = 0;
        if (diff < 0) { code = 8; diff = -diff; }
        int32_t vpdiff = step >> 3;
        if (diff >= step) { code |= 4; diff -= step; vpdiff += step; }
        step >>= 1;
        if (diff >= step) { code |= 2; diff -= step; vpdiff += step; }
        step >>= 1;
        if (diff >= step) { code |= 1; vpdiff += step; }
        if (code & 8) valprev -= vpdiff; else valprev += vpdiff;
        valprev = std::clamp(valprev, -32768, 32767);
        index = std::clamp(index + INDEX_TABLE[code], 0, 88);
        return code;
    }
    int16_t decode_nibble(uint8_t code) {
        int32_t step = STEP_TABLE[index];
        int32_t vpdiff = step >> 3;
        if (code & 4) vpdiff += step;
        if (code & 2) vpdiff += (step >> 1);
        if (code & 1) vpdiff += (step >> 2);
        if (code & 8) valprev -= vpdiff; else valprev += vpdiff;
        valprev = std::clamp(valprev, -32768, 32767);
        index = std::clamp(index + INDEX_TABLE[code & 15], 0, 88);
        return static_cast<int16_t>(valprev);
    }
    void encode_frame160(const int16_t in160[160], uint8_t out80[80]) {
        for (int i = 0; i < 80; ++i) {
            uint8_t lo = encode_nibble(in160[2 * i]);
            uint8_t hi = encode_nibble(in160[2 * i + 1]);
            out80[i] = static_cast<uint8_t>((hi << 4) | (lo & 0x0F));
        }
    }
    void decode_frame160(const uint8_t in80[80], int16_t out160[160]) {
        for (int i = 0; i < 80; ++i) {
            out160[2 * i] = decode_nibble(in80[i] & 0x0F);
            out160[2 * i + 1] = decode_nibble((in80[i] >> 4) & 0x0F);
        }
    }
};

// Voice frame = 96 B plaintext = 6 AMN blocks = 6 x 72 B = 432 B on the wire per 20 ms
//   [0..1] valprev (int16 LE)  [2] index  [3..4] frame counter (u16 LE)  [5..84] ADPCM  [85..95] zero
// The ADPCM predictor state travels INSIDE every frame -> a lost frame never desynchronises the decoder.
static constexpr int VOICE_BLOCKS = 6;
static constexpr size_t VOICE_WIRE_BYTES = VOICE_BLOCKS * sizeof(WirePacket);  // 432

// ============================================================================================
// Codec: one direction of one session
// ============================================================================================
class Codec {
public:
    static constexpr size_t   EPOCH_CACHE = 8;           // sliding receiver window of 8 recent epochs (cur + 7 prior)
    static constexpr int64_t  ONE = (1LL << 24);
    static constexpr uint64_t MAX_FORWARD_JUMP = 1024;   // max accepted seq gap
    static constexpr uint64_t MAX_EPOCH_JUMP = 128;      // max speculative epochs per packet (== gap / 8)
    static constexpr uint64_t SPEC_RESERVE = 16;         // protected floor for small/medium blackout recovery
    static constexpr uint64_t SPEC_CREDIT_MAX = 144;     // anti-amplification budget (16 reserve + 128 big-jump)
    static constexpr uint64_t NORMAL_EPOCH = 32, HARDENED_EPOCH = 8;
    static constexpr uint64_t ESCALATE_SCORE = 25;       // net rejects before the Doubt Loop escalates
    static constexpr uint64_t CALM_TO_RELAX = 512;       // clean packets before de-escalation

    uint32_t session_tag = 0;
    uint8_t  dir = 0;

    EpochState cur{};                                    // newest epoch state (sender advances in-place)
    EpochState prev_ring[EPOCH_CACHE - 1]{};             // receiver ring buffer of 7 prior epochs (strict wipe on eviction)
    uint8_t    ring_count = 0;
    uint8_t    ring_next = 0;

    // sender state
    uint64_t send_seq = 0;
    uint64_t epoch_start_seq = 0;
    uint64_t epoch_size = NORMAL_EPOCH;
    bool     hardened_regime = false;     // cadence currently hardened (epoch_size == 8)
    bool     advertise_hardened = false;  // value put in regime_flag (set by Session from rx doubt state)
    uint16_t voice_ctr = 0;
    ImaAdpcmState adpcm_enc{};

    // receiver state (128-bit sliding anti-replay window -> up to 21 voice frames / 420 ms jitter)
    uint64_t max_seen_seq = 0;
    uint64_t replay_lo = 0;
    uint64_t replay_hi = 0;
    bool     has_accepted = false;
    uint8_t  peer_regime = 0;             // regime_flag of the last AUTHENTICATED packet
    uint64_t spec_credit = SPEC_CREDIT_MAX;
    uint64_t auth_credit_tick = 0;        // refills spec_credit (+1 per 16 authenticated packets only)

    // Doubt Loop
    uint64_t doubt_blocks = 0;            // cumulative rejected packets (statistics)
    uint64_t doubt_score = 0;             // +1 per reject, -1 per accept (floor 0)
    uint64_t calm_run = 0;
    bool     under_attack = false;        // receiver-side escalation state

    // statistics
    uint64_t epoch_ratchets = 0;
    uint64_t spec_advances = 0;           // epoch advances performed on unauthenticated packets

    Codec() = default;
    ~Codec() { wipe(); }

    void wipe() {
        secure_wipe(&cur, sizeof(cur));
        secure_wipe(prev_ring, sizeof(prev_ring));
        ring_count = 0;
        ring_next = 0;
    }

    // Legacy-compatible init: (tag, 256-bit key, 128-bit salt, direction).
    // The key and salt are consumed once to derive the epoch-0 chain key and are NOT kept.
    void init(uint32_t tag, const std::array<uint64_t, 4>& key256, const std::array<uint64_t, 2>& salt128,
              uint8_t direction) {
        wipe();
        session_tag = tag;
        dir = direction & 1;

        send_seq = 0; epoch_start_seq = 0; max_seen_seq = 0; replay_lo = 0; replay_hi = 0;
        has_accepted = false; ring_count = 0; ring_next = 0;
        doubt_blocks = 0; doubt_score = 0; calm_run = 0; under_attack = false;
        epoch_ratchets = 0; spec_advances = 0; spec_credit = SPEC_CREDIT_MAX; auth_credit_tick = 0;
        epoch_size = NORMAL_EPOCH; hardened_regime = false; advertise_hardened = false; peer_regime = 0;
        voice_ctr = 0; adpcm_enc = {};

        uint8_t in[8 + 32 + 16 + 1];
        std::memcpy(in, "AMNck0v2", 8);
        std::memcpy(in + 8, key256.data(), 32);
        std::memcpy(in + 40, salt128.data(), 16);
        in[56] = dir;
        uint8_t d[32];
        sha256(in, sizeof(in), d);
        secure_wipe(in, sizeof(in));
        std::memcpy(cur.ck, d, 32);
        secure_wipe(d, sizeof(d));

        cur.epoch_id = 0;
        for (int m = 0; m < 4; ++m) {
            uint64_t seed = rotl64(cur.ck[m] ^ (0x9e3779b97f4a7c15ULL * (m + 1)), 13 * (m + 1));
            seed *= 0xbf58476d1ce4e5b9ULL;
            seed ^= (seed >> 29);
            cur.g[m] = static_cast<int64_t>((seed & 0x1FFFFFFULL) - ONE);
            cur.V[m] = static_cast<int64_t>((seed >> 25) & 0xFFFFFFULL);
            cur.morph_u[m] = seed ^ rotl64(cur.ck[(m + 2) & 3], 19 + 7 * m);
        }
        secure_wipe(prev_ring, sizeof(prev_ring));   // no stale copies of epoch-0 key
        ring_count = 0;
        ring_next = 0;
    }

    // One-way epoch ratchet: ck' = SHA-256("AMNrchv1" || ck || epoch+1 || dir). Old ck is overwritten.
    static void advance_epoch(EpochState& st, uint8_t d) {
        uint64_t next_ep = st.epoch_id + 1;
        uint8_t in[8 + 32 + 8 + 1];
        std::memcpy(in, "AMNrchv1", 8);
        std::memcpy(in + 8, st.ck, 32);
        std::memcpy(in + 40, &next_ep, 8);
        in[48] = d;
        uint8_t out[32];
        sha256(in, sizeof(in), out);
        std::memcpy(st.ck, out, 32);
        secure_wipe(in, sizeof(in)); secure_wipe(out, sizeof(out));

        for (int m = 0; m < 4; ++m) {
            uint64_t drive = rotl64(st.ck[m] ^ (next_ep * 0x9e3779b97f4a7c15ULL), 11 * (m + 1))
                           ^ st.morph_u[(m + 1) & 3] ^ (static_cast<uint64_t>(d) << 56);
            int64_t z_q = static_cast<int64_t>(drive & 0xFFFFFFULL) - (ONE / 2);
            st.V[m] = (st.V[m] * 7) / 8 + std::llabs(z_q);
            int sp = (st.V[m] >= ONE) ? (st.V[m] -= ONE, +1) : -1;
            int64_t g2 = (st.g[m] * st.g[m]) >> 24;
            int64_t dg = (((st.g[m] * (ONE - g2)) >> 24) >> 3) + ((((sp > 0) ? ONE : -ONE) - st.g[m]) >> 4);
            st.g[m] = std::clamp(st.g[m] + dg, -ONE, ONE);
            uint64_t mix = (drive ^ static_cast<uint64_t>(st.g[m] + ONE)) * 0x94d049bb133111ebULL;
            st.morph_u[m] = rotl64(st.morph_u[m] ^ mix, 19 + 3 * m) ^ (mix >> 29);
        }
        st.epoch_id = next_ep;
    }

    uint64_t field_with_epoch(const EpochState& st, uint64_t R, uint64_t domain_r, uint64_t seq) const {
        uint64_t dtag = (static_cast<uint64_t>(dir) << 56) ^ (domain_r * 0xbf58476d1ce4e5b9ULL);
        uint64_t s0 = R ^ st.ck[0] ^ st.morph_u[0] ^ (seq * 0x9e3779b97f4a7c15ULL) ^ dtag;
        uint64_t s1 = rotl64(R, 19) ^ st.ck[1] ^ st.morph_u[1] ^ rotl64(seq, 23) ^ (dtag * 0x94d049bb133111ebULL);
        uint64_t s2 = rotl64(R, 37) ^ st.ck[2] ^ st.morph_u[2] ^ (seq * 0xd6e8feb86659fd93ULL) ^ rotl64(st.ck[0], 31);
        uint64_t s3 = rotl64(R, 53) ^ st.ck[3] ^ st.morph_u[3] ^ rotl64(seq, 41) ^ rotl64(st.ck[1], 47);

        uint64_t state[4] = {s0, s1, s2, s3};
        int64_t lg[4] = {st.g[0], st.g[1], st.g[2], st.g[3]};
        int64_t lV[4] = {st.V[0], st.V[1], st.V[2], st.V[3]};

        uint64_t acc = s0 ^ rotl64(s1, 11) ^ rotl64(s2, 29) ^ rotl64(s3, 47);
        for (int sweep = 0; sweep < 2; ++sweep) {
            for (int m = 0; m < 4; ++m) {
                uint64_t lane = (acc >> (m * 16)) & 0xFFFFULL;
                uint64_t score = (lane * ((st.ck[m] >> ((sweep * 17 + m * 13) & 31)) | 1ULL))
                                 ^ state[m] ^ st.morph_u[(m + sweep) & 3];
                int64_t z_q = static_cast<int64_t>(score & 0xFFFFFFULL) - (ONE / 2);
                lV[m] = (lV[m] * 7) / 8 + std::llabs(z_q);
                int sp = (lV[m] >= ONE) ? (lV[m] -= ONE, +1) : ((lV[m] < ONE / 4) ? (lV[m] = 0, -1) : 0);
                int64_t g2 = (lg[m] * lg[m]) >> 24;
                int64_t dg = (((lg[m] * (ONE - g2)) >> 24) >> 3) + ((((sp >= 0) ? ONE : -ONE) - lg[m]) >> 4);
                lg[m] = std::clamp(lg[m] + dg, -ONE, ONE);
                uint64_t mix = (static_cast<uint64_t>(lg[m] + ONE) ^ rotl64(score, 17 + 7 * m)) * 0x94d049bb133111ebULL;
                state[m] = rotl64(state[m] ^ mix, 21 + 3 * m);
                acc ^= rotl64(mix ^ state[(m + 2) & 3], 23 + 5 * m);
            }
        }
        acc ^= (acc >> 30); acc *= 0xbf58476d1ce4e5b9ULL;
        acc ^= (acc >> 27); acc *= 0x94d049bb133111ebULL;
        acc ^= (acc >> 31);
        return acc;
    }

    std::pair<uint64_t, uint64_t> enc128(const EpochState& st, uint64_t L, uint64_t R, uint64_t seq) const {
        for (uint64_t r = 0; r < 12; ++r) {
            uint64_t nL = R;
            uint64_t nR = L ^ field_with_epoch(st, R, r, seq);
            L = nL; R = nR;
        }
        return {L, R};
    }
    std::pair<uint64_t, uint64_t> dec128(const EpochState& st, uint64_t L, uint64_t R, uint64_t seq) const {
        for (int r = 11; r >= 0; --r) {
            uint64_t pR = L;
            uint64_t pL = R ^ field_with_epoch(st, L, static_cast<uint64_t>(r), seq);
            L = pL; R = pR;
        }
        return {L, R};
    }

    // 128-bit seal over (ciphertext, session_tag, seq, epoch, dir, pkt_type, regime_flag).
    // valid_mask is intentionally excluded: a relay that marks a branch as erased must not break the seal.
    std::pair<uint64_t, uint64_t> seal128(const EpochState& st, uint64_t cL, uint64_t cR, uint64_t seq,
                                          uint32_t tag, uint8_t pkt_type, uint8_t regime) const {
        uint64_t hdr = static_cast<uint64_t>(tag) | (static_cast<uint64_t>(regime) << 32) |
                       (static_cast<uint64_t>(dir) << 40) | (static_cast<uint64_t>(pkt_type) << 48);
        uint64_t t = (hdr ^ rotl64(st.epoch_id, 32)) * 0x517cc1b727220a95ULL;
        t ^= (t >> 29);
        uint64_t h0 = field_with_epoch(st, cL ^ t, 200, seq) ^ rotl64(field_with_epoch(st, cR ^ rotl64(t, 13), 201, seq), 19);
        uint64_t h1 = field_with_epoch(st, cR ^ h0, 202, seq) ^ rotl64(field_with_epoch(st, cL ^ rotl64(h0, 29), 203, seq), 37);
        return {h0, h1};
    }

    void set_hardened(bool on) {
        hardened_regime = on;
        epoch_size = on ? HARDENED_EPOCH : NORMAL_EPOCH;
    }

    WirePacket encode_block(const uint8_t in16[16], uint8_t pkt_type) {
        uint64_t seq = send_seq++;
        if (seq - epoch_start_seq >= epoch_size) {
            advance_epoch(cur, dir);   // in place: the previous chain key is overwritten (forward secrecy)
            ++epoch_ratchets;
            epoch_start_seq = seq;
        }
        uint64_t L = 0, R = 0;
        std::memcpy(&L, in16, 8);
        std::memcpy(&R, in16 + 8, 8);
        auto [cL, cR] = enc128(cur, L, R, seq);

        WirePacket p{};
        p.session_tag = session_tag;
        p.seq_id = seq;
        p.epoch_id = cur.epoch_id;
        p.dir = dir;
        p.pkt_type = pkt_type;
        p.valid_mask = 0x0F;
        p.regime_flag = advertise_hardened ? 1 : 0;

        uint64_t m2 = field_with_epoch(cur, 0xA5A5A5A5A5A5A5A5ULL, 101, seq);
        uint64_t m3 = field_with_epoch(cur, 0x5A5A5A5A5A5A5A5AULL, 102, seq);
        p.branch[0] = cL;
        p.branch[1] = cR;
        p.branch[2] = cL ^ cR ^ m2;
        p.branch[3] = cL ^ rotl64(cR, 17) ^ m3;
        auto [s0, s1] = seal128(cur, cL, cR, seq, p.session_tag, p.pkt_type, p.regime_flag);
        p.seal0 = s0;
        p.seal1 = s1;
        return p;
    }

    bool decode_block(const WirePacket& p, uint8_t out16[16]) {
        bool ok = decode_impl(p, out16);
        if (ok) note_accept(p); else note_reject();
        return ok;
    }

    // Doubt Loop: called automatically after every rejected packet.
    void escalate_if_needed() {
        if (doubt_score >= ESCALATE_SCORE) under_attack = true;
    }

    // ---- multi-block messages (<= 240 B): [u16 len][payload][pad] -> N x 72 B ----
    static constexpr size_t MAX_MESSAGE = 240;
    size_t encode_message(const uint8_t* pt, size_t len, uint8_t pkt_type, uint8_t* out, size_t out_cap,
                          bool simulate_branch_loss = false) {
        if (len > MAX_MESSAGE) return 0;
        size_t n_blocks = (len + 2 + 15) / 16;
        if (out_cap < n_blocks * sizeof(WirePacket)) return 0;
        uint8_t padded[16 * 16]{};
        uint16_t ulen = static_cast<uint16_t>(len);
        std::memcpy(padded, &ulen, 2);
        if (len) std::memcpy(padded + 2, pt, len);
        for (size_t i = 0; i < n_blocks; ++i) {
            WirePacket p = encode_block(padded + i * 16, pkt_type);
            if (simulate_branch_loss) { p.branch[0] = 0; p.branch[1] = 0; p.valid_mask = 0x0C; }
            std::memcpy(out + i * sizeof(WirePacket), &p, sizeof(p));
        }
        return n_blocks * sizeof(WirePacket);
    }
    // returns plaintext length, or -1 on any failure
    int decode_message(const uint8_t* wire, size_t wlen, uint8_t* out, size_t out_cap) {
        if (wlen == 0 || wlen % sizeof(WirePacket) != 0 || wlen > 16 * sizeof(WirePacket)) return -1;
        size_t n_blocks = wlen / sizeof(WirePacket);
        uint8_t dec[16 * 16]{};
        for (size_t i = 0; i < n_blocks; ++i) {
            WirePacket p{};
            std::memcpy(&p, wire + i * sizeof(WirePacket), sizeof(p));
            if (!decode_block(p, dec + i * 16)) return -1;
        }
        uint16_t ulen = 0;
        std::memcpy(&ulen, dec, 2);
        if (size_t(ulen) + 2 > n_blocks * 16 || ulen > out_cap) return -1;
        std::memcpy(out, dec + 2, ulen);
        return ulen;
    }

    // ---- 20 ms voice: 160 PCM16 -> 6 x 72 B (stateless decode) ----
    void encode_voice_20ms(const int16_t pcm160[160], WirePacket out[VOICE_BLOCKS]) {
        uint8_t buf[16 * VOICE_BLOCKS]{};
        int16_t vp = static_cast<int16_t>(adpcm_enc.valprev);
        buf[0] = uint8_t(uint16_t(vp) & 0xFF); buf[1] = uint8_t(uint16_t(vp) >> 8);
        buf[2] = static_cast<uint8_t>(adpcm_enc.index);
        buf[3] = uint8_t(voice_ctr & 0xFF); buf[4] = uint8_t(voice_ctr >> 8);
        ++voice_ctr;
        adpcm_enc.encode_frame160(pcm160, buf + 5);
        for (int i = 0; i < VOICE_BLOCKS; ++i) out[i] = encode_block(buf + i * 16, 2);
    }
    bool decode_voice_20ms(const WirePacket in[VOICE_BLOCKS], int16_t pcm160[160], uint16_t* frame_ctr = nullptr) {
        uint8_t buf[16 * VOICE_BLOCKS]{};
        for (int i = 0; i < VOICE_BLOCKS; ++i)
            if (!decode_block(in[i], buf + i * 16)) return false;
        ImaAdpcmState st;
        st.valprev = static_cast<int16_t>(uint16_t(buf[0]) | (uint16_t(buf[1]) << 8));
        st.index = std::clamp<int>(buf[2], 0, 88);
        if (frame_ctr) *frame_ctr = uint16_t(buf[3] | (buf[4] << 8));
        st.decode_frame160(buf + 5, pcm160);
        return true;
    }

private:
    bool find_cached_epoch(uint64_t ep, EpochState& out) const {
        if (ep == cur.epoch_id) { out = cur; return true; }
        for (uint8_t i = 0; i < ring_count; ++i) {
            if (prev_ring[i].epoch_id == ep) { out = prev_ring[i]; return true; }
        }
        return false;
    }

    void push_prev_epoch(const EpochState& old) {
        constexpr uint8_t CAP = static_cast<uint8_t>(EPOCH_CACHE - 1);
        if (ring_count == CAP) {
            secure_wipe(&prev_ring[ring_next], sizeof(EpochState));   // strict wipe on eviction
        } else {
            ++ring_count;
        }
        prev_ring[ring_next] = old;
        ring_next = static_cast<uint8_t>((ring_next + 1) % CAP);
    }

    bool is_replayed(uint64_t seq) const {
        if (!has_accepted || seq > max_seen_seq) return false;
        uint64_t d = max_seen_seq - seq;
        if (d >= 128) return true;
        return ((d < 64 ? (replay_lo >> d) : (replay_hi >> (d - 64))) & 1ULL) != 0;
    }

    void mark_accepted(uint64_t seq) {
        if (!has_accepted) {
            max_seen_seq = seq; replay_lo = 1ULL; replay_hi = 0; has_accepted = true;
            return;
        }
        if (seq > max_seen_seq) {
            uint64_t sh = seq - max_seen_seq;
            if (sh >= 128) {
                replay_lo = 1ULL; replay_hi = 0;
            } else if (sh >= 64) {
                replay_hi = replay_lo << (sh - 64);
                replay_lo = 1ULL;
            } else {
                replay_hi = (replay_hi << sh) | (replay_lo >> (64 - sh));
                replay_lo = (replay_lo << sh) | 1ULL;
            }
            max_seen_seq = seq;
        } else {
            uint64_t d = max_seen_seq - seq;
            if (d < 64) replay_lo |= (1ULL << d);
            else if (d < 128) replay_hi |= (1ULL << (d - 64));
        }
    }

    bool decode_impl(const WirePacket& p, uint8_t out16[16]) {
        if (p.dir != dir || p.session_tag != session_tag) return false;
        if (is_replayed(p.seq_id)) return false;
        if (has_accepted && p.seq_id > max_seen_seq && (p.seq_id - max_seen_seq) > MAX_FORWARD_JUMP) return false;
        if (p.epoch_id > p.seq_id / HARDENED_EPOCH) return false;  // an epoch needs >= 8 packets

        EpochState cand;
        bool adv = false;
        uint64_t spent_credit = 0;
        if (find_cached_epoch(p.epoch_id, cand)) {
            // hit in cur or 7-slot ring buffer (8 recent epochs total)
        } else if (p.epoch_id > cur.epoch_id && (p.epoch_id - cur.epoch_id) <= MAX_EPOCH_JUMP) {
            uint64_t jump = p.epoch_id - cur.epoch_id;
            uint64_t cost = jump - 1;                         // +1 (the normal next epoch) is free
            uint64_t need = (jump > SPEC_RESERVE) ? (SPEC_RESERVE + cost) : cost;
            if (spec_credit < need) return false;             // refuse unauthenticated heavy work
            spec_credit -= cost;
            spent_credit = cost;
            cand = cur;
            while (cand.epoch_id < p.epoch_id) { advance_epoch(cand, dir); ++spec_advances; }
            adv = true;
        } else return false;

        uint64_t seq = p.seq_id;
        uint64_t m2 = field_with_epoch(cand, 0xA5A5A5A5A5A5A5A5ULL, 101, seq);
        uint64_t m3 = field_with_epoch(cand, 0x5A5A5A5A5A5A5A5AULL, 102, seq);
        auto v = [&](int i) { return (p.valid_mask >> i) & 1; };
        uint64_t cL = 0, cR = 0;
        auto chk = [&](uint64_t x, uint64_t y) {
            auto [s0, s1] = seal128(cand, x, y, seq, p.session_tag, p.pkt_type, p.regime_flag);
            uint64_t diff = (s0 ^ p.seal0) | (s1 ^ p.seal1);   // constant-time compare
            if (diff == 0) { cL = x; cR = y; return true; }
            return false;
        };

        bool ok = false;
        if (!ok && v(0) && v(1) && chk(p.branch[0], p.branch[1])) ok = true;
        if (!ok && v(0) && v(2) && chk(p.branch[0], p.branch[0] ^ p.branch[2] ^ m2)) ok = true;
        if (!ok && v(1) && v(2) && chk(p.branch[1] ^ p.branch[2] ^ m2, p.branch[1])) ok = true;
        if (!ok && v(0) && v(3) && chk(p.branch[0], rotl64(p.branch[0] ^ p.branch[3] ^ m3, 64 - 17))) ok = true;
        if (!ok && v(1) && v(3) && chk(rotl64(p.branch[1], 17) ^ p.branch[3] ^ m3, p.branch[1])) ok = true;
        if (!ok && v(2) && v(3)) {
            uint64_t rhs = (p.branch[2] ^ m2) ^ (p.branch[3] ^ m3);
            for (int b0 = 0; b0 <= 1 && !ok; ++b0) {
                uint64_t tR = static_cast<uint64_t>(b0); int cur_b = 0;
                for (int st = 0; st < 63; ++st) {
                    int nxt = (cur_b + 17) % 64;
                    if (((tR >> cur_b) & 1ULL) ^ ((rhs >> nxt) & 1ULL)) tR |= (1ULL << nxt);
                    cur_b = nxt;
                }
                if (chk(tR ^ p.branch[2] ^ m2, tR)) ok = true;
            }
        }
        if (!ok) { secure_wipe(&cand, sizeof(cand)); return false; }

        auto [pL, pR] = dec128(cand, cL, cR, seq);
        std::memcpy(out16, &pL, 8);
        std::memcpy(out16 + 8, &pR, 8);

        if (adv) {
            // Refund credit on authenticated jump so legitimate blackouts never lose budget
            spec_credit = std::min<uint64_t>(SPEC_CREDIT_MAX, spec_credit + spent_credit);
            // Authenticated advance: populate every intermediate epoch into the ring buffer
            // (so skipped epochs arriving late due to jitter still hit the 8-epoch window)
            // while secure_wipe-ing every evicted slot.
            while (cur.epoch_id < p.epoch_id) {
                push_prev_epoch(cur);
                if (cur.epoch_id + 1 == p.epoch_id) {
                    cur = cand;
                } else {
                    advance_epoch(cur, dir);
                }
                ++epoch_ratchets;
            }
        }
        secure_wipe(&cand, sizeof(cand));
        mark_accepted(seq);
        return true;
    }

    void note_accept(const WirePacket& p) {
        if (p.seq_id == max_seen_seq) peer_regime = p.regime_flag;  // freshest authenticated packet only
        if ((++auth_credit_tick & 15ULL) == 0 && spec_credit < SPEC_CREDIT_MAX) ++spec_credit;
        if (doubt_score > 0) --doubt_score;
        ++calm_run;
        if (under_attack && calm_run >= CALM_TO_RELAX) { under_attack = false; doubt_score = 0; }
    }
    void note_reject() {
        ++doubt_blocks; ++doubt_score; calm_run = 0;
        escalate_if_needed();
    }
};

// ============================================================================================
// Authenticated session handshake (3-way nonce exchange, keyed by the master secret)
//   HELLO (56 B) = "AMN1" | role | 000 | my_nonce[16] | echo_of_peer_nonce[16] | HMAC(master, first 40 B)[:16]
//   A session key is only installed once the peer has ECHOED our fresh nonce -> a recorded HELLO can
//   never resurrect an old key/salt, and every session (and every re-handshake) has fresh key material.
// ============================================================================================
static constexpr size_t HELLO_SIZE = 56;
enum HelloResult : int { HS_INVALID = 0, HS_VALID = 1, HS_REPLY = 2, HS_ESTABLISHED = 4 };

class Handshake {
public:
    uint8_t role = 0;
    uint8_t master[32]{};
    uint8_t my_nonce[16]{};
    uint8_t peer_nonce[16]{};
    bool have_peer = false;
    bool peer_echoed_me = false;

    void begin(const uint8_t master32[32], uint8_t r, const uint8_t nonce16[16]) {
        role = r & 1;
        std::memcpy(master, master32, 32);
        std::memcpy(my_nonce, nonce16, 16);
        std::memset(peer_nonce, 0, 16);
        have_peer = false; peer_echoed_me = false;
    }
    bool established() const { return have_peer && peer_echoed_me; }

    void make_hello(uint8_t out[HELLO_SIZE]) const {
        std::memset(out, 0, HELLO_SIZE);
        std::memcpy(out, "AMN1", 4);
        out[4] = role;
        std::memcpy(out + 8, my_nonce, 16);
        if (have_peer) std::memcpy(out + 24, peer_nonce, 16);
        uint8_t mac[32];
        hmac_sha256(master, 32, out, 40, mac);
        std::memcpy(out + 40, mac, 16);
    }
    // mac / magic / role-reflection check only (no state change)
    bool verify(const uint8_t in[HELLO_SIZE]) const {
        if (std::memcmp(in, "AMN1", 4) != 0) return false;
        if ((in[4] & 1) == role || in[4] > 1) return false;
        uint8_t mac[32];
        hmac_sha256(master, 32, in, 40, mac);
        return ct_equal(mac, in + 40, 16);
    }
    int on_hello(const uint8_t in[HELLO_SIZE]) {
        if (!verify(in)) return HS_INVALID;
        const uint8_t* pn = in + 8;
        const uint8_t* echo = in + 24;
        bool new_peer = !have_peer || !ct_equal(pn, peer_nonce, 16);
        if (new_peer) { std::memcpy(peer_nonce, pn, 16); have_peer = true; peer_echoed_me = false; }
        bool echoed = ct_equal(echo, my_nonce, 16);
        if (echoed) peer_echoed_me = true;
        int r = HS_VALID;
        if (new_peer || !echoed) r |= HS_REPLY;
        if (established()) r |= HS_ESTABLISHED;
        return r;
    }
    void derive(uint32_t& tag, std::array<uint64_t, 4>& K, std::array<uint64_t, 2>& salt) const {
        uint8_t info[11 + 32];
        const uint8_t* nA = role == 0 ? my_nonce : peer_nonce;
        const uint8_t* nB = role == 0 ? peer_nonce : my_nonce;
        std::memcpy(info + 11, nA, 16);
        std::memcpy(info + 27, nB, 16);
        uint8_t out[32];
        std::memcpy(info, "AMN256/key\0", 11);  hmac_sha256(master, 32, info, sizeof(info), out);
        std::memcpy(K.data(), out, 32);
        std::memcpy(info, "AMN256/slt\0", 11);  hmac_sha256(master, 32, info, sizeof(info), out);
        std::memcpy(salt.data(), out, 16);
        std::memcpy(info, "AMN256/tag\0", 11);  hmac_sha256(master, 32, info, sizeof(info), out);
        std::memcpy(&tag, out, 4);
        secure_wipe(out, sizeof(out)); secure_wipe(info, sizeof(info));
    }
    void wipe() { secure_wipe(master, 32); secure_wipe(my_nonce, 16); secure_wipe(peer_nonce, 16); }
};

// ============================================================================================
// Session: two Codecs (tx / rx) + handshake + Doubt-Loop <-> regime synchronisation
// ============================================================================================
class Session {
public:
    Codec tx, rx;
    Handshake cur, pend;
    bool has_pend = false;
    bool ready = false;
    uint32_t sessions_installed = 0;

    ~Session() { cur.wipe(); pend.wipe(); }

    void begin(const uint8_t master32[32], uint8_t role, const uint8_t nonce16[16]) {
        cur.begin(master32, role, nonce16);
        has_pend = false; ready = false;
        tx.wipe(); rx.wipe();
    }
    void make_hello(uint8_t out[HELLO_SIZE]) const { (has_pend ? pend : cur).make_hello(out); }

    // fresh16: caller-supplied fresh random nonce, used only if the HELLO starts a re-handshake.
    int on_hello(const uint8_t in[HELLO_SIZE], const uint8_t fresh16[16]) {
        if (!cur.verify(in)) return HS_INVALID;
        Handshake* h = &cur;
        if (ready) {
            const uint8_t* pn = in + 8;
            const uint8_t* echo = in + 24;
            bool belongs_active = ct_equal(pn, cur.peer_nonce, 16) || ct_equal(echo, cur.my_nonce, 16);
            if (!belongs_active) {
                if (has_pend && (ct_equal(echo, pend.my_nonce, 16) || ct_equal(pn, pend.peer_nonce, 16))) {
                    h = &pend;
                } else {
                    pend.begin(cur.master, cur.role, fresh16);   // new peer instance -> fresh nonce of ours
                    has_pend = true; h = &pend;
                }
            }
        }
        bool was_established = h->established();
        int r = h->on_hello(in);
        if ((r & HS_VALID) && h->established() && !was_established) {
            if (h == &pend) { cur = pend; has_pend = false; pend.wipe(); }
            install(cur);   // only on the transition: retransmitted HELLOs never reset a live session
        }
        if (ready) r |= HS_ESTABLISHED;
        return r;
    }

    // ---- data plane (valid only when ready) ----
    size_t encode_message(const uint8_t* pt, size_t len, uint8_t type, uint8_t* out, size_t cap, bool sim_loss = false) {
        if (!ready) return 0;
        return tx.encode_message(pt, len, type, out, cap, sim_loss);
    }
    int decode_message(const uint8_t* wire, size_t wlen, uint8_t* out, size_t cap) {
        if (!ready) return -1;
        int r = rx.decode_message(wire, wlen, out, cap);
        sync_regime();
        return r;
    }
    bool encode_voice_20ms(const int16_t* pcm160, WirePacket* out6) {
        if (!ready) return false;
        tx.encode_voice_20ms(pcm160, out6);
        return true;
    }
    bool decode_voice_20ms(const WirePacket* in6, int16_t* pcm160, uint16_t* ctr = nullptr) {
        if (!ready) return false;
        bool ok = rx.decode_voice_20ms(in6, pcm160, ctr);
        sync_regime();
        return ok;
    }
    bool receive_block(const WirePacket& p, uint8_t out16[16]) {
        if (!ready) return false;
        bool ok = rx.decode_block(p, out16);
        sync_regime();
        return ok;
    }
    bool send_block(const uint8_t in16[16], uint8_t type, WirePacket& out) {
        if (!ready) return false;
        out = tx.encode_block(in16, type);
        return true;
    }

    // Doubt-Loop <-> peer synchronisation:
    //  * my rx under attack          -> my tx advertises regime_flag=1 ("harden what you send me")
    //  * peer's authenticated flag=1 -> my tx ratchets every 8 packets instead of 32
    void sync_regime() {
        tx.advertise_hardened = rx.under_attack;
        bool want = rx.peer_regime != 0;
        if (want != tx.hardened_regime) tx.set_hardened(want);
    }

private:
    void install(const Handshake& h) {
        uint32_t tag; std::array<uint64_t, 4> K; std::array<uint64_t, 2> salt;
        h.derive(tag, K, salt);
        tx.init(tag, K, salt, h.role);
        rx.init(tag, K, salt, uint8_t(1 - h.role));
        secure_wipe(K.data(), 32); secure_wipe(salt.data(), 16);
        ready = true;
        ++sessions_installed;
    }
};

// Thread-safe wrapper (JNI / multi-threaded apps): one mutex serialises all state mutations.
class LockedSession {
public:
    template <typename F> auto with(F&& f) -> decltype(f(std::declval<Session&>())) {
        std::lock_guard<std::mutex> g(m_);
        return f(s_);
    }
private:
    std::mutex m_;
    Session s_;
};

}  // namespace amn256
