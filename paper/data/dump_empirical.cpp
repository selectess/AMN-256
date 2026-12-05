#include <cmath>
#include <cstdio>
#include <cstring>
#include <vector>
#include "../../app_core_sdk/amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

int main() {
    Rng rng(20261205ULL);
    const std::array<uint64_t,4> K = {0x7F4A7C159E3779B9ULL, 0xD6E8FEB86659FD93ULL, 0xA0761D6478BD642FULL, 0xBF58476D1CE4E5B9ULL};
    const std::array<uint64_t,2> S = {0x9988776655443322ULL, 0x1122334455667788ULL};

    // 1. 1 MB all-zero byte histogram
    {
        Codec tx; tx.init(1, K, S, 0);
        uint64_t hist[256]{}; uint8_t z[16]{};
        for (int i = 0; i < 65536; ++i) {
            auto p = tx.encode_block(z, 2);
            for (int b = 0; b < 8; ++b) { ++hist[(p.branch[0] >> (b * 8)) & 0xFF]; ++hist[(p.branch[1] >> (b * 8)) & 0xFF]; }
        }
        FILE* f = std::fopen("byte_hist.csv", "w");
        for (int i = 0; i < 256; ++i) std::fprintf(f, "%d,%llu\n", i, (unsigned long long)hist[i]);
        std::fclose(f);
    }

    // 2. 20,000-pair differential bias per bit (0..127)
    {
        Codec eng; eng.init(0x1234, K, S, 0);
        uint64_t diff_cnt[128]{}; const int N = 20000;
        for (int i = 0; i < N; ++i) {
            uint64_t L = rng(), R = rng();
            auto [cL1, cR1] = eng.enc128(eng.cur, L, R, i);
            uint64_t dL = (i % 2 == 0) ? (1ULL << (i % 64)) : 0ULL, dR = (i % 2 == 1) ? (1ULL << (i % 64)) : 0ULL;
            auto [cL2, cR2] = eng.enc128(eng.cur, L ^ dL, R ^ dR, i);
            uint64_t xL = cL1 ^ cL2, xR = cR1 ^ cR2;
            for (int b = 0; b < 64; ++b) { if ((xL >> b) & 1ULL) ++diff_cnt[b]; if ((xR >> b) & 1ULL) ++diff_cnt[64 + b]; }
        }
        FILE* f = std::fopen("diff_bias.csv", "w");
        for (int b = 0; b < 128; ++b) std::fprintf(f, "%d,%.6f\n", b, diff_cnt[b] / double(N) - 0.5);
        std::fclose(f);
    }

    // 3. 1000-trial avalanche distributions (key, salt, morph_u)
    {
        uint8_t pt[16]; std::memcpy(pt, "AMN256_AVALANCHE", 16);
        FILE* f = std::fopen("avalanche.csv", "w");
        std::fprintf(f, "trial,key_pct,salt_pct,morph_pct\n");
        for (int i = 0; i < 1000; ++i) {
            auto K2 = K; K2[(i % 256) / 64] ^= (1ULL << (i % 64));
            auto S2 = S; S2[(i % 128) / 64] ^= (1ULL << (i % 64));
            Codec a, bk, bs, bm;
            a.init(7, K, S, 0); bk.init(7, K2, S, 0); bs.init(7, K, S2, 0); bm.init(7, K, S, 0);
            bm.cur.morph_u[i % 4] ^= (1ULL << (i % 64));
            auto pa = a.encode_block(pt, 1), pk = bk.encode_block(pt, 1), ps = bs.encode_block(pt, 1), pm = bm.encode_block(pt, 1);
            auto hd = [](const WirePacket& x, const WirePacket& y) {
                return (__builtin_popcountll(x.branch[0] ^ y.branch[0]) + __builtin_popcountll(x.branch[1] ^ y.branch[1])) * 100.0 / 128.0;
            };
            std::fprintf(f, "%d,%.4f,%.4f,%.4f\n", i, hd(pa, pk), hd(pa, ps), hd(pa, pm));
        }
        std::fclose(f);
    }

    // 4. Warzone 120s time-series telemetry (sampled every 25 frames = 0.5s)
    {
        Rng r2(2026120599ULL);
        Session A, B; connect(A, B, "warzone-duplex-passphrase-2026", r2);
        auto pcmA = synth_speech(120.0, 8000, 101), pcmB = synth_speech(120.0, 8000, 202);
        FILE* f = std::fopen("warzone_ts.csv", "w");
        std::fprintf(f, "sec,phase,a_epoch_sz,b_under_atk,b_doubt_score,a_ratchets,b_spec_credit,atk_burst\n");
        uint8_t out16[16]{};
        for (int fr = 0; fr < 6000; ++fr) {
            int phase = fr < 2000 ? 1 : (fr < 4000 ? 2 : 3);
            WirePacket wa[VOICE_BLOCKS], wb[VOICE_BLOCKS];
            A.encode_voice_20ms(&pcmA[size_t(fr)*160], wa);
            B.encode_voice_20ms(&pcmB[size_t(fr)*160], wb);
            int16_t da[160], db[160];
            B.decode_voice_20ms(wa, da);
            A.decode_voice_20ms(wb, db);
            int burst = 0;
            if (fr >= 2000 && fr < 3650 && (fr % 10) == 0) {
                burst = 35;
                for (int k = 0; k < 35; ++k) {
                    WirePacket fk{};
                    fk.session_tag = B.rx.session_tag; fk.dir = B.rx.dir; fk.pkt_type = 2;
                    if (k % 7 == 5) {
                        uint64_t jep = B.rx.cur.epoch_id + Codec::MAX_EPOCH_JUMP;
                        fk.epoch_id = jep; fk.seq_id = std::max(B.rx.max_seen_seq + 1, jep * Codec::HARDENED_EPOCH);
                    } else {
                        fk.seq_id = B.rx.max_seen_seq + 1 + k; fk.epoch_id = B.rx.cur.epoch_id;
                    }
                    for (auto& br : fk.branch) { br = r2(); }
                    fk.seal0 = r2(); fk.seal1 = r2();
                    B.receive_block(fk, out16);
                }
            }
            if (fr % 25 == 0) {
                std::fprintf(f, "%.2f,%d,%llu,%d,%llu,%llu,%llu,%d\n",
                             fr * 0.02, phase, (unsigned long long)A.tx.epoch_size, int(B.rx.under_attack),
                             (unsigned long long)B.rx.doubt_score, (unsigned long long)A.tx.epoch_ratchets,
                             (unsigned long long)B.rx.spec_credit, burst);
            }
        }
        std::fclose(f);
    }

    // 5. Q24 bistable epoch trajectory (first 64 epochs)
    {
        Codec c; c.init(1, K, S, 0);
        FILE* f = std::fopen("q24_traj.csv", "w");
        std::fprintf(f, "ep,g0,g1,g2,g3,V0,V1\n");
        for (int e = 0; e <= 64; ++e) {
            std::fprintf(f, "%d,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f\n", e,
                         c.cur.g[0] / double(Codec::ONE), c.cur.g[1] / double(Codec::ONE),
                         c.cur.g[2] / double(Codec::ONE), c.cur.g[3] / double(Codec::ONE),
                         c.cur.V[0] / double(Codec::ONE), c.cur.V[1] / double(Codec::ONE));
            Codec::advance_epoch(c.cur, 0);
        }
        std::fclose(f);
    }
    std::printf("EMPIRICAL DATA DUMPED OK\n");
}
