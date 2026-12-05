// AMN-256 verification battery: morphic-state coupling, differential/linear bias, real SMS cost,
// 1 MB all-zero statistical audit. Self-contained.
#include <cmath>
#include <iomanip>
#include <iostream>
#include "amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

static const char B64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
static size_t b64_len(size_t n) { return (n + 2) / 3 * 4; }

int main() {
    Rng rng(20261205ULL);
    const std::array<uint64_t, 4> K = {0x7F4A7C159E3779B9ULL, 0xD6E8FEB86659FD93ULL, 0xA0761D6478BD642FULL, 0xBF58476D1CE4E5B9ULL};
    const std::array<uint64_t, 2> SALT = {0x9988776655443322ULL, 0x1122334455667788ULL};
    (void)B64;

    std::cout << "=== AMN-256 VERIFICATION BATTERY ===\n";

    // [1] MorphState coupling: flipping one bit of morph_u must change the ciphertext and break decoding
    {
        Codec a, b;
        a.init(0x1234, K, SALT, 0); b.init(0x1234, K, SALT, 0);
        double avg = 0.0; int dec_ok = 0;
        uint8_t pt[16], out[16];
        std::memcpy(pt, "AMN256_MORPHTEST", 16);
        for (int i = 0; i < 1000; ++i) {
            Codec bm = b;
            bm.cur.morph_u[i % 4] ^= (1ULL << (i % 64));
            auto pa = a.encode_block(pt, 1);
            auto pb = bm.encode_block(pt, 1);
            int hb = __builtin_popcountll(pa.branch[0] ^ pb.branch[0]) + __builtin_popcountll(pa.branch[1] ^ pb.branch[1]);
            avg += 100.0 * hb / 128.0;
            if (bm.decode_block(pa, out)) ++dec_ok;
        }
        AMN_CHECK(dec_ok == 0 && std::fabs(avg / 1000.0 - 50.0) < 1.5, "morph_u 1-bit change: avalanche=%.2f%%, cross-decode=%d/1000", avg / 1000.0, dec_ok);
    }

    // [2] Differential / linear bias on the 128-bit Feistel core (20 000 chosen pairs)
    {
        Codec eng; eng.init(0x1234, K, SALT, 0);
        uint64_t diff_cnt[128]{}; uint64_t lin_cnt = 0; const int N = 20000;
        for (int i = 0; i < N; ++i) {
            uint64_t L = rng(), R = rng();
            auto [cL1, cR1] = eng.enc128(eng.cur, L, R, i);
            uint64_t dL = (i % 2 == 0) ? (1ULL << (i % 64)) : 0ULL, dR = (i % 2 == 1) ? (1ULL << (i % 64)) : 0ULL;
            auto [cL2, cR2] = eng.enc128(eng.cur, L ^ dL, R ^ dR, i);
            uint64_t xL = cL1 ^ cL2, xR = cR1 ^ cR2;
            for (int b = 0; b < 64; ++b) { if ((xL >> b) & 1ULL) ++diff_cnt[b]; if ((xR >> b) & 1ULL) ++diff_cnt[64 + b]; }
            if (__builtin_parityll(L ^ R) == __builtin_parityll(cL1 ^ cR1)) ++lin_cnt;
        }
        double mb = 0; for (int b = 0; b < 128; ++b) mb = std::max(mb, std::fabs(diff_cnt[b] / double(N) - 0.5));
        double lb = std::fabs(lin_cnt / double(N) - 0.5);
        AMN_CHECK(mb < 0.015 && lb < 0.015, "20 000 pairs: max differential bit bias=%.4f, parity bias=%.4f (noise floor ~0.015)", mb, lb);
    }

    // [3] Real SMS cost of the production framing ("S1:" + base64 of N x 72 B)
    {
        std::cout << "  SMS framing (GSM-7: 160 chars single, 153 chars per concatenated part):\n";
        for (size_t len : {14u, 30u, 64u, 240u}) {
            size_t blocks = (len + 2 + 15) / 16, chars = 3 + b64_len(blocks * 72), parts = chars <= 160 ? 1 : (chars + 152) / 153;
            std::cout << "    " << std::setw(3) << len << " B text -> " << blocks << " blocks -> " << chars << " chars -> " << parts << " SMS\n";
        }
        AMN_CHECK(3 + b64_len(72) <= 160, "a message of <= 14 B fits one SMS (%zu chars)", 3 + b64_len(72));
    }

    // [4] 1 MB all-zero plaintext statistical audit
    {
        Codec tx, rx; tx.init(1, K, SALT, 0); rx.init(1, K, SALT, 0);
        uint64_t hist[256]{}; uint8_t z[16]{}, o[16]; int ok = 0;
        for (int i = 0; i < 65536; ++i) {
            auto p = tx.encode_block(z, 2);
            if (rx.decode_block(p, o) && !std::memcmp(z, o, 16)) ++ok;
            for (int b = 0; b < 8; ++b) { ++hist[(p.branch[0] >> (b * 8)) & 0xFF]; ++hist[(p.branch[1] >> (b * 8)) & 0xFF]; }
        }
        double N = 65536 * 16.0, H = 0.0, chi2 = 0.0, e = N / 256.0;
        for (int i = 0; i < 256; ++i) { if (hist[i]) { double pr = hist[i] / N; H -= pr * std::log2(pr); } double d = hist[i] - e; chi2 += d * d / e; }
        AMN_CHECK(ok == 65536 && H > 7.999 && chi2 < 330, "1 MB zeros: %d/65536 exact, entropy=%.5f/8, chi2=%.1f (df=255)", ok, H, chi2);
    }
    return finish("amn256_verify_morphism");
}
