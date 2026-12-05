// AMN-256 exhaustive benchmark: statistics, adaptivity, avalanche, differential bias, and long
// audio streams through a real UDP loopback tunnel with 50% branch loss + silent MitM + replays.
// Self-contained: audio is synthesised in memory (optional: pass real files as argv[1..]).
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cmath>
#include <iomanip>
#include <iostream>
#include "../app_core_sdk/amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

static const std::array<uint64_t, 4> K = {0x7F4A7C159E3779B9ULL, 0xD6E8FEB86659FD93ULL, 0xA0761D6478BD642FULL, 0xBF58476D1CE4E5B9ULL};
static const std::array<uint64_t, 2> SALT = {0x123456789ABCDEF0ULL, 0x0FEDCBA987654321ULL};

struct Tunnel {   // UDP loopback with in-memory fallback
    int a = -1, b = -1; sockaddr_in addr{}; std::vector<WirePacket> mem; bool udp = false;
    Tunnel() {
        a = socket(AF_INET, SOCK_DGRAM, 0); b = socket(AF_INET, SOCK_DGRAM, 0);
        if (a < 0 || b < 0) return;
        addr.sin_family = AF_INET; addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(b, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) return;
        socklen_t al = sizeof(addr); getsockname(b, reinterpret_cast<sockaddr*>(&addr), &al);
        udp = true;
    }
    ~Tunnel() { if (a >= 0) close(a); if (b >= 0) close(b); }
    bool xfer(const WirePacket& in, WirePacket& out) {
        if (!udp) { out = in; return true; }
        sendto(a, &in, sizeof(in), 0, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));
        return recv(b, &out, sizeof(out), 0) == ssize_t(sizeof(out));
    }
};

int main(int argc, char** argv) {
    Rng rng(20261205ULL);
    std::cout << "=== AMN-256 EXHAUSTIVE SUITE ===\n";
    std::cout << "sizeof(Codec)=" << sizeof(Codec) << " B | sizeof(Session)=" << sizeof(Session) << " B | sizeof(WirePacket)=" << sizeof(WirePacket) << " B\n";

    // [1] 1 MB all-zero audit + throughput
    {
        Codec tx, rx; tx.init(1, K, SALT, 0); rx.init(1, K, SALT, 0);
        const size_t N_PKTS = 65536;
        uint64_t hist[256]{}; std::vector<uint8_t> sample; sample.reserve(131072);
        uint8_t zero[16]{}, out[16]; uint64_t ok_cnt = 0;
        double t0 = now_sec();
        for (size_t i = 0; i < N_PKTS; ++i) {
            auto p = tx.encode_block(zero, 2);
            if (rx.decode_block(p, out) && !std::memcmp(zero, out, 16)) ++ok_cnt;
            for (int b = 0; b < 8; ++b) {
                uint8_t x0 = (p.branch[0] >> (b * 8)) & 0xFF, x1 = (p.branch[1] >> (b * 8)) & 0xFF;
                ++hist[x0]; ++hist[x1];
                if (sample.size() < 131072) { sample.push_back(x0); sample.push_back(x1); }
            }
        }
        double sec = now_sec() - t0;
        double N = N_PKTS * 16.0, H = 0, chi2 = 0, e = N / 256.0;
        for (int i = 0; i < 256; ++i) { if (hist[i]) { double pr = hist[i] / N; H -= pr * std::log2(pr); } double d = hist[i] - e; chi2 += d * d / e; }
        double mean = 0;
        for (uint8_t v : sample) { mean += v; }
        mean /= sample.size();
        double num = 0, den = 0;
        for (size_t i = 0; i + 1 < sample.size(); ++i) { num += (sample[i] - mean) * (sample[i + 1] - mean); den += (sample[i] - mean) * (sample[i] - mean); }
        std::cout << std::fixed << "[1] 1 MB all-zero audit : " << ok_cnt << "/" << N_PKTS << " exact | entropy=" << std::setprecision(5) << H
                  << "/8 | chi2=" << std::setprecision(1) << chi2 << " (df=255) | lag-1 autocorr=" << std::setprecision(5) << num / den
                  << " | round-trip " << std::setprecision(2) << 1.0 / sec << " MB/s (" << sec * 1e6 / N_PKTS << " us/pkt)\n";
        AMN_CHECK(ok_cnt == N_PKTS && H > 7.999 && chi2 < 330, "all-zero audit within statistical bounds");
    }

    // [2] adaptivity: same plaintext in two real handshaken sessions at seq=0; key / salt avalanche
    {
        uint8_t pt[16]; std::memcpy(pt, "Bonjour Casa !! ", 16);
        Session a1, b1, a2, b2;
        connect(a1, b1, "same passphrase", rng); connect(a2, b2, "same passphrase", rng);
        auto p1 = a1.tx.encode_block(pt, 1), p2 = a2.tx.encode_block(pt, 1);
        int h_sess = __builtin_popcountll(p1.branch[0] ^ p2.branch[0]) + __builtin_popcountll(p1.branch[1] ^ p2.branch[1]);
        double key_av = 0, salt_av = 0;
        for (int i = 0; i < 1000; ++i) {
            auto K2 = K; int bit = i % 256; K2[bit / 64] ^= (1ULL << (bit % 64));
            auto S2 = SALT; int sb = i % 128; S2[sb / 64] ^= (1ULL << (sb % 64));
            Codec a, b, c; a.init(7, K, SALT, 0); b.init(7, K2, SALT, 0); c.init(7, K, S2, 0);
            auto pa = a.encode_block(pt, 1), pb = b.encode_block(pt, 1), pc = c.encode_block(pt, 1);
            key_av += (__builtin_popcountll(pa.branch[0] ^ pb.branch[0]) + __builtin_popcountll(pa.branch[1] ^ pb.branch[1])) * 100.0 / 128.0;
            salt_av += (__builtin_popcountll(pa.branch[0] ^ pc.branch[0]) + __builtin_popcountll(pa.branch[1] ^ pc.branch[1])) * 100.0 / 128.0;
        }
        std::cout << "[2] adaptivity           : handshaken sessions, same text, seq=0 -> Hamming " << h_sess << "/128 (" << std::setprecision(1)
                  << 100.0 * h_sess / 128.0 << "%) | 256-bit key avalanche=" << std::setprecision(2) << key_av / 1000 << "% | 128-bit salt avalanche=" << salt_av / 1000 << "%\n";
        AMN_CHECK(h_sess > 40 && h_sess < 88 && std::fabs(key_av / 1000 - 50) < 1.5 && std::fabs(salt_av / 1000 - 50) < 1.5, "session divergence and avalanche near 50%%");
    }

    // [3] differential cryptanalysis (10 000 chosen pairs)
    {
        Codec ca; ca.init(1, K, SALT, 0); uint64_t flips[128]{};
        for (int i = 0; i < 10000; ++i) {
            uint64_t L = rng(), R = rng();
            auto [cL1, cR1] = ca.enc128(ca.cur, L, R, i);
            uint64_t dL = (i % 2 == 0) ? (1ULL << (i % 64)) : 0ULL, dR = (i % 2 == 1) ? (1ULL << (i % 64)) : 0ULL;
            auto [cL2, cR2] = ca.enc128(ca.cur, L ^ dL, R ^ dR, i);
            uint64_t xL = cL1 ^ cL2, xR = cR1 ^ cR2;
            for (int b = 0; b < 64; ++b) { if ((xL >> b) & 1ULL) ++flips[b]; if ((xR >> b) & 1ULL) ++flips[64 + b]; }
        }
        double mb = 0; for (int b = 0; b < 128; ++b) mb = std::max(mb, std::fabs(flips[b] / 10000.0 - 0.5));
        std::cout << "[3] differential (10k)   : max bit bias=" << std::setprecision(4) << mb << "\n";
        AMN_CHECK(mb < 0.02, "differential bias below noise floor");
    }

    // [4] audio streams through the UDP tunnel with 50% branch loss, silent MitM, replays
    auto run_stream = [&](const std::vector<uint8_t>& raw, const char* label) {
        Tunnel net; Codec tx, rx; tx.init(1, K, SALT, 0); rx.init(1, K, SALT, 0);
        size_t nb = (raw.size() + 15) / 16;
        uint64_t ok = 0, exact_bytes = 0, atk_ok = 0, atk_tot = 0;
        double t0 = now_sec();
        for (size_t i = 0; i < nb; ++i) {
            uint8_t blk[16]{}; size_t cn = std::min<size_t>(16, raw.size() - i * 16);
            std::memcpy(blk, raw.data() + i * 16, cn);
            WirePacket p = tx.encode_block(blk, 2), wire = p;
            if (i % 2 == 0) {            // 50% branch loss (varying pair)
                int d1 = int(i % 4), d2 = int((i + 1) % 4);
                wire.branch[d1] = 0; wire.branch[d2] = 0; wire.valid_mask &= ~(1u << d1); wire.valid_mask &= ~(1u << d2);
            } else {                     // silent MitM: 1 branch corrupted but still flagged valid
                wire.branch[i % 4] ^= (1ULL << (i % 64));
            }
            WirePacket r{}; uint8_t o[16]{};
            if (!net.xfer(wire, r)) continue;
            if (rx.decode_block(r, o) && !std::memcmp(blk, o, cn)) { ++ok; exact_bytes += cn; }
            if (i > 0 && i % 500 == 0) {   // active attacks: forged seal, replay of a delivered packet
                WirePacket bad = p; bad.seal0 ^= 1ULL; ++atk_tot; if (rx.decode_block(bad, o)) ++atk_ok;
                ++atk_tot; if (rx.decode_block(p, o)) ++atk_ok;
            }
        }
        double sec = now_sec() - t0;
        std::cout << "[4] " << label << " (" << raw.size() << " B, " << (net.udp ? "UDP" : "mem") << "): " << ok << "/" << nb << " pkts exact ("
                  << exact_bytes << "/" << raw.size() << " B) | ratchets=" << rx.epoch_ratchets << " | attacks accepted=" << atk_ok << "/" << atk_tot
                  << " | " << std::setprecision(1) << (raw.size() / 1048576.0) / sec << " MB/s\n";
        AMN_CHECK(ok == nb && atk_ok == 0, "%s: every packet exact, no attack accepted", label);
    };
    if (argc > 1) {
        for (int i = 1; i < argc; ++i) { auto raw = read_file(argv[i]); if (!raw.empty()) run_stream(raw, argv[i]); }
    } else {
        run_stream(make_wav_bytes(synth_speech(46.5, 8000, 3), 8000), "synthetic WAV 8 kHz ~743 KB");
        run_stream(make_wav_bytes(synth_speech(56.7, 44100, 4), 44100), "synthetic WAV 44.1 kHz ~5.0 MB");
    }
    return finish("amn256_exhaustive_bench");
}
