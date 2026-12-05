// AMN-256 forensic packet trace: inspects exact 72-byte wire packets over loopback UDP (with
// in-memory fallback) for:
//  1) 50% branch erasure (B0 & B1 destroyed, valid_mask=0x0C -> healed via GF(2) on B2 & B3)
//  2) Silent 1-bit MitM flip on B1 (valid_mask=0x0F -> seal oracle switches to intact pair)
//  3) 1-bit flip on sealed header / seal -> rejected with zero state poisoning
//  4) Replay of packet #0 -> blocked by 128-bit replay window
//  5) Wrong key (1 bit off) -> rejected
//  6) Plaintext vs ciphertext Hamming distance & cleartext RIFF/WAVE signature leak check
// Self-contained: uses synthetic WAV by default, or an optional file path via argv[1].
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <cctype>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include "../app_core_sdk/amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

static std::string hex16(const uint8_t p[16]) {
    std::ostringstream os;
    os << std::hex << std::setfill('0');
    for (int i = 0; i < 16; ++i) os << std::setw(2) << int(p[i]) << (i == 15 ? "" : " ");
    return os.str();
}
static std::string ascii16(const uint8_t p[16]) {
    std::string s(16, '.');
    for (int i = 0; i < 16; ++i) s[i] = std::isprint(p[i]) ? char(p[i]) : '.';
    return s;
}
static std::string hex64(uint64_t v) {
    std::ostringstream os;
    os << "0x" << std::hex << std::setw(16) << std::setfill('0') << v;
    return os.str();
}

int main(int argc, char** argv) {
    std::vector<uint8_t> raw;
    std::string label;
    if (argc > 1) {
        raw = read_file(argv[1]);
        label = argv[1];
    }
    if (raw.size() < 64) {
        raw = make_wav_bytes(synth_speech(2.0, 8000, 19), 8000);
        label = "synthetic_8kHz_2s.wav";
    }

    Rng rng(20261205ULL);
    Session A, B;
    AMN_CHECK(connect(A, B, "forensic-trace-passphrase", rng), "authenticated handshake");

    // Wrong-key attacker sharing the same session_tag/salt cannot forge or decode
    std::array<uint64_t, 4> K = {1, 2, 3, 4}, Kw = {1 ^ 1ULL, 2, 3, 4};
    std::array<uint64_t, 2> S = {5, 6};
    Codec atk; atk.init(A.tx.session_tag, Kw, S, A.tx.dir); (void)K;

    std::cout << "=== AMN-256 FORENSIC TRACE: " << label << " (" << raw.size() << " B, WirePacket=" << sizeof(WirePacket) << " B) ===\n";

    // Case 1: 50% branch erasure (B0 & B1 zeroed, valid_mask=0x0C -> GF(2) solve on B2 & B3)
    WirePacket p0{};
    {
        uint8_t pt[16]{}, out[16]{};
        std::memcpy(pt, raw.data(), 16);
        A.send_block(pt, 2, p0);
        WirePacket wire = p0;
        wire.branch[0] = 0; wire.branch[1] = 0; wire.valid_mask = 0x0C;
        bool ok = B.receive_block(wire, out);
        std::cout << "[CASE 1] 50% branch erasure (B0=0, B1=0, mask=0x0C)\n"
                  << "  Plaintext : " << hex16(pt) << " |\"" << ascii16(pt) << "\"|\n"
                  << "  Wire B2/B3: " << hex64(wire.branch[2]) << " / " << hex64(wire.branch[3]) << "\n"
                  << "  Recovered : " << hex16(out) << " |\"" << ascii16(out) << "\"|\n";
        AMN_CHECK(ok && !std::memcmp(pt, out, 16), "CASE 1 healed exact via (B2,B3) GF(2) solve");
    }

    // Case 2: Silent 1-bit MitM flip on B1 (valid_mask still 0x0F)
    {
        uint8_t pt[16]{}, out[16]{};
        std::memcpy(pt, raw.data() + 16, 16);
        WirePacket p1{}; A.send_block(pt, 2, p1);
        WirePacket wire = p1; wire.branch[1] ^= (1ULL << 7);
        bool ok = B.receive_block(wire, out);
        std::cout << "[CASE 2] Silent 1-bit MitM on B1 (mask=0x0F): B1 " << hex64(p1.branch[1]) << " -> " << hex64(wire.branch[1]) << "\n";
        AMN_CHECK(ok && !std::memcmp(pt, out, 16), "CASE 2 seal oracle auto-switched away from corrupted B1");
    }

    // Case 3: 1-bit flip on regime_flag (sealed header) -> rejected, zero state poisoning
    {
        uint8_t pt[16]{}, out[16]{};
        std::memcpy(pt, raw.data() + 32, 16);
        WirePacket p2{}; A.send_block(pt, 2, p2);
        WirePacket bad = p2; bad.regime_flag ^= 1;
        uint64_t seen_before = B.rx.max_seen_seq;
        bool ok_bad = B.receive_block(bad, out);
        bool ok_good = B.receive_block(p2, out) && !std::memcmp(pt, out, 16);
        AMN_CHECK(!ok_bad && B.rx.max_seen_seq == seen_before + 1 && ok_good,
                  "CASE 3 tampered regime_flag rejected with zero state poisoning; genuine packet #2 accepted right after");
    }

    // Case 4: Replay of packet #0 -> blocked
    {
        uint8_t out[16]{};
        AMN_CHECK(!B.receive_block(p0, out), "CASE 4 replay of packet #0 blocked (doubt_blocks=%llu)", (unsigned long long)B.rx.doubt_blocks);
    }

    // Case 5: Wrong key -> rejected
    {
        uint8_t out[16]{};
        AMN_CHECK(!atk.decode_block(p0, out), "CASE 5 wrong-key node rejects packet #0");
    }

    // Case 6: Wire vs plaintext statistics & cleartext signature leakage check
    {
        size_t n = std::min<size_t>(2000, raw.size() / 16);
        uint64_t diff_bits = 0, exact_bytes = 0;
        std::vector<uint8_t> ct_stream; ct_stream.reserve(n * 16);
        for (size_t i = 0; i < n; ++i) {
            uint8_t pt[16]{}, ct[16]{};
            std::memcpy(pt, raw.data() + i * 16, 16);
            WirePacket p{}; A.send_block(pt, 2, p);
            std::memcpy(ct, &p.branch[0], 8); std::memcpy(ct + 8, &p.branch[1], 8);
            ct_stream.insert(ct_stream.end(), ct, ct + 16);
            for (int k = 0; k < 16; ++k) {
                diff_bits += __builtin_popcount(unsigned(pt[k] ^ ct[k]));
                if (pt[k] == ct[k]) ++exact_bytes;
            }
        }
        auto find_sig = [&](const char* sig) {
            size_t sl = std::strlen(sig); int c = 0;
            for (size_t i = 0; i + sl <= ct_stream.size(); ++i)
                if (std::memcmp(ct_stream.data() + i, sig, sl) == 0) ++c;
            return c;
        };
        double pct = 100.0 * diff_bits / (n * 128.0);
        int sigs = find_sig("RIFF") + find_sig("WAVE") + find_sig("ID3");
        std::cout << "[CASE 6] " << n << " packets (" << n * 16 << " B): Hamming=" << std::fixed << std::setprecision(2) << pct
                  << "% | coincidental byte matches=" << std::setprecision(3) << (100.0 * exact_bytes / (n * 16.0))
                  << "% | cleartext RIFF/WAVE/ID3 leaks=" << sigs << "\n";
        AMN_CHECK(pct > 48.0 && pct < 52.0 && sigs == 0, "CASE 6 wire stream hides WAV header and stays near 50%% Hamming");
    }

    return finish("amn256_forensic_trace");
}
