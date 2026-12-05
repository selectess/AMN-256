// AMN-256 voice & messaging SDK validation on a 104.3 s synthetic call (no external audio required):
// 5,215 stateless 20 ms IMA-ADPCM frames (6 x 72 B = 432 B/frame), 50% branch erasure on EVERY packet,
// plus a 185-byte multi-block message. Optional: pass an 8 kHz PCM16 mono WAV file path via argv[1].
#include "amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

int main(int argc, char** argv) {
    Rng rng(777);
    Session A, B;
    connect(A, B, "amn256 voice sdk validation", rng);

    std::vector<int16_t> pcm;
    if (argc > 1) {
        auto raw = read_file(argv[1]);
        if (raw.size() > 44) {
            pcm.resize((raw.size() - 44) / 2);
            std::memcpy(pcm.data(), raw.data() + 44, pcm.size() * 2);
        }
    }
    if (pcm.empty()) pcm = synth_speech(104.3, 8000, 31);
    const int FRAMES = int(pcm.size() / 160);
    std::printf("=== AMN-256 SDK VOICE VALIDATION: %d frames (%.1f s), source=%s ===\n",
                FRAMES, FRAMES * 0.02, argc > 1 ? argv[1] : "synthetic");

    ImaAdpcmState er, dr;
    std::vector<int16_t> ref(size_t(FRAMES) * 160);
    for (int f = 0; f < FRAMES; ++f) {
        uint8_t a[80];
        er.encode_frame160(&pcm[size_t(f) * 160], a);
        dr.decode_frame160(a, &ref[size_t(f) * 160]);
    }

    int ok = 0, exact = 0;
    double sig = 0, err = 0;
    double t0 = now_sec();
    for (int f = 0; f < FRAMES; ++f) {
        WirePacket w[VOICE_BLOCKS];
        A.encode_voice_20ms(&pcm[size_t(f) * 160], w);
        for (auto& p : w) {
            p.branch[0] = 0;
            p.branch[1] = 0;
            p.valid_mask = 0x0C;  // 50% branch erasure on every packet
        }
        int16_t out[160];
        if (B.decode_voice_20ms(w, out)) {
            ++ok;
            if (!std::memcmp(out, &ref[size_t(f) * 160], 320)) ++exact;
            for (int i = 0; i < 160; ++i) {
                double s = pcm[size_t(f) * 160 + i];
                double e = s - out[i];
                sig += s * s;
                err += e * e;
            }
        }
    }
    double dt = now_sec() - t0;
    AMN_CHECK(ok == FRAMES, "frames decoded under 50%% branch loss: %d/%d (%d x 72 B = %zu B per 20 ms)",
              ok, FRAMES, VOICE_BLOCKS, VOICE_WIRE_BYTES);
    AMN_CHECK(exact == ok, "bit-exact vs lossless ADPCM decode: %d/%d", exact, ok);
    std::printf("  [INFO] ADPCM SNR=%.2f dB | epoch ratchets=%llu | encode+decode %.2f ms per frame | wire rate %.1f kbit/s\n",
                10 * std::log10(sig / std::max(err, 1.0)), (unsigned long long)B.rx.epoch_ratchets,
                dt * 1000 / FRAMES, VOICE_WIRE_BYTES * 8 / 0.02 / 1000.0);

    uint8_t msg[185], wire[16 * 72], dec[256];
    rng.fill(msg, 185);
    size_t k = A.encode_message(msg, 185, 1, wire, sizeof(wire), true);
    int r = B.decode_message(wire, k, dec, sizeof(dec));
    AMN_CHECK(r == 185 && !std::memcmp(msg, dec, 185), "185 B multi-block message exact under 50%% loss (%zu blocks)", k / 72);
    return finish("test_voice_sdk");
}
