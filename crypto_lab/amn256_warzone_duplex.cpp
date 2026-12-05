// AMN-256 Warzone Full-Duplex Stress Benchmark (120 s continuous A <-> B call, 72 000 wire packets)
// Exercises every mechanism simultaneously:
//   * 3-way authenticated handshake
//   * 6 000 voice frames (20 ms) x 6 blocks x 2 directions = 72 000 encrypted wire packets
//   * Phase 1 (0..40 s, normal epoch=32): 12-frame (72-packet) UDP jitter across epoch boundaries
//     + 50% branch erasure / silent 1-2 branch MitM + asymmetric handover blackouts
//   * Phase 2 (40..80 s, under live attack): 11 500+ active attacks across both directions (forged
//     packets, sealed header flips, 3-4 branch corruption, replays, directional reflection, HELLO
//     forgery, epoch-jump CPU amplification) -> bidirectional Doubt Loop escalation (32 -> 8)
//     + 8-frame (48-packet) hardened-regime jitter + asymmetric blackouts
//   * Phase 3 (80..120 s, calm recovery): automatic de-escalation (8 -> 32) in both directions
//     + 12-frame (72-packet) jitter + asymmetric blackouts
//   * Global checks: 0 unexpected frame drops, 100% bit-exact ADPCM vs lossless decode, 0/11 500+
//     attacks accepted, anti-amplification budget, forward secrecy (0/20 early packets re-opened),
//     and wire ciphertext Shannon entropy (> 7.999/8).
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <vector>
#include "../app_core_sdk/amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

struct QueuedFrame {
    int idx = 0;
    WirePacket pk[VOICE_BLOCKS]{};
};

// Apply 50% branch erasure (all 6 surviving pairs) or silent 1-2 branch MitM corruption to every block.
static void impair_frame(WirePacket pk[VOICE_BLOCKS], int frame_idx, Rng& rng) {
    static constexpr uint8_t PAIRS[6] = {0x03, 0x05, 0x09, 0x06, 0x0A, 0x0C};
    for (int b = 0; b < VOICE_BLOCKS; ++b) {
        int mode = (frame_idx + b) % 3;
        if (mode == 0) {
            // 50% branch erasure (valid_mask updated by relay/link layer)
            uint8_t mask = PAIRS[(frame_idx + b) % 6];
            for (int br = 0; br < 4; ++br) {
                if (!((mask >> br) & 1)) {
                    pk[b].branch[br] = 0;
                }
            }
            pk[b].valid_mask = mask;
        } else if (mode == 1) {
            // Silent 1-branch MitM corruption (valid_mask stays 0x0F)
            int br = int(rng() % 4);
            pk[b].branch[br] ^= (1ULL << (rng() % 64)) | 1ULL;
        } else {
            // Silent 2-branch MitM corruption (valid_mask stays 0x0F)
            int br1 = int(rng() % 4);
            int br2 = (br1 + 1 + int(rng() % 3)) % 4;
            pk[b].branch[br1] ^= rng() | 1ULL;
            pk[b].branch[br2] ^= rng() | 1ULL;
        }
    }
}

// Shuffle frames within contiguous jitter windows of size `win` (max displacement = win - 1 frames).
// Never shuffles across a blackout gap (caller splits batches around blackouts or flushes before them).
static void shuffle_window(std::vector<QueuedFrame>& q, Rng& rng) {
    if (q.size() <= 1) return;
    for (size_t i = q.size() - 1; i > 0; --i) {
        size_t j = size_t(rng() % (i + 1));
        std::swap(q[i], q[j]);
    }
}

int main() {
    Rng rng(2026120599ULL);
    std::printf("=== AMN-256 WARZONE FULL-DUPLEX (120 s A <-> B, 72 000 packets, EPOCH_CACHE=%zu) ===\n", Codec::EPOCH_CACHE);
    std::printf("sizeof(Codec)=%zu B | sizeof(Session)=%zu B | sizeof(WirePacket)=%zu B\n",
                sizeof(Codec), sizeof(Session), sizeof(WirePacket));

    Session A, B;
    AMN_CHECK(connect(A, B, "warzone-duplex-passphrase-2026", rng), "authenticated 3-way handshake");

    // Snapshot initial epoch-0 chain keys for forward-secrecy RAM check at the end
    uint64_t ck0_ab[4]{}, ck0_ba[4]{};
    std::memcpy(ck0_ab, A.tx.cur.ck, 32);
    std::memcpy(ck0_ba, B.tx.cur.ck, 32);

    const int TOTAL_FRAMES = 6000;  // 120.0 seconds @ 20 ms/frame, full duplex = 72 000 blocks
    auto pcmA = synth_speech(TOTAL_FRAMES * 0.02, 8000, 101);
    auto pcmB = synth_speech(TOTAL_FRAMES * 0.02, 8000, 202);

    // Lossless ADPCM reference decode for bit-exactness verification
    std::vector<int16_t> refA(size_t(TOTAL_FRAMES) * 160), refB(size_t(TOTAL_FRAMES) * 160);
    {
        ImaAdpcmState ea, da, eb, db;
        for (int f = 0; f < TOTAL_FRAMES; ++f) {
            uint8_t a80[80], b80[80];
            ea.encode_frame160(&pcmA[size_t(f) * 160], a80);
            da.decode_frame160(a80, &refA[size_t(f) * 160]);
            eb.encode_frame160(&pcmB[size_t(f) * 160], b80);
            db.decode_frame160(b80, &refB[size_t(f) * 160]);
        }
    }

    auto is_blackout_ab = [](int f) {
        return (f >= 800 && f < 812) || (f >= 2800 && f < 2810) || (f >= 4800 && f < 4812);
    };
    auto is_blackout_ba = [](int f) {
        return (f >= 1200 && f < 1208) || (f >= 3100 && f < 3110) || (f >= 5100 && f < 5107);
    };

    uint64_t hist[256]{};
    std::vector<WirePacket> early_cap_ab, early_cap_ba;
    std::vector<WirePacket> recent_ab, recent_ba;

    int expect_ab[3]{}, got_ab[3]{}, exact_ab[3]{};
    int expect_ba[3]{}, got_ba[3]{}, exact_ba[3]{};
    double sig_ab = 0, err_ab = 0, sig_ba = 0, err_ba = 0;

    uint64_t atk_total = 0, atk_accepted = 0;
    uint64_t amp_forgeries = 0;
    bool escalated_ab = false, escalated_ba = false;
    bool hardened_a_tx = false, hardened_b_tx = false;
    bool relaxed_ab = false, relaxed_ba = false;

    std::vector<QueuedFrame> q_ab, q_ba;
    auto flush_dir = [&](std::vector<QueuedFrame>& q, Session& rx_sess, const std::vector<int16_t>& pcm_src,
                         const std::vector<int16_t>& ref_src, std::vector<WirePacket>& delivered_ring,
                         int phase, int (&got)[3], int (&exact)[3], double& sig, double& err) {
        if (q.empty()) return;
        shuffle_window(q, rng);
        for (const auto& item : q) {
            int16_t out[160]{};
            uint16_t ctr = 0;
            if (rx_sess.decode_voice_20ms(item.pk, out, &ctr)) {
                ++got[phase];
                if (delivered_ring.size() < 32) delivered_ring.push_back(item.pk[0]);
                else delivered_ring[size_t(item.idx) % 32] = item.pk[0];
                if (ctr == uint16_t(item.idx & 0xFFFF) &&
                    std::memcmp(out, &ref_src[size_t(item.idx) * 160], 320) == 0) {
                    ++exact[phase];
                }
                for (int i = 0; i < 160; ++i) {
                    double s = pcm_src[size_t(item.idx) * 160 + i];
                    double e = s - out[i];
                    sig += s * s;
                    err += e * e;
                }
            }
        }
        q.clear();
    };

    auto inject_attacks = [&](Session& victim, const Session& peer, const std::vector<WirePacket>& recent,
                              int count) {
        uint8_t out16[16]{};
        for (int k = 0; k < count; ++k) {
            ++atk_total;
            int vec = k % 7;
            if (vec == 0) {
                // Random forged packet with valid session_tag and dir
                WirePacket f{};
                f.session_tag = victim.rx.session_tag;
                f.dir = victim.rx.dir;
                f.pkt_type = 2;
                f.seq_id = victim.rx.max_seen_seq + 1 + (k % 100);
                f.epoch_id = victim.rx.cur.epoch_id;
                for (auto& br : f.branch) { br = rng(); }
                f.seal0 = rng();
                f.seal1 = rng();
                if (victim.receive_block(f, out16)) ++atk_accepted;
            } else if (vec == 1 && !recent.empty()) {
                // 1-bit sealed header flip (session_tag, regime_flag, pkt_type, epoch_id)
                WirePacket f = recent[size_t(k) % recent.size()];
                switch (k % 4) {
                    case 0: f.session_tag ^= 1u; break;
                    case 1: f.regime_flag ^= 1u; break;
                    case 2: f.pkt_type ^= 1u; break;
                    default: f.epoch_id ^= 1ULL; break;
                }
                if (victim.receive_block(f, out16)) ++atk_accepted;
            } else if (vec == 2 && !recent.empty()) {
                // 3-branch heavy corruption
                WirePacket f = recent[size_t(k) % recent.size()];
                f.branch[0] ^= rng() | 1ULL;
                f.branch[1] ^= rng() | 1ULL;
                f.branch[2] ^= rng() | 1ULL;
                if (victim.receive_block(f, out16)) ++atk_accepted;
            } else if (vec == 3 && !recent.empty()) {
                // Replay of already-accepted packet
                WirePacket f = recent[size_t(k) % recent.size()];
                if (victim.receive_block(f, out16)) ++atk_accepted;
            } else if (vec == 4 && !recent.empty()) {
                // Directional reflection (victim's own TX packet bounced back to victim's RX)
                WirePacket f{};
                f.session_tag = victim.tx.session_tag;
                f.dir = victim.tx.dir;
                f.pkt_type = 2;
                f.seq_id = victim.tx.send_seq > 0 ? victim.tx.send_seq - 1 : 0;
                f.epoch_id = victim.tx.cur.epoch_id;
                for (auto& br : f.branch) { br = rng(); }
                f.seal0 = rng();
                f.seal1 = rng();
                if (victim.receive_block(f, out16)) ++atk_accepted;
            } else if (vec == 5) {
                // Heavy epoch-jump amplification flood (+128 epochs)
                ++amp_forgeries;
                WirePacket f{};
                f.session_tag = victim.rx.session_tag;
                f.dir = victim.rx.dir;
                f.pkt_type = 2;
                uint64_t jump_ep = victim.rx.cur.epoch_id + Codec::MAX_EPOCH_JUMP;
                f.epoch_id = jump_ep;
                f.seq_id = std::max(victim.rx.max_seen_seq + 1, jump_ep * Codec::HARDENED_EPOCH);
                for (auto& br : f.branch) { br = rng(); }
                f.seal0 = rng();
                f.seal1 = rng();
                if (victim.receive_block(f, out16)) ++atk_accepted;
            } else {
                // Forged / tampered HELLO re-handshake packet
                uint8_t h[HELLO_SIZE]{}, fresh[16]{};
                peer.make_hello(h);
                h[12] ^= 1;
                rng.fill(fresh, 16);
                int r = victim.on_hello(h, fresh);
                if (r != HS_INVALID) ++atk_accepted;
            }
        }
    };

    double t0 = now_sec();
    for (int f = 0; f < TOTAL_FRAMES; ++f) {
        int phase = (f < 2000) ? 0 : (f < 4000 ? 1 : 2);
        // Phase 1 & 3 (normal epoch=32): 12-frame (72-packet) jitter window!
        // Phase 2 (hardened epoch=8): 8-frame (48-packet) jitter window (spans 7 epochs inside EPOCH_CACHE=8).
        size_t jit_win = (phase == 1) ? 8 : 12;

        // Flush pending jitter queues right at phase transitions or before a blackout
        if (f == 2000 || f == 4000) {
            flush_dir(q_ab, B, pcmA, refA, recent_ab, phase - 1, got_ab, exact_ab, sig_ab, err_ab);
            flush_dir(q_ba, A, pcmB, refB, recent_ba, phase - 1, got_ba, exact_ba, sig_ba, err_ba);
        }

        // Encode A -> B and B -> A
        QueuedFrame fa{}, fb{};
        fa.idx = f; fb.idx = f;
        A.encode_voice_20ms(&pcmA[size_t(f) * 160], fa.pk);
        B.encode_voice_20ms(&pcmB[size_t(f) * 160], fb.pk);

        // Collect wire entropy stats from B0 || B1 before impairment
        for (int b = 0; b < VOICE_BLOCKS; ++b) {
            for (int k = 0; k < 8; ++k) {
                ++hist[(fa.pk[b].branch[0] >> (k * 8)) & 0xFF];
                ++hist[(fa.pk[b].branch[1] >> (k * 8)) & 0xFF];
                ++hist[(fb.pk[b].branch[0] >> (k * 8)) & 0xFF];
                ++hist[(fb.pk[b].branch[1] >> (k * 8)) & 0xFF];
            }
        }
        if (early_cap_ab.size() < 20) early_cap_ab.push_back(fa.pk[0]);
        if (early_cap_ba.size() < 20) early_cap_ba.push_back(fb.pk[0]);

        // Impair wire packets (50% erasure or silent 1-2 branch MitM)
        impair_frame(fa.pk, f, rng);
        impair_frame(fb.pk, f + 1, rng);

        // Queue or drop (asymmetric handover blackouts)
        if (!is_blackout_ab(f)) {
            ++expect_ab[phase];
            q_ab.push_back(fa);
            if (q_ab.size() >= jit_win) {
                flush_dir(q_ab, B, pcmA, refA, recent_ab, phase, got_ab, exact_ab, sig_ab, err_ab);
            }
        } else {
            flush_dir(q_ab, B, pcmA, refA, recent_ab, phase, got_ab, exact_ab, sig_ab, err_ab);
        }

        if (!is_blackout_ba(f)) {
            ++expect_ba[phase];
            q_ba.push_back(fb);
            if (q_ba.size() >= jit_win) {
                flush_dir(q_ba, A, pcmB, refB, recent_ba, phase, got_ba, exact_ba, sig_ba, err_ba);
            }
        } else {
            flush_dir(q_ba, A, pcmB, refB, recent_ba, phase, got_ba, exact_ba, sig_ba, err_ba);
        }

        // Phase 2: inject live red-team attacks in both directions (~11 550 total across frames 2000..3650)
        if (f >= 2000 && f < 3650 && (f % 10) == 0) {
            inject_attacks(B, A, recent_ab, 35);
            inject_attacks(A, B, recent_ba, 35);
        }

        if (phase == 1) {
            if (B.rx.under_attack) escalated_ab = true;
            if (A.rx.under_attack) escalated_ba = true;
            if (A.tx.hardened_regime && A.tx.epoch_size == 8) hardened_a_tx = true;
            if (B.tx.hardened_regime && B.tx.epoch_size == 8) hardened_b_tx = true;
        }
        if (phase == 2 && f > 4300) {
            if (!B.rx.under_attack && !A.tx.hardened_regime && A.tx.epoch_size == 32) relaxed_ab = true;
            if (!A.rx.under_attack && !B.tx.hardened_regime && B.tx.epoch_size == 32) relaxed_ba = true;
        }
    }
    flush_dir(q_ab, B, pcmA, refA, recent_ab, 2, got_ab, exact_ab, sig_ab, err_ab);
    flush_dir(q_ba, A, pcmB, refB, recent_ba, 2, got_ba, exact_ba, sig_ba, err_ba);
    double dt = now_sec() - t0;

    int tot_exp_ab = expect_ab[0] + expect_ab[1] + expect_ab[2];
    int tot_got_ab = got_ab[0] + got_ab[1] + got_ab[2];
    int tot_ex_ab  = exact_ab[0] + exact_ab[1] + exact_ab[2];
    int tot_exp_ba = expect_ba[0] + expect_ba[1] + expect_ba[2];
    int tot_got_ba = got_ba[0] + got_ba[1] + got_ba[2];
    int tot_ex_ba  = exact_ba[0] + exact_ba[1] + exact_ba[2];

    double snr_ab = 10.0 * std::log10(sig_ab / std::max(err_ab, 1.0));
    double snr_ba = 10.0 * std::log10(sig_ba / std::max(err_ba, 1.0));

    // Entropy over all 72 000 x 16 B = 1 152 000 B of wire ciphertext
    double total_bytes = double(TOTAL_FRAMES) * VOICE_BLOCKS * 2.0 * 16.0;
    double H = 0.0;
    for (int i = 0; i < 256; ++i) {
        if (hist[i] > 0) {
            double pr = hist[i] / total_bytes;
            H -= pr * std::log2(pr);
        }
    }

    // Forward secrecy: try re-opening 20 early Phase-1 packets using final receiver state
    int fs_reopened = 0;
    Session A_snap = A, B_snap = B;
    uint8_t dummy[16]{};
    for (int i = 0; i < 10; ++i) {
        if (B_snap.receive_block(early_cap_ab[size_t(i)], dummy)) ++fs_reopened;
        if (A_snap.receive_block(early_cap_ba[size_t(i)], dummy)) ++fs_reopened;
    }
    auto mem_contains = [](const void* hay, size_t hn, const void* needle, size_t nn) {
        const uint8_t* h = static_cast<const uint8_t*>(hay);
        for (size_t i = 0; i + nn <= hn; ++i) {
            if (std::memcmp(h + i, needle, nn) == 0) return true;
        }
        return false;
    };
    bool ck0_wiped = !mem_contains(&A, sizeof(A), ck0_ab, 32) && !mem_contains(&B, sizeof(B), ck0_ab, 32) &&
                     !mem_contains(&A, sizeof(A), ck0_ba, 32) && !mem_contains(&B, sizeof(B), ck0_ba, 32);

    // Anti-amplification ratio: speculative epoch advances minus legitimate epoch ratchets
    uint64_t total_spec = A.rx.spec_advances + B.rx.spec_advances;
    uint64_t legit_adv  = A.rx.epoch_ratchets + B.rx.epoch_ratchets;
    double amp_ratio = amp_forgeries > 0 ? double(total_spec - std::min(total_spec, legit_adv)) / double(amp_forgeries) : 0.0;

    AMN_CHECK(got_ab[0] == expect_ab[0] && got_ba[0] == expect_ba[0],
              "Phase 1 (jitter 12 frames / 72 pkts, normal): A->B %d/%d, B->A %d/%d (0 drops)",
              got_ab[0], expect_ab[0], got_ba[0], expect_ba[0]);
    AMN_CHECK(got_ab[1] == expect_ab[1] && got_ba[1] == expect_ba[1],
              "Phase 2 (jitter 8 frames / 48 pkts, hardened + attack): A->B %d/%d, B->A %d/%d (0 drops)",
              got_ab[1], expect_ab[1], got_ba[1], expect_ba[1]);
    AMN_CHECK(got_ab[2] == expect_ab[2] && got_ba[2] == expect_ba[2],
              "Phase 3 (jitter 12 frames / 72 pkts, recovered): A->B %d/%d, B->A %d/%d (0 drops)",
              got_ab[2], expect_ab[2], got_ba[2], expect_ba[2]);
    AMN_CHECK(tot_got_ab == tot_exp_ab && tot_ex_ab == tot_exp_ab &&
              tot_got_ba == tot_exp_ba && tot_ex_ba == tot_exp_ba &&
              snr_ab > 20.0 && snr_ba > 20.0,
              "Full-duplex bit-exact ADPCM: A->B %d/%d (SNR=%.2f dB), B->A %d/%d (SNR=%.2f dB) in %.2f s",
              tot_ex_ab, tot_exp_ab, snr_ab, tot_ex_ba, tot_exp_ba, snr_ba, dt);
    AMN_CHECK(escalated_ab && escalated_ba && hardened_a_tx && hardened_b_tx && relaxed_ab && relaxed_ba,
              "Bidirectional Doubt Loop 32 -> 8 -> 32 synced both ways (ratchets A:%llu/%llu B:%llu/%llu)",
              (unsigned long long)A.tx.epoch_ratchets, (unsigned long long)A.rx.epoch_ratchets,
              (unsigned long long)B.tx.epoch_ratchets, (unsigned long long)B.rx.epoch_ratchets);
    AMN_CHECK(atk_total >= 11500 && atk_accepted == 0,
              "Active attacks accepted: %llu / %llu", (unsigned long long)atk_accepted, (unsigned long long)atk_total);
    AMN_CHECK(amp_ratio < 1.15,
              "Anti-amplification budget: %.3f wasted epoch advances per heavy forgery (%llu amp attacks)",
              amp_ratio, (unsigned long long)amp_forgeries);
    AMN_CHECK(fs_reopened == 0 && ck0_wiped,
              "Forward secrecy: %d/20 early captures re-opened, epoch-0 chain keys wiped=%d",
              fs_reopened, int(ck0_wiped));
    AMN_CHECK(H > 7.999,
              "Wire ciphertext entropy (72 000 pkts / 1.15 MB): %.5f / 8.00000", H);

    return finish("amn256_warzone_duplex");
}
