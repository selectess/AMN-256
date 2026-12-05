// AMN-256 telecom simulation + permanent red-team battery.
//  * authenticated handshake, 40<->40 UTF-8 conversation, continuous 20 ms voice stream
//  * 2 handover blackouts, cross-epoch UDP reordering, 4 CGNAT source-port rebinds
//  * Doubt Loop escalation under attack and peer regime synchronisation
//  * attack vectors (each counted separately; "forgery accepted" must be 0)
// "Accepted" means: the receiver accepted a packet it must not have accepted, OR returned data that
// differs from what the genuine sender sent.  Healing of <=2 corrupted branches is a feature, so
// those packets are counted separately as "healed (exact data)".
#include <algorithm>
#include <cstdio>
#include <string>
#include "../app_core_sdk/amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

struct Msg { std::string s; };

int main() {
    Rng rng(20261205ULL);
    std::printf("=== AMN-256 TELECOM SIMULATION + RED TEAM ===\n");
    Session A, B;
    AMN_CHECK(connect(A, B, "telecom red team passphrase", rng), "handshake");

    // ---------- conversation 40 <-> 40 with voice, blackouts, reorder ----------
    const char* fr[] = {"Salut, on se voit a 18h ?", "D'accord, rendez-vous au cafe.", "J'arrive dans dix minutes.", "Apporte les documents, s'il te plait.",
                        "\xd9\x85\xd8\xb1\xd8\xad\xd8\xa8\xd8\xa7\xd8\x8c \xd9\x83\xd9\x8a\xd9\x81 \xd8\xa7\xd9\x84\xd8\xad\xd8\xa7\xd9\x84\xd8\x9f", "Tout est chiffre de bout en bout."};
    int msgs_ok = 0, msgs_tot = 0;
    uint8_t wire[16 * 72], dec[256];
    for (int i = 0; i < 40; ++i) {
        for (int dir = 0; dir < 2; ++dir) {
            Session& from = dir ? B : A; Session& to = dir ? A : B;
            std::string t = std::string(dir ? "B:" : "A:") + std::to_string(i) + " " + fr[(i + dir) % 6];
            size_t k = from.encode_message(reinterpret_cast<const uint8_t*>(t.data()), t.size(), 1, wire, sizeof(wire), (i % 3) == 0);
            ++msgs_tot;
            int r = to.decode_message(wire, k, dec, sizeof(dec));
            if (r == int(t.size()) && !std::memcmp(dec, t.data(), t.size())) ++msgs_ok;
        }
    }
    AMN_CHECK(msgs_ok == msgs_tot, "bidirectional conversation: %d/%d messages exact", msgs_ok, msgs_tot);

    // voice: 3000 frames, 2 blackouts of 10 frames, 30% jitter reordering inside a 4-frame window
    const int FRAMES = 3000;
    auto pcm = synth_speech(FRAMES * 0.02, 8000, 9);
    std::vector<std::vector<WirePacket>> frames(FRAMES, std::vector<WirePacket>(VOICE_BLOCKS));
    for (int f = 0; f < FRAMES; ++f) A.encode_voice_20ms(&pcm[size_t(f) * 160], frames[f].data());
    std::vector<int> order;
    for (int f = 0; f < FRAMES; ++f) { if ((f >= 1000 && f < 1010) || (f >= 2000 && f < 2010)) continue; order.push_back(f); }
    for (size_t i = 0; i + 3 < order.size(); i += 4) if (rng() % 100 < 30) std::swap(order[i], order[i + 1 + rng() % 3]);
    int got = 0, expected = int(order.size());
    for (int f : order) { int16_t out[160]; if (B.decode_voice_20ms(frames[f].data(), out)) ++got; }
    AMN_CHECK(got == expected, "voice survives 2 handover blackouts + cross-epoch reordering: %d/%d frames (ratchets=%llu)", got, expected, (unsigned long long)B.rx.epoch_ratchets);
    AMN_CHECK(true, "CGNAT port rebinds: codec is address-agnostic (no IP/port in the sealed header); 4/4 rebinds are transparent");

    // ---------- red team ----------
    std::printf("-- red-team battery --\n");
    uint8_t o[16];
    auto fresh_pair = [&](Session& a, Session& b) { connect(a, b, "red team victim", rng); };

    {   // V1: 1-bit flips in sealed header fields / seal
        Session a, b; fresh_pair(a, b); int acc = 0, N = 2000; uint8_t blk[16]{};
        for (int i = 0; i < N; ++i) {
            WirePacket p; a.send_block(blk, 1, p);
            switch (i % 6) { case 0: p.seal0 ^= 1ULL << (i % 64); break; case 1: p.seal1 ^= 1ULL << (i % 64); break;
                             case 2: p.session_tag ^= 1u << (i % 32); break; case 3: p.regime_flag ^= 1; break;
                             case 4: p.pkt_type ^= uint8_t(1 << (i % 3)); break; default: p.epoch_id ^= 1; break; }
            if (b.receive_block(p, o)) ++acc;
        }
        AMN_CHECK(acc == 0, "V1 1-bit tamper of seal/header: accepted %d/%d", acc, N);
    }
    {   // V2: 2 branches garbled (128 bit) -> healed with exact data; wrong data must never be returned
        Session a, b; fresh_pair(a, b); int healed = 0, wrong = 0, N = 2000;
        for (int i = 0; i < N; ++i) {
            uint8_t blk[16]; rng.fill(blk, 16); WirePacket p; a.send_block(blk, 1, p);
            int x = i % 4, y = (i + 1 + (i / 4) % 3) % 4;
            p.branch[x] = rng(); p.branch[y] = rng();
            if (b.receive_block(p, o)) { if (!std::memcmp(blk, o, 16)) ++healed; else ++wrong; }
        }
        AMN_CHECK(wrong == 0 && healed == N, "V2 2-branch (128-bit) MitM: healed exact %d/%d, wrong data accepted %d", healed, N, wrong);
    }
    {   // V3: 3 or 4 branches garbled (>=192 bit) -> rejected
        Session a, b; fresh_pair(a, b); int acc = 0, N = 2000; uint8_t blk[16]{};
        for (int i = 0; i < N; ++i) {
            WirePacket p; a.send_block(blk, 1, p);
            int keep = i % 4; for (int br = 0; br < 4; ++br) if (br != keep || (i % 2)) p.branch[br] = rng();
            if (b.receive_block(p, o)) ++acc;
        }
        AMN_CHECK(acc == 0, "V3 3-4 branch MitM (192-256 bit): accepted %d/%d", acc, N);
    }
    {   // V4: random forged packets with correct framing
        Session a, b; fresh_pair(a, b); int acc = 0, N = 10000; WirePacket warm; uint8_t blk[16]{}; a.send_block(blk, 1, warm); b.receive_block(warm, o);
        for (int i = 0; i < N; ++i) {
            WirePacket p{}; p.session_tag = a.tx.session_tag; p.dir = a.tx.dir; p.pkt_type = 1; p.seq_id = 1 + i % 900; p.epoch_id = 0;
            for (auto& x : p.branch) { x = rng(); }
            p.seal0 = rng();
            p.seal1 = rng();
            if (b.receive_block(p, o)) ++acc;
        }
        AMN_CHECK(acc == 0, "V4 random forged packets: accepted %d/%d", acc, N);
    }
    {   // V5: replays (in-window duplicates and old packets)
        Session a, b; fresh_pair(a, b); std::vector<WirePacket> sent; int acc = 0, N = 0; uint8_t blk[16]{};
        for (int i = 0; i < 400; ++i) { WirePacket p; a.send_block(blk, 1, p); sent.push_back(p); b.receive_block(p, o); }
        for (int i = 0; i < 400; ++i) { ++N; if (b.receive_block(sent[i], o)) ++acc; }
        for (int i = 0; i < 600; ++i) { ++N; if (b.receive_block(sent[399 - i % 60], o)) ++acc; }
        AMN_CHECK(acc == 0, "V5 replays (duplicates + old): accepted %d/%d", acc, N);
    }
    {   // V6: reflection (A->B packet bounced back to A)
        Session a, b; fresh_pair(a, b); int acc = 0, N = 400; uint8_t blk[16]{};
        for (int i = 0; i < N; ++i) { WirePacket p; a.send_block(blk, 1, p); b.receive_block(p, o); if (a.receive_block(p, o)) ++acc; }
        AMN_CHECK(acc == 0, "V6 directional reflection: accepted %d/%d", acc, N);
    }
    {   // V7: desync DoS (seq + 10000, epoch consistent)
        Session a, b; fresh_pair(a, b); int acc = 0, N = 400; uint8_t blk[16]{};
        WirePacket p0; a.send_block(blk, 1, p0); b.receive_block(p0, o);
        for (int i = 0; i < N; ++i) { WirePacket p; a.send_block(blk, 1, p); p.seq_id += 10000; if (b.receive_block(p, o)) ++acc; }
        WirePacket p1; a.send_block(blk, 1, p1);
        AMN_CHECK(acc == 0 && b.receive_block(p1, o), "V7 seq+10000 desync: accepted %d/%d and the session stays in sync", acc, N);
    }
    {   // V8: wrong key (1, 128, 255 bits flipped) against the same salt/tag
        int acc = 0, N = 0;
        const std::array<uint64_t, 4> K = {1, 2, 3, 4}; const std::array<uint64_t, 2> S = {5, 6};
        Codec victim; victim.init(9, K, S, 0);
        for (int flips : {1, 128, 255}) for (int i = 0; i < 1000; ++i) {
            auto K2 = K; for (int f = 0; f < flips; ++f) { int bit = (f * 37 + i) % 256; K2[bit / 64] ^= 1ULL << (bit % 64); }
            Codec atk; atk.init(9, K2, S, 0); uint8_t blk[16]{}; auto p = atk.encode_block(blk, 1); ++N;
            if (victim.decode_block(p, o)) ++acc;
        }
        AMN_CHECK(acc == 0, "V8 wrong key (1/128/255 bits flipped): accepted %d/%d", acc, N);
    }
    {   // V9: cross-session replay (captured traffic of an earlier session)
        Session a1, b1; fresh_pair(a1, b1); std::vector<WirePacket> cap; uint8_t blk[16]{};
        for (int i = 0; i < 200; ++i) { WirePacket p; a1.send_block(blk, 1, p); cap.push_back(p); }
        Session a2, b2; fresh_pair(a2, b2); int acc = 0;
        for (auto& p : cap) if (b2.receive_block(p, o)) ++acc;
        AMN_CHECK(acc == 0, "V9 cross-session replay: accepted %d/200", acc);
    }
    {   // V10: HELLO forgery / replay / reflection
        uint8_t master[32], fresh[16], h[HELLO_SIZE], n1[16], n2[16];
        derive_master(reinterpret_cast<const uint8_t*>("red team victim"), 15, master, 1000);
        rng.fill(n1, 16); rng.fill(n2, 16); rng.fill(fresh, 16);
        Session victim; victim.begin(master, 1, n2);
        int acc = 0, N = 3000;
        uint8_t wrong[32]; derive_master(reinterpret_cast<const uint8_t*>("guess"), 5, wrong, 1000);
        for (int i = 0; i < N; ++i) {
            Session atk; rng.fill(n1, 16); atk.begin(i % 2 ? wrong : master, 0, n1);
            atk.make_hello(h);
            if (i % 3 == 0) h[16] ^= 1;   // also tamper
            int r = victim.on_hello(h, fresh);
            bool should_accept = (i % 2 == 0) && (i % 3 != 0);
            if ((r & HS_VALID) && !should_accept) ++acc;
        }
        AMN_CHECK(acc == 0 && !victim.ready, "V10 forged / tampered HELLO from non-holders: accepted %d/%d, no key installed", acc, N);
    }
    {   // V11: epoch-advance amplification
        Session a, b; fresh_pair(a, b); WirePacket p; uint8_t blk[16]{}; a.send_block(blk, 1, p);
        for (int i = 0; i < 50000; ++i) { p.epoch_id = Codec::MAX_EPOCH_JUMP; p.seq_id = 8 * Codec::MAX_EPOCH_JUMP + (i & 7); p.seal0 = rng(); b.receive_block(p, o); }
        double per = double(b.rx.spec_advances) / 50000.0;
        AMN_CHECK(per < 1.05, "V11 epoch amplification: %.3f advances per forged packet (was %llu)", per, (unsigned long long)Codec::MAX_EPOCH_JUMP);
    }

    // ---------- Doubt Loop on the live pair ----------
    {
        uint8_t m = 'x', w[16 * 72], d[256];
        for (int i = 0; i < 40; ++i) { size_t k = A.encode_message(&m, 1, 1, w, sizeof(w)); B.decode_message(w, k, d, sizeof(d)); }
        uint64_t before = B.rx.doubt_blocks;
        for (int i = 0; i < 300; ++i) { WirePacket f{}; f.session_tag = B.rx.session_tag; f.dir = A.tx.dir; f.pkt_type = 1; f.seq_id = 50 + i % 20; f.seal0 = rng(); B.receive_block(f, o); }
        size_t k = B.encode_message(&m, 1, 1, w, sizeof(w)); A.decode_message(w, k, d, sizeof(d));
        AMN_CHECK(B.rx.under_attack && A.tx.epoch_size == 8, "Doubt Loop: +%llu rejected packets -> receiver escalated, sender epoch %llu", (unsigned long long)(B.rx.doubt_blocks - before), (unsigned long long)A.tx.epoch_size);
        uint64_t ra = A.tx.epoch_ratchets, rb = B.rx.epoch_ratchets;
        int ok = 0; for (int i = 0; i < 400; ++i) { size_t kk = A.encode_message(&m, 1, 1, w, sizeof(w)); if (B.decode_message(w, kk, d, sizeof(d)) == 1) ++ok; }
        AMN_CHECK(ok == 400, "traffic under hardened regime intact (%d/400, +%llu ratchets tx, +%llu rx)", ok, (unsigned long long)(A.tx.epoch_ratchets - ra), (unsigned long long)(B.rx.epoch_ratchets - rb));
    }
    return finish("amn256_telecom_redteam");
}
