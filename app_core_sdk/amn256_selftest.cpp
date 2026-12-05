// AMN-256 self-test: primitives (KAT), codec, header sealing, forward secrecy, handshake,
// Doubt Loop, anti-amplification, stateless voice, message framing and thread safety.
// Fully self-contained (no external audio / network).  Exit code != 0 on any failure.
#include <algorithm>
#include <thread>
#include <vector>
#include "amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

static std::string hex(const uint8_t* p, size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    for (size_t i = 0; i < n; ++i) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
    return s;
}
static const std::array<uint64_t, 4> KEY = {0x7F4A7C159E3779B9ULL, 0xD6E8FEB86659FD93ULL, 0xA0761D6478BD642FULL, 0xBF58476D1CE4E5B9ULL};
static const std::array<uint64_t, 2> SALT = {0x9988776655443322ULL, 0x1122334455667788ULL};

static void pair(Codec& tx, Codec& rx, uint8_t dir = 0) { tx.init(0xA11CE, KEY, SALT, dir); rx.init(0xA11CE, KEY, SALT, dir); }

static bool contains(const void* hay, size_t hn, const void* needle, size_t nn) {
    const uint8_t* h = static_cast<const uint8_t*>(hay);
    for (size_t i = 0; i + nn <= hn; ++i) if (std::memcmp(h + i, needle, nn) == 0) return true;
    return false;
}

static void test_primitives() {
    std::printf("[1] Primitives (NIST / RFC known-answer tests)\n");
    uint8_t d[32];
    sha256("abc", 3, d);
    AMN_CHECK(hex(d, 32) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", "SHA-256(\"abc\")");
    sha256("", 0, d);
    AMN_CHECK(hex(d, 32) == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "SHA-256(\"\")");
    const char* m2 = "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    sha256(m2, std::strlen(m2), d);
    AMN_CHECK(hex(d, 32) == "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1", "SHA-256 two-block message");
    uint8_t key[20]; std::memset(key, 0x0b, 20);
    hmac_sha256(key, 20, "Hi There", 8, d);
    AMN_CHECK(hex(d, 32) == "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", "HMAC-SHA-256 RFC 4231 #1");
    uint8_t k2[131]; std::memset(k2, 0xaa, 131);
    const char* m3 = "Test Using Larger Than Block-Size Key - Hash Key First";
    hmac_sha256(k2, 131, m3, std::strlen(m3), d);
    AMN_CHECK(hex(d, 32) == "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54", "HMAC-SHA-256 RFC 4231 #6 (long key)");
    const uint8_t* pw = reinterpret_cast<const uint8_t*>("password");
    const uint8_t* sl = reinterpret_cast<const uint8_t*>("salt");
    pbkdf2_hmac_sha256(pw, 8, sl, 4, 1, d, 32);
    AMN_CHECK(hex(d, 32) == "120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b", "PBKDF2-HMAC-SHA-256 c=1");
    pbkdf2_hmac_sha256(pw, 8, sl, 4, 4096, d, 32);
    AMN_CHECK(hex(d, 32) == "c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a", "PBKDF2-HMAC-SHA-256 c=4096");
}

static void test_codec_and_erasure() {
    std::printf("[2] Codec round-trip and 2-of-4 self-healing\n");
    Codec tx, rx; pair(tx, rx);
    Rng rng(1);
    int ok_clean = 0, N = 3000;
    uint8_t pt[16], out[16];
    for (int i = 0; i < N; ++i) { rng.fill(pt, 16); auto p = tx.encode_block(pt, 1); if (rx.decode_block(p, out) && !std::memcmp(pt, out, 16)) ++ok_clean; }
    AMN_CHECK(ok_clean == N, "clean round-trip %d/%d", ok_clean, N);

    // all 6 surviving pairs (erasure) and all single/double silent corruptions
    int pairs_ok = 0, pairs_tot = 0, corr_ok = 0, corr_tot = 0;
    for (int mask = 0; mask < 16; ++mask) {
        if (__builtin_popcount(mask) != 2) continue;
        for (int rep = 0; rep < 200; ++rep) {
            Codec t2, r2; pair(t2, r2);
            rng.fill(pt, 16); auto p = t2.encode_block(pt, 2);
            for (int b = 0; b < 4; ++b) if (!((mask >> b) & 1)) p.branch[b] = rng();
            p.valid_mask = uint8_t(mask);
            ++pairs_tot; if (r2.decode_block(p, out) && !std::memcmp(pt, out, 16)) ++pairs_ok;
        }
    }
    AMN_CHECK(pairs_ok == pairs_tot, "erasure of any 2 branches (6 pairs x 200): %d/%d", pairs_ok, pairs_tot);
    for (int mask = 0; mask < 16; ++mask) {
        if (__builtin_popcount(mask) > 2 || mask == 0) continue;
        for (int rep = 0; rep < 200; ++rep) {   // silent MitM: corrupted branches still flagged valid
            Codec t2, r2; pair(t2, r2);
            rng.fill(pt, 16); auto p = t2.encode_block(pt, 2);
            for (int b = 0; b < 4; ++b) if ((mask >> b) & 1) p.branch[b] ^= (1ULL << (rng() % 64)) | 1ULL;
            ++corr_tot; if (r2.decode_block(p, out) && !std::memcmp(pt, out, 16)) ++corr_ok;
        }
    }
    AMN_CHECK(corr_ok == corr_tot, "silent corruption of <=2 branches: %d/%d healed", corr_ok, corr_tot);
    int rej = 0, tot = 0;
    for (int rep = 0; rep < 500; ++rep) {   // 3 corrupted branches => must be rejected, never mis-decoded
        Codec t2, r2; pair(t2, r2);
        rng.fill(pt, 16); auto p = t2.encode_block(pt, 2);
        p.branch[0] ^= 1; p.branch[1] ^= 2; p.branch[2] ^= 4;
        ++tot; if (!r2.decode_block(p, out)) ++rej;
    }
    AMN_CHECK(rej == tot, "3 corrupted branches rejected: %d/%d", rej, tot);
}

static void test_header_sealing() {
    std::printf("[3] Header authentication (session_tag / regime_flag sealed, valid_mask not)\n");
    uint8_t pt[16], out[16]; std::memcpy(pt, "header-seal-test", 16);
    struct Case { const char* name; void (*mut)(WirePacket&); bool expect_ok; };
    Case cases[] = {
        {"session_tag flipped", [](WirePacket& p) { p.session_tag ^= 1; }, false},
        {"regime_flag flipped", [](WirePacket& p) { p.regime_flag ^= 1; }, false},
        {"pkt_type flipped", [](WirePacket& p) { p.pkt_type ^= 3; }, false},
        {"dir flipped", [](WirePacket& p) { p.dir ^= 1; }, false},
        {"seq_id changed", [](WirePacket& p) { p.seq_id += 1; }, false},
        {"epoch_id changed", [](WirePacket& p) { p.epoch_id += 1; }, false},
        {"seal bit flipped", [](WirePacket& p) { p.seal1 ^= 1ULL << 63; }, false},
        {"valid_mask 0x0F->0x0C with B0,B1 destroyed", [](WirePacket& p) { p.branch[0] = 0; p.branch[1] = 0; p.valid_mask = 0x0C; }, true},
        {"valid_mask 0x0F->0x03 with B2,B3 destroyed", [](WirePacket& p) { p.branch[2] = 0; p.branch[3] = 0; p.valid_mask = 0x03; }, true},
    };
    for (auto& c : cases) {
        Codec tx, rx; pair(tx, rx);
        auto p = tx.encode_block(pt, 1);
        c.mut(p);
        bool ok = rx.decode_block(p, out) && !std::memcmp(pt, out, 16);
        AMN_CHECK(ok == c.expect_ok, "%s -> %s", c.name, ok ? "accepted" : "rejected");
    }
}

static void test_forward_secrecy() {
    std::printf("[4] Forward secrecy & 8-epoch ring buffer eviction\n");
    Codec tx, rx; pair(tx, rx);
    uint64_t ck0[4]; std::memcpy(ck0, tx.cur.ck, 32);
    std::vector<WirePacket> sent;
    uint8_t pt[16]{}, out[16];
    // Sender wipes epoch-0 key immediately on the very first ratchet (seq 32 -> epoch 1)
    for (int i = 0; i < 33; ++i) { sent.push_back(tx.encode_block(pt, 1)); rx.decode_block(sent.back(), out); }
    AMN_CHECK(tx.cur.epoch_id == 1 && !contains(&tx, sizeof(tx), ck0, 32), "tx memory holds no epoch-0 chain key after 1 ratchet");
    // Receiver retains 8 recent epochs [cur-7..cur]; advancing to epoch 9 evicts and wipes epoch 0
    for (int i = 33; i < 300; ++i) { sent.push_back(tx.encode_block(pt, 1)); rx.decode_block(sent.back(), out); }
    AMN_CHECK(tx.cur.epoch_id >= Codec::EPOCH_CACHE && rx.cur.epoch_id == tx.cur.epoch_id, "epoch ratchet reached %llu (>= EPOCH_CACHE=%zu)", (unsigned long long)tx.cur.epoch_id, Codec::EPOCH_CACHE);
    AMN_CHECK(!contains(&rx, sizeof(rx), ck0, 32), "rx memory holds no epoch-0 chain key after ring eviction (secure_wipe)");
    AMN_CHECK(!contains(&tx, sizeof(tx), KEY.data(), 32) && !contains(&rx, sizeof(rx), KEY.data(), 32), "long-term key is not retained in codec state");
    // a capture from epoch 0 can no longer be opened by the (compromised) receiver state
    Codec rx2 = rx;
    AMN_CHECK(!rx2.decode_block(sent[0], out), "epoch-0 packet cannot be re-opened from current state");
    // one-way: ck(e+1) is derived by SHA-256 only from ck(e)
    EpochState a = tx.cur, b = tx.cur; Codec::advance_epoch(a, 0); Codec::advance_epoch(b, 0);
    AMN_CHECK(!std::memcmp(a.ck, b.ck, 32) && std::memcmp(a.ck, tx.cur.ck, 32), "ratchet deterministic and changes the chain key");

    // 8-epoch ring buffer out-of-order test: skip epochs 1..6 (jump 0 -> 7), then deliver 6..1 in reverse
    Codec t_ring, r_ring; pair(t_ring, r_ring);
    t_ring.set_hardened(true);  // epoch_size = 8: 8 epochs = 64 packets (inside 128-bit replay window)
    std::vector<WirePacket> rp;
    for (int i = 0; i < 64; ++i) rp.push_back(t_ring.encode_block(pt, 1));
    AMN_CHECK(r_ring.decode_block(rp[0], out), "ring test seed seq=0 (ep=0)");
    AMN_CHECK(r_ring.decode_block(rp[56], out) && r_ring.cur.epoch_id == 7, "ring jump ep 0 -> ep 7 populates intermediate epochs");
    int rev_ok = 0;
    for (int ep = 6; ep >= 1; --ep) {
        if (r_ring.decode_block(rp[ep * 8], out)) ++rev_ok;
    }
    AMN_CHECK(rev_ok == 6, "skipped intermediate epochs 6..1 decoded in reverse order: %d/6", rev_ok);
    // Advance to ep=8 (seq 64): ep=0 is evicted from the 8-epoch ring buffer
    auto p64 = t_ring.encode_block(pt, 1);
    AMN_CHECK(r_ring.decode_block(p64, out) && !r_ring.decode_block(rp[1], out), "after ep=8, evicted ep=0 packet (seq=1) is rejected");
}

static void test_handshake() {
    std::printf("[5] Per-session handshake (fresh salt/keys, anti-replay across sessions)\n");
    Rng rng(99);
    Session A1, B1;
    AMN_CHECK(connect(A1, B1, "correct horse battery staple", rng), "handshake completes");
    AMN_CHECK(A1.tx.session_tag == B1.rx.session_tag && A1.rx.session_tag == B1.tx.session_tag && A1.tx.session_tag == A1.rx.session_tag, "both ends derive the same tag");

    uint8_t msg[16]; std::memcpy(msg, "Bonjour Casa !! ", 16);
    uint8_t w1[240], w2[240], dec[240];
    size_t n1 = A1.encode_message(msg, 16, 1, w1, sizeof(w1));
    int d1 = B1.decode_message(w1, n1, dec, sizeof(dec));
    AMN_CHECK(d1 == 16 && !std::memcmp(dec, msg, 16), "message A->B decrypts");
    uint8_t reply[] = "pong";
    size_t nr = B1.encode_message(reply, 4, 1, w2, sizeof(w2));
    AMN_CHECK(A1.decode_message(w2, nr, dec, sizeof(dec)) == 4 && !std::memcmp(dec, reply, 4), "message B->A decrypts");

    Session A2, B2;
    connect(A2, B2, "correct horse battery staple", rng);
    uint8_t w3[240];
    size_t n3 = A2.encode_message(msg, 16, 1, w3, sizeof(w3));
    AMN_CHECK(n3 == n1 && std::memcmp(w1, w3, n1) != 0, "same passphrase + same plaintext + seq=0 => different ciphertext in a new session");
    AMN_CHECK(A1.tx.session_tag != A2.tx.session_tag, "fresh session tag per session");
    AMN_CHECK(B2.decode_message(w1, n1, dec, sizeof(dec)) < 0, "session-1 capture replayed into session 2 is rejected");

    // wrong passphrase
    uint8_t m1[32], m2[32], n_a[16], n_b[16], hello[HELLO_SIZE], fresh[16] = {};
    derive_master(reinterpret_cast<const uint8_t*>("passphrase-A"), 12, m1, 1000);
    derive_master(reinterpret_cast<const uint8_t*>("passphrase-B"), 12, m2, 1000);
    rng.fill(n_a, 16); rng.fill(n_b, 16);
    Session P, Q; P.begin(m1, 0, n_a); Q.begin(m2, 1, n_b);
    P.make_hello(hello);
    AMN_CHECK(Q.on_hello(hello, fresh) == HS_INVALID && !Q.ready, "HELLO with wrong passphrase rejected (MAC)");
    // reflection
    Session R; R.begin(m1, 0, n_a); R.make_hello(hello);
    AMN_CHECK(R.on_hello(hello, fresh) == HS_INVALID, "reflected HELLO (own role) rejected");
    // tampered HELLO
    Session S, T; S.begin(m1, 0, n_a); T.begin(m1, 1, n_b); S.make_hello(hello); hello[10] ^= 1;
    AMN_CHECK(T.on_hello(hello, fresh) == HS_INVALID, "tampered HELLO rejected");
    AMN_CHECK(S.encode_message(msg, 16, 1, w1, sizeof(w1)) == 0, "no data plane before the handshake is established");

    // retransmitted / stale HELLOs must not reset a live session
    Session A3, B3; uint8_t hA[HELLO_SIZE], hB[HELLO_SIZE];
    uint8_t mm[32]; derive_master(reinterpret_cast<const uint8_t*>("retransmit-test"), 15, mm, 1000);
    uint8_t na[16], nb[16], f1[16]; rng.fill(na, 16); rng.fill(nb, 16);
    A3.begin(mm, 0, na); B3.begin(mm, 1, nb);
    uint8_t hello_A_first[HELLO_SIZE]; A3.make_hello(hello_A_first);
    rng.fill(f1, 16); B3.on_hello(hello_A_first, f1); B3.make_hello(hB);
    uint8_t hello_B_first[HELLO_SIZE]; std::memcpy(hello_B_first, hB, HELLO_SIZE);
    rng.fill(f1, 16); A3.on_hello(hB, f1); A3.make_hello(hA);
    rng.fill(f1, 16); B3.on_hello(hA, f1);
    AMN_CHECK(A3.ready && B3.ready, "second handshake established");
    size_t k = A3.encode_message(msg, 16, 1, w1, sizeof(w1));
    B3.decode_message(w1, k, dec, sizeof(dec));
    uint32_t inst_a = A3.sessions_installed, inst_b = B3.sessions_installed;
    for (int i = 0; i < 3; ++i) { rng.fill(f1, 16); B3.on_hello(hA, f1); rng.fill(f1, 16); A3.on_hello(hB, f1); }
    rng.fill(f1, 16); B3.on_hello(hello_A_first, f1);
    rng.fill(f1, 16); A3.on_hello(hello_B_first, f1);
    AMN_CHECK(A3.sessions_installed == inst_a && B3.sessions_installed == inst_b, "replayed / retransmitted HELLOs never reinstall keys");
    k = A3.encode_message(msg, 16, 1, w1, sizeof(w1));
    AMN_CHECK(B3.decode_message(w1, k, dec, sizeof(dec)) == 16, "live session still works after HELLO replays (seq continues)");

    // peer restart => fresh session with fresh nonces on both sides
    Session B4; uint8_t nb2[16]; rng.fill(nb2, 16); B4.begin(mm, 1, nb2);
    B4.make_hello(hB);
    for (int round = 0; round < 6 && !(B4.ready && A3.sessions_installed == inst_a + 1); ++round) {
        rng.fill(f1, 16); int ra = A3.on_hello(hB, f1);
        if (!(ra & HS_REPLY)) break;
        A3.make_hello(hA);
        rng.fill(f1, 16); int rb = B4.on_hello(hA, f1);
        if (!(rb & HS_REPLY)) break;
        B4.make_hello(hB);
    }
    AMN_CHECK(B4.ready && A3.sessions_installed == inst_a + 1, "peer restart re-handshakes with fresh key material");
    k = A3.encode_message(msg, 16, 1, w1, sizeof(w1));
    AMN_CHECK(B4.decode_message(w1, k, dec, sizeof(dec)) == 16, "new session carries data A->B'");
    AMN_CHECK(std::memcmp(A3.cur.my_nonce, na, 16) != 0, "initiator nonce refreshed on re-handshake");
    secure_wipe(m1, 32); secure_wipe(m2, 32); secure_wipe(mm, 32);
}

static void test_doubt_loop() {
    std::printf("[6] Doubt Loop wired + peer regime synchronisation + de-escalation\n");
    Rng rng(5);
    Session A, B;
    connect(A, B, "doubt-loop passphrase", rng);
    uint8_t m[] = "x", wire[240], dec[240];
    auto send = [&](Session& from, Session& to, int n) {
        int ok = 0;
        for (int i = 0; i < n; ++i) { size_t k = from.encode_message(m, 1, 1, wire, sizeof(wire)); if (to.decode_message(wire, k, dec, sizeof(dec)) == 1) ++ok; }
        return ok;
    };
    AMN_CHECK(send(A, B, 40) == 40 && send(B, A, 5) == 5, "baseline traffic (epoch cadence 32)");
    AMN_CHECK(!B.rx.under_attack && A.tx.epoch_size == 32, "no escalation without attack");

    // attacker forges packets towards B
    WirePacket f{}; f.session_tag = B.rx.session_tag; f.dir = A.tx.dir; f.pkt_type = 1;
    for (int i = 0; i < 30; ++i) {
        f.seq_id = 100 + i; f.epoch_id = 0; f.seal0 = rng(); f.seal1 = rng();
        for (auto& b : f.branch) { b = rng(); }
        uint8_t o[16];
        B.receive_block(f, o);
    }
    AMN_CHECK(B.rx.under_attack && B.rx.doubt_blocks >= 30, "Doubt Loop escalated automatically after forged packets (doubt_blocks=%llu)", (unsigned long long)B.rx.doubt_blocks);
    send(B, A, 1);   // B->A packet carries the (sealed) regime request
    AMN_CHECK(A.tx.hardened_regime && A.tx.epoch_size == 8, "peer A hardened its sender cadence 32 -> 8");
    uint64_t r0 = A.tx.epoch_ratchets;
    int okh = send(A, B, 160);
    AMN_CHECK(okh == 160 && A.tx.epoch_ratchets - r0 >= 18, "hardened stream decodes %d/160 with %llu ratchets (normal would be 5)", okh, (unsigned long long)(A.tx.epoch_ratchets - r0));
    // calm period -> de-escalation propagates
    send(A, B, 600);
    AMN_CHECK(!B.rx.under_attack, "receiver de-escalates after %llu clean packets", (unsigned long long)Codec::CALM_TO_RELAX);
    send(B, A, 1);
    AMN_CHECK(!A.tx.hardened_regime && A.tx.epoch_size == 32, "peer sender relaxes back to epoch=32");
    AMN_CHECK(send(A, B, 100) == 100, "traffic still intact after relaxation");

    // forged regime requests are useless (sealed)
    Codec t, r; pair(t, r); uint8_t pt[16]{}, o[16];
    auto p = t.encode_block(pt, 1); p.regime_flag = 1;
    AMN_CHECK(!r.decode_block(p, o) && r.peer_regime == 0, "attacker cannot inject a regime request");

    // out-of-order older packet must not clobber fresher peer_regime
    Codec t2, r2; pair(t2, r2);
    t2.advertise_hardened = false; auto p_old = t2.encode_block(pt, 1);
    t2.advertise_hardened = true;  auto p_new = t2.encode_block(pt, 1);
    AMN_CHECK(r2.decode_block(p_new, o) && r2.peer_regime == 1, "newer packet sets peer_regime=1");
    AMN_CHECK(r2.decode_block(p_old, o) && r2.peer_regime == 1, "older reordered packet does not revert peer_regime");

    // 128-bit sliding anti-replay window edge cases (d=0, 63, 64, 65, 127 accepted once; d>=128 rejected)
    Codec tw, rw; pair(tw, rw);
    std::vector<WirePacket> wp;
    for (int i = 0; i < 200; ++i) wp.push_back(tw.encode_block(pt, 1));
    AMN_CHECK(rw.decode_block(wp[0], o), "window seed seq=0");
    // jump to seq=64 (epoch 2), then test d=63 (seq=1), d=64 (seq=0 duplicate), and jump to seq=128
    AMN_CHECK(rw.decode_block(wp[128], o), "window jump +128 to seq=128 (epoch 4 -> cur=4, prev=0)");
    // test in-epoch and prev-epoch gaps inside 128-bit window: use normal epoch=32 so seq 127..96 are epoch 3..4
    Codec tw2, rw2; pair(tw2, rw2);
    std::vector<WirePacket> wp2;
    for (int i = 0; i < 160; ++i) wp2.push_back(tw2.encode_block(pt, 1));
    // accept seq=30 (ep 0), seq=64 (ep 2 -> prev=0, cur=2), then test seq=0 (d=64, ep 0 in prev!)
    AMN_CHECK(rw2.decode_block(wp2[30], o) && rw2.decode_block(wp2[64], o), "window setup seq=30 -> seq=64");
    AMN_CHECK(rw2.decode_block(wp2[0], o) && !rw2.decode_block(wp2[0], o), "128-bit window accepts d=64 once then blocks duplicate");
    // jump to seq=129 (ep 4 -> prev=2, cur=4): d=65 (seq=64 already seen) rejected, seq=65 (d=64, ep 2 in prev) accepted once, seq=1 (d=128) rejected
    AMN_CHECK(rw2.decode_block(wp2[129], o), "window jump seq=64 -> seq=129");
    AMN_CHECK(!rw2.decode_block(wp2[64], o), "duplicate at d=65 blocked");
    AMN_CHECK(rw2.decode_block(wp2[65], o) && !rw2.decode_block(wp2[65], o), "unseen at d=64 accepted once then blocked");
    AMN_CHECK(!rw2.decode_block(wp2[1], o), "packet at d=128 outside window rejected");
}

static void test_amplification() {
    std::printf("[7] Anti-amplification of epoch advances on forged packets\n");
    Codec rx, tx; pair(tx, rx);
    uint8_t pt[16]{}, o[16];
    WirePacket f = tx.encode_block(pt, 1);
    const uint64_t N = 100000;
    Rng rng(3);
    double t0 = now_sec();
    for (uint64_t i = 0; i < N; ++i) {
        f.epoch_id = Codec::MAX_EPOCH_JUMP; f.seq_id = 8 * Codec::MAX_EPOCH_JUMP + (i & 7);
        f.seal0 = rng(); f.seal1 = rng();
        rx.decode_block(f, o);
    }
    double dt = now_sec() - t0;
    double per = double(rx.spec_advances) / double(N);
    AMN_CHECK(per < 1.05, "forged heavy packets: %.3f epoch advances/packet (old design: %llu), %.1f us/packet", per, (unsigned long long)Codec::MAX_EPOCH_JUMP, dt * 1e6 / N);
    uint64_t before = rx.spec_advances;
    f.epoch_id = 100000; f.seq_id = 100000 * 8;
    rx.decode_block(f, o);
    AMN_CHECK(rx.spec_advances == before, "absurd epoch jump rejected with zero crypto work");
    // legitimate traffic recovers right after the flood
    Codec tx2, rx2; pair(tx2, rx2); int ok = 0;
    for (int i = 0; i < 2000; ++i) { auto p = tx2.encode_block(pt, 1); if (i % 2) { rx2.decode_block(f, o); } if (rx2.decode_block(p, o)) ++ok; }
    AMN_CHECK(ok == 2000, "legitimate traffic unaffected by interleaved forgeries (%d/2000)", ok);
}

static void test_voice() {
    std::printf("[8] 20 ms voice: ADPCM state in every frame (frame loss does not desynchronise)\n");
    Rng rng(11);
    Session A, B;
    connect(A, B, "voice passphrase", rng);
    const int FRAMES = 1000;
    auto pcm = synth_speech(FRAMES * 0.02, 8000, 21);
    // reference decoder: independent ADPCM pass (lossless transport)
    ImaAdpcmState enc_ref, dec_ref; std::vector<int16_t> ref(pcm.size());
    for (int f = 0; f < FRAMES; ++f) { uint8_t a[80]; enc_ref.encode_frame160(&pcm[f * 160], a); dec_ref.decode_frame160(a, &ref[f * 160]); }
    int delivered = 0, exact = 0; double sig = 0, err = 0, err_ref = 0;
    for (int f = 0; f < FRAMES; ++f) {
        WirePacket w[VOICE_BLOCKS];
        A.encode_voice_20ms(&pcm[f * 160], w);
        if (rng() % 100 < 30) continue;                 // whole-frame loss: 30 %
        int16_t out[160]; uint16_t ctr = 0;
        if (!B.decode_voice_20ms(w, out, &ctr)) continue;
        ++delivered;
        if (ctr == (f & 0xFFFF) && std::memcmp(out, &ref[f * 160], 320) == 0) ++exact;   // identical to the lossless decode?
        for (int i = 0; i < 160; ++i) { double s = pcm[f * 160 + i], e = s - out[i]; sig += s * s; err += e * e; double e2 = s - ref[f * 160 + i]; err_ref += e2 * e2; }
    }
    AMN_CHECK(delivered > 600, "frames delivered under 30%% frame loss: %d/%d", delivered, FRAMES);
    // the predictor state (valprev, index) travels in each frame: every delivered frame decodes
    // exactly as if no frame had ever been lost.
    AMN_CHECK(exact == delivered, "delivered frames bit-identical to the lossless decode: %d/%d", exact, delivered);
    double snr = 10 * std::log10(sig / std::max(err, 1.0)), snr_ref = 10 * std::log10(sig / std::max(err_ref, 1.0));
    AMN_CHECK(snr > snr_ref - 3.0, "voice SNR %.2f dB under loss vs %.2f dB lossless ADPCM", snr, snr_ref);
    AMN_CHECK(VOICE_WIRE_BYTES == 432, "wire cost per 20 ms frame = %zu B (%.1f kbit/s payload)", VOICE_WIRE_BYTES, VOICE_WIRE_BYTES * 8 / 0.02 / 1000.0);
}

static void test_messages() {
    std::printf("[9] Multi-block messages\n");
    Rng rng(13);
    Session A, B; connect(A, B, "message passphrase", rng);
    uint8_t pt[300], wire[16 * 72], dec[300];
    rng.fill(pt, 300);
    size_t k = A.encode_message(pt, 240, 1, wire, sizeof(wire));
    AMN_CHECK(k == 16 * 72 && B.decode_message(wire, k, dec, sizeof(dec)) == 240 && !std::memcmp(pt, dec, 240), "240 B message = 16 blocks = %zu B", k);
    AMN_CHECK(A.encode_message(pt, 241, 1, wire, sizeof(wire)) == 0, "241 B message refused");
    k = A.encode_message(pt, 185, 1, wire, sizeof(wire), true);
    AMN_CHECK(B.decode_message(wire, k, dec, sizeof(dec)) == 185 && !std::memcmp(pt, dec, 185), "185 B message exact with 50%% branch loss (12 blocks)");
    k = A.encode_message(pt, 0, 1, wire, sizeof(wire));
    AMN_CHECK(B.decode_message(wire, k, dec, sizeof(dec)) == 0, "empty message");
}

static void test_threads() {
    std::printf("[10] Thread safety (LockedSession)\n");
    LockedSession ls;
    Rng rng(17);
    uint8_t master[32]; derive_master(reinterpret_cast<const uint8_t*>("thread-test"), 11, master, 1000);
    uint8_t na[16], nb[16], f[16], h[HELLO_SIZE]; rng.fill(na, 16); rng.fill(nb, 16);
    Session peer;
    ls.with([&](Session& s) { s.begin(master, 0, na); return 0; });
    peer.begin(master, 1, nb);
    ls.with([&](Session& s) { s.make_hello(h); return 0; });
    rng.fill(f, 16); peer.on_hello(h, f); peer.make_hello(h);
    rng.fill(f, 16); ls.with([&](Session& s) { s.on_hello(h, f); s.make_hello(h); return 0; });
    rng.fill(f, 16); peer.on_hello(h, f);
    const int T = 4, PER = 2500;
    std::vector<std::vector<WirePacket>> got(T);
    std::vector<std::thread> th;
    for (int t = 0; t < T; ++t) th.emplace_back([&, t] {
        uint8_t blk[16]{}; blk[0] = uint8_t(t);
        for (int i = 0; i < PER; ++i) {
            WirePacket p{};
            ls.with([&](Session& s) { s.send_block(blk, 1, p); return 0; });
            got[t].push_back(p);
        }
    });
    for (auto& x : th) x.join();
    std::vector<uint64_t> seqs;
    std::vector<WirePacket> all;
    for (auto& v : got) for (auto& p : v) { seqs.push_back(p.seq_id); all.push_back(p); }
    std::sort(seqs.begin(), seqs.end());
    bool contiguous = true; for (size_t i = 0; i < seqs.size(); ++i) if (seqs[i] != i) { contiguous = false; break; }
    AMN_CHECK(contiguous && seqs.size() == size_t(T * PER), "%d concurrent senders produced %zu unique contiguous seq ids", T, seqs.size());
    std::sort(all.begin(), all.end(), [](const WirePacket& a, const WirePacket& b) { return a.seq_id < b.seq_id; });
    int ok = 0; uint8_t o[16];
    for (auto& p : all) if (peer.receive_block(p, o)) ++ok;
    AMN_CHECK(ok == T * PER, "all %d packets authenticate and decrypt at the peer", ok);
}

int main() {
    std::printf("=== AMN-256 SELF-TEST (sizeof Codec=%zu B, Session=%zu B, WirePacket=%zu B) ===\n", sizeof(Codec), sizeof(Session), sizeof(WirePacket));
    test_primitives();
    test_codec_and_erasure();
    test_header_sealing();
    test_forward_secrecy();
    test_handshake();
    test_doubt_loop();
    test_amplification();
    test_voice();
    test_messages();
    test_threads();
    return finish("amn256_selftest");
}
