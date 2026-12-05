// Two "phones" talking directly over UDP (loopback) with the production Session API:
// authenticated handshake -> chat both ways under 50% branch loss -> forged datagrams -> 20 ms voice
// with whole-frame loss.  No server, no relay, no external files.
// Falls back to an in-memory link if the sandbox forbids sockets.
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#include <deque>
#include <string>
#include "amn256_testkit.hpp"

using namespace amn256;
using namespace amn256_test;

struct Link {
    int s[2] = {-1, -1};
    sockaddr_in addr[2]{};
    std::deque<std::vector<uint8_t>> mem[2];
    bool use_udp = false;

    Link() {
        for (int i = 0; i < 2; ++i) {
            s[i] = socket(AF_INET, SOCK_DGRAM, 0);
            if (s[i] < 0) return;
            addr[i].sin_family = AF_INET; addr[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK); addr[i].sin_port = 0;
            if (bind(s[i], reinterpret_cast<sockaddr*>(&addr[i]), sizeof(addr[i])) != 0) return;
            socklen_t al = sizeof(addr[i]);
            getsockname(s[i], reinterpret_cast<sockaddr*>(&addr[i]), &al);
            fcntl(s[i], F_SETFL, O_NONBLOCK);
        }
        use_udp = true;
    }
    ~Link() { for (int i = 0; i < 2; ++i) if (s[i] >= 0) close(s[i]); }
    void send(int from, const void* d, size_t n) {   // from = 0 (A) / 1 (B): delivered to the other side
        int to = 1 - from;
        if (use_udp) sendto(s[from], d, n, 0, reinterpret_cast<sockaddr*>(&addr[to]), sizeof(addr[to]));
        else mem[to].emplace_back(static_cast<const uint8_t*>(d), static_cast<const uint8_t*>(d) + n);
    }
    bool recv(int me, std::vector<uint8_t>& out) {
        if (use_udp) {
            uint8_t buf[2048];
            for (int spin = 0; spin < 2000; ++spin) {   // loopback delivery is near-instant
                ssize_t r = ::recv(s[me], buf, sizeof(buf), 0);
                if (r >= 0) { out.assign(buf, buf + r); return true; }
                usleep(50);
            }
            return false;
        }
        if (mem[me].empty()) return false;
        out = std::move(mem[me].front()); mem[me].pop_front(); return true;
    }
};

int main() {
    Rng rng(4242);
    Link net;
    std::printf("=== AMN-256 DIRECT P2P TEST (transport: %s) ===\n", net.use_udp ? "UDP loopback" : "in-memory fallback");

    // ---- handshake over the wire ----
    uint8_t master[32]; const char* pass = "p2p direct passphrase 2026";
    derive_master(reinterpret_cast<const uint8_t*>(pass), std::strlen(pass), master, 20000);
    Session ph[2];
    uint8_t n[16];
    rng.fill(n, 16); ph[0].begin(master, 0, n);
    rng.fill(n, 16); ph[1].begin(master, 1, n);
    uint8_t hello[HELLO_SIZE];
    ph[0].make_hello(hello); net.send(0, hello, HELLO_SIZE);
    int datagrams = 0;
    for (int it = 0; it < 20 && !(ph[0].ready && ph[1].ready); ++it) {
        for (int me = 0; me < 2; ++me) {
            std::vector<uint8_t> d;
            while (net.recv(me, d)) {
                ++datagrams;
                if (d.size() != HELLO_SIZE) continue;
                rng.fill(n, 16);
                int r = ph[me].on_hello(d.data(), n);
                if (r & HS_REPLY) { ph[me].make_hello(hello); net.send(me, hello, HELLO_SIZE); }
            }
        }
    }
    AMN_CHECK(ph[0].ready && ph[1].ready, "authenticated handshake over the wire (%d datagrams of %zu B)", datagrams, HELLO_SIZE);

    // ---- chat both ways, 50% branch loss on every packet ----
    auto chat = [&](int from, const std::string& text) {
        uint8_t wire[16 * 72], dec[256];
        size_t k = ph[from].encode_message(reinterpret_cast<const uint8_t*>(text.data()), text.size(), 1, wire, sizeof(wire), true);
        net.send(from, wire, k);
        std::vector<uint8_t> d;
        if (!net.recv(1 - from, d)) return false;
        int r = ph[1 - from].decode_message(d.data(), d.size(), dec, sizeof(dec));
        return r == int(text.size()) && !std::memcmp(dec, text.data(), text.size());
    };
    int ok = 0, total = 0;
    for (int i = 0; i < 20; ++i) {
        ok += chat(0, "A->B #" + std::to_string(i) + " Salut depuis Casablanca, \xd9\x85\xd8\xb1\xd8\xad\xd8\xa8\xd8\xa7 !"); ++total;
        ok += chat(1, "B->A #" + std::to_string(i) + " Bien recu, tout est chiffre."); ++total;
    }
    AMN_CHECK(ok == total, "bidirectional UTF-8 chat under 50%% branch loss: %d/%d exact", ok, total);

    // ---- forged datagrams from a third party ----
    int accepted = 0, forged = 0;
    for (int i = 0; i < 2000; ++i) {
        WirePacket f{};
        f.session_tag = ph[0].tx.session_tag; f.dir = ph[0].tx.dir; f.pkt_type = 1;
        f.seq_id = 10 + (i % 500); f.epoch_id = 0; f.seal0 = rng(); f.seal1 = rng();
        for (auto& b : f.branch) b = rng();
        uint8_t o[16]; ++forged;
        if (ph[1].receive_block(f, o)) ++accepted;
    }
    AMN_CHECK(accepted == 0, "forged datagrams accepted: %d/%d", accepted, forged);
    AMN_CHECK(ph[1].rx.under_attack, "receiver's Doubt Loop is escalated after the flood (doubt_blocks=%llu)", (unsigned long long)ph[1].rx.doubt_blocks);
    AMN_CHECK(chat(0, "message after the attack"), "legitimate traffic still decodes after the flood");

    // ---- 20 ms voice, whole-frame loss ----
    const int FRAMES = 500;
    auto pcm = synth_speech(FRAMES * 0.02, 8000, 5);
    ImaAdpcmState er, dr; std::vector<int16_t> ref(pcm.size());
    for (int f = 0; f < FRAMES; ++f) { uint8_t a[80]; er.encode_frame160(&pcm[f * 160], a); dr.decode_frame160(a, &ref[f * 160]); }
    std::vector<std::vector<WirePacket>> frames;
    for (int f = 0; f < FRAMES; ++f) { std::vector<WirePacket> w(VOICE_BLOCKS); ph[0].encode_voice_20ms(&pcm[f * 160], w.data()); frames.push_back(w); }
    int delivered = 0, exact = 0, dropped = 0;
    for (int f = 0; f < FRAMES; ++f) {
        if (rng() % 100 < 25) { ++dropped; continue; }
        net.send(0, frames[f].data(), VOICE_WIRE_BYTES);
        std::vector<uint8_t> d;
        if (!net.recv(1, d) || d.size() != VOICE_WIRE_BYTES) continue;
        WirePacket w[VOICE_BLOCKS]; std::memcpy(w, d.data(), VOICE_WIRE_BYTES);
        int16_t out[160]; uint16_t ctr = 0;
        if (ph[1].decode_voice_20ms(w, out, &ctr)) { ++delivered; if (ctr == f && !std::memcmp(out, &ref[f * 160], 320)) ++exact; }
    }
    AMN_CHECK(delivered == FRAMES - dropped && exact == delivered, "voice: %d frames delivered, %d bit-exact vs lossless decode (%d lost in transit)", delivered, exact, dropped);
    return finish("test_p2p_2phones_direct");
}
