// Pure C ABI bridge for AMN-256 (usable from C, Rust FFI, Swift, Python ctypes, or custom JNI).
// All Session entry points are thread-safe via amn256::LockedSession.
#include <cstddef>
#include <cstdint>
#include <cstring>
#include "amn256_sdk.hpp"

extern "C" {

int amn256_derive_master(const uint8_t* passphrase, size_t len, uint8_t out_master32[32]) {
    if (!passphrase || len == 0 || !out_master32) return -1;
    amn256::derive_master(passphrase, len, out_master32);
    return 0;
}

void* amn256_session_create(const uint8_t master32[32], uint8_t role, const uint8_t nonce16[16]) {
    if (!master32 || !nonce16) return nullptr;
    auto* s = new amn256::LockedSession();
    s->with([&](amn256::Session& se) { se.begin(master32, role & 1, nonce16); return 0; });
    return s;
}

void amn256_session_destroy(void* handle) {
    delete static_cast<amn256::LockedSession*>(handle);
}

int amn256_session_make_hello(void* handle, uint8_t out56[56]) {
    if (!handle || !out56) return -1;
    static_cast<amn256::LockedSession*>(handle)->with([&](amn256::Session& s) {
        s.make_hello(out56);
        return 0;
    });
    return static_cast<int>(amn256::HELLO_SIZE);
}

int amn256_session_on_hello(void* handle, const uint8_t in56[56], const uint8_t fresh16[16]) {
    if (!handle || !in56 || !fresh16) return 0;
    return static_cast<amn256::LockedSession*>(handle)->with([&](amn256::Session& s) {
        return s.on_hello(in56, fresh16);
    });
}

int amn256_session_is_ready(void* handle) {
    if (!handle) return 0;
    return static_cast<amn256::LockedSession*>(handle)->with([](amn256::Session& s) {
        return s.ready ? 1 : 0;
    });
}

int amn256_session_encode_block(void* handle, const uint8_t in16[16], uint8_t pkt_type, uint8_t out72[72]) {
    if (!handle || !in16 || !out72) return -1;
    amn256::WirePacket pkt{};
    bool ok = static_cast<amn256::LockedSession*>(handle)->with([&](amn256::Session& s) {
        return s.send_block(in16, pkt_type, pkt);
    });
    if (!ok) return -1;
    std::memcpy(out72, &pkt, sizeof(pkt));
    return static_cast<int>(sizeof(pkt));
}

int amn256_session_decode_block(void* handle, const uint8_t in72[72], uint8_t out16[16]) {
    if (!handle || !in72 || !out16) return -1;
    amn256::WirePacket pkt{};
    std::memcpy(&pkt, in72, sizeof(pkt));
    bool ok = static_cast<amn256::LockedSession*>(handle)->with([&](amn256::Session& s) {
        return s.receive_block(pkt, out16);
    });
    return ok ? 16 : 0;
}

int amn256_session_encode_voice_20ms(void* handle, const int16_t pcm160[160], uint8_t out432[432]) {
    if (!handle || !pcm160 || !out432) return -1;
    amn256::WirePacket pk[amn256::VOICE_BLOCKS]{};
    bool ok = static_cast<amn256::LockedSession*>(handle)->with([&](amn256::Session& s) {
        return s.encode_voice_20ms(pcm160, pk);
    });
    if (!ok) return -1;
    std::memcpy(out432, pk, sizeof(pk));
    return static_cast<int>(sizeof(pk));
}

int amn256_session_decode_voice_20ms(void* handle, const uint8_t in432[432], int16_t pcm160[160]) {
    if (!handle || !in432 || !pcm160) return -1;
    amn256::WirePacket pk[amn256::VOICE_BLOCKS]{};
    std::memcpy(pk, in432, sizeof(pk));
    bool ok = static_cast<amn256::LockedSession*>(handle)->with([&](amn256::Session& s) {
        return s.decode_voice_20ms(pk, pcm160);
    });
    return ok ? 160 : 0;
}

}  // extern "C"
