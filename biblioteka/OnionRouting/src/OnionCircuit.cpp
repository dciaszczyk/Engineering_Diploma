#include "OnionCircuit.h"
#include "OnionRandom.h"

namespace onion {
namespace {

void putBe64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

bool isZero(const uint8_t* a, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= a[i];
    return acc == 0;
}

// XOR strumienia klucza dla komórki o numerze d.count (w miejscu). Nie zmienia d.count.
// Blok licznika = 0(8) | (numer komórki * 32)(8): klucz jest unikalny na sesję i kierunek, więc nonce nie jest
// potrzebny, a każda komórka ma własne 32 bloki.
bool ctrCell(DirState& d, uint8_t* buf) {
    uint8_t ctr[16], stream[16];
    size_t  nc = 0;
    memset(ctr, 0, 8);
    putBe64(ctr + 8, d.count * CELL_KEYSTREAM_BLOCKS);
    int r = mbedtls_aes_crypt_ctr(&d.aes, CELL_PAYLOAD_SIZE, &nc, ctr, stream, buf, buf);
    zeroize(stream, sizeof(stream));
    return r == 0;
}

// digest = HMAC(klucz kierunku, numer komórki | treść z wyzerowanym nagłówkiem)[0..8)
bool cellDigest(const DirState& d, const uint8_t* payload, uint8_t* out8) {
    uint8_t buf[8 + RELAY_HEADER_SIZE + TERMINAL_SIZE];
    putBe64(buf, d.count);
    memset(buf + 8, 0, RELAY_HEADER_SIZE);
    memcpy(buf + 8 + RELAY_HEADER_SIZE, payload + RELAY_HEADER_SIZE, TERMINAL_SIZE);
    uint8_t full[32];
    bool good = hmacSha256(d.mac, sizeof(d.mac), buf, sizeof(buf), full);
    if (good) memcpy(out8, full, DIGEST_SIZE);
    zeroize(buf, sizeof(buf));
    return good;
}

// Ustawia treść komórki: zera (recognized) | (digest zostanie wpisany) | dane | LOSOWE dopełnienie.
bool layOut(const uint8_t* body, size_t len, uint8_t* payload) {
    memset(payload, 0, RELAY_HEADER_SIZE);
    if (len) memcpy(payload + RELAY_HEADER_SIZE, body, len);
    return randomPadding(payload + RELAY_HEADER_SIZE + len, TERMINAL_SIZE - len);
}

// Sprawdza, czy komórka jest "do mnie": recognized = 0 i zgodny digest.
// 1 = tak, 0 = nie (recognized != 0), -1 = recognized = 0, ale digest zły (lub błąd).
int recognize(const DirState& d, const uint8_t* payload) {
    if (!isZero(payload, RECOGNIZED_SIZE)) return 0;
    uint8_t dg[DIGEST_SIZE];
    if (!cellDigest(d, payload, dg)) return -1;
    return equalConstantTime(dg, payload + RECOGNIZED_SIZE, DIGEST_SIZE) ? 1 : -1;
}

void initDir(DirState& d, const uint8_t* key, const uint8_t* mac) {
    mbedtls_aes_setkey_enc(&d.aes, key, 256);
    memcpy(d.mac, mac, 32);
    d.count = 0;
}

}  // namespace

// ---- HopState --------------------------------------------------------------

HopState::HopState() : limit(MAX_CELLS_PER_DIR), ready(false) {
    memset(&fwd, 0, sizeof(fwd));
    memset(&bwd, 0, sizeof(bwd));
    mbedtls_aes_init(&fwd.aes);
    mbedtls_aes_init(&bwd.aes);
}

HopState::~HopState() {
    mbedtls_aes_free(&fwd.aes);
    mbedtls_aes_free(&bwd.aes);
    zeroize(&fwd, sizeof(fwd));
    zeroize(&bwd, sizeof(bwd));
}

void HopState::wipe() {
    mbedtls_aes_free(&fwd.aes);
    mbedtls_aes_free(&bwd.aes);
    zeroize(&fwd, sizeof(fwd));
    zeroize(&bwd, sizeof(bwd));
    mbedtls_aes_init(&fwd.aes);
    mbedtls_aes_init(&bwd.aes);
    limit = MAX_CELLS_PER_DIR;
    ready = false;
}

bool HopState::init(const HopKeys& k, uint64_t cellLimit) {
    wipe();
    if (cellLimit == 0 || cellLimit > MAX_CELLS_PER_DIR) cellLimit = MAX_CELLS_PER_DIR;
    initDir(fwd, k.fwdKey, k.fwdMac);
    initDir(bwd, k.bwdKey, k.bwdMac);
    limit = cellLimit;
    ready = true;
    return true;
}

// ---- ClientCircuit ---------------------------------------------------------

bool ClientCircuit::addHop(HopKeys* keys, uint64_t cellLimit) {
    if (!keys || n_ >= MAX_HOPS) return false;
    bool good = hops_[n_].init(*keys, cellLimit);
    zeroize(keys, sizeof(HopKeys));
    if (good) n_++;
    return good;
}

void ClientCircuit::wipe() {
    for (uint8_t i = 0; i < MAX_HOPS; i++) hops_[i].wipe();
    n_ = 0;
}

Err ClientCircuit::seal(uint8_t dest, const uint8_t* body, size_t len, uint8_t* payload) {
    if (dest >= n_) return Err::BadState;
    if (!payload || len > TERMINAL_SIZE || (len && !body)) return Err::BadArg;
    for (uint8_t i = 0; i <= dest; i++)
        if (hops_[i].fwd.count >= hops_[i].limit) return Err::Limit;   // przed jakąkolwiek zmianą stanu

    if (!layOut(body, len, payload)) return Err::Rng;
    if (!cellDigest(hops_[dest].fwd, payload, payload + RECOGNIZED_SIZE)) return Err::Crypto;
    for (int i = dest; i >= 0; i--)                                    // najpierw hop docelowy, entry na końcu
        if (!ctrCell(hops_[i].fwd, payload)) return Err::Crypto;
    for (uint8_t i = 0; i <= dest; i++) hops_[i].fwd.count++;
    return Err::Ok;
}

Err ClientCircuit::open(uint8_t* payload, uint8_t* originHop) {
    if (n_ == 0) return Err::BadState;
    if (!payload || !originHop) return Err::BadArg;

    for (uint8_t i = 0; i < n_; i++) {
        DirState& d = hops_[i].bwd;
        if (d.count >= hops_[i].limit) return Err::Limit;
        if (!ctrCell(d, payload)) return Err::Crypto;

        int rec = recognize(d, payload);
        if (rec < 0) return Err::Auth;
        if (rec == 1) {
            for (uint8_t j = 0; j <= i; j++) hops_[j].bwd.count++;     // komórka przeszła hopy 0..i
            *originHop = i;
            return Err::Ok;
        }
    }
    return Err::NotRecognized;
}

// ---- RelayHop --------------------------------------------------------------

bool RelayHop::init(HopKeys* keys, uint64_t cellLimit) {
    if (!keys) return false;
    bool good = st_.init(*keys, cellLimit);
    zeroize(keys, sizeof(HopKeys));
    return good;
}

Err RelayHop::fromClient(uint8_t* payload, bool* forMe) {
    if (!st_.ready) return Err::BadState;
    if (!payload || !forMe) return Err::BadArg;
    DirState& d = st_.fwd;
    if (d.count >= st_.limit) return Err::Limit;

    *forMe = false;
    if (!ctrCell(d, payload)) return Err::Crypto;
    int rec = recognize(d, payload);
    if (rec < 0) return Err::Auth;
    *forMe = (rec == 1);
    d.count++;
    return Err::Ok;
}

Err RelayHop::towardClient(uint8_t* payload) {
    if (!st_.ready) return Err::BadState;
    if (!payload) return Err::BadArg;
    DirState& d = st_.bwd;
    if (d.count >= st_.limit) return Err::Limit;
    if (!ctrCell(d, payload)) return Err::Crypto;
    d.count++;
    return Err::Ok;
}

Err RelayHop::originate(const uint8_t* body, size_t len, uint8_t* payload) {
    if (!st_.ready) return Err::BadState;
    if (!payload || len > TERMINAL_SIZE || (len && !body)) return Err::BadArg;
    DirState& d = st_.bwd;
    if (d.count >= st_.limit) return Err::Limit;

    if (!layOut(body, len, payload)) return Err::Rng;
    if (!cellDigest(d, payload, payload + RECOGNIZED_SIZE)) return Err::Crypto;
    if (!ctrCell(d, payload)) return Err::Crypto;
    d.count++;
    return Err::Ok;
}

}  // namespace onion
