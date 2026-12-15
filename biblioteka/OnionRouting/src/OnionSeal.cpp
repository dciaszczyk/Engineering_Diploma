#include "OnionSeal.h"

#include <mbedtls/md.h>

namespace onion {
namespace {

const char LBL_E2E[]     = "onion-e2e";
const char INFO_KEYS[]   = "onion-e2e-keys";
const char LBL_CONFIRM[] = "onion-e2e-confirm";

// okm (160 B): klucz c2s | mac c2s | klucz s2c | mac s2c | klucz potwierdzenia
constexpr size_t OKM_SIZE = 5 * 32;

void putBe64(uint8_t* p, uint64_t v) {
    for (int i = 7; i >= 0; i--) { p[i] = (uint8_t)v; v >>= 8; }
}

// tag = HMAC(mac, poprzedni tag (łańcuch) | długość | szyfrogram)
bool tagOf(const E2eStream& s, const uint8_t* ct, size_t len, uint8_t* full) {
    uint8_t lenBe[8];
    putBe64(lenBe, len);
    mbedtls_md_context_t md;
    mbedtls_md_init(&md);
    int r = mbedtls_md_setup(&md, mbedtls_md_info_from_type(MBEDTLS_MD_SHA256), 1);
    if (!r) r = mbedtls_md_hmac_starts(&md, s.mac, sizeof(s.mac));
    if (!r) r = mbedtls_md_hmac_update(&md, s.chain, sizeof(s.chain));
    if (!r) r = mbedtls_md_hmac_update(&md, lenBe, sizeof(lenBe));
    if (!r && len) r = mbedtls_md_hmac_update(&md, ct, len);
    if (!r) r = mbedtls_md_hmac_finish(&md, full);
    mbedtls_md_free(&md);
    return r == 0;
}

// out = szyfrogram(len) | tag(8)
Err sealMsg(E2eStream& s, uint64_t limit, const uint8_t* plain, size_t len, uint8_t* out) {
    if (s.msgs >= limit) return Err::Limit;
    if (len && mbedtls_aes_crypt_ctr(&s.aes, len, &s.nc, s.ctr, s.stream, plain, out) != 0) return Err::Crypto;
    uint8_t full[32];
    if (!tagOf(s, out, len, full)) return Err::Crypto;
    memcpy(out + len, full, E2E_TAG_SIZE);
    memcpy(s.chain, full, sizeof(full));
    s.msgs++;
    return Err::Ok;
}

// in = szyfrogram | tag(8). Weryfikacja przed odszyfrowaniem; przy błędzie out = zera.
Err openMsg(E2eStream& s, uint64_t limit, const uint8_t* in, size_t len, uint8_t* out) {
    if (len < E2E_TAG_SIZE) return Err::BadArg;
    if (s.msgs >= limit) return Err::Limit;
    size_t ctLen = len - E2E_TAG_SIZE;

    uint8_t full[32];
    if (!tagOf(s, in, ctLen, full)) return Err::Crypto;
    if (!equalConstantTime(full, in + ctLen, E2E_TAG_SIZE)) {
        if (ctLen) memset(out, 0, ctLen);
        return Err::Auth;
    }
    if (ctLen && mbedtls_aes_crypt_ctr(&s.aes, ctLen, &s.nc, s.ctr, s.stream, in, out) != 0) return Err::Crypto;
    memcpy(s.chain, full, sizeof(full));
    s.msgs++;
    return Err::Ok;
}

// h = SHA256("onion-e2e" | wersja | suite | id klucza | E | D | R')
bool transcript(const uint8_t* keyId, const uint8_t* E, const uint8_t* D, const uint8_t* R, uint8_t* h) {
    constexpr size_t L = sizeof(LBL_E2E) - 1;
    uint8_t buf[L + 2 + E2E_KEY_ID_SIZE + 3 * PUB_SIZE];
    size_t o = 0;
    memcpy(buf, LBL_E2E, L);                o += L;
    buf[o++] = PROTO_VERSION;
    buf[o++] = E2E_SUITE;
    memcpy(buf + o, keyId, E2E_KEY_ID_SIZE); o += E2E_KEY_ID_SIZE;
    memcpy(buf + o, E, PUB_SIZE);           o += PUB_SIZE;
    memcpy(buf + o, D, PUB_SIZE);           o += PUB_SIZE;
    memcpy(buf + o, R, PUB_SIZE);           o += PUB_SIZE;
    return sha256(buf, o, h);
}

// okm = HKDF(salt = h, ikm = es | ee)
bool keySchedule(const uint8_t* h, const uint8_t* es, const uint8_t* ee, uint8_t* okm) {
    uint8_t ikm[64];
    memcpy(ikm, es, 32);
    memcpy(ikm + 32, ee, 32);
    bool good = hkdf(h, 32, ikm, sizeof(ikm), (const uint8_t*)INFO_KEYS, sizeof(INFO_KEYS) - 1, okm, OKM_SIZE);
    zeroize(ikm, sizeof(ikm));
    return good;
}

// potwierdzenie = HMAC(klucz potwierdzenia, "onion-e2e-confirm" | h)[0..16)
bool confirmTag(const uint8_t* confirmKey, const uint8_t* h, uint8_t* out16) {
    constexpr size_t L = sizeof(LBL_CONFIRM) - 1;
    uint8_t msg[L + 32], full[32];
    memcpy(msg, LBL_CONFIRM, L);
    memcpy(msg + L, h, 32);
    if (!hmacSha256(confirmKey, 32, msg, sizeof(msg), full)) return false;
    memcpy(out16, full, E2E_CONFIRM_SIZE);
    return true;
}

}  // namespace

bool e2eKeyId(const uint8_t* servicePub, uint8_t* out8) {
    uint8_t full[32];
    if (!sha256(servicePub, PUB_SIZE, full)) return false;
    memcpy(out8, full, E2E_KEY_ID_SIZE);
    return true;
}

// ---- E2eStream -------------------------------------------------------------

E2eStream::E2eStream() : nc(0), msgs(0) {
    memset(ctr, 0, sizeof(ctr)); memset(stream, 0, sizeof(stream));
    memset(mac, 0, sizeof(mac)); memset(chain, 0, sizeof(chain));
    mbedtls_aes_init(&aes);
}

E2eStream::~E2eStream() {
    mbedtls_aes_free(&aes);
    zeroize(ctr, sizeof(ctr)); zeroize(stream, sizeof(stream));
    zeroize(mac, sizeof(mac)); zeroize(chain, sizeof(chain));
}

void E2eStream::wipe() {
    mbedtls_aes_free(&aes);
    zeroize(ctr, sizeof(ctr)); zeroize(stream, sizeof(stream));
    zeroize(mac, sizeof(mac)); zeroize(chain, sizeof(chain));
    nc = 0; msgs = 0;
    mbedtls_aes_init(&aes);
}

bool E2eStream::init(const uint8_t* key, const uint8_t* macKey) {
    wipe();
    if (mbedtls_aes_setkey_enc(&aes, key, 256) != 0) return false;
    memcpy(mac, macKey, 32);                                  // blok licznika zaczyna od zer (klucz jest unikalny na sesję i kierunek)
    return true;
}

// ---- E2eSession ------------------------------------------------------------

E2eSession::E2eSession() : state_(State::Idle), limit_(MAX_E2E_MESSAGES) {
    memset(ePriv_, 0, 32); memset(ePub_, 0, 32); memset(es_, 0, 32); memset(svcPub_, 0, 32);
    memset(keyId_, 0, sizeof(keyId_));
}

E2eSession::~E2eSession() { wipe(); }

void E2eSession::wipe() {
    zeroize(ePriv_, 32); zeroize(ePub_, 32); zeroize(es_, 32); zeroize(svcPub_, 32);
    zeroize(keyId_, sizeof(keyId_));
    tx_.wipe();
    rx_.wipe();
    state_ = State::Idle;
    limit_ = MAX_E2E_MESSAGES;
}

void E2eSession::setLimit(uint64_t n) { limit_ = (n == 0 || n > MAX_E2E_MESSAGES) ? MAX_E2E_MESSAGES : n; }

Err E2eSession::fail(Err e) {
    uint64_t keep = limit_;
    wipe();
    limit_ = keep;
    state_ = State::Broken;
    return e;
}

// Z h, es i ee wyprowadza klucze obu kierunków (tx_/rx_ zależnie od roli) i potwierdzenie.
bool E2eSession::derive(const uint8_t* h, const uint8_t* es, const uint8_t* ee, uint8_t* confirmOut16, bool client) {
    uint8_t okm[OKM_SIZE];
    if (!keySchedule(h, es, ee, okm)) return false;
    E2eStream& c2s = client ? tx_ : rx_;
    E2eStream& s2c = client ? rx_ : tx_;
    bool good = c2s.init(okm, okm + 32) && s2c.init(okm + 64, okm + 96) && confirmTag(okm + 128, h, confirmOut16);
    zeroize(okm, sizeof(okm));
    return good;
}

Err E2eSession::beginClient(const uint8_t* servicePub) {
    if (!servicePub) return Err::BadArg;
    uint64_t keep = limit_;
    wipe();
    limit_ = keep;                                            // setLimit() sprzed begin zostaje
    memcpy(svcPub_, servicePub, 32);
    if (!e2eKeyId(servicePub, keyId_)) return fail(Err::Crypto);
    if (!generateKeypair(ePriv_, ePub_)) return fail(Err::Rng);
    if (!dh(ePriv_, servicePub, es_)) return fail(Err::Crypto);
    state_ = State::ClientBegun;
    return Err::Ok;
}

Err E2eSession::makeHello(uint8_t* out) {
    if (!out) return Err::BadArg;
    if (state_ != State::ClientBegun) return Err::BadState;
    out[0] = PROTO_VERSION;
    out[1] = E2E_SUITE;
    memcpy(out + 2, keyId_, E2E_KEY_ID_SIZE);
    memcpy(out + 2 + E2E_KEY_ID_SIZE, ePub_, PUB_SIZE);
    state_ = State::ClientAwait;
    return Err::Ok;
}

Err E2eSession::finish(const uint8_t* reply, size_t len) {
    if (state_ != State::ClientAwait) return Err::BadState;
    if (!reply || len != E2E_REPLY_SIZE) return Err::BadArg;

    uint8_t ee[32], h[32], conf[E2E_CONFIRM_SIZE];
    bool good = dh(ePriv_, reply, ee) &&                      // R' = pierwsze 32 B odpowiedzi
                transcript(keyId_, ePub_, svcPub_, reply, h) &&
                derive(h, es_, ee, conf, true);
    zeroize(ee, sizeof(ee));
    if (!good) return fail(Err::Crypto);
    if (!equalConstantTime(conf, reply + PUB_SIZE, E2E_CONFIRM_SIZE)) return fail(Err::Auth);

    zeroize(ePriv_, 32); zeroize(es_, 32);
    state_ = State::Open;
    return Err::Ok;
}

Err E2eSession::acceptHello(const uint8_t* servicePriv, const uint8_t* servicePub,
                            const uint8_t* hello, size_t len, uint8_t* reply) {
    if (!servicePriv || !servicePub || !hello || !reply || len != E2E_HELLO_SIZE) return Err::BadArg;
    uint8_t myId[E2E_KEY_ID_SIZE];
    if (!e2eKeyId(servicePub, myId)) return Err::Crypto;
    if (hello[0] != PROTO_VERSION || hello[1] != E2E_SUITE || !equalConstantTime(hello + 2, myId, E2E_KEY_ID_SIZE))
        return Err::BadArg;                                   // niezgodne oczekiwania: nic nie liczymy, sesja nietknięta

    uint64_t keep = limit_;
    wipe();
    limit_ = keep;
    const uint8_t* E = hello + 2 + E2E_KEY_ID_SIZE;
    uint8_t es[32], rPriv[32], rPub[32], ee[32], h[32], conf[E2E_CONFIRM_SIZE];
    bool good = dh(servicePriv, E, es) &&
                generateKeypair(rPriv, rPub) &&
                dh(rPriv, E, ee) &&
                transcript(hello + 2, E, servicePub, rPub, h) &&
                derive(h, es, ee, conf, false);
    zeroize(es, 32); zeroize(rPriv, 32); zeroize(ee, 32);
    if (!good) return fail(Err::Crypto);

    memcpy(reply, rPub, PUB_SIZE);
    memcpy(reply + PUB_SIZE, conf, E2E_CONFIRM_SIZE);
    state_ = State::Open;
    return Err::Ok;
}

Err E2eSession::seal(const uint8_t* plain, size_t len, uint8_t* out, size_t* outLen) {
    if (!out || (len && !plain)) return Err::BadArg;
    if (state_ != State::Open) return Err::BadState;
    Err e = sealMsg(tx_, limit_, plain, len, out);
    if (e != Err::Ok) return (e == Err::Limit) ? e : fail(e);
    if (outLen) *outLen = len + E2E_OVERHEAD;
    return Err::Ok;
}

Err E2eSession::open(const uint8_t* in, size_t len, uint8_t* out, size_t* plainLen) {
    if (!in) return Err::BadArg;
    if (state_ != State::Open) return Err::BadState;
    if (len < E2E_OVERHEAD) return Err::BadArg;
    if (len > E2E_OVERHEAD && !out) return Err::BadArg;
    Err e = openMsg(rx_, limit_, in, len, out);
    if (e != Err::Ok) return (e == Err::Limit) ? e : fail(e);
    if (plainLen) *plainLen = len - E2E_OVERHEAD;
    return Err::Ok;
}

}  // namespace onion
