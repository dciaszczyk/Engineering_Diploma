#include "OnionCrypto.h"
#include "OnionRandom.h"

#include <string.h>
#include <sodium.h>

namespace onion {
    namespace {

        // libsodium wymaga sodium_init() przed użyciem (wybór implementacji). Wywołanie jest tanie i idempotentne.
        bool sodiumReady() {
            static bool ready = false;
            if (!ready) ready = (sodium_init() >= 0);   // 0 = ok, 1 = już zainicjowane, -1 = błąd
            if (!ready) ONION_LOG("sodium_init failed");
            return ready;
        }

        const char LBL_TRANSCRIPT[] = "onion-hop-transcript";
        const char LBL_KEYS[]       = "onion-hop-keys";
        const char LBL_CONFIRM[]    = "onion-confirm";

        // okm (160 B): fwdKey | bwdKey | fwdMac | bwdMac | klucz potwierdzenia
        constexpr size_t OKM_SIZE = 4 * 32 + 32;

        // Wspólna część obu stron: transkrypt -> HKDF -> klucze + potwierdzenie.
        bool schedule(uint8_t version, const uint8_t* E, const uint8_t* R, const uint8_t* S,
                      const uint8_t* ikm /*64 B*/, HopKeys* k, uint8_t* confirm) {
            constexpr size_t L = sizeof(LBL_TRANSCRIPT) - 1;
            uint8_t tr[L + 1 + 3 * PUB_SIZE];
            memcpy(tr, LBL_TRANSCRIPT, L);
            tr[L] = version;
            memcpy(tr + L + 1, E, PUB_SIZE);
            memcpy(tr + L + 1 + PUB_SIZE, R, PUB_SIZE);
            memcpy(tr + L + 1 + 2 * PUB_SIZE, S, PUB_SIZE);

            uint8_t h[32], okm[OKM_SIZE];
            bool good = sha256(tr, sizeof(tr), h) &&
            hkdf(h, 32, ikm, 64, (const uint8_t*)LBL_KEYS, sizeof(LBL_KEYS) - 1, okm, OKM_SIZE);
            if (good) {
                memcpy(k->fwdKey, okm, 32);        memcpy(k->bwdKey, okm + 32, 32);
                memcpy(k->fwdMac, okm + 64, 32);   memcpy(k->bwdMac, okm + 96, 32);

                constexpr size_t C = sizeof(LBL_CONFIRM) - 1;
                uint8_t msg[C + 32];
                memcpy(msg, LBL_CONFIRM, C);
                memcpy(msg + C, h, 32);
                good = hmacSha256(okm + 128, 32, msg, sizeof(msg), confirm);
            }
            zeroize(okm, sizeof(okm));
            zeroize(tr, sizeof(tr));
            return good;
                      }

    }  // namespace

    // ---- Prymitywy -------------------------------------------------------------

    void zeroize(void* p, size_t n) { sodium_memzero(p, n); }

    bool generateKeypair(uint8_t* priv, uint8_t* pub) {
        if (!sodiumReady()) return false;

        // Losowość bezpośrednio z TRNG (onion::randomBytes), nie z randombytes_buf libsodium.
        // crypto_scalarmult_base sam przycina skalar (RFC 7748), więc surowe 32 B wystarczą.
        if (!randomBytes(priv, 32)) {
            ONION_LOG("x25519 keygen failed: no entropy");
            return false;
        }
        if (crypto_scalarmult_base(pub, priv) != 0) {
            ONION_LOG("x25519 keygen failed");
            zeroize(priv, 32);
            return false;
        }
        return true;
    }

    bool dh(const uint8_t* priv, const uint8_t* peerPub, uint8_t* out) {
        if (!sodiumReady()) return false;

        // crypto_scalarmult: przycina klucz prywatny (klucz z NVS też zadziała), ignoruje najstarszy bit
        // punktu i zwraca -1, gdy wynik jest zerowy (punkt o niskim rzędzie).
        if (crypto_scalarmult(out, priv, peerPub) != 0) {
            ONION_LOG("x25519 dh failed (low-order point)");
            zeroize(out, 32);
            return false;
        }
        return true;
    }

    bool sha256(const uint8_t* data, size_t len, uint8_t* out) {
        return crypto_hash_sha256(out, data, len) == 0;
    }

    bool hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t* out) {
        // API wieloetapowe przyjmuje klucz dowolnej długości (jednorazowe crypto_auth_hmacsha256 wymaga 32 B).
        crypto_auth_hmacsha256_state st;
        if (crypto_auth_hmacsha256_init(&st, key, keyLen) != 0) return false;
        crypto_auth_hmacsha256_update(&st, data, len);
        int r = crypto_auth_hmacsha256_final(&st, out);
        zeroize(&st, sizeof(st));
        return r == 0;
    }

    // HKDF-SHA256 (RFC 5869). libsodium w starszych wersjach nie ma HKDF, a ta implementacja daje
    // bitowo te same wyniki co mbedtls_hkdf, więc handshake pozostaje zgodny ze starymi węzłami.
    bool hkdf(const uint8_t* salt, size_t saltLen, const uint8_t* ikm, size_t ikmLen,
              const uint8_t* info, size_t infoLen, uint8_t* out, size_t outLen) {
        constexpr size_t HL = 32;
        if (outLen > 255 * HL) { ONION_LOG("hkdf failed: output too long"); return false; }

        // Extract: PRK = HMAC(salt, ikm); pusty salt = HashLen zer.
        uint8_t zeros[HL] = {0};
        if (!salt || saltLen == 0) { salt = zeros; saltLen = HL; }
        uint8_t prk[HL];
        if (!hmacSha256(salt, saltLen, ikm, ikmLen, prk)) return false;

        // Expand: T(i) = HMAC(PRK, T(i-1) || info || i)
        uint8_t t[HL];
        size_t tLen = 0, pos = 0;
        uint8_t counter = 1;
        bool good = true;
        while (good && pos < outLen) {
            crypto_auth_hmacsha256_state st;
            good = crypto_auth_hmacsha256_init(&st, prk, HL) == 0;
            if (good) {
                if (tLen)    crypto_auth_hmacsha256_update(&st, t, tLen);
                if (infoLen) crypto_auth_hmacsha256_update(&st, info, infoLen);
                crypto_auth_hmacsha256_update(&st, &counter, 1);
                good = crypto_auth_hmacsha256_final(&st, t) == 0;
            }
            zeroize(&st, sizeof(st));
            if (!good) break;
            tLen = HL;
            size_t n = (outLen - pos < HL) ? (outLen - pos) : HL;
            memcpy(out + pos, t, n);
            pos += n;
            counter++;
        }
        zeroize(prk, sizeof(prk));
        zeroize(t, sizeof(t));
        if (!good) zeroize(out, outLen);
        return good;
              }

              bool equalConstantTime(const uint8_t* a, const uint8_t* b, size_t n) {
                  return sodium_memcmp(a, b, n) == 0;
              }

              // ---- Handshake -------------------------------------------------------------

              Handshake::Handshake()  { memset(priv, 0, sizeof(priv)); memset(pub, 0, sizeof(pub)); }
              Handshake::~Handshake() { zeroize(priv, sizeof(priv)); }

              bool Handshake::finish(uint8_t version, const uint8_t* relayStaticPub, const uint8_t* relayPub,
                                     const uint8_t* confirm, HopKeys* keys) const {
                                         uint8_t ikm[64], expected[CONFIRM_SIZE];
                                         bool good = dh(priv, relayPub, ikm) && dh(priv, relayStaticPub, ikm + 32) &&
                                         schedule(version, pub, relayPub, relayStaticPub, ikm, keys, expected) &&
                                         equalConstantTime(expected, confirm, CONFIRM_SIZE);
                                         zeroize(ikm, sizeof(ikm));
                                         if (!good) zeroize(keys, sizeof(HopKeys));
                                         return good;
                                     }

                                     bool Handshake::respond(uint8_t version, const uint8_t* clientPub, const uint8_t* staticPriv,
                                                             const uint8_t* staticPub, uint8_t* outPub, uint8_t* outConfirm, HopKeys* keys) {
                                         if (version != PROTO_VERSION) return false;

                                         Handshake eph;                                       // efemeryczna para relaya (r, R)
                                         uint8_t ikm[64];
                                         bool good = eph.start() &&
                                         dh(eph.priv, clientPub, ikm) &&          // X25519(r, E)
                                         dh(staticPriv, clientPub, ikm + 32) &&   // X25519(s, E)
                                         schedule(version, clientPub, eph.pub, staticPub, ikm, keys, outConfirm);
                                         zeroize(ikm, sizeof(ikm));
                                         if (!good) { zeroize(keys, sizeof(HopKeys)); return false; }

                                         memcpy(outPub, eph.pub, PUB_SIZE);
                                         return true;
                                                             }

}  // namespace onion
