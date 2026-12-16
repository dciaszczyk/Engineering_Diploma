#include "OnionCrypto.h"
#include "OnionRandom.h"

#include <mbedtls/ecp.h>
#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>

namespace onion {
namespace {

constexpr int ERR_ENTROPY = -0x003C;   // MBEDTLS_ERR_ENTROPY_SOURCE_FAILED

// Losowość dla kluczy: bezpośrednio z TRNG (onion::randomBytes).
int hwRng(void*, unsigned char* buf, size_t len) {
    return randomBytes(buf, len) ? 0 : ERR_ENTROPY;
}

// Loguje błąd mbedTLS i zamienia kod na bool.
bool mbedOk(const char* what, int ret) {
    if (ret != 0) ONION_LOG("%s failed: -0x%04X", what, (unsigned)-ret);
    return ret == 0;
}

bool isZero(const uint8_t* a, size_t n) {
    uint8_t acc = 0;
    for (size_t i = 0; i < n; i++) acc |= a[i];
    return acc == 0;
}

const mbedtls_md_info_t* sha256Info() {
    return mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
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

void zeroize(void* p, size_t n) { mbedtls_platform_zeroize(p, n); }

bool generateKeypair(uint8_t* priv, uint8_t* pub) {
    mbedtls_ecp_keypair kp;
    mbedtls_ecp_keypair_init(&kp);

    size_t olen = 0;
    int ret = mbedtls_ecp_gen_key(MBEDTLS_ECP_DP_CURVE25519, &kp, hwRng, nullptr);
    if (!ret) ret = mbedtls_ecp_write_key_ext(&kp, &olen, priv, 32);
    if (!ret && olen != 32) ret = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    if (!ret) ret = mbedtls_ecp_write_public_key(&kp, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, pub, PUB_SIZE);
    if (!ret && olen != PUB_SIZE) ret = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;

    mbedtls_ecp_keypair_free(&kp);
    return mbedOk("x25519 keygen", ret);
}

bool dh(const uint8_t* priv, const uint8_t* peerPub, uint8_t* out) {
    mbedtls_ecp_group grp;
    mbedtls_ecp_point peer, result;
    mbedtls_mpi       d;
    mbedtls_ecp_group_init(&grp);
    mbedtls_ecp_point_init(&peer);
    mbedtls_ecp_point_init(&result);
    mbedtls_mpi_init(&d);

    uint8_t sk[32];                       // przycięcie klucza (RFC 7748 5): klucz z NVS też zadziała
    memcpy(sk, priv, 32);
    sk[0] &= 248; sk[31] &= 127; sk[31] |= 64;

    size_t olen = 0;
    int ret = mbedtls_ecp_group_load(&grp, MBEDTLS_ECP_DP_CURVE25519);
    if (!ret) ret = mbedtls_mpi_read_binary_le(&d, sk, 32);
    if (!ret) ret = mbedtls_ecp_point_read_binary(&grp, &peer, peerPub, 32);
    if (!ret) ret = mbedtls_ecp_mul(&grp, &result, &d, &peer, blindingRng, nullptr);   // rng = blinding
    if (!ret) ret = mbedtls_ecp_point_write_binary(&grp, &result, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, out, 32);
    if (!ret && olen != 32) ret = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;
    if (!ret && isZero(out, 32)) ret = MBEDTLS_ERR_ECP_BAD_INPUT_DATA;           // punkt niskiego rzędu

    zeroize(sk, sizeof(sk));
    mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&peer);
    mbedtls_ecp_point_free(&result);
    mbedtls_ecp_group_free(&grp);
    if (ret) zeroize(out, 32);
    return mbedOk("x25519 dh", ret);
}

bool hkdf(const uint8_t* salt, size_t saltLen, const uint8_t* ikm, size_t ikmLen,
          const uint8_t* info, size_t infoLen, uint8_t* out, size_t outLen) {
    return mbedOk("hkdf", mbedtls_hkdf(sha256Info(), salt, saltLen, ikm, ikmLen, info, infoLen, out, outLen));
}

bool sha256(const uint8_t* data, size_t len, uint8_t* out) {
    return mbedOk("sha256", mbedtls_md(sha256Info(), data, len, out));
}

bool hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t* out) {
    return mbedOk("hmac", mbedtls_md_hmac(sha256Info(), key, keyLen, data, len, out));
}

bool equalConstantTime(const uint8_t* a, const uint8_t* b, size_t n) {
    uint8_t diff = 0;
    for (size_t i = 0; i < n; i++) diff |= a[i] ^ b[i];
    return diff == 0;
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
