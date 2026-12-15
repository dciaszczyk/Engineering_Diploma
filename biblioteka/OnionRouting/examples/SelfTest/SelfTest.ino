// szkic przechodzący przez wszystkie funkcje biblioteki i sprawdzający ich działanie.
// Wynik na Serial: PASS/FAIL dla każdego testu i podsumowanie.
#include <RelayDirectory.h>
#include <helpers/network.h>
#include <helpers/conversion.h>
#include <RelayConnection.h>
#include <lwip/sockets.h>
#include <lwip/tcp.h>
#include <atomic>
#include <memory>
#include <Preferences.h>
#include <OnionNet.h>
#include <OnionCircuit.h>
#include <OnionSeal.h>
#include <OnionRandom.h>

#if CONFIG_FREERTOS_UNICORE || (portNUM_PROCESSORS == 1)
  const BaseType_t HB_CORE = 0;
#else
  const BaseType_t HB_CORE = 1;
#endif

const char* WIFI_SSID     = "iprivate-4";
const char* WIFI_PASSWORD = "Tciaszczyk1980";
const char*    DIRECTORY_HOST = "2a01:110f:53e1:7edf:e2a8:46e7:810c:1a79";
const uint16_t DIRECTORY_PORT = 8080;
static DirectoryServer DIRECTORY;                  // ustawiany w setup()

// Miniserwer testowy TCP: python3 tcp_test_server.py 9100  (na tym samym hoście co katalog)
const char*    TCP_TEST_HOST = "2a01:110f:53e1:7edf:e2a8:46e7:810c:1a79";
const uint16_t TCP_TEST_PORT = 9100;

const uint8_t KEY_A[32] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
                            17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32 };
const uint8_t KEY_UNKNOWN[32] = { 0xEE };
const uint8_t KEY_B[32] = { 0xB1 };
const uint8_t KEY_C[32] = { 0xC1 };

// Typ używany w sygnaturze funkcji: musi być przed pierwszą funkcją, bo preprocesor
// Arduino wstawia prototypy na początek pliku.
struct TcpSrvStats { int active = 0, graceful = 0, total = 0; };

// Typy używane w sygnaturach funkcji testowych: muszą stać PRZED pierwszą funkcją szkicu,
// bo preprocesor Arduino wstawia prototypy przed nią.
using onion::Err;
using onion::HopKeys;
using onion::Handshake;
using onion::ClientCircuit;
using onion::RelayHop;
using onion::E2eSession;

// Obwód testowy: klient + do 8 relayów w jednym obiekcie (na stercie, bo ~7 KB).
struct CtNet {
    ClientCircuit client;
    RelayHop      relay[onion::MAX_HOPS];
    uint8_t       n = 0;
};

struct CtSvc { uint8_t priv[32], pub[32]; };

// framework 
static int g_checks = 0, g_failed = 0;

#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    Serial.printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

#define RUN(test) do { int before = g_failed; Serial.printf("[%s]\n", #test); test(); \
    Serial.println(g_failed == before ? "  PASS" : "  ^^^ FAILED"); } while (0)

// testy offline 
void test_hex_roundtrip() {
    char hex[65];
    CHECK(convertBytesToHex(KEY_A, 32, hex, sizeof(hex)));
    CHECK(strcmp(hex, "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20") == 0);

    uint8_t back[32];
    CHECK(convertHexToBytes(hex, back, 32));
    CHECK(memcmp(back, KEY_A, 32) == 0);

    // wielkie litery też przechodzą
    char upper[65];
    for (int i = 0; i < 65; i++) upper[i] = toupper(hex[i]);
    CHECK(convertHexToBytes(upper, back, 32));
}

void test_hex_rejects_garbage() {
    uint8_t out[32];
    CHECK(!convertHexToBytes("", out, 32));
    CHECK(!convertHexToBytes("abcd", out, 32));                   // za krótki
    CHECK(!convertHexToBytes(nullptr, out, 32));
    char bad[65];
    convertBytesToHex(KEY_A, 32, bad, sizeof(bad));
    bad[10] = 'z';                                                 // nie-hex
    CHECK(!convertHexToBytes(bad, out, 32));

    char tiny[8];
    CHECK(!convertBytesToHex(KEY_A, 32, tiny, sizeof(tiny)));      // bufor za mały
}

void test_parse_ipv6() {
    IPAddress ip;
    CHECK(networkParseIPv6("2001:db8::1", ip));
    CHECK(networkParseIPv6("fd00::5", ip));
    CHECK(!networkParseIPv6("192.168.1.1", ip));
    CHECK(!networkParseIPv6("", ip));
    CHECK(!networkParseIPv6("nie-adres", ip));
    CHECK(!networkParseIPv6(nullptr, ip));
}

void test_ipv6_from_bytes() {
    const uint8_t b[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    IPAddress a, expected;
    CHECK(networkIPv6FromBytes(b, a));
    CHECK(networkParseIPv6("2001:db8::1", expected));
    CHECK(a == expected);
    CHECK(a.type() == IPv6);
    CHECK(!networkIPv6FromBytes(nullptr, a));
}

// rekord 'L': [kind:1][port:2 BE][ip:16][pub:32]
static void makeNodeRecord(uint8_t rec[DIRECTORY_NODE_RECORD_SIZE], uint8_t kind, uint16_t port) {
    static const uint8_t ip[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    rec[0] = kind;
    rec[1] = port >> 8;
    rec[2] = port & 0xFF;
    memcpy(rec + 3, ip, 16);
    memcpy(rec + 19, KEY_A, 32);
}

void test_decode_valid_node() {
    uint8_t rec[DIRECTORY_NODE_RECORD_SIZE];
    Relay r;
    IPAddress expected;
    CHECK(networkParseIPv6("2001:db8::1", expected));

    makeNodeRecord(rec, 0, 8080);
    CHECK(directoryDecodeNode(rec, r));
    CHECK(r.port == 8080);                                             // big-endian
    CHECK(r.kind == NodeKind::Relay);
    CHECK(r.ip == expected);
    CHECK(memcmp(r.pub, KEY_A, 32) == 0);

    makeNodeRecord(rec, 1, 1);
    CHECK(directoryDecodeNode(rec, r));
    CHECK(r.kind == NodeKind::Service && r.port == 1);
}

void test_decode_rejects_bad_nodes() {
    uint8_t rec[DIRECTORY_NODE_RECORD_SIZE];
    Relay r;
    makeNodeRecord(rec, 2, 80);    CHECK(!directoryDecodeNode(rec, r));   // kind spoza 0/1
    makeNodeRecord(rec, 0xFF, 80); CHECK(!directoryDecodeNode(rec, r));
    makeNodeRecord(rec, 0, 0);     CHECK(!directoryDecodeNode(rec, r));   // port 0
    makeNodeRecord(rec, 0, 80);
    memset(rec + 3, 0, 16);        CHECK(!directoryDecodeNode(rec, r));   // adres ::
    CHECK(!directoryDecodeNode(nullptr, r));
}

// =====================================================================================
// testy kryptografii: OnionCrypto (X25519/HKDF/handshake), OnionCircuit (warstwy), OnionSeal (e2e)
// Działają offline (nie potrzebują WiFi ani serwera). Funkcje globalne, bo preprocesor Arduino
// słabo radzi sobie z przestrzeniami nazw przy generowaniu prototypów.
// =====================================================================================
static uint32_t ct_rnd(uint32_t bound) { uint32_t v = 0; onion::randomBelow(bound, &v); return v; }
static void     ct_rand(uint8_t* p, size_t n) { onion::randomBytes(p, n); }
static bool     ct_allZero(const uint8_t* p, size_t n) { uint8_t a = 0; for (size_t i = 0; i < n; i++) a |= p[i]; return a == 0; }
static bool     ct_contains(const uint8_t* h, size_t hl, const uint8_t* n, size_t nl) {
    for (size_t i = 0; i + nl <= hl; i++) if (memcmp(h + i, n, nl) == 0) return true;
    return false;
}
static bool     ct_hex(const char* hex, uint8_t* out, size_t n) { return onion::hexToBytes(hex, out, n); }

// Szybka budowa: losowe klucze hopów wspólne dla klienta i relaya (bez handshake'u).
static bool ct_buildLimit(CtNet* net, uint8_t hops, uint64_t limit) {
    for (uint8_t i = 0; i < hops; i++) {
        HopKeys a, b;
        if (!onion::randomBytes(&a, sizeof(a))) return false;
        b = a;
        if (!net->relay[i].init(&a, limit) || !net->client.addHop(&b, limit)) return false;
    }
    net->n = hops;
    return true;
}

static bool ct_buildFast(CtNet* net, uint8_t hops) { return ct_buildLimit(net, hops, onion::MAX_CELLS_PER_DIR); }

// Prawdziwa budowa przez handshake (relay ma parę statyczną, klient zna jej klucz publiczny).
static bool ct_buildHandshake(CtNet* net, uint8_t hops) {
    for (uint8_t i = 0; i < hops; i++) {
        uint8_t sPriv[32], sPub[32], R[32], conf[32];
        HopKeys kr, kc;
        Handshake hs;
        if (!onion::generateKeypair(sPriv, sPub) || !hs.start()) return false;
        if (!Handshake::respond(onion::PROTO_VERSION, hs.pub, sPriv, sPub, R, conf, &kr)) return false;
        if (!hs.finish(onion::PROTO_VERSION, sPub, R, conf, &kc)) return false;
        if (!net->relay[i].init(&kr) || !net->client.addHop(&kc)) return false;
    }
    net->n = hops;
    return true;
}

// Przepuszcza komórkę od klienta przez kolejne relaye. Zwraca indeks hopa, do którego była, albo -1 (*err).
static int ct_deliver(CtNet* net, uint8_t* payload, Err* err) {
    for (uint8_t i = 0; i < net->n; i++) {
        bool forMe = false;
        Err e = net->relay[i].fromClient(payload, &forMe);
        if (e != Err::Ok) { *err = e; return -1; }
        if (forMe) { *err = Err::Ok; return i; }
    }
    *err = Err::NotRecognized;
    return -1;
}

// Odpowiedź hopa k: originate na k, potem towardClient na k-1..0.
static Err ct_reply(CtNet* net, uint8_t k, const uint8_t* body, size_t len, uint8_t* payload) {
    Err e = net->relay[k].originate(body, len, payload);
    for (int i = (int)k - 1; e == Err::Ok && i >= 0; i--) e = net->relay[i].towardClient(payload);
    return e;
}

// ---- X25519 / HKDF / HMAC ----

void test_crypto_x25519_rfc7748() {
    uint8_t aPriv[32], aPub[32], bPriv[32], bPub[32], shared[32];
    CHECK(ct_hex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", aPriv, 32));
    CHECK(ct_hex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", aPub, 32));
    CHECK(ct_hex("5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb", bPriv, 32));
    CHECK(ct_hex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bPub, 32));
    CHECK(ct_hex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", shared, 32));

    uint8_t base[32] = { 9 }, out[32];
    CHECK(onion::dh(aPriv, base, out) && memcmp(out, aPub, 32) == 0);     // klucz publiczny = priv * G
    CHECK(onion::dh(bPriv, base, out) && memcmp(out, bPub, 32) == 0);
    CHECK(onion::dh(aPriv, bPub, out) && memcmp(out, shared, 32) == 0);   // wspólny sekret z RFC
    CHECK(onion::dh(bPriv, aPub, out) && memcmp(out, shared, 32) == 0);
}

void test_crypto_keypair_hex_and_dh() {
    uint8_t aPriv[32], aPub[32], bPriv[32], bPub[32], s1[32], s2[32], base[32] = { 9 }, chk[32];
    CHECK(onion::generateKeypair(aPriv, aPub));
    CHECK(onion::generateKeypair(bPriv, bPub));
    CHECK(memcmp(aPub, bPub, 32) != 0 && memcmp(aPriv, bPriv, 32) != 0);

    char hex[65];                                              // klucz publiczny = 64 znaki hex
    onion::bytesToHex(aPub, 32, hex);
    CHECK(strlen(hex) == 64);
    uint8_t back[32];
    CHECK(onion::hexToBytes(hex, back, 32) && memcmp(back, aPub, 32) == 0);

    CHECK(onion::dh(aPriv, base, chk) && memcmp(chk, aPub, 32) == 0);   // pub zgodny z priv
    CHECK(onion::dh(aPriv, bPub, s1) && onion::dh(bPriv, aPub, s2));
    CHECK(memcmp(s1, s2, 32) == 0);

    uint8_t loose[32];                                         // klucz bez przycięcia (np. z NVS) daje ten sam wynik
    memcpy(loose, aPriv, 32);
    loose[0] |= 0x07; loose[31] |= 0x80; loose[31] &= ~0x40;
    CHECK(onion::dh(loose, bPub, s2) && memcmp(s1, s2, 32) == 0);
}

void test_crypto_dh_rejects_low_order_points() {
    uint8_t priv[32], pub[32], out[32];
    CHECK(onion::generateKeypair(priv, pub));
    uint8_t zero[32] = { 0 };            // u = 0: rząd 2
    uint8_t one[32]  = { 1 };            // u = 1: rząd 4
    memset(out, 0xAA, 32);
    CHECK(!onion::dh(priv, zero, out));
    CHECK(ct_allZero(out, 32));          // nie zostawia wyniku
    CHECK(!onion::dh(priv, one, out));
}

void test_crypto_hkdf_hmac_kat() {
    uint8_t ikm[22], salt[13], info[10], okm[42], exp[42];
    memset(ikm, 0x0b, 22);
    for (int i = 0; i < 13; i++) salt[i] = i;
    for (int i = 0; i < 10; i++) info[i] = 0xf0 + i;
    CHECK(ct_hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865", exp, 42));
    CHECK(onion::hkdf(salt, 13, ikm, 22, info, 10, okm, 42));            // RFC 5869, przypadek 1
    CHECK(memcmp(okm, exp, 42) == 0);

    uint8_t key[20], mac[32], expMac[32];
    memset(key, 0x0b, 20);
    CHECK(ct_hex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7", expMac, 32));
    CHECK(onion::hmacSha256(key, 20, (const uint8_t*)"Hi There", 8, mac));   // RFC 4231, przypadek 1
    CHECK(memcmp(mac, expMac, 32) == 0);

    CHECK(onion::equalConstantTime(mac, expMac, 32));
    mac[31] ^= 1;
    CHECK(!onion::equalConstantTime(mac, expMac, 32));
}

void test_crypto_random_source() {
    Serial.printf("  info: źródło losowości: %s\n", onion::rngSourceName(onion::rngSource()));
    CHECK(onion::rngSource() != onion::RngSource::None);
    uint8_t a[32], b[32];
    CHECK(onion::randomBytes(a, 32) && onion::randomBytes(b, 32));
    CHECK(memcmp(a, b, 32) != 0 && !ct_allZero(a, 32));
    uint32_t v;
    for (int i = 0; i < 50; i++) { CHECK(onion::randomBelow(7, &v) && v < 7); }
    CHECK(!onion::randomBelow(0, &v));
}


// ---- Małe prymitywy i API pomocnicze ----

void test_crypto_sha256_hex_zeroize_errname() {
    uint8_t d[32], exp[32];
    CHECK(ct_hex("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", exp, 32));
    CHECK(onion::sha256((const uint8_t*)"abc", 3, d) && memcmp(d, exp, 32) == 0);   // FIPS 180-4: SHA-256("abc")

    uint8_t b[4] = { 0x00, 0xAB, 0xcd, 0xFF }, back[4];
    char hex[9];
    onion::bytesToHex(b, 4, hex);
    CHECK(strcmp(hex, "00abcdff") == 0);
    CHECK(onion::hexToBytes("00ABcdFF", back, 4) && memcmp(back, b, 4) == 0);      // wielkość liter bez znaczenia
    CHECK(!onion::hexToBytes("00abcd", back, 4));                                  // za krótki
    CHECK(!onion::hexToBytes("00abcdff00", back, 4));                              // za długi
    CHECK(!onion::hexToBytes("00abcdfg", back, 4));                                // zły znak
    CHECK(!onion::hexToBytes(nullptr, back, 4));

    uint8_t z[64];
    memset(z, 0x5A, sizeof(z));
    onion::zeroize(z, sizeof(z));
    CHECK(ct_allZero(z, sizeof(z)));

    CHECK(onion::ok(Err::Ok) && !onion::ok(Err::Auth));
    CHECK(strcmp(onion::errName(Err::Ok), "ok") == 0);
    CHECK(strcmp(onion::errName(Err::Auth), "AUTH FAILED") == 0);
    CHECK(strcmp(onion::errName(Err::Limit), "session limit reached") == 0);
    CHECK(strcmp(onion::errName(Err::NotRecognized), "not recognized") == 0);

    CHECK(onion::CELL_SIZE == 514 && onion::CELL_PAYLOAD_SIZE == 509 && onion::TERMINAL_SIZE == 493);
    CHECK(onion::RELAY_HEADER_SIZE == 8 + 8);                            // recognized + digest
    CHECK(onion::DATA_HEADER_SIZE == 1 + 2 && onion::MAX_DATA_SIZE == 490);   // T_DATA: typ + długość, bez adresu
    CHECK(onion::ADDR_SIZE == 16 && onion::EXTEND_BODY_SIZE == 52 && onion::CONNECT_BODY_SIZE == 19);   // adresy IPv6
    CHECK(onion::E2E_HELLO_SIZE == 42 && onion::E2E_REPLY_SIZE == 48 && onion::E2E_OVERHEAD == 8);
    CHECK(onion::E2E_MAX_PLAIN == 482 && onion::E2E_SUITE == 1 && onion::CREATED_ECHO_SIZE == 16);   // wiadomość e2e = dane jednego T_DATA
    CHECK(sizeof(onion::HopKeys) == 4 * 32);                              // bez nonce'ów
    CHECK(sizeof(onion::Cell) == onion::CELL_SIZE);
}

static bool ct_customRng(uint8_t* buf, size_t len) { memset(buf, 0xAB, len); return true; }

void test_random_api_custom_source_and_blinding() {
    uint8_t a[16], b[16];
    onion::setEntropySource(ct_customRng);                               // własne źródło ma pierwszeństwo
    CHECK(onion::rngSource() == onion::RngSource::Custom);
    CHECK(onion::randomBytes(a, 16));
    CHECK(a[0] == 0xAB && a[15] == 0xAB);
    CHECK(strlen(onion::rngSourceName(onion::RngSource::Custom)) > 0);
    onion::setEntropySource(nullptr);                                    // powrót do domyślnych
    CHECK(onion::rngSource() != onion::RngSource::Custom);

    bool wasRf = (onion::rngSource() == onion::RngSource::RfTrng);
    onion::assumeRfActive(true);                                         // np. gdy działa tylko BLE
    CHECK(onion::rngSource() == onion::RngSource::RfTrng);
    onion::assumeRfActive(false);
    CHECK((onion::rngSource() == onion::RngSource::RfTrng) == wasRf);

    CHECK(onion::randomBytes(nullptr, 0));                               // zero bajtów to nie błąd
    CHECK(onion::blindingRng(nullptr, a, 16) == 0);                      // DRBG do blindingu
    CHECK(onion::blindingRng(nullptr, b, 16) == 0);
    CHECK(memcmp(a, b, 16) != 0 && !ct_allZero(a, 16));
    uint8_t pad1[64], pad2[64];                                          // losowe dopełnienie komórek
    CHECK(onion::randomPadding(pad1, 64) && onion::randomPadding(pad2, 64));
    CHECK(!ct_allZero(pad1, 64) && memcmp(pad1, pad2, 64) != 0);
    CHECK(onion::randomPadding(nullptr, 0));

    uint32_t counts[4] = { 0 }, v;                                       // randomBelow: rozkład z grubsza równy
    for (int i = 0; i < 400; i++) { CHECK(onion::randomBelow(4, &v) && v < 4); counts[v]++; }
    for (int i = 0; i < 4; i++) CHECK(counts[i] > 50);
    CHECK(onion::randomBelow(1, &v) && v == 0);

    onion::setLogging(false);
    CHECK(!onion::loggingFlag());
    onion::setLogging(true);
    CHECK(onion::loggingFlag());
}

// ---- Handshake hopa ----

void test_handshake_ok_and_keys_match() {
    uint8_t sPriv[32], sPub[32], R[32], conf[32];
    CHECK(onion::generateKeypair(sPriv, sPub));
    HopKeys kr, kc;
    Handshake hs;
    CHECK(hs.start());
    CHECK(Handshake::respond(onion::PROTO_VERSION, hs.pub, sPriv, sPub, R, conf, &kr));
    CHECK(hs.finish(onion::PROTO_VERSION, sPub, R, conf, &kc));
    CHECK(memcmp(&kr, &kc, sizeof(HopKeys)) == 0);                       // obie strony mają te same sekrety
    CHECK(memcmp(kc.fwdKey, kc.bwdKey, 32) != 0);                        // osobne klucze na kierunek
    CHECK(memcmp(kc.fwdMac, kc.bwdMac, 32) != 0);
    CHECK(memcmp(kc.fwdKey, kc.fwdMac, 32) != 0);                        // klucz szyfru != klucz MAC

    HopKeys kr2, kc2;                                                    // nowa sesja = nowe klucze
    Handshake hs2;
    uint8_t R2[32], conf2[32];
    CHECK(hs2.start());
    CHECK(Handshake::respond(onion::PROTO_VERSION, hs2.pub, sPriv, sPub, R2, conf2, &kr2));
    CHECK(hs2.finish(onion::PROTO_VERSION, sPub, R2, conf2, &kc2));
    CHECK(memcmp(kc.fwdKey, kc2.fwdKey, 32) != 0 && memcmp(R, R2, 32) != 0);
}

void test_handshake_rejects_impostors_and_tampering() {
    uint8_t sPriv[32], sPub[32], xPriv[32], xPub[32], R[32], conf[32];
    CHECK(onion::generateKeypair(sPriv, sPub));
    CHECK(onion::generateKeypair(xPriv, xPub));
    HopKeys k;
    Handshake hs;
    CHECK(hs.start());

    // podszywający się: zna tylko klucz publiczny S, używa własnego klucza prywatnego
    CHECK(Handshake::respond(onion::PROTO_VERSION, hs.pub, xPriv, sPub, R, conf, &k));
    CHECK(!hs.finish(onion::PROTO_VERSION, sPub, R, conf, &k));
    CHECK(ct_allZero((uint8_t*)&k, sizeof(k)));                          // przy odrzuceniu klucze wyzerowane

    // prawdziwy relay, ale klient oczekuje innego klucza S (zły wpis w katalogu)
    CHECK(Handshake::respond(onion::PROTO_VERSION, hs.pub, sPriv, sPub, R, conf, &k));
    CHECK(!hs.finish(onion::PROTO_VERSION, xPub, R, conf, &k));

    // zmieniona odpowiedź
    uint8_t bad[32];
    memcpy(bad, conf, 32); bad[7] ^= 0x10;
    CHECK(!hs.finish(onion::PROTO_VERSION, sPub, R, bad, &k));
    memcpy(bad, R, 32); bad[0] ^= 1;
    CHECK(!hs.finish(onion::PROTO_VERSION, sPub, bad, conf, &k));

    CHECK(hs.finish(onion::PROTO_VERSION, sPub, R, conf, &k));           // oryginał nadal przechodzi

    // inna wersja protokołu
    CHECK(!hs.finish(onion::PROTO_VERSION + 1, sPub, R, conf, &k));
    CHECK(!Handshake::respond(onion::PROTO_VERSION + 1, hs.pub, sPriv, sPub, R, conf, &k));

    // klient z punktem niskiego rzędu
    uint8_t zero[32] = { 0 };
    CHECK(!Handshake::respond(onion::PROTO_VERSION, zero, sPriv, sPub, R, conf, &k));
}

// ---- Warstwy obwodu ----

void test_circuit_roundtrip_all_hops() {
    std::unique_ptr<CtNet> net(new CtNet);
    CHECK(ct_buildFast(net.get(), 3));
    CHECK(net->client.hops() == 3);
    for (int iter = 0; iter < 45; iter++) {
        uint8_t dest = iter % 3;
        uint8_t body[onion::TERMINAL_SIZE], p[onion::CELL_PAYLOAD_SIZE], origin = 255;
        size_t len = (iter < 3) ? onion::TERMINAL_SIZE : ct_rnd(onion::TERMINAL_SIZE + 1);   // 493 B i 0..493 B
        ct_rand(body, sizeof(body));

        CHECK(onion::ok(net->client.seal(dest, body, len, p)));
        Err e;
        CHECK(ct_deliver(net.get(), p, &e) == dest);
        CHECK(memcmp(p + onion::RELAY_HEADER_SIZE, body, len) == 0);
        if (onion::TERMINAL_SIZE - len >= 16)
            CHECK(!ct_allZero(p + onion::RELAY_HEADER_SIZE + len, onion::TERMINAL_SIZE - len));   // dopełnienie jest losowe, nie zerowe

        size_t rlen = ct_rnd(onion::TERMINAL_SIZE + 1);
        ct_rand(body, sizeof(body));
        CHECK(onion::ok(ct_reply(net.get(), dest, body, rlen, p)));
        CHECK(onion::ok(net->client.open(p, &origin)));
        CHECK(origin == dest);
        CHECK(memcmp(p + onion::RELAY_HEADER_SIZE, body, rlen) == 0);
    }
}

void test_circuit_layers_hide_content_and_vary() {
    std::unique_ptr<CtNet> net(new CtNet);
    CHECK(ct_buildFast(net.get(), 3));
    uint8_t body[64], p1[onion::CELL_PAYLOAD_SIZE], p2[onion::CELL_PAYLOAD_SIZE], hop0out[onion::CELL_PAYLOAD_SIZE];
    memset(body, 'A', sizeof(body));

    CHECK(onion::ok(net->client.seal(2, body, sizeof(body), p1)));
    CHECK(onion::ok(net->client.seal(2, body, sizeof(body), p2)));
    CHECK(memcmp(p1, p2, sizeof(p1)) != 0);                              // ten sam tekst: inny szyfrogram
    CHECK(!ct_allZero(p1, 8));                                           // "recognized" nie widać na łączu
    CHECK(!ct_contains(p1, sizeof(p1), body, 16));                       // jawny tekst nie prześwituje

    bool forMe = true;
    memcpy(hop0out, p1, sizeof(hop0out));
    CHECK(onion::ok(net->relay[0].fromClient(hop0out, &forMe)) && !forMe);
    CHECK(memcmp(hop0out, p1, sizeof(p1)) != 0);                         // każdy hop zmienia komórkę (zdejmuje warstwę)
    CHECK(sizeof(hop0out) == onion::CELL_PAYLOAD_SIZE);                  // a rozmiar nigdy
}

void test_circuit_many_cells_counters_stay_in_sync() {
    std::unique_ptr<CtNet> net(new CtNet);
    CHECK(ct_buildFast(net.get(), 4));
    for (int i = 0; i < 400; i++) {
        uint8_t dest = ct_rnd(4), p[onion::CELL_PAYLOAD_SIZE], body[40], origin;
        ct_rand(body, sizeof(body));
        Err e;
        if (ct_rnd(2)) {
            CHECK(onion::ok(net->client.seal(dest, body, sizeof(body), p)));
            CHECK(ct_deliver(net.get(), p, &e) == dest);
            CHECK(memcmp(p + 16, body, sizeof(body)) == 0);
        } else {
            CHECK(onion::ok(ct_reply(net.get(), dest, body, sizeof(body), p)));
            CHECK(onion::ok(net->client.open(p, &origin)) && origin == dest);
            CHECK(memcmp(p + 16, body, sizeof(body)) == 0);
        }
    }
    for (uint8_t h = 0; h < 4; h++) {
        CHECK(net->client.cellsSent(h) == net->relay[h].cellsFromClient());
        CHECK(net->client.cellsReceived(h) == net->relay[h].cellsToClient());
    }
    CHECK(net->client.cellsSent(0) >= net->client.cellsSent(3));          // hop 0 widzi każdą komórkę przechodzącą dalej
}

void test_circuit_pipelined_cells() {
    // wiele komórek zapieczętowanych z góry (zanim jakakolwiek dotrze), dostarczonych po kolei
    std::unique_ptr<CtNet> net(new CtNet);
    CHECK(ct_buildFast(net.get(), 3));
    static uint8_t cells[12][onion::CELL_PAYLOAD_SIZE];
    uint8_t bodies[12][30];
    for (int i = 0; i < 12; i++) {
        ct_rand(bodies[i], 30);
        CHECK(onion::ok(net->client.seal(2, bodies[i], 30, cells[i])));
    }
    for (int i = 0; i < 12; i++) {
        Err e;
        CHECK(ct_deliver(net.get(), cells[i], &e) == 2);
        CHECK(memcmp(cells[i] + 16, bodies[i], 30) == 0);
    }
}

void test_circuit_tamper_forward() {
    const int kinds = 3;
    for (int kind = 0; kind < kinds; kind++) {
        std::unique_ptr<CtNet> net(new CtNet);
        CHECK(ct_buildFast(net.get(), 3));
        uint8_t body[50], p[onion::CELL_PAYLOAD_SIZE];
        ct_rand(body, sizeof(body));
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), p)));
        size_t pos = (kind == 0) ? 100 : (kind == 1) ? 10 : 3;         // treść / digest / recognized
        p[pos] ^= 0x04;                                                // zmiana jednego bitu na łączu
        Err e;
        int hop = ct_deliver(net.get(), p, &e);
        CHECK(hop == -1);                                              // nigdy nie zostaje przyjęta
        if (kind < 2) CHECK(e == Err::Auth);                           // zmieniona treść/digest -> Auth u adresata
        else          CHECK(e == Err::NotRecognized);                  // zmieniony recognized -> nikt nie rozpoznaje
    }
}

void test_circuit_tamper_backward() {
    for (int kind = 0; kind < 2; kind++) {
        std::unique_ptr<CtNet> net(new CtNet);
        CHECK(ct_buildFast(net.get(), 3));
        uint8_t body[50], p[onion::CELL_PAYLOAD_SIZE], origin = 0;
        ct_rand(body, sizeof(body));
        CHECK(onion::ok(ct_reply(net.get(), 2, body, sizeof(body), p)));
        p[kind == 0 ? 200 : 2] ^= 0x80;
        Err e = net->client.open(p, &origin);
        CHECK(e == Err::Auth || e == Err::NotRecognized);
    }
}

void test_circuit_replay_drop_reorder_detected() {
    uint8_t body[20] = { 1, 2, 3 };
    uint8_t c1[onion::CELL_PAYLOAD_SIZE], c2[onion::CELL_PAYLOAD_SIZE], copy[onion::CELL_PAYLOAD_SIZE];
    Err e;

    {   // powtórzenie komórki
        std::unique_ptr<CtNet> net(new CtNet);
        CHECK(ct_buildFast(net.get(), 3));
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), c1)));
        memcpy(copy, c1, sizeof(c1));
        CHECK(ct_deliver(net.get(), c1, &e) == 2);
        CHECK(ct_deliver(net.get(), copy, &e) == -1);
    }
    {   // zgubiona pierwsza komórka
        std::unique_ptr<CtNet> net(new CtNet);
        CHECK(ct_buildFast(net.get(), 3));
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), c1)));
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), c2)));
        CHECK(ct_deliver(net.get(), c2, &e) == -1);
    }
    {   // przestawiona kolejność
        std::unique_ptr<CtNet> net(new CtNet);
        CHECK(ct_buildFast(net.get(), 3));
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), c1)));
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), c2)));
        CHECK(ct_deliver(net.get(), c2, &e) == -1);
    }
    {   // powtórzenie odpowiedzi do klienta
        std::unique_ptr<CtNet> net(new CtNet);
        CHECK(ct_buildFast(net.get(), 3));
        uint8_t origin;
        CHECK(onion::ok(ct_reply(net.get(), 2, body, sizeof(body), c1)));
        memcpy(copy, c1, sizeof(c1));
        CHECK(onion::ok(net->client.open(c1, &origin)));
        CHECK(!onion::ok(net->client.open(copy, &origin)));
    }
}

void test_circuit_session_limit() {
    std::unique_ptr<CtNet> net(new CtNet);
    CHECK(ct_buildLimit(net.get(), 3, 5));                                // limit 5 komórek na hop i kierunek
    uint8_t body[10] = { 7 }, p[onion::CELL_PAYLOAD_SIZE], origin;
    Err e;
    for (int i = 0; i < 5; i++) {
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), p)));
        CHECK(ct_deliver(net.get(), p, &e) == 2);
    }
    CHECK(net->client.seal(2, body, sizeof(body), p) == Err::Limit);     // 6. komórka odrzucona
    CHECK(net->client.seal(0, body, sizeof(body), p) == Err::Limit);     // hop 0 też wyczerpany
    CHECK(net->client.cellsSent(0) == 5);                                // licznik się nie zawinął ani nie przesunął
    bool forMe;
    CHECK(net->relay[0].fromClient(p, &forMe) == Err::Limit);

    for (int i = 0; i < 5; i++) {
        CHECK(onion::ok(ct_reply(net.get(), 2, body, sizeof(body), p)));
        CHECK(onion::ok(net->client.open(p, &origin)));
    }
    CHECK(net->relay[2].originate(body, sizeof(body), p) == Err::Limit);
    CHECK(net->relay[0].towardClient(p) == Err::Limit);
    CHECK(net->client.open(p, &origin) == Err::Limit);
    Serial.printf("  info: domyślny limit = %llu komórek na hop i kierunek\n", (unsigned long long)onion::MAX_CELLS_PER_DIR);
    CHECK(onion::MAX_CELLS_PER_DIR == (1ULL << 32));
}

void test_circuit_bad_arguments_and_wipe() {
    std::unique_ptr<CtNet> net(new CtNet);
    uint8_t body[onion::TERMINAL_SIZE + 1] = { 0 }, p[onion::CELL_PAYLOAD_SIZE], origin;
    CHECK(net->client.seal(0, body, 10, p) == Err::BadState);            // jeszcze brak hopów
    CHECK(net->client.open(p, &origin) == Err::BadState);
    bool forMe;
    CHECK(net->relay[0].fromClient(p, &forMe) == Err::BadState);        // relay niezainicjalizowany

    CHECK(ct_buildFast(net.get(), 2));
    CHECK(net->client.seal(0, body, onion::TERMINAL_SIZE + 1, p) == Err::BadArg);   // 494 B za dużo
    CHECK(onion::ok(net->client.seal(0, body, onion::TERMINAL_SIZE, p)));           // 493 B w sam raz
    CHECK(net->client.seal(2, body, 10, p) == Err::BadState);            // hop 2 nie istnieje
    CHECK(net->client.seal(0, body, 10, nullptr) == Err::BadArg);
    CHECK(net->relay[1].originate(body, onion::TERMINAL_SIZE + 1, p) == Err::BadArg);

    net->client.wipe();
    CHECK(net->client.hops() == 0);
    CHECK(net->client.seal(0, body, 10, p) == Err::BadState);
    net->relay[0].wipe();
    CHECK(!net->relay[0].ready());

    HopKeys k;
    memset(&k, 1, sizeof(k));
    for (int i = 0; i < onion::MAX_HOPS; i++) { HopKeys c = k; CHECK(net->client.addHop(&c)); }
    HopKeys extra = k;
    CHECK(!net->client.addHop(&extra));                                  // więcej niż MAX_HOPS
}

void test_circuit_real_handshake_end_to_end() {
    std::unique_ptr<CtNet> net(new CtNet);
    uint32_t t0 = millis();
    CHECK(ct_buildHandshake(net.get(), 3));
    Serial.printf("  info: handshake 3 hopów (klient + relaye na jednym chipie): %lu ms\n", (unsigned long)(millis() - t0));
    uint8_t body[100], p[onion::CELL_PAYLOAD_SIZE], origin;
    ct_rand(body, sizeof(body));
    Err e;
    CHECK(onion::ok(net->client.seal(2, body, sizeof(body), p)));
    CHECK(ct_deliver(net.get(), p, &e) == 2);
    CHECK(memcmp(p + 16, body, sizeof(body)) == 0);
    ct_rand(body, sizeof(body));
    CHECK(onion::ok(ct_reply(net.get(), 1, body, sizeof(body), p)));
    CHECK(onion::ok(net->client.open(p, &origin)) && origin == 1);
    CHECK(memcmp(p + 16, body, sizeof(body)) == 0);
}

// ---- End-to-end (OnionSeal): najpierw wymiana kluczy, potem dane ----

// Pełna wymiana: HELLO -> odpowiedź -> finish. Po sukcesie obie strony są gotowe na dane.
static bool ct_e2eHandshake(E2eSession& cln, E2eSession& srv, const CtSvc& d) {
    uint8_t hello[onion::E2E_HELLO_SIZE], reply[onion::E2E_REPLY_SIZE];
    return onion::ok(cln.beginClient(d.pub)) && onion::ok(cln.makeHello(hello)) &&
           onion::ok(srv.acceptHello(d.priv, d.pub, hello, sizeof(hello), reply)) &&
           onion::ok(cln.finish(reply, sizeof(reply)));
}

void test_e2e_key_id() {
    uint8_t a[32], b[32], pa[32], pb[32], id1[8], id2[8], full[32];
    CHECK(onion::generateKeypair(a, pa) && onion::generateKeypair(b, pb));
    CHECK(onion::e2eKeyId(pa, id1) && onion::e2eKeyId(pb, id2));
    CHECK(onion::sha256(pa, 32, full) && memcmp(id1, full, 8) == 0);     // SHA-256(klucz)[0..8)
    CHECK(memcmp(id1, id2, 8) != 0);
}

void test_e2e_handshake_then_data_roundtrip() {
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);

    uint8_t hello[onion::E2E_HELLO_SIZE], reply[onion::E2E_REPLY_SIZE], idk[8];
    CHECK(onion::ok(cln->beginClient(d.pub)));
    CHECK(!cln->established());
    CHECK(onion::ok(cln->makeHello(hello)));
    CHECK(hello[0] == onion::PROTO_VERSION && hello[1] == onion::E2E_SUITE);   // oczekiwana wersja i zestaw algorytmów
    CHECK(onion::e2eKeyId(d.pub, idk) && memcmp(hello + 2, idk, 8) == 0);      // id oczekiwanego klucza celu
    CHECK(!srv->established());
    CHECK(onion::ok(srv->acceptHello(d.priv, d.pub, hello, sizeof(hello), reply)));
    CHECK(srv->established() && !cln->established());                    // klient jeszcze nie sprawdził potwierdzenia
    uint8_t dummy[8] = { 0 }, out[16];
    CHECK(cln->seal(dummy, 4, out, nullptr) == Err::BadState);           // dane dopiero po wymianie kluczy
    CHECK(onion::ok(cln->finish(reply, sizeof(reply))));
    CHECK(cln->established() && srv->established() && !cln->broken());

    uint8_t plain[onion::E2E_MAX_PLAIN], wire[onion::MAX_DATA_SIZE], back[onion::MAX_DATA_SIZE];
    size_t outLen = 0, plainLen = 0;
    for (int i = 0; i < 90; i++) {                                       // dane w obie strony, także puste i największe
        size_t len = (i == 0) ? 0 : (i == 1) ? onion::E2E_MAX_PLAIN : ct_rnd(onion::E2E_MAX_PLAIN + 1);
        E2eSession* a = (i % 3 == 2) ? srv.get() : cln.get();            // 2 wiadomości klienta, 1 celu, itd.
        E2eSession* b = (a == cln.get()) ? srv.get() : cln.get();
        ct_rand(plain, sizeof(plain));
        CHECK(onion::ok(a->seal(plain, len, wire, &outLen)));
        CHECK(outLen == len + onion::E2E_OVERHEAD);                      // stały narzut 8 B, szyfrogram = długość jawnego
        if (len >= 16) CHECK(memcmp(wire, plain, len) != 0);
        CHECK(onion::ok(b->open(wire, outLen, back, &plainLen)));
        CHECK(plainLen == len && memcmp(back, plain, len) == 0);
    }
    CHECK(cln->sentMessages() == srv->receivedMessages());
    CHECK(srv->sentMessages() == cln->receivedMessages());
}

void test_e2e_pipelined_messages() {
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
    CHECK(ct_e2eHandshake(*cln, *srv, d));

    static uint8_t msgs[10][60 + onion::E2E_OVERHEAD];
    uint8_t src[10][60], back[100];
    size_t lens[10];
    for (int i = 0; i < 10; i++) {                                       // 10 wiadomości zapieczętowanych z rzędu
        ct_rand(src[i], 60);
        CHECK(onion::ok(cln->seal(src[i], 60, msgs[i], &lens[i])) && lens[i] == 68);
    }
    for (int i = 0; i < 10; i++) {
        CHECK(onion::ok(srv->open(msgs[i], lens[i], back, nullptr)));
        CHECK(memcmp(back, src[i], 60) == 0);
    }
}

void test_e2e_hello_rejects_unexpected_parameters() {
    CtSvc d, other;
    CHECK(onion::generateKeypair(d.priv, d.pub) && onion::generateKeypair(other.priv, other.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
    uint8_t hello[onion::E2E_HELLO_SIZE], bad[onion::E2E_HELLO_SIZE + 1], reply[onion::E2E_REPLY_SIZE];
    CHECK(onion::ok(cln->beginClient(d.pub)) && onion::ok(cln->makeHello(hello)));

    memcpy(bad, hello, sizeof(hello)); bad[0] ^= 1;                      // inna wersja protokołu
    CHECK(srv->acceptHello(d.priv, d.pub, bad, sizeof(hello), reply) == Err::BadArg);
    memcpy(bad, hello, sizeof(hello)); bad[1] = onion::E2E_SUITE + 1;    // inny zestaw algorytmów
    CHECK(srv->acceptHello(d.priv, d.pub, bad, sizeof(hello), reply) == Err::BadArg);
    memcpy(bad, hello, sizeof(hello)); bad[5] ^= 0x40;                   // inny klucz celu (id)
    CHECK(srv->acceptHello(d.priv, d.pub, bad, sizeof(hello), reply) == Err::BadArg);
    CHECK(srv->acceptHello(other.priv, other.pub, hello, sizeof(hello), reply) == Err::BadArg);   // HELLO do niewłaściwego celu
    memcpy(bad, hello, sizeof(hello)); bad[sizeof(hello)] = 0;
    CHECK(srv->acceptHello(d.priv, d.pub, bad, sizeof(hello) - 1, reply) == Err::BadArg);        // za krótkie
    CHECK(srv->acceptHello(d.priv, d.pub, bad, sizeof(hello) + 1, reply) == Err::BadArg);        // za długie
    CHECK(!srv->established() && !srv->broken());                        // odmowa nie psuje sesji ani niczego nie liczy

    CHECK(onion::ok(srv->acceptHello(d.priv, d.pub, hello, sizeof(hello), reply)));              // poprawny HELLO nadal przechodzi
    CHECK(onion::ok(cln->finish(reply, sizeof(reply))));
}

void test_e2e_rejects_wrong_service_and_fake_reply() {
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
    uint8_t hello[onion::E2E_HELLO_SIZE], reply[onion::E2E_REPLY_SIZE], bad[onion::E2E_REPLY_SIZE], plain[8] = { 1 }, wire[32];
    size_t n;

    // ktoś zna tylko publiczny D i odpowiada własnym kluczem ulotnym oraz zmyślonym potwierdzeniem
    uint8_t fakePriv[32], fakePub[32];
    CHECK(onion::generateKeypair(fakePriv, fakePub));
    CHECK(onion::ok(cln->beginClient(d.pub)) && onion::ok(cln->makeHello(hello)));
    memcpy(bad, fakePub, 32);
    ct_rand(bad + 32, 16);
    CHECK(cln->finish(bad, sizeof(bad)) == Err::Auth);
    CHECK(cln->broken() && cln->seal(plain, 8, wire, &n) == Err::BadState);   // sesja po porażce martwa

    // prawdziwy cel, odpowiedź zmieniona w locie: R', potwierdzenie
    const int positions[2] = { 3, 40 };
    for (int pi = 0; pi < 2; pi++) {
        int pos = positions[pi];
        CHECK(onion::ok(cln->beginClient(d.pub)) && onion::ok(cln->makeHello(hello)));
        CHECK(onion::ok(srv->acceptHello(d.priv, d.pub, hello, sizeof(hello), reply)));
        memcpy(bad, reply, sizeof(reply));
        bad[pos] ^= 1;
        Err e = cln->finish(bad, sizeof(bad));
        CHECK(e == Err::Auth && cln->broken());
    }

    // odpowiedź innego celu (z jego własnymi kluczami) na nasz HELLO
    CtSvc other;
    CHECK(onion::generateKeypair(other.priv, other.pub));
    std::unique_ptr<E2eSession> cln2(new E2eSession), srv2(new E2eSession);
    uint8_t hello2[onion::E2E_HELLO_SIZE], reply2[onion::E2E_REPLY_SIZE];
    CHECK(onion::ok(cln2->beginClient(other.pub)) && onion::ok(cln2->makeHello(hello2)));
    CHECK(onion::ok(srv2->acceptHello(other.priv, other.pub, hello2, sizeof(hello2), reply2)));
    CHECK(onion::ok(cln->beginClient(d.pub)) && onion::ok(cln->makeHello(hello)));
    CHECK(cln->finish(reply2, sizeof(reply2)) == Err::Auth);              // cudza odpowiedź nie uwierzytelnia celu D

    // zmieniony HELLO (E): cel odpowie, ale klucze się rozjadą i klient odrzuci odpowiedź
    CHECK(onion::ok(cln->beginClient(d.pub)) && onion::ok(cln->makeHello(hello)));
    uint8_t tampered[onion::E2E_HELLO_SIZE];
    memcpy(tampered, hello, sizeof(hello));
    tampered[20] ^= 4;
    Err e = srv->acceptHello(d.priv, d.pub, tampered, sizeof(tampered), reply);
    if (e == Err::Ok) CHECK(cln->finish(reply, sizeof(reply)) == Err::Auth);
}

void test_e2e_tamper_zeroes_output_and_kills_session() {
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
    CHECK(ct_e2eHandshake(*cln, *srv, d));
    uint8_t plain[80], wire[200], back[200];
    size_t n;
    ct_rand(plain, sizeof(plain));

    CHECK(onion::ok(cln->seal(plain, 64, wire, &n)));
    wire[10] ^= 0x01;                                                    // zmiana w środku wiadomości
    memset(back, 0xAA, sizeof(back));
    CHECK(srv->open(wire, n, back, nullptr) == Err::Auth);
    CHECK(ct_allZero(back, 64));                                         // zamiast śmieci: same zera
    CHECK(srv->broken());
    CHECK(srv->open(wire, n, back, nullptr) == Err::BadState);

    std::unique_ptr<E2eSession> cln2(new E2eSession), srv2(new E2eSession);   // zmiana samego tagu
    CHECK(ct_e2eHandshake(*cln2, *srv2, d));
    CHECK(onion::ok(cln2->seal(plain, 10, wire, &n)));
    wire[n - 1] ^= 0x80;
    CHECK(srv2->open(wire, n, back, nullptr) == Err::Auth);
}

void test_e2e_replay_reorder_drop_detected() {
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    for (int mode = 0; mode < 3; mode++) {
        std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
        CHECK(ct_e2eHandshake(*cln, *srv, d));
        uint8_t plain[30] = { 5 }, w1[100], w2[100], back[100];
        size_t n1, n2;
        CHECK(onion::ok(cln->seal(plain, 30, w1, &n1)));
        CHECK(onion::ok(cln->seal(plain, 30, w2, &n2)));
        if (mode == 0) {                                                 // duplikat
            CHECK(onion::ok(srv->open(w1, n1, back, nullptr)));
            CHECK(srv->open(w1, n1, back, nullptr) == Err::Auth);
        } else {                                                         // zamiana kolejności / zgubiona pierwsza
            CHECK(srv->open(w2, n2, back, nullptr) == Err::Auth);
        }
    }
}

void test_e2e_state_machine_rules() {
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
    uint8_t plain[10] = { 1 }, wire[100], back[100], hello[onion::E2E_HELLO_SIZE], reply[onion::E2E_REPLY_SIZE];
    size_t n;

    CHECK(srv->seal(plain, 10, wire, &n) == Err::BadState);              // nic przed wymianą kluczy
    CHECK(srv->open(wire, 20, back, nullptr) == Err::BadState);
    CHECK(cln->makeHello(hello) == Err::BadState);                       // HELLO dopiero po beginClient
    CHECK(cln->finish(reply, sizeof(reply)) == Err::BadState);
    CHECK(cln->beginClient(nullptr) == Err::BadArg);

    CHECK(onion::ok(cln->beginClient(d.pub)));
    CHECK(cln->seal(plain, 10, wire, &n) == Err::BadState);              // dane dopiero po wymianie kluczy
    CHECK(cln->finish(reply, sizeof(reply)) == Err::BadState);           // odpowiedź przed wysłaniem HELLO
    CHECK(onion::ok(cln->makeHello(hello)));
    CHECK(cln->makeHello(hello) == Err::BadState);                       // HELLO tylko raz
    CHECK(cln->finish(reply, onion::E2E_REPLY_SIZE - 1) == Err::BadArg); // zła długość nie psuje sesji
    CHECK(!cln->broken());
    CHECK(onion::ok(srv->acceptHello(d.priv, d.pub, hello, sizeof(hello), reply)));
    CHECK(onion::ok(cln->finish(reply, sizeof(reply))));
    CHECK(cln->finish(reply, sizeof(reply)) == Err::BadState);           // wymiana tylko raz

    uint8_t zero[32] = { 0 };                                            // klucz celu = punkt niskiego rzędu
    std::unique_ptr<E2eSession> c2(new E2eSession);
    CHECK(c2->beginClient(zero) == Err::Crypto);
}

void test_e2e_session_message_limit() {
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
    uint8_t plain[10] = { 1 }, wire[100], back[100];
    size_t n;
    cln->setLimit(4);
    srv->setLimit(4);
    CHECK(ct_e2eHandshake(*cln, *srv, d));                               // limit przeżywa wymianę kluczy
    for (int i = 0; i < 4; i++) {                                        // 4 wiadomości na kierunek
        CHECK(onion::ok(cln->seal(plain, 10, wire, &n)));
        CHECK(onion::ok(srv->open(wire, n, back, nullptr)));
    }
    CHECK(cln->seal(plain, 10, wire, &n) == Err::Limit);                 // 5. odrzucona, licznik nie zawinięty
    CHECK(cln->sentMessages() == 4 && !cln->broken());
    for (int i = 0; i < 4; i++) CHECK(onion::ok(srv->seal(plain, 10, wire, &n)));   // drugi kierunek ma własny limit
    CHECK(srv->seal(plain, 10, wire, &n) == Err::Limit);
    CHECK(onion::MAX_E2E_MESSAGES == (1ULL << 32));
}

void test_e2e_replayed_hello_gets_fresh_keys() {
    // HELLO można odtworzyć, ale każda odpowiedź ma świeży klucz ulotny i inne klucze sesji: nic nie powtarza strumienia klucza
    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), s1(new E2eSession), s2(new E2eSession);
    uint8_t hello[onion::E2E_HELLO_SIZE], r1[onion::E2E_REPLY_SIZE], r2[onion::E2E_REPLY_SIZE];
    CHECK(onion::ok(cln->beginClient(d.pub)) && onion::ok(cln->makeHello(hello)));
    CHECK(onion::ok(s1->acceptHello(d.priv, d.pub, hello, sizeof(hello), r1)));
    CHECK(onion::ok(s2->acceptHello(d.priv, d.pub, hello, sizeof(hello), r2)));
    CHECK(memcmp(r1, r2, 32) != 0 && memcmp(r1 + 32, r2 + 32, 16) != 0);   // różne R' i potwierdzenia

    uint8_t plain[40] = { 3 }, w1[64], w2[64];
    size_t n1, n2;
    CHECK(onion::ok(s1->seal(plain, 40, w1, &n1)) && onion::ok(s2->seal(plain, 40, w2, &n2)));
    CHECK(n1 == n2 && memcmp(w1, w2, 40) != 0);                          // ta sama wiadomość: inny szyfrogram
    CHECK(onion::ok(cln->finish(r1, sizeof(r1))));                       // klient przyjmie tylko jedną z odpowiedzi
}

// ---- Wydajność (informacyjnie) ----

void test_crypto_performance_info() {
    uint8_t aPriv[32], aPub[32], bPriv[32], bPub[32], s[32];
    CHECK(onion::generateKeypair(aPriv, aPub) && onion::generateKeypair(bPriv, bPub));
    uint32_t t0 = millis();
    for (int i = 0; i < 5; i++) CHECK(onion::dh(aPriv, bPub, s));
    Serial.printf("  info: X25519 dh: %lu ms / operację\n", (unsigned long)((millis() - t0) / 5));

    std::unique_ptr<CtNet> net(new CtNet);
    CHECK(ct_buildFast(net.get(), 3));
    static uint8_t p[onion::CELL_PAYLOAD_SIZE];
    uint8_t body[200] = { 1 };
    Err e;
    uint32_t u0 = micros();
    const int N = 300;
    for (int i = 0; i < N; i++) {
        CHECK(onion::ok(net->client.seal(2, body, sizeof(body), p)));
        CHECK(ct_deliver(net.get(), p, &e) == 2);
    }
    uint32_t us = micros() - u0;
    Serial.printf("  info: komórka klient->exit przez 3 hopy (seal + 3x fromClient): %lu us\n", (unsigned long)(us / N));

    CtSvc d;
    CHECK(onion::generateKeypair(d.priv, d.pub));
    std::unique_ptr<E2eSession> cln(new E2eSession), srv(new E2eSession);
    static uint8_t buf[600], back[600];
    size_t n;
    uint32_t h0 = millis();
    CHECK(ct_e2eHandshake(*cln, *srv, d));
    Serial.printf("  info: wymiana kluczy e2e (klient + cel na jednym chipie): %lu ms\n", (unsigned long)(millis() - h0));
    u0 = micros();
    for (int i = 0; i < N; i++) {
        CHECK(onion::ok(cln->seal(body, 200, buf, &n)));
        CHECK(onion::ok(srv->open(buf, n, back, nullptr)));
    }
    us = micros() - u0;
    Serial.printf("  info: e2e 200 B (seal + open): %lu us\n", (unsigned long)(us / N));
}

// =====================================================================================
// testy OnionNet.h (klej transportowy): część offline
// =====================================================================================
static uint32_t ct_idCalls = 0;
static bool ct_idBusy5(uint32_t, void*) { return ++ct_idCalls <= 5; }
static bool ct_idAlways(uint32_t, void*) { return true; }
static bool ct_failRng(uint8_t*, size_t) { return false; }

void test_net_be16_and_create_payload() {
    uint8_t b[2];
    onion::putBe16(b, 0x1234);
    CHECK(b[0] == 0x12 && b[1] == 0x34);
    CHECK(onion::getBe16(b) == 0x1234);
    onion::putBe16(b, 0xFFFF);
    CHECK(onion::getBe16(b) == 0xFFFF);

    uint8_t E[32], pl[onion::CELL_PAYLOAD_SIZE];
    ct_rand(E, 32);
    memset(pl, 0xEE, sizeof(pl));
    onion::makeCreatePayload(E, pl);
    CHECK(pl[0] == onion::PROTO_VERSION && memcmp(pl + 1, E, 32) == 0);
    CHECK(!ct_allZero(pl + 33, sizeof(pl) - 33));                         // reszta to losowe dopełnienie, nie zera

    uint8_t pl2[onion::CELL_PAYLOAD_SIZE];                                // dwa CREATE z tym samym E różnią się dopełnieniem
    onion::makeCreatePayload(E, pl2);
    CHECK(memcmp(pl, pl2, sizeof(pl)) != 0 && memcmp(pl, pl2, 33) == 0);

    uint8_t pad[onion::CELL_PAYLOAD_SIZE];                                // padPayload dotyka tylko bajtów od `used`
    memset(pad, 0x5A, sizeof(pad));
    onion::padPayload(pad, 100);
    CHECK(pad[0] == 0x5A && pad[99] == 0x5A && !ct_allZero(pad + 100, sizeof(pad) - 100));
    uint8_t keep = pad[0];
    onion::padPayload(pad, sizeof(pad));                                  // used >= rozmiar: nic nie robi
    CHECK(pad[0] == keep);
}

void test_net_created_payload_and_echo() {
    uint8_t R[32], conf[32], E[32], E2[32], pl[onion::CELL_PAYLOAD_SIZE];
    ct_rand(R, 32); ct_rand(conf, 32); ct_rand(E, 32); ct_rand(E2, 32);
    onion::makeCreatedPayload(R, conf, E, pl);
    CHECK(memcmp(pl, R, 32) == 0 && memcmp(pl + 32, conf, 32) == 0);
    CHECK(memcmp(pl + 64, E, onion::CREATED_ECHO_SIZE) == 0);             // echo = pierwsze 16 B klucza E
    CHECK(!ct_allZero(pl + 80, sizeof(pl) - 80));                         // dopełnienie losowe
    CHECK(onion::createdMatches(pl, E));                                  // dopasowanie po echu
    CHECK(!onion::createdMatches(pl, E2));                                // inny CREATE: nie pasuje
    uint8_t E3[32];
    memcpy(E3, E, 32); E3[15] ^= 1;                                       // różnica w ostatnim bajcie echa
    CHECK(!onion::createdMatches(pl, E3));
    memcpy(E3, E, 32); E3[16] ^= 1;                                       // różnica poza echem: nieistotna
    CHECK(onion::createdMatches(pl, E3));
}

void test_net_ipv6_helpers() {
    uint8_t a[16], b[16];
    char s[48];
    const uint8_t expect[16] = { 0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 };
    CHECK(onion::parseIPv6("2001:db8::1", a) && memcmp(a, expect, 16) == 0);
    onion::formatIPv6(a, s, sizeof(s));
    if (strcmp(s, "2001:db8::1") != 0) Serial.printf("  info: formatIPv6 dało \"%s\"\n", s);
    CHECK(strcmp(s, "2001:db8::1") == 0);
    static const char* const cases[] = {                                  // zapis kanoniczny (RFC 5952) po parsowaniu i formatowaniu
        "::", "::1", "fd00::5", "2001:db8:0:1::1", "1:0:0:2::3", "1::2:0:0:3:4", "::2:3:4:5:6:7", "1:2:3:4:5:6::",
        "1:2:3:4:5:6:7:8", "2001:db8:0:1:1:1:1:1", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "fe80::1:2" };
    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        uint8_t x[16];
        CHECK(onion::parseIPv6(cases[i], x));
        onion::formatIPv6(x, s, sizeof(s));
        if (strcmp(s, cases[i]) != 0) Serial.printf("  info: \"%s\" -> \"%s\"\n", cases[i], s);
        CHECK(strcmp(s, cases[i]) == 0);
    }
    char small[8];                                                        // za mały bufor: obcina, ale kończy zerem
    onion::formatIPv6(expect, small, sizeof(small));
    CHECK(strcmp(small, "2001:db") == 0);
    CHECK(onion::parseIPv6("fd00::5", b) && b[0] == 0xfd && b[15] == 5 && ct_allZero(b + 1, 14));
    CHECK(onion::parseIPv6("::1", b) && b[15] == 1 && ct_allZero(b, 15));
    CHECK(onion::parseIPv6("2001:0db8:0000:0000:0000:0000:0000:0001", b) && memcmp(a, b, 16) == 0);   // zapis pełny = skrócony
    CHECK(!onion::parseIPv6("192.168.1.1", b));                           // IPv4 odrzucone
    CHECK(!onion::parseIPv6("", b));
    CHECK(!onion::parseIPv6("nie-adres", b));
    CHECK(!onion::parseIPv6("2001:db8::1::2", b));                        // dwa "::"
    CHECK(!onion::parseIPv6(nullptr, b));
}

void test_net_alloc_circuit_id() {
    ct_idCalls = 0;
    uint32_t id = onion::allocCircuitId(ct_idBusy5, nullptr);             // pierwsze 5 losowań "zajęte"
    CHECK(id != 0 && ct_idCalls == 6);
    CHECK(onion::allocCircuitId(ct_idAlways, nullptr) == 0);              // wszystko zajęte: poddaje się po 64 próbach
    uint32_t a = onion::allocCircuitId(nullptr, nullptr), b = onion::allocCircuitId(nullptr, nullptr);
    CHECK(a != 0 && b != 0 && a != b);                                    // bez callbacku też działa
    onion::setEntropySource(ct_failRng);
    CHECK(onion::allocCircuitId(nullptr, nullptr) == 0);                  // brak entropii: 0, nie przewidywalny id
    onion::setEntropySource(nullptr);
}

static void ct_feed(onion::DataRecordBuf* f, const uint8_t* d, size_t n) {
    memcpy(f->writePtr(), d, n);
    f->commit(n);
}

void test_net_data_records() {
    std::unique_ptr<onion::DataRecordBuf> f(new onion::DataRecordBuf);
    CHECK(f->check() == 0 && f->have == 0 && f->space() == onion::DATA_HEADER_SIZE + onion::MAX_DATA_SIZE);

    uint8_t rec[3 + 10];                                                 // jeden rekord dostarczany po kawałku
    rec[0] = onion::T_DATA;
    onion::putBe16(rec + 1, 10);
    ct_rand(rec + 3, 10);
    ct_feed(f.get(), rec, 1);      CHECK(f->check() == 0);               // sam typ
    ct_feed(f.get(), rec + 1, 2);  CHECK(f->check() == 0);               // nagłówek bez danych
    ct_feed(f.get(), rec + 3, 5);  CHECK(f->check() == 0);               // połowa danych
    ct_feed(f.get(), rec + 8, 5);  CHECK(f->check() == 1);
    CHECK(f->recordLen() == 13 && f->dataLen() == 10);
    CHECK(memcmp(f->data(), rec + 3, 10) == 0 && memcmp(f->record(), rec, 13) == 0);
    f->pop();
    CHECK(f->have == 0 && f->check() == 0);

    uint8_t two[3 + 3 + 3 + 4];                                          // dwa rekordy naraz
    two[0] = onion::T_DATA; onion::putBe16(two + 1, 3);     memcpy(two + 3, "abc", 3);
    two[6] = onion::T_DATA; onion::putBe16(two + 7, 4);     memcpy(two + 9, "wxyz", 4);
    ct_feed(f.get(), two, sizeof(two));
    CHECK(f->check() == 1 && f->dataLen() == 3 && memcmp(f->data(), "abc", 3) == 0);
    f->pop();
    CHECK(f->check() == 1 && f->dataLen() == 4 && memcmp(f->data(), "wxyz", 4) == 0);
    f->pop();
    CHECK(f->check() == 0 && f->have == 0);

    uint8_t empty[3] = { onion::T_DATA, 0, 0 };                          // pusty rekord jest poprawny
    ct_feed(f.get(), empty, 3);
    CHECK(f->check() == 1 && f->dataLen() == 0);
    f->pop();

    uint8_t badType[3] = { 0x99, 0, 1 };                                 // zły typ
    ct_feed(f.get(), badType, 3);
    CHECK(f->check() == -1);
    f->have = 0;

    uint8_t tooLong[3] = { onion::T_DATA, 0, 0 };                        // 491 B > MAX_DATA_SIZE
    onion::putBe16(tooLong + 1, onion::MAX_DATA_SIZE + 1);
    ct_feed(f.get(), tooLong, 3);
    CHECK(f->check() == -1);
    f->have = 0;

    uint8_t maxRec[onion::DATA_HEADER_SIZE + onion::MAX_DATA_SIZE];      // dokładnie pełna komórka mieści się w buforze
    maxRec[0] = onion::T_DATA;
    onion::putBe16(maxRec + 1, onion::MAX_DATA_SIZE);
    ct_rand(maxRec + 3, onion::MAX_DATA_SIZE);
    ct_feed(f.get(), maxRec, 3);
    CHECK(f->check() == 0);
    ct_feed(f.get(), maxRec + 3, onion::MAX_DATA_SIZE);
    CHECK(f->check() == 1 && f->space() == 0 && memcmp(f->data(), maxRec + 3, onion::MAX_DATA_SIZE) == 0);
    f->pop();
    CHECK(f->have == 0 && f->space() == sizeof(maxRec));
}

void test_net_key_storage_in_nvs() {
    Preferences p;                                                       // czysty start
    CHECK(p.begin("onion-test", false));
    p.clear();
    p.end();

    uint8_t priv1[32], pub1[32], priv2[32], pub2[32], base[32] = { 9 }, chk[32];
    CHECK(onion::loadOrCreateKey("onion-test", priv1, pub1));            // pierwszy raz: tworzy
    CHECK(onion::dh(priv1, base, chk) && memcmp(chk, pub1, 32) == 0);    // pub zgodny z priv
    CHECK(onion::loadOrCreateKey("onion-test", priv2, pub2));            // drugi raz: wczytuje te same
    CHECK(memcmp(priv1, priv2, 32) == 0 && memcmp(pub1, pub2, 32) == 0);

    CHECK(p.begin("onion-test", false));                                 // uszkodzony klucz publiczny jest wykrywany
    uint8_t bad[32];
    memcpy(bad, pub1, 32); bad[0] ^= 1;
    CHECK(p.putBytes("pub", bad, 32) == 32);
    p.end();
    CHECK(onion::loadOrCreateKey("onion-test", priv2, pub2));
    CHECK(memcmp(pub2, pub1, 32) != 0 || memcmp(priv2, priv1, 32) != 0); // wygenerowano nową parę
    CHECK(onion::dh(priv2, base, chk) && memcmp(chk, pub2, 32) == 0);

    CHECK(p.begin("onion-test", false));
    p.clear();
    p.end();
}


// testy z serwerem
void test_register_returns_ipv6() {
    IPAddress addr;
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, KEY_A, &addr));
    CHECK(addr.type() == IPv6);
    CHECK(addr != IPAddress(IPv6));                                     // nie ::
}

void test_register_rejects_bad_arguments() {
    CHECK(!directoryRegisterNode(DIRECTORY, NodeKind::Unknown, 8080, KEY_A));   // odrzucone lokalnie
    CHECK(!directoryRegisterNode(DIRECTORY, NodeKind::Relay, 0, KEY_A));
    CHECK(!directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, nullptr));
}

void test_fetch_contains_registered() {
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, KEY_A));
    Relay out[20];
    size_t n = directoryFetchNodes(DIRECTORY, out, 20, NodeKind::Relay);
    CHECK(n >= 1);
    bool found = false;
    for (size_t i = 0; i < n; i++) {
        CHECK(out[i].kind == NodeKind::Relay);            // filtr działa
        if (memcmp(out[i].pub, KEY_A, 32) == 0) found = true;
    }
    CHECK(found);
}

void test_fetch_filters_and_limit() {
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, KEY_A));
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Service, 9001, KEY_B));
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Service, 9002, KEY_C));

    Relay out[20];
    size_t n = directoryFetchNodes(DIRECTORY, out, 20, NodeKind::Service);
    bool foundB = false, foundC = false, foundA = false;
    for (size_t i = 0; i < n; i++) {
        CHECK(out[i].kind == NodeKind::Service);
        if (memcmp(out[i].pub, KEY_A, 32) == 0) foundA = true;
        if (memcmp(out[i].pub, KEY_B, 32) == 0) { foundB = true; CHECK(out[i].port == 9001); }
        if (memcmp(out[i].pub, KEY_C, 32) == 0) { foundC = true; CHECK(out[i].port == 9002); }
    }
    CHECK(foundB && foundC && !foundA);

    CHECK(directoryFetchNodes(DIRECTORY, out, 20) >= 3);                // bez filtra: wszystkie
    CHECK(directoryFetchNodes(DIRECTORY, out, 2) == 2);                 // limit max po stronie serwera
    CHECK(directoryFetchNodes(DIRECTORY, out, 0) == 0);
    CHECK(directoryFetchNodes(DIRECTORY, nullptr, 5) == 0);
}

void test_heartbeat() {
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, KEY_A));
    CHECK(directorySendHeartbeat(DIRECTORY, KEY_A));
    CHECK(!directorySendHeartbeat(DIRECTORY, KEY_UNKNOWN));             // serwer: nieznany węzeł
    CHECK(!directorySendHeartbeat(DIRECTORY, nullptr));
}

static bool rawDirectoryRequest(const uint8_t* req, size_t len, uint8_t& status) {
    RelayConnection c;
    if (!c.open(DIRECTORY.ip, DIRECTORY.port, 3000)) return false;
    return c.writeAll(req, len) && c.readExact(&status, 1, 3000);
}

void test_directory_rejects_malformed_requests() {
    uint8_t st = 0xFF;
    const uint8_t badOp[1] = { 'X' };
    CHECK(rawDirectoryRequest(badOp, 1, st) && st == 1);                // 1 = zle zapytanie

    uint8_t badKind[36] = { 'R', 7, 0x1F, 0x90 };                       // kind 7
    memset(badKind + 4, 0x55, 32);
    CHECK(rawDirectoryRequest(badKind, sizeof(badKind), st) && st == 1);

    uint8_t badPort[36] = { 'R', 0, 0, 0 };                             // port 0
    memset(badPort + 4, 0x55, 32);
    CHECK(rawDirectoryRequest(badPort, sizeof(badPort), st) && st == 1);

    const uint8_t badList[3] = { 'L', 9, 5 };                           // kind 9
    CHECK(rawDirectoryRequest(badList, sizeof(badList), st) && st == 1);

    {   // urwane zapytanie: serwer ma je zignorować i dalej działać
        RelayConnection c;
        CHECK(c.open(DIRECTORY.ip, DIRECTORY.port, 3000));
        const uint8_t partial[10] = { 'R', 0, 0x1F, 0x90, 1, 2, 3, 4, 5, 6 };
        CHECK(c.writeAll(partial, sizeof(partial)));
        c.close();
    }
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, KEY_A));
    CHECK(directorySendHeartbeat(DIRECTORY, KEY_A));
}

void test_client_register_and_heartbeat() {
    DirectoryClient c(DIRECTORY, NodeKind::Service, 9000, KEY_A, 1000);
    CHECK(c.registerNow());
    CHECK(c.isRegistered());
    CHECK(c.addressSeenByServer().type() == IPv6);
    delay(1100);
    c.update();                                                         // heartbeat
    CHECK(c.isRegistered());
    Relay out[5];
    CHECK(c.fetchNodes(out, 5) >= 1);
}

void test_client_unreachable_server() {
    DirectoryServer dead;
    CHECK(dead.set(DIRECTORY_HOST, DIRECTORY_PORT + 1));                // nikt nie słucha
    uint32_t t0 = millis();
    DirectoryClient c(dead, NodeKind::Relay, 8080, KEY_A, 1000);
    CHECK(!c.registerNow());
    CHECK(!c.isRegistered());
    CHECK(!directorySendHeartbeat(dead, KEY_A));
    Relay out[2];
    CHECK(directoryFetchNodes(dead, out, 2) == 0);
    CHECK(millis() - t0 < 4 * 5500);                                   // 4 operacje, każda z timeoutem 5 s
}

// testy biblioteki TCP (RelayConnection)
// Wymagają tcp_test_server.py. Protokół: ramka = [op:1][len:1][payload:len]
//   'E' echo | 'C' serwer zamyka | 'S' [n][interwał*10ms] serwer sam sypie n ramek
//   z licznikiem | 'I' statystyki serwera "aktywne,zamknięte_grzecznie,wszystkie"

static bool tcpOpen(RelayConnection& c, uint16_t port = TCP_TEST_PORT, uint32_t timeoutMs = 5000) {
    IPAddress ip;
    if (!networkParseIPv6(TCP_TEST_HOST, ip)) return false;
    if (!c.open(ip, port, timeoutMs)) return false;
    c.setNoDelay(true);
    c.setTimeout(1000);
    return true;
}

static void fillPattern(uint8_t* b, size_t n, uint8_t seed) {
    for (size_t i = 0; i < n; i++) b[i] = (uint8_t)(seed + i * 7);
}

static bool sendFrame(RelayConnection& c, char op, const uint8_t* p, uint8_t len) {
    uint8_t buf[2 + 255];                     // jedna ramka = jeden write
    buf[0] = (uint8_t)op;
    buf[1] = len;
    if (len) memcpy(buf + 2, p, len);
    return c.writeAll(buf, 2 + len);
}

static bool recvFrame(RelayConnection& c, char& op, uint8_t* p, uint8_t& len, uint32_t timeoutMs = 3000) {
    uint8_t h[2];
    if (!c.readExact(h, 2, timeoutMs)) return false;
    op = (char)h[0];
    len = h[1];
    return len == 0 || c.readExact(p, len, timeoutMs);
}

static bool echoOnce(RelayConnection& c, const uint8_t* p, uint8_t len) {
    uint8_t rx[255];
    char op;
    uint8_t rlen;
    if (!sendFrame(c, 'E', p, len)) return false;
    if (!recvFrame(c, op, rx, rlen)) return false;
    return op == 'E' && rlen == len && (len == 0 || memcmp(rx, p, len) == 0);
}

static bool tcpStats(RelayConnection& c, TcpSrvStats& s) {
    uint8_t b[256];
    char op;
    uint8_t len;
    if (!sendFrame(c, 'I', nullptr, 0) || !recvFrame(c, op, b, len) || op != 'I') return false;
    b[len] = 0;
    return sscanf((char*)b, "%d,%d,%d", &s.active, &s.graceful, &s.total) == 3;
}

// Czyta n ramek 'S' i sprawdza, że liczniki idą 0..n-1 bez dziur i w kolejności.
static bool readPushFrames(RelayConnection& c, int n, uint32_t timeoutMs) {
    for (int i = 0; i < n; i++) {
        uint8_t b[255];
        char op;
        uint8_t len;
        if (!recvFrame(c, op, b, len, timeoutMs) || op != 'S' || len != 4) return false;
        uint32_t v = ((uint32_t)b[0] << 24) | ((uint32_t)b[1] << 16) | ((uint32_t)b[2] << 8) | b[3];
        if (v != (uint32_t)i) return false;
    }
    return true;
}

static bool tcpServerUp() {
    RelayConnection c;
    uint8_t p[1] = { 1 };
    return tcpOpen(c, TCP_TEST_PORT, 3000) && echoOnce(c, p, 1);
}

void test_tcp_open_close() {
    RelayConnection c;
    CHECK(!c.connected());
    CHECK(tcpOpen(c));
    CHECK(c.connected());
    CHECK(c.remotePort() == TCP_TEST_PORT);
    IPAddress ip;
    CHECK(networkParseIPv6(TCP_TEST_HOST, ip));
    CHECK(c.remoteIP() == ip);

    c.close();
    CHECK(!c.connected());
    c.close();                                   // podwójny close nie szkodzi

    CHECK(tcpOpen(c));                           // ten sam obiekt otwiera się ponownie
    CHECK(tcpOpen(c));                           // open() na otwartym zamyka stare i otwiera nowe
    uint8_t p[3] = { 1, 2, 3 };
    CHECK(echoOnce(c, p, 3));
    c.close();

    Relay r;                                     // przeciążenie open(const Relay&)
    r.ip = ip;
    r.port = TCP_TEST_PORT;
    r.kind = NodeKind::Relay;
    CHECK(c.open(r, 3000));
    CHECK(echoOnce(c, p, 3));
    c.close();
}

void test_tcp_open_rejects() {
    RelayConnection c;
    CHECK(!c.open(IPAddress(192, 168, 1, 1), TCP_TEST_PORT, 1000));   // IPv4 odrzucone
    CHECK(!c.connected());

    uint32_t t0 = millis();
    CHECK(!tcpOpen(c, TCP_TEST_PORT + 1, 2000));                       // nikt nie słucha
    CHECK(millis() - t0 < 3500);                                       // timeout respektowany
    CHECK(!c.connected());

    CHECK(tcpOpen(c));                                                 // obiekt nadal używalny
    c.close();
}

void test_tcp_echo() {
    RelayConnection c;
    CHECK(tcpOpen(c));
    uint8_t p[255];
    CHECK(echoOnce(c, p, 0));                                          // pusty payload
    fillPattern(p, 1, 1);
    CHECK(echoOnce(c, p, 1));
    fillPattern(p, 255, 9);
    CHECK(echoOnce(c, p, 255));                                        // maksymalna ramka
    const uint8_t bin[6] = { 0, 255, 0, 13, 10, 0 };                   // 0x00/CR/LF w środku
    CHECK(echoOnce(c, bin, 6));
}

void test_tcp_bulk_and_pipelining() {
    RelayConnection c;
    CHECK(tcpOpen(c));
    uint8_t p[200], rx[255];

    uint32_t t0 = millis();
    bool ok = true;
    for (int i = 0; i < 100 && ok; i++) {                              // 100 x 200 B = 20 KB
        fillPattern(p, 200, i);
        ok = echoOnce(c, p, 200);
    }
    CHECK(ok);
    Serial.printf("  info: 20 KB echo w %lu ms\n", (unsigned long)(millis() - t0));

    // pipelining: 20 ramek bez czytania odpowiedzi, potem odbiór po kolei
    for (int i = 0; i < 20; i++) {
        fillPattern(p, 100, i);
        CHECK(sendFrame(c, 'E', p, 100));
    }
    for (int i = 0; i < 20; i++) {
        char op;
        uint8_t len;
        fillPattern(p, 100, i);
        bool got = recvFrame(c, op, rx, len);
        CHECK(got && op == 'E' && len == 100 && memcmp(rx, p, 100) == 0);
        if (!got) break;
    }
    CHECK(c.available() == 0);
}

void test_tcp_stream_interface() {
    RelayConnection c;
    CHECK(tcpOpen(c));
    CHECK(c.available() == 0);
    CHECK(c.peek() == -1);
    CHECK(c.read() == -1);

    c.write((uint8_t)'E');                                             // write(uint8_t)
    c.write((uint8_t)3);
    c.write((const uint8_t*)"xyz", 3);                                 // write(buf, len)
    uint32_t t0 = millis();
    while (c.available() < 5 && millis() - t0 < 2000) delay(5);
    CHECK(c.available() == 5);
    CHECK(c.peek() == 'E');                                            // peek nie zjada
    CHECK(c.peek() == 'E');
    CHECK(c.read() == 'E');
    CHECK(c.read() == 3);
    char buf[4] = { 0 };
    CHECK(c.readBytes(buf, 3) == 3);                                   // Stream::readBytes
    CHECK(strcmp(buf, "xyz") == 0);
    CHECK(c.available() == 0);
}

void test_tcp_flush_keeps_rx_data() {
    // flush() ma czekać na wysyłkę, a NIE wyrzucać danych odebranych
    RelayConnection c;
    CHECK(tcpOpen(c));
    const uint8_t p[3] = { 'a', 'b', 'c' };
    CHECK(sendFrame(c, 'E', p, 3));
    CHECK(c.waitReadable(2000));
    uint32_t t0 = millis();
    while (c.available() < 5 && millis() - t0 < 2000) delay(5);
    CHECK(c.available() == 5);
    c.flush();
    CHECK(c.available() == 5);
    uint8_t rx[8];
    char op;
    uint8_t len;
    CHECK(recvFrame(c, op, rx, len) && op == 'E' && len == 3 && memcmp(rx, p, 3) == 0);
}

void test_tcp_readexact_timeout() {
    RelayConnection c;
    CHECK(tcpOpen(c));
    uint8_t b[4];
    uint32_t t0 = millis();
    CHECK(!c.readExact(b, 4, 500));                                    // nic nie nadchodzi
    uint32_t dt = millis() - t0;
    CHECK(dt >= 450 && dt <= 900);
    CHECK(c.connected());                                              // timeout != rozłączenie
    CHECK(c.readAvailable(b, sizeof(b)) == 0);
    uint8_t p[10];
    fillPattern(p, 10, 3);
    CHECK(echoOnce(c, p, 10));                                         // i połączenie działa dalej
}

void test_tcp_server_closes_connection() {
    RelayConnection c;
    CHECK(tcpOpen(c));
    uint8_t p[2] = { 7, 8 };
    CHECK(echoOnce(c, p, 2));

    CHECK(sendFrame(c, 'C', nullptr, 0));                              // serwer zamyka
    CHECK(c.waitReadable(3000));                                       // EOF budzi select()
    delay(50);
    CHECK(c.available() == 0);
    CHECK(!c.connected());

    uint8_t b[1];
    uint32_t t0 = millis();
    CHECK(!c.readExact(b, 1, 3000));
    CHECK(millis() - t0 < 500);                                        // wykryte od razu, bez czekania na timeout
    CHECK(!c.writeAll(b, 1, 1000));
    CHECK(c.readAvailable(b, 1) == 0);

    CHECK(tcpOpen(c));                                                 // reconnect na tym samym obiekcie
    CHECK(echoOnce(c, p, 2));
}

void test_tcp_server_push() {
    // dane, o które nie prosiliśmy, mają dotrzeć w całości i w kolejności
    RelayConnection c;
    CHECK(tcpOpen(c));
    const uint8_t cfg[2] = { 10, 5 };                                  // 10 ramek co 50 ms
    CHECK(sendFrame(c, 'S', cfg, 2));
    CHECK(c.waitReadable(2000));
    CHECK(readPushFrames(c, 10, 3000));
    uint8_t p[4] = { 1, 2, 3, 4 };
    CHECK(echoOnce(c, p, 4));
}

void test_tcp_graceful_close() {
    RelayConnection ctl;                                               // kanał kontrolny do statystyk serwera
    CHECK(tcpOpen(ctl));
    TcpSrvStats s0, s1;
    CHECK(tcpStats(ctl, s0));
    {
        RelayConnection c;
        CHECK(tcpOpen(c));
        uint8_t p[4] = { 1, 2, 3, 4 };
        CHECK(echoOnce(c, p, 4));
        CHECK(tcpStats(ctl, s1));
        CHECK(s1.active == s0.active + 1);

        uint32_t t0 = millis();
        CHECK(c.closeGracefully(3000));
        CHECK(millis() - t0 < 1500);
        CHECK(!c.connected());
    }
    delay(200);
    CHECK(tcpStats(ctl, s1));
    CHECK(s1.active == s0.active);
    CHECK(s1.graceful == s0.graceful + 1);                             // serwer widział FIN, nie RST
    CHECK(s1.total == s0.total + 1);
    {
        // zamknięcie z odpowiedzią "w drodze" (nieodebrany echo-reply)
        RelayConnection c;
        CHECK(tcpOpen(c));
        uint8_t p[100];
        fillPattern(p, 100, 1);
        CHECK(sendFrame(c, 'E', p, 100));
        CHECK(c.closeGracefully(3000));
    }
    delay(200);
    CHECK(tcpStats(ctl, s1));
    CHECK(s1.graceful == s0.graceful + 2);
    CHECK(s1.active == s0.active);
    {
        RelayConnection c;                                             // nigdy nie otwarte
        CHECK(c.closeGracefully(500));
    }
}

void test_tcp_socket_options() {
    RelayConnection c;
    CHECK(!c.setKeepAlive(true));                                      // bez połączenia -> false
    CHECK(tcpOpen(c));
    CHECK(c.setKeepAlive(true, 5, 2, 3));

    int fd = c.client().fd();
    int v = 0;
    socklen_t l = sizeof(v);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &v, &l) == 0 && v != 0);   // lwIP zwraca maskę SOF_KEEPALIVE (8), nie 1
    l = sizeof(v);
    CHECK(getsockopt(fd, IPPROTO_TCP, TCP_KEEPIDLE, &v, &l) == 0 && v == 5);
    l = sizeof(v);
    CHECK(getsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &v, &l) == 0 && v == 2);
    l = sizeof(v);
    CHECK(getsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &v, &l) == 0 && v == 3);
    l = sizeof(v);
    CHECK(getsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &v, &l) == 0 && v != 0);

    uint8_t p[5] = { 1, 2, 3, 4, 5 };
    CHECK(echoOnce(c, p, 5));
    CHECK(c.setKeepAlive(false));
    l = sizeof(v);
    CHECK(getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &v, &l) == 0 && v == 0);
    CHECK(echoOnce(c, p, 5));
}

void test_tcp_multiple_connections() {
    const int N = 5;
    RelayConnection ctl;
    CHECK(tcpOpen(ctl));
    TcpSrvStats s0, s1;
    CHECK(tcpStats(ctl, s0));

    RelayConnection c[N];
    for (int i = 0; i < N; i++) CHECK(tcpOpen(c[i]));
    CHECK(tcpStats(ctl, s1));
    CHECK(s1.active == s0.active + N);

    // przeplatany ruch, odpowiedzi odbierane w odwrotnej kolejności niż wysyłka:
    // każde połączenie musi dostać wyłącznie swoje dane
    for (int round = 0; round < 20; round++) {
        uint8_t p[N][100];
        uint8_t len[N];
        for (int i = 0; i < N; i++) {
            len[i] = 10 + i * 20;
            fillPattern(p[i], len[i], i * 16 + round);
            CHECK(sendFrame(c[i], 'E', p[i], len[i]));
        }
        for (int i = N - 1; i >= 0; i--) {
            uint8_t rx[255], rlen;
            char op;
            bool got = recvFrame(c[i], op, rx, rlen);
            CHECK(got && op == 'E' && rlen == len[i] && memcmp(rx, p[i], len[i]) == 0);
        }
    }

    for (int i = 0; i < N; i++) c[i].close();
    delay(300);
    CHECK(tcpStats(ctl, s1));
    CHECK(s1.active == s0.active);
}

void test_tcp_socket_limit_and_reuse() {
    const int MAXN = 12;
    RelayConnection c[MAXN];
    int opened = 0;
    while (opened < MAXN && tcpOpen(c[opened], TCP_TEST_PORT, 2000)) opened++;
    Serial.printf("  info: jednocześnie otwarto %d połączeń (limit lwIP/serwera)\n", opened);
    CHECK(opened >= 5);

    for (int i = 0; i < opened; i++) c[i].close();
    delay(300);
    CHECK(tcpOpen(c[0]));                                              // gniazda zwolnione
    uint8_t p[2] = { 1, 2 };
    CHECK(echoOnce(c[0], p, 2));
}

void test_tcp_open_close_cycles_no_leak() {
    RelayConnection c;
    uint8_t p[8];
    fillPattern(p, 8, 5);
    CHECK(tcpOpen(c));                                                 // rozgrzewka (alokacje jednorazowe)
    CHECK(echoOnce(c, p, 8));
    c.close();
    delay(200);

    uint32_t heap0 = ESP.getFreeHeap();
    for (int i = 0; i < 15; i++) {
        CHECK(tcpOpen(c));
        CHECK(echoOnce(c, p, 8));
        if (i % 2) c.close(); else c.closeGracefully(1000);
    }
    delay(300);
    int32_t used = (int32_t)heap0 - (int32_t)ESP.getFreeHeap();
    Serial.printf("  info: 15 cykli open/close, różnica sterty: %ld B\n", (long)used);
    CHECK(used < 8192);                                                // TIME_WAIT-y mieszczą się w tym budżecie
}

//heartbeat (blokujące zapytanie TCP do katalogu) przy otwartych połączeniach TCP

void test_tcp_heartbeat_blocking_with_open_connections() {
    RelayConnection c[3];
    for (int i = 0; i < 3; i++) CHECK(tcpOpen(c[i]));
    uint8_t p[16];
    fillPattern(p, 16, 2);
    for (int i = 0; i < 3; i++) CHECK(echoOnce(c[i], p, 16));

    DirectoryClient dc(DIRECTORY, NodeKind::Service, 9000, KEY_A, 1000);
    CHECK(dc.registerNow());
    CHECK(dc.isRegistered());
    delay(1050);                                                       // połączenia stoją bezczynnie

    // serwer sypie 50 ramek przez ~1 s, a my właśnie robimy blokujący heartbeat (własne połączenie TCP)
    const uint8_t cfg[2] = { 50, 2 };
    CHECK(sendFrame(c[0], 'S', cfg, 2));
    uint32_t t0 = millis();
    dc.update();
    Serial.printf("  info: update() (heartbeat) trwał %lu ms\n", (unsigned long)(millis() - t0));
    CHECK(dc.isRegistered());
    CHECK(directorySendHeartbeat(DIRECTORY, KEY_A));               // i bezpośrednie wywołanie

    CHECK(readPushFrames(c[0], 50, 3000));                             // nic nie zginęło w trakcie heartbeatu
    for (int i = 0; i < 3; i++) CHECK(c[i].connected() && echoOnce(c[i], p, 16));

    // drugi okres: połączenia bezczynne > 1 s, kolejny heartbeat
    delay(1100);
    dc.update();
    CHECK(dc.isRegistered());
    for (int i = 0; i < 3; i++) CHECK(c[i].connected() && echoOnce(c[i], p, 16));
}

struct HbCtx {
    std::atomic<int>  ok{0}, fail{0};
    std::atomic<bool> stop{false}, done{false};
};

static void hbTask(void* arg) {
    auto* h = static_cast<HbCtx*>(arg);
    while (!h->stop) {
        if (directorySendHeartbeat(DIRECTORY, KEY_A)) h->ok++; else h->fail++;
        vTaskDelay(pdMS_TO_TICKS(250));
    }
    h->done = true;
    vTaskDelete(nullptr);
}

void test_tcp_traffic_during_background_heartbeat_task() {
    // heartbeat w osobnym tasku (każde wywołanie ma własne połączenie), a loop() intensywnie używa 3 połączeń
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, KEY_A));
    static HbCtx hb;
    hb.ok = 0; hb.fail = 0; hb.stop = false; hb.done = false;

    RelayConnection c[3];
    for (int i = 0; i < 3; i++) CHECK(tcpOpen(c[i]));
    Serial.printf("wybrany HB_CORE: %i\n", HB_CORE);
    CHECK(xTaskCreatePinnedToCore(hbTask, "hb", 8192, &hb, 1, nullptr, HB_CORE) == pdPASS);

    int echoFail = 0, rounds = 0;
    uint32_t maxRtt = 0, t0 = millis();
    while (millis() - t0 < 4000) {
        for (int i = 0; i < 3; i++) {
            uint8_t p[64];
            fillPattern(p, 64, rounds + i);
            uint32_t a = millis();
            if (!echoOnce(c[i], p, 64)) echoFail++;
            uint32_t rtt = millis() - a;
            if (rtt > maxRtt) maxRtt = rtt;
        }
        rounds++;
        delay(5);
    }
    hb.stop = true;
    uint32_t w = millis();
    while (!hb.done && millis() - w < 8000) delay(20);

    Serial.printf("  info: %d rund echo, max RTT %lu ms, heartbeaty ok=%d fail=%d\n",
                  rounds, (unsigned long)maxRtt, hb.ok.load(), hb.fail.load());
    CHECK(hb.done);
    CHECK(echoFail == 0);
    CHECK(rounds >= 20);
    CHECK(hb.ok >= 5);
    CHECK(hb.fail == 0);
    CHECK(maxRtt < 2000);
}

struct ConnWorker {
    RelayConnection   conn;
    int               id = 0;
    std::atomic<int>  rounds{0}, fail{0};
    std::atomic<bool> stop{false}, done{false};
};

static void connTask(void* arg) {
    auto* w = static_cast<ConnWorker*>(arg);
    if (!tcpOpen(w->conn)) {
        w->fail++;
    } else {
        uint8_t p[120];
        while (!w->stop) {
            uint8_t len = 20 + w->id * 30;
            fillPattern(p, len, w->rounds + w->id);
            if (!echoOnce(w->conn, p, len)) { w->fail++; break; }
            w->rounds++;
            vTaskDelay(pdMS_TO_TICKS(10));
        }
        w->conn.closeGracefully(1000);
    }
    w->done = true;
    vTaskDelete(nullptr);
}

void test_tcp_task_per_connection_with_heartbeat() {
    // architektura z zaleceniem: 1 połączenie = 1 task; loop() robi w tym czasie heartbeaty
    CHECK(directoryRegisterNode(DIRECTORY, NodeKind::Relay, 8080, KEY_A));
    static ConnWorker w[3];
    Serial.printf("wybrany HB_CORE: %i\n", HB_CORE);
    for (int i = 0; i < 3; i++) {
        w[i].id = i;
        w[i].rounds = 0; w[i].fail = 0; w[i].stop = false; w[i].done = false;
        CHECK(xTaskCreatePinnedToCore(connTask, "conn", 6144, &w[i], 1, nullptr, HB_CORE) == pdPASS);
    }

    int hbOk = 0, hbFail = 0;
    uint32_t t0 = millis();
    while (millis() - t0 < 3500) {
        if (directorySendHeartbeat(DIRECTORY, KEY_A)) hbOk++; else hbFail++;
        delay(400);
    }
    for (int i = 0; i < 3; i++) w[i].stop = true;
    uint32_t t1 = millis();
    while (millis() - t1 < 5000 && !(w[0].done && w[1].done && w[2].done)) delay(20);

    Serial.printf("  info: heartbeaty ok=%d fail=%d, rundy echo: %d/%d/%d\n",
                  hbOk, hbFail, w[0].rounds.load(), w[1].rounds.load(), w[2].rounds.load());
    CHECK(hbOk >= 5);
    CHECK(hbFail == 0);
    for (int i = 0; i < 3; i++) {
        CHECK(w[i].done);
        CHECK(w[i].fail == 0);
        CHECK(w[i].rounds >= 30);
    }
}

// =====================================================================================
// testy OnionNet.h po prawdziwym TCP/IPv6 (pętla zwrotna na własnym globalnym adresie): wymagają WiFi + IPv6
// =====================================================================================
static bool ct_loopback(onion::TcpListener& srv, onion::Tcp& cln, onion::Tcp& peer) {
    uint8_t me[16];
    if (!onion::ownGlobalIPv6(me)) return false;
    if (!cln.openTo(me, 9990, 2000)) return false;
    uint32_t t0 = millis();
    while (millis() - t0 < 2000) {
        if (srv.acceptInto(peer)) return true;
        delay(5);
    }
    return false;
}

void test_net_own_address() {
    uint8_t me[16];
    char s[48];
    CHECK(onion::ownGlobalIPv6(me));
    onion::formatIPv6(me, s, sizeof(s));
    Serial.printf("  info: własny adres IPv6: %s\n", s);
    CHECK(strchr(s, ':') != nullptr && !ct_allZero(me, 16));
}

void test_net_tcp_basics() {
    onion::TcpListener srv;
    CHECK(srv.begin(9990, 2));
    onion::Tcp cln, peer, none;
    CHECK(!cln.isOpen() && !cln.connected() && cln.available() == 0);
    CHECK(!srv.acceptInto(none) && !none.isOpen());                      // nikt nie czeka
    CHECK(ct_loopback(srv, cln, peer));
    CHECK(cln.isOpen() && peer.isOpen() && cln.connected() && peer.connected());

    uint8_t buf[16];
    const uint8_t msg[5] = { 1, 2, 3, 4, 5 };
    CHECK(peer.available() == 0 && peer.readBytes(buf, sizeof(buf)) == 0);   // brak danych to 0, nie błąd
    CHECK(cln.writeBytes(msg, 5) == 5);
    uint32_t t0 = millis();
    while (peer.available() < 5 && millis() - t0 < 2000) delay(5);
    CHECK(peer.available() == 5);
    CHECK(peer.readBytes(buf, sizeof(buf)) == 5 && memcmp(buf, msg, 5) == 0);
    CHECK(peer.readBytes(buf, sizeof(buf)) == 0);

    onion::Tcp moved(std::move(cln));                                    // własność gniazda przechodzi, nie kopiuje się
    CHECK(!cln.isOpen() && moved.isOpen());
    CHECK(moved.writeBytes(msg, 1) == 1);
    moved.stop();
    CHECK(!moved.isOpen() && !moved.connected() && moved.available() == 0);
    CHECK(moved.readBytes(buf, 1) == -1 && moved.writeBytes(msg, 1) == 0);

    int r = 1;                                                           // druga strona: najpierw bajt, potem koniec
    t0 = millis();
    CHECK(peer.available() >= 0);
    while (millis() - t0 < 3000) { r = peer.readBytes(buf, sizeof(buf)); if (r < 0) break; delay(5); }
    CHECK(r == -1 && !peer.connected());

    uint8_t me[16];                                                      // port bez nasłuchu: szybka odmowa
    CHECK(onion::ownGlobalIPv6(me));
    onion::Tcp bad;
    t0 = millis();
    CHECK(!bad.openTo(me, 9991, 2000));
    CHECK(millis() - t0 < 2500);
}

void test_net_cell_io_over_tcp() {
    onion::TcpListener srv;
    CHECK(srv.begin(9990, 2));
    onion::Tcp cln, peer;
    CHECK(ct_loopback(srv, cln, peer));
    if (!peer.isOpen()) return;

    std::unique_ptr<onion::CellRx> rx(new onion::CellRx);
    uint8_t payload[onion::CELL_PAYLOAD_SIZE];
    ct_rand(payload, sizeof(payload));

    // pełna komórka
    CHECK(onion::cellWrite(cln, 0xA1B2C3D4u, onion::CMD_RELAY, payload));
    CHECK(onion::cellWait(peer, *rx, 2000));
    CHECK(rx->cell.circuitId == 0xA1B2C3D4u && rx->cell.command == onion::CMD_RELAY);
    CHECK(memcmp(rx->cell.payload, payload, sizeof(payload)) == 0);

    // payload = nullptr daje losowe bajty, circuitId = 0 jest dozwolone (CREATE / odmowa)
    CHECK(onion::cellWrite(cln, 0, onion::CMD_DESTROY, nullptr));
    CHECK(onion::cellWait(peer, *rx, 2000));
    CHECK(rx->cell.circuitId == 0 && rx->cell.command == onion::CMD_DESTROY && !ct_allZero(rx->cell.payload, sizeof(payload)));

    // komórka dostarczona w kawałkach: cellPoll zwraca 0 aż do ostatniego bajtu
    onion::Cell raw;
    raw.circuitId = 99; raw.command = onion::CMD_CREATED;
    memcpy(raw.payload, payload, sizeof(payload));
    const uint8_t* rb = (const uint8_t*)&raw;
    CHECK(onion::netWriteAll(cln, rb, 100));
    delay(150);
    CHECK(onion::cellPoll(peer, *rx) == 0 && rx->have == 100);
    CHECK(onion::netWriteAll(cln, rb + 100, onion::CELL_SIZE - 100));
    CHECK(onion::cellWait(peer, *rx, 2000));
    CHECK(rx->cell.circuitId == 99 && memcmp(rx->cell.payload, payload, sizeof(payload)) == 0);

    // dwie komórki jedna za drugą zostają rozdzielone
    CHECK(onion::cellWrite(cln, 1, onion::CMD_RELAY, payload) && onion::cellWrite(cln, 2, onion::CMD_RELAY, payload));
    CHECK(onion::cellWait(peer, *rx, 2000) && rx->cell.circuitId == 1);
    CHECK(onion::cellWait(peer, *rx, 2000) && rx->cell.circuitId == 2);

    // timeout bez danych
    uint32_t t0 = millis();
    CHECK(!onion::cellWait(peer, *rx, 150));
    CHECK(millis() - t0 >= 140);

    // zapis kilku segmentów TCP: netWriteAll dostarcza całość
    static uint8_t big[1500], got[1500];
    ct_rand(big, sizeof(big));
    size_t have = 0;
    t0 = millis();
    CHECK(onion::netWriteAll(cln, big, sizeof(big)));
    while (have < sizeof(big) && millis() - t0 < 3000) {
        int n = peer.readBytes(got + have, sizeof(got) - have);
        if (n > 0) have += n; else delay(2);
    }
    CHECK(have == sizeof(big) && memcmp(got, big, sizeof(big)) == 0);

    // zamknięcie połączenia widać jako -1
    cln.stop();
    int r = 0;
    t0 = millis();
    while (r == 0 && millis() - t0 < 3000) { r = onion::cellPoll(peer, *rx); delay(5); }
    CHECK(r == -1);
}

void setup() {
    Serial.begin(115200);
    delay(500);

    Serial.println("=== TESTY OFFLINE ===");
    RUN(test_hex_roundtrip);
    RUN(test_hex_rejects_garbage);
    RUN(test_parse_ipv6);
    RUN(test_ipv6_from_bytes);
    RUN(test_decode_valid_node);
    RUN(test_decode_rejects_bad_nodes);

    Serial.println("\n=== TESTY KRYPTOGRAFII (OnionCrypto / OnionCircuit / OnionSeal) ===");
    RUN(test_crypto_random_source);
    RUN(test_crypto_sha256_hex_zeroize_errname);
    RUN(test_random_api_custom_source_and_blinding);
    RUN(test_crypto_x25519_rfc7748);
    RUN(test_crypto_keypair_hex_and_dh);
    RUN(test_crypto_dh_rejects_low_order_points);
    RUN(test_crypto_hkdf_hmac_kat);
    RUN(test_handshake_ok_and_keys_match);
    RUN(test_handshake_rejects_impostors_and_tampering);
    RUN(test_circuit_roundtrip_all_hops);
    RUN(test_circuit_layers_hide_content_and_vary);
    RUN(test_circuit_many_cells_counters_stay_in_sync);
    RUN(test_circuit_pipelined_cells);
    RUN(test_circuit_tamper_forward);
    RUN(test_circuit_tamper_backward);
    RUN(test_circuit_replay_drop_reorder_detected);
    RUN(test_circuit_session_limit);
    RUN(test_circuit_bad_arguments_and_wipe);
    RUN(test_circuit_real_handshake_end_to_end);
    RUN(test_e2e_key_id);
    RUN(test_e2e_handshake_then_data_roundtrip);
    RUN(test_e2e_pipelined_messages);
    RUN(test_e2e_hello_rejects_unexpected_parameters);
    RUN(test_e2e_rejects_wrong_service_and_fake_reply);
    RUN(test_e2e_tamper_zeroes_output_and_kills_session);
    RUN(test_e2e_replay_reorder_drop_detected);
    RUN(test_e2e_state_machine_rules);
    RUN(test_e2e_session_message_limit);
    RUN(test_e2e_replayed_hello_gets_fresh_keys);
    RUN(test_crypto_performance_info);

    Serial.println("\n=== TESTY OnionNet (offline) ===");
    RUN(test_net_be16_and_create_payload);
    RUN(test_net_created_payload_and_echo);
    RUN(test_net_ipv6_helpers);
    RUN(test_net_alloc_circuit_id);
    RUN(test_net_data_records);
    RUN(test_net_key_storage_in_nvs);

    Serial.println("\n=== TESTY Z SERWEREM ===");
    if (!networkConnectWiFiIPv6(WIFI_SSID, WIFI_PASSWORD)) {
        Serial.println("Brak WiFi/IPv6 - pomijam testy sieciowe");
        g_failed++;
    } else if (!DIRECTORY.set(DIRECTORY_HOST, DIRECTORY_PORT)) {
        Serial.println("Zly adres serwera katalogowego (wymagany literal IPv6)");
        g_failed++;
    } else {
        RUN(test_register_returns_ipv6);
        RUN(test_register_rejects_bad_arguments);
        RUN(test_fetch_contains_registered);
        RUN(test_fetch_filters_and_limit);
        RUN(test_heartbeat);
        RUN(test_directory_rejects_malformed_requests);
        RUN(test_client_register_and_heartbeat);
        RUN(test_client_unreachable_server);

        Serial.println("\n=== TESTY BIBLIOTEKI TCP (RelayConnection) ===");
        if (!tcpServerUp()) {
            Serial.printf("Brak serwera TCP [%s]:%u - uruchom: python3 tcp_test_server.py %u\n",
                          TCP_TEST_HOST, (unsigned)TCP_TEST_PORT, (unsigned)TCP_TEST_PORT);
            g_failed++;
        } else {
            RUN(test_tcp_open_close);
            RUN(test_tcp_open_rejects);
            RUN(test_tcp_echo);
            RUN(test_tcp_bulk_and_pipelining);
            RUN(test_tcp_stream_interface);
            RUN(test_tcp_flush_keeps_rx_data);
            RUN(test_tcp_readexact_timeout);
            RUN(test_tcp_server_closes_connection);
            RUN(test_tcp_server_push);
            RUN(test_tcp_graceful_close);
            RUN(test_tcp_socket_options);
            RUN(test_tcp_multiple_connections);
            RUN(test_tcp_socket_limit_and_reuse);
            RUN(test_tcp_open_close_cycles_no_leak);
            RUN(test_tcp_heartbeat_blocking_with_open_connections);
            RUN(test_tcp_traffic_during_background_heartbeat_task);
            RUN(test_tcp_task_per_connection_with_heartbeat);
        }

        Serial.println("\n=== TESTY OnionNet po TCP/IPv6 ===");
        if (!networkConnectWiFiIPv6(WIFI_SSID, WIFI_PASSWORD)) {
            Serial.println("Brak polaczenia z WiFi albo adresu IPv6");
            g_failed++;
        } else {
            RUN(test_net_own_address);
            RUN(test_net_tcp_basics);
            RUN(test_net_cell_io_over_tcp);
        }
    }

    Serial.printf("\n=== %d sprawdzen, %d nieudanych ===\n", g_checks, g_failed);
    Serial.println(g_failed == 0 ? "WSZYSTKO OK" : "SA BLEDY");
}

void loop() {}