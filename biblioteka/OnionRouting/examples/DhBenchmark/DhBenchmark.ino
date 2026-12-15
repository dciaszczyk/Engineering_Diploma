// DhBenchmark: porównanie czasu wymiany kluczy Diffie-Hellmana na Twoim ESP32 (mbedTLS, działa bez dodatków).
//
// Mierzy dla każdego algorytmu dwie operacje, z których składa się handshake hopa:
//   keygen : wygenerowanie pary kluczy (mnożenie punktu bazowego przez klucz prywatny)
//   shared : obliczenie wspólnego sekretu (mnożenie cudzego klucza publicznego przez nasz prywatny)
// Handshake hopa (Noise NK) to u każdej strony 1 keygen + 2 shared; budowa obwodu z N hopów to N takich
// handshake'ów jeden po drugim (klient i relay liczą na zmianę), więc "czas na hop" = 2*keygen + 4*shared.
//
// Algorytmy:
//   * Curve25519 (X25519) przez mbedTLS: to używa biblioteka OnionCrypto,
//   * ta sama operacja przez onion::generateKeypair() / onion::dh() (koszt naszej nakładki: przycinanie,
//     blinding, kontrola wyniku zerowego),
//   * P-256, secp256k1, Brainpool P-256r1, P-384, Curve448 (jeśli włączone w mbedTLS),
//   * ffdhe2048 (DH w ciele skończonym, RFC 7919), jeśli mbedTLS ma włączone MBEDTLS_DHM_C (w ESP-IDF domyślnie nie),
//   * Monocypher i libsodium, jeśli zainstalujesz biblioteki (wykrywane automatycznie, patrz niżej).
//
// Opcjonalnie zainstaluj: "Monocypher" (monocypher.h) i/lub libsodium z nagłówkiem <sodium.h>. Bez nich wiersze są pomijane.
// Pomiar bez WiFi mierzy czysty koszt obliczeń; z WiFi (WIFI_SSID) pokazuje koszt przy działającym radiu i przerwaniach.
//
// UWAGA O BEZPIECZEŃSTWIE jest wypisywana na końcu i w pliku INTEGRATION.md. Najkrócej: wszystkie poniższe
// krzywe dają ok. 128 bitów (poza P-384 ~192 i ffdhe2048 ~112), ale tylko X25519 daje klucz publiczny 32 B = 64 znaki hex,
// a alternatywy z listy mają ≥ 33 B. Szybszy może być więc co najwyżej inny kod dla TEGO SAMEGO X25519.
#include <WiFi.h>
#include <esp_random.h>
#include <mbedtls/version.h>
#include <mbedtls/ecp.h>
#include <mbedtls/ecdh.h>
#include <mbedtls/bignum.h>
#include <mbedtls/dhm.h>
#include <OnionCrypto.h>
#include <OnionRandom.h>

#if __has_include(<monocypher.h>)
#include <monocypher.h>
#define HAVE_MONOCYPHER 1
#else
#define HAVE_MONOCYPHER 0
#endif
#if __has_include(<sodium.h>)
#include <sodium.h>
#define HAVE_LIBSODIUM 1
#else
#define HAVE_LIBSODIUM 0
#endif

// ===== KONFIGURACJA =====
const char*    WIFI_SSID    = "";        // puste = bez WiFi
const char*    WIFI_PASS    = "";
const uint32_t MIN_TOTAL_MS = 1500;      // każdy pomiar trwa co najmniej tyle (lub MAX_ITERS powtórzeń)
const int      MIN_ITERS    = 3;
const int      MAX_ITERS    = 30;
// ========================

struct Stats {
    int    n = 0;
    double sum = 0, mn = 1e12, mx = 0;
    void   add(double ms) { n++; sum += ms; if (ms < mn) mn = ms; if (ms > mx) mx = ms; }
    double avg() const { return n ? sum / n : 0; }
};

struct Row {
    const char* name;
    bool        ok;            // algorytm dostępny i uzgodnił ten sam sekret po obu stronach
    const char* note;          // powód braku / uwaga
    const char* interop;       // dla innych implementacji X25519: zgodność wyników z mbedTLS
    size_t      pubBytes;      // długość klucza publicznego na łączu
    Stats       keygen, shared;
};

static const int MAX_ROWS = 16;
static Row rows[MAX_ROWS];
static int nRows = 0;

// RNG tylko do pomiaru czasu (szybki, bez przełączania źródeł entropii); NIE do kluczy produkcyjnych.
static int benchRng(void*, unsigned char* buf, size_t len) {
    esp_fill_random(buf, len);
    return 0;
}

static bool keepGoing(const Stats& s, uint32_t startMs) {
    return s.n < MIN_ITERS || (s.n < MAX_ITERS && millis() - startMs < MIN_TOTAL_MS);
}

static Row& newRow(const char* name) {
    Row& r = rows[nRows++];
    r.name = name; r.ok = false; r.note = ""; r.interop = ""; r.pubBytes = 0;
    r.keygen = Stats(); r.shared = Stats();
    return r;
}

// ---- ECDH przez mbedTLS (Weierstrass i Montgomery) ----

static void benchEcdh(const char* name, mbedtls_ecp_group_id id) {
    Row& r = newRow(name);
    mbedtls_ecp_group grp;
    mbedtls_mpi dA, dB, zA, zB, d;
    mbedtls_ecp_point QA, QB, Q;
    mbedtls_ecp_group_init(&grp);
    mbedtls_mpi_init(&dA); mbedtls_mpi_init(&dB); mbedtls_mpi_init(&zA); mbedtls_mpi_init(&zB); mbedtls_mpi_init(&d);
    mbedtls_ecp_point_init(&QA); mbedtls_ecp_point_init(&QB); mbedtls_ecp_point_init(&Q);

    if (mbedtls_ecp_group_load(&grp, id) != 0) { r.note = "niedostępna w tej konfiguracji mbedTLS"; goto done; }
    if (mbedtls_ecdh_gen_public(&grp, &dA, &QA, benchRng, nullptr) != 0 ||
        mbedtls_ecdh_gen_public(&grp, &dB, &QB, benchRng, nullptr) != 0) { r.note = "keygen nie działa"; goto done; }
    if (mbedtls_ecdh_compute_shared(&grp, &zA, &QB, &dA, benchRng, nullptr) != 0 ||
        mbedtls_ecdh_compute_shared(&grp, &zB, &QA, &dB, benchRng, nullptr) != 0 ||
        mbedtls_mpi_cmp_mpi(&zA, &zB) != 0) { r.note = "strony NIE uzgodniły sekretu"; goto done; }
    {
        uint8_t buf[200];
        size_t olen = 0;
        if (mbedtls_ecp_point_write_binary(&grp, &QA, MBEDTLS_ECP_PF_UNCOMPRESSED, &olen, buf, sizeof(buf)) == 0) r.pubBytes = olen;
    }
    {
        uint32_t t0 = millis();
        while (keepGoing(r.keygen, t0)) {
            uint32_t a = micros();
            int rc = mbedtls_ecdh_gen_public(&grp, &d, &Q, benchRng, nullptr);
            uint32_t dt = micros() - a;
            if (rc) { r.note = "błąd w pomiarze keygen"; goto done; }
            r.keygen.add(dt / 1000.0);
        }
        t0 = millis();
        while (keepGoing(r.shared, t0)) {
            uint32_t a = micros();
            int rc = mbedtls_ecdh_compute_shared(&grp, &zA, &QB, &dA, benchRng, nullptr);
            uint32_t dt = micros() - a;
            if (rc) { r.note = "błąd w pomiarze shared"; goto done; }
            r.shared.add(dt / 1000.0);
        }
    }
    r.ok = true;
done:
    mbedtls_ecp_group_free(&grp);
    mbedtls_mpi_free(&dA); mbedtls_mpi_free(&dB); mbedtls_mpi_free(&zA); mbedtls_mpi_free(&zB); mbedtls_mpi_free(&d);
    mbedtls_ecp_point_free(&QA); mbedtls_ecp_point_free(&QB); mbedtls_ecp_point_free(&Q);
}

// ---- Nasza nakładka: onion::generateKeypair() / onion::dh() ----

static void benchOnion() {
    Row& r = newRow("X25519 przez OnionCrypto (dh)");
    if (onion::rngSource() == onion::RngSource::None) { r.note = "brak źródła entropii (włącz WiFi albo setEntropySource)"; return; }
    uint8_t pa[32], pb[32], qa[32], qb[32], s1[32], s2[32];
    if (!onion::generateKeypair(pa, qa) || !onion::generateKeypair(pb, qb) ||
        !onion::dh(pa, qb, s1) || !onion::dh(pb, qa, s2) || memcmp(s1, s2, 32) != 0) { r.note = "strony NIE uzgodniły sekretu"; return; }
    r.pubBytes = 32;
    uint32_t t0 = millis();
    while (keepGoing(r.keygen, t0)) {
        uint8_t p[32], q[32];
        uint32_t a = micros();
        bool good = onion::generateKeypair(p, q);
        uint32_t dt = micros() - a;
        if (!good) { r.note = "błąd w pomiarze keygen"; return; }
        r.keygen.add(dt / 1000.0);
    }
    t0 = millis();
    while (keepGoing(r.shared, t0)) {
        uint8_t s[32];
        uint32_t a = micros();
        bool good = onion::dh(pa, qb, s);
        uint32_t dt = micros() - a;
        if (!good) { r.note = "błąd w pomiarze shared"; return; }
        r.shared.add(dt / 1000.0);
    }
    r.ok = true;
}

// ---- ffdhe2048 (RFC 7919) przez mbedTLS DHM ----

#if defined(MBEDTLS_DHM_C) && defined(MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN)
static void benchFfdhe() {
    Row& r = newRow("ffdhe2048 (DH w ciele skończonym)");
    static const unsigned char P[] = MBEDTLS_DHM_RFC7919_FFDHE2048_P_BIN;
    static const unsigned char G[] = MBEDTLS_DHM_RFC7919_FFDHE2048_G_BIN;
    const int XSIZE = 32;                                    // wykładnik 256 bitów (>= 2 x 112 bitów, jak w TLS)
    mbedtls_mpi mp, mg;
    mbedtls_dhm_context a, b;
    mbedtls_mpi_init(&mp); mbedtls_mpi_init(&mg);
    mbedtls_dhm_init(&a); mbedtls_dhm_init(&b);
    uint8_t pubA[256], pubB[256], s1[256], s2[256];
    size_t l1 = 0, l2 = 0;

    if (mbedtls_mpi_read_binary(&mp, P, sizeof(P)) != 0 || mbedtls_mpi_read_binary(&mg, G, sizeof(G)) != 0 ||
        mbedtls_dhm_set_group(&a, &mp, &mg) != 0 || mbedtls_dhm_set_group(&b, &mp, &mg) != 0) { r.note = "błąd parametrów grupy"; goto done; }
    if (mbedtls_dhm_make_public(&a, XSIZE, pubA, sizeof(pubA), benchRng, nullptr) != 0 ||
        mbedtls_dhm_make_public(&b, XSIZE, pubB, sizeof(pubB), benchRng, nullptr) != 0 ||
        mbedtls_dhm_read_public(&a, pubB, sizeof(pubB)) != 0 || mbedtls_dhm_read_public(&b, pubA, sizeof(pubA)) != 0 ||
        mbedtls_dhm_calc_secret(&a, s1, sizeof(s1), &l1, benchRng, nullptr) != 0 ||
        mbedtls_dhm_calc_secret(&b, s2, sizeof(s2), &l2, benchRng, nullptr) != 0 ||
        l1 != l2 || memcmp(s1, s2, l1) != 0) { r.note = "strony NIE uzgodniły sekretu"; goto done; }
    r.pubBytes = sizeof(pubA);
    {
        uint32_t t0 = millis();
        while (keepGoing(r.keygen, t0)) {
            mbedtls_dhm_context c;
            mbedtls_dhm_init(&c);
            uint8_t out[256];
            mbedtls_dhm_set_group(&c, &mp, &mg);
            uint32_t t = micros();
            int rc = mbedtls_dhm_make_public(&c, XSIZE, out, sizeof(out), benchRng, nullptr);
            uint32_t dt = micros() - t;
            mbedtls_dhm_free(&c);
            if (rc) { r.note = "błąd w pomiarze keygen"; goto done; }
            r.keygen.add(dt / 1000.0);
        }
        t0 = millis();
        while (keepGoing(r.shared, t0)) {
            uint8_t out[256];
            size_t ol = 0;
            uint32_t t = micros();
            int rc = mbedtls_dhm_read_public(&a, pubB, sizeof(pubB));
            if (!rc) rc = mbedtls_dhm_calc_secret(&a, out, sizeof(out), &ol, benchRng, nullptr);
            uint32_t dt = micros() - t;
            if (rc) { r.note = "błąd w pomiarze shared"; goto done; }
            r.shared.add(dt / 1000.0);
        }
    }
    r.ok = true;
done:
    mbedtls_dhm_free(&a); mbedtls_dhm_free(&b);
    mbedtls_mpi_free(&mp); mbedtls_mpi_free(&mg);
}
#else
static void benchFfdhe() {
    Row& r = newRow("ffdhe2048 (DH w ciele skończonym)");
    r.note = "MBEDTLS_DHM_C wyłączone w tej konfiguracji (w ESP-IDF domyślnie wyłączone)";
}
#endif

// ---- Monocypher / libsodium (tylko jeśli zainstalowane) ----

// Ta sama para (klucz prywatny -> publiczny, wspólny sekret) liczona przez mbedTLS (onion::dh) musi dać identyczne bajty.
// Szybki wynik niezgodny ze standardem byłby bezwartościowy, więc pomiar jest ważny tylko przy zgodności.
static bool matchesMbedtls(const uint8_t* sk, const uint8_t* pkOther, const uint8_t* pkOwn, const uint8_t* shared) {
    uint8_t base[32] = { 9 }, refPub[32], refShared[32];
    return onion::dh(sk, base, refPub) && memcmp(refPub, pkOwn, 32) == 0 &&
           onion::dh(sk, pkOther, refShared) && memcmp(refShared, shared, 32) == 0;
}

#if HAVE_MONOCYPHER
static void benchMonocypher() {
    Row& r = newRow("X25519 Monocypher");
    uint8_t sa[32], sb[32], pa[32], pb[32], s1[32], s2[32];
    esp_fill_random(sa, 32); esp_fill_random(sb, 32);
    crypto_x25519_public_key(pa, sa);
    crypto_x25519_public_key(pb, sb);
    crypto_x25519(s1, sa, pb);
    crypto_x25519(s2, sb, pa);
    if (memcmp(s1, s2, 32) != 0) { r.note = "strony NIE uzgodniły sekretu"; return; }
    if (matchesMbedtls(sa, pb, pa, s1)) r.interop = "[zgodne z mbedTLS]";
    else { r.interop = "[NIEZGODNE Z mbedTLS]"; r.note = "wynik różni się od mbedTLS: pomiar nieważny"; return; }
    r.pubBytes = 32;
    uint32_t t0 = millis();
    while (keepGoing(r.keygen, t0)) {
        uint8_t p[32];
        uint32_t a = micros();
        crypto_x25519_public_key(p, sa);
        r.keygen.add((micros() - a) / 1000.0);
    }
    t0 = millis();
    while (keepGoing(r.shared, t0)) {
        uint8_t s[32];
        uint32_t a = micros();
        crypto_x25519(s, sa, pb);
        r.shared.add((micros() - a) / 1000.0);
    }
    r.ok = true;
}
#else
static void benchMonocypher() {
    Row& r = newRow("X25519 Monocypher");
    r.note = "biblioteka niezainstalowana (monocypher.h)";
}
#endif

#if HAVE_LIBSODIUM
static void benchLibsodium() {
    Row& r = newRow("X25519 libsodium");
    if (sodium_init() < 0) { r.note = "sodium_init() nie powiodło się"; return; }
    uint8_t sa[32], sb[32], pa[32], pb[32], s1[32], s2[32];
    esp_fill_random(sa, 32); esp_fill_random(sb, 32);
    if (crypto_scalarmult_curve25519_base(pa, sa) != 0 || crypto_scalarmult_curve25519_base(pb, sb) != 0 ||
        crypto_scalarmult_curve25519(s1, sa, pb) != 0 || crypto_scalarmult_curve25519(s2, sb, pa) != 0 ||
        memcmp(s1, s2, 32) != 0) { r.note = "strony NIE uzgodniły sekretu"; return; }
    if (matchesMbedtls(sa, pb, pa, s1)) r.interop = "[zgodne z mbedTLS]";
    else { r.interop = "[NIEZGODNE Z mbedTLS]"; r.note = "wynik różni się od mbedTLS: pomiar nieważny"; return; }
    r.pubBytes = 32;
    uint32_t t0 = millis();
    while (keepGoing(r.keygen, t0)) {
        uint8_t p[32];
        uint32_t a = micros();
        crypto_scalarmult_curve25519_base(p, sa);
        r.keygen.add((micros() - a) / 1000.0);
    }
    t0 = millis();
    while (keepGoing(r.shared, t0)) {
        uint8_t s[32];
        uint32_t a = micros();
        crypto_scalarmult_curve25519(s, sa, pb);
        r.shared.add((micros() - a) / 1000.0);
    }
    r.ok = true;
}
#else
static void benchLibsodium() {
    Row& r = newRow("X25519 libsodium");
    r.note = "biblioteka niezainstalowana (sodium.h)";
}
#endif

// ---- Wynik ----

static void printResults() {
    Serial.println();
    Serial.println("algorytm                               klucz pub   keygen ms (min/śr/max)     shared ms (min/śr/max)    czas na hop*");
    Serial.println("----------------------------------------------------------------------------------------------------------------------");
    double baseHop = 0;
    for (int i = 0; i < nRows; i++)
        if (rows[i].ok && strstr(rows[i].name, "mbedTLS") && strstr(rows[i].name, "Curve25519")) baseHop = 2 * rows[i].keygen.avg() + 4 * rows[i].shared.avg();

    for (int i = 0; i < nRows; i++) {
        const Row& r = rows[i];
        if (!r.ok) { Serial.printf("%-38s [pominięto] %s %s\n", r.name, r.note, r.interop); continue; }
        double hop = 2 * r.keygen.avg() + 4 * r.shared.avg();
        char ratio[24] = "";
        if (baseHop > 0) snprintf(ratio, sizeof(ratio), " (%.2fx)", hop / baseHop);
        Serial.printf("%-38s %3u B %-4s %7.1f /%7.1f /%7.1f     %7.1f /%7.1f /%7.1f    %8.0f ms%s %s\n",
                      r.name, (unsigned)r.pubBytes, r.pubBytes == 32 ? "(64h)" : "",
                      r.keygen.mn, r.keygen.avg(), r.keygen.mx, r.shared.mn, r.shared.avg(), r.shared.mx, hop, ratio, r.interop);
    }
    Serial.println("* czas na hop = 2*keygen + 4*shared (sekwencyjny handshake klient <-> relay). Obwód z N hopów ~ N razy tyle.");
    Serial.println("  Nawias (x) = stosunek do Curve25519 przez mbedTLS. Wiersze bez \"(64h)\" nie dają klucza publicznego 64 znaki hex.");
}

void setup() {
    Serial.begin(115200);
    delay(1500);
    Serial.println("=== DhBenchmark ===");
    Serial.printf("układ: %s rev %d, CPU %lu MHz, mbedTLS %s\n", ESP.getChipModel(), (int)ESP.getChipRevision(),
                  (unsigned long)ESP.getCpuFreqMHz(), MBEDTLS_VERSION_STRING);

    if (WIFI_SSID[0]) {
        WiFi.mode(WIFI_STA);
        WiFi.begin(WIFI_SSID, WIFI_PASS);
        uint32_t t0 = millis();
        while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) delay(200);
        Serial.println(WiFi.status() == WL_CONNECTED ? "WiFi: połączono (pomiar przy działającym radiu)" : "WiFi: brak połączenia, pomiar bez radia");
    } else {
        Serial.println("WiFi: wyłączone (pomiar czystego kosztu obliczeń)");
    }
    Serial.printf("źródło entropii OnionCrypto: %s\n", onion::rngSourceName(onion::rngSource()));
    Serial.println("Pomiar trwa kilkadziesiąt sekund...");

    benchEcdh("X25519 Curve25519 (mbedTLS)", MBEDTLS_ECP_DP_CURVE25519);
    benchOnion();
    benchMonocypher();
    benchLibsodium();
    benchEcdh("P-256 secp256r1 (mbedTLS)", MBEDTLS_ECP_DP_SECP256R1);
    benchEcdh("secp256k1 (mbedTLS)", MBEDTLS_ECP_DP_SECP256K1);
    benchEcdh("Brainpool P-256r1 (mbedTLS)", MBEDTLS_ECP_DP_BP256R1);
    benchEcdh("P-384 secp384r1 (mbedTLS)", MBEDTLS_ECP_DP_SECP384R1);
    benchEcdh("X448 Curve448 (mbedTLS)", MBEDTLS_ECP_DP_CURVE448);
    benchFfdhe();

    printResults();
}

void loop() {}
