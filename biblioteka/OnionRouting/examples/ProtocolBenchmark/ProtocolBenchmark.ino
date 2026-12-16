// ProtocolBenchmark: porównanie OnionRouting z TCP, HTTP, HTTPS (TLS 1.2), MQTT i CoAP pod względem
//   * czasu: zestawienie połączenia (setup) i RTT jednej wymiany "wyślij N bajtów, odbierz odpowiedź",
//   * narzutu bajtów: ile bajtów idzie przez łącze klienta na jedną wymianę w porównaniu z długością przesyłanej informacji,
//   * pamięci: sterta zajęta przez otwarte połączenie, szczyt sterty i szczyt stosu w trakcie całego pomiaru.
//
// Układ pomiaru: ten ESP32 jest klientem. Cel pozostałych protokołów to extras/python/bench_server.py (echo na portach 7001-7005).
// W przypadku implementowanego onion routing prowadzi przez  relaye do OnionService który daje echo przesyłanych bajtów.
//
// Jak liczone są bajty: licznikami na gnieździe (TCP/UDP) po stronie klienta, więc to bajty ładunku TCP/UDP,
// czyli bez nagłówków IPv6 (40 B) i TCP (20 B) / UDP (8 B) w segmencie. 

#include <WiFi.h>
#include <mbedtls/ssl.h>
#include <mbedtls/x509_crt.h>
#include <OnionNet.h>
#include <OnionCircuit.h>
#include <OnionSeal.h>
#include <OnionMem.h>
#include <OnionDirectory.h>

// ===== KONFIGURACJA =====
const char* WIFI_SSID     = "MojaSiec";
const char* WIFI_PASSWORD = "MojeHaslo123";
const char*    SERVER_IP = "2001:db8:0:6::1";                    // komputer z bench_server.py 
const uint16_t PORT_TCP = 7001, PORT_HTTP = 7002, PORT_HTTPS = 7003, PORT_MQTT = 7004, PORT_COAP = 7005;
const char*    TLS_CA_PEM = "";                               // certyfikat serwera (PEM) do weryfikacji; pusty = bez weryfikacji

// OnionRouting: ta sama konfiguracja co w OnionClient. Relaye i adres celu pochodzą z katalogu.
const char*    DIRECTORY_HOST = "2001:db8:0:6::1";               // serwer katalogowy
const uint16_t DIRECTORY_PORT = DIRECTORY_DEFAULT_PORT;
const uint8_t  HOPS = 3;                                      // relayów w obwodzie z exitem (onion::MIN_HOPS..MAX_HOPS)
const char*    SERVICE_PUB_HEX = "0000000000000000000000000000000000000000000000000000000000000000";   // klucz OnionService
const char*    EXIT_PUB_HEX    = "";                          // klucz relaya-exitu (ostatni hop); pusty = ostatni hop losowy

// Które protokoły mierzyć.
const bool RUN_TCP = true, RUN_HTTP = true, RUN_HTTPS = true, RUN_MQTT = true, RUN_COAP = true, RUN_ONION = true;

const uint16_t SIZES[]    = { 16, 128, 400 };                 // rozmiary jawnego tekstu w jednej wymianie [B] (maks. 470 dla Onion)
const int      ITER       = 20;                               // zmierzonych wymian na rozmiar
const int      WARMUP     = 2;                                // wymian rozgrzewkowych na rozmiar (nie liczone)
const uint32_t TIMEOUT_MS = 8000;
// ========================

const int NSIZES = sizeof(SIZES) / sizeof(SIZES[0]);
const int MAXSIZES = 4;
static_assert(sizeof(SIZES) / sizeof(SIZES[0]) <= MAXSIZES, "zwiększ MAXSIZES");
static_assert(HOPS >= onion::MIN_HOPS && HOPS <= onion::MAX_HOPS, "HOPS poza zakresem onion::MIN_HOPS..MAX_HOPS");

struct Stats {
    int    n = 0;
    double sum = 0, mn = 1e12, mx = 0;
    void   add(double v) { n++; sum += v; if (v < mn) mn = v; if (v > mx) mx = v; }
    double avg() const { return n ? sum / n : 0; }
};

struct Result {
    bool        ok = false;
    const char* err = "";
    uint32_t    setupMs = 0, setupUp = 0, setupDown = 0;
    Stats       rtt[MAXSIZES];
    uint32_t    msgUp[MAXSIZES] = { 0 }, msgDown[MAXSIZES] = { 0 };       // bajty na jedną wymianę
    uint32_t    payUp[MAXSIZES] = { 0 }, payDown[MAXSIZES] = { 0 };       // tekst jawny w tej wymianie
    uint32_t    failures = 0, retransmits = 0;
    size_t      heapPeak = 0, heapRetained = 0, stackPeak = 0;
};

// Uwaga: pola nie mogą nazywać się send/recv/read/write: lwIP definiuje te nazwy jako makra.
struct Io {
    bool (*put)(const uint8_t*, size_t);
    int  (*get)(uint8_t*, size_t, uint32_t timeoutMs);                    // >0 bajtów, 0 brak danych do limitu, -1 zamknięte
};

struct Proto {
    const char* name;
    bool (*setup)();
    bool (*echo)(const uint8_t* msg, size_t n, uint8_t* out, size_t* outN);
    void (*teardown)();
};

// liczniki bajtów na łączu (od początku bieżącego pomiaru)
static uint32_t wUp = 0, wDown = 0, gRetrans = 0;
static uint8_t  serverAddr[16];

// ---- wspólne: odczyt dokładnie n bajtów przez Io ----

static bool ioRecvExact(const Io& io, uint8_t* d, size_t n, uint32_t timeoutMs) {
    size_t got = 0;
    uint32_t t0 = millis();
    while (got < n) {
        uint32_t el = millis() - t0;
        if (el > timeoutMs) return false;
        int r = io.get(d + got, n - got, timeoutMs - el);
        if (r < 0) return false;
        if (r > 0) got += (size_t)r;
    }
    return true;
}

// ---- TCP (jawny) ----

static onion::Tcp bt;

static bool plainSend(const uint8_t* d, size_t n) {
    if (!onion::netWriteAll(bt, d, n)) return false;
    wUp += (uint32_t)n;
    return true;
}

static int plainRecv(uint8_t* d, size_t n, uint32_t timeoutMs) {
    int r = bt.readBytes(d, n);
    if (r == 0) {
        if (!bt.waitReadable(timeoutMs)) return 0;
        r = bt.readBytes(d, n);
    }
    if (r > 0) wDown += (uint32_t)r;
    return r;
}

static const Io plainIo = { plainSend, plainRecv };

static bool tcpSetup() { return bt.openTo(serverAddr, PORT_TCP, 3000); }
static bool tcpEcho(const uint8_t* msg, size_t n, uint8_t* out, size_t* outN) {
    if (!plainSend(msg, n) || !ioRecvExact(plainIo, out, n, TIMEOUT_MS)) return false;
    *outN = n;
    return true;
}
static void tcpTeardown() { bt.stop(); }

// ---- HTTP/1.1 (wspólne dla jawnego i TLS) ----

static bool httpEcho(const Io& io, const uint8_t* msg, size_t n, uint8_t* out, size_t* outN) {
    static uint8_t req[200 + 512];
    int hl = snprintf((char*)req, 200, "POST /echo HTTP/1.1\r\nHost: bench\r\nContent-Type: application/octet-stream\r\nContent-Length: %u\r\n\r\n", (unsigned)n);
    memcpy(req + hl, msg, n);
    if (!io.put(req, (size_t)hl + n)) return false;

    static uint8_t buf[1024];
    size_t have = 0;
    int headEnd = -1;
    uint32_t t0 = millis();
    while (headEnd < 0) {
        uint32_t el = millis() - t0;
        if (el > TIMEOUT_MS || have >= sizeof(buf) - 1) return false;
        int r = io.get(buf + have, sizeof(buf) - 1 - have, TIMEOUT_MS - el);
        if (r < 0) return false;
        if (r == 0) continue;
        have += (size_t)r;
        for (size_t i = 0; i + 3 < have; i++)
            if (buf[i] == '\r' && buf[i + 1] == '\n' && buf[i + 2] == '\r' && buf[i + 3] == '\n') { headEnd = (int)i + 4; break; }
    }
    buf[have] = 0;
    const char* cl = strstr((const char*)buf, "Content-Length:");
    if (!cl) return false;
    size_t len = (size_t)strtoul(cl + 15, nullptr, 10);
    if (len > 600) return false;
    size_t inBuf = have - (size_t)headEnd;
    size_t take = inBuf < len ? inBuf : len;
    memcpy(out, buf + headEnd, take);
    if (take < len && !ioRecvExact(io, out + take, len - take, TIMEOUT_MS)) return false;
    *outN = len;
    return true;
}

static bool httpSetup() { return bt.openTo(serverAddr, PORT_HTTP, 3000); }
static bool httpEchoPlain(const uint8_t* m, size_t n, uint8_t* o, size_t* on) { return httpEcho(plainIo, m, n, o, on); }

// ---- HTTPS (mbedTLS na własnym gnieździe: liczymy bajty pod warstwą TLS) ----

static onion::Tcp          tlsTcp;
static mbedtls_ssl_context tlsSsl;
static mbedtls_ssl_config  tlsConf;
static mbedtls_x509_crt    tlsCa;
static bool                tlsUp = false;

static int tlsBioSend(void*, const unsigned char* buf, size_t len) {
    size_t w = tlsTcp.writeBytes(buf, len);
    if (w > 0) { wUp += (uint32_t)w; return (int)w; }
    return tlsTcp.connected() ? MBEDTLS_ERR_SSL_WANT_WRITE : MBEDTLS_ERR_SSL_CONN_EOF;
}

static int tlsBioRecv(void*, unsigned char* buf, size_t len) {
    int r = tlsTcp.readBytes(buf, len);
    if (r > 0) { wDown += (uint32_t)r; return r; }
    return r == 0 ? MBEDTLS_ERR_SSL_WANT_READ : MBEDTLS_ERR_SSL_CONN_EOF;
}

static void tlsTeardown() {
    if (tlsUp) mbedtls_ssl_close_notify(&tlsSsl);
    mbedtls_ssl_free(&tlsSsl);
    mbedtls_ssl_config_free(&tlsConf);
    mbedtls_x509_crt_free(&tlsCa);
    tlsTcp.stop();
    tlsUp = false;
}

static bool tlsSetup() {
    mbedtls_ssl_init(&tlsSsl);
    mbedtls_ssl_config_init(&tlsConf);
    mbedtls_x509_crt_init(&tlsCa);
    if (!tlsTcp.openTo(serverAddr, PORT_HTTPS, 3000)) return false;

    bool verify = TLS_CA_PEM[0] != 0;
    int rc = mbedtls_ssl_config_defaults(&tlsConf, MBEDTLS_SSL_IS_CLIENT, MBEDTLS_SSL_TRANSPORT_STREAM, MBEDTLS_SSL_PRESET_DEFAULT);
    if (!rc) {
        mbedtls_ssl_conf_rng(&tlsConf, onion::blindingRng, nullptr);
        mbedtls_ssl_conf_max_tls_version(&tlsConf, MBEDTLS_SSL_VERSION_TLS1_2);       // TLS 1.2 (bez wymogu PSA z TLS 1.3)
        mbedtls_ssl_conf_authmode(&tlsConf, verify ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE);
    }
    if (!rc && verify) {
        rc = mbedtls_x509_crt_parse(&tlsCa, (const unsigned char*)TLS_CA_PEM, strlen(TLS_CA_PEM) + 1);
        if (!rc) mbedtls_ssl_conf_ca_chain(&tlsConf, &tlsCa, nullptr);
    }
    if (!rc) rc = mbedtls_ssl_setup(&tlsSsl, &tlsConf);
    if (!rc) rc = mbedtls_ssl_set_hostname(&tlsSsl, "onion-bench");
    if (!rc) {
        mbedtls_ssl_set_bio(&tlsSsl, nullptr, tlsBioSend, tlsBioRecv, nullptr);
        uint32_t t0 = millis();
        while ((rc = mbedtls_ssl_handshake(&tlsSsl)) != 0) {
            if (rc == MBEDTLS_ERR_SSL_WANT_READ) tlsTcp.waitReadable(20);
            else if (rc != MBEDTLS_ERR_SSL_WANT_WRITE) break;
            if (millis() - t0 > 10000) { rc = -1; break; }
        }
    }
    if (rc) {
        Serial.printf("  TLS: błąd -0x%04X\n", (unsigned)-rc);
        tlsTeardown();
        return false;
    }
    tlsUp = true;
    return true;
}

static bool tlsSend(const uint8_t* d, size_t n) {
    size_t off = 0;
    uint32_t t0 = millis();
    while (off < n) {
        int r = mbedtls_ssl_write(&tlsSsl, d + off, n - off);
        if (r > 0) { off += (size_t)r; continue; }
        if ((r != MBEDTLS_ERR_SSL_WANT_WRITE && r != MBEDTLS_ERR_SSL_WANT_READ) || millis() - t0 > TIMEOUT_MS) return false;
        yield();
    }
    return true;
}

static int tlsRecv(uint8_t* d, size_t n, uint32_t timeoutMs) {
    int r = mbedtls_ssl_read(&tlsSsl, d, n);
    if (r == MBEDTLS_ERR_SSL_WANT_READ) {
        if (!tlsTcp.waitReadable(timeoutMs)) return 0;
        r = mbedtls_ssl_read(&tlsSsl, d, n);
    }
    if (r > 0) return r;
    if (r == MBEDTLS_ERR_SSL_WANT_READ || r == MBEDTLS_ERR_SSL_WANT_WRITE) return 0;
    return -1;                                                 // 0 = koniec strumienia, ujemne = błąd
}

static const Io tlsIo = { tlsSend, tlsRecv };
static bool httpsEchoTls(const uint8_t* m, size_t n, uint8_t* o, size_t* on) { return httpEcho(tlsIo, m, n, o, on); }

// ---- MQTT 3.1.1, QoS 0: broker odsyła PUBLISH z "bench/req" jako PUBLISH na "bench/reply" ----

static bool mqttSetup() {
    if (!bt.openTo(serverAddr, PORT_MQTT, 3000)) return false;
    const char* id = "onionbench";
    size_t idl = strlen(id);
    uint8_t p[40];
    size_t o = 0;
    p[o++] = 0x10;                                             // CONNECT
    p[o++] = (uint8_t)(10 + 2 + idl);
    p[o++] = 0; p[o++] = 4; memcpy(p + o, "MQTT", 4); o += 4;
    p[o++] = 4;                                                // poziom protokołu 3.1.1
    p[o++] = 0x02;                                             // czysta sesja
    p[o++] = 0; p[o++] = 60;                                   // keep-alive 60 s
    p[o++] = 0; p[o++] = (uint8_t)idl; memcpy(p + o, id, idl); o += idl;
    uint8_t ack[5];
    if (!plainSend(p, o) || !ioRecvExact(plainIo, ack, 4, TIMEOUT_MS) || ack[0] != 0x20 || ack[3] != 0) return false;

    const char* topic = "bench/reply";
    size_t tl = strlen(topic);
    o = 0;
    p[o++] = 0x82;                                             // SUBSCRIBE
    p[o++] = (uint8_t)(2 + 2 + tl + 1);
    p[o++] = 0; p[o++] = 1;                                    // identyfikator pakietu
    p[o++] = 0; p[o++] = (uint8_t)tl; memcpy(p + o, topic, tl); o += tl;
    p[o++] = 0;                                                // QoS 0
    return plainSend(p, o) && ioRecvExact(plainIo, ack, 5, TIMEOUT_MS) && ack[0] == 0x90;
}

static bool mqttEcho(const uint8_t* msg, size_t n, uint8_t* out, size_t* outN) {
    static uint8_t pkt[8 + 16 + 512];
    const char* topic = "bench/req";
    size_t tl = strlen(topic), rem = 2 + tl + n, o = 0;
    pkt[o++] = 0x30;                                           // PUBLISH QoS 0
    size_t r = rem;
    do { uint8_t b = r % 128; r /= 128; if (r) b |= 0x80; pkt[o++] = b; } while (r);
    pkt[o++] = 0; pkt[o++] = (uint8_t)tl; memcpy(pkt + o, topic, tl); o += tl;
    memcpy(pkt + o, msg, n); o += n;
    if (!plainSend(pkt, o)) return false;

    uint8_t h;
    if (!ioRecvExact(plainIo, &h, 1, TIMEOUT_MS) || (h >> 4) != 3) return false;
    size_t len = 0, mult = 1;
    for (int i = 0; i < 4; i++) {
        uint8_t b;
        if (!ioRecvExact(plainIo, &b, 1, TIMEOUT_MS)) return false;
        len += (size_t)(b & 127) * mult;
        mult *= 128;
        if (!(b & 128)) break;
    }
    static uint8_t body[600];
    if (len > sizeof(body) || !ioRecvExact(plainIo, body, len, TIMEOUT_MS)) return false;
    size_t topicLen = ((size_t)body[0] << 8) | body[1];
    if (2 + topicLen > len) return false;
    *outN = len - 2 - topicLen;
    memcpy(out, body + 2 + topicLen, *outN);
    return true;
}

static void mqttTeardown() {
    const uint8_t disc[2] = { 0xE0, 0x00 };
    plainSend(disc, 2);
    bt.stop();
}

// ---- CoAP (UDP, CON z odpowiedzią piggyback w ACK) ----

static int      udpFd = -1;
static uint16_t coapMid = 0x1234;

static bool coapSetup() {
    udpFd = lwip_socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (udpFd < 0) return false;
    struct sockaddr_in6 sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin6_len = sizeof(sa);
    sa.sin6_family = AF_INET6;
    sa.sin6_port = lwip_htons(PORT_COAP);
    memcpy(&sa.sin6_addr, serverAddr, 16);
    if (lwip_connect(udpFd, (struct sockaddr*)&sa, sizeof(sa)) != 0) { lwip_close(udpFd); udpFd = -1; return false; }
    return true;
}

static int udpRecv(uint8_t* d, size_t n, uint32_t timeoutMs) {
    fd_set rf;
    FD_ZERO(&rf);
    FD_SET(udpFd, &rf);
    struct timeval tv;
    tv.tv_sec = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;
    if (lwip_select(udpFd + 1, &rf, nullptr, nullptr, &tv) <= 0) return 0;
    return lwip_recv(udpFd, d, n, 0);
}

static bool coapEcho(const uint8_t* msg, size_t n, uint8_t* out, size_t* outN) {
    static uint8_t pkt[4 + 2 + 5 + 1 + 512], rsp[700];
    uint16_t mid = ++coapMid;
    size_t o = 0;
    pkt[o++] = 0x42;                                           // wersja 1, typ CON, długość tokenu 2
    pkt[o++] = 0x02;                                           // kod 0.02 = POST
    pkt[o++] = (uint8_t)(mid >> 8); pkt[o++] = (uint8_t)mid;
    pkt[o++] = 0xAB; pkt[o++] = (uint8_t)mid;                  // token
    pkt[o++] = 0xB4; memcpy(pkt + o, "echo", 4); o += 4;       // opcja Uri-Path "echo"
    pkt[o++] = 0xFF;                                           // znacznik ładunku
    memcpy(pkt + o, msg, n); o += n;

    for (int attempt = 0; attempt < 4; attempt++) {
        if (attempt) gRetrans++;
        if (lwip_send(udpFd, pkt, o, 0) != (int)o) return false;
        wUp += (uint32_t)o;
        int r = udpRecv(rsp, sizeof(rsp), 1000);
        if (r <= 0) continue;                                   // brak odpowiedzi: ponowienie (retransmisja CoAP)
        wDown += (uint32_t)r;
        if (r < 4 || (rsp[0] >> 6) != 1 || ((rsp[0] >> 4) & 3) != 2 || rsp[2] != (uint8_t)(mid >> 8) || rsp[3] != (uint8_t)mid) continue;
        size_t i = 4 + (rsp[0] & 15);
        while ((int)i < r && rsp[i] != 0xFF) i += 1 + (rsp[i] & 15);                  // pomiń opcje (założenie: długości < 13)
        if ((int)i >= r) { *outN = 0; return true; }
        *outN = (size_t)r - i - 1;
        memcpy(out, rsp + i + 1, *outN);
        return true;
    }
    return false;
}

static void coapTeardown() { if (udpFd >= 0) { lwip_close(udpFd); udpFd = -1; } }

// ---- OnionRouting (kod jak w OnionClient, z licznikami bajtów) ----

static onion::ClientCircuit* ocCircuit = nullptr;
static onion::E2eSession*    ocE2e = nullptr;
static onion::Tcp            ocLink;
static onion::CellRx         ocRx;
static uint32_t              ocId = 0;
static onion::DirectoryPath  ocPath;                        // ścieżka z katalogu (wypełniana w setup(), przed pomiarami)
static uint8_t               ocSvcPub[32], ocExitPub[32];
static bool                  ocExitPinned = false, ocPathReady = false;
static DirectoryServer       ocDirectory;
static char                  onionName[32] = "OnionRouting";   // z liczbą hopów, ustawiane w setup()

// Konfiguracja Onion + wybór ścieżki z katalogu. Poza taskiem pomiarowym, żeby zapytania do katalogu nie wchodziły w pomiary.
// Błąd wyłącza tylko pomiar Onion (pozostałe protokoły działają dalej).
static void onionPrepare() {
    snprintf(onionName, sizeof(onionName), "OnionRouting (%u %s)", (unsigned)HOPS, HOPS < 5 ? "hopy" : "hopów");
    if (!onion::hexToBytes(SERVICE_PUB_HEX, ocSvcPub, 32) || onion::isZeroKey(ocSvcPub)) { Serial.println("Onion: uzupełnij SERVICE_PUB_HEX"); return; }
    ocExitPinned = EXIT_PUB_HEX[0] != '\0';
    if (ocExitPinned && (!onion::hexToBytes(EXIT_PUB_HEX, ocExitPub, 32) || onion::isZeroKey(ocExitPub))) { Serial.println("Onion: zły EXIT_PUB_HEX"); return; }
    if (!ocDirectory.set(DIRECTORY_HOST, DIRECTORY_PORT)) { Serial.println("Onion: zły DIRECTORY_HOST (wymagany literał IPv6)"); return; }
    const char* err = onion::directoryChoosePath(ocDirectory, ocSvcPub, ocExitPinned ? ocExitPub : nullptr, HOPS, ocPath);
    if (err) { Serial.printf("Onion: BŁĄD ścieżki z katalogu: %s. Pomiar Onion pominięty.\n", err); return; }
    ocPathReady = true;
}

static bool ocWrite(uint32_t id, uint8_t cmd, const uint8_t* pl) {
    if (!onion::cellWrite(ocLink, id, cmd, pl)) return false;
    wUp += onion::CELL_SIZE;
    return true;
}

static bool ocWait() {
    if (!onion::cellWait(ocLink, ocRx, TIMEOUT_MS)) return false;
    wDown += onion::CELL_SIZE;
    return true;
}

static bool ocSendBody(uint8_t dest, const uint8_t* body, size_t len) {
    uint8_t payload[onion::CELL_PAYLOAD_SIZE];
    if (ocCircuit->seal(dest, body, len, payload) != onion::Err::Ok) return false;
    return ocWrite(ocId, onion::CMD_RELAY, payload);
}

static bool ocRecvBody(uint8_t* origin, uint8_t* body) {
    if (!ocWait() || ocRx.cell.circuitId != ocId || ocRx.cell.command != onion::CMD_RELAY) return false;
    if (ocCircuit->open(ocRx.cell.payload, origin) != onion::Err::Ok) return false;
    memcpy(body, ocRx.cell.payload + onion::RELAY_HEADER_SIZE, onion::TERMINAL_SIZE);
    return true;
}

static bool ocSendRecord(const uint8_t* data, size_t n) {
    uint8_t body[onion::TERMINAL_SIZE];
    body[0] = onion::T_DATA;
    onion::putBe16(body + 1, (uint16_t)n);
    memcpy(body + onion::DATA_HEADER_SIZE, data, n);
    return ocSendBody(ocCircuit->hops() - 1, body, onion::DATA_HEADER_SIZE + n);
}

static bool ocRecvRecord(uint8_t* data, size_t* n) {
    uint8_t origin, body[onion::TERMINAL_SIZE];
    if (!ocRecvBody(&origin, body) || origin != ocCircuit->hops() - 1 || body[0] != onion::T_DATA) return false;
    *n = onion::getBe16(body + 1);
    if (*n > onion::MAX_DATA_SIZE) return false;
    memcpy(data, body + onion::DATA_HEADER_SIZE, *n);
    return true;
}

static void ocTeardown() {
    if (ocLink.isOpen() && ocId) onion::cellWrite(ocLink, ocId, onion::CMD_DESTROY, nullptr);
    ocLink.stop();
    delete ocCircuit; ocCircuit = nullptr;
    delete ocE2e;     ocE2e = nullptr;
    ocId = 0;
}

static bool ocSetup() {
    if (!ocPathReady) { Serial.println("  Onion: brak ścieżki z katalogu"); return false; }

    ocCircuit = new onion::ClientCircuit();
    ocE2e = new onion::E2eSession();
    if (!ocLink.openTo(ocPath.hopAddr[0], ocPath.hopPort[0], 3000)) return false;

    // hop 0: CREATE (id przydziela relay)
    onion::Handshake hs;
    uint8_t pl[onion::CELL_PAYLOAD_SIZE];
    onion::HopKeys k;
    if (!hs.start()) return false;
    onion::makeCreatePayload(hs.pub, pl);
    if (!ocWrite(0, onion::CMD_CREATE, pl) || !ocWait()) return false;
    if (ocRx.cell.command != onion::CMD_CREATED || ocRx.cell.circuitId == 0 || !onion::createdMatches(ocRx.cell.payload, hs.pub) ||
        !hs.finish(onion::PROTO_VERSION, ocPath.hopPub[0], ocRx.cell.payload, ocRx.cell.payload + 32, &k)) return false;
    ocId = ocRx.cell.circuitId;
    ocCircuit->addHop(&k);

    for (uint8_t i = 1; i < HOPS; i++) {                           // EXTEND przez ostatni dotychczasowy hop
        onion::Handshake h;
        if (!h.start()) return false;
        uint8_t body[onion::EXTEND_BODY_SIZE];
        body[0] = onion::T_EXTEND;
        memcpy(body + 1, ocPath.hopAddr[i], onion::ADDR_SIZE);
        onion::putBe16(body + 1 + onion::ADDR_SIZE, ocPath.hopPort[i]);
        body[1 + onion::ADDR_SIZE + 2] = onion::PROTO_VERSION;
        memcpy(body + 1 + onion::ADDR_SIZE + 3, h.pub, 32);
        uint8_t origin, reply[onion::TERMINAL_SIZE];
        if (!ocSendBody(i - 1, body, sizeof(body)) || !ocRecvBody(&origin, reply) || origin != i - 1 || reply[0] != onion::T_EXTENDED) return false;
        if (!h.finish(onion::PROTO_VERSION, ocPath.hopPub[i], reply + 1, reply + 33, &k)) return false;
        ocCircuit->addHop(&k);
    }

    // połączenie exitu z celem
    uint8_t cb[onion::CONNECT_BODY_SIZE], origin, reply[onion::TERMINAL_SIZE];
    cb[0] = onion::T_CONNECT;
    memcpy(cb + 1, ocPath.svcAddr, onion::ADDR_SIZE);
    onion::putBe16(cb + 1 + onion::ADDR_SIZE, ocPath.svcPort);
    if (!ocSendBody(HOPS - 1, cb, sizeof(cb)) || !ocRecvBody(&origin, reply) || origin != HOPS - 1 || reply[0] != onion::T_CONNECTED || reply[1] != onion::STATUS_OK) return false;

    // wymiana kluczy e2e: HELLO -> odpowiedź
    uint8_t hello[onion::E2E_HELLO_SIZE], rep[onion::MAX_DATA_SIZE];
    size_t rl = 0;
    if (ocE2e->beginClient(ocSvcPub) != onion::Err::Ok || ocE2e->makeHello(hello) != onion::Err::Ok) return false;
    if (!ocSendRecord(hello, sizeof(hello)) || !ocRecvRecord(rep, &rl)) return false;
    return ocE2e->finish(rep, rl) == onion::Err::Ok;
}

static bool ocEcho(const uint8_t* msg, size_t n, uint8_t* out, size_t* outN) {
    uint8_t wire[onion::MAX_DATA_SIZE];
    size_t wl = 0, rl = 0;
    if (n > onion::E2E_MAX_PLAIN || ocE2e->seal(msg, n, wire, &wl) != onion::Err::Ok || !ocSendRecord(wire, wl)) return false;
    if (!ocRecvRecord(wire, &rl)) return false;
    return ocE2e->open(wire, rl, out, outN) == onion::Err::Ok;
}

// ---- uruchamianie i raport ----

struct RunJob { const Proto* p; Result* r; };

static void runBody(const Proto& p, Result& r, size_t freeBefore) {
    uint32_t t0 = millis();
    if (!p.setup()) { r.err = "zestawienie połączenia nie powiodło się"; return; }
    r.setupMs = millis() - t0;
    r.setupUp = wUp; r.setupDown = wDown;
    size_t now = onion::heapFree();
    r.heapRetained = freeBefore > now ? freeBefore - now : 0;       // pamięć zajęta przez otwarte połączenie

    static uint8_t msg[512], out[700];
    for (int s = 0; s < NSIZES; s++) {
        size_t n = SIZES[s], rn = 0;
        for (size_t i = 0; i < n; i++) msg[i] = (uint8_t)(i * 7 + s);
        for (int w = 0; w < WARMUP; w++)
            if (!p.echo(msg, n, out, &rn)) { r.err = "wymiana nie powiodła się (rozgrzewka)"; return; }
        uint32_t u0 = wUp, d0 = wDown;
        for (int i = 0; i < ITER; i++) {
            uint32_t a = micros();
            if (!p.echo(msg, n, out, &rn)) { r.failures++; continue; }
            r.rtt[s].add((micros() - a) / 1000.0);
        }
        if (r.rtt[s].n == 0) { r.err = "brak udanych wymian"; return; }
        r.msgUp[s] = (wUp - u0) / ITER;
        r.msgDown[s] = (wDown - d0) / ITER;
        r.payUp[s] = (uint32_t)n;
        r.payDown[s] = (uint32_t)rn;
    }
    r.ok = true;
}

static void runJob(void* arg) {
    RunJob* j = (RunJob*)arg;
    wUp = wDown = gRetrans = 0;
    onion::HeapPeak hp;
    size_t freeBefore = hp.start();
    runBody(*j->p, *j->r, freeBefore);
    j->p->teardown();
    j->r->heapPeak = hp.stop();
    j->r->retransmits = gRetrans;
}

static const Proto PROTOS[] = {
    { "TCP (surowy echo)",       tcpSetup,   tcpEcho,           tcpTeardown },
    { "HTTP/1.1 (keep-alive)",   httpSetup,  httpEchoPlain,     tcpTeardown },
    { "HTTPS (TLS 1.2)",         tlsSetup,   httpsEchoTls,      tlsTeardown },
    { "MQTT 3.1.1 (QoS 0)",      mqttSetup,  mqttEcho,          mqttTeardown },
    { "CoAP (UDP, CON)",         coapSetup,  coapEcho,          coapTeardown },
    { onionName,                  ocSetup,    ocEcho,            ocTeardown },
};
static const bool* const ENABLED[] = { &RUN_TCP, &RUN_HTTP, &RUN_HTTPS, &RUN_MQTT, &RUN_COAP, &RUN_ONION };
static const int NPROTOS = sizeof(PROTOS) / sizeof(PROTOS[0]);
static Result* results[sizeof(PROTOS) / sizeof(PROTOS[0])];

static void printOne(const Proto& p, const Result& r) {
    Serial.printf("\n=== %s ===\n", p.name);
    if (!r.ok) { Serial.printf("  BŁĄD: %s (nieudane wymiany: %u)\n", r.err, (unsigned)r.failures); return; }
    Serial.printf("  setup: %lu ms, %u B w górę / %u B w dół\n", (unsigned long)r.setupMs, (unsigned)r.setupUp, (unsigned)r.setupDown);
    for (int s = 0; s < NSIZES; s++) {
        uint32_t wire = r.msgUp[s] + r.msgDown[s], pay = r.payUp[s] + r.payDown[s];
        Serial.printf("  %3u B: RTT min/śr/maks %6.1f / %6.1f / %6.1f ms | na łączu %4u B w górę + %4u B w dół = %4u B, tekst jawny %4u B, narzut %4u B (%.0f%% łącza)\n",
                      (unsigned)SIZES[s], r.rtt[s].mn, r.rtt[s].avg(), r.rtt[s].mx, (unsigned)r.msgUp[s], (unsigned)r.msgDown[s],
                      (unsigned)wire, (unsigned)pay, (unsigned)(wire > pay ? wire - pay : 0), wire ? 100.0 * (wire > pay ? wire - pay : 0) / wire : 0.0);
    }
    Serial.printf("  pamięć: otwarte połączenie %u B sterty, szczyt sterty %u B, szczyt stosu %u B | nieudane %u, retransmisje %u\n",
                  (unsigned)r.heapRetained, (unsigned)r.heapPeak, (unsigned)r.stackPeak, (unsigned)r.failures, (unsigned)r.retransmits);
}

static void printSummary() {
    Serial.println("\n================ PODSUMOWANIE ================");
    Serial.println("RTT [ms, średnia] dla jawnego tekstu 16 / 128 / 400 B | narzut łącza [B] na wymianę (w górę + w dół, ponad tekst jawny) | setup | sterta | stos");
    for (int i = 0; i < NPROTOS; i++) {
        if (!results[i]) continue;
        const Result& r = *results[i];
        if (!r.ok) { Serial.printf("%-26s BŁĄD: %s\n", PROTOS[i].name, r.err); continue; }
        char rtt[64] = "", ovh[64] = "";
        for (int s = 0; s < NSIZES; s++) {
            uint32_t wire = r.msgUp[s] + r.msgDown[s], pay = r.payUp[s] + r.payDown[s];
            snprintf(rtt + strlen(rtt), sizeof(rtt) - strlen(rtt), "%s%.1f", s ? " / " : "", r.rtt[s].avg());
            snprintf(ovh + strlen(ovh), sizeof(ovh) - strlen(ovh), "%s%u", s ? " / " : "", (unsigned)(wire > pay ? wire - pay : 0));
        }
        Serial.printf("%-26s RTT %-24s | narzut %-16s | setup %5lu ms | sterta %6u B (szczyt %6u B) | stos %5u B\n", PROTOS[i].name, rtt, ovh,
                      (unsigned long)r.setupMs, (unsigned)r.heapRetained, (unsigned)r.heapPeak, (unsigned)r.stackPeak);
    }
    Serial.println("Bajty bez nagłówków IPv6 (40 B) i TCP (20 B) / UDP (8 B). Onion: 514 B na komórkę w każdą stronę.");
}

void setup() {
    Serial.begin(115200);
    delay(1500);
    Serial.println("=== ProtocolBenchmark ===");
    if (!onion::wifiConnect(WIFI_SSID, WIFI_PASS, 30000)) { Serial.println("brak WiFi / adresu IPv6"); return; }
    if (onion::rngSource() == onion::RngSource::None) { Serial.println("brak źródła entropii"); return; }
    if (!onion::parseIPv6(SERVER_IP, serverAddr)) { Serial.println("zły SERVER_IP"); return; }
    if (RUN_ONION) onionPrepare();                           // katalog: przed pomiarami (nie wchodzi w czas ani pamięć)
    Serial.printf("sterta: wolne=%u blok=%u | TLS: %s\n", (unsigned)onion::heapFree(), (unsigned)onion::heapLargest(),
                  TLS_CA_PEM[0] ? "z weryfikacją certyfikatu" : "BEZ weryfikacji certyfikatu");

    for (int i = 0; i < NPROTOS; i++) {
        if (!*ENABLED[i]) continue;
        results[i] = new Result();
        RunJob job = { &PROTOS[i], results[i] };
        results[i]->stackPeak = onion::runInTask(runJob, &job, 24576);
        delay(300);                                               // pozwól zwolnić zasoby przed następnym protokołem
        printOne(PROTOS[i], *results[i]);
    }
    printSummary();
}

void loop() {}
