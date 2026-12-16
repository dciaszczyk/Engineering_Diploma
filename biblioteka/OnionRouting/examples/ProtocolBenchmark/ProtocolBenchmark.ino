// ProtocolBenchmark: porównanie TCP, HTTP, HTTPS, MQTT i CoAP pod względem
//   * RTT jednej wymiany "wyślij N bajtów, odbierz je z powrotem",
//   * udziału danych w ruchu: ile procent wszystkich bajtów na łączu stanowią przesyłane dane.
//
// ESP32 jest klientem, serwerem jest bench_server.py (echo na portach 7001-7005).
//
// Wymagania: arduino-esp32 3.x (IPv6 w WiFiClient) oraz biblioteka PubSubClient (Nick O'Leary).
//
// Jak liczone są bajty: haczykami na interfejsie sieciowym lwIP liczymy KAŻDĄ ramkę wysyłaną i odbieraną przez ESP32,
// czyli razem z nagłówkami Ethernet (14 B), IPv6 (40 B), TCP (20 B) / UDP (8 B), z potwierdzeniami ACK
// i z narzutem TLS. Dla każdego protokołu liczone jest więc to samo. Dane = N bajtów w górę + N bajtów w dół.
// Zmierzony ruch zawiera też ewentualny ruch tła (np. ICMPv6), ale przy uśrednieniu po ITER wymianach jest on pomijalny.

#include <WiFi.h>
#include <WiFiClientSecure.h>
#include <HTTPClient.h>
#include <PubSubClient.h>
#include <lwip/netif.h>
#include <lwip/pbuf.h>
#include <lwip/sockets.h>
#include <lwip/netdb.h>

//forward declare

struct Proto;

// ===== KONFIGURACJA =====
const char*    WIFI_SSID  = "MojaSiec";
const char*    WIFI_PASS  = "MojeHaslo123";
const char*    SERVER_IP  = "2001:db8:0:6::1";                  // komputer z bench_server.py (IPv6 lub IPv4)
const uint16_t PORT_TCP = 7001, PORT_HTTP = 7002, PORT_HTTPS = 7003, PORT_MQTT = 7004, PORT_COAP = 7005;

// Które protokoły mierzyć.
const bool RUN_TCP = true, RUN_HTTP = true, RUN_HTTPS = true, RUN_MQTT = true, RUN_COAP = true;

const size_t   MAX_SIZE   = 1024;                               // największy rozmiar z SIZES
const uint16_t SIZES[]    = { 16, 128, 256, 482, 1024 };        // rozmiar danych w jednej wymianie [B]
const int      ITER       = 20;                                 // zmierzonych wymian na rozmiar
const int      WARMUP     = 2;                                  // wymian rozgrzewkowych na rozmiar (nie liczone)
const uint32_t TIMEOUT_MS = 8000;

// OnionRouting: wartości znane z pomiarów poza tym szkicem (tabela na końcu wyliczana, nie mierzona).
const uint32_t ONION_CELL     = 514;     // ładunek TCP jednej komórki; zawsze tyle, w każdą stronę
const uint32_t ONION_MAX_DATA = 482;     // maks. dane użytkownika w komórce (po warstwie e2e)
const uint32_t ONION_ACK_UP   = 0;       // czyste ACK-i TCP (bez danych) wysyłane przez ESP32 na wymianę: 0 lub 1
const uint32_t ONION_ACK_DOWN = 0;       // czyste ACK-i TCP odbierane przez ESP32 na wymianę: 0 lub 1
// ========================

const int NSIZES = sizeof(SIZES) / sizeof(SIZES[0]);

// ---- liczniki bajtów na łączu (haczyki na netif) ----

static volatile uint32_t wireUp = 0, wireDown = 0;
static netif_linkoutput_fn origOutput = nullptr;
static netif_input_fn      origInput = nullptr;

static err_t hookOutput(struct netif* n, struct pbuf* p) {
    wireUp += p->tot_len;
    return origOutput(n, p);
}

static err_t hookInput(struct pbuf* p, struct netif* n) {
    wireDown += p->tot_len;                                    // p może zostać zwolnione przez origInput
    return origInput(p, n);
}

static bool installByteCounters() {
    if (!netif_default || !netif_default->linkoutput || !netif_default->input) return false;
    origOutput = netif_default->linkoutput;
    origInput = netif_default->input;
    netif_default->linkoutput = hookOutput;
    netif_default->input = hookInput;
    return true;
}

// ---- pomiar ----

struct Proto {
    const char* name;
    bool        enabled;
    bool      (*open)();
    bool      (*echo)(const uint8_t* msg, size_t n);
    void      (*close)();
};

static const Proto PROTOS[] = {
    { "TCP (surowy echo)",     RUN_TCP,   tcpOpen,   tcpEcho,   tcpClose   },
    { "HTTP/1.1 (keep-alive)", RUN_HTTP,  httpOpen,  httpEcho,  httpClose  },
    { "HTTPS (TLS)",           RUN_HTTPS, httpsOpen, httpEcho,  httpsClose },
    { "MQTT 3.1.1 (QoS 0)",    RUN_MQTT,  mqttOpen,  mqttEcho,  mqttClose  },
    { "CoAP (UDP, CON)",       RUN_COAP,  coapOpen,  coapEcho,  coapClose  },
};

// ---- klienci ----

static WiFiClient       tcp;                                   // TCP, HTTP i MQTT (kolejno, nigdy równocześnie)
static WiFiClientSecure tls;                                   // HTTPS
static HTTPClient       http;
static PubSubClient     mqtt(tcp);

// ---- TCP ----

static bool tcpOpen() {
    if (!tcp.connect(SERVER_IP, PORT_TCP, 3000)) return false;
    tcp.setNoDelay(true);
    tcp.setTimeout(TIMEOUT_MS / 1000);
    return true;
}

static bool tcpEcho(const uint8_t* m, size_t n) {
    static uint8_t rx[MAX_SIZE];
    return tcp.write(m, n) == n && tcp.readBytes(rx, n) == n && memcmp(rx, m, n) == 0;
}

static void tcpClose() { tcp.stop(); }

// ---- HTTP i HTTPS (HTTPClient, keep-alive; POST /echo odsyła ciało) ----

static bool httpOpen() {
    if (!tcp.connect(SERVER_IP, PORT_HTTP, 3000)) return false;
    tcp.setNoDelay(true);
    http.setReuse(true);
    http.setTimeout(TIMEOUT_MS);
    return http.begin(tcp, SERVER_IP, PORT_HTTP, "/echo");
}

static bool httpsOpen() {
    tls.setInsecure();                                         // bez weryfikacji certyfikatu (nie wpływa na RTT wymiany)
    tls.setTimeout(TIMEOUT_MS / 1000);
    if (!tls.connect(SERVER_IP, PORT_HTTPS)) return false;     // tu odbywa się handshake TLS
    http.setReuse(true);
    http.setTimeout(TIMEOUT_MS);
    return http.begin(tls, SERVER_IP, PORT_HTTPS, "/echo", true);
}

static bool httpEcho(const uint8_t* m, size_t n) {
    http.addHeader("Content-Type", "application/octet-stream");
    if (http.POST(const_cast<uint8_t*>(m), n) != 200) return false;
    String body = http.getString();                            // dane testowe są drukowalne, więc String wystarcza
    return body.length() == n && memcmp(body.c_str(), m, n) == 0;
}

static void httpClose() { http.end(); tcp.stop(); }
static void httpsClose() { http.end(); tls.stop(); }

// ---- MQTT 3.1.1, QoS 0: broker odsyła PUBLISH z "bench/req" jako PUBLISH na "bench/reply" ----

static const uint8_t* mqttWant = nullptr;
static size_t         mqttWantN = 0;
static volatile bool  mqttGot = false;

static void mqttOnMessage(char*, byte* payload, unsigned int len) {
    mqttGot = (len == mqttWantN && memcmp(payload, mqttWant, len) == 0);
}

static bool mqttOpen() {
    mqtt.setServer(SERVER_IP, PORT_MQTT);
    mqtt.setBufferSize(MAX_SIZE + 64);
    mqtt.setKeepAlive(60);
    mqtt.setSocketTimeout(TIMEOUT_MS / 1000);
    mqtt.setCallback(mqttOnMessage);
    if (!mqtt.connect("bench") || !mqtt.subscribe("bench/reply")) return false;
    tcp.setNoDelay(true);
    return true;
}

static bool mqttEcho(const uint8_t* m, size_t n) {
    mqttWant = m; mqttWantN = n; mqttGot = false;
    if (!mqtt.publish("bench/req", m, n)) return false;
    uint32_t t0 = millis();
    while (!mqttGot && millis() - t0 < TIMEOUT_MS) mqtt.loop();
    return mqttGot;
}

static void mqttClose() { mqtt.disconnect(); tcp.stop(); }

// ---- CoAP (UDP, CON z odpowiedzią w ACK; do 4 prób po 1 s) ----

static int      udpFd = -1;
static uint16_t coapMid = 0;

static bool coapOpen() {
    char port[8];
    snprintf(port, sizeof(port), "%u", (unsigned)PORT_COAP);
    struct addrinfo hints = {}, *res = nullptr;
    hints.ai_socktype = SOCK_DGRAM;
    if (lwip_getaddrinfo(SERVER_IP, port, &hints, &res) != 0) return false;
    udpFd = lwip_socket(res->ai_family, SOCK_DGRAM, 0);
    bool ok = udpFd >= 0 && lwip_connect(udpFd, res->ai_addr, res->ai_addrlen) == 0;
    lwip_freeaddrinfo(res);
    if (!ok) { if (udpFd >= 0) lwip_close(udpFd); udpFd = -1; return false; }
    struct timeval tv = { 1, 0 };
    lwip_setsockopt(udpFd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    return true;
}

static bool coapEcho(const uint8_t* m, size_t n) {
    static uint8_t pkt[16 + MAX_SIZE], rsp[16 + MAX_SIZE];
    uint16_t mid = ++coapMid;
    size_t o = 0;
    pkt[o++] = 0x42;                                           // wersja 1, typ CON, długość tokenu 2
    pkt[o++] = 0x02;                                           // kod 0.02 = POST
    pkt[o++] = (uint8_t)(mid >> 8); pkt[o++] = (uint8_t)mid;
    pkt[o++] = 0xAB; pkt[o++] = (uint8_t)mid;                  // token
    pkt[o++] = 0xB4; memcpy(pkt + o, "echo", 4); o += 4;       // opcja Uri-Path "echo"
    pkt[o++] = 0xFF;                                           // znacznik ładunku
    memcpy(pkt + o, m, n); o += n;

    for (int attempt = 0; attempt < 4; attempt++) {
        if (lwip_send(udpFd, pkt, o, 0) != (int)o) return false;
        int r = lwip_recv(udpFd, rsp, sizeof(rsp), 0);
        if (r < 4 || rsp[2] != (uint8_t)(mid >> 8) || rsp[3] != (uint8_t)mid) continue;   // timeout lub cudza odpowiedź: ponów
        size_t i = 4 + (rsp[0] & 15);
        while (i < (size_t)r && rsp[i] != 0xFF) i += 1 + (rsp[i] & 15);                   // pomiń opcje (długości < 13)
        return i < (size_t)r && (size_t)r - i - 1 == n && memcmp(rsp + i + 1, m, n) == 0;
    }
    return false;
}

static void coapClose() { if (udpFd >= 0) { lwip_close(udpFd); udpFd = -1; } }

static void run(const Proto& p) {
    Serial.printf("\n=== %s ===\n", p.name);
    uint32_t t0 = millis();
    bool ok = p.open();
    if (ok) Serial.printf("  zestawienie połączenia: %lu ms\n", (unsigned long)(millis() - t0));
    else    Serial.println("  BŁĄD: nie udało się połączyć");

    static uint8_t msg[MAX_SIZE];
    double fx[NSIZES], fy[NSIZES];                             // do dopasowania: narzut = stały + zmienny * n
    int np = 0;
    for (int s = 0; ok && s < NSIZES; s++) {
        size_t n = SIZES[s];
        if (n > MAX_SIZE) { Serial.printf("  %u B: pominięto (większe niż MAX_SIZE)\n", (unsigned)n); continue; }
        for (size_t i = 0; i < n; i++) msg[i] = 'A' + (i * 7 + s) % 26;

        for (int w = 0; w < WARMUP && ok; w++) ok = p.echo(msg, n);
        if (!ok) { Serial.printf("  %4u B: BŁĄD w rozgrzewce\n", (unsigned)n); break; }

        uint32_t up0 = wireUp, down0 = wireDown;
        double sum = 0, mn = 1e12, mx = 0;
        int good = 0;
        for (int i = 0; i < ITER; i++) {
            uint32_t a = micros();
            if (!p.echo(msg, n)) continue;
            double ms = (micros() - a) / 1000.0;
            sum += ms; good++;
            if (ms < mn) mn = ms;
            if (ms > mx) mx = ms;
        }
        if (!good) { Serial.printf("  %4u B: BŁĄD, brak udanych wymian\n", (unsigned)n); break; }

        double up = (wireUp - up0) / (double)ITER, down = (wireDown - down0) / (double)ITER;
        double wire = up + down, data = 2.0 * n;               // dane: n bajtów w górę + n bajtów w dół
        Serial.printf("  %4u B | RTT min/śr/maks %7.2f / %7.2f / %7.2f ms | łącze %5.0f B w górę + %5.0f B w dół = %5.0f B | dane %4.0f B = %5.1f%% | narzut %4.0f B",
                      (unsigned)n, mn, sum / good, mx, up, down, wire, data, wire > 0 ? 100.0 * data / wire : 0.0, wire - data);
        if (good < ITER) Serial.printf(" | nieudane: %d", ITER - good);
        Serial.println();
        fx[np] = n; fy[np] = wire - data; np++;
    }

    if (np >= 2) {                                             // regresja liniowa: narzut(n) = stały + zmienny * n
        double sx = 0, sy = 0, sxx = 0, sxy = 0;
        for (int i = 0; i < np; i++) { sx += fx[i]; sy += fy[i]; sxx += fx[i] * fx[i]; sxy += fx[i] * fy[i]; }
        double den = np * sxx - sx * sx;
        if (den > 0) {
            double slope = (np * sxy - sx * sy) / den, fixed = (sy - slope * sx) / np;
            Serial.printf("  narzut stały (bez ładunku): %.0f B na wymianę (w górę + w dół), zmienny: %.3f B na bajt danych\n", fixed, slope);
        }
    }
    p.close();
    delay(300);                                                // pozwól zwolnić zasoby przed następnym protokołem
}

// ---- OnionRouting: wartości wyliczone na sztywno (bez pomiaru) ----
// Jedna wymiana = 1 komórka w górę + 1 komórka w dół, po surowym TCP. Do 514 B ładunku TCP dochodzą nagłówki ramki
// (Ethernet 14 + IPv6 40 + TCP 20 = 74 B, bez opcji TCP). Komórka ma stały rozmiar, więc dane krótsze niż ONION_MAX_DATA
// są dopełniane: narzut spada o 2 B na każdy bajt danych, a "narzut stały" to wartość dla N = 0.
// ONION_ACK_UP/DOWN: ile czystych ACK-i (74 B) doliczyć na wymianę. Oszacuj je z pomiaru TCP powyżej:
// jeśli narzut TCP wynosi ok. 2 x 74 B, to ACK-i są doklejone do danych (0); każde dodatkowe 74 B to jeden czysty ACK.

static void printOnionReference() {
    const uint32_t HDR = 14 + 40 + 20;
    const uint32_t up = ONION_CELL + HDR + ONION_ACK_UP * HDR, down = ONION_CELL + HDR + ONION_ACK_DOWN * HDR;
    Serial.println("\n=== OnionRouting (wartości wyliczone, nie mierzone; RTT zmierzony osobno) ===");
    for (int s = 0; s < NSIZES; s++) {
        uint32_t n = SIZES[s];
        if (n > ONION_MAX_DATA) { Serial.printf("  %4u B | ponad jedną komórkę (maks. %u B), pominięto\n", (unsigned)n, (unsigned)ONION_MAX_DATA); continue; }
        double wire = up + down, data = 2.0 * n;
        Serial.printf("  %4u B | łącze %5u B w górę + %5u B w dół = %5.0f B | dane %4.0f B = %5.1f%% | narzut %4.0f B\n",
                      (unsigned)n, (unsigned)up, (unsigned)down, wire, data, 100.0 * data / wire, wire - data);
    }
    Serial.printf("  narzut stały (bez ładunku): %u B na wymianę (w górę + w dół), zmienny: -2.000 B na bajt danych\n", (unsigned)(up + down));
}

// ---- WiFi ----

static void onStaConnected(arduino_event_id_t, arduino_event_info_t) { WiFi.enableIPv6(); }

static bool hasGlobalIPv6() {
    String s = WiFi.globalIPv6().toString();
    return s.indexOf(':') >= 0 && s != "::";
}

static bool connectWifi() {
    WiFi.mode(WIFI_STA);
    WiFi.setSleep(false);                                      // bez oszczędzania energii, żeby nie zawyżać RTT
    WiFi.onEvent(onStaConnected, ARDUINO_EVENT_WIFI_STA_CONNECTED);
    WiFi.begin(WIFI_SSID, WIFI_PASS);
    uint32_t t0 = millis();
    while (WiFi.status() != WL_CONNECTED) {
        if (millis() - t0 > 30000) return false;
        delay(200);
    }
    if (strchr(SERVER_IP, ':')) {                              // serwer po IPv6: czekamy na adres globalny (SLAAC)
        while (!hasGlobalIPv6()) {
            if (millis() - t0 > 45000) return false;
            delay(200);
        }
    }
    return true;
}

void setup() {
    Serial.begin(115200);
    delay(1500);
    Serial.println("=== ProtocolBenchmark ===");
    if (!connectWifi()) { Serial.println("brak WiFi / adresu IPv6"); return; }
    if (!installByteCounters()) { Serial.println("nie udało się założyć liczników bajtów na netif"); return; }
    Serial.printf("serwer: %s | %d rozmiarów x %d wymian (+%d rozgrzewkowych)\n", SERVER_IP, NSIZES, ITER, WARMUP);
    Serial.println("łącze = wszystkie bajty ramek (Ethernet + IPv6 + TCP/UDP + ACK + TLS); dane = N B w górę + N B w dół, narzut = łącze - dane");

    for (const Proto& p : PROTOS)
        if (p.enabled) run(p);
    printOnionReference();
    Serial.println("\n=== koniec ===");
}

void loop() {}