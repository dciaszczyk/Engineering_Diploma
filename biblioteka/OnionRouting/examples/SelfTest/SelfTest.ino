// Samotestujący się szkic: część offline + część z serwerem.
// Wynik na Serial: PASS/FAIL dla każdego testu i podsumowanie.
#include <RelayDirectory.h>
#include <helpers/network.h>
#include <helpers/conversion.h>
#include <RelayConnection.h>
#include <lwip/sockets.h>
#include <lwip/tcp.h>
#include <atomic>

const char* WIFI_SSID     = "iprivate-4";
const char* WIFI_PASSWORD = "Tciaszczyk1980";
const char*    DIRECTORY_HOST = "2a01:110f:530b:cfdf:76ac:49f:84f6:aa46";
const uint16_t DIRECTORY_PORT = 8080;
static DirectoryServer DIRECTORY;                  // ustawiany w setup()

// Miniserwer testowy TCP: python3 tcp_test_server.py 9100  (na tym samym hoście co katalog)
const char*    TCP_TEST_HOST = "2a01:110f:530b:cfdf:76ac:49f:84f6:aa46";
const uint16_t TCP_TEST_PORT = 9100;

const uint8_t KEY_A[32] = { 1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,
                            17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32 };
const uint8_t KEY_UNKNOWN[32] = { 0xEE };
const uint8_t KEY_B[32] = { 0xB1 };
const uint8_t KEY_C[32] = { 0xC1 };

// Typ używany w sygnaturze funkcji: musi być przed pierwszą funkcją, bo preprocesor
// Arduino wstawia prototypy na początek pliku.
struct TcpSrvStats { int active = 0, graceful = 0, total = 0; };

// ---------- mini framework ----------
static int g_checks = 0, g_failed = 0;

#define CHECK(cond) do { g_checks++; if (!(cond)) { g_failed++; \
    Serial.printf("  FAIL %s:%d  %s\n", __FILE__, __LINE__, #cond); } } while (0)

#define RUN(test) do { int before = g_failed; Serial.printf("[%s]\n", #test); test(); \
    Serial.println(g_failed == before ? "  PASS" : "  ^^^ FAILED"); } while (0)

// ---------- testy offline ----------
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

// ---------- testy z serwerem ----------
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

// ---------- testy biblioteki TCP (RelayConnection) ----------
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

// --- heartbeat (blokujące zapytanie TCP do katalogu) przy otwartych połączeniach TCP ---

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

    CHECK(xTaskCreatePinnedToCore(hbTask, "hb", 8192, &hb, 1, nullptr, 1) == pdPASS);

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
    for (int i = 0; i < 3; i++) {
        w[i].id = i;
        w[i].rounds = 0; w[i].fail = 0; w[i].stop = false; w[i].done = false;
        CHECK(xTaskCreatePinnedToCore(connTask, "conn", 6144, &w[i], 1, nullptr, 1) == pdPASS);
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
    }

    Serial.printf("\n=== %d sprawdzen, %d nieudanych ===\n", g_checks, g_failed);
    Serial.println(g_failed == 0 ? "WSZYSTKO OK" : "SA BLEDY");
}

void loop() {}