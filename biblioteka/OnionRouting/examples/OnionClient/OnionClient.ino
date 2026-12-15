// Klient: buduje obwód przez N relayów, nawiązuje szyfrowanie end-to-end z celem i wysyła wiadomości. IPv6.
//
//   klient -> relay[0] -> relay[1] -> ... -> relay[N-1] (exit) -> cel
//
// 1. Do pierwszego relaya łączy się po TCP i robi CREATE (handshake z jego kluczem z konfiguracji:
//    podszywający się relay zostanie wykryty). Relay przydziela circuitId i zwraca go w nagłówku CREATED.
//    Kolejne hopy dodaje przez EXTEND przez obwód (id przydziela każdy z nich sam, klient go nie widzi).
// 2. Prosi ostatni hop (exit) o połączenie z celem (T_CONNECT), po czym robi wymianę kluczy e2e: HELLO (wersja, suite,
//    id klucza celu, E) i odpowiedź celu (R' + potwierdzenie) idą jako T_DATA (typ + długość + dane) na to połączenie.
//    Dopiero po zweryfikowaniu potwierdzenia (cel uwierzytelniony) klient wysyła dane. Jedna wiadomość e2e = jedna
//    komórka T_DATA, więc nie ma żadnego dodatkowego ramkowania.
// 3. Co SEND_INTERVAL_MS wysyła wiadomość i wypisuje odpowiedź. Po błędzie (też po osiągnięciu limitu
//    sesji) zamyka obwód i buduje nowy.
#include <WiFi.h>
#include <OnionNet.h>
#include <OnionCircuit.h>
#include <OnionSeal.h>

// ===== KONFIGURACJA =====
const char* WIFI_SSID = "twoja-siec";
const char* WIFI_PASS = "twoje-haslo";

struct RelayCfg { const char* ip; uint16_t port; const char* pubHex; };
// Kolejność = kolejność w obwodzie; ostatni jest exitem (musi mieć EXIT_ENABLED i cel na liście EXIT_ALLOW).
// Klucze publiczne (64 znaki hex) wypisuje każdy relay po uruchomieniu.
const RelayCfg PATH[] = {
    { "2001:db8::11", 9001, "0000000000000000000000000000000000000000000000000000000000000000" },
    { "2001:db8::12", 9001, "0000000000000000000000000000000000000000000000000000000000000000" },
    { "2001:db8::13", 9001, "0000000000000000000000000000000000000000000000000000000000000000" },
};
const char*    SERVICE_IP       = "2001:db8::50";
const uint16_t SERVICE_PORT     = 9200;
const char*    SERVICE_PUB_HEX  = "0000000000000000000000000000000000000000000000000000000000000000";

const uint32_t SEND_INTERVAL_MS = 3000;
const uint32_t STEP_TIMEOUT_MS  = 8000;    // czas na odpowiedź w każdym kroku
const uint32_t RETRY_DELAY_MS   = 5000;
// ========================

const uint8_t N_HOPS = sizeof(PATH) / sizeof(PATH[0]);
static_assert(N_HOPS >= onion::MIN_HOPS && N_HOPS <= onion::MAX_HOPS, "liczba hopów poza zakresem onion::MIN_HOPS..MAX_HOPS");

static onion::ClientCircuit circuit;
static onion::Tcp           uplink;
static onion::CellRx        rx;
static uint32_t             circId = 0;       // przydzielone przez pierwszy relay
static onion::E2eSession    e2e;

static uint8_t  hopAddr[N_HOPS][16];
static uint8_t  hopPub[N_HOPS][32];
static uint8_t  svcAddr[16];
static uint8_t  svcPub[32];
static bool     up = false;
static uint32_t nextAttempt = 0, nextSend = 0, counter = 0;

static void teardown(const char* why) {
    Serial.printf("[client] zamykam obwód: %s\n", why);
    if (uplink.connected() && circId) onion::cellWrite(uplink, circId, onion::CMD_DESTROY, nullptr);
    uplink.stop();
    circuit.wipe();
    e2e.wipe();
    circId = 0;
    up = false;
    nextAttempt = millis() + RETRY_DELAY_MS;
}

static bool parseConfig() {
    for (uint8_t i = 0; i < N_HOPS; i++) {
        if (!onion::parseIPv6(PATH[i].ip, hopAddr[i])) { Serial.printf("[client] zły adres IPv6 hopa %u\n", i); return false; }
        if (!onion::hexToBytes(PATH[i].pubHex, hopPub[i], 32)) { Serial.printf("[client] zły klucz hopa %u\n", i); return false; }
    }
    if (!onion::parseIPv6(SERVICE_IP, svcAddr)) { Serial.println("[client] zły adres IPv6 celu"); return false; }
    if (!onion::hexToBytes(SERVICE_PUB_HEX, svcPub, 32)) { Serial.println("[client] zły klucz celu"); return false; }
    return true;
}

// Zapieczętuj `body` do hopa `dest` i wyślij.
static bool sendBody(uint8_t dest, const uint8_t* body, size_t len) {
    uint8_t payload[onion::CELL_PAYLOAD_SIZE];
    onion::Err e = circuit.seal(dest, body, len, payload);
    if (e != onion::Err::Ok) { Serial.printf("[client] seal: %s\n", onion::errName(e)); return false; }
    return onion::cellWrite(uplink, circId, onion::CMD_RELAY, payload);
}

// Odbierz jedną komórkę RELAY i zdejmij warstwy. body: 493 B.
static bool recvBody(uint8_t* origin, uint8_t* body, uint32_t timeoutMs) {
    if (!onion::cellWait(uplink, rx, timeoutMs)) { Serial.println("[client] brak odpowiedzi / połączenie zamknięte"); return false; }
    if (rx.cell.circuitId != circId) { Serial.println("[client] zły circuitId"); return false; }
    if (rx.cell.command == onion::CMD_DESTROY) { Serial.println("[client] relay zamknął obwód (DESTROY)"); return false; }
    if (rx.cell.command != onion::CMD_RELAY) { Serial.println("[client] nieoczekiwana komenda"); return false; }
    onion::Err e = circuit.open(rx.cell.payload, origin);
    if (e != onion::Err::Ok) { Serial.printf("[client] open: %s\n", onion::errName(e)); return false; }
    memcpy(body, rx.cell.payload + onion::RELAY_HEADER_SIZE, onion::TERMINAL_SIZE);
    return true;
}

static bool buildCircuit() {
    circuit.wipe();
    uplink.stop();
    rx.have = 0;
    circId = 0;
    if (!uplink.openTo(hopAddr[0], PATH[0].port, 3000)) { Serial.println("[client] brak połączenia z pierwszym relayem"); return false; }

    // hop 0: CREATE (circuitId = 0, przydzieli go relay)
    onion::Handshake hs;
    uint8_t pl[onion::CELL_PAYLOAD_SIZE];
    if (!hs.start()) return false;
    onion::makeCreatePayload(hs.pub, pl);
    if (!onion::cellWrite(uplink, 0, onion::CMD_CREATE, pl)) return false;
    if (!onion::cellWait(uplink, rx, STEP_TIMEOUT_MS)) { Serial.println("[client] brak CREATED"); return false; }
    if (rx.cell.command == onion::CMD_DESTROY) {
        Serial.printf("[client] relay odrzucił CREATE (wersja relaya: %u, nasza: %u; przy równych to limit tempa lub brak miejsca)\n",
                      rx.cell.payload[0], onion::PROTO_VERSION);
        return false;
    }
    onion::HopKeys k;
    if (rx.cell.command != onion::CMD_CREATED || rx.cell.circuitId == 0 || !onion::createdMatches(rx.cell.payload, hs.pub) ||
        !hs.finish(onion::PROTO_VERSION, hopPub[0], rx.cell.payload, rx.cell.payload + onion::PUB_SIZE, &k)) {
        Serial.println("[client] hop 0: potwierdzenie klucza NIE przeszło (zły relay lub klucz w konfiguracji)");
        return false;
    }
    circId = rx.cell.circuitId;                              // id przydzielone przez relay
    circuit.addHop(&k);
    Serial.printf("[client] hop 0 gotowy (circuitId %08x)\n", (unsigned)circId);

    // kolejne hopy: EXTEND przez ostatni dotychczasowy hop
    for (uint8_t i = 1; i < N_HOPS; i++) {
        onion::Handshake h;
        if (!h.start()) return false;
        uint8_t body[onion::EXTEND_BODY_SIZE];
        body[0] = onion::T_EXTEND;
        memcpy(body + 1, hopAddr[i], onion::ADDR_SIZE);
        onion::putBe16(body + 1 + onion::ADDR_SIZE, PATH[i].port);
        body[1 + onion::ADDR_SIZE + 2] = onion::PROTO_VERSION;
        memcpy(body + 1 + onion::ADDR_SIZE + 3, h.pub, 32);
        if (!sendBody(i - 1, body, sizeof(body))) return false;

        uint8_t origin, reply[onion::TERMINAL_SIZE];
        if (!recvBody(&origin, reply, STEP_TIMEOUT_MS)) return false;
        if (origin != i - 1 || reply[0] != onion::T_EXTENDED) { Serial.println("[client] zła odpowiedź na EXTEND"); return false; }
        if (!h.finish(onion::PROTO_VERSION, hopPub[i], reply + 1, reply + 33, &k)) {
            Serial.printf("[client] hop %u: potwierdzenie klucza NIE przeszło\n", i);
            return false;
        }
        circuit.addHop(&k);
        Serial.printf("[client] hop %u gotowy\n", i);
    }
    return true;
}

// Prosi exit o otwarcie połączenia z celem: T_CONNECT ip(16) port(2) -> T_CONNECTED status(1).
static bool connectViaExit() {
    uint8_t exitHop = circuit.hops() - 1;
    uint8_t body[onion::CONNECT_BODY_SIZE];
    body[0] = onion::T_CONNECT;
    memcpy(body + 1, svcAddr, onion::ADDR_SIZE);
    onion::putBe16(body + 1 + onion::ADDR_SIZE, SERVICE_PORT);
    if (!sendBody(exitHop, body, sizeof(body))) return false;

    uint8_t origin, reply[onion::TERMINAL_SIZE];
    if (!recvBody(&origin, reply, STEP_TIMEOUT_MS)) return false;
    if (origin != exitHop || reply[0] != onion::T_CONNECTED) { Serial.println("[client] zła odpowiedź na T_CONNECT"); return false; }
    if (reply[1] != onion::STATUS_OK) { Serial.println("[client] exit odmówił albo nie połączył się z celem (STATUS_FAILED)"); return false; }
    return true;
}

// Wysyła `n` bajtów jako dane jednego T_DATA (typ | długość(2) | dane) do exitu.
static bool sendRecord(const uint8_t* data, size_t n) {
    uint8_t body[onion::TERMINAL_SIZE];
    body[0] = onion::T_DATA;
    onion::putBe16(body + 1, (uint16_t)n);
    memcpy(body + onion::DATA_HEADER_SIZE, data, n);
    return sendBody(circuit.hops() - 1, body, onion::DATA_HEADER_SIZE + n);
}

// Odbiera jeden T_DATA od exitu (dane do `data`, maks. MAX_DATA_SIZE B).
static bool recvRecord(uint8_t* data, size_t* n) {
    uint8_t origin, body[onion::TERMINAL_SIZE];
    if (!recvBody(&origin, body, STEP_TIMEOUT_MS)) return false;
    if (origin != circuit.hops() - 1 || body[0] != onion::T_DATA) { Serial.println("[client] nieoczekiwana odpowiedź"); return false; }
    *n = onion::getBe16(body + 1);
    if (*n > onion::MAX_DATA_SIZE) return false;
    memcpy(data, body + onion::DATA_HEADER_SIZE, *n);
    return true;
}

// Wymiana kluczy e2e z celem: HELLO -> odpowiedź (R' + potwierdzenie). Po sukcesie cel jest uwierzytelniony.
static bool e2eHandshake() {
    if (e2e.beginClient(svcPub) != onion::Err::Ok) return false;
    uint8_t hello[onion::E2E_HELLO_SIZE], reply[onion::MAX_DATA_SIZE];
    size_t rl = 0;
    if (e2e.makeHello(hello) != onion::Err::Ok || !sendRecord(hello, sizeof(hello)) || !recvRecord(reply, &rl)) return false;
    onion::Err e = e2e.finish(reply, rl);
    if (e != onion::Err::Ok) { Serial.printf("[client] wymiana kluczy e2e: %s (zły cel albo niezgodny klucz/wersja)\n", onion::errName(e)); return false; }
    return true;
}

// Szyfruje `msg` i wysyła jako jeden T_DATA; czeka na jeden T_DATA z odpowiedzią i odszyfrowuje ją do `reply`.
static bool exchange(const uint8_t* msg, size_t len, uint8_t* reply, size_t* replyLen) {
    if (len > onion::E2E_MAX_PLAIN) { Serial.println("[client] wiadomość za długa na jedną komórkę"); return false; }
    uint8_t wire[onion::MAX_DATA_SIZE];
    size_t wl = 0;
    onion::Err e = e2e.seal(msg, len, wire, &wl);
    if (e != onion::Err::Ok) { Serial.printf("[client] e2e seal: %s\n", onion::errName(e)); return false; }
    if (!sendRecord(wire, wl)) return false;

    size_t n = 0;
    if (!recvRecord(wire, &n)) return false;
    e = e2e.open(wire, n, reply, replyLen);
    if (e != onion::Err::Ok) { Serial.printf("[client] e2e open: %s\n", onion::errName(e)); return false; }
    return true;
}

static bool startSession() {
    uint32_t t0 = millis();
    if (!buildCircuit()) return false;
    Serial.printf("[client] obwód gotowy (%u hopów) po %lu ms\n", N_HOPS, (unsigned long)(millis() - t0));

    if (!connectViaExit()) return false;
    t0 = millis();
    if (!e2eHandshake()) return false;
    Serial.printf("[client] e2e zestawione (cel uwierzytelniony) po %lu ms\n", (unsigned long)(millis() - t0));
    return true;
}

void setup() {
    Serial.begin(115200);
    delay(500);
    if (!onion::wifiConnect(WIFI_SSID, WIFI_PASS, 30000)) { Serial.println("[client] brak WiFi / adresu IPv6, restart"); delay(1000); ESP.restart(); }
    if (onion::rngSource() == onion::RngSource::None) { Serial.println("[client] BRAK ŹRÓDŁA ENTROPII, stop"); while (true) delay(1000); }
    if (!parseConfig()) { Serial.println("[client] błędna konfiguracja, stop"); while (true) delay(1000); }
}

void loop() {
    if (!up) {
        if ((int32_t)(millis() - nextAttempt) < 0) { delay(10); return; }
        if (startSession()) { up = true; nextSend = millis() + SEND_INTERVAL_MS; counter = 0; }
        else teardown("nie udało się zestawić sesji");
        return;
    }
    if ((int32_t)(millis() - nextSend) < 0) { delay(10); return; }
    nextSend = millis() + SEND_INTERVAL_MS;

    char msg[48];
    int n = snprintf(msg, sizeof(msg), "ping #%lu", (unsigned long)++counter);
    static uint8_t reply[onion::MAX_DATA_SIZE];
    size_t rl = 0;
    uint32_t t0 = millis();
    if (!exchange((const uint8_t*)msg, n, reply, &rl)) { teardown("błąd wymiany"); return; }
    Serial.printf("[client] \"%s\" -> \"%.*s\" (%lu ms)\n", msg, (int)rl, (const char*)reply, (unsigned long)(millis() - t0));
}
