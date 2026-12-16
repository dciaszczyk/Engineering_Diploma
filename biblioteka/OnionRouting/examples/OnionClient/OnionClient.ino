// Klient: buduje obwód przez HOPS relayów wybranych z katalogu, nawiązuje szyfrowanie end-to-end z celem i wysyła
// wiadomości. IPv6.
//
//   klient -> relay[0] -> relay[1] -> ... -> relay[HOPS-1] (exit) -> cel
//
// 0. Z serwera katalogowego (RelayDirectory) pobiera listę usług i relayów. Cel znajduje po kluczu SERVICE_PUB_HEX
//    (adres i port bierze z katalogu, a klucz z konfiguracji: tylko on uwierzytelnia cel end-to-end, katalogowi nie
//    wierzymy). Z relayów losuje HOPS różnych (katalog może ich mieć znacznie więcej niż potrzeba w obwodzie).
//    Gdy po DIRECTORY_TRIES próbach nie da się tego spełnić (za mało relayów, brak celu, brak wskazanego exitu)
//    program kończy się błędem i się zatrzymuje.
// 1. Do pierwszego relaya łączy się po TCP i robi CREATE (handshake z jego kluczem z katalogu: podszywający się
//    relay zostanie wykryty). Relay przydziela circuitId i zwraca go w nagłówku CREATED.
//    Kolejne hopy dodaje przez EXTEND przez obwód (id przydziela każdy z nich sam, klient go nie widzi).
// 2. Prosi ostatni hop (exit) o połączenie z celem (T_CONNECT), po czym robi wymianę kluczy e2e: HELLO (wersja, suite,
//    id klucza celu, E) i odpowiedź celu (R' + potwierdzenie) idą jako T_DATA (typ + długość + dane) na to połączenie.
//    Dopiero po zweryfikowaniu potwierdzenia (cel uwierzytelniony) klient wysyła dane. Jedna wiadomość e2e = jedna
//    komórka T_DATA, więc nie ma żadnego dodatkowego ramkowania.
// 3. Wysyła wiadomości i wypisuje odpowiedź. Źródła wiadomości:
//      - stały tekst AUTO_MESSAGE co AUTO_SEND_INTERVAL_MS (pusty tekst albo interwał 0 = wyłączone),
//      - linia wpisana w Serial Monitor (ustaw zakończenie linii na "Newline" albo "Both NL & CR"), do 482 B.
//    Polecenia w Serial Monitor: /new (nowy obwód i nowy losowy wybór relayów), /help. Wiadomość zaczynającą się od
//    '/' wyślesz, dopisując drugi ukośnik: "//tekst" wysyła "/tekst".
//    Po błędzie (też po osiągnięciu limitu sesji) zamyka obwód i buduje nowy, z nowym losowaniem relayów.
//
// Gniazda lwIP (limit 10 na układ): klient trzyma 1 połączenie do pierwszego relaya, a na czas zapytania do katalogu
// otwiera chwilowo jeszcze jedno (zapytania do katalogu idą przed zestawieniem obwodu, nie w trakcie).
#include <WiFi.h>
#include <OnionNet.h>
#include <OnionCircuit.h>
#include <OnionSeal.h>
#include <OnionDirectory.h>

// ===== KONFIGURACJA =====
const char* WIFI_SSID     = "MojaSiec";
const char* WIFI_PASSWORD = "MojeHaslo123";

// Serwer katalogowy: literał IPv6.
const char*    DIRECTORY_HOST = "2001:fd8:0:6::1";
const uint16_t DIRECTORY_PORT = 8080;
const uint8_t  DIRECTORY_TRIES    = 3;       // próby pobrania i ułożenia ścieżki, zanim program zakończy się błędem
const uint32_t DIRECTORY_RETRY_MS = 3000;

// Ile relayów w obwodzie, razem z exitem. Dozwolone onion::MIN_HOPS..onion::MAX_HOPS (3..8): 3 to rozsądne minimum
// (hop środkowy nie zna ani nadawcy, ani celu), a każdy kolejny hop wydłuża budowę obwodu o handshake i opóźnienie
// każdej wiadomości o jedną warstwę, a przy tym zajmuje kolejny relay. Domyślnie 3.
const uint8_t HOPS = 3;

// Klucz publiczny celu (64 znaki hex, linia 'public key:' z logu OnionService). Adres i port cel ma w katalogu.
const char* SERVICE_PUB_HEX = "0000000000000000000000000000000000000000000000000000000000000000";

// Opcjonalnie: klucz publiczny relaya, który ma być OSTATNIM hopem (exitem). Katalog nie mówi, które relaye są
// exitami (EXIT_ENABLED w OnionRelay i cel na liście EXIT_ALLOW), więc najpewniej jest wskazać go tutaj.
// Pusty tekst = ostatni hop też losowany: wtedy KAŻDY relay w katalogu musi być exitem do celu, inaczej budowa się nie uda.
const char* EXIT_PUB_HEX = "";

// Co wysyłać. AUTO_MESSAGE = stały tekst przechodzący przez cały obwód i e2e (max 482 B); "" lub 0 ms = tylko z Serial.
const char*    AUTO_MESSAGE          = "hello onion";
const uint32_t AUTO_SEND_INTERVAL_MS = 3000;

const uint32_t STEP_TIMEOUT_MS  = 8000;    // czas na odpowiedź w każdym kroku
const uint32_t RETRY_DELAY_MS   = 5000;
// ========================

static_assert(HOPS >= onion::MIN_HOPS && HOPS <= onion::MAX_HOPS, "HOPS poza zakresem onion::MIN_HOPS..MAX_HOPS");

// Ile węzłów jednego rodzaju czytamy z katalogu naraz (rekord ~64 B). Katalog może mieć ich więcej: widzimy wtedy
// tylko tyle, ile zwróci serwer.
const uint8_t MAX_FETCH = 64;

static onion::ClientCircuit circuit;
static onion::Tcp           uplink;
static onion::CellRx        rx;
static uint32_t             circId = 0;       // przydzielone przez pierwszy relay
static onion::E2eSession    e2e;

static DirectoryServer DIRECTORY;
static Relay    nodes[MAX_FETCH];                // bufor na odpowiedź katalogu (używany kolejno dla usług i relayów)
static uint8_t  hopAddr[HOPS][16];
static uint16_t hopPort[HOPS];
static uint8_t  hopPub[HOPS][32];
static uint8_t  svcAddr[16];
static uint16_t svcPort = 0;
static uint8_t  svcPub[32];
static uint8_t  exitPub[32];
static bool     haveExitPin = false;
static bool     up = false;
static uint32_t nextAttempt = 0, nextSend = 0;

// Błąd, którego nie da się naprawić ponowieniem: wypisuje powód i zatrzymuje program.
static void fatal(const char* why) {
    Serial.printf("[client] BŁĄD: %s. Program zatrzymany.\n", why);
    while (true) delay(1000);
}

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

// Klucz złożony z samych zer to wartość z szablonu konfiguracji (nie istnieje klucz prywatny, który do niego pasuje).
static bool isPlaceholderKey(const uint8_t* k) {
    uint8_t acc = 0;
    for (int i = 0; i < 32; i++) acc |= k[i];
    return acc == 0;
}

static bool parseConfig() {
    if (!onion::hexToBytes(SERVICE_PUB_HEX, svcPub, 32)) { Serial.println("[client] zły klucz celu (SERVICE_PUB_HEX)"); return false; }
    if (isPlaceholderKey(svcPub)) { Serial.println("[client] uzupełnij SERVICE_PUB_HEX (linia 'public key:' z logu OnionService)"); return false; }
    haveExitPin = EXIT_PUB_HEX[0] != '\0';
    if (haveExitPin) {
        if (!onion::hexToBytes(EXIT_PUB_HEX, exitPub, 32) || isPlaceholderKey(exitPub)) { Serial.println("[client] zły klucz exitu (EXIT_PUB_HEX)"); return false; }
    }
    if (!DIRECTORY.set(DIRECTORY_HOST, DIRECTORY_PORT)) { Serial.println("[client] zły DIRECTORY_HOST (wymagany literał IPv6)"); return false; }
    return true;
}

// ---- Katalog: cel i losowa ścieżka ----

static char pathErr[96];

// Jedna próba: cel z katalogu (po kluczu), potem HOPS różnych relayów. nullptr = sukces (hopAddr/hopPort/hopPub, svcAddr/svcPort
// wypełnione), inaczej tekst błędu.
static const char* tryChoosePath() {
    // 1. cel
    size_t n = directoryFetchNodes(DIRECTORY, nodes, MAX_FETCH, NodeKind::Service);
    if (n == 0) return "katalog niedostępny albo nie ma w nim żadnych usług";
    bool found = false;
    for (size_t i = 0; i < n && !found; i++) {
        if (memcmp(nodes[i].pub, svcPub, 32) != 0) continue;
        if (!onion::nodeAddr(nodes[i], svcAddr)) continue;
        svcPort = nodes[i].port;
        found = true;
    }
    if (!found) return "usługa o kluczu SERVICE_PUB_HEX nie jest zarejestrowana w katalogu";

    // 2. relaye: tylko użyteczne (adres IPv6, nie klucz z szablonu), bez powtórzeń po kluczu
    n = directoryFetchNodes(DIRECTORY, nodes, MAX_FETCH, NodeKind::Relay);
    if (n == 0) return "katalog nie zwrócił żadnych relayów";
    uint8_t usable[MAX_FETCH];
    size_t  u = 0;
    int     exitIdx = -1;
    for (size_t i = 0; i < n; i++) {
        uint8_t addr[16];
        if (!onion::nodeAddr(nodes[i], addr) || isPlaceholderKey(nodes[i].pub)) continue;
        bool dup = false;
        for (size_t j = 0; j < u && !dup; j++) dup = memcmp(nodes[usable[j]].pub, nodes[i].pub, 32) == 0;
        if (dup) continue;
        if (haveExitPin && memcmp(nodes[i].pub, exitPub, 32) == 0) { exitIdx = (int)i; continue; }   // exit poza pulą losowania
        usable[u++] = (uint8_t)i;
    }
    if (haveExitPin && exitIdx < 0) return "relay z EXIT_PUB_HEX nie jest zarejestrowany w katalogu";
    uint8_t need = haveExitPin ? HOPS - 1 : HOPS;                 // tyle trzeba wylosować z puli
    if (u < need) {
        snprintf(pathErr, sizeof(pathErr), "za mało relayów w katalogu: użytecznych %u, potrzeba %u (HOPS)",
                 (unsigned)(u + (haveExitPin ? 1 : 0)), (unsigned)HOPS);
        return pathErr;
    }

    // 3. losowanie bez powtórzeń; przy wskazanym exicie idzie on na koniec
    uint8_t pick[HOPS];
    for (uint8_t k = 0; k < need; k++) {
        uint32_t r;
        if (!onion::randomBelow((uint32_t)(u - k), &r)) return "brak entropii do losowania ścieżki";
        uint8_t t = usable[k + r]; usable[k + r] = usable[k]; usable[k] = t;
        pick[k] = usable[k];
    }
    if (haveExitPin) pick[HOPS - 1] = (uint8_t)exitIdx;

    for (uint8_t k = 0; k < HOPS; k++) {
        const Relay& r = nodes[pick[k]];
        onion::nodeAddr(r, hopAddr[k]);
        hopPort[k] = r.port;
        memcpy(hopPub[k], r.pub, 32);
    }
    Serial.printf("[client] z katalogu: %u użytecznych relayów, losuję %u hopów%s\n",
                  (unsigned)(u + (haveExitPin ? 1 : 0)), (unsigned)HOPS, haveExitPin ? " (exit wskazany w EXIT_PUB_HEX)" : "");
    return nullptr;
}

// Ponawia tryChoosePath() DIRECTORY_TRIES razy. nullptr = sukces, inaczej błąd ostatniej próby.
static const char* choosePath() {
    const char* err = "?";
    for (uint8_t attempt = 1; attempt <= DIRECTORY_TRIES; attempt++) {
        err = tryChoosePath();
        if (!err) return nullptr;
        Serial.printf("[client] katalog: %s (próba %u/%u)\n", err, (unsigned)attempt, (unsigned)DIRECTORY_TRIES);
        if (attempt < DIRECTORY_TRIES) delay(DIRECTORY_RETRY_MS);
    }
    return err;
}

static void printPath() {
    for (uint8_t k = 0; k < HOPS; k++) {
        char addr[48], hex[9];
        onion::formatIPv6(hopAddr[k], addr, sizeof(addr));
        onion::bytesToHex(hopPub[k], 4, hex);
        Serial.printf("[client]   hop %u%s: [%s]:%u (klucz %s...)\n", (unsigned)k, k == HOPS - 1 ? " (exit)" : "", addr, (unsigned)hopPort[k], hex);
    }
    char addr[48];
    onion::formatIPv6(svcAddr, addr, sizeof(addr));
    Serial.printf("[client]   cel: [%s]:%u\n", addr, (unsigned)svcPort);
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
    if (!uplink.openTo(hopAddr[0], hopPort[0], 3000)) { Serial.println("[client] brak połączenia z pierwszym relayem"); return false; }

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
        Serial.println("[client] hop 0: potwierdzenie klucza NIE przeszło (zły relay albo klucz w katalogu nie pasuje do relaya)");
        return false;
    }
    circId = rx.cell.circuitId;                              // id przydzielone przez relay
    circuit.addHop(&k);
    Serial.printf("[client] hop 0 gotowy (circuitId %08x)\n", (unsigned)circId);

    // kolejne hopy: EXTEND przez ostatni dotychczasowy hop
    for (uint8_t i = 1; i < HOPS; i++) {
        onion::Handshake h;
        if (!h.start()) return false;
        uint8_t body[onion::EXTEND_BODY_SIZE];
        body[0] = onion::T_EXTEND;
        memcpy(body + 1, hopAddr[i], onion::ADDR_SIZE);
        onion::putBe16(body + 1 + onion::ADDR_SIZE, hopPort[i]);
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
    onion::putBe16(body + 1 + onion::ADDR_SIZE, svcPort);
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
    const char* err = choosePath();
    if (err) fatal(err);                                      // nie da się spełnić HOPS / celu: koniec programu
    printPath();

    uint32_t t0 = millis();
    if (!buildCircuit()) return false;
    Serial.printf("[client] obwód gotowy (%u hopów) po %lu ms\n", (unsigned)HOPS, (unsigned long)(millis() - t0));

    if (!connectViaExit()) return false;
    t0 = millis();
    if (!e2eHandshake()) return false;
    Serial.printf("[client] e2e zestawione (cel uwierzytelniony) po %lu ms\n", (unsigned long)(millis() - t0));
    return true;
}

// Wysyła jedną wiadomość przez cały obwód i wypisuje odpowiedź. false = błąd wymiany (obwód do zamknięcia).
static bool sendMessage(const uint8_t* msg, size_t len) {
    static uint8_t reply[onion::MAX_DATA_SIZE];
    size_t rl = 0;
    uint32_t t0 = millis();
    if (!exchange(msg, len, reply, &rl)) return false;
    Serial.printf("[client] \"%.*s\" -> \"%.*s\" (%lu ms)\n", (int)len, (const char*)msg, (int)rl, (const char*)reply, (unsigned long)(millis() - t0));
    return true;
}

// Zbiera znaki z Serial do końca linii. Zwraca długość gotowej linii w lineBuf (0 = jeszcze nie ma albo pusta).
static char   lineBuf[onion::E2E_MAX_PLAIN + 1];
static size_t lineLen = 0;
static bool   lineTooLong = false;

static size_t pollSerialLine() {
    while (Serial.available()) {
        int ch = Serial.read();
        if (ch == '\r') continue;
        if (ch != '\n') {
            if (lineLen < sizeof(lineBuf) - 1) lineBuf[lineLen++] = (char)ch; else lineTooLong = true;
            continue;
        }
        size_t n = lineLen;
        bool tooLong = lineTooLong;
        lineLen = 0;
        lineTooLong = false;
        if (tooLong) { Serial.printf("[client] linia za długa (max %u B), pominięta\n", (unsigned)onion::E2E_MAX_PLAIN); return 0; }
        lineBuf[n] = '\0';
        return n;
    }
    return 0;
}

// Linia z Serial: polecenie (/new, /help) albo wiadomość. false = błąd wymiany.
static bool handleLine(const char* line, size_t n) {
    if (line[0] == '/' && !(n > 1 && line[1] == '/')) {
        if (strcmp(line, "/new") == 0) { teardown("polecenie /new"); nextAttempt = millis(); return true; }
        if (strcmp(line, "/help") == 0) {
            Serial.println("[client] /new - nowy obwód z nowym losowaniem relayów; //tekst - wyślij \"/tekst\"; inna linia - wyślij jako wiadomość");
            return true;
        }
        Serial.println("[client] nieznane polecenie, /help pokaże listę");
        return true;
    }
    if (line[0] == '/') { line++; n--; }                         // "//tekst" -> wiadomość "/tekst"
    return sendMessage((const uint8_t*)line, n);
}

void setup() {
    Serial.begin(115200);
    delay(500);
    if (!onion::wifiConnect(WIFI_SSID, WIFI_PASS, 30000)) { Serial.println("[client] brak WiFi / adresu IPv6, restart"); delay(1000); ESP.restart(); }
    if (onion::rngSource() == onion::RngSource::None) { Serial.println("[client] BRAK ŹRÓDŁA ENTROPII, stop"); while (true) delay(1000); }
    if (!parseConfig()) { Serial.println("[client] błędna konfiguracja, stop"); while (true) delay(1000); }
    Serial.println("[client] gotowy; po zestawieniu obwodu wpisz w Serial Monitor wiadomość (Enter wysyła) albo /help");
}

void loop() {
    if (!up) {
        if ((int32_t)(millis() - nextAttempt) < 0) { delay(10); return; }
        if (startSession()) { up = true; nextSend = millis() + AUTO_SEND_INTERVAL_MS; }
        else teardown("nie udało się zestawić sesji");
        return;                                                   // wpisane w międzyczasie linie czekają w buforze Serial
    }

    size_t n = pollSerialLine();
    if (n) {
        if (!handleLine(lineBuf, n)) teardown("błąd wymiany");
        return;
    }

    if (AUTO_MESSAGE[0] && AUTO_SEND_INTERVAL_MS && (int32_t)(millis() - nextSend) >= 0) {
        nextSend = millis() + AUTO_SEND_INTERVAL_MS;
        if (!sendMessage((const uint8_t*)AUTO_MESSAGE, strlen(AUTO_MESSAGE))) { teardown("błąd wymiany"); return; }
    }
    delay(5);
}
