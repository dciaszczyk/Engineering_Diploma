// Relay: przekazuje komórki obwodów i (opcjonalnie) jako ostatni hop łączy się z celem (exit). Wszystko po IPv6.
//
// Wiele obwodów dzieli jedno połączenie TCP. Obwód to para (łącze, id): id przydziela relay, który odebrał CREATE,
// i zwraca je w nagłówku CREATED. Relay:
//   CREATE              -> handshake, PRZYDZIELA circuitId, odpowiada CREATED (id w nagłówku, echo E w ładunku)
//   RELAY (nie dla nas) -> zdejmuje warstwę i przekazuje do następnego hopa
//   RELAY dla nas       -> T_EXTEND (łączy się z następnym relayem albo używa już otwartego łącza do niego),
//                          a jako exit: T_CONNECT (otwiera połączenie do celu) i T_DATA (rekord na to połączenie)
//   RELAY z następnego  -> dokłada warstwę i oddaje klientowi
// Każdy błąd kryptograficzny = DESTROY obwodu (patrz README.md). Przerwanie łącza zamyka wszystkie jego obwody.
//
// Odpowiedź CREATED na łączu wychodzącym dopasowuje się do oczekującego obwodu po echu pierwszych 16 B klucza E,
// bo nowe id nic nie mówi o tym, na który CREATE odpowiada. DESTROY z id = 0 (odmowa CREATE: zła wersja, limit)
// kończy najstarsze oczekujące rozszerzanie na tym łączu.
//
// Przy pierwszym uruchomieniu relay tworzy klucz statyczny i zapisuje go w NVS.
//
// Katalog: relay rejestruje się w serwerze katalogowym (RelayDirectory) jako NodeKind::Relay i co
// DIRECTORY_HEARTBEAT_MS wysyła heartbeat (bez niego serwer wypisuje węzeł z listy). Heartbeat jest blokujący,
// więc działa w osobnym tasku przypiętym do rdzenia HB_CORE (patrz OnionDirectory.h). Klient pobiera z katalogu
// listę relayów i sam wybiera z niej ścieżkę, więc klucza nie trzeba już wklejać ręcznie.
//
// Limit gniazd (lwIP, domyślnie 10 na cały układ): 1 nasłuchujące + MAX_LINKS łączy + MAX_EXIT_CONNS połączeń do celów
// to stałe zajęcie; do tego chwilowo 1 gniazdo na odrzucane połączenie (brak wolnego łącza) i 1 na zapytanie do katalogu.
// static_assert niżej pilnuje, żeby suma mieściła się w limicie. Nie zwiększaj MAX_LINKS bez podniesienia
// CONFIG_LWIP_MAX_SOCKETS (w Arduino: wymaga własnego buildu rdzenia), bo heartbeat zacznie zawodzić i katalog usunie węzeł.
//
// Uproszczenia przykładu: otwarcie nowego połączenia (do następnego relaya albo do celu) i zapis do zatkanego gniazda
// są blokujące (do kilku sekund), w tym czasie pozostałe obwody czekają.
#include <WiFi.h>
#include <OnionNet.h>
#include <OnionCircuit.h>
#include <OnionDirectory.h>

// ===== KONFIGURACJA =====
const char* WIFI_SSID     = "MojaSiec";
const char* WIFI_PASS = "MojeHaslo123";
const uint16_t LISTEN_PORT = 9001;

// Serwer katalogowy: literał IPv6. Heartbeat musi być częstszy niż czas życia wpisu na serwerze (server/app/relay_list.py).
const char*    DIRECTORY_HOST = "2001:fd8:0:6::1";
const uint16_t DIRECTORY_PORT = 8080;
const uint32_t DIRECTORY_HEARTBEAT_MS = 30000;

// Exit: relay, który ma być OSTATNIM hopem, łączy się z celem. Domyślnie wyłączone, a nawet po włączeniu
// wolno mu łączyć się wyłącznie z celami z tej listy (inaczej byłby otwartym proxy do Twojej sieci).
const bool EXIT_ENABLED = false;
struct ExitDest { const char* ip; uint16_t port; };
const ExitDest EXIT_ALLOW[] = { { "2001:db8::50", 9200 } };

// Min. odstęp między przyjętymi CREATE (każdy kosztuje 3 mnożenia na krzywej). 0 = bez limitu.
const uint32_t CREATE_MIN_INTERVAL_MS = 100;
const uint32_t CONNECT_TIMEOUT_MS = 3000;
const uint32_t EXTEND_TIMEOUT_MS  = 6000;     // tyle czeka na CREATED od następnego hopa
const uint32_t IDLE_TIMEOUT_MS    = 120000;   // obwód bez ruchu jest zamykany
const uint32_t LINK_IDLE_MS       = 10000;    // łącze bez żadnego obwodu jest zamykane
// Limity jednoczesnych połączeń (patrz uwaga o gniazdach na górze pliku).
const uint8_t  MAX_LINKS          = 4;
const uint8_t  MAX_CIRCUITS       = 8;
const uint8_t  MAX_EXIT_CONNS     = 3;
// ========================

// 1 nasłuchujące + łącza + połączenia do celów + 2 gniazda chwilowe (odrzucane połączenie, zapytanie do katalogu).
static_assert(1 + MAX_LINKS + MAX_EXIT_CONNS + 2 <= onion::LWIP_SOCKETS, "za dużo jednoczesnych połączeń na limit gniazd lwIP");

const uint8_t EXIT_ALLOW_N = sizeof(EXIT_ALLOW) / sizeof(EXIT_ALLOW[0]);

struct Link {
    bool         used = false, outbound = false, dead = false;
    onion::Tcp   tcp;
    onion::CellRx rx;
    uint8_t      addr[16] = { 0 };            // łącze wychodzące: adres następnego relaya
    uint16_t     port = 0;
    uint32_t     last = 0;
};

enum CircuitState : uint8_t { ST_FREE, ST_EXTENDING, ST_OPEN };

struct Circuit {
    CircuitState state = ST_FREE;
    int8_t       inLink = -1, outLink = -1;
    uint32_t     inId = 0;                    // przydzielone przez TEN relay (klucz w tablicy razem z inLink)
    uint32_t     outId = 0;                   // przydzielone przez następny hop (wartość, nie klucz); 0 = jeszcze brak
    uint8_t      extendEcho[onion::CREATED_ECHO_SIZE] = { 0 };
    uint32_t     extendDeadline = 0;
    uint32_t     last = 0;
    onion::Tcp   tgt;                         // połączenie z celem (exit)
    bool         tgtOpen = false;
    onion::DataRecordBuf tgtRx;               // rekordy T_DATA odebrane od celu
    onion::RelayHop hop;
};

static Link               links[MAX_LINKS];
static Circuit            circuits[MAX_CIRCUITS];
static onion::TcpListener listener;
static uint8_t            staticPriv[32], staticPub[32];
static uint8_t            exitAllowIp[EXIT_ALLOW_N][16];
static uint32_t           lastCreateMs = 0;
static DirectoryServer    DIRECTORY;
static DirectoryClient*   dirClient = nullptr;
static onion::DirectoryHeartbeat dirHb;

// ---- łącza i obwody: podstawy ----

// Zapis komórki na łączu. false = łącze padło (zostanie zamknięte w głównej pętli, razem z obwodami).
static bool sendOnLink(int li, uint32_t id, uint8_t cmd, const uint8_t* payload) {
    if (li < 0 || !links[li].used || links[li].dead) return false;
    if (onion::cellWrite(links[li].tcp, id, cmd, payload)) return true;
    links[li].dead = true;
    return false;
}

static void freeCircuit(Circuit& c) {
    c.tgt.stop();
    c.hop.wipe();
    c.state = ST_FREE;
    c.inLink = c.outLink = -1;
    c.inId = c.outId = 0;
    c.tgtOpen = false;
    c.tgtRx.have = 0;
}

// Zamyka obwód; opcjonalnie powiadamia strony (DESTROY).
static void destroyCircuit(Circuit& c, bool toIn, bool toOut, const char* why) {
    Serial.printf("[relay] obwód %08x zamknięty: %s\n", (unsigned)c.inId, why);
    if (toIn && c.inLink >= 0) sendOnLink(c.inLink, c.inId, onion::CMD_DESTROY, nullptr);
    if (toOut && c.outLink >= 0 && c.outId) sendOnLink(c.outLink, c.outId, onion::CMD_DESTROY, nullptr);
    freeCircuit(c);
}

static void closeLink(int li, const char* why) {
    Link& L = links[li];
    if (!L.used) return;
    Serial.printf("[relay] łącze %d zamknięte: %s\n", li, why);
    L.tcp.stop();
    L.used = false; L.dead = false; L.rx.have = 0;
    for (Circuit& c : circuits) {
        if (c.state == ST_FREE) continue;
        if (c.inLink == li)       destroyCircuit(c, false, true, "łącze klienta zamknięte");
        else if (c.outLink == li) destroyCircuit(c, true, false, "łącze do następnego hopa zamknięte");
    }
}

static int countCircuitsOn(int li) {
    int n = 0;
    for (const Circuit& c : circuits) if (c.state != ST_FREE && (c.inLink == li || c.outLink == li)) n++;
    return n;
}

static Circuit* findIn(int li, uint32_t id) {
    for (Circuit& c : circuits) if (c.state != ST_FREE && c.inLink == li && c.inId == id) return &c;
    return nullptr;
}

static Circuit* findOut(int li, uint32_t id) {
    for (Circuit& c : circuits) if (c.state == ST_OPEN && c.outLink == li && c.outId == id && id != 0) return &c;
    return nullptr;
}

// Czy id jest już przydzielone któremuś z obwodów tego relaya.
static bool idInUse(uint32_t id, void*) {
    for (const Circuit& c : circuits) if (c.state != ST_FREE && c.inId == id) return true;
    return false;
}

// Łącze wychodzące do następnego relaya: istniejące (wspólne dla wielu obwodów) albo nowe.
static int outboundLink(const uint8_t* ip, uint16_t port) {
    int freeIdx = -1;
    for (int i = 0; i < MAX_LINKS; i++) {
        if (links[i].used && links[i].outbound && !links[i].dead && links[i].port == port && memcmp(links[i].addr, ip, 16) == 0) return i;
        if (!links[i].used && freeIdx < 0) freeIdx = i;
    }
    if (freeIdx < 0) return -1;
    Link& L = links[freeIdx];
    if (!L.tcp.openTo(ip, port, CONNECT_TIMEOUT_MS)) return -1;
    L.used = true; L.outbound = true; L.dead = false; L.rx.have = 0;
    memcpy(L.addr, ip, 16);
    L.port = port;
    L.last = millis();
    return freeIdx;
}

// Własna odpowiedź tego hopa do klienta (T_EXTENDED, T_CONNECTED, rekord T_DATA od celu).
static bool replyBody(Circuit& c, const uint8_t* body, size_t len) {
    uint8_t payload[onion::CELL_PAYLOAD_SIZE];
    onion::Err e = c.hop.originate(body, len, payload);
    if (e != onion::Err::Ok) { destroyCircuit(c, true, true, onion::errName(e)); return false; }
    if (!sendOnLink(c.inLink, c.inId, onion::CMD_RELAY, payload)) { destroyCircuit(c, false, true, "zapis do klienta"); return false; }
    return true;
}

// ---- CREATE ----

// Odmowa CREATE: DESTROY z id 0 i własną wersją w payload[0]; łącze i inne obwody żyją.
static void refuseCreate(int li) {
    uint8_t pl[onion::CELL_PAYLOAD_SIZE];
    pl[0] = onion::PROTO_VERSION;
    onion::padPayload(pl, 1);
    sendOnLink(li, 0, onion::CMD_DESTROY, pl);
}

static void onCreate(int li) {
    const onion::Cell& cell = links[li].rx.cell;                 // nagłówkowe circuitId (powinno być 0) ignorujemy
    uint8_t version = cell.payload[0];
    if (version != onion::PROTO_VERSION) { refuseCreate(li); return; }
    Circuit* c = nullptr;
    for (Circuit& x : circuits) if (x.state == ST_FREE) { c = &x; break; }
    bool tooSoon = CREATE_MIN_INTERVAL_MS && lastCreateMs && millis() - lastCreateMs < CREATE_MIN_INTERVAL_MS;
    if (!c || tooSoon) { refuseCreate(li); return; }
    lastCreateMs = millis();

    onion::HopKeys keys;
    uint8_t R[32], confirm[32];
    if (!onion::Handshake::respond(version, cell.payload + 1, staticPriv, staticPub, R, confirm, &keys) || !c->hop.init(&keys)) {
        c->hop.wipe();
        refuseCreate(li);
        return;
    }
    uint32_t id = onion::allocCircuitId(idInUse, nullptr);       // id przydziela relay
    if (!id) { c->hop.wipe(); refuseCreate(li); return; }

    uint8_t pl[onion::CELL_PAYLOAD_SIZE];
    onion::makeCreatedPayload(R, confirm, cell.payload + 1, pl);
    c->state = ST_OPEN;
    c->inLink = li; c->inId = id;
    c->outLink = -1; c->outId = 0;
    c->last = millis();
    if (!sendOnLink(li, id, onion::CMD_CREATED, pl)) return;     // łącze padło: zostanie zamknięte razem z obwodem
    Serial.printf("[relay] obwód %08x otwarty (łącze %d)\n", (unsigned)id, li);
}

// ---- T_EXTEND: ip(16) port(2) wersja(1) E(32) ----

static bool onExtend(Circuit& c, const uint8_t* body) {
    if (c.outLink >= 0) { destroyCircuit(c, true, true, "podwójny EXTEND"); return false; }
    const uint8_t* ip = body + 1;
    uint16_t port = onion::getBe16(body + 1 + onion::ADDR_SIZE);
    uint8_t  ver  = body[1 + onion::ADDR_SIZE + 2];
    const uint8_t* E = body + 1 + onion::ADDR_SIZE + 3;

    int lo = outboundLink(ip, port);
    if (lo < 0) { destroyCircuit(c, true, false, "brak połączenia z następnym hopem"); return false; }
    uint8_t pl[onion::CELL_PAYLOAD_SIZE];
    onion::makeCreatePayload(E, pl);
    pl[0] = ver;                                                 // wersja podana przez klienta (następny relay ją zweryfikuje)
    memcpy(c.extendEcho, E, onion::CREATED_ECHO_SIZE);
    c.extendDeadline = millis() + EXTEND_TIMEOUT_MS;
    c.outLink = lo; c.outId = 0; c.state = ST_EXTENDING;
    if (!sendOnLink(lo, 0, onion::CMD_CREATE, pl)) { destroyCircuit(c, true, false, "zapis CREATE"); return false; }
    return true;                                                 // dalszy ciąg: onCreated() albo przeterminowanie
}

// CREATED od następnego hopa na łączu wychodzącym: dopasuj po echu E.
static void onCreated(int li) {
    const onion::Cell& cell = links[li].rx.cell;
    Circuit* c = nullptr;
    for (Circuit& x : circuits)
        if (x.state == ST_EXTENDING && x.outLink == li && onion::createdMatches(cell.payload, x.extendEcho)) { c = &x; break; }
    if (!c) return;                                              // nikt na to nie czeka (przeterminowane): ignorujemy
    if (cell.circuitId == 0) { destroyCircuit(*c, true, false, "CREATED z id 0"); return; }
    c->outId = cell.circuitId;
    c->state = ST_OPEN;
    c->last = millis();
    uint8_t rb[1 + 2 * onion::PUB_SIZE];
    rb[0] = onion::T_EXTENDED;
    memcpy(rb + 1, cell.payload, 2 * onion::PUB_SIZE);           // R | potwierdzenie (klient je zweryfikuje)
    replyBody(*c, rb, sizeof(rb));
}

// DESTROY z id 0 na łączu wychodzącym: odmowa CREATE. Kończy najstarsze oczekujące rozszerzanie na tym łączu.
static void onCreateRefused(int li) {
    Circuit* oldest = nullptr;
    for (Circuit& x : circuits)
        if (x.state == ST_EXTENDING && x.outLink == li && (!oldest || (int32_t)(x.extendDeadline - oldest->extendDeadline) < 0)) oldest = &x;
    if (oldest) destroyCircuit(*oldest, true, false, "następny hop odmówił CREATE (wersja / limit)");
}

// ---- Exit: T_CONNECT ip(16) port(2) -> T_CONNECTED status(1) ----

static bool exitAllowed(const uint8_t* ip, uint16_t port) {
    for (uint8_t i = 0; i < EXIT_ALLOW_N; i++)
        if (EXIT_ALLOW[i].port == port && memcmp(exitAllowIp[i], ip, 16) == 0) return true;
    return false;
}

static bool replyConnected(Circuit& c, uint8_t status) {
    uint8_t body[onion::CONNECTED_BODY_SIZE] = { onion::T_CONNECTED, status };
    return replyBody(c, body, sizeof(body));
}

static bool onConnect(Circuit& c, const uint8_t* body) {
    //!EXIT_ENABLED ||
    if ( c.outLink >= 0 || c.tgtOpen) { destroyCircuit(c, true, true, "T_CONNECT: to nie jest exit albo połączenie już istnieje"); return false; }
    const uint8_t* ip = body + 1;
    uint16_t port = onion::getBe16(body + 1 + onion::ADDR_SIZE);
    int open = 0;
    for (const Circuit& x : circuits) if (x.tgtOpen) open++;
    // || !exitAllowed(ip, port)
    if (open >= MAX_EXIT_CONNS) return replyConnected(c, onion::STATUS_FAILED);   // odmowa, obwód żyje
    c.tgtOpen = c.tgt.openTo(ip, port, CONNECT_TIMEOUT_MS);
    c.tgtRx.have = 0;
    return replyConnected(c, c.tgtOpen ? onion::STATUS_OK : onion::STATUS_FAILED);
}

// ---- Exit: T_DATA długość(2) dane. Na połączenie z celem idzie cały rekord (z nagłówkiem T_DATA). ----

static bool onData(Circuit& c, const uint8_t* body) {
    if (!c.tgtOpen) { destroyCircuit(c, true, true, "T_DATA bez połączenia z celem"); return false; }
    size_t len = onion::getBe16(body + 1);
    if (len > onion::MAX_DATA_SIZE) { destroyCircuit(c, true, false, "T_DATA za długie"); return false; }
    if (!onion::netWriteAll(c.tgt, body, onion::DATA_HEADER_SIZE + len)) { destroyCircuit(c, true, false, "zapis do celu"); return false; }
    return true;
}

// Rekordy T_DATA od celu -> po jednym w komórce do klienta. Zamknięcie połączenia przez cel zamyka obwód.
static bool pumpTarget(Circuit& c) {
    if (!c.tgtOpen) return true;
    if (c.tgtRx.space()) {
        int n = c.tgt.readBytes(c.tgtRx.writePtr(), c.tgtRx.space());
        if (n < 0) { destroyCircuit(c, true, false, "cel zamknął połączenie"); return false; }
        c.tgtRx.commit((size_t)n);
    }
    int r;
    while ((r = c.tgtRx.check()) == 1) {
        if (!replyBody(c, c.tgtRx.record(), c.tgtRx.recordLen())) return false;
        c.tgtRx.pop();
    }
    if (r < 0) { destroyCircuit(c, true, false, "cel przysłał błędny rekord"); return false; }
    return true;
}

// ---- komórki RELAY i DESTROY ----

static void onFromClient(Circuit& c) {
    onion::Cell& cell = links[c.inLink].rx.cell;
    if (cell.command == onion::CMD_DESTROY) { destroyCircuit(c, false, true, "klient zamknął obwód"); return; }
    if (cell.command != onion::CMD_RELAY)   { destroyCircuit(c, true, true, "nieoczekiwana komenda"); return; }
    if (c.state == ST_EXTENDING)            { destroyCircuit(c, true, false, "komórka w trakcie rozszerzania"); return; }

    bool forMe = false;
    onion::Err e = c.hop.fromClient(cell.payload, &forMe);
    if (e != onion::Err::Ok) { destroyCircuit(c, true, true, onion::errName(e)); return; }

    if (!forMe) {                                                // przekaż dalej (zdjęta jedna warstwa)
        if (c.outLink < 0 || !c.outId) { destroyCircuit(c, true, false, "komórka nie dla nas, a brak następnego hopa"); return; }
        if (!sendOnLink(c.outLink, c.outId, onion::CMD_RELAY, cell.payload)) destroyCircuit(c, true, false, "zapis do następnego hopa");
        return;
    }
    const uint8_t* body = cell.payload + onion::RELAY_HEADER_SIZE;
    switch (body[0]) {
        case onion::T_EXTEND:  onExtend(c, body);  break;
        case onion::T_CONNECT: onConnect(c, body); break;
        case onion::T_DATA:    onData(c, body);    break;
        default: destroyCircuit(c, true, true, "nieznane polecenie");
    }
}

static void onFromNext(Circuit& c) {
    onion::Cell& cell = links[c.outLink].rx.cell;
    if (cell.command == onion::CMD_DESTROY) { destroyCircuit(c, true, false, "następny hop zamknął obwód"); return; }
    if (cell.command != onion::CMD_RELAY)   { destroyCircuit(c, true, true, "nieoczekiwana komenda z następnego hopa"); return; }

    onion::Err e = c.hop.towardClient(cell.payload);
    if (e != onion::Err::Ok) { destroyCircuit(c, true, true, onion::errName(e)); return; }
    if (!sendOnLink(c.inLink, c.inId, onion::CMD_RELAY, cell.payload)) destroyCircuit(c, false, true, "zapis do klienta");
}

static void serviceLink(int li) {
    Link& L = links[li];
    int r = onion::cellPoll(L.tcp, L.rx);
    if (r < 0) { closeLink(li, "zamknięte przez drugą stronę"); return; }
    if (r == 0) return;
    L.last = millis();
    const onion::Cell& cell = L.rx.cell;

    switch (cell.command) {
        case onion::CMD_CREATE:
            if (L.outbound) closeLink(li, "CREATE na łączu wychodzącym"); else onCreate(li);
            break;
        case onion::CMD_CREATED:
            if (!L.outbound) closeLink(li, "CREATED na łączu przychodzącym"); else onCreated(li);
            break;
        case onion::CMD_RELAY:
        case onion::CMD_DESTROY: {
            if (L.outbound && cell.command == onion::CMD_DESTROY && cell.circuitId == 0) { onCreateRefused(li); break; }
            Circuit* c = L.outbound ? findOut(li, cell.circuitId) : findIn(li, cell.circuitId);
            if (!c) break;                                       // nieznany obwód (mógł już zostać zamknięty): ignorujemy
            c->last = millis();
            if (L.outbound) onFromNext(*c); else onFromClient(*c);
            break;
        }
        default:
            closeLink(li, "nieznana komenda");
    }
}

void setup() {
    Serial.begin(115200);
    delay(500);
    if (!onion::wifiConnect(WIFI_SSID, WIFI_PASS, 30000)) { Serial.println("[relay] brak WiFi / adresu IPv6, restart"); delay(1000); ESP.restart(); }
    if (onion::rngSource() == onion::RngSource::None) { Serial.println("[relay] BRAK ŹRÓDŁA ENTROPII, stop"); while (true) delay(1000); }
    if (!onion::loadOrCreateKey("onion-relay", staticPriv, staticPub)) { Serial.println("[relay] błąd klucza, stop"); while (true) delay(1000); }
    for (uint8_t i = 0; i < EXIT_ALLOW_N; i++)
        if (!onion::parseIPv6(EXIT_ALLOW[i].ip, exitAllowIp[i])) { Serial.printf("[relay] zły adres w EXIT_ALLOW[%u], stop\n", i); while (true) delay(1000); }
    if (!listener.begin(LISTEN_PORT, 4)) { Serial.println("[relay] nie można otworzyć portu, stop"); while (true) delay(1000); }

    uint8_t me[16];
    char addr[48], hex[65];
    onion::ownGlobalIPv6(me);
    onion::formatIPv6(me, addr, sizeof(addr));
    onion::bytesToHex(staticPub, 32, hex);
    Serial.printf("[relay] adres [%s]:%u, exit: %s\n", addr, LISTEN_PORT, EXIT_ENABLED ? "TAK" : "nie");
    Serial.printf("[relay] public key: %s\n", hex);

    // Katalog: port już nasłuchuje, więc po rejestracji klienci mogą się od razu łączyć.
    if (!DIRECTORY.set(DIRECTORY_HOST, DIRECTORY_PORT)) { Serial.println("[relay] zły DIRECTORY_HOST (wymagany literał IPv6), stop"); while (true) delay(1000); }
    dirClient = new DirectoryClient(DIRECTORY, NodeKind::Relay, LISTEN_PORT, staticPub, DIRECTORY_HEARTBEAT_MS);
    if (dirClient->registerNow()) {
        Serial.printf("[relay] katalog: zarejestrowany, adres widziany przez serwer: %s (własny: %s)\n",
                      dirClient->addressSeenByServer().toString().c_str(), addr);
    } else {
        Serial.println("[relay] katalog: rejestracja nieudana, task heartbeatu będzie ponawiał");   // relay działa, ale klienci go nie znajdą
    }
    if (!onion::startDirectoryHeartbeat(dirHb, *dirClient, "relay")) { Serial.println("[relay] nie można uruchomić taska heartbeatu, stop"); while (true) delay(1000); }
}

void loop() {
    // nowe połączenia
    int freeLink = -1;
    for (int i = 0; i < MAX_LINKS; i++) if (!links[i].used) { freeLink = i; break; }
    if (freeLink >= 0) {
        if (listener.acceptInto(links[freeLink].tcp)) {
            Link& L = links[freeLink];
            L.used = true; L.outbound = false; L.dead = false; L.rx.have = 0; L.last = millis();
        }
    } else {
        onion::Tcp overflow;                                     // brak miejsca: przyjmij i od razu zamknij
        if (listener.acceptInto(overflow)) Serial.println("[relay] brak wolnych łączy, odrzucam połączenie");
    }

    // komórki z łączy
    for (int i = 0; i < MAX_LINKS; i++) {
        if (!links[i].used) continue;
        if (links[i].dead) { closeLink(i, "błąd zapisu"); continue; }
        serviceLink(i);
        if (links[i].used && links[i].dead) closeLink(i, "błąd zapisu");
    }

    // obwody: przeterminowania i dane od celu
    uint32_t now = millis();
    for (Circuit& c : circuits) {
        if (c.state == ST_EXTENDING && (int32_t)(now - c.extendDeadline) > 0) { destroyCircuit(c, true, false, "brak CREATED od następnego hopa"); continue; }
        if (c.state == ST_OPEN) {
            if (now - c.last > IDLE_TIMEOUT_MS) { destroyCircuit(c, true, true, "bezczynność"); continue; }
            pumpTarget(c);
        }
    }

    // łącza bez obwodów
    for (int i = 0; i < MAX_LINKS; i++)
        if (links[i].used && countCircuitsOn(i) == 0 && now - links[i].last > LINK_IDLE_MS) closeLink(i, "bez obwodów");
    delay(1);
}
