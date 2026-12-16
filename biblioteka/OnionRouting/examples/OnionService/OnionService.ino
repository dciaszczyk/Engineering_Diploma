// Cel (odbiorca): serwer TCP (IPv6), do którego łączy się exit-relay. Odbiera wiadomości end-to-end od
// klienta, odszyfrowuje je i odpowiada (przykład: echo). Relaye i exit widzą tylko szyfrogram.
//
// Strumień TCP z exitu to rekordy T_DATA: T_DATA(1) | długość(2, big-endian) | wiadomość e2e (ten sam rekord, który
// klient wysłał w komórce). Pierwszy rekord na połączeniu to HELLO (wersja, suite, id klucza, E): cel sprawdza,
// że to jego klucz i oczekiwany zestaw algorytmów, i odpowiada R' + potwierdzeniem (też rekord T_DATA). Dopiero
// potem idą dane: każda wiadomość ma narzut 8 B (tag). Jedno połączenie = jedna sesja e2e.
//
// Przy pierwszym uruchomieniu cel tworzy klucz statyczny, zapisuje go w NVS i wypisuje klucz publiczny
// (64 znaki hex): wklej go do konfiguracji klienta (SERVICE_PUB_HEX). Klucz serwisu klient MUSI znać z zewnątrz
// (to on uwierzytelnia cel end-to-end), katalog służy tylko do znalezienia jego adresu.
//
// Katalog: cel rejestruje się w serwerze katalogowym (RelayDirectory) jako NodeKind::Service i co
// DIRECTORY_HEARTBEAT_MS wysyła heartbeat z osobnego taska przypiętego do rdzenia HB_CORE (patrz OnionDirectory.h):
// heartbeat jest blokujący i nie może zatrzymywać obsługi połączeń.
//
// Limit gniazd (lwIP, domyślnie 10 na cały układ): 1 nasłuchujące + MAX_CONNS połączeń od exitów, a chwilowo jeszcze
// 1 na odrzucane połączenie i 1 na zapytanie do katalogu. static_assert niżej pilnuje limitu.
#include <WiFi.h>
#include <OnionNet.h>
#include <OnionSeal.h>
#include <OnionDirectory.h>

// ===== KONFIGURACJA =====
const char* WIFI_SSID     = "MojaSiec";
const char* WIFI_PASSWORD = "MojeHaslo123";
const uint16_t LISTEN_PORT  = 9200;
const uint8_t  MAX_CONNS    = 4;          // jednoczesne połączenia od exitów
const uint32_t IDLE_TIMEOUT_MS = 120000;

// Serwer katalogowy: literał IPv6. Heartbeat musi być częstszy niż czas życia wpisu na serwerze (server/app/relay_list.py).
const char*    DIRECTORY_HOST = "2001:fd8:0:6::1";
const uint16_t DIRECTORY_PORT = DIRECTORY_DEFAULT_PORT;
const uint32_t DIRECTORY_HEARTBEAT_MS = 30000;
// ========================

static_assert(1 + MAX_CONNS + 2 <= onion::LWIP_SOCKETS, "za dużo jednoczesnych połączeń na limit gniazd lwIP");

struct Conn {
    onion::Tcp          c;
    onion::DataRecordBuf rec;
    onion::E2eSession*  session = nullptr;
    bool                first = true;       // czekamy na HELLO
    uint32_t            last = 0;
    bool                active = false;
};

static Conn               conns[MAX_CONNS];
static onion::TcpListener listener;
static uint8_t            staticPriv[32], staticPub[32];
static DirectoryServer    DIRECTORY;
static DirectoryClient*   dirClient = nullptr;
static onion::DirectoryHeartbeat dirHb;

// bufory robocze (statyczne, żeby nie obciążać stosu)
static uint8_t gPlain[onion::MAX_DATA_SIZE];
static uint8_t gReply[onion::MAX_DATA_SIZE];
static uint8_t gOut[onion::DATA_HEADER_SIZE + onion::MAX_DATA_SIZE];

static void closeConn(Conn& k, const char* why) {
    Serial.printf("[service] połączenie zamknięte: %s\n", why);
    k.c.stop();
    delete k.session;
    k.session = nullptr;
    k.rec.have = 0;
    k.first = true;
    k.active = false;
}

// Logika aplikacji: tu odpowiadamy echem. Zwraca długość odpowiedzi.
static size_t handleMessage(const uint8_t* msg, size_t len, uint8_t* reply, size_t cap) {
    static const char prefix[] = "echo: ";
    size_t pl = sizeof(prefix) - 1;
    if (cap < pl) return 0;
    memcpy(reply, prefix, pl);
    size_t n = len < cap - pl ? len : cap - pl;
    memcpy(reply + pl, msg, n);
    return pl + n;
}

// Wysyła wiadomość e2e jako rekord T_DATA.
static bool sendRecord(Conn& k, const uint8_t* wire, size_t n) {
    gOut[0] = onion::T_DATA;
    onion::putBe16(gOut + 1, (uint16_t)n);
    memcpy(gOut + onion::DATA_HEADER_SIZE, wire, n);
    return onion::netWriteAll(k.c, gOut, onion::DATA_HEADER_SIZE + n);
}

// Jeden kompletny rekord: HELLO (pierwszy) albo wiadomość e2e. false = zamknij połączenie.
static bool onFrame(Conn& k, const uint8_t* data, size_t n) {
    if (k.first) {
        uint8_t reply[onion::E2E_REPLY_SIZE];
        onion::Err e = k.session->acceptHello(staticPriv, staticPub, data, n, reply);
        if (e != onion::Err::Ok) { Serial.printf("[service] odrzucono HELLO: %s (zła wersja / suite / id klucza?)\n", onion::errName(e)); return false; }
        k.first = false;
        Serial.println("[service] wymiana kluczy e2e zakończona");
        return sendRecord(k, reply, sizeof(reply));
    }

    size_t plainLen = 0;
    onion::Err e = k.session->open(data, n, gPlain, &plainLen);
    if (e != onion::Err::Ok) { Serial.printf("[service] odrzucono wiadomość: %s\n", onion::errName(e)); return false; }
    Serial.printf("[service] wiadomość (%u B): %.*s\n", (unsigned)plainLen, (int)plainLen, (const char*)gPlain);

    size_t rl = handleMessage(gPlain, plainLen, gReply, onion::E2E_MAX_PLAIN);
    uint8_t wire[onion::MAX_DATA_SIZE];
    size_t wl = 0;
    e = k.session->seal(gReply, rl, wire, &wl);
    if (e != onion::Err::Ok) { Serial.printf("[service] seal: %s\n", onion::errName(e)); return false; }
    return sendRecord(k, wire, wl);
}

static void serviceConn(Conn& k) {
    if (k.rec.space()) {
        int n = k.c.readBytes(k.rec.writePtr(), k.rec.space());
        if (n < 0) { closeConn(k, "zamknięte przez drugą stronę"); return; }
        if (n > 0) { k.rec.commit((size_t)n); k.last = millis(); }
    }
    int r;
    while ((r = k.rec.check()) == 1) {
        if (!onFrame(k, k.rec.data(), k.rec.dataLen())) { closeConn(k, "błąd e2e"); return; }
        k.rec.pop();
    }
    if (r < 0) { closeConn(k, "błędny rekord T_DATA"); return; }
    if (millis() - k.last > IDLE_TIMEOUT_MS) closeConn(k, "bezczynność");
}

void setup() {
    Serial.begin(115200);
    delay(500);
    if (!onion::wifiConnect(WIFI_SSID, WIFI_PASS, 30000)) { Serial.println("[service] brak WiFi / adresu IPv6, restart"); delay(1000); ESP.restart(); }
    if (onion::rngSource() == onion::RngSource::None) { Serial.println("[service] BRAK ŹRÓDŁA ENTROPII, stop"); while (true) delay(1000); }
    if (!onion::loadOrCreateKey("onion-svc", staticPriv, staticPub)) { Serial.println("[service] błąd klucza, stop"); while (true) delay(1000); }
    if (!listener.begin(LISTEN_PORT, 4)) { Serial.println("[service] nie można otworzyć portu, stop"); while (true) delay(1000); }

    uint8_t me[16];
    char addr[48], hex[65];
    onion::ownGlobalIPv6(me);
    onion::formatIPv6(me, addr, sizeof(addr));
    onion::bytesToHex(staticPub, 32, hex);
    Serial.printf("[service] adres [%s]:%u\n", addr, LISTEN_PORT);
    Serial.printf("[service] public key: %s\n", hex);

    // Katalog: port już nasłuchuje, więc po rejestracji exit może się od razu łączyć.
    if (!DIRECTORY.set(DIRECTORY_HOST, DIRECTORY_PORT)) { Serial.println("[service] zły DIRECTORY_HOST (wymagany literał IPv6), stop"); while (true) delay(1000); }
    dirClient = new DirectoryClient(DIRECTORY, NodeKind::Service, LISTEN_PORT, staticPub, DIRECTORY_HEARTBEAT_MS);
    if (dirClient->registerNow()) {
        Serial.printf("[service] katalog: zarejestrowany, adres widziany przez serwer: %s (własny: %s)\n",
                      dirClient->addressSeenByServer().toString().c_str(), addr);
    } else {
        Serial.println("[service] katalog: rejestracja nieudana, task heartbeatu będzie ponawiał");
    }
    if (!onion::startDirectoryHeartbeat(dirHb, *dirClient, "service")) { Serial.println("[service] nie można uruchomić taska heartbeatu, stop"); while (true) delay(1000); }
}

void loop() {
    Conn* slot = nullptr;
    for (Conn& k : conns) if (!k.active) { slot = &k; break; }
    if (slot) {
        if (listener.acceptInto(slot->c)) {
            slot->session = new onion::E2eSession();
            slot->rec.have = 0;
            slot->first = true;
            slot->active = true;
            slot->last = millis();
            Serial.println("[service] nowe połączenie (od exita)");
        }
    } else {
        onion::Tcp overflow;
        if (listener.acceptInto(overflow)) Serial.println("[service] brak wolnych połączeń, odrzucam");
    }
    for (Conn& k : conns) if (k.active) serviceConn(k);
    delay(1);
}
