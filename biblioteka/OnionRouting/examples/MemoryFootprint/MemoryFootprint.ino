// MemoryFootprint: ile pamięci zajmują obiekty i operacje biblioteki oraz warstwa sieciowa. Osobny sketch pomiarowy:
// nie zmienia ani nie wymaga zmian w relay / kliencie / celu.
//
// Każda linia wyniku ma te kolumny:
//   stos          największe zużycie stosu zadania pomiarowego (zadanie ma 16384 B; wynik bliski limitu = za mało)
//   szczyt sterty ile sterty operacja zajmowała NAJWIĘCEJ w trakcie działania (chwilowo, z buforami roboczymi)
//   wolne po      ile sterty jest wolne po operacji (wartość bezwzględna)
//   zmiana        o ile sterta po operacji jest bardziej zajęta (+) albo mniej (-) niż przed nią:
//                   "+N B zajęte"     wynik operacji nadal żyje (obiekt, otwarte gniazdo, jednorazowa inicjalizacja)
//                   "-N B zwolnione"  operacja zwolniła pamięć zajętą wcześniej (np. zamknięcie gniazd)
//                   "bez zmian"       wszystko, co operacja zajęła, zostało oddane
//
// Przed testami są trzy linie KONTROLNE z oczekiwanym wynikiem (pusta operacja, malloc+free, malloc bez free).
// Jeśli któraś odbiega od oczekiwań, sketch wypisze UWAGĘ i wyniki poniżej trzeba traktować ostrożnie.
//
// Zużycie całego, działającego firmware'u (relay / klient / cel) pokaż nagłówkiem OnionMemProbe.h (patrz jego opis).
// Pomiar WiFi i gniazd wymaga WIFI_SSID; bez niego te części są pomijane.
#include <WiFi.h>
#include <memory>
#include <OnionNet.h>
#include <OnionCircuit.h>
#include <OnionSeal.h>
#include <OnionMem.h>

// ===== KONFIGURACJA =====
const char* WIFI_SSID = "iprivate-4"; 
const char* WIFI_PASS = "Tciaszczyk1980";
const bool  CZEKAJ_NA_TIME_WAIT = true;  // na końcu poczekaj 65 s i pokaż, ile sterty oddały gniazda w TIME_WAIT
// ========================

static const uint32_t STACK_BYTES = 16384;

struct Measured {
    void (*fn)(void*);
    void*    arg;
    uint32_t drainMs;     // ile czekać po operacji na asynchroniczne zwolnienia (np. lwIP), zanim zmierzymy "po"
    size_t   peak;
    long     delta;       // przed - po: dodatnie = sterta bardziej zajęta
    size_t   freeAfter;
};

static void measuredJob(void* p) {
    Measured* m = (Measured*)p;
    vTaskDelay(pdMS_TO_TICKS(100));                           // idle zwalnia stosy poprzednich zadań; dopiero potem "przed"
    onion::HeapPeak hp;
    size_t before = hp.start();
    m->fn(m->arg);
    if (m->drainMs) vTaskDelay(pdMS_TO_TICKS(m->drainMs));
    size_t peak  = hp.stop();
    size_t after = onion::heapFree();
    long   delta = (long)before - (long)after;
    if (delta > (long)peak) peak = (size_t)delta;             // szczyt nie może być mniejszy niż to, co zostało
    m->peak = peak; m->delta = delta; m->freeAfter = after;
}

static Measured runOnce(void (*fn)(void*), void* arg, uint32_t drainMs, size_t* stack) {
    Measured m = { fn, arg, drainMs, 0, 0, 0 };
    *stack = onion::runInTask(measuredJob, &m, STACK_BYTES);
    return m;
}

static void formatDelta(long d, char* out, size_t n) {
    if (d == 0)      snprintf(out, n, "bez zmian");
    else if (d > 0)  snprintf(out, n, "+%ld B zajęte", d);
    else             snprintf(out, n, "%ld B zwolnione", d);
}

// objSize != 0: dla operacji "new X" dopisuje sizeof(X) i narzut alokatora.
// warm: najpierw jeden przebieg próbny (tylko dla operacji, które po sobie sprzątają); jeśli zostawił coś trwałego,
//       to jednorazowa inicjalizacja przy pierwszym użyciu, i pokazujemy ją osobno, a nie mieszamy z kosztem operacji.
static Measured measure(const char* name, void (*fn)(void*), void* arg, size_t objSize = 0, bool warm = false,
                        uint32_t drainMs = 0) {
    size_t stack = 0, st0 = 0;
    long first = 0;
    if (warm) first = runOnce(fn, arg, drainMs, &st0).delta;
    Measured m = runOnce(fn, arg, drainMs, &stack);
    char d[40];
    formatDelta(m.delta, d, sizeof(d));
    Serial.printf("%-40s stos %5u B | szczyt sterty %6u B | wolne po %7u B | zmiana: %s", name, (unsigned)stack,
                  (unsigned)m.peak, (unsigned)m.freeAfter, d);
    if (objSize) Serial.printf("  (sizeof %u B + narzut alokatora %ld B)", (unsigned)objSize, m.delta - (long)objSize);
    Serial.println();
    if (warm && first != m.delta)
        Serial.printf("    ^ pierwsze wywołanie zajęło jednorazowo %+ld B więcej (inicjalizacja przy pierwszym użyciu)\n",
                      first - m.delta);
    if (stack > STACK_BYTES - 1024) Serial.println("    UWAGA: stos blisko limitu, wynik stosu zaniżony");
    return m;
}

// ---- operacje kontrolne ----

static void* volatile gCtl = nullptr;
static void opNoop(void*) {}
static void opMallocFree(void*)  { void* volatile p = malloc(1000); ((volatile uint8_t*)p)[0] = 1; free(p); }
static void opMallocKeep(void*)  { gCtl = malloc(1000); ((volatile uint8_t*)gCtl)[0] = 1; }

// ---- operacje ----

static uint8_t gPriv1[32], gPub1[32], gPriv2[32], gPub2[32];

static void opKeygen(void*)  { uint8_t a[32], b[32]; onion::generateKeypair(a, b); }
static void opDh(void*)      { uint8_t s[32]; onion::dh(gPriv1, gPub2, s); }

static void opHopHandshake(void*) {                          // jeden hop: klient i relay (3 + 3 mnożenia)
    uint8_t R[32], conf[32];
    onion::HopKeys kr, kc;
    onion::Handshake hs;
    hs.start();
    onion::Handshake::respond(onion::PROTO_VERSION, hs.pub, gPriv1, gPub1, R, conf, &kr);
    hs.finish(onion::PROTO_VERSION, gPub1, R, conf, &kc);
}

static void opNewClientCircuit(void* out) { *(onion::ClientCircuit**)out = new onion::ClientCircuit(); }
static void opNewRelayHop(void* out)      { *(onion::RelayHop**)out = new onion::RelayHop(); }
static void opNewE2e(void* out)           { *(onion::E2eSession**)out = new onion::E2eSession(); }

struct CircuitJob { onion::ClientCircuit* c; onion::RelayHop* r; };
static void opCircuitCells(void* p) {                        // 100 komórek klient -> hop 0 -> klient na losowych kluczach
    CircuitJob* j = (CircuitJob*)p;
    onion::HopKeys k1, k2;
    onion::randomBytes(&k1, sizeof(k1));
    k2 = k1;
    j->r->init(&k1);
    j->c->addHop(&k2);
    uint8_t body[100] = { 1 }, payload[onion::CELL_PAYLOAD_SIZE], origin;
    bool forMe;
    for (int i = 0; i < 100; i++) {
        j->c->seal(0, body, sizeof(body), payload);
        j->r->fromClient(payload, &forMe);
        j->r->originate(body, sizeof(body), payload);
        j->c->open(payload, &origin);
    }
}

static void opE2eSession(void*) {                            // wymiana kluczy e2e i 20 wiadomości w obie strony
    std::unique_ptr<onion::E2eSession> c(new onion::E2eSession), s(new onion::E2eSession);
    uint8_t hello[onion::E2E_HELLO_SIZE], reply[onion::E2E_REPLY_SIZE], plain[200] = { 1 }, wire[300], back[300];
    size_t n, m;
    c->beginClient(gPub1);
    c->makeHello(hello);
    s->acceptHello(gPriv1, gPub1, hello, sizeof(hello), reply);
    c->finish(reply, sizeof(reply));
    for (int i = 0; i < 20; i++) {
        c->seal(plain, sizeof(plain), wire, &n);
        s->open(wire, n, back, &m);
        s->seal(plain, sizeof(plain), wire, &n);
        c->open(wire, n, back, &m);
    }
}

// ---- sieć ----

static onion::TcpListener* gListener;
static onion::Tcp*         gTcp;
static const int           NTCP = 3;

static void opOpenListener(void*) { gListener = new onion::TcpListener(); gListener->begin(9992, 4); }
static void opOpenTcpPairs(void*) {                           // NTCP połączeń pętli zwrotnej = 2*NTCP gniazd
    uint8_t me[16];
    onion::ownGlobalIPv6(me);
    gTcp = new onion::Tcp[2 * NTCP];
    for (int i = 0; i < NTCP; i++) {
        gTcp[2 * i].openTo(me, 9992, 2000);
        uint32_t t0 = millis();
        while (!gListener->acceptInto(gTcp[2 * i + 1]) && millis() - t0 < 2000) delay(2);
    }
}
static void opCloseTcp(void*) { delete[] gTcp; gTcp = nullptr; delete gListener; gListener = nullptr; }

void setup() {
    Serial.begin(115200);
    delay(1500);
    Serial.println("=== MemoryFootprint ===");
    const size_t heapTotal = ESP.getHeapSize();
    const size_t startFree = onion::heapFree();
    const size_t minAtStart = onion::heapMinFree();
    Serial.printf("układ: %s, CPU %lu MHz | program: %u B z %u B | sterta całkowita %u B\n", ESP.getChipModel(),
                  (unsigned long)ESP.getCpuFreqMHz(), (unsigned)ESP.getSketchSize(),
                  (unsigned)(ESP.getSketchSize() + ESP.getFreeSketchSpace()), (unsigned)heapTotal);
    Serial.printf("sterta: wolne=%u (zajęte już przy starcie: %u B) największy blok=%u min od startu=%u\n",
                  (unsigned)startFree, (unsigned)(heapTotal - startFree), (unsigned)onion::heapLargest(),
                  (unsigned)minAtStart);
    Serial.printf("rozmiary obiektów (sizeof): ClientCircuit=%u RelayHop=%u E2eSession=%u CellRx=%u DataRecordBuf=%u Tcp=%u\n",
                  (unsigned)sizeof(onion::ClientCircuit), (unsigned)sizeof(onion::RelayHop), (unsigned)sizeof(onion::E2eSession),
                  (unsigned)sizeof(onion::CellRx), (unsigned)sizeof(onion::DataRecordBuf), (unsigned)sizeof(onion::Tcp));
    Serial.println("kolumny: stos | szczyt sterty (chwilowo) | wolne po operacji | zmiana (+ zajęte, - zwolnione)");

    if (!onion::randomBytes(gPriv1, 32) || onion::rngSource() == onion::RngSource::None) {
        Serial.println("brak źródła entropii: włącz WiFi albo użyj setEntropySource()");
    }
    onion::generateKeypair(gPriv1, gPub1);
    onion::generateKeypair(gPriv2, gPub2);

    Serial.println("\n--- kontrola próbnika (oczekiwane: 0/0; szczyt ok. 1000, zmiana 0; szczyt ok. 1000, +ok. 1000) ---");
    Measured c0 = measure("kontrola: pusta operacja", opNoop, nullptr);
    Measured c1 = measure("kontrola: malloc 1000 B i free", opMallocFree, nullptr);
    Measured c2 = measure("kontrola: malloc 1000 B bez free", opMallocKeep, nullptr);
    free(gCtl); gCtl = nullptr;
    bool ok = true;
    if (c0.peak != 0 || c0.delta != 0) { ok = false; Serial.println("UWAGA: pusta operacja nie dała 0/0: w tle ktoś używa sterty, wyniki mają szum"); }
    if (c1.peak < 1000 || c1.delta != 0) { ok = false; Serial.println("UWAGA: próbnik nie widzi krótkiej alokacji 1000 B"); }
    if (c2.delta < 1000 || c2.delta > 1100) { ok = false; Serial.println("UWAGA: trwała alokacja 1000 B nie wyszła jako ok. +1000 B"); }
    if (ok) Serial.println("kontrola OK");

    Serial.println("\n--- kryptografia ---");
    measure("generateKeypair (X25519)", opKeygen, nullptr, 0, true);
    measure("dh (X25519)", opDh, nullptr, 0, true);
    measure("handshake jednego hopa (klient + relay)", opHopHandshake, nullptr, 0, true);

    onion::ClientCircuit* cc = nullptr;
    onion::RelayHop* rh = nullptr;
    onion::E2eSession* es = nullptr;
    measure("new ClientCircuit (8 hopów)", opNewClientCircuit, &cc, sizeof(onion::ClientCircuit));
    measure("new RelayHop", opNewRelayHop, &rh, sizeof(onion::RelayHop));
    measure("new E2eSession", opNewE2e, &es, sizeof(onion::E2eSession));
    CircuitJob job = { cc, rh };
    measure("100 komórek przez obwód", opCircuitCells, &job);
    Serial.println("    (seal, fromClient, originate, open; zmiana > 0 = stan zaalokowany w ClientCircuit / RelayHop)");
    measure("e2e: wymiana kluczy + 20 wiad. po 200 B", opE2eSession, nullptr, 0, true);
    delete cc; delete rh; delete es;

    bool up = false;
    size_t freeAfterClose = 0;
    if (WIFI_SSID[0]) {
        Serial.println("\n--- WiFi i gniazda ---");
        size_t beforeWifi = onion::heapFree();
        onion::HeapPeak hp;
        hp.start();
        up = onion::wifiConnect(WIFI_SSID, WIFI_PASS, 30000);
        delay(1500);
        size_t wifiPeak = hp.stop();
        long wifiHeld = (long)beforeWifi - (long)onion::heapFree();
        Serial.printf("WiFi + IPv6: %s | szczyt sterty przy łączeniu %u B | zajmuje trwale %ld B | wolne po: %u B\n",
                      up ? "połączono" : "BRAK", (unsigned)wifiPeak, wifiHeld, (unsigned)onion::heapFree());
        if (up) {
            measure("lwIP: otwarcie gniazda nasłuchującego", opOpenListener, nullptr);
            Measured pairs = measure("lwIP: 3 połączenia pętli zwrotnej (6 gniazd)", opOpenTcpPairs, nullptr);
            Serial.printf("    ok. %ld B trwale na jedno gniazdo (sizeof(Tcp) to tylko %u B, reszta to bufory i PCB lwIP)\n",
                          pairs.delta / (2 * NTCP), (unsigned)sizeof(onion::Tcp));
            Measured closed = measure("lwIP: zamknięcie ich (czekam 500 ms)", opCloseTcp, nullptr, 0, false, 500);
            freeAfterClose = closed.freeAfter;
            Serial.println("    (część gniazd może jeszcze siedzieć w TIME_WAIT i zwolni się dopiero po ok. 60 s)");
        }
    } else {
        Serial.println("\n(pominięto WiFi i gniazda: ustaw WIFI_SSID)");
    }

    if (up && CZEKAJ_NA_TIME_WAIT) {
        Serial.println("\nczekam 65 s na zwolnienie gniazd w TIME_WAIT...");
        delay(65000);
        size_t f = onion::heapFree();
        Serial.printf("po 65 s: wolne=%u B (od zamknięcia zwolniło się dodatkowo %ld B)\n", (unsigned)f,
                      (long)f - (long)freeAfterClose);
    }

    Serial.println("\n--- podsumowanie ---");
    size_t endFree = onion::heapFree();
    size_t minNow = onion::heapMinFree();
    Serial.printf("sterta całkowita:                  %u B\n", (unsigned)heapTotal);
    Serial.printf("zajęte przy starcie (przed testami): %u B\n", (unsigned)(heapTotal - startFree));
    Serial.printf("wolne na końcu:                    %u B (po testach zajęte trwale: %ld B względem startu)\n",
                  (unsigned)endFree, (long)startFree - (long)endFree);
    if (minNow < minAtStart)
        Serial.printf("szczyt zajęcia w testach:          %u B ponad stan startowy (wlicza stos zadania pomiarowego 16 KB, próbnik ok. 2,5 KB i szczyt WiFi)\n",
                      (unsigned)(startFree - minNow));
    else
        Serial.printf("szczyt zajęcia w testach:          nie przekroczył dotychczasowego minimum (min od startu=%u B)\n",
                      (unsigned)minNow);
}

void loop() {}