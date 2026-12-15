// Stałe i struktury protokołu v5: format komórki, rozmiary kryptograficzne, polecenia.
// Instrukcja dla warstwy transportowej: INTEGRATION.md.
#pragma once
#include <Arduino.h>

namespace onion {

// Log biblioteki: domyślnie włączony, wyłączasz w czasie działania: onion::setLogging(false).
inline bool& loggingFlag() { static bool on = true; return on; }
inline void  setLogging(bool on) { loggingFlag() = on; }

}  // namespace onion

// Własny ONION_LOG zadziała tylko jako flaga kompilacji (-D), bo #define w szkicu
// nie jest widoczny dla plików .cpp biblioteki.
#ifndef ONION_LOG
#define ONION_LOG(fmt, ...) \
    do { if (onion::loggingFlag()) Serial.printf("[onion] " fmt "\n", ##__VA_ARGS__); } while (0)
#endif

namespace onion {

// ---- Wersja ----------------------------------------------------------------

// v5: AES-256-CTR na każdym hopie (0 B narzutu na warstwę), digest 8 B tylko w warstwie najgłębszej, losowe dopełnienie,
// e2e z osobną wymianą kluczy (hello) przed danymi.
// Wersja wchodzi do transkryptu handshake'u, więc klucze różnych wersji się nie zgadzają.
constexpr uint8_t PROTO_VERSION = 5;

// ---- Komórka (514 B, jak w Torze) ------------------------------------------

constexpr size_t CELL_SIZE         = 514;
constexpr size_t CELL_HEADER_SIZE  = 5;
constexpr size_t CELL_PAYLOAD_SIZE = CELL_SIZE - CELL_HEADER_SIZE;   // 509

constexpr uint8_t CMD_CREATE  = 0x01;   // zbuduj hop:    circuitId = 0 (jeszcze nie przydzielony) | wersja(1) | E(32) | losowe
constexpr uint8_t CMD_CREATED = 0x02;   // odpowiedź:     circuitId = id PRZYDZIELONY PRZEZ RELAY | R(32) | potwierdzenie(32) | echo E[0..16) | losowe
constexpr uint8_t CMD_RELAY   = 0x03;   // payload = 509 B warstw AES-CTR (patrz OnionCircuit.h)
constexpr uint8_t CMD_DESTROY = 0x04;   // zamknij obwód; jako odpowiedź na CREATE: payload[0] = wersja relaya

// circuitId: przydziela go relay, który odbiera CREATE (zwraca go w nagłówku CREATED); nadawca CREATE
// wysyła w nim 0. Od tej chwili obie strony używają tego id w komórkach na tym łączu. Id jest niezerowe,
// jawne i nieuwierzytelnione (nie jest tajemnicą ani elementem zabezpieczeń). Wiele obwodów może dzielić jedno
// połączenie TCP: obwód to para (łącze, id), a id jest unikalne w tablicy relaya, który je przydzielił. Id
// przydzielone przez następny hop jest tylko wartością przechowywaną w obwodzie.
// Gdy dwa obwody czekają na CREATED na tym samym łączu, odpowiedź dopasowuje się po echu pierwszych 16 B klucza E
// (CREATED_ECHO_SIZE), bo nowe id nie mówi, na który CREATE odpowiada.

struct __attribute__((packed)) Cell {
    uint32_t circuitId;
    uint8_t  command;
    uint8_t  payload[CELL_PAYLOAD_SIZE];
};
static_assert(sizeof(Cell) == CELL_SIZE, "Cell musi mieć 514 B");

// ---- Rozmiary kryptograficzne ----------------------------------------------

constexpr size_t ADDR_SIZE    = 16;   // adres IPv6 w poleceniach T_*
constexpr size_t KEY_SIZE     = 32;
constexpr size_t PUB_SIZE     = 32;
constexpr size_t CONFIRM_SIZE = 32;   // potwierdzenie klucza przez relay (jednorazowo, w CREATED)
constexpr size_t CREATED_ECHO_SIZE = 16;   // echo początku klucza E w CREATED (dopasowanie odpowiedzi do CREATE)

// Warstwa relay: payload po zdjęciu wszystkich warstw nadawcy:
//   recognized(8, same zera) | digest(8) | treść(493)
// Warstwy pośrednie nie dodają niczego: payload ma zawsze 509 B, na każdym hopie.
constexpr size_t RECOGNIZED_SIZE   = 8;
constexpr size_t DIGEST_SIZE       = 8;
constexpr size_t RELAY_HEADER_SIZE = RECOGNIZED_SIZE + DIGEST_SIZE;            // 16
constexpr size_t TERMINAL_SIZE     = CELL_PAYLOAD_SIZE - RELAY_HEADER_SIZE;    // 493

// Każda komórka zużywa 32 bloki AES (512 B) strumienia klucza, więc pozycja w strumieniu
// wynika wyłącznie z numeru komórki (bez stanu w połowie bloku).
constexpr uint64_t CELL_KEYSTREAM_BLOCKS = 32;

// Limity na sesję, żeby licznik nigdy się nie zawinął. 2^32 komórek x 509 B = ok. 2 TiB na kierunek.
// Po osiągnięciu limitu funkcje zwracają Err::Limit: zbuduj nowy obwód / nową sesję.
constexpr uint64_t MAX_CELLS_PER_DIR = 1ULL << 32;    // na hop i kierunek
constexpr uint64_t MAX_E2E_MESSAGES  = 1ULL << 32;    // na kierunek sesji e2e

// ---- Treść komórki (pierwszy bajt) -----------------------------------------
// Treść = payload + RELAY_HEADER_SIZE, długość TERMINAL_SIZE (493 B), niewykorzystana część zerami.
// Cała komórka relay to więc: recognized(8) | digest(8) | polecenie(1) | reszta treści.

// Adresy to IPv6 (16 B, kolejność sieciowa), porty i długości big-endian.
constexpr uint8_t T_EXTEND    = 0x10;   // ip(16) port(2) wersja(1) E(32)        klient -> ostatni hop: dobuduj obwód
constexpr uint8_t T_EXTENDED  = 0x11;   // R(32) potwierdzenie(32)               odpowiedź na T_EXTEND
constexpr uint8_t T_DATA      = 0x12;   // długość(2) dane                       dane na ustanowionym połączeniu, w obie strony
constexpr uint8_t T_CONNECT   = 0x14;   // ip(16) port(2)                        klient -> exit: otwórz połączenie do celu
constexpr uint8_t T_CONNECTED = 0x15;   // status(1)                             odpowiedź na T_CONNECT

// T_DATA nie niesie adresu: idzie na połączeniu otwartym wcześniej przez T_CONNECT. Nagłówek T_DATA
// (typ + długość = 3 B) jest zarazem jedynym ogranicznikiem wiadomości na odcinku exit <-> cel.
constexpr size_t DATA_HEADER_SIZE    = 1 + 2;                                  // 3: T_DATA + długość
constexpr size_t MAX_DATA_SIZE       = TERMINAL_SIZE - DATA_HEADER_SIZE;       // 490: dane w jednej komórce
constexpr size_t EXTEND_BODY_SIZE    = 1 + ADDR_SIZE + 2 + 1 + PUB_SIZE;       // 52: T_EXTEND + ip + port + wersja + E
constexpr size_t CONNECT_BODY_SIZE   = 1 + ADDR_SIZE + 2;                      // 19: T_CONNECT + ip + port
constexpr size_t CONNECTED_BODY_SIZE = 1 + 1;                                  // 2: T_CONNECTED + status

constexpr uint8_t STATUS_OK     = 0;   // T_CONNECTED: połączenie z celem otwarte
constexpr uint8_t STATUS_FAILED = 1;   // T_CONNECTED: odmowa (polityka exitu) albo brak połączenia z celem

constexpr uint8_t MIN_HOPS = 3;   // najmniej hopów w przykładowym kliencie
constexpr uint8_t MAX_HOPS = 8;

// ---- Szyfrowanie end-to-end (patrz OnionSeal.h) ----------------------------
// Najpierw wymiana kluczy (hello -> odpowiedź), dopiero potem dane. Oczekiwany zestaw algorytmów jest jeden i stały:
// E2E_SUITE = X25519 + AES-256-CTR + HMAC-SHA256 (tag 8 B). Nie ma negocjacji: niezgodność kończy się odrzuceniem.
// Jedna wiadomość e2e to dokładnie dane jednego T_DATA.

constexpr uint8_t E2E_SUITE         = 1;
constexpr size_t  E2E_KEY_ID_SIZE   = 8;                                          // SHA-256(klucz celu)[0..8)
constexpr size_t  E2E_HELLO_SIZE    = 1 + 1 + E2E_KEY_ID_SIZE + PUB_SIZE;         // 42: wersja | suite | id klucza | E
constexpr size_t  E2E_CONFIRM_SIZE  = 16;                                         // potwierdzenie klucza przez cel
constexpr size_t  E2E_REPLY_SIZE    = PUB_SIZE + E2E_CONFIRM_SIZE;                // 48: R' | potwierdzenie
constexpr size_t  E2E_TAG_SIZE      = 8;
constexpr size_t  E2E_OVERHEAD      = E2E_TAG_SIZE;                               // 8 B na każdą wiadomość z danymi
constexpr size_t  E2E_MAX_PLAIN     = MAX_DATA_SIZE - E2E_OVERHEAD;               // 482 B jawnych w jednej wiadomości

}  // namespace onion
