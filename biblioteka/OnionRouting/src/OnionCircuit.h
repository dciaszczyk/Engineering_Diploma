// Warstwy obwodu: AES-256-CTR na każdym hopie, 0 B narzutu. Komórka ma zawsze 509 B payloadu.
//
// Klient -> cel (kierunek "fwd"):
//   treść = recognized(8, zera) | digest(8) | dane(493)
//   digest liczy tylko hop docelowy (HMAC-SHA256 obcięty do 8 B, z numerem komórki), potem klient
//   nakłada kolejno warstwy CTR: hop docelowy, ..., hop 0. Każdy relay zdejmuje swoją warstwę.
//   Jeśli po zdjęciu pierwsze 8 B to zera, a digest się zgadza, komórka jest dla niego.
// Cel -> klient (kierunek "bwd"):
//   hop docelowy tworzy treść z digestem i szyfruje swoją warstwą, relaye po drodze dokładają swoje,
//   klient zdejmuje warstwy od hopa 0, aż trafi na recognized = 0 i zgodny digest.
//
// Pozycja w strumieniu klucza = numer komórki (osobno na hop i kierunek), nic nie jest przesyłane.
// Dopełnienie niewykorzystanej części treści jest losowe (po zaszyfrowaniu i tak nie da się go odróżnić,
// a digest obejmuje je w całości).
// Powtórzona, zgubiona albo przestawiona komórka przesuwa licznik, więc pierwszy hop docelowy
// widzi zły digest (Err::Auth) albo komórkę nierozpoznaną. Po jakimkolwiek błędzie: DESTROY obwodu.
//
// Wątki: jeden obiekt = jedna sesja; nie wolno wołać jego metod równolegle z kilku tasków.
#pragma once
#include "OnionCrypto.h"
#include <mbedtls/aes.h>

namespace onion {

// Jeden kierunek jednego hopa.
struct DirState {
    mbedtls_aes_context aes;
    uint8_t  mac[32];
    uint64_t count;      // numer następnej komórki w tym kierunku
};

// Stan jednego hopa (wewnętrzny; używają go ClientCircuit i RelayHop). ~0,7 KB: nie trzymaj na małym stosie.
struct HopState {
    DirState fwd, bwd;
    uint64_t limit;
    bool     ready;

    HopState();
    ~HopState();
    HopState(const HopState&) = delete;
    HopState& operator=(const HopState&) = delete;

    bool init(const HopKeys& keys, uint64_t cellLimit);
    void wipe();
};

// ---- Strona klienta --------------------------------------------------------

class ClientCircuit {
public:
    // Dodaj kolejny hop po udanym Handshake::finish (kolejność = kolejność w obwodzie, 0 = entry).
    // Zeruje `keys` po użyciu. `cellLimit` głównie do testów.
    bool addHop(HopKeys* keys, uint64_t cellLimit = MAX_CELLS_PER_DIR);
    uint8_t hops() const { return n_; }

    // Buduje komórkę do hopa `dest` (0..hops-1): `body` (len <= TERMINAL_SIZE) -> `payload` (509 B).
    // Gotowy payload wyślij w CMD_RELAY do hopa 0. Nie szyfruj ponownie tych samych danych.
    Err seal(uint8_t dest, const uint8_t* body, size_t len, uint8_t* payload);

    // Odbiera payload (509 B, zmieniany w miejscu) z kierunku do klienta. Ok: treść jest pod
    // payload + RELAY_HEADER_SIZE (493 B), a *originHop mówi, który hop ją wysłał.
    // Każdy błąd = obwód do zniszczenia.
    Err open(uint8_t* payload, uint8_t* originHop);

    uint64_t cellsSent(uint8_t hop) const     { return hop < n_ ? hops_[hop].fwd.count : 0; }
    uint64_t cellsReceived(uint8_t hop) const { return hop < n_ ? hops_[hop].bwd.count : 0; }
    void wipe();

private:
    HopState hops_[MAX_HOPS];
    uint8_t  n_ = 0;
};

// ---- Strona relaya (jeden hop jednego obwodu) -------------------------------

class RelayHop {
public:
    // Po Handshake::respond. Zeruje `keys` po użyciu.
    bool init(HopKeys* keys, uint64_t cellLimit = MAX_CELLS_PER_DIR);
    bool ready() const { return st_.ready; }

    // Komórka od klienta (payload 509 B, w miejscu). Ok + *forMe = true: treść pod payload + 16.
    // Ok + *forMe = false: wyślij payload dalej do następnego hopa (jeśli go nie ma: DESTROY).
    // Err::Auth: recognized = 0, ale digest zły (komórka zmieniona/powtórzona): DESTROY, nie przekazuj.
    Err fromClient(uint8_t* payload, bool* forMe);

    // Komórka z dalszej części obwodu w stronę klienta: dokłada warstwę tego hopa.
    Err towardClient(uint8_t* payload);

    // Komórka tworzona przez ten hop (odpowiedź): `body` (len <= TERMINAL_SIZE) -> gotowy `payload`.
    Err originate(const uint8_t* body, size_t len, uint8_t* payload);

    uint64_t cellsFromClient() const { return st_.fwd.count; }
    uint64_t cellsToClient() const   { return st_.bwd.count; }
    void wipe() { st_.wipe(); }

private:
    HopState st_;
};

}  // namespace onion
