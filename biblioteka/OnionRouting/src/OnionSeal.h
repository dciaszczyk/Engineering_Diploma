// Szyfrowanie end-to-end klient <-> cel przez utrzymywane połączenie (relaye i exit widzą tylko szyfrogram).
//
// Najpierw wymiana kluczy, dopiero potem dane. Wzorzec Noise NK: klient zna statyczny klucz celu D (z katalogu),
// cel nie uwierzytelnia klienta. Oczekiwany zestaw algorytmów jest jeden i stały (E2E_SUITE): X25519 + AES-256-CTR
// + HMAC-SHA256 z tagiem 8 B. Nie ma negocjacji ani listy algorytmów.
//
//   1. klient -> cel   HELLO (42 B, bez danych):  wersja(1) | suite(1) | id klucza(8) | E(32)
//        id klucza = SHA-256(D)[0..8): cel sprawdza, że to jego klucz, a klient wcześnie wykrywa pomyłkę w katalogu.
//   2. cel -> klient   ODPOWIEDŹ (48 B):          R'(32) | potwierdzenie(16)
//        h   = SHA256("onion-e2e" | wersja | suite | id klucza | E | D | R')
//        es  = X25519(e, D) = X25519(d, E),  ee = X25519(e, R') = X25519(r', E)
//        okm = HKDF(salt = h, ikm = es | ee) -> klucz i klucz MAC na kierunek + klucz potwierdzenia
//        potwierdzenie = HMAC(klucz potwierdzenia, "onion-e2e-confirm" | h)[0..16)
//      Tylko cel znający d policzy es, więc poprawne potwierdzenie uwierzytelnia cel. Klucze zależą od świeżego r',
//      więc kompromitacja d nie odszyfruje starego ruchu (forward secrecy), a odtworzone HELLO nie powtarza
//      strumienia klucza.
//   3. dane w obie strony: AES-CTR(dane) | tag(8). Szyfrogram ma długość tekstu jawnego; narzut to tylko tag.
//      Tag jest łańcuchowy (obejmuje poprzedni tag, długość i treść), więc duplikat, zgubienie i przestawienie
//      wiadomości są wykrywane. Weryfikacja następuje PRZED odszyfrowaniem; przy błędzie bufor wyjściowy jest
//      wyzerowany, a sesja staje się nieużywalna (broken): zamknij połączenie.
//
// Klient wysyła dane dopiero po finish(). Jedna wiadomość = dane jednego T_DATA (do E2E_MAX_PLAIN B jawnych).
// Wątki: jeden obiekt = jedna sesja; kierunki seal i open nie są współbieżne bezpiecznie z tym samym obiektem.
#pragma once
#include "OnionCrypto.h"
#include <mbedtls/aes.h>

namespace onion {

// Id klucza celu do pola HELLO: SHA-256(klucz publiczny)[0..8).
bool e2eKeyId(const uint8_t* servicePub, uint8_t* out8);

// Jeden kierunek strumienia e2e.
struct E2eStream {
    mbedtls_aes_context aes;
    uint8_t  ctr[16], stream[16];
    size_t   nc;
    uint8_t  mac[32];
    uint8_t  chain[32];     // pełny wynik poprzedniego tagu (łańcuch)
    uint64_t msgs;

    E2eStream();
    ~E2eStream();
    E2eStream(const E2eStream&) = delete;
    E2eStream& operator=(const E2eStream&) = delete;
    bool init(const uint8_t* key, const uint8_t* macKey);
    void wipe();
};

class E2eSession {
public:
    E2eSession();
    ~E2eSession();
    E2eSession(const E2eSession&) = delete;
    E2eSession& operator=(const E2eSession&) = delete;

    // ---- Klient ----
    // Zaczyna sesję do celu o kluczu publicznym `servicePub` (2 mnożenia na krzywej: klucz ulotny i es).
    Err beginClient(const uint8_t* servicePub);
    // Zapisuje HELLO (E2E_HELLO_SIZE B) do wysłania. Potem czekaj na odpowiedź celu.
    Err makeHello(uint8_t* out);
    // Przetwarza odpowiedź celu (E2E_REPLY_SIZE B) i sprawdza potwierdzenie. Ok = cel uwierzytelniony, można wysyłać dane.
    // Auth = zły cel / zmieniona odpowiedź (sesja staje się broken).
    Err finish(const uint8_t* reply, size_t len);

    // ---- Cel ----
    // Przyjmuje HELLO (dokładnie E2E_HELLO_SIZE B) i zapisuje odpowiedź (E2E_REPLY_SIZE B) do wysłania. Po Ok sesja jest
    // gotowa na dane. BadArg = niezgodna wersja / suite / id klucza lub zła długość (nic nie liczy, sesja nietknięta).
    Err acceptHello(const uint8_t* servicePriv, const uint8_t* servicePub,
                    const uint8_t* hello, size_t len, uint8_t* reply);

    // ---- Dane (obie strony, po zakończonej wymianie) ----
    // Szyfruje `len` B: out musi mieć len + E2E_OVERHEAD B (nie może nakładać się na `plain`).
    // Nie szyfruj ponownie tej samej wiadomości.
    Err seal(const uint8_t* plain, size_t len, uint8_t* out, size_t* outLen = nullptr);
    // Odszyfrowuje wiadomość o długości `len` (włącznie z tagiem). out ma len - E2E_OVERHEAD B.
    Err open(const uint8_t* in, size_t len, uint8_t* out, size_t* plainLen = nullptr);

    bool established() const { return state_ == State::Open; }   // wymiana kluczy zakończona
    bool broken() const      { return state_ == State::Broken; }
    uint64_t sentMessages() const     { return tx_.msgs; }
    uint64_t receivedMessages() const { return rx_.msgs; }

    void setLimit(uint64_t messagesPerDir);   // domyślnie MAX_E2E_MESSAGES; głównie do testów
    void wipe();

private:
    enum class State : uint8_t { Idle, ClientBegun, ClientAwait, Open, Broken };

    Err fail(Err e);
    bool derive(const uint8_t* h, const uint8_t* es, const uint8_t* ee, uint8_t* confirmOut16, bool client);

    State    state_;
    uint64_t limit_;
    uint8_t  ePriv_[32];    // klient: e
    uint8_t  ePub_[32];     // klient: E
    uint8_t  es_[32];       // klient: es
    uint8_t  svcPub_[32];   // klient: D
    uint8_t  keyId_[E2E_KEY_ID_SIZE];
    E2eStream tx_, rx_;
};

}  // namespace onion
