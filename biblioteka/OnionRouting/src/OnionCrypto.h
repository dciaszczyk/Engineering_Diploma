// Kryptografia: prymitywy (X25519, HKDF, HMAC, SHA-256) i handshake hopa (Noise NK + potwierdzenie klucza).
// Funkcje zwracają false / kod Err przy błędzie (także przy braku entropii, patrz OnionRandom.h).
#pragma once
#include "OnionProtocol.h"

namespace onion {

// Kody błędów warstw wyższych (obwód, e2e).
enum class Err : int8_t {
    Ok            = 0,
    BadArg        = -1,   // zły argument / za długie dane
    Rng           = -2,   // brak entropii
    Crypto        = -3,   // błąd kryptografii (np. punkt niskiego rzędu)
    Auth          = -4,   // zły digest / tag: komórka lub wiadomość zmieniona, zduplikowana, zgubiona
    BadState      = -5,   // wywołanie w złej kolejności
    Limit         = -6,   // limit komórek/wiadomości na sesję: zbuduj nową sesję
    NotRecognized = -7,   // komórka od klienta nie została rozpoznana przez żaden hop
};
inline bool ok(Err e) { return e == Err::Ok; }
inline const char* errName(Err e) {
    switch (e) {
        case Err::Ok:            return "ok";
        case Err::BadArg:        return "bad argument";
        case Err::Rng:           return "no entropy";
        case Err::Crypto:        return "crypto error";
        case Err::Auth:          return "AUTH FAILED";
        case Err::BadState:      return "bad state";
        case Err::Limit:         return "session limit reached";
        default:                 return "not recognized";
    }
}

// ---- Prymitywy -------------------------------------------------------------

// Losuje parę kluczy X25519 (priv: 32 B, pub: 32 B). Hex 64 znaki = 32 B (helpers/conversion.h).
bool generateKeypair(uint8_t* priv, uint8_t* pub);

// Wspólny sekret X25519 (32 B). Klucz prywatny jest przycinany (RFC 7748), więc może pochodzić
// z NVS/katalogu. false także dla wyniku zerowego (punkt o małym rzędzie).
bool dh(const uint8_t* priv, const uint8_t* peerPub, uint8_t* out);

// HKDF-SHA256 (extract + expand). `salt` ma nieść transkrypt/kontekst; `info` oddziela zastosowania.
bool hkdf(const uint8_t* salt, size_t saltLen, const uint8_t* ikm, size_t ikmLen,
          const uint8_t* info, size_t infoLen, uint8_t* out, size_t outLen);

bool sha256(const uint8_t* data, size_t len, uint8_t* out);   // out: 32 B
bool hmacSha256(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t len, uint8_t* out);

// Porównanie w stałym czasie (do digestów, tagów i potwierdzeń).
bool equalConstantTime(const uint8_t* a, const uint8_t* b, size_t n);

// Zerowanie pamięci, którego kompilator nie usunie.
void zeroize(void* p, size_t n);

// ---- Hex (klucz publiczny = 32 B = 64 znaki) --------------------------------

// "a1b2..." (dokładnie 2*n znaków, wielkość liter bez znaczenia) -> n bajtów. false przy złej długości/znaku.
inline bool hexToBytes(const char* hex, uint8_t* out, size_t n) {
    if (!hex) return false;
    for (size_t i = 0; i < 2 * n; i++) if (!isxdigit((unsigned char)hex[i])) return false;
    if (hex[2 * n] != '\0') return false;
    for (size_t i = 0; i < n; i++) {
        auto nib = [](char c) -> uint8_t { return c <= '9' ? c - '0' : (c | 0x20) - 'a' + 10; };
        out[i] = (uint8_t)((nib(hex[2 * i]) << 4) | nib(hex[2 * i + 1]));
    }
    return true;
}

// n bajtów -> 2*n znaków hex + '\0' (out musi mieć 2*n + 1 B).
inline void bytesToHex(const uint8_t* in, size_t n, char* out) {
    static const char d[] = "0123456789abcdef";
    for (size_t i = 0; i < n; i++) { out[2 * i] = d[in[i] >> 4]; out[2 * i + 1] = d[in[i] & 15]; }
    out[2 * n] = '\0';
}

// ---- Handshake hopa --------------------------------------------------------
//
// Wzorzec Noise NK: klient zna statyczny klucz relaya S (z katalogu), relay nie uwierzytelnia klienta.
//   klient -> relay:  E                       (efemeryczny klienta)
//   relay  -> klient: R, potwierdzenie        (efemeryczny relaya)
//   ikm  = X25519(e,R) || X25519(e,S)         (relay: X25519(r,E) || X25519(s,E))
//   h    = SHA256("onion-hop-transcript" || wersja || E || R || S)
//   okm  = HKDF(salt = h, ikm, info = "onion-hop-keys")  -> 4 klucze (HopKeys) + klucz potwierdzenia
//   potwierdzenie = HMAC(klucz potwierdzenia, "onion-confirm" || h)
// Tylko posiadacz klucza prywatnego S potrafi policzyć potwierdzenie, więc `finish` dowodzi tożsamości
// relaya. R jest świeże, więc kompromitacja s w przyszłości nie odszyfruje starego ruchu.

// Sekrety jednego hopa. "fwd" = klient -> cel, "bwd" = cel -> klient. Osobne klucze na kierunek, więc ten sam
// numer komórki w obu kierunkach nie powtarza strumienia klucza; licznik CTR startuje od zera (nie ma nonce'ów).
struct HopKeys {
    uint8_t fwdKey[32],   bwdKey[32];      // AES-256-CTR
    uint8_t fwdMac[32],   bwdMac[32];      // klucze digestu (HMAC-SHA256, obcięty do 8 B)
};

struct Handshake {
    uint8_t priv[32];
    uint8_t pub[PUB_SIZE];

    Handshake();
    ~Handshake();   // zeruje klucz prywatny
    Handshake(const Handshake&) = delete;
    Handshake& operator=(const Handshake&) = delete;

    bool start() { return generateKeypair(priv, pub); }

    // Klient: z odpowiedzi (R, potwierdzenie) i S z katalogu liczy klucze i sprawdza potwierdzenie.
    // false = odpowiada ktoś bez klucza prywatnego S, inna wersja albo zmieniona odpowiedź.
    // Przy false `keys` jest wyzerowane.
    bool finish(uint8_t version, const uint8_t* relayStaticPub, const uint8_t* relayPub,
                const uint8_t* confirm, HopKeys* keys) const;

    // Relay: z E klienta i swojej pary statycznej liczy R, potwierdzenie i klucze. Odrzuca inną wersję.
    static bool respond(uint8_t version, const uint8_t* clientPub, const uint8_t* staticPriv,
                        const uint8_t* staticPub, uint8_t* outPub, uint8_t* outConfirm, HopKeys* keys);
};

}  // namespace onion
