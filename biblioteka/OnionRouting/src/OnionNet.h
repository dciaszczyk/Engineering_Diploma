// Klej transportowy dla przykładów (OnionClient / OnionRelay / OnionService): gniazda TCP po IPv6 (lwIP),
// komórki 514 B, klucze w NVS, rekordy T_DATA. To NIE jest część kryptografii; jeśli masz własny transport
// (np. RelayConnection), nie dołączaj tego pliku.
//
// Założenia przykładów: jedno połączenie TCP = jeden obwód, wszystkie adresy to IPv6 (16 B), liczby sieciowe
// (port, długości) w kolejności big-endian, a pole circuitId komórki w kolejności procesora (ESP32: little-endian).
// Adresy link-local (fe80::) nie są obsługiwane (brak zone id); używaj adresów globalnych / ULA.
//
// Uwaga: nazwy składowych (openTo, readBytes, writeBytes, acceptInto) nie przypadkiem różnią się od
// connect/read/write/accept: lwIP definiuje te nazwy jako makra i deklaracje składowych by się psuły.
#pragma once
#include <WiFi.h>
#include <Preferences.h>
#include <errno.h>
#include <lwip/sockets.h>
#include "OnionProtocol.h"
#include "OnionCrypto.h"
#include "OnionRandom.h"

namespace onion {

// ---- Liczby sieciowe ---------------------------------------------------------

inline uint16_t getBe16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
inline void     putBe16(uint8_t* p, uint16_t v) { p[0] = v >> 8; p[1] = (uint8_t)v; }

// ---- Adresy IPv6 (16 B, kolejność sieciowa) ----------------------------------

// "2001:db8::1" -> 16 B. false dla IPv4, pustego łańcucha i śmieci.
inline bool parseIPv6(const char* text, uint8_t* out16) {
    if (!text) return false;
    struct in6_addr a;
    if (lwip_inet_pton(AF_INET6, text, &a) != 1) return false;
    memcpy(out16, &a, 16);
    return true;
}

// 16 B -> tekst wg RFC 5952 (małe litery, bez zer wiodących, najdłuższy ciąg >= 2 zerowych grup jako "::"); out: co
// najmniej 40 B. Własny formatter zamiast lwip_inet_ntop(): ta funkcja rzutuje podany bufor na większy ip6_addr_t
// (z polem strefy), więc czytała by poza naszymi 16 bajtami.
inline void formatIPv6(const uint8_t* addr16, char* out, size_t cap) {
    if (cap == 0) return;
    uint16_t g[8];
    for (int i = 0; i < 8; i++) g[i] = (uint16_t)((addr16[2 * i] << 8) | addr16[2 * i + 1]);

    int bestStart = -1, bestLen = 0;                          // pierwszy najdłuższy ciąg zer o długości >= 2
    for (int i = 0; i < 8;) {
        if (g[i] != 0) { i++; continue; }
        int j = i;
        while (j < 8 && g[j] == 0) j++;
        if (j - i >= 2 && j - i > bestLen) { bestStart = i; bestLen = j - i; }
        i = j;
    }

    char buf[40];
    size_t o = 0;
    for (int i = 0; i < 8; i++) {
        if (i == bestStart) { buf[o++] = ':'; buf[o++] = ':'; i += bestLen - 1; continue; }
        if (o && buf[o - 1] != ':') buf[o++] = ':';
        o += (size_t)snprintf(buf + o, sizeof(buf) - o, "%x", (unsigned)g[i]);
    }
    buf[o] = '\0';
    size_t n = o < cap - 1 ? o : cap - 1;
    memcpy(out, buf, n);
    out[n] = '\0';
}

// Własny globalny (lub ULA) adres IPv6 stacji WiFi. false, gdy jeszcze go nie ma.
inline bool ownGlobalIPv6(uint8_t* out16) {
    IPAddress a = WiFi.globalIPv6();
    if (a == IPAddress(IPv6)) return false;                  // "::" = brak adresu
    String s = a.toString();
    return parseIPv6(s.c_str(), out16);
}

// Łączy z WiFi (tryb STA, IPv6 włączone, radio bez usypiania: mniejsze opóźnienia i działa TRNG) i czeka na
// globalny adres IPv6. true dopiero, gdy jest i połączenie, i adres.
inline bool wifiConnect(const char* ssid, const char* pass, uint32_t timeoutMs) {
    WiFi.mode(WIFI_STA);
    WiFi.enableIPv6();
    WiFi.setSleep(false);
    WiFi.begin(ssid, pass);
    uint32_t t0 = millis();
    uint8_t tmp[16];
    for (;;) {
        if (WiFi.status() == WL_CONNECTED && ownGlobalIPv6(tmp)) return true;
        if (millis() - t0 > timeoutMs) return false;
        delay(200);
    }
}

// ---- Gniazda TCP (lwIP, IPv6, nieblokujące) -----------------------------------

class TcpListener;

class Tcp {
public:
    Tcp() {}
    ~Tcp() { stop(); }
    Tcp(const Tcp&) = delete;
    Tcp& operator=(const Tcp&) = delete;
    Tcp(Tcp&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
    Tcp& operator=(Tcp&& o) noexcept { if (this != &o) { stop(); fd_ = o.fd_; o.fd_ = -1; } return *this; }

    bool isOpen() const { return fd_ >= 0; }

    // Łączy z [addr16]:port (blokująco, z limitem czasu).
    bool openTo(const uint8_t* addr16, uint16_t port, uint32_t timeoutMs) {
        stop();
        int fd = lwip_socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) return false;
        lwip_fcntl(fd, F_SETFL, lwip_fcntl(fd, F_GETFL, 0) | O_NONBLOCK);

        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin6_len    = sizeof(sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port   = lwip_htons(port);
        memcpy(&sa.sin6_addr, addr16, 16);

        int r = lwip_connect(fd, (struct sockaddr*)&sa, sizeof(sa));
        if (r < 0 && errno == EINPROGRESS) {
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(fd, &wf);
            struct timeval tv;
            tv.tv_sec  = timeoutMs / 1000;
            tv.tv_usec = (timeoutMs % 1000) * 1000;
            r = -1;
            if (lwip_select(fd + 1, nullptr, &wf, nullptr, &tv) == 1) {
                int err = 0;
                socklen_t len = sizeof(err);
                if (lwip_getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) == 0 && err == 0) r = 0;
            }
        }
        if (r < 0) { lwip_close(fd); return false; }
        fd_ = fd;
        setNoDelay(true);
        return true;
    }

    // Czeka do `timeoutMs` na dane do odczytu albo zamknięcie przez drugą stronę (bez aktywnego odpytywania,
    // więc bez kwantyzacji opóźnienia do 1 ms). true = można czytać (readBytes zwróci dane albo -1).
    bool waitReadable(uint32_t timeoutMs) {
        if (fd_ < 0) return false;
        fd_set rf;
        FD_ZERO(&rf);
        FD_SET(fd_, &rf);
        struct timeval tv;
        tv.tv_sec  = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;
        return lwip_select(fd_ + 1, &rf, nullptr, nullptr, &tv) > 0;
    }

    // Bajty gotowe do odczytu bez czekania.
    int available() {
        if (fd_ < 0) return 0;
        int n = 0;
        if (lwip_ioctl(fd_, FIONREAD, &n) < 0) return 0;
        return n;
    }

    // true, dopóki druga strona nie zamknęła połączenia (dane w buforze liczą się jako "jeszcze połączone").
    bool connected() {
        if (fd_ < 0) return false;
        uint8_t c;
        int r = lwip_recv(fd_, &c, 1, MSG_PEEK | MSG_DONTWAIT);
        if (r > 0) return true;
        if (r == 0) return false;
        return errno == EWOULDBLOCK || errno == EAGAIN;
    }

    // >0 = odczytane bajty, 0 = brak danych, -1 = połączenie zamknięte / błąd.
    int readBytes(uint8_t* buf, size_t n) {
        if (fd_ < 0) return -1;
        if (n == 0) return 0;                                // recv() z długością 0 zwraca 0, co wyglądałoby jak zamknięcie
        int r = lwip_recv(fd_, buf, n, MSG_DONTWAIT);
        if (r > 0) return r;
        if (r == 0) return -1;
        return (errno == EWOULDBLOCK || errno == EAGAIN) ? 0 : -1;
    }

    // Liczba zapisanych bajtów (0 = bufor pełny albo błąd; sprawdź connected()).
    size_t writeBytes(const uint8_t* buf, size_t n) {
        if (fd_ < 0) return 0;
        int r = lwip_send(fd_, buf, n, MSG_DONTWAIT);
        return r > 0 ? (size_t)r : 0;
    }

    void setNoDelay(bool on) {
        if (fd_ < 0) return;
        int v = on ? 1 : 0;
        lwip_setsockopt(fd_, IPPROTO_TCP, TCP_NODELAY, &v, sizeof(v));
    }

    void stop() {
        if (fd_ >= 0) { lwip_close(fd_); fd_ = -1; }
    }

private:
    friend class TcpListener;
    void adopt(int fd) {
        stop();
        fd_ = fd;
        lwip_fcntl(fd_, F_SETFL, lwip_fcntl(fd_, F_GETFL, 0) | O_NONBLOCK);
        setNoDelay(true);
    }
    int fd_ = -1;
};

// Gniazdo nasłuchujące na [::]:port (dual-stack, nieblokujące).
class TcpListener {
public:
    ~TcpListener() { stop(); }

    bool begin(uint16_t port, int backlog) {
        stop();
        int fd = lwip_socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
        if (fd < 0) return false;
        int off = 0, on = 1;
        lwip_setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &off, sizeof(off));
        lwip_setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

        struct sockaddr_in6 sa;
        memset(&sa, 0, sizeof(sa));                          // sin6_addr = :: (dowolny)
        sa.sin6_len    = sizeof(sa);
        sa.sin6_family = AF_INET6;
        sa.sin6_port   = lwip_htons(port);
        if (lwip_bind(fd, (struct sockaddr*)&sa, sizeof(sa)) < 0 || lwip_listen(fd, backlog) < 0) {
            lwip_close(fd);
            return false;
        }
        lwip_fcntl(fd, F_SETFL, lwip_fcntl(fd, F_GETFL, 0) | O_NONBLOCK);
        fd_ = fd;
        return true;
    }

    // Nieblokujące: true, gdy ktoś czekał i `out` jest teraz otwartym połączeniem.
    bool acceptInto(Tcp& out) {
        if (fd_ < 0) return false;
        int c = lwip_accept(fd_, nullptr, nullptr);
        if (c < 0) return false;
        out.adopt(c);
        return true;
    }

    void stop() {
        if (fd_ >= 0) { lwip_close(fd_); fd_ = -1; }
    }

private:
    int fd_ = -1;
};

// ---- Komórki po TCP ----------------------------------------------------------

constexpr uint32_t NET_WRITE_TIMEOUT_MS = 3000;

// Zapisuje cały bufor do gniazda (blokująco, z limitem czasu na brak postępu).
inline bool netWriteAll(Tcp& c, const uint8_t* d, size_t n) {
    size_t off = 0;
    uint32_t t0 = millis();
    while (off < n) {
        size_t w = c.writeBytes(d + off, n - off);
        if (w > 0) { off += w; t0 = millis(); continue; }
        if (!c.connected() || millis() - t0 > NET_WRITE_TIMEOUT_MS) return false;
        delay(1);
    }
    return true;
}

// Bufor odbioru jednej komórki (nieblokujący).
struct CellRx {
    Cell   cell;
    size_t have = 0;
};

// 1 = pełna komórka w rx.cell, 0 = jeszcze nie, -1 = połączenie zamknięte.
inline int cellPoll(Tcp& c, CellRx& rx) {
    if (rx.have == CELL_SIZE) rx.have = 0;                    // poprzednia została już zużyta
    if (c.available() <= 0) return c.connected() ? 0 : -1;
    int n = c.readBytes(((uint8_t*)&rx.cell) + rx.have, CELL_SIZE - rx.have);
    if (n < 0) return -1;
    rx.have += (size_t)n;
    return rx.have == CELL_SIZE ? 1 : 0;
}

// Czeka na pełną komórkę (blokująco, z limitem czasu; uśpione na select(), nie na delay()).
inline bool cellWait(Tcp& c, CellRx& rx, uint32_t timeoutMs) {
    uint32_t t0 = millis();
    for (;;) {
        int r = cellPoll(c, rx);
        if (r == 1) return true;
        uint32_t el = millis() - t0;
        if (r < 0 || el > timeoutMs) return false;
        uint32_t left = timeoutMs - el;
        c.waitReadable(left < 20 ? left : 20);
    }
}

// Wypełnia losowo bajty ładunku od `used` do końca (dopełnienie CREATE / CREATED / DESTROY). Brak entropii
// nie jest tu groźny (dopełnienie nie jest sekretem), więc w tym wypadku zostają zera.
inline void padPayload(uint8_t* payload, size_t used) {
    if (used >= CELL_PAYLOAD_SIZE) return;
    if (!randomPadding(payload + used, CELL_PAYLOAD_SIZE - used)) memset(payload + used, 0, CELL_PAYLOAD_SIZE - used);
}

// Wysyła komórkę (payload 509 B albo nullptr = same losowe bajty, np. DESTROY).
inline bool cellWrite(Tcp& c, uint32_t circuitId, uint8_t cmd, const uint8_t* payload) {
    Cell cell;
    cell.circuitId = circuitId;
    cell.command   = cmd;
    if (payload) memcpy(cell.payload, payload, CELL_PAYLOAD_SIZE);
    else         padPayload(cell.payload, 0);
    return netWriteAll(c, (const uint8_t*)&cell, CELL_SIZE);
}

// Treść CMD_CREATE: wersja(1) | E(32) | losowe. Nagłówek komórki niesie circuitId = 0 (przydzieli go relay).
inline void makeCreatePayload(const uint8_t* E, uint8_t* payload) {
    payload[0] = PROTO_VERSION;
    memcpy(payload + 1, E, PUB_SIZE);
    padPayload(payload, 1 + PUB_SIZE);
}

// Treść CMD_CREATED: R(32) | potwierdzenie(32) | echo E[0..16) | losowe. Echo pozwala nadawcy CREATE dopasować odpowiedź,
// gdy kilka obwodów czeka na tym samym łączu.
inline void makeCreatedPayload(const uint8_t* R, const uint8_t* confirm, const uint8_t* E, uint8_t* payload) {
    memcpy(payload, R, PUB_SIZE);
    memcpy(payload + PUB_SIZE, confirm, CONFIRM_SIZE);
    memcpy(payload + PUB_SIZE + CONFIRM_SIZE, E, CREATED_ECHO_SIZE);
    padPayload(payload, PUB_SIZE + CONFIRM_SIZE + CREATED_ECHO_SIZE);
}

// Czy CREATED (jego ładunek) odpowiada CREATE z kluczem E.
inline bool createdMatches(const uint8_t* createdPayload, const uint8_t* E) {
    return equalConstantTime(createdPayload + PUB_SIZE + CONFIRM_SIZE, E, CREATED_ECHO_SIZE);
}

// ---- Identyfikatory obwodów (przydziela je relay) -----------------------------

// Losuje niezerowy id, którego `inUse` nie zgłasza jako zajętego. 0 = brak entropii albo 64 kolizje z rzędu
// (przy 2^32 możliwych id oznacza to błąd w `inUse`).
inline uint32_t allocCircuitId(bool (*inUse)(uint32_t id, void* ctx), void* ctx) {
    for (int attempt = 0; attempt < 64; attempt++) {
        uint32_t id = 0;
        if (!randomBytes(&id, sizeof(id))) return 0;
        if (id != 0 && !(inUse && inUse(id, ctx))) return id;
    }
    return 0;
}

// ---- Klucze statyczne w NVS --------------------------------------------------
// Para X25519 jest tworzona przy pierwszym uruchomieniu i zapamiętana. NVS domyślnie NIE jest szyfrowany:
// w produkcji włącz flash encryption + NVS encryption.

inline bool loadOrCreateKey(const char* ns, uint8_t* priv, uint8_t* pub) {
    Preferences p;
    if (!p.begin(ns, false)) return false;
    bool good = false;
    if (p.getBytesLength("priv") == 32 && p.getBytesLength("pub") == 32) {
        p.getBytes("priv", priv, 32);
        p.getBytes("pub", pub, 32);
        uint8_t base[32] = { 9 }, chk[32];                    // sprawdź, że pub = priv * G (wykrywa uszkodzenie)
        good = dh(priv, base, chk) && equalConstantTime(chk, pub, 32);
    }
    if (!good) {
        good = generateKeypair(priv, pub) &&
               p.putBytes("priv", priv, 32) == 32 && p.putBytes("pub", pub, 32) == 32;
    }
    p.end();
    return good;
}

// ---- Rekordy T_DATA w strumieniu TCP (exit <-> cel) ---------------------------
// Na odcinku exit <-> cel idzie ten sam rekord, co w komórce: T_DATA(1) | długość(2, big-endian) | dane.
// To jedyne ramkowanie: nagłówek T_DATA jest ogranicznikiem wiadomości (jedna wiadomość e2e = jeden rekord).

struct DataRecordBuf {
    uint8_t buf[DATA_HEADER_SIZE + MAX_DATA_SIZE];
    size_t  have = 0;

    // Miejsce na kolejne bajty ze strumienia: czytaj prosto do writePtr(), potem commit(n).
    uint8_t* writePtr() { return buf + have; }
    size_t   space() const { return sizeof(buf) - have; }
    void     commit(size_t n) { have += n; }

    // 1 = kompletny rekord na początku bufora, 0 = jeszcze nie, -1 = błędny nagłówek (zamknij połączenie).
    int check() const {
        if (have < DATA_HEADER_SIZE) return 0;
        if (buf[0] != T_DATA) return -1;
        size_t len = getBe16(buf + 1);
        if (len > MAX_DATA_SIZE) return -1;
        return have >= DATA_HEADER_SIZE + len ? 1 : 0;
    }
    const uint8_t* record() const { return buf; }                    // cały rekord (z nagłówkiem)
    size_t recordLen() const { return DATA_HEADER_SIZE + getBe16(buf + 1); }
    const uint8_t* data() const { return buf + DATA_HEADER_SIZE; }   // sama wiadomość e2e
    size_t dataLen() const { return getBe16(buf + 1); }
    void pop() {                                                     // usuwa pierwszy rekord
        size_t total = recordLen();
        memmove(buf, buf + total, have - total);
        have -= total;
    }
};

}  // namespace onion
