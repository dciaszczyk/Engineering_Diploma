#pragma once

#include <Arduino.h>
#include "Relay.h"
#include "helpers/network.h"

// Klient katalogu po surowym TCP (bez HTTPClient i bez JSON-a).
//
// Protokół: jedno zapytanie na połączenie, serwer odpowiada i zamyka. Liczby big-endian.
//   'R' [kind:1][port:2][pub:32]  -> [status] [ip:16]            (rejestracja)
//   'H' [pub:32]                  -> [status]                    (heartbeat)
//   'L' [kind:1][max:1]           -> [status] [count:1] count*rekord   (lista; kind 0xFF = wszystkie)
//   rekord = [kind:1][port:2][ip:16][pub:32]  (51 B);  kind: 0 = relay, 1 = service
// Pełny opis i statusy: server/app/relay_list.py

constexpr uint16_t DIRECTORY_DEFAULT_PORT = 8080;
constexpr size_t   DIRECTORY_NODE_RECORD_SIZE = 51;

// Adres serwera katalogowego (literał IPv6)
struct DirectoryServer {
    IPAddress ip;
    uint16_t  port = DIRECTORY_DEFAULT_PORT;

    bool set(const char* ipText, uint16_t serverPort = DIRECTORY_DEFAULT_PORT) {
        port = serverPort;
        return networkParseIPv6(ipText, ip);
    }
};

// Rekord z odpowiedzi 'L' (51 B) -> Relay. false dla złego kind, portu 0 lub adresu ::
bool directoryDecodeNode(const uint8_t record[DIRECTORY_NODE_RECORD_SIZE], Relay& out);

// Lista węzłów. kind = NodeKind::Unknown -> wszystkie. Zwraca liczbę wpisów w out (<= maxCount, <= 255).
size_t directoryFetchNodes(const DirectoryServer& server, Relay* out, size_t maxCount,
                           NodeKind kind = NodeKind::Unknown);

// Rejestracja (upsert). outAddress (opcjonalnie) dostaje adres IPv6 widziany przez serwer.
bool directoryRegisterNode(const DirectoryServer& server, NodeKind kind, uint16_t port,
                           const uint8_t pub[32], IPAddress* outAddress = nullptr);

// Heartbeat; false także gdy serwer nie zna węzła
bool directorySendHeartbeat(const DirectoryServer& server, const uint8_t pub[32]);

// Wypisuje listę węzłów
void directoryPrintNodes(const Relay* nodes, size_t count, Print& out = Serial);

// ---------- klient: rejestracja + heartbeat w jednym ----------

class DirectoryClient {
public:
    DirectoryClient(const DirectoryServer& server, NodeKind kind, uint16_t port,
                    const uint8_t pub[32], uint32_t heartbeatIntervalMs = 60000);

    // Rejestruje węzeł teraz. true = serwer przyjął.
    bool registerNow();

    // Wołać w loop(). Co interwał wysyła heartbeat; gdy się nie uda
    // (np. serwer zrestartowany i nas nie zna) rejestruje ponownie.
    // Przy braku WiFi/serwera ponawia co RETRY_MS.
    void update();

    bool isRegistered() const { return _registered; }
    const IPAddress& addressSeenByServer() const { return _address; }

    size_t fetchNodes(Relay* out, size_t maxCount, NodeKind kind = NodeKind::Unknown) const;

private:
    static constexpr uint32_t RETRY_MS = 10000;

    DirectoryServer _server;
    NodeKind        _kind;
    uint16_t        _port;
    uint8_t         _pub[32];
    uint32_t        _intervalMs;
    uint32_t        _nextAttemptMs = 0;
    bool            _registered = false;
    IPAddress       _address;
};