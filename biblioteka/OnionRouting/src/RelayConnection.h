#pragma once

#include <Arduino.h>
#include <WiFi.h>
#include <WiFiClient.h>
#include "Relay.h"   // Twój nagłówek ze struct Relay

class RelayConnection : public Stream {
public:
    RelayConnection() = default;
    ~RelayConnection() { close(); }

    RelayConnection(const RelayConnection&) = delete;
    RelayConnection& operator=(const RelayConnection&) = delete;

    // --- Zarządzanie połączeniem ---
    bool open(const Relay& relay, uint32_t timeoutMs = 5000);
    bool open(const IPAddress& ip, uint16_t port, uint32_t timeoutMs = 5000);

    // Natychmiastowe zamknięcie (stop()).
    void close();

    // Poprawne zamknięcie: flush -> FIN (shutdown write) -> czekamy aż peer
    // zamknie swoją stronę (dane odbierane w międzyczasie są odrzucane) -> stop().
    // Zwraca true, jeśli peer zamknął połączenie przed upływem timeoutu.
    bool closeGracefully(uint32_t timeoutMs = 2000);

    bool connected();
    const IPAddress& remoteIP() const { return _ip; }
    uint16_t remotePort() const { return _port; }

    // --- Opcje gniazda ---
    void setNoDelay(bool enable);
    // idle/interval w sekundach; wykrywa martwe połączenia bez ruchu aplikacyjnego
    bool setKeepAlive(bool enable, int idleS = 30, int intervalS = 10, int count = 3);

    // --- Pomocnicze pod własny protokół ---
    // Wysyła cały bufor lub zwraca false (timeout / rozłączenie).
    bool writeAll(const uint8_t* data, size_t len, uint32_t timeoutMs = 5000);
    // Czyta dokładnie len bajtów lub zwraca false (timeout / rozłączenie).
    bool readExact(uint8_t* buf, size_t len, uint32_t timeoutMs = 5000);
    // Czyta to, co jest dostępne (nieblokująco), zwraca liczbę bajtów.
    size_t readAvailable(uint8_t* buf, size_t maxLen);
    bool waitReadable(uint32_t timeoutMs);

    // --- Stream ---
    int    available() override;
    int    read() override;
    int    peek() override;
    size_t write(uint8_t b) override;
    size_t write(const uint8_t* buf, size_t len) override;
    using Print::write;
    void   flush() override;

    // Dostęp do surowego klienta, gdyby był potrzebny
    WiFiClient& client() { return _client; }

private:
    WiFiClient _client;
    IPAddress  _ip;
    uint16_t   _port = 0;
};
