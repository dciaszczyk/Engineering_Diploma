// Klej między biblioteką Onion a katalogiem węzłów (RelayDirectory). Tylko dla przykładów (Relay, Service, Client).
//
// Wymaga zewnętrznych bibliotek: RelayDirectory, RelayConnection i Relay.h (oraz ich helpers/). Biblioteka
// OnionCrypto nie zależy od nich: ten plik jest dołączany wyłącznie przez szkice, które chcą katalogu.
//
// Po co task: DirectoryClient::update() jest blokujące (otwiera połączenie TCP do serwera, do kilku sekund przy braku
// odpowiedzi). Wołane z loop() zatrzymałoby wszystkie obwody, więc Relay i Service wołają je z osobnego taska.
#pragma once
#include <Arduino.h>
#include <RelayDirectory.h>
#include "OnionNet.h"

namespace onion {

// Rdzeń taska heartbeatu: na ESP32-S3 (2 rdzenie) rdzeń 1, na układach jednordzeniowych (C6) rdzeń 0.
#if CONFIG_FREERTOS_UNICORE || (portNUM_PROCESSORS == 1)
static const BaseType_t HB_CORE = 0;
#else
static const BaseType_t HB_CORE = 1;
#endif

// 16 B adresu IPv6 z rekordu katalogu (Relay::ip). false dla IPv4 i adresu ::.
inline bool nodeAddr(const Relay& n, uint8_t* out16) {
    if (n.ip == IPAddress(IPv6)) return false;
    String s = n.ip.toString();
    return parseIPv6(s.c_str(), out16);
}

// Stan taska heartbeatu. Musi żyć tak długo jak task (w szkicach: zmienna globalna).
struct DirectoryHeartbeat {
    DirectoryClient* client = nullptr;
    const char*      tag = "";
    bool             wasRegistered = false;
    TaskHandle_t     handle = nullptr;
};

inline void directoryHeartbeatTask(void* arg) {
    DirectoryHeartbeat* hb = static_cast<DirectoryHeartbeat*>(arg);
    for (;;) {
        hb->client->update();            // sam pilnuje terminu: wysyła heartbeat, a po porażce rejestruje ponownie
        bool reg = hb->client->isRegistered();
        if (reg != hb->wasRegistered) {
            hb->wasRegistered = reg;
            if (reg) Serial.printf("[%s] katalog: zarejestrowany, adres widziany przez serwer: %s\n",
                                   hb->tag, hb->client->addressSeenByServer().toString().c_str());
            else     Serial.printf("[%s] katalog: utracono rejestrację, ponawiam\n", hb->tag);
        }
        vTaskDelay(pdMS_TO_TICKS(250));
    }
}

// Uruchamia task heartbeatu na rdzeniu HB_CORE. Stos 8 kB wystarcza dla DirectoryClient (tak samo w SelfTest).
inline bool startDirectoryHeartbeat(DirectoryHeartbeat& hb, DirectoryClient& client, const char* tag,
                                    uint32_t stackBytes = 8192, UBaseType_t priority = 1) {
    hb.client = &client;
    hb.tag = tag;
    hb.wasRegistered = client.isRegistered();
    return xTaskCreatePinnedToCore(directoryHeartbeatTask, "dir-hb", stackBytes, &hb, priority, &hb.handle, HB_CORE) == pdPASS;
}

// Ile gniazd lwIP jest dostępnych (CONFIG_LWIP_MAX_SOCKETS, domyślnie 10). Do static_assert w szkicach.
#ifdef CONFIG_LWIP_MAX_SOCKETS
constexpr int LWIP_SOCKETS = CONFIG_LWIP_MAX_SOCKETS;
#else
constexpr int LWIP_SOCKETS = 10;
#endif

}  // namespace onion
