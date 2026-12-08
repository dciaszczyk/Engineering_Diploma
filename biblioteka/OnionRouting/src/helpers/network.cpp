#include "network.h"

// IPv6 trzeba włączać po połączeniu STA (i po każdym ponownym połączeniu)
static void onWifiConnected(arduino_event_id_t) {
    WiFi.enableIPv6();
}

bool networkHasGlobalIPv6() {
    IPAddress a = WiFi.globalIPv6();
    return a.type() == IPv6 && a != IPAddress(IPv6);
}

bool networkConnectWiFiIPv6(const char* ssid, const char* password, uint32_t timeoutMs) {
    static bool eventRegistered = false;
    if (!eventRegistered) {
        WiFi.onEvent(onWifiConnected, ARDUINO_EVENT_WIFI_STA_CONNECTED);
        eventRegistered = true;
    }

    WiFi.mode(WIFI_STA);
    WiFi.setAutoReconnect(true);
    WiFi.begin(ssid, password);

    uint32_t start = millis();
    while (millis() - start < timeoutMs) {
        if (WiFi.status() == WL_CONNECTED && networkHasGlobalIPv6()) return true;
        delay(250);
    }
    return false;
}

bool networkParseIPv6(const char* text, IPAddress& out) {
    if (!text || !*text) return false;
    return out.fromString(text) && out.type() == IPv6;
}

bool networkIPv6FromBytes(const uint8_t b[16], IPAddress& out) {
    if (!b) return false;
    // Przez tekst: używa tylko fromString(), więc nie zależy od wersji konstruktorów IPAddress
    char text[40];
    snprintf(text, sizeof(text),
             "%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x:%02x%02x",
             b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
             b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]);
    return networkParseIPv6(text, out);
}